// Append-only, hash-chained audit log plus the approval queue, in one SQLite file.
import { DatabaseSync } from 'node:sqlite';
import { chmodSync, mkdirSync } from 'node:fs';
import { homedir } from 'node:os';
import { join } from 'node:path';
import { randomBytes } from 'node:crypto';
import { canonical, sha256 } from './redact.js';

export const dataDir = () => process.env.ORIGINLOCK_HOME || join(homedir(), '.originlock');
const GENESIS = '0'.repeat(64);
const eventHash = (prev, e) => sha256(canonical([prev, e.ts, e.session, e.type, e.data]));

export class Store {
  constructor(dir = dataDir()) {
    mkdirSync(dir, { recursive: true, mode: 0o700 });
    this.path = join(dir, 'audit.db');
    this.db = new DatabaseSync(this.path);
    if (process.platform !== 'win32') chmodSync(this.path, 0o600);
    this.db.exec(`PRAGMA busy_timeout = 5000; PRAGMA journal_mode = WAL; PRAGMA synchronous = NORMAL;
      CREATE TABLE IF NOT EXISTS events (
        seq INTEGER PRIMARY KEY, ts INTEGER NOT NULL, session TEXT NOT NULL,
        type TEXT NOT NULL, data TEXT NOT NULL, hash TEXT NOT NULL);
      CREATE INDEX IF NOT EXISTS events_session ON events (session, seq);
      CREATE TABLE IF NOT EXISTS approvals (
        id TEXT PRIMARY KEY, session TEXT NOT NULL, call_hash TEXT NOT NULL, seq INTEGER NOT NULL,
        created INTEGER NOT NULL, expires INTEGER NOT NULL, status TEXT NOT NULL);`);
  }

  #transaction(fn) {
    this.db.exec('BEGIN IMMEDIATE');
    try {
      const result = fn();
      this.db.exec('COMMIT');
      return result;
    } catch (e) {
      this.db.exec('ROLLBACK');
      throw e;
    }
  }

  #append(session, type, data) {
    const last = this.db.prepare('SELECT seq, hash FROM events ORDER BY seq DESC LIMIT 1').get();
    const e = { ts: Date.now(), session, type, data: JSON.stringify(data) };
    const seq = (last?.seq ?? 0) + 1;
    this.db.prepare('INSERT INTO events (seq, ts, session, type, data, hash) VALUES (?, ?, ?, ?, ?, ?)')
      .run(seq, e.ts, session, type, e.data, eventHash(last?.hash ?? GENESIS, e));
    return seq;
  }

  append(session, type, data) { return this.#transaction(() => this.#append(session, type, data)); }

  events({ session, after = 0, limit = 5000 } = {}) {
    const rows = session
      ? this.db.prepare('SELECT * FROM events WHERE session = ? AND seq > ? ORDER BY seq LIMIT ?').all(session, after, limit)
      : this.db.prepare('SELECT * FROM events WHERE seq > ? ORDER BY seq LIMIT ?').all(after, limit);
    return rows.map((r) => ({ ...r, data: JSON.parse(r.data) }));
  }

  sessions(limit = 100) {
    return this.db.prepare(`
      SELECT session AS id, MIN(ts) AS started, MAX(ts) AS last,
        SUM(type = 'call') AS calls,
        SUM(type = 'call' AND json_extract(data, '$.action') = 'deny') AS denied,
        SUM(type = 'call' AND json_extract(data, '$.action') = 'ask') AS asked,
        MAX(CASE WHEN type = 'session' THEN json_extract(data, '$.client') END) AS client
      FROM events GROUP BY session ORDER BY last DESC LIMIT ?`).all(limit).map((r) => ({ ...r }));
  }

  /** Recompute every hash. Pass the last known head to also detect a truncated log. */
  verify(expectedHead) {
    let prev = GENESIS, seq = 0, sawHead = !expectedHead;
    for (const row of this.db.prepare('SELECT * FROM events ORDER BY seq').iterate()) {
      if (row.seq !== seq + 1) return { ok: false, at: seq + 1, problem: 'an event is missing' };
      if (row.hash !== eventHash(prev, row)) return { ok: false, at: row.seq, problem: 'an event was changed' };
      prev = row.hash;
      seq = row.seq;
      if (prev === expectedHead) sawHead = true;
    }
    return sawHead ? { ok: true, events: seq, head: prev } : { ok: false, at: seq, problem: 'the expected head is not in this log' };
  }

  /** Find or create the approval for this exact call. */
  requestApproval(session, callHash, seq, expireMs) {
    return this.#transaction(() => {
      const now = Date.now();
      const open = this.db.prepare(`SELECT * FROM approvals WHERE session = ? AND call_hash = ? AND expires > ? AND status != 'used' ORDER BY created DESC LIMIT 1`).get(session, callHash, now);
      if (open) return { ...open };
      const a = { id: randomBytes(5).toString('hex'), session, call_hash: callHash, seq, created: now, expires: now + expireMs, status: 'pending' };
      this.db.prepare('INSERT INTO approvals (id, session, call_hash, seq, created, expires, status) VALUES (?, ?, ?, ?, ?, ?, ?)')
        .run(a.id, session, callHash, seq, a.created, a.expires, a.status);
      return a;
    });
  }

  approval(id) {
    const r = this.db.prepare('SELECT * FROM approvals WHERE id = ?').get(id);
    return r && { ...r };
  }

  /** Approvals are single use. */
  consume(id) {
    return Number(this.db.prepare(`UPDATE approvals SET status = 'used' WHERE id = ? AND status IN ('once', 'destination') AND expires > ?`).run(id, Date.now()).changes) === 1;
  }

  pending() {
    return this.db.prepare(`SELECT a.*, e.data FROM approvals a JOIN events e ON e.seq = a.seq
      WHERE a.status = 'pending' AND a.expires > ? ORDER BY a.created`).all(Date.now())
      .map(({ data, ...a }) => ({ ...a, call: JSON.parse(data) }));
  }

  /** @param {'once'|'destination'|'denied'} status */
  resolve(id, status, via) {
    if (!['once', 'destination', 'denied'].includes(status)) throw new Error(`Unknown approval answer "${status}"`);
    return this.#transaction(() => {
      const a = this.db.prepare(`SELECT * FROM approvals WHERE id = ? AND status = 'pending' AND expires > ?`).get(id, Date.now());
      if (!a) return false;
      this.db.prepare('UPDATE approvals SET status = ? WHERE id = ?').run(status, id);
      this.#append(a.session, 'approval', { id, call: a.seq, answer: status, via });
      return true;
    });
  }

  close() { this.db.close(); }
}
