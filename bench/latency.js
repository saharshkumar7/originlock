// Time OriginLock adds to a tool call, measured over real processes.
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { performance } from 'node:perf_hooks';
import { Upstream } from '../src/upstream.js';
import { Gateway } from '../src/gateway.js';
import { Store } from '../src/store.js';
import { Pins } from '../src/pins.js';
import { Session } from '../src/session.js';
import { parseConfig } from '../src/config.js';
import { demoConfig } from '../demo/run.js';

const N = 1000;
const dir = mkdtempSync(join(tmpdir(), 'originlock-bench-'));
const config = parseConfig(demoConfig(join(dir, 'outbox')));
const pct = (xs, p) => xs.toSorted((a, b) => a - b)[Math.floor(xs.length * p)].toFixed(2);
async function measure(fn) {
  for (let i = 0; i < 50; i++) await fn();
  const times = [];
  for (let i = 0; i < N; i++) { const t = performance.now(); await fn(); times.push(performance.now() - t); }
  return times;
}

const direct = new Upstream('files', config.servers.files);
await direct.connect();
const a = await measure(() => direct.callTool('read_file', { path: 'customers.csv' }));
const store = new Store(dir);
let reply;
const gateway = new Gateway({ config, store, pins: new Pins(join(dir, 'lock.json')), send: (m) => reply(m) });
const b = await measure(() => new Promise((r) => { reply = r; gateway.handle({ jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name: 'files__read_file', arguments: { path: 'customers.csv' } } }); }));

const session = new Session(config);
let x = 1;
const big = Array.from({ length: 170_000 }, () => { x = (x * 48271) % 2147483647; return x.toString(36).slice(0, 5); }).join(' ').slice(0, 1_000_000);
let t = performance.now();
session.observe(session.check('files.read_file', { path: 'big' }), big);
const index = performance.now() - t;
t = performance.now();
session.check('mail.send_email', { to: 'a@b.example', body: big.slice(500_000, 510_000) });
const check = performance.now() - t;

console.log(`| ${N} calls to a local server | Median | 95th percentile |\n|---|---|---|
| Direct | ${pct(a, 0.5)} ms | ${pct(a, 0.95)} ms |
| Through OriginLock | ${pct(b, 0.5)} ms | ${pct(b, 0.95)} ms |

Indexing a 1 MB private result: ${index.toFixed(0)} ms. Checking a 10 KB payload against it: ${check.toFixed(0)} ms.
Node ${process.version}, ${process.platform}.`);
const exits = [direct, ...gateway.upstreams.values()].map((u) => new Promise((r) => { u.transport.child.once('exit', r); u.close(); }));
await Promise.all(exits);
store.close();
rmSync(dir, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
