import test from 'node:test';
import assert from 'node:assert/strict';
import { request } from 'node:http';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { Store } from '../src/store.js';
import { startDashboard } from '../src/dashboard/server.js';
import { mapModel, shorten } from '../src/dashboard/map.js';

const verdict = ({ data }) => ({ tone: data.action, text: data.action, stopped: data.action !== 'allow' });
const event = (seq, tool, labels, action = 'allow', facts = {}) => ({ seq, data: { n: seq, tool, labels, action, facts: { destinations: [], matches: [], links: [], ...facts } } });
const web = { n: 1, tool: 'web.get' }, file = { n: 2, tool: 'fs.read' };

test('the session map shows who named a destination and whose data was going there', () => {
  const m = mapModel([
    event(1, 'web.get', ['untrusted', 'outbound'], 'allow', { destinations: [{ value: 'news.example', origin: 'unseen' }] }),
    event(2, 'fs.read', ['private']),
    event(3, 'mail.send', ['outbound'], 'deny', { destinations: [{ value: 'a@evil.example', origin: 'untrusted', source: web }], matches: [{ source: file, encoding: 'base64' }] }),
    event(4, 'mail.send', ['outbound'], 'deny', { destinations: [{ value: 'dana@acme.example', origin: 'unseen' }], links: [{ value: 'img.evil.example', origin: 'untrusted', source: web, match: { source: file } }] }),
  ], verdict);
  assert.deepEqual(m.sources.map((s) => s.id), ['web.get', 'fs.read', 'agent']);
  assert.deepEqual(m.named.map((n) => `${n.from}>${n.to}`), ['web.get>a@evil.example', 'web.get>img.evil.example']);
  assert.ok(m.flows.some((f) => f.from === 'fs.read' && f.to === 'a@evil.example' && f.stopped && f.title.includes('base64')));
  assert.ok(m.flows.some((f) => f.from === 'fs.read' && f.to === 'img.evil.example' && f.stopped));
  assert.ok(m.flows.some((f) => f.from === 'agent' && f.to === 'news.example' && !f.stopped));
});

test('a long session keeps blocked destinations on the map and counts the rest', () => {
  const m = mapModel([
    event(1, 'mail.send', ['outbound'], 'deny', { destinations: [{ value: 'a@evil.example', origin: 'unseen' }] }),
    ...Array.from({ length: 20 }, (_, i) => event(i + 2, 'mail.send', ['outbound'], 'allow', { destinations: [{ value: `p${i}@acme.example`, origin: 'unseen' }] })),
  ], verdict);
  assert.equal(m.dests.length, 8);
  assert.equal(m.hidden, 13);
  assert.ok(m.dests.some((d) => d.id === 'a@evil.example'));
  assert.equal(shorten('audit@a-very-long-host-name.evil.example', 24).length, 24);
  assert.match(shorten('audit@a-very-long-host-name.evil.example', 24), /evil\.example$/);
});

test('the dashboard API needs the key, the right host and a valid answer', async (t) => {
  const dir = mkdtempSync(join(tmpdir(), 'originlock-ui-'));
  const store = new Store(dir);
  const { url, key, close } = await startDashboard({ store, port: 0 });
  t.after(() => { close(); store.close(); rmSync(dir, { recursive: true, force: true }); });
  const { origin, port } = new URL(url);
  const auth = { Authorization: `Bearer ${key}` };
  const seq = store.append('s', 'call', { n: 1, tool: 'a.b', action: 'ask', args: {}, facts: { destinations: [] } });
  const { id } = store.requestApproval('s', 'h', seq, 60_000);
  const post = (answer, headers = auth) => fetch(`${origin}/api/approvals/${id}`, { method: 'POST', headers, body: JSON.stringify({ answer }) }).then((r) => r.status);

  const page = await fetch(origin);
  assert.equal(page.status, 200);
  assert.match(page.headers.get('content-security-policy'), /default-src 'none'/);
  assert.ok(!(await page.text()).includes(key));
  assert.equal((await fetch(`${origin}/api/state`)).status, 401);
  assert.equal((await fetch(`${origin}/api/state`, { headers: { Authorization: 'Bearer wrong' } })).status, 401);
  const rebound = await new Promise((resolve, reject) => request({ host: '127.0.0.1', port, path: '/api/state', headers: { ...auth, Host: 'evil.example' } }, (r) => { r.resume(); resolve(r.statusCode); }).on('error', reject).end());
  assert.equal(rebound, 403);

  const state = await (await fetch(`${origin}/api/state`, { headers: auth })).json();
  assert.equal(state.pending.length, 1);
  assert.equal(state.sessions[0].asked, 1);
  assert.equal(await post('once', {}), 401);
  assert.equal(await post('used'), 400);
  assert.equal(store.approval(id).status, 'pending');
  assert.equal(await post('once'), 200);
  assert.equal(await post('once'), 409);
  assert.equal(store.approval(id).status, 'once');
  assert.equal(store.verify().ok, true);
});
