import test from 'node:test';
import assert from 'node:assert/strict';
import { request } from 'node:http';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { Store } from '../src/store.js';
import { startDashboard } from '../src/dashboard/server.js';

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
