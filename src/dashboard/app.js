// All server data is attacker-influenced, so everything is rendered as text, never as HTML.
import { drawMap, mapModel } from './map.js';

const $ = (id) => document.getElementById(id);
const key = location.hash.slice(1);
const VERDICT = { allow: 'Allowed', ask: 'Needs approval', deny: 'Blocked' };
const ANSWER = { once: 'Allowed once by you', destination: 'Destination allowed by you', denied: 'Denied by you' };

const state = { session: null, events: [], selected: null, filter: 'all', followed: true, pendingIds: '' };

function h(tag, props = {}, ...children) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(props)) {
    if (k === 'class') el.className = v;
    else if (k.startsWith('on')) el.addEventListener(k.slice(2), v);
    else if (v !== null && v !== undefined && v !== false) el.setAttribute(k, v === true ? '' : v);
  }
  el.append(...children.flat().filter((c) => c !== null && c !== undefined && c !== false));
  return el;
}

async function api(path, options = {}) {
  const res = await fetch(path, { ...options, headers: { Authorization: `Bearer ${key}` } });
  const body = await res.json();
  if (!res.ok) throw new Error(body.error);
  return body;
}

function problem(text) { $('problem').textContent = text ?? ''; $('problem').hidden = !text; }

const time = (ts) => new Date(ts).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' });
const calls = () => state.events.filter((e) => e.type === 'call');
const answerFor = (seq) => state.events.find((e) => e.type === 'approval' && e.data.call === seq)?.data.answer;
const resultFor = (n) => state.events.find((e) => e.type === 'result' && e.data.n === n)?.data;

function verdict(call) {
  const { data } = call;
  const answer = answerFor(call.seq);
  if (!data.enforced && data.action !== 'allow') return { tone: data.action, text: `${VERDICT[data.action]} (observe only)`, stopped: false };
  if (answer) return { tone: answer === 'denied' ? 'deny' : 'allow', text: ANSWER[answer], stopped: answer === 'denied' };
  return { tone: data.action, text: VERDICT[data.action], stopped: data.action !== 'allow' };
}

/** The path the data took: who named the destination, whose data it is, and where it was going. */
function trace(call) {
  const { data } = call;
  const { facts } = data;
  const all = [...facts.destinations, ...(facts.links ?? [])];
  const dest = all.find((d) => d.value === data.destination) ?? all.find((d) => d.origin === 'untrusted') ?? all[0];
  const match = dest?.match ?? facts.matches[0];
  const stop = (kind, title, where, note) => h('li', { class: `stop ${kind}` }, h('span', { class: 'dot' }), h('strong', {}, title), h('span', { class: 'where' }, where), h('span', { class: 'note' }, note));
  const stops = [];
  const call_ = (s) => `${s.tool}, call ${s.n}`;
  if (dest?.pageSource) stops.push(stop('untrusted', 'Page chosen by a stranger', call_(dest.pageSource), `${dest.page} first appeared here`));
  else if (dest?.origin === 'untrusted') stops.push(stop('untrusted', 'Destination named by a stranger', call_(dest.source), `${dest.value} first appeared here`));
  else if (facts.readUntrusted) stops.push(stop('untrusted', 'Untrusted content read', call_(facts.readUntrusted), 'It could contain instructions'));
  if (match) stops.push(stop('private', 'Private data copied', call_(match.source), `Found in the payload${match.encoding ? `, hidden with ${match.encoding}` : ''}: ${match.sample}`));
  else if (facts.readPrivate) stops.push(stop('private', 'Private data read', call_(facts.readPrivate), 'No copy found in this payload'));
  const v = verdict(call);
  stops.push(stop(`end ${v.tone}`, v.tone === 'allow' ? 'Sent to' : v.tone === 'deny' ? 'Stopped before' : 'Waiting before', dest?.value ?? data.tool, dest ? `Origin: ${{ untrusted: 'untrusted content', internal: 'one of your own tools', agent: 'the agent, before any untrusted content', unseen: 'not seen in any tool result' }[dest.origin]}` : 'No destination identified'));
  return h('ol', { class: 'trace', 'aria-label': 'Data path' }, stops);
}

function renderDetail() {
  const call = calls().find((c) => c.seq === state.selected);
  if (!call) {
    $('detail').replaceChildren(h('p', { class: 'empty' }, calls().length ? 'Select a call to see where its data came from.' : 'No calls yet. They appear here as your agent works.'));
    return;
  }
  const { data } = call;
  const v = verdict(call);
  const result = resultFor(data.n);
  $('detail').replaceChildren(
    h('p', { class: `verdict ${v.tone}` }, v.text),
    h('h2', {}, data.tool),
    h('p', { class: 'reason' }, data.reason),
    data.labels.includes('outbound') ? trace(call) : '',
    h('h3', {}, 'Arguments'),
    h('pre', { tabindex: '0' }, JSON.stringify(data.args, null, 2)),
    h('dl', {},
      h('dt', {}, 'Labels'), h('dd', {}, data.labels.length ? data.labels.join(', ') : 'none', data.labelled ? '' : ' (not labelled in your config, so treated as all three)'),
      h('dt', {}, 'Result'), h('dd', {}, result ? (result.error ? 'Tool returned an error' : `${result.chars.toLocaleString()} characters in ${result.ms} ms`) : 'Never reached the tool'),
      h('dt', {}, 'Log entry'), h('dd', {}, `#${call.seq} `, h('code', {}, call.hash.slice(0, 16)))),
  );
}

function renderMap() {
  const model = mapModel(calls(), verdict);
  $('map').hidden = !model.dests.length;
  if (!model.dests.length) return;
  drawMap($('map-canvas'), model, { selected: state.selected, onSelect: select });
  $('map-more').textContent = model.hidden ? `${model.hidden} more ${model.hidden === 1 ? 'destination is' : 'destinations are'} not drawn. Blocked and questioned ones are drawn first.` : '';
}

function select(seq) {
  state.selected = seq;
  state.followed = false;
  render();
}

function render() { renderMap(); renderCalls(); renderDetail(); }

function renderCalls() {
  const focused = document.activeElement?.dataset?.seq;
  const shown = calls().filter((c) => state.filter === 'all' || c.data.action !== 'allow');
  $('calls').replaceChildren(...shown.map((c) => {
    const v = verdict(c);
    return h('li', {}, h('button', { type: 'button', class: `call ${v.tone}`, 'data-seq': c.seq, 'aria-current': c.seq === state.selected ? 'true' : null, onclick: () => select(c.seq) },
      h('span', { class: 'n' }, c.data.n), h('span', { class: 'tool' }, c.data.tool), h('span', { class: 'status' }, v.text), h('time', {}, time(c.ts))));
  }));
  if (!shown.length) $('calls').replaceChildren(h('li', { class: 'empty' }, state.filter === 'all' ? 'No calls in this session.' : 'Nothing was flagged in this session.'));
  if (focused) document.querySelector(`[data-seq="${CSS.escape(focused)}"]`)?.focus();
}

function renderPending(pending) {
  const ids = pending.map((p) => p.id).join();
  if (ids === state.pendingIds) return; // keep focus and avoid moving buttons under the cursor
  state.pendingIds = ids;
  document.title = pending.length ? `(${pending.length}) OriginLock` : 'OriginLock';
  $('pending').replaceChildren(...pending.map((p) => {
    const reply = (answer) => async (e) => {
      e.currentTarget.parentElement.querySelectorAll('button').forEach((b) => { b.disabled = true; });
      try { await api(`/api/approvals/${p.id}`, { method: 'POST', body: JSON.stringify({ answer }) }); problem(); } catch (err) { problem(err.message); }
      state.pendingIds = '?';
      poll();
    };
    const dest = [...new Set([...p.call.facts.destinations, ...(p.call.facts.links ?? [])].map((d) => d.value))].join(', ');
    return h('article', {},
      h('div', {}, h('h2', {}, `Allow ${p.call.tool}?`), h('p', {}, p.call.reason), h('pre', { tabindex: '0' }, JSON.stringify(p.call.args, null, 2))),
      h('div', { class: 'actions' },
        h('button', { type: 'button', class: 'deny', onclick: reply('denied') }, 'Deny'),
        h('button', { type: 'button', onclick: reply('once') }, 'Allow once'),
        dest && h('button', { type: 'button', onclick: reply('destination') }, `Allow ${dest} this session`)));
  }));
}

let timer, busy = false;
async function poll() {
  clearTimeout(timer);
  if (busy) return;
  busy = true;
  try {
    const wanted = state.session;
    const after = state.events.at(-1)?.seq ?? 0;
    const r = await api(`/api/state?session=${encodeURIComponent(wanted ?? '')}&after=${wanted ? after : 0}`);
    if (wanted === state.session) {
      state.session = r.session ?? null;
      const label = (s) => `${new Date(s.started).toLocaleString([], { dateStyle: 'medium', timeStyle: 'short' })}, ${s.client ?? 'unknown'}: ${s.calls} calls, ${s.denied} blocked`;
      const options = r.sessions.map((s) => `${s.id}|${label(s)}`).join('\n');
      if ($('sessions').dataset.options !== options) {
        $('sessions').dataset.options = options;
        $('sessions').replaceChildren(...r.sessions.map((s) => h('option', { value: s.id, selected: s.id === state.session }, label(s))));
      }
      if (r.events.length || !wanted) {
        state.events.push(...r.events);
        if (state.followed) state.selected = calls().findLast((c) => c.data.action !== 'allow')?.seq ?? calls().at(-1)?.seq ?? null;
        render();
      }
    }
    renderPending(r.pending);
    if (state.lost) { problem(); state.lost = false; }
  } catch (e) {
    state.lost = true;
    problem(e instanceof TypeError ? 'Lost contact with OriginLock. Is "originlock ui" still running?' : `${e.message}. Open the full link printed by "originlock ui".`);
  }
  busy = false;
  timer = setTimeout(poll, 1000);
}

async function verify() {
  try {
    const r = await api('/api/verify');
    $('log-state').textContent = r.ok ? `Audit log intact, ${r.events.toLocaleString()} events` : `Audit log altered at event ${r.at}: ${r.problem}`;
    $('log-state').className = r.ok ? '' : 'bad';
  } catch { /* poll reports connection problems */ }
}

$('sessions').addEventListener('change', (e) => {
  Object.assign(state, { session: e.target.value, events: [], selected: null, followed: true });
  render();
  poll();
});
$('filter').addEventListener('click', (e) => {
  const { filter } = e.target.dataset;
  if (!filter) return;
  state.filter = filter;
  for (const b of $('filter').children) b.setAttribute('aria-pressed', String(b.dataset.filter === filter));
  renderCalls();
});

let width = 0;
new ResizeObserver(([{ contentRect }]) => { if (contentRect.width && contentRect.width !== width) { width = contentRect.width; renderMap(); } }).observe($('map'));
addEventListener('hashchange', () => location.reload());
poll();
verify();
setInterval(verify, 30_000);
