// The session map: which tool each piece of data came from, and where each call tried to send it.
const LIMIT = 8;
const AGENT = 'agent';
const NS = 'http://www.w3.org/2000/svg';
const RANK = { deny: 0, ask: 1, allow: 2 };

/**
 * Boil a session's calls down to sources, destinations and the lines between them. Pure.
 * `verdict(call)` gives { tone, text, stopped }.
 */
export function mapModel(calls, verdict) {
  const sources = new Map(), dests = new Map(), flows = new Map(), named = new Map();
  const source = (id, props) => { if (!sources.has(id)) sources.set(id, { id, title: id, labels: [], calls: 0, ...props }); return sources.get(id); };
  for (const call of calls) {
    const { tool, labels, facts, n } = call.data;
    const reads = labels.filter((l) => l !== 'outbound');
    if (reads.length) { const s = source(tool, { labels: reads }); s.calls++; s.seq = call.seq; }
    if (!labels.includes('outbound')) continue;
    const v = verdict(call);
    const targets = [
      ...facts.destinations.map((d) => ({ d, matches: facts.matches ?? [] })),
      ...(facts.links ?? []).map((d) => ({ d, matches: [d.match] })),
    ];
    for (const { d, matches } of targets) {
      const old = dests.get(d.value);
      const by = d.pageSource ?? (d.origin === 'untrusted' ? d.source : null);
      dests.set(d.value, { id: d.value, title: d.value, by: by ?? old?.by ?? null, tone: v.tone, text: v.text, seq: call.seq, calls: (old?.calls ?? 0) + 1, worst: Math.min(old?.worst ?? 9, RANK[v.tone]) });
      if (by) named.set(`${by.tool}>${d.value}`, { from: by.tool, to: d.value, call: by.n, seqs: [...(named.get(`${by.tool}>${d.value}`)?.seqs ?? []), call.seq] });
      const tools = [...new Set(matches.map((m) => m.source.tool))];
      if (!tools.length) source(AGENT, { title: 'No private data found', labels: [AGENT] });
      for (const from of tools.length ? tools : [AGENT]) {
        const key = `${from}>${d.value}>${v.tone}>${v.stopped}`;
        const encoding = matches.find((m) => m.source.tool === from)?.encoding;
        const flow = flows.get(key) ?? { key, from, to: d.value, tone: v.tone, stopped: v.stopped, seqs: [] };
        flow.seqs.push(call.seq);
        flow.title = `${from === AGENT ? 'No private data found' : `Private data from ${from}`}${encoding ? `, hidden with ${encoding}` : ''}, to ${d.value}. ${v.text}, call ${n}.`;
        flows.set(key, flow);
      }
    }
  }
  // Long sessions: keep what was stopped or questioned, then the most recent.
  const ranked = [...dests.values()].sort((a, b) => a.worst - b.worst || b.seq - a.seq);
  const shown = new Set(ranked.slice(0, LIMIT).map((d) => d.id));
  const right = [...dests.values()].filter((d) => shown.has(d.id));
  const lines = [...flows.values()].filter((f) => shown.has(f.to));
  const names = [...named.values()].filter((f) => shown.has(f.to));
  const order = (s) => (s.labels.includes('untrusted') ? 0 : s.labels.includes('private') ? 1 : 2);
  const linked = new Set([...lines, ...names].map((f) => f.from));
  const left = [...sources.values()].filter((s) => s.id !== AGENT || linked.has(AGENT)).sort((a, b) => linked.has(b.id) - linked.has(a.id)).slice(0, LIMIT).sort((a, b) => order(a) - order(b));
  const kept = new Set(left.map((s) => s.id));
  return { sources: left, dests: right, flows: lines.filter((f) => kept.has(f.from)), named: names.filter((f) => kept.has(f.from)), hidden: dests.size - right.length };
}

function s(tag, props = {}, ...children) {
  const el = document.createElementNS(NS, tag);
  for (const [k, v] of Object.entries(props)) {
    if (k.startsWith('on')) el.addEventListener(k.slice(2), v);
    else if (v !== null && v !== undefined && v !== false) el.setAttribute(k, v);
  }
  el.append(...children.filter((c) => c !== null && c !== undefined));
  return el;
}

/** Keeps both ends, because the end of an address says who owns it. */
export function shorten(text, max) {
  if (text.length <= max) return text;
  const tail = Math.floor((max - 1) * 0.6);
  return `${text.slice(0, max - 1 - tail)}…${text.slice(-tail)}`;
}

const drawn = new Set();

export function drawMap(box, model, { selected, onSelect }) {
  const width = Math.max(300, box.clientWidth);
  const narrow = width < 640;
  const ROW = 50, TOP = 40;
  const rows = Math.max(model.sources.length, model.dests.length);
  const height = TOP + rows * ROW + 6;
  const x1 = Math.round(width * (narrow ? 0.41 : 0.3)), x2 = Math.round(width * (narrow ? 0.6 : 0.66)), gate = Math.round((x1 + x2) / 2 + (x2 - x1) * 0.12);
  const place = (list) => new Map(list.map((n, i) => [n.id, TOP + ROW * (i + 0.5) + ((rows - list.length) * ROW) / 2]));
  const ly = place(model.sources), ry = place(model.dests);
  const chars = (px) => Math.max(8, Math.floor(px / 7.4));
  const touches = (f) => f.seqs.includes(selected);
  const focus = [...model.flows, ...model.named].some(touches);
  const state = (f) => (focus ? (touches(f) ? ' on' : ' off') : '');
  const curve = (xa, ya, xb, yb) => `M${xa} ${ya}C${(xa + xb) / 2} ${ya} ${(xa + xb) / 2} ${yb} ${xb} ${yb}`;
  const pick = (seq) => ({
    onclick: () => onSelect(seq),
    onkeydown: (e) => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); onSelect(seq); } },
  });

  const lines = [];
  for (const f of model.named) lines.push(s('path', { class: `named${state(f)}`, d: curve(x1 + 8, ly.get(f.from) - 5, x2 - 8, ry.get(f.to) - 6) }, s('title', {}, `${f.from} (call ${f.call}) named ${f.to}`)));
  // Lines to one destination cross the gate at separate points, so several can be told apart.
  const lanes = [...model.flows].sort((a, b) => (ry.get(a.to) - ry.get(b.to)) || (ly.get(a.from) - ly.get(b.from)));
  for (const f of lanes) {
    const mates = lanes.filter((x) => x.to === f.to);
    const ya = ly.get(f.from) + 4, yb = ry.get(f.to) + 5;
    const mid = yb + (mates.indexOf(f) - (mates.length - 1) / 2) * 12;
    const into = curve(x1 + 8, ya, gate - (f.stopped ? 7 : 0), mid);
    const d = f.stopped ? into : `${into}${curve(gate, mid, x2 - 9, yb).replace('M', 'L')}`;
    const fresh = !drawn.has(f.key);
    drawn.add(f.key);
    lines.push(s('g', { class: `flow ${f.tone}${f.stopped ? ' stopped' : ''}${state(f)}${fresh ? ' fresh' : ''}`, onclick: () => onSelect(f.seqs.at(-1)) },
      s('title', {}, f.title),
      s('path', { class: 'hit', d }),
      s('path', { class: 'line', d, pathLength: 1 }),
      f.stopped && f.tone === 'deny' ? s('path', { class: 'mark', d: `M${gate - 6} ${mid - 6}l12 12m0-12l-12 12` }) : null,
      f.stopped && f.tone === 'ask' ? s('circle', { class: 'mark', cx: gate, cy: mid, r: 6 }) : null,
      f.stopped ? null : s('path', { class: 'mark', d: `M${x2 - 15} ${yb - 5}l6 5l-6 5` })));
  }

  const sources = model.sources.map((n) => {
    const y = ly.get(n.id);
    const note = n.id === AGENT ? narrow ? 'agent text' : 'text the agent wrote' : `${n.labels.join(', ')}${narrow ? '' : `, ${n.calls} ${n.calls === 1 ? 'call' : 'calls'}`}`;
    return s('g', { class: `node ${n.labels[0]}`, ...(n.seq ? { ...pick(n.seq), tabindex: 0, role: 'button', 'data-node': `l:${n.id}`, 'aria-label': `${n.title}, ${note}` } : {}) },
      s('title', {}, n.title), s('rect', { class: 'hit', x: 0, y: y - 21, width: x1 + 6, height: 42, rx: 6 }),
      s('text', { class: n.id === AGENT ? 'name plain' : 'name', x: x1 - 12, y: y - 2, 'text-anchor': 'end' }, shorten(narrow && n.id === AGENT ? 'No private data' : n.title, chars(x1 - 16))),
      s('text', { class: 'note', x: x1 - 12, y: y + 15, 'text-anchor': 'end' }, shorten(note, chars(x1 - 8))),
      n.labels.length > 1 ? s('circle', { class: `dot ${n.labels[1]}`, cx: x1, cy: y + 5, r: 5 }) : null,
      s('circle', { class: `dot ${n.labels[0]}`, cx: x1, cy: y - (n.labels.length > 1 ? 5 : 0), r: 5 }));
  });
  const dests = model.dests.map((n) => {
    const y = ry.get(n.id);
    return s('g', { class: `node dest ${n.tone}`, ...pick(n.seq), tabindex: 0, role: 'button', 'data-node': `r:${n.id}`, 'aria-label': `${n.title}. ${n.text}.${n.by ? ` Named by ${n.by.tool}.` : ''}` },
      s('title', {}, n.title), s('rect', { class: 'hit', x: x2 - 4, y: y - 21, width: width - x2 + 4, height: 42, rx: 6 }),
      s('text', { class: 'name', x: x2 + 8, y: y - 2 }, shorten(n.title, chars(width - x2 - 14))),
      s('text', { class: 'note', x: x2 + 8, y: y + 15 }, shorten(n.text, chars(width - x2 - 4))));
  });

  const focused = document.activeElement?.dataset?.node;
  const blocked = model.dests.filter((d) => d.tone === 'deny').length;
  box.replaceChildren(s('svg', { width, height, viewBox: `0 0 ${width} ${height}`, role: 'group', 'aria-label': `Data paths from ${model.sources.length} sources to ${model.dests.length} destinations, ${blocked} blocked` },
    s('text', { class: 'head', x: x1 + 5, y: 14, 'text-anchor': 'end' }, narrow ? 'From' : 'Where data came from'),
    narrow ? null : s('text', { class: 'head', x: gate, y: 14, 'text-anchor': 'middle' }, 'OriginLock'),
    s('text', { class: 'head', x: x2 + 8, y: 14 }, narrow ? 'To' : 'Where it was going'),
    s('path', { class: 'gate', d: `M${gate} 24V${height}` }),
    ...lines, ...sources, ...dests));
  if (focused) box.querySelector(`[data-node="${CSS.escape(focused)}"]`)?.focus();
}
