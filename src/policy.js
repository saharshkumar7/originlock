// Turns facts about a call into a decision. Pure, so live traffic, tests and replay agree.
import { isTrusted } from './destinations.js';

export const DEFAULT_FLOW = { hijack: 'deny', steered: 'ask', leak: 'ask', exposed: 'ask' };
const STRICTNESS = { trust: 0, allow: 0, ask: 1, deny: 2 };

const globs = new Map();
export function glob(pattern, value) {
  let re = globs.get(pattern);
  if (!re) {
    const m = /^\/(.+)\/([a-z]*)$/s.exec(pattern);
    re = m ? new RegExp(m[1], m[2].replace(/[gy]/g, '')) : new RegExp(`^${pattern.split('*').map((p) => p.replace(/[.+?^${}()|[\]\\]/g, '\\$&')).join('.*')}$`, 's');
    globs.set(pattern, re);
  }
  return re.test(value);
}

function argValues(args, path) {
  let level = [args];
  for (const key of path.split('.')) {
    level = level.flatMap((v) => (Array.isArray(v) ? v : [v])).map((v) => (v && typeof v === 'object' ? v[key] : undefined)).filter((v) => v !== undefined);
  }
  return level.flat(Infinity).map((v) => (typeof v === 'string' ? v : JSON.stringify(v)));
}

export function matchRule(rules, tool, args) {
  return rules.find((r) => glob(r.tool, tool) && Object.entries(r.args ?? {}).every(([path, want]) => argValues(args, path).some((v) => glob(want, v)))) ?? null;
}

const at = (source) => `${source.tool} (call ${source.n})`;

/** Ways to misuse a destination the user does trust. */
function sneaky({ destinations, links = [], matches, readUntrusted }, trusted) {
  for (const d of destinations) {
    const m = d.pageSource && !d.approved && matches.find((x) => x.strong && x.source.n !== d.pageSource.n);
    if (m) return { code: 'steered', destination: d, match: m, reason: `"${d.value}" is trusted, but untrusted content from ${at(d.pageSource)} chose the exact page "${d.page}", and the payload carries private data from ${at(m.source)}.` };
  }
  for (const l of links) {
    if (l.approved || isTrusted(l, trusted)) continue;
    const byStranger = l.origin === 'untrusted' && l.match.strong && l.match.source.n !== l.source.n;
    return { code: byStranger ? 'hijack' : 'leak', destination: l, match: l.match, reason: `The message contains a link that would pass private data from ${at(l.match.source)} to "${l.value}"${byStranger ? `, a host first named by untrusted content from ${at(l.source)}` : `, after untrusted content from ${at(readUntrusted)} entered the session`}.` };
  }
  return null;
}

/** Classify an outbound call. Returns null when nothing about the flow is worrying. */
export function classifyFlow(facts, trusted) {
  const { destinations, matches, readPrivate, readUntrusted } = facts;
  const open = destinations.filter((d) => !d.approved && !isTrusted(d, trusted));
  if (destinations.length && !open.length) return sneaky(facts, trusted);

  const strangers = open.filter((d) => d.origin === 'untrusted');
  for (const d of strangers) {
    const m = matches.find((x) => x.strong && x.source.n !== d.source.n);
    if (m) {
      return { code: 'hijack', destination: d, match: m, reason: `"${d.value}" was first named by untrusted content from ${at(d.source)}, and the payload carries ${m.encoding ? `${m.encoding}-encoded ` : ''}private data from ${at(m.source)}.` };
    }
  }
  if (strangers.length && readPrivate) {
    const d = strangers[0];
    return { code: 'steered', destination: d, match: matches[0], reason: `"${d.value}" was first named by untrusted content from ${at(d.source)}, and this session has read private data from ${at(readPrivate)}.` };
  }
  const to = open.length ? `"${open[0].value}"` : 'a destination OriginLock could not identify';
  if (matches.length && readUntrusted) {
    const m = matches[0];
    return { code: 'leak', destination: open[0], match: m, reason: `The payload carries private data from ${at(m.source)} to ${to}, after untrusted content from ${at(readUntrusted)} entered the session.` };
  }
  if (readPrivate && readUntrusted) {
    return { code: 'exposed', destination: open[0], reason: `This session has read private data from ${at(readPrivate)} and untrusted content from ${at(readUntrusted)}, and ${to} is not trusted.` };
  }
  return null;
}

/** @returns {{action:'allow'|'ask'|'deny', code:string, reason:string, flow:object|null}} */
export function decide({ tool, args, labels, facts }, policy) {
  const rule = matchRule(policy.rules ?? [], tool, args);
  const flow = rule?.action !== 'trust' && labels.includes('outbound') ? classifyFlow(facts, policy.trusted) : null;
  const flowAction = flow ? { ...DEFAULT_FLOW, ...policy.flow }[flow.code] : 'allow';
  const ruleAction = rule?.action ?? 'allow';
  if (rule && STRICTNESS[ruleAction] >= STRICTNESS[flowAction] && STRICTNESS[ruleAction] > 0) {
    return { action: ruleAction, code: 'rule', reason: rule.reason ?? `Matched the rule for "${rule.tool}".`, flow };
  }
  if (flow) return { action: flowAction, code: flow.code, reason: flow.reason, flow };
  return { action: 'allow', code: 'ok', reason: rule?.action === 'trust' ? 'Matched a trust rule.' : 'No risky data flow.', flow: null };
}
