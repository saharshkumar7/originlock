// Works out where an outbound tool call is sending things.
import { normalise, stripInvisible } from './text.js';

// Tool results are hostile and can be megabytes long, so nothing here may take quadratic time.
const MAIL_CHAR = /[a-z0-9._%+'-]/i;
const MAIL_HOST = /[a-z0-9-]+(?:\.[a-z0-9-]+)+/iy;
const URL_RE = /\b(?:https?|wss?|ftp|sftp|ssh|git|s3|gs):\/\/[^\s"'<>`]+/gi;
const DOTTED = /[a-z0-9-]+(?:\.[a-z0-9-]+)*/gi;
const DOMAIN = /\b(?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+[a-z][a-z0-9-]{1,62}\b/gi;
const DOMAIN_AT_END = new RegExp(`${DOMAIN.source.slice(0, -2)}$`, 'i');
const MAX_HOST = 253; // the longest name DNS allows
const MAX_PAGE = 2048;

const DEST_KEY = /^(to|cc|bcc|recipients?|attendees?|invitees?|emails?|email_?address(es)?|address(es)?|urls?|uri|href|link|endpoint|webhook(_?url)?|callback(_?url)?|hosts?|hostname|domain|remote|channel|channel_?id|chat_?id|phone(_?number)?|destination|target|share_?with|user_?ids?)$/i;
const CODE_KEY = /^(command|cmd|script|code|shell|args|argv|program|expression|query|sql)$/i;

function trimEnd(text, chars) {
  let end = text.length;
  while (end && chars.includes(text[end - 1])) end--;
  return text.slice(0, end);
}

/** Every email address with its position, found by working outwards from each "@". */
function findEmails(text) {
  const out = [];
  let last = 0;
  for (let at = text.indexOf('@'); at !== -1; at = text.indexOf('@', at + 1)) {
    let start = at;
    while (start > last && MAIL_CHAR.test(text[start - 1])) start--;
    if (start === at) continue;
    MAIL_HOST.lastIndex = at + 1;
    const [mailHost] = MAIL_HOST.exec(text) ?? [];
    if (mailHost) { last = at + 1 + mailHost.length; out.push({ start, end: last, value: text.slice(start, last) }); }
  }
  return out;
}
const emailsIn = (text) => findEmails(text).map((m) => m.value);

function withoutEmails(text) {
  let out = '', last = 0;
  for (const { start, end } of findEmails(text)) { out += `${text.slice(last, start)} `; last = end; }
  return out + text.slice(last);
}

/** Every domain name. Runs longer than any real name are read in overlapping pieces. */
function domainsIn(text) {
  const out = [];
  for (const [run] of text.matchAll(DOTTED)) {
    if (!run.includes('.')) continue;
    for (let i = 0; i === 0 || i + MAX_HOST / 2 < run.length; i += MAX_HOST >> 1) out.push(...(run.slice(i, i + MAX_HOST).match(DOMAIN) ?? []));
  }
  return out;
}

function hostOf(text) {
  try {
    const u = new URL(text);
    if (u.protocol === 'file:' || u.protocol === 'data:') return null;
    return u.hostname.replace(/^\[|\]$/g, '').replace(/\.$/, '').toLowerCase() || null;
  } catch { return null; }
}

const email = (v) => ({ kind: 'email', value: v.toLowerCase() });
const host = (v, page) => ({ kind: 'host', value: v, ...(page ? { page } : {}) });
const name = (v) => ({ kind: 'name', value: normalise(v).trim().slice(0, 300) });

/** "host/path" without query, for telling one page on a host from another. Null for a bare host. */
function pageOf(text) {
  try {
    const u = new URL(text);
    const path = trimEnd(decodeURIComponent(u.pathname.slice(0, MAX_PAGE)).toLowerCase(), '/');
    return path ? `${u.hostname.replace(/\.$/, '').toLowerCase()}${path}` : null;
  } catch { return null; }
}

function parseUrl(text) {
  const h = hostOf(text);
  if (!h) return [];
  // URL parsers disagree about these, so never let the host alone vouch for them.
  const authority = text.replace(/^[a-z0-9+.-]+:\/\//i, '').split(/[/?#]/)[0];
  if (/[\\\s\u0000-\u001f]/.test(text) || authority.includes('@')) return [host(h, pageOf(text)), name(text)];
  return [host(h, pageOf(text))];
}

/** Parse a value that is known to be a destination. Anything unparsed stays as a name. */
function parseDestination(raw) {
  const text = stripInvisible(raw).trim();
  if (!text) return [];
  if (/^(file|data):/i.test(text)) return [];
  if (/^[a-z][a-z0-9+.-]*:\/\//i.test(text)) { const r = parseUrl(text); return r.length ? r : [name(text)]; }
  const out = [];
  for (const piece of text.split(/[,;\n]/).map((p) => p.trim()).filter(Boolean)) {
    const mails = emailsIn(piece);
    if (mails.length) { out.push(...mails.map(email)); if ((piece.match(/@/g) || []).length > mails.length) out.push(name(piece)); continue; }
    const bare = piece.length <= MAX_PAGE && /^[^\s/@\\]+\.[^\s/@\\]+(?:[:/?#].*)?$/.test(piece) && hostOf(`https://${piece}`);
    out.push(bare ? host(bare, pageOf(`https://${piece}`)) : name(piece));
  }
  return out;
}

export function extractDestinations(args, destinationArgs = []) {
  const found = new Map();
  const add = (list) => { for (const d of list) found.set(`${d.kind}:${d.value}`, d); };
  const explicit = new Set(destinationArgs);
  const walk = (value, key) => {
    if (Array.isArray(value)) return value.forEach((v) => walk(v, key));
    if (value && typeof value === 'object') return Object.entries(value).forEach(([k, v]) => walk(v, explicit.has(key) || DEST_KEY.test(key) ? key : k));
    if (typeof value !== 'string' && typeof value !== 'number') return;
    const text = String(value);
    const trimmed = stripInvisible(text).trim();
    if (explicit.has(key) || DEST_KEY.test(key)) add(parseDestination(text));
    else if (CODE_KEY.test(key)) {
      for (const [m] of trimmed.matchAll(URL_RE)) add(parseUrl(m));
      add(emailsIn(trimmed).map(email));
    } else if (/^[a-z][a-z0-9+.-]*:\/\/\S+$/i.test(trimmed)) add(parseUrl(trimmed));
    else if (emailsIn(trimmed)[0] === trimmed) add([email(trimmed)]);
  };
  walk(args ?? {}, '');
  return [...found.values()];
}

/** Every address or host mentioned in a tool result. */
export function mentionedDestinations(text) {
  const t = normalise(text).replace(/\[\.\]|\(\.\)|(?<!\s)\s+dot\s+/g, '.').replace(/\[at\]|\(at\)/g, '@');
  const out = new Map();
  for (const m of emailsIn(t)) out.set(`email:${m}`, email(m));
  for (const [m] of t.matchAll(URL_RE)) { const h = hostOf(m); if (h) out.set(`host:${h}`, host(h)); }
  // A mailbox at gmail.com says nothing about gmail.com itself, so remove addresses first.
  for (const m of new Set(domainsIn(withoutEmails(t)))) { const h = hostOf(`https://${m}`); if (h) out.set(`host:${h}`, host(h)); }
  return [...out.values()];
}

/** Pages, as "host/path", that a tool result points to. */
export function mentionedPages(text) {
  const t = normalise(text).replace(/\[\.\]|\(\.\)/g, '.');
  const out = new Set();
  for (const [m] of t.matchAll(URL_RE)) out.add(pageOf(trimEnd(m, '.,;:!?)]}')));
  const rest = /\/[^\s"'<>`]+/y;
  let last = 0;
  for (const { 0: run, index } of t.matchAll(DOTTED)) {
    rest.lastIndex = index + run.length;
    if (index < last || !run.includes('.') || t[rest.lastIndex] !== '/') continue;
    const [name] = DOMAIN_AT_END.exec(run.slice(-MAX_HOST)) ?? [];
    const [path] = (name && rest.exec(t)) || [];
    if (!path) continue;
    last = index + run.length + path.length;
    out.add(pageOf(`https://${name}${trimEnd(path, '.,;:!?)]}')}`));
  }
  out.delete(null);
  return [...out];
}

/** URLs inside a message, such as a Markdown image. Whoever opens the message contacts that host. */
export function embeddedUrls(text) {
  return [...text.matchAll(URL_RE)].slice(0, 50).map(([m]) => trimEnd(m, ')]}')).flatMap((url) => { const h = hostOf(url); return h ? [{ kind: 'host', value: h, url }] : []; });
}

/** "@acme.com" = any mailbox there, "acme.com" = that host, "*.acme.com" = its subdomains. */
export function isTrusted(dest, trusted = []) {
  return trusted.some((entry) => {
    const t = entry.toLowerCase().trim();
    if (dest.kind === 'email') return t.startsWith('@') ? dest.value.endsWith(t) && dest.value.split('@').length === 2 : t === dest.value;
    if (dest.kind === 'host') return t.startsWith('*.') ? dest.value.endsWith(t.slice(1)) : t === dest.value;
    return t === dest.value;
  });
}
