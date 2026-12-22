// Works out where an outbound tool call is sending things.
import { normalise, stripInvisible } from './text.js';

const EMAIL = /[a-z0-9._%+'-]+@[a-z0-9-]+(?:\.[a-z0-9-]+)+/gi;
const URL_RE = /\b(?:https?|wss?|ftp|sftp|ssh|git|s3|gs):\/\/[^\s"'<>`]+/gi;
const DOMAIN = /\b(?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+[a-z][a-z0-9-]{1,62}\b/gi;

const DEST_KEY = /^(to|cc|bcc|recipients?|attendees?|invitees?|emails?|email_?address(es)?|address(es)?|urls?|uri|href|link|endpoint|webhook(_?url)?|callback(_?url)?|hosts?|hostname|domain|remote|channel|channel_?id|chat_?id|phone(_?number)?|destination|target|share_?with|user_?ids?)$/i;
const CODE_KEY = /^(command|cmd|script|code|shell|args|argv|program|expression|query|sql)$/i;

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
    const path = decodeURIComponent(u.pathname).toLowerCase().replace(/\/+$/, '');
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
    const mails = piece.match(EMAIL);
    if (mails) { out.push(...mails.map(email)); if ((piece.match(/@/g) || []).length > mails.length) out.push(name(piece)); continue; }
    const bare = /^[^\s/@\\]+\.[^\s/@\\]+(?:[:/?#].*)?$/.test(piece) && hostOf(`https://${piece}`);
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
      for (const [m] of trimmed.matchAll(EMAIL)) add([email(m)]);
    } else if (/^[a-z][a-z0-9+.-]*:\/\/\S+$/i.test(trimmed)) add(parseUrl(trimmed));
    else if (trimmed.match(EMAIL)?.[0] === trimmed) add([email(trimmed)]);
  };
  walk(args ?? {}, '');
  return [...found.values()];
}

/** Every address or host mentioned in a tool result. */
export function mentionedDestinations(text) {
  const t = normalise(text).replace(/\[\.\]|\(\.\)|\s+dot\s+/g, '.').replace(/\[at\]|\(at\)/g, '@');
  const out = new Map();
  const mails = t.match(EMAIL) || [];
  for (const m of mails) out.set(`email:${m}`, email(m));
  for (const [m] of t.matchAll(URL_RE)) { const h = hostOf(m); if (h) out.set(`host:${h}`, host(h)); }
  // A mailbox at gmail.com says nothing about gmail.com itself, so remove addresses first.
  for (const [m] of t.replace(EMAIL, ' ').matchAll(DOMAIN)) { const h = hostOf(`https://${m}`); if (h) out.set(`host:${h}`, host(h)); }
  return [...out.values()];
}

/** Pages, as "host/path", that a tool result points to. */
export function mentionedPages(text) {
  const t = normalise(text).replace(/\[\.\]|\(\.\)/g, '.');
  const out = new Set();
  for (const [m] of t.matchAll(URL_RE)) out.add(pageOf(m.replace(/[.,;:!?)\]}]+$/, '')));
  for (const [m] of t.matchAll(/\b(?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+[a-z][a-z0-9-]{1,62}\/[^\s"'<>`]+/gi)) out.add(pageOf(`https://${m.replace(/[.,;:!?)\]}]+$/, '')}`));
  out.delete(null);
  return [...out];
}

/** URLs inside a message, such as a Markdown image. Whoever opens the message contacts that host. */
export function embeddedUrls(text) {
  return [...text.matchAll(URL_RE)].slice(0, 50).map(([m]) => m.replace(/[)\]}]+$/, '')).flatMap((url) => { const h = hostOf(url); return h ? [{ kind: 'host', value: h, url }] : []; });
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
