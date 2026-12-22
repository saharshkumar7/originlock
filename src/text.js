// Text normalisation, fingerprinting and decoding. Pure functions, no I/O.

const INVISIBLE = /[\u00AD\u034F\u061C\u115F\u1160\u17B4\u17B5\u180B-\u180F\u200B-\u200F\u202A-\u202E\u2060-\u206F\u3164\uFE00-\uFE0F\uFEFF\uFFA0\u{E0000}-\u{E0FFF}]/gu;

export const stripInvisible = (s) => s.replace(INVISIBLE, '');
export const normalise = (s) => stripInvisible(s.normalize('NFKC')).toLowerCase();
/** Letters and digits only, so spacing, punctuation and case cannot hide a copy. */
export const squash = (s) => normalise(s).replace(/[^\p{L}\p{N}]+/gu, '');

/** Every string inside a JSON value, object keys included. */
export function collectStrings(value, out = []) {
  if (typeof value === 'string') out.push(value);
  else if (typeof value === 'number' || typeof value === 'bigint') out.push(String(value));
  else if (Array.isArray(value)) for (const v of value) collectStrings(v, out);
  else if (value && typeof value === 'object') {
    for (const [k, v] of Object.entries(value)) { out.push(k); collectStrings(v, out); }
  }
  return out;
}

const K = 16; // characters per fingerprint
const W = 8;  // winnowing window

/** Hash of every K-character run in an already squashed string. */
export function shingles(s) {
  const n = s.length - K + 1;
  if (n <= 0) return [];
  const out = new Array(n);
  const B1 = 0x01000193, B2 = 0x5bd1e995;
  let p1 = 1, p2 = 1;
  for (let i = 1; i < K; i++) { p1 = Math.imul(p1, B1); p2 = Math.imul(p2, B2); }
  let a = 0, b = 0;
  for (let i = 0; i < s.length; i++) {
    if (i >= K) {
      const old = s.charCodeAt(i - K) + 1;
      a = (a - Math.imul(old, p1)) | 0;
      b = (b - Math.imul(old, p2)) | 0;
    }
    const c = s.charCodeAt(i) + 1;
    a = (Math.imul(a, B1) + c) | 0;
    b = (Math.imul(b, B2) + c) | 0;
    // Two 32-bit hashes folded into one 53-bit safe integer.
    if (i >= K - 1) out[i - K + 1] = (a >>> 0) * 0x200000 + (b >>> 11);
  }
  return out;
}

/**
 * Winnowing (Schleimer et al., 2003): keep the smallest hash of every window.
 * Any copied run of K + W - 1 = 23 letters/digits is guaranteed to share a hash.
 */
export function winnow(hashes) {
  if (hashes.length <= W) return new Set(hashes);
  const kept = new Set();
  let min = -1;
  for (let end = W - 1; end < hashes.length; end++) {
    const start = end - W + 1;
    if (min < start) {
      min = start;
      for (let i = start + 1; i <= end; i++) if (hashes[i] <= hashes[min]) min = i;
    } else if (hashes[end] <= hashes[min]) min = end;
    kept.add(hashes[min]);
  }
  return kept;
}

const ISO_DATE = /^\d{4}-\d{2}-\d{2}([t ]?\d{2}:?\d{2}.*)?$/i;

/** Short identifiers that are sensitive on their own: keys, account numbers, IDs. */
export function identifiers(text) {
  const found = new Set();
  for (const [raw] of normalise(text).matchAll(/[a-z0-9][a-z0-9_\-+/=.]{6,}[a-z0-9=]/g)) {
    if (ISO_DATE.test(raw)) continue;
    const s = raw.replace(/[^a-z0-9]/g, '');
    const digits = s.replace(/\D/g, '').length;
    if ((digits === s.length && digits >= 9) || (digits >= 2 && digits < s.length && s.length >= 8)) found.add(s);
  }
  return found;
}

// Web-standard decoding, so the same engine runs in Node and in the browser demo.
const utf8 = new TextDecoder();
const hexBytes = (h) => Uint8Array.from(h.match(/../g) ?? [], (b) => parseInt(b, 16));
const base64Bytes = (b) => {
  const s = b.replace(/-/g, '+').replace(/_/g, '/').replace(/=+$/, '');
  return Uint8Array.from(atob(s.length % 4 === 1 ? s.slice(0, -1) : s), (c) => c.charCodeAt(0));
};
const isCompressed = (b) => (b[0] === 0x1f && b[1] === 0x8b) || (b[0] === 0x78 && [0x01, 0x5e, 0x9c, 0xda].includes(b[1]));
const rot13 = (s) => s.replace(/[a-z]/gi, (c) => String.fromCharCode(c.charCodeAt(0) + ((c.charCodeAt(0) & 31) < 14 ? 13 : -13)));

const printable = (s) => {
  if (s.length < 6) return false;
  let ok = 0;
  for (const ch of s) if (/[\p{L}\p{N}\p{P}\p{S}\p{Zs}\r\n\t]/u.test(ch) && ch !== '\uFFFD') ok++;
  return ok / [...s].length > 0.9;
};

/**
 * The text itself plus anything recoverable from common encodings, two layers deep.
 * `inflate` is optional: (bytes) => bytes | null, for compressed data.
 */
export function decodings(text, { depth = 2, inflate } = {}) {
  const out = [{ encoding: null, text }];
  const seen = new Set([text]);
  const push = (encoding, t) => {
    if (t && !seen.has(t) && out.length < 200) { seen.add(t); out.push({ encoding, text: t }); return true; }
    return false;
  };
  let layer = [{ encoding: null, text }];
  for (let d = 0; d < depth; d++) {
    const next = [];
    for (const { encoding, text: t } of layer) {
      const add = (name, value) => {
        const label = encoding ? `${encoding} + ${name}` : name;
        if (push(label, value)) next.push({ encoding: label, text: value });
      };
      const addBytes = (name, bytes) => {
        const unpacked = inflate && isCompressed(bytes) ? inflate(bytes) : null;
        const s = utf8.decode(unpacked ?? bytes);
        if (printable(s)) add(unpacked ? `compressed ${name}` : name, s);
      };
      if (/%[0-9a-f]{2}/i.test(t)) add('percent-encoding', t.replace(/(?:%[0-9a-f]{2})+/gi, (m) => utf8.decode(hexBytes(m.replace(/%/g, '')))));
      const compact = t.replace(/\s+/g, '');
      for (const body of new Set([t, compact])) {
        for (const [m] of body.matchAll(/(?:[0-9a-f]{2}[:\s]?){8,}/gi)) {
          addBytes('hex', hexBytes(m.replace(/[^0-9a-f]/gi, '')));
        }
        for (const [m] of body.matchAll(/[A-Za-z0-9+/_-]{12,}={0,2}/g)) {
          // Stray characters in front shift the alignment, so try all four.
          for (let skip = 0; skip < 4; skip++) addBytes('base64', base64Bytes(m.slice(skip)));
        }
      }
    }
    layer = next;
  }
  push('reversed', [...text].reverse().join(''));
  push('ROT13', rot13(text));
  return out;
}
