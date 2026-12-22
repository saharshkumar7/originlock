// Keeps credentials out of the audit log.
import { createHash } from 'node:crypto';

const SECRET = [
  /-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z ]*PRIVATE KEY-----|$)/g,
  /\b(?:AKIA|ASIA)[A-Z0-9]{16}\b/g,
  /\bgh[pousr]_[A-Za-z0-9]{30,}\b/g,
  /\bgithub_pat_[A-Za-z0-9_]{30,}\b/g,
  /\bsk-[A-Za-z0-9_-]{20,}/g,
  /\b[rs]k_live_[A-Za-z0-9]{16,}/g,
  /\bxox[abprs]-[A-Za-z0-9-]{10,}/g,
  /\bAIza[A-Za-z0-9_-]{30,}/g,
  /\bnpm_[A-Za-z0-9]{30,}\b/g,
  /\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}/g,
  /(?<=\bBearer\s)[A-Za-z0-9._~+/=-]{12,}/gi,
];
const SECRET_KEY = /^(.*[_-])?(password|passwd|secret|token|api_?key|access_?key|private_?key|authorization|cookie)$/i;
const MAX = 2000;

export function redactText(text) {
  // Only the start is kept, so only the start needs checking.
  let head = text.slice(0, MAX * 10);
  const unread = text.length - head.length;
  for (const re of SECRET) head = head.replace(re, '[redacted]');
  const hidden = Math.max(0, head.length - MAX) + unread;
  return hidden ? `${head.slice(0, MAX)}… [${hidden} more characters not shown]` : head;
}

export function redact(value, key = '') {
  if (typeof value === 'string') return SECRET_KEY.test(key) && value ? '[redacted]' : redactText(value);
  if (Array.isArray(value)) return value.map((v) => redact(v, key));
  if (value && typeof value === 'object') {
    return Object.fromEntries(Object.entries(value).map(([k, v]) => [redactText(k), redact(v, k)]));
  }
  return value;
}

/** JSON with sorted keys, so equal values always hash the same. */
export function canonical(value) {
  if (Array.isArray(value)) return `[${value.map((v) => canonical(v ?? null)).join(',')}]`;
  if (value && typeof value === 'object') {
    const keys = Object.keys(value).sort().filter((k) => value[k] !== undefined);
    return `{${keys.map((k) => `${JSON.stringify(k)}:${canonical(value[k])}`).join(',')}}`;
  }
  return JSON.stringify(value ?? null);
}

export const sha256 = (s) => createHash('sha256').update(s).digest('hex');
