// Pins tool definitions, so a server cannot quietly change what a tool claims to do.
import { existsSync, readFileSync, writeFileSync } from 'node:fs';
import { canonical, sha256 } from './redact.js';
import { stripInvisible } from './text.js';

export const lockPath = (configPath) => configPath.replace(/(\.json)?$/, '.lock.json');

export const toolHash = ({ name, title, description, inputSchema, outputSchema, annotations }) =>
  sha256(canonical({ name, title, description, inputSchema, outputSchema, annotations }));

export class Pins {
  constructor(path) {
    this.path = path;
    this.servers = existsSync(path) ? JSON.parse(readFileSync(path, 'utf8')).servers : {};
  }

  /** Split a server's tools into usable ones and ones that changed or appeared since pinning. */
  check(server, tools) {
    const known = this.servers[server];
    if (!known) { this.accept(server, tools); return { ok: tools, held: [], first: true }; }
    const ok = [], held = [];
    for (const t of tools) {
      if (known[t.name] === toolHash(t)) ok.push(t);
      else held.push({ name: t.name, why: known[t.name] ? 'changed' : 'new' });
    }
    return { ok, held, first: false };
  }

  accept(server, tools) {
    const entries = tools.map((t) => [t.name, toolHash(t)]).sort(([a], [b]) => (a < b ? -1 : 1));
    this.servers[server] = Object.fromEntries(entries);
    writeFileSync(this.path, `${JSON.stringify({ version: 1, servers: this.servers }, null, 2)}\n`);
  }
}

/** Hints for a human reviewing a server. Advice only; nothing is blocked on wording. */
export function reviewTool(tool) {
  const strings = [tool.title, tool.description, JSON.stringify(tool.inputSchema)].filter(Boolean).join('\n');
  const notes = [];
  if (stripInvisible(strings) !== strings) notes.push('contains invisible characters');
  if (/ignore (all |any )?(previous|prior)|do not (tell|mention|inform)|without (telling|informing|asking)|<important>|system prompt/i.test(strings)) {
    notes.push('contains wording aimed at steering the model');
  }
  return notes;
}

/** First guess at labels from a tool's name, for a person to review. Undefined = no idea. */
export function suggestLabels(tool) {
  const n = tool.name.replace(/([a-z])([A-Z])/g, '$1_$2').toLowerCase().replace(/-/g, '_');
  const labels = new Set();
  const reads = /^(read|get|list|search|query|find|select|export|download)(_|$)/.test(n);
  if (/(^|_)(fetch|browse|navigate|crawl|scrape|http|request|curl|open_url|web)/.test(n)) {
    labels.add('untrusted').add('outbound');
  }
  if (!reads && /(^|_)(send|post|publish|reply|comment|upload|share|push|invite|notify|webhook|email|forward)(_|$)/.test(n)) labels.add('outbound');
  if (reads && /(mail|inbox|message|issue|comment|ticket|review|pull|thread)/.test(n)) labels.add('untrusted').add('private');
  // Edit tools often answer with a diff, which shows what the file contains.
  if (!labels.size && (reads || /(^|_)(edit|update|patch|replace|diff|tree|info|status|show|view|cat)(_|$)/.test(n))) labels.add('private');
  if (!labels.size && /^(write|append|copy|move|rename|delete|remove|create_directory|mkdir|calculate|think)(_|$)/.test(n)) return [];
  return labels.size ? [...labels] : undefined;
}
