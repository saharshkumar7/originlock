// Remembers where data came from during one agent session.
import { collectStrings, decodings, identifiers, normalise, shingles, squash, winnow } from './text.js';
import { extractDestinations, mentionedDestinations } from './destinations.js';

const MAX_INDEX_CHARS = 2_000_000;

export class Provenance {
  #origins = new Map();   // destination -> { origin, source }, first sighting wins
  #private = new Map();   // fingerprint -> source
  #privateIds = new Map();
  #public = new Set();    // fingerprints strangers already know
  #publicIds = new Set();
  #strangerText = [];
  #approved = new Set();
  readPrivate = null;
  readUntrusted = null;

  /** Record what a tool returned. `source` is { n, tool }. */
  observe({ source, labels, text, args }) {
    const isPrivate = labels.includes('private');
    const isUntrusted = labels.includes('untrusted');
    const body = text.length > MAX_INDEX_CHARS ? text.slice(0, MAX_INDEX_CHARS) : text;

    const origin = isUntrusted ? 'untrusted' : 'internal';
    const own = new Set(extractDestinations(args).map((d) => `${d.kind}:${d.value}`));
    for (const d of mentionedDestinations(body)) {
      const key = `${d.kind}:${d.value}`;
      if (!this.#origins.has(key) && !own.has(key)) this.#origins.set(key, { origin, source });
    }
    if (isUntrusted) { this.#strangerText.push({ text: normalise(body), source }); this.readUntrusted ??= source; }

    if (isPrivate) {
      this.readPrivate ??= source;
      const echoed = new Set(shingles(squash(collectStrings(args).join(' '))));
      for (const h of winnow(shingles(squash(body)))) if (!echoed.has(h) && !this.#private.has(h)) this.#private.set(h, source);
      for (const id of identifiers(body)) if (!this.#privateIds.has(id)) this.#privateIds.set(id, source);
    } else if (isUntrusted) {
      // If a stranger wrote it, sending it out again is not a leak.
      for (const h of shingles(squash(body))) this.#public.add(h);
      for (const id of identifiers(body)) this.#publicIds.add(id);
    }
  }

  /** Destinations named before any stranger's text arrived can only be the user's or the model's. */
  noteArgs(args, destinationArgs) {
    if (this.readUntrusted) return;
    for (const d of extractDestinations(args, destinationArgs)) {
      const key = `${d.kind}:${d.value}`;
      if (!this.#origins.has(key)) this.#origins.set(key, { origin: 'agent', source: null });
    }
  }

  approve(destinations) { for (const d of destinations) this.#approved.add(`${d.kind}:${d.value}`); }

  #originOf(d) {
    const exact = this.#origins.get(`${d.kind}:${d.value}`);
    if (exact) return exact;
    const domain = d.kind === 'host' ? d.value : d.kind === 'email' ? d.value.split('@')[1] : null;
    if (domain) {
      const parts = domain.split('.');
      for (let i = 0; i < parts.length - 1; i++) {
        const suffix = parts.slice(i).join('.');
        const hit = this.#origins.get(`host:${suffix}`) ?? this.#origins.get(`host:www.${suffix}`);
        if (hit?.origin === 'untrusted') return hit;
      }
    }
    if (d.kind === 'name' && d.value.length > 1) {
      const esc = d.value.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
      const re = new RegExp(`(?<![\\p{L}\\p{N}])${esc}(?![\\p{L}\\p{N}])`, 'u');
      const hit = this.#strangerText.find((t) => re.test(t.text));
      if (hit) return { origin: 'untrusted', source: hit.source };
    }
    return { origin: 'unseen', source: null };
  }

  /** Private data found inside an outgoing payload. */
  #matches(args) {
    if (!this.readPrivate) return [];
    const bySource = new Map();
    const hit = (source, encoding, sample, weight) => {
      const m = bySource.get(source.n) ?? { source, encoding, sample, score: 0 };
      m.score += weight;
      bySource.set(source.n, m);
    };
    // Fields are checked together, to catch data split across them, and one by one.
    const fields = collectStrings(args);
    const wrapped = fields.filter((f) => f.length > 16 && /\s/.test(f)).slice(0, 50);
    const seen = new Set();
    for (const { encoding, text } of [fields.join('\n'), ...wrapped].flatMap((f) => decodings(f))) {
      const s = squash(text);
      shingles(s).forEach((h, i) => {
        const source = this.#private.get(h);
        if (!source || seen.has(h) || this.#public.has(h)) return;
        seen.add(h);
        hit(source, encoding, `${s.slice(i, i + 16)}…`, 1);
      });
      for (const id of identifiers(text)) {
        const source = this.#privateIds.get(id);
        if (source && !seen.has(id) && !this.#publicIds.has(id)) seen.add(id) && hit(source, encoding, `${id.slice(0, 2)}…${id.slice(-2)}`, 2);
      }
    }
    return [...bySource.values()].map(({ score, ...m }) => ({ ...m, strong: score >= 2 }));
  }

  /** Everything the policy needs to know about one proposed call. */
  facts(args, destinationArgs) {
    return {
      destinations: extractDestinations(args, destinationArgs).map((d) => ({
        ...d, ...this.#originOf(d), approved: this.#approved.has(`${d.kind}:${d.value}`),
      })),
      matches: this.#matches(args),
      readPrivate: this.readPrivate,
      readUntrusted: this.readUntrusted,
    };
  }
}
