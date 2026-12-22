// One agent session: labels + provenance + policy. No I/O; used by the gateway and by `originlock test`.
import { Provenance } from './provenance.js';
import { decide } from './policy.js';

export const ALL_LABELS = ['untrusted', 'private', 'outbound'];

export class Session {
  #provenance;
  #n = 0;
  constructor(config, { inflate } = {}) {
    this.config = config;
    this.#provenance = new Provenance({ inflate });
  }

  settings(tool) {
    const dot = tool.indexOf('.');
    const t = this.config.servers[tool.slice(0, dot)]?.tools?.[tool.slice(dot + 1)];
    // A tool nobody has labelled could be anything, so it is treated as everything.
    return { labels: t?.labels ?? ALL_LABELS, destinationArgs: t?.destinationArgs ?? [], labelled: Boolean(t?.labels) };
  }

  check(tool, args) {
    const { labels, destinationArgs, labelled } = this.settings(tool);
    const facts = this.#provenance.facts(args, destinationArgs);
    this.#provenance.noteArgs(args, destinationArgs);
    const decision = decide({ tool, args, labels, facts }, this.config);
    return { n: ++this.#n, tool, args, labels, labelled, facts, ...decision };
  }

  observe(call, text) { this.#provenance.observe({ source: { n: call.n, tool: call.tool }, labels: call.labels, text, args: call.args }); }
  approveDestinations(call) { this.#provenance.approve([...call.facts.destinations, ...call.facts.links]); }
}
