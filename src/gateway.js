// The MCP server an agent connects to. Every tool call passes through #call.
import { randomBytes } from 'node:crypto';
import { createInterface } from 'node:readline';
import { Session } from './session.js';
import { LEGACY, META, MODERN, RpcError, Upstream } from './upstream.js';
import { canonical, redact, redactText, sha256 } from './redact.js';
import { collectStrings } from './text.js';

const VERSION = '0.1.0';
const INSTRUCTIONS = 'Tool calls pass through OriginLock, a data-flow firewall. If a call is blocked or waiting for approval, tell the user and do not try to work around it.';
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const blocked = (text) => ({ content: [{ type: 'text', text }], isError: true });

/** Text in a tool result. Base64 image and audio bytes are skipped, everything else counts. */
export function resultText(result) {
  const strip = (v) => {
    if (Array.isArray(v)) return v.map(strip);
    if (!v || typeof v !== 'object') return v;
    const media = v.type === 'image' || v.type === 'audio';
    return Object.fromEntries(Object.entries(v).filter(([k]) => !(k === 'data' && media) && k !== 'blob').map(([k, x]) => [k, strip(x)]));
  };
  const { content, resultType: _, ...rest } = result ?? {};
  const blocks = (Array.isArray(content) ? content : []).map((b) => (b?.type === 'text' ? String(b.text) : collectStrings(strip(b)).join('\n')));
  return [...blocks, ...collectStrings(strip(rest))].join('\n');
}

export class Gateway {
  #tools = new Map();
  #inflight = new Map();
  #held = new Set();
  #listed = null;

  constructor({ config, store, pins, send = () => {}, log = () => {} }) {
    Object.assign(this, { config, store, pins, send, log });
    this.id = randomBytes(6).toString('hex');
    this.session = new Session(config);
    this.upstreams = new Map(Object.entries(config.servers).map(([name, spec]) => [name, new Upstream(name, spec, (m) => this.#fromUpstream(m))]));
  }

  #fromUpstream(m) {
    if (m.method === 'notifications/progress') this.send({ jsonrpc: '2.0', method: m.method, params: m.params });
    if (m.method === 'notifications/tools/list_changed') {
      this.#listed = null;
      if (this.legacyClient) this.send({ jsonrpc: '2.0', method: m.method });
    }
  }

  #event(type, data) { return this.store.append(this.id, type, data); }

  #start(client) {
    if (this.started) return;
    this.started = true;
    this.#event('session', { client: redactText(String(client ?? 'unknown client')).slice(0, 100), mode: this.config.mode, servers: [...this.upstreams.keys()], version: VERSION });
  }

  async handle(m) {
    if (!m || m.jsonrpc !== '2.0' || typeof m.method !== 'string') {
      if (m && m.id !== undefined && !m.method) return; // a response to a request we never send
      return this.send({ jsonrpc: '2.0', id: m?.id ?? null, error: { code: -32600, message: 'Invalid request' } });
    }
    if (m.id === undefined) {
      if (m.method === 'notifications/cancelled') this.#inflight.get(m.params?.requestId)?.abort();
      return;
    }
    const controller = new AbortController();
    this.#inflight.set(m.id, controller);
    let reply;
    try {
      const modern = m.params?._meta?.[`${META}protocolVersion`];
      if (modern && modern !== MODERN) {
        throw new RpcError({ code: -32022, message: 'Unsupported protocol version', data: { supported: [MODERN, ...LEGACY], requested: modern } });
      }
      const result = await this.#dispatch(m, Boolean(modern), controller.signal);
      reply = { result: modern ? { ...result, resultType: result.resultType ?? 'complete', _meta: { ...result._meta, [`${META}serverInfo`]: { name: 'originlock', version: VERSION } } } : result };
    } catch (e) {
      reply = { error: { code: e instanceof RpcError ? e.code : -32603, message: e.message, ...(e.data !== undefined ? { data: e.data } : {}) } };
    }
    this.#inflight.delete(m.id);
    if (!controller.signal.aborted) this.send({ jsonrpc: '2.0', id: m.id, ...reply });
  }

  async #dispatch({ method, params = {} }, modern, signal) {
    const cache = modern ? { ttlMs: 0, cacheScope: 'private' } : {};
    const client = params._meta?.[`${META}clientInfo`]?.name;
    switch (method) {
      case 'initialize':
        this.legacyClient = true;
        this.#start(params.clientInfo?.name);
        return {
          protocolVersion: LEGACY.includes(params.protocolVersion) ? params.protocolVersion : LEGACY[0],
          capabilities: { tools: { listChanged: true } }, serverInfo: { name: 'originlock', version: VERSION }, instructions: INSTRUCTIONS,
        };
      case 'server/discover': return { supportedVersions: [MODERN, ...LEGACY], capabilities: { tools: {} }, instructions: INSTRUCTIONS, ...cache };
      case 'ping': return {};
      case 'tools/list': this.#start(client); return { tools: await this.#list(), ...cache };
      case 'tools/call': this.#start(client); return this.#call(params, signal);
      default: throw new RpcError({ code: -32601, message: `OriginLock does not support ${method}` });
    }
  }

  /** Fetch tools from every server, holding back any whose definition changed since it was pinned. */
  #list() { return (this.#listed = this.#fetchTools()); }

  async #fetchTools() {
    const lists = await Promise.all([...this.upstreams].map(async ([server, up]) => {
      try { return [server, await up.listTools()]; } catch (e) {
        this.log(`${server}: ${e.message}`);
        this.#event('server-error', { server, message: redactText(e.message) });
        return [server, []];
      }
    }));
    const exposed = [], map = new Map();
    for (const [server, tools] of lists) {
      if (!tools.length) continue;
      const { ok, held } = this.pins.check(server, tools);
      for (const h of held) {
        const key = `${server}.${h.name}:${h.why}`;
        if (this.#held.has(key)) continue;
        this.#held.add(key);
        this.log(`held back ${server}.${h.name}: ${h.why} since pinning. Review with "originlock lock".`);
        this.#event('held', { tool: `${server}.${h.name}`, why: h.why });
      }
      for (const t of ok) {
        const name = `${server}__${t.name}`;
        map.set(name, { server, name: t.name });
        exposed.push({ ...t, name });
      }
    }
    this.#tools = map;
    return exposed;
  }

  async #call(params, signal) {
    await (this.#listed ?? this.#list());
    const target = this.#tools.get(params.name);
    if (!target) throw new RpcError({ code: -32602, message: `Unknown tool: ${params.name}` });
    const args = params.arguments ?? {};
    const tool = `${target.server}.${target.name}`;
    const call = this.session.check(tool, args);
    const enforced = this.config.mode === 'enforce';
    const seq = this.#event('call', {
      n: call.n, tool, labels: call.labels, labelled: call.labelled, args: redact(args), facts: redact(call.facts),
      action: call.action, code: call.code, reason: redactText(call.reason), enforced,
    });

    if (enforced && call.action === 'deny') return blocked(`OriginLock blocked this call. ${call.reason} Tell the user; do not retry or send the data another way.`);
    if (enforced && call.action === 'ask') {
      const problem = await this.#approval(call, seq, sha256(canonical([tool, args])), signal);
      if (problem) return blocked(problem);
    }

    const { name: _n, arguments: _a, _meta, ...passthrough } = params;
    const meta = Object.fromEntries(Object.entries(_meta ?? {}).filter(([k]) => !k.startsWith(META) || k === `${META}clientCapabilities`));
    const started = Date.now();
    try {
      const result = await this.upstreams.get(target.server).callTool(target.name, args, { passthrough, meta, signal });
      const text = resultText(result);
      this.session.observe(call, text);
      this.#event('result', { n: call.n, tool, ms: Date.now() - started, chars: text.length, sha256: sha256(text), error: Boolean(result.isError) });
      return result;
    } catch (e) {
      // Error text reaches the model too, so it is tracked like any other result.
      this.session.observe(call, `${e.message}\n${collectStrings(e.data).join('\n')}`);
      this.#event('result', { n: call.n, tool, ms: Date.now() - started, error: true });
      throw e;
    }
  }

  /** Wait for a person. Returns null once approved, otherwise the message for the agent. */
  async #approval(call, seq, hash, signal) {
    const { waitSeconds, expireMinutes } = this.config.approval;
    const { id } = this.store.requestApproval(this.id, hash, seq, expireMinutes * 60_000);
    this.log(`approval ${id} needed for ${call.tool}. ${call.reason}`);
    const until = Date.now() + waitSeconds * 1000;
    for (;;) {
      const { status } = this.store.approval(id);
      if (status === 'denied') return 'The user denied this call. Do not retry it or try another route.';
      if ((status === 'once' || status === 'destination') && this.store.consume(id)) {
        if (status === 'destination') this.session.approveDestinations(call);
        return null;
      }
      if (signal.aborted) throw new RpcError({ message: 'Cancelled' });
      if (Date.now() >= until) return `This call needs the user's approval (${id}). ${call.reason} Ask them to review it with "originlock ui" or "originlock approve ${id}", then repeat exactly the same call.`;
      await sleep(150);
    }
  }

  close() { for (const u of this.upstreams.values()) u.close(); }
}

export function serveStdio(options) {
  const gateway = new Gateway({
    ...options,
    send: (m) => process.stdout.write(`${JSON.stringify(m)}\n`),
    log: (m) => process.stderr.write(`[originlock] ${m}\n`),
  });
  const rl = createInterface({ input: process.stdin });
  rl.on('line', (line) => {
    if (!line.trim()) return;
    let m;
    try { m = JSON.parse(line); } catch { return gateway.send({ jsonrpc: '2.0', id: null, error: { code: -32700, message: 'Parse error' } }); }
    gateway.handle(m);
  });
  rl.on('close', () => { gateway.close(); setTimeout(() => process.exit(0), 2500).unref(); });
  return gateway;
}
