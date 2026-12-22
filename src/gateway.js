// The MCP server an agent connects to. Every tool call passes through #call.
import { randomBytes } from 'node:crypto';
import { createInterface } from 'node:readline';
import { Session } from './session.js';
import { LEGACY, META, MODERN, RpcError, Upstream } from './upstream.js';
import { canonical, redact, redactText, sha256 } from './redact.js';
import { collectStrings } from './text.js';
import { inflate } from './inflate.js';
import { approvalForm, canElicit, readAnswer } from './elicit.js';

const VERSION = '0.1.0';
const INSTRUCTIONS = 'Tool calls pass through OriginLock, a data-flow firewall. If a call is blocked or waiting for approval, tell the user and do not try to work around it.';
/** Marks request state as ours, so it is never confused with a server's own. */
const STATE = 'originlock:';
const FORM = 'originlock_approval';
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const metaOf = (params) => params._meta ?? {};
const needsApproval = (call, id) => `This call needs the user's approval (${id}). ${call.reason} Ask them to review it with "originlock ui" or "originlock approve ${id}", then repeat exactly the same call.`;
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
  #asked = new Map();     // id of a question sent to the app -> handler for the reply
  #continuing = new Set(); // approved calls whose server asked for more input before finishing
  #questions = 0;

  constructor({ config, store, pins, send = () => {}, log = () => {} }) {
    Object.assign(this, { config, store, pins, send, log });
    this.id = randomBytes(6).toString('hex');
    this.session = new Session(config, { inflate });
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
      if (m && m.id !== undefined && !m.method) { // the app's reply to an approval question
        const handler = this.#asked.get(m.id);
        this.#asked.delete(m.id);
        return handler?.(m.result);
      }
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
      case 'initialize': {
        const protocolVersion = LEGACY.includes(params.protocolVersion) ? params.protocolVersion : LEGACY[0];
        this.legacyClient = true;
        this.legacyForms = canElicit(params.capabilities) ? { titled: protocolVersion === LEGACY[0] } : null;
        this.#start(params.clientInfo?.name);
        return {
          protocolVersion,
          capabilities: { tools: { listChanged: true } }, serverInfo: { name: 'originlock', version: VERSION }, instructions: INSTRUCTIONS,
        };
      }
      case 'server/discover': return { supportedVersions: [MODERN, ...LEGACY], capabilities: { tools: {} }, instructions: INSTRUCTIONS, ...cache };
      case 'ping': return {};
      case 'tools/list': this.#start(client); return { tools: await this.#list(), ...cache };
      case 'tools/call': this.#start(client); return this.#call(params, signal, modern);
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

  async #call(params, signal, modern) {
    await (this.#listed ?? this.#list());
    const target = this.#tools.get(params.name);
    if (!target) throw new RpcError({ code: -32602, message: `Unknown tool: ${params.name}` });
    const args = params.arguments ?? {};
    const tool = `${target.server}.${target.name}`;
    const call = this.session.check(tool, args);
    const enforced = this.config.mode === 'enforce';
    const seq = this.#event('call', {
      n: call.n, tool, labels: call.labels, labelled: call.labelled, args: redact(args), facts: redact(call.facts),
      action: call.action, code: call.code, reason: redactText(call.reason), enforced, destination: call.flow?.destination?.value ?? null,
    });

    if (enforced && call.action === 'deny') return blocked(`OriginLock blocked this call. ${call.reason} Tell the user; do not retry or send the data another way.`);
    const hash = sha256(canonical([tool, args]));
    const ours = typeof params.requestState === 'string' && params.requestState.startsWith(STATE);
    let approved = false;
    if (enforced && call.action === 'ask' && !((params.requestState || params.inputResponses) && !ours && this.#continuing.delete(hash))) {
      const outcome = modern && this.config.approval.inApp && canElicit(metaOf(params)[`${META}clientCapabilities`])
        ? this.#askModern(call, seq, hash, ours ? params : null)
        : await this.#approval(call, seq, hash, signal);
      if (outcome) return outcome;
      approved = true;
    }

    const { name: _n, arguments: _a, _meta, ...passthrough } = params;
    if (ours) { delete passthrough.requestState; delete passthrough.inputResponses; }
    const meta = Object.fromEntries(Object.entries(_meta ?? {}).filter(([k]) => !k.startsWith(META) || k === `${META}clientCapabilities`));
    const started = Date.now();
    try {
      const result = await this.upstreams.get(target.server).callTool(target.name, args, { passthrough, meta, signal });
      const text = resultText(result);
      this.session.observe(call, text);
      if (approved && result.resultType === 'input_required') this.#continuing.add(hash);
      this.#event('result', { n: call.n, tool, ms: Date.now() - started, chars: text.length, sha256: sha256(text), error: Boolean(result.isError) });
      return result;
    } catch (e) {
      // Error text reaches the model too, so it is tracked like any other result.
      this.session.observe(call, `${e.message}\n${collectStrings(e.data).join('\n')}`);
      this.#event('result', { n: call.n, tool, ms: Date.now() - started, error: true });
      throw e;
    }
  }

  #request(call, seq, hash) {
    const { id, status } = this.store.requestApproval(this.id, hash, seq, this.config.approval.expireMinutes * 60_000);
    if (status === 'pending') this.log(`approval ${id} needed for ${call.tool}. ${call.reason}`);
    return id;
  }

  /** Undefined while undecided, null once approved, otherwise the result to hand back. */
  #settled(call, id) {
    const { status } = this.store.approval(id);
    if (status === 'denied') return blocked('The user denied this call. Do not retry it or try another route.');
    if ((status === 'once' || status === 'destination') && this.store.consume(id)) {
      if (status === 'destination') this.session.approveDestinations(call);
      return null;
    }
    return undefined;
  }

  /**
   * 2026-07-28 clients: answer with a form, and expect the same call again with the user's reply.
   * The returned state only names an approval. It is looked up by session and exact call, so a
   * forged state cannot approve anything else.
   */
  #askModern(call, seq, hash, retry) {
    const id = this.#request(call, seq, hash);
    const reply = retry?.inputResponses?.[FORM];
    if (reply && retry.requestState === STATE + id) {
      const answer = readAnswer(reply);
      if (answer) this.store.resolve(id, answer, 'agent app');
    }
    const settled = this.#settled(call, id);
    if (settled !== undefined) return settled;
    if (reply) return blocked(needsApproval(call, id));
    return { resultType: 'input_required', requestState: STATE + id, inputRequests: { [FORM]: { method: 'elicitation/create', params: { mode: 'form', ...approvalForm(call, redact(call.args)) } } } };
  }

  /** Everyone else: ask in the app if it can show forms, and wait for an answer from there or the dashboard. */
  async #approval(call, seq, hash, signal) {
    const id = this.#request(call, seq, hash);
    const alreadySettled = this.#settled(call, id);
    if (alreadySettled !== undefined) return alreadySettled;
    let question;
    if (this.legacyForms && this.config.approval.inApp && ![...this.#asked.values()].some((h) => h.approval === id)) {
      question = `originlock-${++this.#questions}`;
      const onReply = (result) => { const answer = readAnswer(result); if (answer) this.store.resolve(id, answer, 'agent app'); };
      onReply.approval = id;
      this.#asked.set(question, onReply);
      this.send({ jsonrpc: '2.0', id: question, method: 'elicitation/create', params: approvalForm(call, redact(call.args), this.legacyForms) });
    }
    // Answered elsewhere: take the question off the user's screen.
    const withdraw = () => { if (this.#asked.delete(question)) this.send({ jsonrpc: '2.0', method: 'notifications/cancelled', params: { requestId: question, reason: 'Already answered' } }); };
    const until = Date.now() + this.config.approval.waitSeconds * 1000;
    for (;;) {
      const settled = this.#settled(call, id);
      if (settled !== undefined) { withdraw(); return settled; }
      if (signal.aborted) { withdraw(); throw new RpcError({ message: 'Cancelled' }); }
      if (Date.now() >= until) return blocked(needsApproval(call, id));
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
