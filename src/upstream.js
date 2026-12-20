// MCP client for the servers behind OriginLock.
// Speaks the stateless 2026-07-28 protocol and falls back to the older initialize handshake.
import { spawn } from 'node:child_process';
import { createInterface } from 'node:readline';
import { existsSync } from 'node:fs';
import { delimiter, extname, join } from 'node:path';
import { expandEnv } from './config.js';

export const MODERN = '2026-07-28';
export const LEGACY = ['2025-11-25', '2025-06-18', '2025-03-26', '2024-11-05'];
export const META = 'io.modelcontextprotocol/';
const INFO = { name: 'originlock', version: '0.1.0' };

/** Servers get these and what the config gives them, never the whole environment. */
const SAFE_ENV = [
  'PATH', 'HOME', 'USER', 'SHELL', 'TERM', 'LANG', 'TMPDIR', 'TEMP', 'TMP', 'USERPROFILE', 'USERNAME',
  'APPDATA', 'LOCALAPPDATA', 'HOMEDRIVE', 'HOMEPATH', 'SYSTEMROOT', 'SYSTEMDRIVE', 'PROGRAMFILES',
  'PROGRAMDATA', 'PATHEXT', 'COMSPEC', 'PROCESSOR_ARCHITECTURE',
];

export class RpcError extends Error {
  constructor({ code = -32603, message = 'Upstream error', data } = {}) {
    super(message);
    this.code = code;
    this.data = data;
  }
}

class StdioTransport {
  #pending = new Map();
  #id = 0;

  constructor(spec, onNotification) {
    const env = {};
    for (const [k, v] of Object.entries(process.env)) if (SAFE_ENV.includes(k.toUpperCase())) env[k] = v;
    for (const [k, v] of Object.entries(spec.env ?? {})) env[k] = expandEnv(v);
    const [command, args, options] = platformCommand(spec.command, (spec.args ?? []).map((a) => expandEnv(a)), env);
    this.child = spawn(command, args, { env, cwd: spec.cwd, stdio: ['pipe', 'pipe', 'inherit'], windowsHide: true, ...options });
    this.child.on('error', (e) => this.#fail(`could not start "${spec.command}": ${e.message}`));
    this.child.on('exit', (code) => this.#fail(`server exited (code ${code})`));
    this.child.stdin.on('error', () => {});
    createInterface({ input: this.child.stdout }).on('line', (line) => {
      let m;
      try { m = JSON.parse(line); } catch { return; }
      if (m?.method && m.id !== undefined) return this.#answer(m);
      if (m?.method) return onNotification(m);
      const p = this.#pending.get(m?.id);
      if (!p) return;
      this.#pending.delete(m.id);
      clearTimeout(p.timer);
      if (m.error) p.reject(new RpcError(m.error));
      else p.resolve(m.result ?? {});
    });
  }

  /** Older servers may send requests of their own. Only ping is supported. */
  #answer({ id, method }) {
    this.#write(method === 'ping'
      ? { jsonrpc: '2.0', id, result: {} }
      : { jsonrpc: '2.0', id, error: { code: -32601, message: 'Not supported by OriginLock' } });
  }
  #write(m) { if (this.child.stdin.writable) this.child.stdin.write(`${JSON.stringify(m)}\n`); }
  #fail(message) {
    this.dead = message;
    for (const p of this.#pending.values()) { clearTimeout(p.timer); p.reject(new RpcError({ message })); }
    this.#pending.clear();
  }

  request(method, params, { timeout, signal } = {}) {
    if (this.dead) return Promise.reject(new RpcError({ message: this.dead }));
    const id = ++this.#id;
    return new Promise((resolve, reject) => {
      const timer = timeout && setTimeout(() => {
        this.#pending.delete(id);
        reject(new RpcError({ code: -32001, message: `${method} timed out` }));
      }, timeout);
      this.#pending.set(id, { resolve, reject, timer });
      signal?.addEventListener('abort', () => {
        if (!this.#pending.delete(id)) return;
        clearTimeout(timer);
        this.notify('notifications/cancelled', { requestId: id });
        reject(new RpcError({ message: 'Cancelled' }));
      }, { once: true });
      this.#write({ jsonrpc: '2.0', id, method, params });
    });
  }
  notify(method, params) { this.#write({ jsonrpc: '2.0', method, params }); }

  close() {
    if (this.child.exitCode !== null) return;
    this.child.stdin.end();
    const timer = setTimeout(() => this.child.kill(), 2000);
    this.child.once('exit', () => clearTimeout(timer));
  }
}

/** npx, uvx and friends are .cmd files on Windows and need cmd.exe with careful quoting. */
function platformCommand(command, args, env) {
  if (process.platform !== 'win32') return [command, args, {}];
  const path = Object.entries(env).find(([k]) => k.toUpperCase() === 'PATH')?.[1] ?? '';
  const names = extname(command) ? [command] : ['.exe', '.cmd', '.bat'].map((e) => command + e);
  const dirs = /[\\/]/.test(command) ? [''] : path.split(delimiter).filter(Boolean);
  const found = dirs.flatMap((d) => names.map((n) => (d ? join(d, n) : n))).find((p) => existsSync(p));
  if (!found || !/\.(cmd|bat)$/i.test(found)) return [found ?? command, args, {}];
  const escape = (s) => s.replace(/([()\][%!^"`<>&|;, *?])/g, '^$1');
  // Batch shims parse their arguments a second time, hence the second round of escaping.
  const quote = (a) => escape(escape(`"${a.replace(/(\\*)"/g, '$1$1\\"').replace(/(\\*)$/, '$1$1')}"`));
  const line = [escape(found), ...args.map(quote)].join(' ');
  return [process.env.ComSpec ?? 'cmd.exe', ['/d', '/s', '/c', `"${line}"`], { windowsVerbatimArguments: true }];
}

const encodeHeader = (v) =>
  (/^[\x21-\x7e]([\x20-\x7e]*[\x21-\x7e])?$/.test(v) && !v.startsWith('=?base64?') ? v : `=?base64?${Buffer.from(v).toString('base64')}?=`);

class HttpTransport {
  #id = 0;
  #session;
  version = MODERN;

  constructor(spec, onNotification) {
    this.url = new URL(expandEnv(spec.url));
    if (this.url.protocol !== 'https:' && !['localhost', '127.0.0.1', '[::1]'].includes(this.url.hostname)) {
      throw new Error(`Refusing plain http for ${this.url.host}; use https`);
    }
    this.headers = Object.fromEntries(Object.entries(spec.headers ?? {}).map(([k, v]) => [k, expandEnv(v)]));
    this.onNotification = onNotification;
  }

  async #post(message, { timeout, signal } = {}) {
    const { method, params } = message;
    const headers = { ...this.headers, 'Content-Type': 'application/json', Accept: 'application/json, text/event-stream' };
    if (method !== 'initialize') headers['MCP-Protocol-Version'] = this.version;
    if (this.version === MODERN) {
      headers['Mcp-Method'] = method;
      if (method === 'tools/call') headers['Mcp-Name'] = encodeHeader(params.name);
    }
    if (this.#session) headers['Mcp-Session-Id'] = this.#session;
    const signals = [signal, timeout && AbortSignal.timeout(timeout)].filter(Boolean);
    const res = await fetch(this.url, {
      method: 'POST', redirect: 'error', headers, body: JSON.stringify(message),
      signal: signals.length ? AbortSignal.any(signals) : undefined,
    });
    this.#session = res.headers.get('mcp-session-id') ?? this.#session;
    return res;
  }

  async request(method, params, options) {
    const id = ++this.#id;
    let res, body;
    try {
      res = await this.#post({ jsonrpc: '2.0', id, method, params }, options);
      body = await res.text();
    } catch (e) {
      throw new RpcError({ message: `${this.url.host}: ${e.cause?.message ?? e.message}` });
    }
    const messages = (res.headers.get('content-type') ?? '').includes('text/event-stream') ? sseData(body) : [body];
    for (const raw of messages) {
      let m;
      try { m = JSON.parse(raw); } catch { continue; }
      if (m.method) { this.onNotification(m); continue; }
      if (m.error) throw new RpcError(m.error);
      if (m.id === id) return m.result ?? {};
    }
    throw new RpcError({ message: `${this.url.host} answered HTTP ${res.status} without an MCP result` });
  }
  notify(method, params) {
    this.#post({ jsonrpc: '2.0', method, params }).then((r) => r.body?.cancel(), () => {});
  }
  close() {}
}

const sseData = (body) => body.split(/\r?\n\r?\n/)
  .map((event) => event.split(/\r?\n/).filter((l) => l.startsWith('data:')).map((l) => l.slice(5).trimStart()).join('\n'))
  .filter(Boolean);

export class Upstream {
  #ready;
  constructor(name, spec, onNotification = () => {}) {
    this.name = name;
    this.transport = spec.url ? new HttpTransport(spec, onNotification) : new StdioTransport(spec, onNotification);
  }

  #meta(extra = {}) {
    return { [`${META}protocolVersion`]: this.version, [`${META}clientInfo`]: INFO, [`${META}clientCapabilities`]: {}, ...extra };
  }

  connect(timeout = 60_000) {
    this.#ready ??= this.#connect(timeout).catch((e) => { this.#ready = null; throw e; });
    return this.#ready;
  }

  async #connect(timeout) {
    this.version = this.transport.version = MODERN;
    try {
      const d = await this.transport.request('server/discover', { _meta: this.#meta() }, { timeout: Math.min(timeout, 8000) });
      if (d.supportedVersions?.includes(MODERN)) { this.modern = true; return; }
    } catch (e) {
      if (this.transport.dead) throw e;
      if (e.code === -32022 && !e.data?.supported?.some((v) => LEGACY.includes(v))) {
        throw new Error(`${this.name} supports no MCP version OriginLock knows`);
      }
    }
    this.modern = false;
    this.version = this.transport.version = LEGACY[0];
    const r = await this.transport.request('initialize', { protocolVersion: LEGACY[0], capabilities: {}, clientInfo: INFO }, { timeout });
    if (!LEGACY.includes(r.protocolVersion)) throw new Error(`${this.name} answered with unknown MCP version ${r.protocolVersion}`);
    this.version = this.transport.version = r.protocolVersion;
    this.transport.notify('notifications/initialized', {});
  }

  async listTools() {
    await this.connect();
    const tools = [];
    let cursor;
    do {
      const params = { ...(cursor ? { cursor } : {}), ...(this.modern ? { _meta: this.#meta() } : {}) };
      const r = await this.transport.request('tools/list', params, { timeout: 30_000 });
      tools.push(...(r.tools ?? []));
      cursor = r.nextCursor;
    } while (cursor && tools.length < 5000);
    return tools;
  }

  callTool(name, args, { passthrough = {}, meta = {}, signal } = {}) {
    const _meta = this.modern ? this.#meta(meta) : meta;
    return this.transport.request('tools/call', { ...passthrough, name, arguments: args, ...(Object.keys(_meta).length ? { _meta } : {}) }, { signal });
  }
  close() { this.transport.close(); }
}
