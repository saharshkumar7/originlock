#!/usr/bin/env node
import { existsSync, readFileSync, writeFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { parseArgs } from 'node:util';

// node:sqlite is stable enough here, and the warning would confuse MCP clients reading stderr.
const warn = process.emitWarning;
process.emitWarning = (w, ...rest) => (String(w).includes('SQLite') ? undefined : warn.call(process, w, ...rest));

const { loadConfig, parseConfig } = await import('./config.js');
const { Pins, lockPath, reviewTool, suggestLabels } = await import('./pins.js');
const { Store } = await import('./store.js');

const HELP = `OriginLock: a data-flow firewall for AI agents

  originlock demo [--ui]             Watch an attack succeed, then fail behind OriginLock
  originlock init [--from <file>]    Create originlock.json from an existing MCP config
  originlock run                     Start the gateway (your agent runs this)
  originlock ui [--port 4747]        Open the dashboard for approvals and traces

  originlock approvals               List calls waiting for an answer
  originlock approve <id> [--destination]
                                     Allow once, or allow that destination for the session
  originlock deny <id>

  originlock test [file]             Run policy tests (default: originlock.test.json)
  originlock replay [--session <id>] Re-judge recorded calls with the current config
  originlock lock [--accept]         Review tool definitions that changed, or accept them
  originlock log [--session <id>] [--json]
  originlock verify [--head <hash>]  Check the audit log has not been altered

Options: --config <file> (default originlock.json)
Data lives in ~/.originlock, or in ORIGINLOCK_HOME.`;

const color = process.stdout.isTTY && !process.env.NO_COLOR;
const paint = (code) => (s) => (color ? `\x1b[${code}m${s}\x1b[0m` : String(s));
const [bold, dim, red, green, yellow] = [1, 2, 31, 32, 33].map(paint);
const tint = { allow: green, ask: yellow, deny: red };

const { values: opt, positionals: [command, ...rest] } = parseArgs({
  allowPositionals: true,
  options: {
    config: { type: 'string', default: 'originlock.json' }, from: { type: 'string' }, port: { type: 'string', default: '4747' },
    session: { type: 'string' }, head: { type: 'string' }, json: { type: 'boolean' }, accept: { type: 'boolean' },
    destination: { type: 'boolean' }, ui: { type: 'boolean' }, force: { type: 'boolean' }, help: { type: 'boolean', short: 'h' },
  },
});

/** Connect to every configured server and fetch its tools. */
async function inspect(config) {
  const { Upstream } = await import('./upstream.js');
  return Promise.all(Object.entries(config.servers).map(async ([name, spec]) => {
    let up;
    try { up = new Upstream(name, spec); return { name, tools: await up.listTools() }; } catch (e) { return { name, error: e.message }; } finally { up?.close(); }
  }));
}

function answer(status) {
  const [id] = rest;
  if (!id) throw new Error('Which approval? Run "originlock approvals" to see them.');
  if (!new Store().resolve(id, status, 'cli')) throw new Error(`No pending approval ${id}. It may have expired or been answered already.`);
  console.log(`${id}: ${{ once: 'allowed once', destination: 'destination allowed for this session', denied: 'denied' }[status]}`);
}

const commands = {
  async demo() {
    const { runDemo } = await import('../demo/run.js');
    process.exitCode = await runDemo({ ui: opt.ui, port: Number(opt.port), bold, dim, red, green, yellow });
  },

  async init() {
    if (existsSync(opt.config) && !opt.force) throw new Error(`${opt.config} already exists. Use --force to replace it.`);
    const from = opt.from ?? ['.mcp.json', '.cursor/mcp.json', '.vscode/mcp.json'].find((p) => existsSync(p));
    if (!from) throw new Error('No MCP config found here. Point to one with --from <file>.');
    const source = JSON.parse(readFileSync(from, 'utf8').replace(/^\uFEFF/, ''));
    const servers = {};
    for (const [name, s] of Object.entries(source.mcpServers ?? source.servers ?? {})) {
      const pick = Object.fromEntries(['command', 'args', 'env', 'cwd', 'url', 'headers'].filter((k) => s[k]).map((k) => [k, s[k]]));
      servers[name.replace(/[^a-zA-Z0-9-]+/g, '-').slice(0, 32)] = pick;
    }
    if (!Object.keys(servers).length) throw new Error(`${from} lists no MCP servers.`);
    const raw = { mode: 'enforce', trusted: [], rules: [{ tool: '*.*delete*', action: 'ask', reason: 'Deleting needs a person.' }], servers };
    console.log(`Reading tools from ${Object.keys(servers).length} server(s)…`);
    const lock = {};
    for (const { name, tools, error } of await inspect(parseConfig(raw, opt.config))) {
      console.log(`\n${bold(name)}`);
      if (error) { console.log(`  ${red('could not connect:')} ${error}`); continue; }
      lock[name] = tools;
      servers[name].tools = {};
      for (const t of tools) {
        const labels = suggestLabels(t);
        if (labels) servers[name].tools[t.name] = { labels };
        console.log(`  ${t.name.padEnd(28)} ${labels ? labels.join(', ') || dim('no labels: returns nothing sensitive, sends nothing out') : yellow('unlabelled, treated as untrusted + private + outbound')}`);
        for (const note of reviewTool(t)) console.log(`    ${red('review:')} ${note}`);
      }
    }
    writeFileSync(opt.config, `${JSON.stringify(raw, null, 2)}\n`);
    const pins = new Pins(lockPath(opt.config));
    for (const [name, tools] of Object.entries(lock)) pins.accept(name, tools);
    const snippet = { mcpServers: { originlock: { command: process.execPath, args: [fileURLToPath(import.meta.url), 'run', '--config', resolve(opt.config)] } } };
    console.log(`\nWrote ${bold(opt.config)} and ${bold(lockPath(opt.config))}. Any env values or headers were copied too, so check for secrets before committing.

Labels above are guesses from tool names. Please review them, they decide what gets protected.
Then replace the servers in your agent's MCP config with this one:

${JSON.stringify(snippet, null, 2)}`);
  },

  async run() {
    const { serveStdio } = await import('./gateway.js');
    serveStdio({ config: loadConfig(opt.config), store: new Store(), pins: new Pins(lockPath(opt.config)) });
  },

  async ui() {
    const { startDashboard } = await import('./dashboard/server.js');
    const { url } = await startDashboard({ store: new Store(), port: Number(opt.port) });
    console.log(`Dashboard: ${bold(url)}\n${dim('The link contains an access key. Press Ctrl+C to stop.')}`);
  },

  approvals() {
    const pending = new Store().pending();
    if (!pending.length) return console.log('Nothing is waiting.');
    for (const a of pending) console.log(`${bold(a.id)}  ${a.call.tool}\n  ${a.call.reason}\n  ${dim(JSON.stringify(a.call.args))}`);
  },
  approve: () => answer(opt.destination ? 'destination' : 'once'),
  deny: () => answer('denied'),

  async test() {
    const { runScenarios } = await import('./offline.js');
    const file = rest[0] ?? 'originlock.test.json';
    const results = runScenarios(loadConfig(opt.config), JSON.parse(readFileSync(file, 'utf8')));
    for (const r of results) {
      console.log(`${r.ok ? green('pass') : red('FAIL')}  ${r.name}`);
      for (const f of r.failures) console.log(`      ${f}`);
    }
    const failed = results.filter((r) => !r.ok).length;
    console.log(`\n${results.length - failed} passed, ${failed} failed`);
    if (failed || !results.length) process.exitCode = 1;
  },

  async replay() {
    const { replay } = await import('./offline.js');
    const r = replay(new Store().events({ session: opt.session, limit: 1_000_000 }), loadConfig(opt.config));
    if (opt.json) return console.log(JSON.stringify(r, null, 2));
    for (const c of r.changes) console.log(`#${c.seq}  ${c.tool.padEnd(28)} ${tint[c.from](c.from)} → ${tint[c.to](c.to)}\n    ${dim(c.reason)}`);
    console.log(`${r.changes.length ? '\n' : ''}${r.calls} recorded calls, ${r.changes.length} would be decided differently. Under this config: ${r.totals.allow} allowed, ${r.totals.ask} asked, ${r.totals.deny} denied.`);
  },

  async lock() {
    const pins = new Pins(lockPath(opt.config));
    let waiting = 0;
    for (const { name, tools, error } of await inspect(loadConfig(opt.config))) {
      if (error) { console.log(`${name}: ${red(error)}`); process.exitCode = 1; continue; }
      const { held, first } = pins.check(name, tools);
      console.log(`${bold(name)}: ${first ? `pinned ${tools.length} tools` : held.length ? yellow(`${held.length} changed or new`) : green('unchanged')}`);
      for (const h of held) {
        const t = tools.find((x) => x.name === h.name);
        console.log(`  ${h.why}: ${bold(h.name)}\n    ${JSON.stringify(t.description ?? '')}`);
        for (const note of reviewTool(t)) console.log(`    ${red('review:')} ${note}`);
      }
      if (opt.accept) pins.accept(name, tools);
      else waiting += held.length;
    }
    if (waiting) { console.log('\nIf these changes are expected, run "originlock lock --accept".'); process.exitCode = 1; }
  },

  log() {
    for (const e of new Store().events({ session: opt.session, limit: 1_000_000 })) {
      if (opt.json) { console.log(JSON.stringify(e)); continue; }
      const { data: d } = e;
      const line = e.type === 'call' ? `${tint[d.action](d.action.padEnd(5))} ${d.tool}  ${d.action === 'allow' ? '' : d.reason}` : dim(`${e.type} ${d.tool ?? d.client ?? d.answer ?? d.server ?? ''}`);
      console.log(`${dim(`#${e.seq} ${new Date(e.ts).toISOString().slice(0, 19)} ${e.session}`)}  ${line}`);
    }
  },

  verify() {
    const r = new Store().verify(opt.head);
    if (!r.ok) { console.log(red(`Log altered: ${r.problem} (event ${r.at})`)); process.exitCode = 1; return; }
    console.log(`${green('Intact.')} ${r.events} events.\nHead: ${r.head}\n${dim('Keep this hash somewhere else. "originlock verify --head <hash>" then also detects removed events.')}`);
  },
};

if (opt.help || !command || command === 'help') console.log(HELP);
else if (!Object.hasOwn(commands, command)) { console.error(`Unknown command "${command}".\n\n${HELP}`); process.exitCode = 1; }
else {
  try { await commands[command](); } catch (e) { console.error(`${red('Error:')} ${e.message}`); process.exitCode = 1; }
}
