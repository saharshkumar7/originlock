import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';

const ACTIONS = ['allow', 'ask', 'deny'];
const LABELS = ['untrusted', 'private', 'outbound'];

/** Validate strictly: a misspelt key in a security policy must never be ignored. */
export function parseConfig(raw, path = 'originlock.json') {
  const fail = (where, msg) => { throw new Error(`${path}: ${where} ${msg}`); };
  const object = (v, where) => {
    if (!v || typeof v !== 'object' || Array.isArray(v)) fail(where, 'must be an object');
    return v;
  };
  const keys = (v, allowed, where) => {
    for (const k of Object.keys(object(v, where))) {
      if (!allowed.includes(k)) fail(where, `has an unknown key "${k}". Allowed: ${allowed.join(', ')}`);
    }
  };
  const strings = (v, where) => {
    if (!Array.isArray(v) || v.some((x) => typeof x !== 'string' || !x)) fail(where, 'must be a list of strings');
  };
  const oneOf = (v, allowed, where) => { if (!allowed.includes(v)) fail(where, `must be one of ${allowed.join(', ')}`); };

  keys(raw, ['$schema', 'mode', 'servers', 'trusted', 'flow', 'rules', 'approval'], 'config');
  const config = {
    mode: 'enforce', trusted: [], flow: {}, rules: [], ...raw,
    approval: { waitSeconds: 45, expireMinutes: 10, inApp: true, ...raw.approval },
  };
  oneOf(config.mode, ['enforce', 'observe'], 'mode');

  for (const [name, s] of Object.entries(object(config.servers, 'servers'))) {
    const where = `servers.${name}`;
    if (!/^[a-zA-Z0-9-]{1,32}$/.test(name)) fail(where, 'must be named with up to 32 letters, digits or dashes');
    keys(s, ['command', 'args', 'env', 'cwd', 'url', 'headers', 'tools'], where);
    if (Boolean(s.command) === Boolean(s.url)) fail(where, 'needs either "command" or "url"');
    if (s.args) strings(s.args, `${where}.args`);
    for (const [tool, t] of Object.entries(object(s.tools ?? {}, `${where}.tools`))) {
      const at = `${where}.tools.${tool}`;
      keys(t, ['labels', 'destinationArgs'], at);
      if (t.labels) {
        strings(t.labels, `${at}.labels`);
        for (const l of t.labels) oneOf(l, LABELS, `${at}.labels`);
      }
      if (t.destinationArgs) strings(t.destinationArgs, `${at}.destinationArgs`);
    }
  }

  strings(config.trusted, 'trusted');
  for (const t of config.trusted) if (['*', '@', '*.'].includes(t)) fail('trusted', `cannot contain "${t}", which would trust everything`);

  keys(config.flow, ['hijack', 'steered', 'leak', 'exposed'], 'flow');
  for (const [k, v] of Object.entries(config.flow)) oneOf(v, ACTIONS, `flow.${k}`);

  if (!Array.isArray(config.rules)) fail('rules', 'must be a list');
  config.rules.forEach((r, i) => {
    const where = `rules[${i}]`;
    keys(r, ['tool', 'args', 'action', 'reason'], where);
    if (typeof r.tool !== 'string') fail(where, 'needs a "tool" pattern');
    oneOf(r.action, [...ACTIONS, 'trust'], `${where}.action`);
    for (const [k, v] of Object.entries(object(r.args ?? {}, `${where}.args`))) {
      if (typeof v !== 'string') fail(`${where}.args.${k}`, 'must be a pattern string');
      const m = /^\/(.+)\/([a-z]*)$/s.exec(v);
      if (m) try { new RegExp(m[1], m[2]); } catch (e) { fail(`${where}.args.${k}`, e.message); }
    }
  });

  keys(config.approval, ['waitSeconds', 'expireMinutes', 'inApp'], 'approval');
  if (typeof config.approval.inApp !== 'boolean') fail('approval.inApp', 'must be true or false');
  for (const [k, v] of Object.entries(config.approval)) {
    if (k !== 'inApp' && typeof v !== 'number' || !(v >= 0)) fail(`approval.${k}`, 'must be a number, 0 or more');
  }
  return config;
}

export function loadConfig(path = 'originlock.json') {
  const full = resolve(path);
  let text, raw;
  try { text = readFileSync(full, 'utf8'); } catch { throw new Error(`No config at ${full}. Run "originlock init" to create one.`); }
  try { raw = JSON.parse(text.replace(/^\uFEFF/, '')); } catch (e) { throw new Error(`${full}: ${e.message}`); }
  return parseConfig(raw, path);
}

/** Replace ${NAME} with environment variables so secrets stay out of the config file. */
export function expandEnv(value, env = process.env) {
  return value.replace(/\$\{([A-Za-z_]\w*)\}/g, (_, k) => {
    if (env[k] === undefined) throw new Error(`Environment variable ${k} is not set`);
    return env[k];
  });
}
