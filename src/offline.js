// Policy work that needs no live agent: unit tests for a policy, and replaying recorded calls.
import { Session } from './session.js';
import { decide } from './policy.js';
import { inflate } from './inflate.js';

/**
 * Run scenarios of the form
 * [{ name, steps: [{ tool, args, returns?, expect?, code?, approve? }] }]
 */
export function runScenarios(config, scenarios) {
  if (!Array.isArray(scenarios)) throw new Error('A test file must contain a list of scenarios');
  return scenarios.map(({ name, steps }) => {
    const session = new Session(config, { inflate });
    const failures = [];
    (steps ?? []).forEach((step, i) => {
      const server = step.tool?.split('.')[0];
      if (!config.servers[server]) { failures.push(`step ${i + 1}: no server called "${server}" in the config`); return; }
      const call = session.check(step.tool, step.args ?? {});
      if (step.expect && step.expect !== call.action) failures.push(`step ${i + 1} (${step.tool}): expected ${step.expect}, got ${call.action}. ${call.reason}`);
      else if (step.code && step.code !== call.code) failures.push(`step ${i + 1} (${step.tool}): expected code ${step.code}, got ${call.code}. ${call.reason}`);
      if (step.approve) session.approveDestinations(call);
      if (step.returns !== undefined && call.action !== 'deny') {
        session.observe(call, typeof step.returns === 'string' ? step.returns : JSON.stringify(step.returns));
      }
    });
    return { name: name ?? 'unnamed', ok: failures.length === 0, failures };
  });
}

/**
 * Re-decide every recorded call under another policy. Uses the labels and data-flow facts
 * captured at the time, so it covers rules, flow actions and trusted destinations, not new labels.
 */
export function replay(events, config) {
  const calls = events.filter((e) => e.type === 'call');
  const changes = [];
  const totals = { allow: 0, ask: 0, deny: 0 };
  for (const { seq, session, data } of calls) {
    const next = decide({ tool: data.tool, args: data.args, labels: data.labels, facts: data.facts }, config);
    totals[next.action]++;
    if (next.action !== data.action) changes.push({ seq, session, tool: data.tool, from: data.action, to: next.action, reason: next.reason });
  }
  return { calls: calls.length, totals, changes };
}
