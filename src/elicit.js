// Asks for approval inside the agent's own app, using MCP elicitation.
import { stripInvisible } from './text.js';

/** An empty elicitation capability means form mode, per the MCP specification. */
export const canElicit = (capabilities) => {
  const e = capabilities?.elicitation;
  return Boolean(e && typeof e === 'object' && (e.form || !e.url));
};

const ANSWERS = { deny: 'denied', once: 'once', destination: 'destination' };

/** The form shown to the user. Denying is the default, so an app that auto-submits forms cannot approve. */
export function approvalForm(call, shownArgs, { titled = true } = {}) {
  const to = [...new Set([...call.facts.destinations, ...call.facts.links].map((d) => d.value))];
  const names = to.join(', ');
  const options = [['deny', 'Deny'], ['once', 'Allow once'], ...(to.length ? [['destination', `Allow ${names.length > 80 ? `all ${to.length} destinations listed above` : names} for this session`]] : [])];
  const args = JSON.stringify(shownArgs, null, 2);
  const shown = args.length > 1200 ? `${args.slice(0, 1200)}\n… ${args.length - 1200} more characters. See the dashboard for the rest.` : args;
  return {
    message: stripInvisible(`OriginLock: allow ${call.tool}?\n\n${call.reason}\n\n${to.length ? `Destinations (${to.length}): ${names.length > 1000 ? `${names.slice(0, 1000)}…` : names}\n\n` : ''}${shown}`),
    requestedSchema: {
      type: 'object',
      properties: {
        decision: {
          type: 'string', title: 'Decision', default: 'deny',
          ...(titled ? { oneOf: options.map(([value, title]) => ({ const: value, title })) } : { enum: options.map(([v]) => v), enumNames: options.map(([, t]) => t) }),
        },
      },
      required: ['decision'],
    },
  };
}

/** Turn the app's reply into an approval status. Null means the user closed the form without answering. */
export function readAnswer(result) {
  if (result?.action === 'decline') return 'denied';
  if (result?.action !== 'accept') return null;
  const { decision } = result.content ?? {};
  return Object.hasOwn(ANSWERS, decision) ? ANSWERS[decision] : 'denied';
}
