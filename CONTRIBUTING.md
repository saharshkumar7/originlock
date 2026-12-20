# Contributing

You need Node 22.13 or newer. There is nothing to install or build.

```
npm test
npm run demo
npm run bench
```

- **No runtime dependencies.** A security tool should be readable in one sitting.
- `src/policy.js`, `src/provenance.js`, `src/destinations.js` and `src/text.js` do no I/O, so the gateway, policy tests and replay always agree.
- Found a bypass? Add it to `bench/evasion.js`, even if there is no fix yet. Published limits are a feature.
- When unsure, ask a person rather than allow.
