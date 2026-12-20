// Assembles the website in _site/. The live demo uses the engine files from src/ unchanged.
import { cpSync, mkdirSync, rmSync } from 'node:fs';
import { fileURLToPath } from 'node:url';

const root = fileURLToPath(new URL('..', import.meta.url));
const out = `${root}/_site`;
rmSync(out, { recursive: true, force: true });
mkdirSync(`${out}/engine`, { recursive: true });
for (const f of ['index.html', 'style.css', 'site.js', 'favicon.svg', 'social.jpg']) cpSync(`${root}/site/${f}`, `${out}/${f}`);
for (const f of ['session.js', 'provenance.js', 'policy.js', 'destinations.js', 'text.js']) cpSync(`${root}/src/${f}`, `${out}/engine/${f}`);
cpSync(`${root}/docs/dashboard.jpg`, `${out}/dashboard.jpg`);
console.log('Built _site');
