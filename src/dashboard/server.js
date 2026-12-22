// Local dashboard. Binds to loopback only and needs the key printed at startup.
import { createServer } from 'node:http';
import { readFileSync } from 'node:fs';
import { randomBytes, timingSafeEqual } from 'node:crypto';

const asset = (name, type) => ({ type, body: readFileSync(new URL(name, import.meta.url)) });

export function startDashboard({ store, port = 4747, key = randomBytes(24).toString('base64url') }) {
  const assets = {
    '/': asset('index.html', 'text/html; charset=utf-8'),
    '/app.js': asset('app.js', 'text/javascript; charset=utf-8'),
    '/map.js': asset('map.js', 'text/javascript; charset=utf-8'),
    '/style.css': asset('style.css', 'text/css; charset=utf-8'),
  };
  const expected = Buffer.from(`Bearer ${key}`);
  const authorised = (req) => {
    const got = Buffer.from(req.headers.authorization ?? '');
    return got.length === expected.length && timingSafeEqual(got, expected);
  };

  const server = createServer(async (req, res) => {
    const send = (status, body, type = 'application/json') => {
      res.writeHead(status, {
        'Content-Type': type, 'Cache-Control': 'no-store', 'X-Content-Type-Options': 'nosniff', 'Referrer-Policy': 'no-referrer',
        'Content-Security-Policy': "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src data:; frame-ancestors 'none'; base-uri 'none'; form-action 'none'",
      });
      res.end(Buffer.isBuffer(body) ? body : JSON.stringify(body));
    };
    try {
      // Stops other websites reaching this server through a rebound DNS name.
      const { port: actual } = server.address();
      if (![`127.0.0.1:${actual}`, `localhost:${actual}`].includes(req.headers.host)) return send(403, { error: 'Wrong host' });
      const url = new URL(req.url, 'http://localhost');
      if (req.method === 'GET' && Object.hasOwn(assets, url.pathname)) return send(200, assets[url.pathname].body, assets[url.pathname].type);
      if (!authorised(req)) return send(401, { error: 'Missing or wrong access key' });

      if (req.method === 'GET' && url.pathname === '/api/state') {
        const sessions = store.sessions();
        const session = url.searchParams.get('session') || sessions[0]?.id;
        const after = Number(url.searchParams.get('after')) || 0;
        return send(200, { sessions, session, pending: store.pending(), events: session ? store.events({ session, after }) : [] });
      }
      if (req.method === 'GET' && url.pathname === '/api/verify') return send(200, store.verify());
      const match = /^\/api\/approvals\/([0-9a-f]+)$/.exec(url.pathname);
      if (req.method === 'POST' && match) {
        let body = '';
        for await (const chunk of req) { body += chunk; if (body.length > 1000) return send(413, { error: 'Too large' }); }
        let answer;
        try { ({ answer } = JSON.parse(body)); } catch { /* handled below */ }
        if (!['once', 'destination', 'denied'].includes(answer)) return send(400, { error: 'Unknown answer' });
        return store.resolve(match[1], answer, 'dashboard') ? send(200, { ok: true }) : send(409, { error: 'This request expired or was already answered' });
      }
      send(404, { error: 'Not found' });
    } catch (e) { send(500, { error: e.message }); }
  });
  return new Promise((resolve, reject) => {
    server.once('error', (e) => reject(e.code === 'EADDRINUSE' ? new Error(`Port ${port} is in use. Choose another with --port.`) : e));
    server.listen(port, '127.0.0.1', () => resolve({ key, url: `http://127.0.0.1:${server.address().port}/#${key}`, close: () => { server.close(); server.closeAllConnections(); } }));
  });
}
