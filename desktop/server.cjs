'use strict';

// Servidor de loopback de la app de escritorio. Sirve el Vite build local y
// reenvia SOLO rutas CyberShield al backend elegido, sin modificar FastAPI/CORS.
const http = require('node:http');
const https = require('node:https');
const fs = require('node:fs');
const path = require('node:path');

const API_ROOTS = new Set([
  'health', 'auth', 'dashboard', 'events', 'incidents', 'incident-assignments',
  'agents', 'servers', 'notifications', 'response-actions', 'devices',
  'device-trust', 'sessions', 'protections', 'lab', 'intelligence',
  'integrations', 'protection-proposals',
]);
const MIME = {
  '.html': 'text/html; charset=utf-8', '.js': 'text/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8', '.svg': 'image/svg+xml',
  '.png': 'image/png', '.ico': 'image/x-icon', '.webp': 'image/webp',
  '.woff': 'font/woff', '.woff2': 'font/woff2', '.json': 'application/json; charset=utf-8',
};
const CSP = [
  "default-src 'self'", "base-uri 'self'", "form-action 'self'", "object-src 'none'",
  "frame-ancestors 'none'", "script-src 'self'",
  "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com",
  "font-src 'self' data: https://fonts.gstatic.com",
  "img-src 'self' data: https:", "connect-src 'self'",
].join('; ');

function safeConfig(raw) {
  if (typeof raw !== 'string' || raw.length > 300) throw new Error('Dirección de servidor inválida.');
  let url;
  try { url = new URL(raw.trim()); } catch { throw new Error('Introduce una URL válida.'); }
  if (!['http:', 'https:'].includes(url.protocol)) throw new Error('Usa http o https.');
  if (url.username || url.password || url.search || url.hash || url.pathname !== '/') {
    throw new Error('Usa únicamente la dirección base del backend, sin rutas ni contraseñas.');
  }
  const loopback = ['127.0.0.1', 'localhost', '[::1]'].includes(url.hostname.toLowerCase());
  if (url.protocol === 'http:' && !loopback) {
    throw new Error('Para servidores remotos usa HTTPS con certificado válido.');
  }
  return url.origin;
}

function reply(res, code, body, type = 'text/plain; charset=utf-8') {
  res.writeHead(code, { 'Content-Type': type, 'Cache-Control': 'no-store', 'X-Content-Type-Options': 'nosniff' });
  res.end(body);
}

function createServer({ rendererDir, getBackendUrl, port = 47865 }) {
  let selfOrigin = '';
  const server = http.createServer((req, res) => {
    const host = req.headers.host || '';
    if (host !== selfOrigin.slice('http://'.length)) {
      return reply(res, 403, 'Solicitud no autorizada.');
    }
    const origin = req.headers.origin;
    if (origin && origin !== selfOrigin) return reply(res, 403, 'Origen no autorizado.');
    if (req.headers['sec-fetch-site'] === 'cross-site') return reply(res, 403, 'Origen no autorizado.');
    let incoming;
    try { incoming = new URL(req.url, selfOrigin); }
    catch { return reply(res, 400, 'Ruta inválida.'); }
    const pathname = incoming.pathname;
    const firstSegment = pathname.split('/')[1];
    if (API_ROOTS.has(firstSegment)) {
      let endpoint;
      try { endpoint = safeConfig(getBackendUrl()); }
      catch { return reply(res, 503, JSON.stringify({ detail: 'Configura la conexión con CyberShield.' }), 'application/json'); }
      const target = new URL(pathname + incoming.search, endpoint);
      const transport = target.protocol === 'https:' ? https : http;
      const headers = { ...req.headers, host: target.host };
      delete headers.origin;
      delete headers.referer;
      delete headers['sec-fetch-site'];
      delete headers['sec-fetch-mode'];
      delete headers['sec-fetch-dest'];
      delete headers['sec-fetch-user'];
      const upstream = transport.request(target, {
        method: req.method, headers, timeout: 10 * 60 * 1000,
      }, (upRes) => {
        // No se reescribe ni guarda el contenido del backend: tokens,
        // informes y archivos ZIP viajan en memoria durante la peticion.
        const out = { ...upRes.headers, 'x-content-type-options': 'nosniff' };
        delete out['access-control-allow-origin'];
        res.writeHead(upRes.statusCode || 502, out);
        upRes.pipe(res);
      });
      upstream.on('timeout', () => upstream.destroy(new Error('Tiempo agotado')));
      upstream.on('error', () => {
        if (!res.headersSent) reply(res, 502, JSON.stringify({ detail: 'Backend CyberShield no disponible.' }), 'application/json');
        else res.destroy();
      });
      req.on('aborted', () => upstream.destroy());
      req.pipe(upstream);
      return;
    }
    if (req.method !== 'GET' && req.method !== 'HEAD') return reply(res, 405, 'Método no permitido.');
    if (pathname !== '/' && pathname !== '/index.html' && !/^\/assets\/[\w.-]+$/.test(pathname)) {
      return reply(res, 404, 'Recurso no encontrado.');
    }
    const file = path.join(rendererDir, pathname === '/' ? 'index.html' : pathname.replace(/^\//, ''));
    fs.stat(file, (err, st) => {
      if (err || !st.isFile()) return reply(res, 404, 'Recurso no encontrado.');
      res.writeHead(200, {
        'Content-Type': MIME[path.extname(file)] || 'application/octet-stream',
        'Content-Security-Policy': CSP,
        'X-Content-Type-Options': 'nosniff',
        'Cache-Control': pathname === '/' || pathname === '/index.html' ? 'no-store' : 'public, max-age=3600',
      });
      if (req.method === 'HEAD') return res.end();
      fs.createReadStream(file).on('error', () => res.destroy()).pipe(res);
    });
  });
  return {
    listen: () => new Promise((resolve, reject) => {
      server.once('error', reject);
      server.listen(port, '127.0.0.1', () => {
        selfOrigin = `http://127.0.0.1:${server.address().port}`;
        resolve(selfOrigin);
      });
    }),
    close: () => new Promise((resolve) => server.close(resolve)),
  };
}

module.exports = { createServer, safeConfig };
