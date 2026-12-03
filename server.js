'use strict';
// Servidor del intercambio navideño. Sin dependencias: solo Node >= 20.
// Variables:
//   ADMIN_PASSWORD  contraseña del organizador (obligatoria para entrar al panel)
//   PORT            puerto (Railway lo pone solo)
//   RAILWAY_VOLUME_MOUNT_PATH / DATA_DIR  carpeta donde se guardan los datos
const http = require('node:http');
const fs = require('node:fs');
const fsp = require('node:fs/promises');
const path = require('node:path');
const crypto = require('node:crypto');

// Para pruebas locales también acepta --admin-password=… y --port=…
const arg = k => (process.argv.find(a => a.startsWith(`--${k}=`)) || '').slice(k.length + 3);
const ADMIN_PASSWORD = process.env.ADMIN_PASSWORD || arg('admin-password') || '';
const PORT = +process.env.PORT || +arg('port') || 3000;
const DATA_DIR = path.resolve(process.env.DATA_DIR || process.env.RAILWAY_VOLUME_MOUNT_PATH || path.join(__dirname, 'data'));
const PUBLIC = path.join(__dirname, 'public');
const STORE = path.join(DATA_DIR, 'store.json');
const SESSION_DAYS = 30;
const MAX_BODY = 200 * 1024;

fs.mkdirSync(DATA_DIR, { recursive: true });

/* ---------- almacenamiento: un JSON escrito de forma atómica ---------- */
let store = { docs: {}, salt: '' };
try { store = JSON.parse(fs.readFileSync(STORE, 'utf8')); } catch (e) { if (e.code !== 'ENOENT') { console.error('No se pudo leer store.json', e); process.exit(1); } }
if (!store.docs || typeof store.docs !== 'object') store.docs = {};
if (!store.salt) store.salt = crypto.randomBytes(32).toString('hex');
let writing = Promise.resolve();
function persist(){
  const text = JSON.stringify(store);
  writing = writing.then(async () => {
    const tmp = STORE + '.' + process.pid + '.tmp';
    await fsp.writeFile(tmp, text);
    await fsp.rename(tmp, STORE);
  });
  return writing;
}
persist().catch(e => { console.error('No se pudo escribir en', DATA_DIR, e); process.exit(1); });

/* ---------- sesión del organizador ---------- */
const secret = () => crypto.createHash('sha256').update(store.salt + '\0' + ADMIN_PASSWORD).digest();
const sign = v => crypto.createHmac('sha256', secret()).update(v).digest('base64url');
const same = (a, b) => { const x = Buffer.from(String(a)), y = Buffer.from(String(b)); return x.length === y.length && crypto.timingSafeEqual(x, y); };
function makeToken(){ const exp = String(Date.now() + SESSION_DAYS * 864e5); return exp + '.' + sign(exp); }
function cookies(req){
  const out = {};
  for (const part of (req.headers.cookie || '').split(';')) { const i = part.indexOf('='); if (i > 0) out[part.slice(0, i).trim()] = part.slice(i + 1).trim(); }
  return out;
}
function isAdmin(req){
  if (!ADMIN_PASSWORD) return false;
  const t = cookies(req).ix_adm || '', i = t.indexOf('.');
  if (i < 0) return false;
  const exp = t.slice(0, i);
  return /^\d+$/.test(exp) && +exp > Date.now() && same(t.slice(i + 1), sign(exp));
}
const secureReq = req => (req.headers['x-forwarded-proto'] || '').split(',')[0].trim() === 'https';
function setSession(res, req, value, maxAge){
  res.setHeader('Set-Cookie', `ix_adm=${value}; Path=/; HttpOnly; SameSite=Strict; Max-Age=${maxAge}` + (secureReq(req) ? '; Secure' : ''));
}
function pwOk(given){
  const a = crypto.createHash('sha256').update(String(given)).digest(), b = crypto.createHash('sha256').update(ADMIN_PASSWORD).digest();
  return crypto.timingSafeEqual(a, b);
}

/* límite de intentos de contraseña: 8 por IP cada 15 minutos */
const tries = new Map();
const ipOf = req => (req.headers['x-forwarded-for'] || '').split(',')[0].trim() || req.socket.remoteAddress || '?';
function limited(ip){
  const now = Date.now(), t = (tries.get(ip) || []).filter(x => now - x < 15 * 60e3);
  tries.set(ip, t);
  return t.length >= 8;
}
setInterval(() => { const now = Date.now(); for (const [k, v] of tries) if (!v.some(x => now - x < 15 * 60e3)) tries.delete(k); }, 10 * 60e3).unref();

/* ---------- reglas de acceso a documentos ---------- */
// pub/info y draw/<id>: los lee cualquiera, solo el organizador escribe.
// private/admin: solo el organizador (elecciones a mano y códigos).
function rule(p){
  if (p === 'pub/info') return 'public';
  if (/^draw\/p[a-z0-9]{1,24}$/.test(p)) return 'public';
  if (p === 'private/admin') return 'admin';
  return null;
}

/* ---------- utilidades HTTP ---------- */
const TYPES = { '.html': 'text/html; charset=utf-8', '.js': 'text/javascript; charset=utf-8', '.css': 'text/css; charset=utf-8', '.webp': 'image/webp', '.png': 'image/png', '.jpg': 'image/jpeg', '.svg': 'image/svg+xml', '.ico': 'image/x-icon', '.json': 'application/json', '.txt': 'text/plain; charset=utf-8' };
let CSP = '';
function buildCsp(){
  const html = fs.readFileSync(path.join(PUBLIC, 'index.html'), 'utf8');
  const hashes = [...html.matchAll(/<script>([\s\S]*?)<\/script>/g)].map(m => `'sha256-${crypto.createHash('sha256').update(m[1]).digest('base64')}'`);
  CSP = ["default-src 'self'", `script-src 'self' ${hashes.join(' ')}`, "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com", "font-src https://fonts.gstatic.com", "img-src 'self' data: blob:", "connect-src 'self'", "media-src 'none'", "object-src 'none'", "base-uri 'none'", "form-action 'self'", "frame-ancestors 'none'"].join('; ');
}
buildCsp();
function baseHeaders(res){
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('Referrer-Policy', 'no-referrer');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Permissions-Policy', 'camera=(), microphone=(), geolocation=()');
}
function json(res, code, obj){
  res.writeHead(code, { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' });
  res.end(JSON.stringify(obj));
}
function readBody(req){
  return new Promise((resolve, reject) => {
    let size = 0; const chunks = [];
    req.on('data', c => { size += c.length; if (size > MAX_BODY) { reject(Object.assign(new Error('big'), { code: 413 })); req.destroy(); } else chunks.push(c); });
    req.on('end', () => { try { resolve(chunks.length ? JSON.parse(Buffer.concat(chunks).toString('utf8')) : {}); } catch (e) { reject(Object.assign(new Error('json'), { code: 400 })); } });
    req.on('error', reject);
  });
}
// Las escrituras piden un encabezado propio y el mismo origen: así otra página no puede mandarlas.
function sameOrigin(req){
  if (req.headers['x-requested-with'] !== 'ix') return false;
  const o = req.headers.origin;
  if (!o) return true;
  try { return new URL(o).host === req.headers.host; } catch (e) { return false; }
}

/* ---------- API ---------- */
async function api(req, res, url){
  const route = url.pathname;
  if (route === '/api/me' && req.method === 'GET') return json(res, 200, { admin: isAdmin(req), configured: !!ADMIN_PASSWORD });

  if (req.method !== 'GET' && !sameOrigin(req)) return json(res, 403, { error: 'origin' });

  if (route === '/api/login' && req.method === 'POST') {
    if (!ADMIN_PASSWORD) return json(res, 503, { error: 'not_configured' });
    const ip = ipOf(req);
    if (limited(ip)) return json(res, 429, { error: 'too_many' });
    const body = await readBody(req);
    if (typeof body.password !== 'string' || !pwOk(body.password)) {
      tries.get(ip).push(Date.now());
      await new Promise(r => setTimeout(r, 400));
      return json(res, 401, { error: 'wrong' });
    }
    tries.delete(ip);
    setSession(res, req, makeToken(), SESSION_DAYS * 86400);
    return json(res, 200, { admin: true });
  }
  if (route === '/api/logout' && req.method === 'POST') { setSession(res, req, '', 0); return json(res, 200, { admin: false }); }

  if (route === '/api/doc') {
    const p = url.searchParams.get('path') || '', r = rule(p);
    if (!r) return json(res, 404, { error: 'path' });
    const admin = isAdmin(req);
    if (req.method === 'GET') {
      if (r === 'admin' && !admin) return json(res, 403, { error: 'denied' });
      const d = store.docs[p];
      return json(res, 200, d === undefined ? { exists: false } : { exists: true, data: d });
    }
    if (!admin) return json(res, 403, { error: 'denied' });
    if (req.method === 'PUT') {
      const body = await readBody(req);
      if (!body || typeof body.data !== 'object' || body.data === null || Array.isArray(body.data)) return json(res, 400, { error: 'data' });
      store.docs[p] = body.data;
      await persist();
      return json(res, 200, { ok: true });
    }
    if (req.method === 'DELETE') {
      delete store.docs[p];
      await persist();
      return json(res, 200, { ok: true });
    }
  }
  return json(res, 404, { error: 'not_found' });
}

/* ---------- archivos estáticos ---------- */
async function serveStatic(req, res, url){
  if (req.method !== 'GET' && req.method !== 'HEAD') { res.writeHead(405, { Allow: 'GET, HEAD' }); return res.end(); }
  let rel;
  try { rel = decodeURIComponent(url.pathname); } catch (e) { res.writeHead(400); return res.end(); }
  if (rel.endsWith('/')) rel += 'index.html';
  const file = path.join(PUBLIC, path.normalize(rel));
  if (!file.startsWith(PUBLIC + path.sep)) { res.writeHead(403); return res.end(); }
  let st;
  try { st = await fsp.stat(file); } catch (e) { st = null; }
  if (!st || !st.isFile()) { res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8' }); return res.end('No encontrado'); }
  const ext = path.extname(file).toLowerCase();
  const headers = { 'Content-Type': TYPES[ext] || 'application/octet-stream', 'Content-Length': st.size };
  if (ext === '.html') { headers['Cache-Control'] = 'no-cache'; headers['Content-Security-Policy'] = CSP; }
  else headers['Cache-Control'] = 'public, max-age=604800';
  res.writeHead(200, headers);
  if (req.method === 'HEAD') return res.end();
  fs.createReadStream(file).pipe(res);
}

const server = http.createServer(async (req, res) => {
  baseHeaders(res);
  if (secureReq(req)) res.setHeader('Strict-Transport-Security', 'max-age=31536000');
  let url;
  try { url = new URL(req.url, 'http://x'); } catch (e) { res.writeHead(400); return res.end(); }
  try {
    if (url.pathname === '/healthz') return json(res, 200, { ok: true });
    if (url.pathname.startsWith('/api/')) return await api(req, res, url);
    if (url.pathname === '/favicon.ico') url.pathname = '/apple-touch-icon.png';
    return await serveStatic(req, res, url);
  } catch (e) {
    const code = e && (e.code === 413 || e.code === 400) ? e.code : 500;
    if (code === 500) console.error(e);
    if (!res.headersSent) json(res, code, { error: 'server' }); else res.end();
  }
});
server.listen(PORT, () => {
  console.log(`Intercambio listo en el puerto ${PORT}. Datos en ${DATA_DIR}.`);
  if (!ADMIN_PASSWORD) console.warn('Falta ADMIN_PASSWORD: nadie puede entrar al panel del organizador hasta que la pongas.');
});
const stop = () => server.close(() => writing.finally(() => process.exit(0)));
process.on('SIGTERM', stop); process.on('SIGINT', stop);
