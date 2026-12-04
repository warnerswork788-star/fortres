'use strict';
/**
 * Fortress as drop-in middleware for Node (Express, Connect, plain http). No dependencies; copy this one file.
 *
 *   const fortress = require('./fortress');
 *   const guard = fortress({ url: 'http://127.0.0.1:8000' });
 *   app.use(guard);                                   // FIRST, before body parsers, static files and routes
 *   server.on('upgrade', (req, socket, head) =>      // WebSockets (ws, socket.io, ...): judge the handshake too
 *     guard.upgrade(req, socket, () => wss.handleUpgrade(req, socket, head, ...)));
 *
 * Run Fortress next to your app with FORWARD_AUTH=nginx TRUSTED_PROXIES=127.0.0.1 (it never needs a public port).
 * Every request is described to Fortress (/.fortress/auth) before your app sees it, like nginx's auth_request:
 *   allowed       -> next(), with x-fortress-verified / x-fortress-crawler / x-fortress-auth set by Fortress (never the
 *                    client's copies) and x-forwarded-for / x-real-ip set to the real client
 *   no session    -> the "Checking your browser" page        refused -> 403 / 429 / ...
 *   Fortress down -> 503 (fail closed)
 * /.fortress/* is passed to Fortress; /.fortress/auth is never reachable from outside.
 *
 * Options: url, trustedProxies (CIDRs of your own load balancer/CDN), maxBody (bytes, default 10 MiB), timeout (ms).
 */
const http = require('http');
const https = require('https');
const net = require('net');

const SEC = '/.fortress/';
const AUTH = '/.fortress/auth';
const SEC_BODY_MAX = 64 * 1024;
const RESP_MAX = 2 * 1024 * 1024;
const RESP_MAX_HEADERS = 100;   // a Fortress answer has a handful; more is a broken answer
const DESCRIBE = new Set(['x-original-uri', 'x-original-url', 'x-original-method', 'x-forwarded-uri',
  'x-forwarded-method', 'x-forwarded-host', 'x-forwarded-for', 'x-forwarded-proto', 'x-forwarded-port',
  'x-forwarded-prefix', 'x-real-ip', 'forwarded', 'host']);
const HOP = new Set(['connection', 'keep-alive', 'proxy-connection', 'te', 'trailer', 'transfer-encoding',
  'content-length', 'expect', 'http2-settings', 'proxy-authorization']);
const TO_APP_DROP = ['x-fortress-verified', 'x-fortress-crawler', 'x-fortress-auth', 'x-original-url', 'x-original-uri',
  'x-original-method', 'x-rewrite-url', 'x-http-method-override', 'x-http-method', 'x-method-override', 'forwarded',
  'true-client-ip', 'x-client-ip', 'x-forwarded-for', 'x-real-ip'];
const FROM_FORTRESS = ['x-fortress-verified', 'x-fortress-crawler', 'x-fortress-auth'];
const RESP_DROP = new Set(['connection', 'keep-alive', 'transfer-encoding', 'content-length', 'trailer', 'upgrade']);

function plainAddr(a) {
  if (!a) return null;
  a = String(a).trim().replace(/^\[|\]$/g, '');
  if (a.toLowerCase().startsWith('::ffff:') && net.isIPv4(a.slice(7))) a = a.slice(7);
  return net.isIP(a) ? a : null;
}

function makeTrusted(cidrs) {
  const list = new net.BlockList();
  let any = false;
  for (const c of cidrs || []) {
    const [a, bits] = String(c).trim().split('/');
    const addr = plainAddr(a);
    if (!addr) throw new Error('fortress: bad trustedProxies entry ' + c);
    const type = net.isIPv6(addr) ? 'ipv6' : 'ipv4';
    list.addSubnet(addr, bits === undefined ? (type === 'ipv6' ? 128 : 32) : Number(bits), type);
    any = true;
  }
  return { any, has: (a) => !!a && list.check(a, net.isIPv6(a) ? 'ipv6' : 'ipv4') };
}

/** The visitor's address: the peer, or the right-most X-Forwarded-For hop your own trusted proxies didn't add. */
function clientIp(peer, xff, trusted) {
  const p = plainAddr(peer);
  if (!p || !trusted.has(p)) return p || '127.0.0.1';
  let ip = p;
  const hops = String(xff || '').split(',').map((s) => s.trim()).filter(Boolean).reverse();
  for (const h of hops) {
    const a = plainAddr(h);
    if (!a) break;
    ip = a;
    if (!trusted.has(a)) break;
  }
  return ip;
}

const clean = (v) => !/[\r\n\0]/.test(v);

function headerList(req, drop) {
  const out = {};
  for (const [k, v] of Object.entries(req.headers)) {
    if (drop(k)) continue;
    const val = Array.isArray(v) ? v.join(', ') : String(v);
    if (clean(val)) out[k] = val;
  }
  return out;
}

function route(path) {
  const p = path.toLowerCase();
  if (p === AUTH || p.startsWith(AUTH + '/')) return 'hidden';
  return path.startsWith(SEC) ? 'fortress' : null;
}

function decodedPath(url) {
  const raw = String(url || '/').split('?')[0];
  try { return decodeURIComponent(raw); } catch (e) { return raw; }
}

function fortress(opts = {}) {
  const u = new URL(opts.url || 'http://127.0.0.1:8000');
  if (!['http:', 'https:'].includes(u.protocol) || u.username || u.password) throw new Error('fortress: url must be http(s)://host:port');
  const mod = u.protocol === 'https:' ? https : http;
  const agent = new mod.Agent({ keepAlive: true, maxSockets: 256 });
  const trusted = makeTrusted(opts.trustedProxies);
  const maxBody = opts.maxBody === undefined ? 10 * 1024 * 1024 : Number(opts.maxBody);
  const timeout = opts.timeout === undefined ? 5000 : Number(opts.timeout);

  /** One request to Fortress; resolves {status, headers, body}, rejects if Fortress can't be asked. */
  function ask(method, path, headers, body) {
    return new Promise((resolve, reject) => {
      const r = mod.request({ host: u.hostname, port: u.port || (u.protocol === 'https:' ? 443 : 80), method, path,
        headers: body && body.length ? Object.assign({}, headers, { 'content-length': body.length }) : headers,
        agent, timeout, setHost: false }, (res) => {
        if (res.rawHeaders.length / 2 > RESP_MAX_HEADERS) { res.destroy(); reject(new Error('too many headers')); return; }
        const chunks = [];
        let n = 0;
        res.on('data', (c) => { n += c.length; if (n > RESP_MAX) { res.destroy(new Error('answer too large')); } else chunks.push(c); });
        res.on('end', () => resolve({ status: res.statusCode, headers: res.headers, body: Buffer.concat(chunks) }));
        res.on('error', reject);
      });
      r.on('timeout', () => r.destroy(new Error('fortress timeout')));
      r.on('error', reject);
      r.end(body && body.length ? body : undefined);
    });
  }

  function reply(res, status, headers, body) {
    if (res.headersSent) return res.destroy();
    const h = {};
    for (const [k, v] of Object.entries(headers || {})) if (!RESP_DROP.has(k)) h[k] = v;
    h['content-length'] = Buffer.byteLength(body);
    res.writeHead(status, h);
    res.end(body);
  }
  const unavailable = (res) => reply(res, 503, { 'content-type': 'text/plain; charset=utf-8', 'cache-control': 'no-store', 'retry-after': '5' }, 'Service unavailable.\n');
  const tooBig = (res) => reply(res, 413, { 'content-type': 'text/plain; charset=utf-8', connection: 'close' }, 'Request too large.\n');

  function refusal(res, verdict) {
    let real = parseInt(verdict.headers['x-fortress-status'] || verdict.status, 10);
    if (!(real >= 400 && real <= 599) || real === 401) real = 403;
    const h = { 'content-type': 'text/plain; charset=utf-8', 'cache-control': 'no-store' };
    if (/^\d+$/.test(verdict.headers['retry-after'] || '')) h['retry-after'] = verdict.headers['retry-after'];
    reply(res, real, h, real === 403 ? 'Access denied.\n' : (http.STATUS_CODES[real] || 'Refused') + '.\n');
  }

  function facts(req) {
    const ip = clientIp(req.socket && req.socket.remoteAddress, req.headers['x-forwarded-for'], trusted);
    const uri = req.originalUrl || req.url;
    return { ip, uri, host: req.headers.host || '', path: decodedPath(uri) };
  }
  const describe = (req, f, method) => Object.assign(headerList(req, (k) => DESCRIBE.has(k) || HOP.has(k) || k === 'upgrade'),
    { host: f.host, 'x-original-uri': f.uri, 'x-original-method': method, 'x-forwarded-for': f.ip });
  const toFortress = (req, f) => Object.assign(headerList(req, (k) => DESCRIBE.has(k) || HOP.has(k) || k === 'upgrade'),
    { host: f.host, 'x-forwarded-for': f.ip });

  function admit(req, f, verdict) {
    for (const k of TO_APP_DROP) delete req.headers[k];
    req.headers['x-forwarded-for'] = f.ip;
    req.headers['x-real-ip'] = f.ip;
    for (const k of FROM_FORTRESS) if (verdict.headers[k]) req.headers[k] = String(verdict.headers[k]);
  }

  function limitBody(req, res) {
    let left = maxBody;
    const emit = req.emit;
    req.emit = function (ev, chunk, ...rest) {      // counts whatever reads the body, without starting the flow
      if (ev === 'data' && chunk) {
        left -= chunk.length;
        if (left < 0) {
          req.emit = emit;
          if (!res.headersSent) tooBig(res);
          req.destroy();
          return false;
        }
      }
      return emit.call(this, ev, chunk, ...rest);
    };
  }

  function readSmall(req) {
    return new Promise((resolve, reject) => {
      const chunks = [];
      let n = 0;
      req.on('data', (c) => { n += c.length; if (n > SEC_BODY_MAX) { reject(new Error('too large')); req.destroy(); } else chunks.push(c); });
      req.on('end', () => resolve(Buffer.concat(chunks)));
      req.on('error', reject);
    });
  }

  async function middleware(req, res, next) {
    const f = facts(req);
    const where = route(f.path);
    if (where === 'hidden') return reply(res, 404, { 'content-type': 'text/plain; charset=utf-8' }, 'Not found.\n');
    const cl = req.headers['content-length'];
    if (cl !== undefined && (!/^\d+$/.test(cl) || Number(cl) > (where ? SEC_BODY_MAX : maxBody))) return tooBig(res);
    try {
      if (where === 'fortress') {
        let body;
        try { body = await readSmall(req); } catch (e) { return tooBig(res); }
        const a = await ask(req.method, f.uri, toFortress(req, f), body);
        return reply(res, a.status, a.headers, a.body);
      }
      const v = await ask('GET', AUTH, describe(req, f, req.method));
      if (v.status === 401) {                          // no session yet: the check page, as nginx's error_page does
        const p = await ask('GET', SEC + 'page', toFortress(req, f));
        return reply(res, p.status, p.headers, p.body);
      }
      if (v.status < 200 || v.status > 299) return refusal(res, v);
      admit(req, f, v);
      limitBody(req, res);
    } catch (e) {
      return unavailable(res);
    }
    return next();
  }

  /** Judge a WebSocket handshake ('upgrade' event). Calls allow() only if Fortress says yes. */
  middleware.upgrade = function upgrade(req, socket, allow) {
    const f = facts(req);
    const deny = (code, text) => {
      if (socket.writable) socket.end('HTTP/1.1 ' + code + ' ' + text + '\r\nConnection: close\r\nContent-Length: 0\r\n\r\n');
      socket.destroy();
    };
    if (route(f.path)) return deny(403, 'Forbidden');
    ask('GET', AUTH, describe(req, f, 'GET')).then((v) => {
      if (v.status < 200 || v.status > 299) return deny(403, 'Forbidden');
      admit(req, f, v);
      allow();
    }, () => deny(503, 'Service Unavailable'));
  };
  return middleware;
}

module.exports = fortress;
module.exports.clientIp = clientIp;
