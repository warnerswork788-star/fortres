'use strict';
// Test fixture: an Express app behind the Fortress middleware that relays every request (and WebSocket) it is
// allowed to see to the echo upstream, so the forward-auth attacks (FA01-FA19) can check what got through.
// env: PORT, ECHO_PORT, FORTRESS_URL, EXPRESS_PATH (where `express` is installed)
const http = require('http');
const net = require('net');
const path = require('path');
const express = require(process.env.EXPRESS_PATH || 'express');
const fortress = require(path.join(__dirname, '..', 'integrations', 'fortress.js'));

const ECHO = Number(process.env.ECHO_PORT);
const guard = fortress({ url: process.env.FORTRESS_URL, trustedProxies: ['127.0.0.1/32'] });
const app = express();
app.use(guard);
app.use((req, res) => {
  const p = http.request({ host: '127.0.0.1', port: ECHO, method: req.method, path: req.originalUrl, headers: req.headers });
  p.on('response', (r) => { res.writeHead(r.statusCode, r.headers); r.pipe(res); });
  p.on('error', () => { if (!res.headersSent) res.writeHead(502); res.end(); });
  req.pipe(p);
});
const server = http.createServer(app);
server.on('upgrade', (req, socket, head) => guard.upgrade(req, socket, () => {
  const up = net.connect(ECHO, '127.0.0.1', () => {
    let s = req.method + ' ' + req.url + ' HTTP/1.1\r\n';
    for (const [k, v] of Object.entries(req.headers)) s += k + ': ' + v + '\r\n';
    up.write(s + '\r\n');
    up.write(head);
    socket.pipe(up).pipe(socket);
  });
  up.on('error', () => socket.destroy());
  socket.on('error', () => up.destroy());
}));
server.listen(Number(process.env.PORT), '127.0.0.1', () => console.log('ready'));
