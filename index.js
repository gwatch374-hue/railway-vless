'use strict';
const http = require('http');
const net = require('net');
const dgram = require('dgram');
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');

const PORT = parseInt(process.env.PORT || '8080', 10);
const UUID = (process.env.UUID || '').trim().toLowerCase();
const WS_PATH = process.env.WS_PATH || '/ws';

// Node hosts are filled in after the Railway domains exist (step 4).
// UUID stays in Railway env vars, never in this public repo.
let NODES = [];
try {
  NODES = JSON.parse(fs.readFileSync(path.join(__dirname, 'nodes.json'), 'utf8'));
} catch (_) { NODES = []; }
if (process.env.US_HOST || process.env.SG_HOST) {
  NODES = [
    process.env.US_HOST && { host: process.env.US_HOST, name: '美国加利福尼亚机房' },
    process.env.SG_HOST && { host: process.env.SG_HOST, name: '新加坡机房' },
  ].filter(Boolean);
}

function uuidToBytes(u) {
  const hex = u.replace(/-/g, '');
  if (!/^[0-9a-f]{32}$/.test(hex)) return null;
  return Buffer.from(hex, 'hex');
}
const UUID_BYTES = uuidToBytes(UUID);

function subBody() {
  const lines = NODES.map((n) => {
    const q = new URLSearchParams({
      encryption: 'none', security: 'tls', type: 'ws',
      host: n.host, sni: n.host, path: WS_PATH,
    });
    return `vless://${UUID}@${n.host}:443?${q.toString()}#${encodeURIComponent(n.name)}`;
  });
  return Buffer.from(lines.join('\n'), 'utf8').toString('base64');
}

const server = http.createServer((req, res) => {
  const url = new URL(req.url, 'http://x');
  if (url.pathname === '/') {
    res.writeHead(200, { 'Content-Type': 'text/plain' });
    res.end('ok');
  } else if (url.pathname === '/sub') {
    res.writeHead(200, { 'Content-Type': 'text/plain; charset=utf-8' });
    res.end(subBody());
  } else {
    res.writeHead(404, { 'Content-Type': 'text/plain' });
    res.end('not found');
  }
});

// ---------- WebSocket (RFC6455, server side, no deps) ----------
function wsAccept(key) {
  return crypto.createHash('sha1')
    .update(key + '258EAFA5-E914-47DA-95CA-C5AB0DC85B11')
    .digest('base64');
}
function wsFrame(opcode, payload) {
  const len = payload.length;
  let head;
  if (len < 126) { head = Buffer.alloc(2); head[1] = len; }
  else if (len < 65536) { head = Buffer.alloc(4); head[1] = 126; head.writeUInt16BE(len, 2); }
  else { head = Buffer.alloc(10); head[1] = 127; head.writeBigUInt64BE(BigInt(len), 2); }
  head[0] = 0x80 | opcode;
  return Buffer.concat([head, payload]);
}

class WSConn {
  constructor(socket) {
    this.socket = socket;
    this.buf = Buffer.alloc(0);
    this.fragOp = null;
    this.fragParts = [];
    this.onMessage = null;
    this.onClose = null;
    this.closed = false;
    socket.on('data', (d) => this.feed(d));
    socket.on('close', () => this.emitClose());
    socket.on('error', () => this.emitClose());
  }
  emitClose() {
    if (this.closed) return;
    this.closed = true;
    if (this.onClose) this.onClose();
  }
  send(payload) {
    if (!this.closed && this.socket.writable) this.socket.write(wsFrame(0x2, payload));
  }
  close() {
    if (this.closed) return;
    this.closed = true;
    try {
      this.socket.write(wsFrame(0x8, Buffer.alloc(0)), () => this.socket.destroy());
    } catch (_) { this.socket.destroy(); }
    if (this.onClose) this.onClose();
  }
  feed(d) {
    this.buf = Buffer.concat([this.buf, d]);
    for (;;) {
      if (this.buf.length < 2) return;
      const b0 = this.buf[0], b1 = this.buf[1];
      const fin = (b0 & 0x80) !== 0;
      const op = b0 & 0x0f;
      const masked = (b1 & 0x80) !== 0;
      let len = b1 & 0x7f;
      let off = 2;
      if (len === 126) {
        if (this.buf.length < off + 2) return;
        len = this.buf.readUInt16BE(off); off += 2;
      } else if (len === 127) {
        if (this.buf.length < off + 8) return;
        len = Number(this.buf.readBigUInt64BE(off)); off += 8;
      }
      let mask = null;
      if (masked) {
        if (this.buf.length < off + 4) return;
        mask = this.buf.subarray(off, off + 4); off += 4;
      }
      if (this.buf.length < off + len) return;
      let payload = Buffer.from(this.buf.subarray(off, off + len));
      this.buf = this.buf.subarray(off + len);
      if (mask) for (let i = 0; i < payload.length; i++) payload[i] ^= mask[i & 3];

      if (op === 0x8) { this.close(); return; }
      if (op === 0x9) { if (this.socket.writable) this.socket.write(wsFrame(0xA, payload)); continue; }
      if (op === 0xA) continue;
      if (op === 0x0) {
        this.fragParts.push(payload);
        if (fin) {
          const msg = Buffer.concat(this.fragParts);
          this.fragParts = []; this.fragOp = null;
          if (this.onMessage) this.onMessage(msg);
        }
        continue;
      }
      // text or binary
      if (!fin) { this.fragOp = op; this.fragParts = [payload]; continue; }
      if (this.onMessage) this.onMessage(payload);
    }
  }
}

// ---------- VLESS ----------
function parseVlessHeader(buf) {
  // returns {consumed, command, port, host} or null if incomplete, throws on invalid
  if (buf.length < 1 + 16 + 1) return null;
  if (buf[0] !== 0) throw new Error('bad version');
  if (!UUID_BYTES || !buf.subarray(1, 17).equals(UUID_BYTES)) throw new Error('bad uuid');
  const addonLen = buf[17];
  let off = 18 + addonLen;
  if (buf.length < off + 1 + 2 + 1) return null;
  const command = buf[off]; off += 1;
  const port = buf.readUInt16BE(off); off += 2;
  const atyp = buf[off]; off += 1;
  let host;
  if (atyp === 1) {
    if (buf.length < off + 4) return null;
    host = [...buf.subarray(off, off + 4)].join('.'); off += 4;
  } else if (atyp === 2) {
    if (buf.length < off + 1) return null;
    const l = buf[off]; off += 1;
    if (buf.length < off + l) return null;
    host = buf.subarray(off, off + l).toString('utf8'); off += l;
  } else if (atyp === 3) {
    if (buf.length < off + 16) return null;
    const parts = [];
    for (let i = 0; i < 16; i += 2) parts.push(buf.readUInt16BE(off + i).toString(16));
    host = parts.join(':'); off += 16;
  } else throw new Error('bad atyp');
  return { consumed: off, command, port, host };
}

function handleVless(ws) {
  let stage = 'header';
  let pending = Buffer.alloc(0);
  let tcp = null;
  let udp = null;
  let udpTarget = null;
  let udpBuf = Buffer.alloc(0);
  let replied = false;

  const replyHeader = () => {
    if (!replied) { replied = true; ws.send(Buffer.from([0, 0])); }
  };

  ws.onClose = () => {
    if (tcp) tcp.destroy();
    if (udp) { try { udp.close(); } catch (_) {} }
  };

  ws.onMessage = (msg) => {
    try {
      if (stage === 'header') {
        pending = Buffer.concat([pending, msg]);
        const h = parseVlessHeader(pending);
        if (!h) return;
        const rest = pending.subarray(h.consumed);
        pending = Buffer.alloc(0);
        if (h.command === 1) {
          stage = 'tcp';
          tcp = net.connect(h.port, h.host, () => replyHeader());
          if (rest.length) tcp.write(rest); // buffered by net until connected, keeps order
          tcp.on('data', (d) => { replyHeader(); ws.send(d); });
          tcp.on('close', () => ws.close());
          tcp.on('error', () => ws.close());
          // queue client data until connected: net buffers writes pre-connect
          ws.onMessage = (m) => { if (tcp && !tcp.destroyed) tcp.write(m); };
          if (rest.length && tcp.connecting) { /* flushed on connect above */ }
        } else if (h.command === 2) {
          stage = 'udp';
          udpTarget = { port: h.port, host: h.host };
          udp = dgram.createSocket(net.isIPv6(h.host) ? 'udp6' : 'udp4');
          udp.on('message', (d) => {
            replyHeader();
            const head = Buffer.alloc(2);
            head.writeUInt16BE(d.length, 0);
            ws.send(Buffer.concat([head, d]));
          });
          udp.on('error', () => ws.close());
          const feedUdp = (chunk) => {
            udpBuf = Buffer.concat([udpBuf, chunk]);
            for (;;) {
              if (udpBuf.length < 2) return;
              const l = udpBuf.readUInt16BE(0);
              if (udpBuf.length < 2 + l) return;
              const pkt = udpBuf.subarray(2, 2 + l);
              udpBuf = udpBuf.subarray(2 + l);
              udp.send(pkt, udpTarget.port, udpTarget.host);
            }
          };
          ws.onMessage = feedUdp;
          if (rest.length) feedUdp(rest);
        } else {
          ws.close();
        }
      }
    } catch (_) {
      ws.close();
    }
  };
}

server.on('upgrade', (req, socket) => {
  const url = new URL(req.url, 'http://x');
  const key = req.headers['sec-websocket-key'];
  if (url.pathname !== WS_PATH || !key) { socket.destroy(); return; }
  socket.write(
    'HTTP/1.1 101 Switching Protocols\r\n' +
    'Upgrade: websocket\r\nConnection: Upgrade\r\n' +
    `Sec-WebSocket-Accept: ${wsAccept(key)}\r\n\r\n`
  );
  socket.setNoDelay(true);
  handleVless(new WSConn(socket));
});

server.listen(PORT, '0.0.0.0', () => {
  console.log(`listening on ${PORT}`);
});
