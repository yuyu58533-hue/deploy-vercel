#!/usr/bin/env node

const os = require('os');
const http = require('http');
const fs = require('fs');
const net = require('net');
const dns = require('dns');
const path = require('path');
const https = require('https');
const crypto = require('crypto');
const { Buffer } = require('buffer');
const axios = require('axios');
const si = require('systeminformation');
const grpc = require('@grpc/grpc-js');
const { spawn } = require('child_process');
const protoLoader = require('@grpc/proto-loader');
const { WebSocket, createWebSocketStream } = require('ws');
const { Duplex } = require('stream');

// ========================== 环境变量配置 ==========================
const UUID = process.env.UUID || 'd1cf4b9c-3e57-085d-b34a-797fcf601381';
const NEZHA_SERVER = process.env.NEZHA_SERVER || '';
const NEZHA_KEY = process.env.NEZHA_KEY || '';             
const DOMAIN = process.env.DOMAIN || 'your-domain.com';    
const AUTO_ACCESS = process.env.AUTO_ACCESS || false;      
const SUB_PATH = process.env.SUB_PATH || 'vercel';           
const NAME = process.env.NAME || 'Vercel';                       
function intEnv(name, def) { const v = parseInt(process.env[name], 10); return Number.isFinite(v) && v > 0 ? v : def; }
const PORT = intEnv('PORT', intEnv('SERVER_PORT', 3000));  // 部分平台用 SERVER_PORT 注入监听端口，PORT 优先

// NZ-Agent
const AGENT_VERSION = 'nodejs-9.9.9';
const REPORT_DELAY = 4;
const RETRY_DELAY = 10000;
const IP_REPORT_PERIOD = 1800;
const NETWORK_TIMEOUT = 8000;

// 日志控制 
const SHOW_LOG = !!(process.env.SHOW_LOG);
function log(...args) { if (SHOW_LOG) console.log(...args); }
function logErr(...args) { if (SHOW_LOG) console.error(...args); }
function logWarn(...args) { if (SHOW_LOG) console.warn(...args); }

// 辅助工具
const WSPATH = process.env.WSPATH || UUID.slice(0, 8);
const HUPATH = process.env.HUPATH || (WSPATH + '-hu');     // HTTPUpgrade 路径（VLESS/Trojan）
const SSPATH = process.env.SSPATH || (WSPATH + '-ss');     // SS-AEAD 路径（aes-128-gcm over WS）
const XHPATH = process.env.XHPATH || (WSPATH + '-xh');     // XHTTP 路径（VLESS，mode auto，H2/H3 共用）
const TLS_PORTS = new Set([443, 2053, 2083, 2087, 2096, 8443]); // NZ-TLS
let uuid = UUID.replace(/-/g, ""), CurrentDomain = DOMAIN, Tls = 'tls', CurrentPort = 443, ISP = '';
// SS-AEAD 密码：与 nodejs-argo 同款派生，base64(sha256('ss-key:' + UUID) 前 16 字节)
const SS_PASSWORD = Buffer.from(crypto.createHash('sha256').update('ss-key:' + UUID).digest().slice(0, 16)).toString('base64');
const DNS_SERVERS = ['8.8.4.4', '1.1.1.1'];
const BLOCKED_DOMAINS = [
  'speedtest.net', 'fast.com', 'speedtest.cn', 'speed.cloudflare.com', 'speedof.me',
   'testmy.net', 'bandwidth.place', 'speed.io', 'librespeed.org', 'speedcheck.org'
];

//  TLS 检测
function shouldUseTLS(server) {
    const parts = server.split(':');
    if (parts.length < 2) return false;
    const port = parseInt(parts[parts.length - 1], 10);
    return TLS_PORTS.has(port);
}

// block speedtest domains
function isBlockedDomain(host) {
  if (!host) return false;
  const hostLower = host.toLowerCase();
  return BLOCKED_DOMAINS.some(blocked => {
    return hostLower === blocked || hostLower.endsWith('.' + blocked);
  });
}

// 获取isp
async function getisp() {
  try {
    const res = await axios.get('https://api.ip.sb/geoip', { headers: { 'User-Agent': 'Mozilla/5.0', timeout: 3000 }});
    const data = res.data;
    ISP = `${data.country_code}-${data.isp}`.replace(/ /g, '_');
  } catch (e) {
    try {
      const res2 = await axios.get('http://ip-api.com/json', { headers: { 'User-Agent': 'Mozilla/5.0', timeout: 3000 }});
      const data2 = res2.data;
      ISP = `${data2.countryCode}-${data2.org}`.replace(/ /g, '_');
    } catch (e2) {
      ISP = 'Unknown';
    }
  }
}

// 获取ip
async function getip() {
  if (!DOMAIN || DOMAIN === 'your-domain.com') {
      try {
          const res = await axios.get('https://api-ipv4.ip.sb/ip', { timeout: 5000 });
          const ip = res.data.trim();
          CurrentDomain = ip, Tls = 'none', CurrentPort = PORT;
      } catch (e) {
          console.error('Failed to get IP', e.message);
          CurrentDomain = 'change-your-domain.com', Tls = 'tls', CurrentPort = 443;
      }
  } else {
      CurrentDomain = DOMAIN, Tls = 'tls', CurrentPort = 443;
  }
}

// HTTP 路由
const httpServer = http.createServer(async (req, res) => {
  const pathname0 = (req.url || '').split('?')[0];
  if (pathname0 === `/${XHPATH}` || pathname0.startsWith(`/${XHPATH}/`)) { handleXhttp(req, res); return; }
  if (req.url === '/') {
    const filePath = path.join(__dirname, 'index.html');
    fs.readFile(filePath, 'utf8', (err, content) => {
      if (err) {
        res.writeHead(200, { 'Content-Type': 'text/html' });
        res.end('Hello world!');
        return;
      }
      res.writeHead(200, { 'Content-Type': 'text/html' });
      res.end(content);
    });
    return;
  } else if (req.url === `/${SUB_PATH}`) {
    await getisp();await getip();
    const namePart = NAME ? `${NAME}-${ISP}` : ISP;
    const tlsParam = Tls === 'tls' ? 'tls' : 'none';
    const ssTlsParam = Tls === 'tls' ? 'tls;' : '';
    const vlsURL = `vless://${UUID}@${CurrentDomain}:${CurrentPort}?encryption=none&security=${tlsParam}&sni=${CurrentDomain}&fp=chrome&type=ws&host=${CurrentDomain}&path=%2F${WSPATH}#${namePart}`;
    const troURL = `trojan://${UUID}@${CurrentDomain}:${CurrentPort}?security=${tlsParam}&sni=${CurrentDomain}&fp=chrome&type=ws&host=${CurrentDomain}&path=%2F${WSPATH}#${namePart}`;
    const ssMethodPassword = Buffer.from(`none:${UUID}`).toString('base64');
    const ssURL = `ss://${ssMethodPassword}@${CurrentDomain}:${CurrentPort}?plugin=v2ray-plugin;mode%3Dwebsocket;host%3D${CurrentDomain};path%3D%2F${WSPATH};${ssTlsParam}sni%3D${CurrentDomain};skip-cert-verify%3Dtrue;mux%3D0#${namePart}`;
    const vlsHuURL = `vless://${UUID}@${CurrentDomain}:${CurrentPort}?encryption=none&security=${tlsParam}&sni=${CurrentDomain}&fp=chrome&type=httpupgrade&host=${CurrentDomain}&path=%2F${HUPATH}#${namePart}-HTTPUpgrade`;
    const troHuURL = `trojan://${UUID}@${CurrentDomain}:${CurrentPort}?security=${tlsParam}&sni=${CurrentDomain}&fp=chrome&type=httpupgrade&host=${CurrentDomain}&path=%2F${HUPATH}#${namePart}-HTTPUpgrade`;
    const vlsXhH2URL = `vless://${UUID}@${CurrentDomain}:${CurrentPort}?encryption=none&security=${tlsParam}&sni=${CurrentDomain}&fp=chrome&type=xhttp&host=${CurrentDomain}&path=%2F${XHPATH}&mode=auto&alpn=h2#${namePart}-XHTTP-H2`;
    const vlsXhH3URL = `vless://${UUID}@${CurrentDomain}:${CurrentPort}?encryption=none&security=${tlsParam}&sni=${CurrentDomain}&fp=chrome&type=xhttp&host=${CurrentDomain}&path=%2F${XHPATH}&mode=auto&alpn=h3#${namePart}-XHTTP-H3`;
    const ssAeadUserinfo = Buffer.from(`aes-128-gcm:${SS_PASSWORD}`).toString('base64');
    const ssAeadURL = `ss://${ssAeadUserinfo}@${CurrentDomain}:${CurrentPort}?plugin=v2ray-plugin;mode%3Dwebsocket;host%3D${CurrentDomain};path%3D%2F${SSPATH};${ssTlsParam}sni%3D${CurrentDomain};skip-cert-verify%3Dtrue;mux%3D0#${namePart}-SS`;
    const subscription = [vlsURL, troURL, ssURL, vlsHuURL, troHuURL, ssAeadURL, vlsXhH2URL, vlsXhH3URL].join('\n');
    const base64Content = Buffer.from(subscription).toString('base64');

    res.writeHead(200, { 'Content-Type': 'text/plain' });
    res.end(base64Content + '\n');
  } else {
    res.writeHead(404, { 'Content-Type': 'text/plain' });
    res.end('Not Found\n');
  }
});

// Custom DNS
function resolveHost(host) {
  return new Promise((resolve, reject) => {
    if (/^(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)$/.test(host)) {
      resolve(host);
      return;
    }
    let attempts = 0;
    function tryNextDNS() {
      if (attempts >= DNS_SERVERS.length) {
        reject(new Error(`Failed to resolve ${host} with all DNS servers`));
        return;
      }
      const dnsServer = DNS_SERVERS[attempts];
      attempts++;
      const dnsQuery = `https://dns.google/resolve?name=${encodeURIComponent(host)}&type=A`;
      axios.get(dnsQuery, {
        timeout: 5000,
        headers: { 'Accept': 'application/dns-json' }
      })
        .then(response => {
          const data = response.data;
          if (data.Status === 0 && data.Answer && data.Answer.length > 0) {
            const ip = data.Answer.find(record => record.type === 1);
            if (ip) { resolve(ip.data); return; }
          }
          tryNextDNS();
        })
        .catch(error => { tryNextDNS(); });
    }
    tryNextDNS();
  });
}

// VLE-SS处理（send/duplex 由调用方注入：WS 用 ws.send + WebSocketStream，HTTPUpgrade 用 socket.write + socket）
function handleVlsConnection(send, duplex, msg) {
  const [VERSION] = msg;
  const id = msg.slice(1, 17);
  if (!id.every((v, i) => v == parseInt(uuid.substr(i * 2, 2), 16))) return false;

  let i = msg.slice(17, 18).readUInt8() + 19;
  const port = msg.slice(i, i += 2).readUInt16BE(0);
  const ATYP = msg.slice(i, i += 1).readUInt8();
  const host = ATYP == 1 ? msg.slice(i, i += 4).join('.') :
    (ATYP == 2 ? new TextDecoder().decode(msg.slice(i + 1, i += 1 + msg.slice(i, i + 1).readUInt8())) :
      (ATYP == 3 ? msg.slice(i, i += 16).reduce((s, b, i, a) => (i % 2 ? s.concat(a.slice(i - 1, i + 1)) : s), []).map(b => b.readUInt16BE(0).toString(16)).join(':') : ''));

  if (isBlockedDomain(host)) { duplex.destroy(); return false; }
  send(Buffer.from([VERSION, 0]));
  resolveHost(host)
    .then(resolvedIP => {
      net.connect({ host: resolvedIP, port }, function () {
        this.write(msg.slice(i));
        duplex.on('error', () => { }).pipe(this).on('error', () => { }).pipe(duplex);
      }).on('error', () => { });
    })
    .catch(error => {
      net.connect({ host, port }, function () {
        this.write(msg.slice(i));
        duplex.on('error', () => { }).pipe(this).on('error', () => { }).pipe(duplex);
      }).on('error', () => { });
    });
  return true;
}

// Tro-jan处理（send/duplex 由调用方注入，见 handleVlsConnection）
function handleTrojConnection(send, duplex, msg) {
  try {
    if (msg.length < 58) return false;
    const receivedPasswordHash = msg.slice(0, 56).toString();
    const possiblePasswords = [UUID];
    let matchedPassword = null;
    for (const pwd of possiblePasswords) {
      const hash = crypto.createHash('sha224').update(pwd).digest('hex');
      if (hash === receivedPasswordHash) { matchedPassword = pwd; break; }
    }
    if (!matchedPassword) return false;
    let offset = 56;
    if (msg[offset] === 0x0d && msg[offset + 1] === 0x0a) offset += 2;
    const cmd = msg[offset];
    if (cmd !== 0x01) return false;
    offset += 1;
    const atyp = msg[offset];
    offset += 1;
    let host, port;
    if (atyp === 0x01) {
      host = msg.slice(offset, offset + 4).join('.'); offset += 4;
    } else if (atyp === 0x03) {
      const hostLen = msg[offset]; offset += 1;
      host = msg.slice(offset, offset + hostLen).toString(); offset += hostLen;
    } else if (atyp === 0x04) {
      host = msg.slice(offset, offset + 16).reduce((s, b, i, a) => (i % 2 ? s.concat(a.slice(i - 1, i + 1)) : s), []).map(b => b.readUInt16BE(0).toString(16)).join(':'); offset += 16;
    } else { return false; }
    port = msg.readUInt16BE(offset); offset += 2;
    if (offset < msg.length && msg[offset] === 0x0d && msg[offset + 1] === 0x0a) offset += 2;
    if (isBlockedDomain(host)) { duplex.destroy(); return false; }
    resolveHost(host)
      .then(resolvedIP => {
        net.connect({ host: resolvedIP, port }, function () {
          if (offset < msg.length) this.write(msg.slice(offset));
          duplex.on('error', () => { }).pipe(this).on('error', () => { }).pipe(duplex);
        }).on('error', () => { });
      })
      .catch(error => {
        net.connect({ host, port }, function () {
          if (offset < msg.length) this.write(msg.slice(offset));
          duplex.on('error', () => { }).pipe(this).on('error', () => { }).pipe(duplex);
        }).on('error', () => { });
      });
    return true;
  } catch (error) { return false; }
}

// Ss处理（SS-none 明文，保留兼容老节点；新节点请用 SS-AEAD）
function handleSsConnection(send, duplex, msg) {
  try {
    let offset = 0;
    const atyp = msg[offset]; offset += 1;
    let host, port;
    if (atyp === 0x01) {
      host = msg.slice(offset, offset + 4).join('.'); offset += 4;
    } else if (atyp === 0x03) {
      const hostLen = msg[offset]; offset += 1;
      host = msg.slice(offset, offset + hostLen).toString(); offset += hostLen;
    } else if (atyp === 0x04) {
      host = msg.slice(offset, offset + 16).reduce((s, b, i, a) => (i % 2 ? s.concat(a.slice(i - 1, i + 1)) : s), []).map(b => b.readUInt16BE(0).toString(16)).join(':'); offset += 16;
    } else { return false; }
    port = msg.readUInt16BE(offset); offset += 2;
    if (isBlockedDomain(host)) { duplex.destroy(); return false; }
    resolveHost(host)
      .then(resolvedIP => {
        net.connect({ host: resolvedIP, port }, function () {
          if (offset < msg.length) this.write(msg.slice(offset));
          duplex.on('error', () => { }).pipe(this).on('error', () => { }).pipe(duplex);
        }).on('error', () => { });
      })
      .catch(error => {
        net.connect({ host, port }, function () {
          if (offset < msg.length) this.write(msg.slice(offset));
          duplex.on('error', () => { }).pipe(this).on('error', () => { }).pipe(duplex);
        }).on('error', () => { });
      });
    return true;
  } catch (error) { return false; }
}

// 首包嗅探：VLESS / Trojan / SS-none 共用同一条流，靠首字节区分（WS 与 HTTPUpgrade 共用）
function dispatchFirstBytes(send, duplex, msg) {
  if (msg.length > 17 && msg[0] === 0) {
    const id = msg.slice(1, 17);
    if (id.every((v, i) => v == parseInt(uuid.substr(i * 2, 2), 16))) {
      if (!handleVlsConnection(send, duplex, msg)) duplex.destroy();
      return true;
    }
  }
  if (msg.length >= 58 && handleTrojConnection(send, duplex, msg)) return true;
  if (msg.length > 0 && (msg[0] === 0x01 || msg[0] === 0x03 || msg[0] === 0x04)) {
    if (handleSsConnection(send, duplex, msg)) return true;
  }
  return false;
}

// ---- Shadowsocks AEAD (aes-128-gcm over WS) ----
// 纯 JS 实现 SIP004 AEAD：主密钥 = MD5(密码)，子密钥 = HKDF-SHA1(主密钥, 盐, 'ss-subkey')，
// 分块格式 [加密长度(2+16)][加密载荷(N+16)]，载荷块 AAD = 加密后的长度块，nonce 为 12 字节小端计数器。
const SS_CIPHER = 'aes-128-gcm';
const SS_SALT_LEN = 16, SS_TAG_LEN = 16, SS_MAX_CHUNK = 0x3FFF;

function ssMasterKey(password) {
  return crypto.createHash('md5').update(password).digest(); // 16 字节，EVP_BytesToKey 单轮
}
function ssSubKey(masterKey, salt) {
  return Buffer.from(crypto.hkdfSync('sha1', masterKey, salt, 'ss-subkey', 16));
}
function ssNonce(counter) {
  const n = Buffer.alloc(12);
  n.writeBigUInt64LE(BigInt(counter), 0);
  return n;
}
function ssSeal(key, nonce, plain, aad) {
  const c = crypto.createCipheriv(SS_CIPHER, key, nonce);
  if (aad) c.setAAD(aad);
  return Buffer.concat([c.update(plain), c.final(), c.getAuthTag()]);
}
function ssOpen(key, nonce, sealed, aad) {
  const tag = sealed.slice(sealed.length - SS_TAG_LEN);
  const data = sealed.slice(0, sealed.length - SS_TAG_LEN);
  const d = crypto.createDecipheriv(SS_CIPHER, key, nonce);
  if (aad) d.setAAD(aad);
  d.setAuthTag(tag);
  return Buffer.concat([d.update(data), d.final()]);
}

// SS-AEAD 会话：输入密文流，解密后按 SS 地址头连接目标，目标回包再加密发回。
// sendEncrypted: (buf) => void，把加密回包发给客户端；close: () => void，关闭传输。
function createSsAeadSession(sendEncrypted, close) {
  const masterKey = ssMasterKey(SS_PASSWORD);
  let subkey = null, decNonce = 0, encNonce = 0;
  let buf = Buffer.alloc(0), tcp = null, closed = false;
  let plainBuf = Buffer.alloc(0);

  function fail() { if (!closed) { closed = true; try { close(); } catch (e) {} } }
  function encryptChunk(plain) {
    const lenBuf = Buffer.alloc(2);
    lenBuf.writeUInt16BE(plain.length, 0);
    const encLen = ssSeal(subkey, ssNonce(encNonce++), lenBuf);
    const encPay = ssSeal(subkey, ssNonce(encNonce++), plain, encLen);
    return Buffer.concat([encLen, encPay]);
  }
  function sendPlain(plain) {
    for (let off = 0; off < plain.length; off += SS_MAX_CHUNK) {
      sendEncrypted(encryptChunk(plain.slice(off, off + SS_MAX_CHUNK)));
    }
  }
  function parseHeader(plain) {
    let off = 0;
    const atyp = plain[off++];
    let host;
    if (atyp === 0x01) {
      if (plain.length < 1 + 4 + 2) return null;
      host = plain.slice(off, off + 4).join('.'); off += 4;
    } else if (atyp === 0x03) {
      const l = plain[off++];
      if (plain.length < 2 + l + 2) return null;
      host = plain.slice(off, off + l).toString(); off += l;
    } else if (atyp === 0x04) {
      if (plain.length < 1 + 16 + 2) return null;
      host = plain.slice(off, off + 16).reduce((s, b, i, a) => (i % 2 ? s.concat(a.slice(i - 1, i + 1)) : s), []).map(b => b.readUInt16BE(0).toString(16)).join(':'); off += 16;
    } else {
      return { bad: true };
    }
    const port = plain.readUInt16BE(off); off += 2;
    return { host, port, rest: plain.slice(off) };
  }
  function connectTarget(host, port, firstData) {
    if (isBlockedDomain(host)) { fail(); return; }
    const onConnect = () => { if (firstData.length) tcp.write(firstData); };
    const onData = (d) => { try { sendPlain(d); } catch (e) { fail(); } };
    resolveHost(host).then(resolvedIP => {
      tcp = net.connect({ host: resolvedIP, port }, onConnect);
      tcp.on('data', onData);
      tcp.on('error', fail); tcp.on('close', fail);
    }).catch(() => {
      tcp = net.connect({ host, port }, onConnect);
      tcp.on('data', onData);
      tcp.on('error', fail); tcp.on('close', fail);
    });
  }
  function onPlaintext(plain) {
    if (!tcp) {
      plainBuf = Buffer.concat([plainBuf, plain]);
      const h = parseHeader(plainBuf);
      if (!h) return; // 地址头还没收全，等更多数据
      if (h.bad) { fail(); return; }
      plainBuf = Buffer.alloc(0);
      connectTarget(h.host, h.port, h.rest);
    } else {
      tcp.write(plain);
    }
  }
  function push(chunk) {
    if (closed) return;
    buf = Buffer.concat([buf, chunk]);
    try {
      if (!subkey) {
        if (buf.length < SS_SALT_LEN) return;
        subkey = ssSubKey(masterKey, buf.slice(0, SS_SALT_LEN));
        buf = buf.slice(SS_SALT_LEN);
      }
      while (true) {
        if (buf.length < 2 + SS_TAG_LEN) return;
        const encLen = buf.slice(0, 2 + SS_TAG_LEN);
        const lenPlain = ssOpen(subkey, ssNonce(decNonce), encLen); // 先看长度，载荷到齐才推进 nonce
        const n = lenPlain.readUInt16BE(0);
        if (buf.length < 2 + SS_TAG_LEN + n + SS_TAG_LEN) return;
        const encPay = buf.slice(2 + SS_TAG_LEN, 2 + SS_TAG_LEN + n + SS_TAG_LEN);
        buf = buf.slice(2 + SS_TAG_LEN + n + SS_TAG_LEN);
        decNonce++; // 长度块 nonce 已消费
        const plain = ssOpen(subkey, ssNonce(decNonce++), encPay, encLen);
        onPlaintext(plain);
      }
    } catch (e) { fail(); }
  }
  return { push, destroy: fail };
}

// ---- HTTPUpgrade ----
// Xray/Shadowrocket 的 HTTPUpgrade 握手和 WS 一模一样（Upgrade: websocket + Sec-WebSocket-Key），
// 区别只在 101 之后：传的是原始字节流而不是 WS 帧。所以只能按路径分流，不能靠握手头判断。
// 实测抓包：Xray 26.10.31 客户端发送 GET /path + WS 握手头，收到 101 后直接发原始 VLESS 头。
function handleHttpUpgrade(req, socket, head) {
  const key = req.headers['sec-websocket-key'] || '';
  const accept = crypto.createHash('sha1').update(key + '258EAFA5-E914-47DA-95CA-C5AB0DC85B11').digest('base64');
  socket.write('HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: ' + accept + '\r\n\r\n');
  const send = (b) => { try { socket.write(b); } catch (e) {} };
  let chunks = head && head.length ? [head] : [];
  let len = head ? head.length : 0, decided = false, timer = null;
  const onData = (d) => {
    if (decided) return;
    chunks.push(d); len += d.length;
    if (len > 8192) { decided = true; clearTimeout(timer); socket.destroy(); return; }
    tryDispatch();
  };
  const tryDispatch = () => {
    if (decided) return;
    const msg = Buffer.concat(chunks);
    // VLESS 首包 ≥17 字节可判，Trojan 需 ≥58 字节；不够就继续等
    if (msg.length >= 58 || (msg.length >= 17 && msg[0] === 0)) {
      decided = true; clearTimeout(timer);
      socket.removeListener('data', onData);
      if (!dispatchFirstBytes(send, socket, msg)) socket.destroy();
    }
  };
  timer = setTimeout(() => {
    if (decided) return;
    decided = true;
    socket.removeListener('data', onData);
    if (!dispatchFirstBytes(send, socket, Buffer.concat(chunks))) socket.destroy();
  }, 500);
  socket.on('data', onData);
  socket.on('error', () => { clearTimeout(timer); });
  tryDispatch(); // head 里可能已经带了首包
}

// ---- XHTTP (SplitHTTP, mode auto) ----
// 实测 Xray 26.11.9 客户端走法（HTTP/1.1，本地抓包验证）：
//   GET  /<XHPATH>/<session-uuid>        下载流：服务端保持响应打开，下行字节直接写响应体（首包为 VLESS 响应头）
//   POST /<XHPATH>/<session-uuid>/<seq>  packet-up 上传：body 就是一个原始数据包
//   POST /<XHPATH>/<session-uuid>        stream-up 上传：chunked body 为原始上行流
//   POST /<XHPATH>/                      stream-one：同一请求 body 上行、响应体下行
// H2/H3 由边缘 TLS 层协商，源站只看到 HTTP/1.1，所以 H2/H3 两条链接除 alpn 外完全相同。
// 注意：VLESS-Enc 未加——纯 JS 实现需要 ML-KEM-768 握手，Node 自带 crypto 没有，得另引依赖，暂不做。
const xhttpSessions = new Map();

function xhttpSend(session, buf) {
  if (session.closed) return;
  if (session.downloadRes && !session.downloadRes.writableEnded) {
    try { session.downloadRes.write(buf); } catch (e) {}
  } else {
    session.pendingDown.push(buf);
  }
}

function xhttpDestroy(session) {
  if (session.closed) return;
  session.closed = true;
  clearTimeout(session.timer);
  if (session.id) xhttpSessions.delete(session.id);
  try { session.duplex.destroy(); } catch (e) {}
  try { if (session.downloadRes && !session.downloadRes.writableEnded) session.downloadRes.end(); } catch (e) {}
}

function xhttpAttachDownload(session, res) {
  session.downloadRes = res;
  try { res.writeHead(200, { 'Content-Type': 'application/octet-stream' }); } catch (e) {}
  for (const b of session.pendingDown) { try { res.write(b); } catch (e) {} }
  session.pendingDown = [];
  res.on('close', () => xhttpDestroy(session));
  // 未开始传输才设 30 秒超时；一旦首包判别通过就清掉，连接活到客户端断开为止
  if (!session.decided) {
    clearTimeout(session.timer);
    session.timer = setTimeout(() => xhttpDestroy(session), 30000);
  }
}

function xhttpPushUpstream(session, buf) {
  if (session.closed) return;
  if (session.decided) { try { session.duplex.push(buf); } catch (e) {} return; }
  session.chunks.push(buf); session.len += buf.length;
  if (session.len > 65536) { xhttpDestroy(session); return; }
  // 首包判别与 HTTPUpgrade 同款：VLESS ≥17 字节可判，Trojan 需 ≥58 字节
  const msg = Buffer.concat(session.chunks);
  if (msg.length >= 58 || (msg.length >= 17 && msg[0] === 0)) {
    session.decided = true;
    clearTimeout(session.timer);
    session.chunks = []; session.len = 0;
    if (!dispatchFirstBytes((b) => xhttpSend(session, b), session.duplex, msg)) xhttpDestroy(session);
  }
}

function xhttpGetSession(id) {
  let s = xhttpSessions.get(id);
  if (!s) {
    s = { id, duplex: null, downloadRes: null, chunks: [], len: 0, decided: false, timer: null, seqBuf: new Map(), nextSeq: 0, closed: false, pendingDown: [] };
    s.duplex = new Duplex({
      read() {},
      write(chunk, enc, cb) { xhttpSend(s, chunk); cb(); },
      final(cb) { try { if (s.downloadRes && !s.downloadRes.writableEnded) s.downloadRes.end(); } catch (e) {} cb(); }
    });
    s.timer = setTimeout(() => xhttpDestroy(s), 30000);
    xhttpSessions.set(id, s);
  }
  return s;
}

function handleXhttp(req, res) {
  const pathname = (req.url || '').split('?')[0];
  const rest = pathname.slice(XHPATH.length + 1); // 去掉 "/<XHPATH>"
  const parts = rest.split('/').filter(Boolean);
  if (req.method === 'GET' && parts.length === 1) {
    const session = xhttpGetSession(parts[0]);
    if (session.downloadRes) { try { res.writeHead(409); res.end(); } catch (e) {} return; }
    xhttpAttachDownload(session, res);
    return;
  }
  if (req.method === 'POST' && parts.length === 0) {
    // stream-one：同一请求 body 上行、响应体下行
    const session = xhttpGetSession('one-' + crypto.randomUUID());
    xhttpAttachDownload(session, res);
    req.on('data', (d) => xhttpPushUpstream(session, d));
    req.on('end', () => { try { session.duplex.end(); } catch (e) {} });
    req.on('error', () => xhttpDestroy(session));
    return;
  }
  if (req.method === 'POST' && parts.length === 1) {
    // stream-up：chunked body 为原始上行流
    const session = xhttpGetSession(parts[0]);
    req.on('data', (d) => xhttpPushUpstream(session, d));
    req.on('end', () => { try { res.writeHead(200); res.end(); } catch (e) {} });
    req.on('error', () => xhttpDestroy(session));
    return;
  }
  if (req.method === 'POST' && parts.length === 2) {
    // packet-up：body 就是一个原始数据包，按 seq 顺序投递
    const seq = parseInt(parts[1], 10);
    const session = xhttpGetSession(parts[0]);
    const bufs = [];
    req.on('data', (d) => bufs.push(d));
    req.on('end', () => {
      try { res.writeHead(200); res.end(); } catch (e) {}
      const pkt = Buffer.concat(bufs);
      if (!Number.isFinite(seq)) { xhttpPushUpstream(session, pkt); return; }
      session.seqBuf.set(seq, pkt);
      while (session.seqBuf.has(session.nextSeq)) {
        const b = session.seqBuf.get(session.nextSeq);
        session.seqBuf.delete(session.nextSeq);
        session.nextSeq++;
        xhttpPushUpstream(session, b);
        if (session.closed) break;
      }
    });
    req.on('error', () => xhttpDestroy(session));
    return;
  }
  try { res.writeHead(404); res.end(); } catch (e) {}
}

// Ws handler（noServer：由 upgrade 路由按路径分流，HU 路径不进 ws）
const wss = new WebSocket.Server({ noServer: true });
wss.on('connection', (ws, req) => {
  const url = req.url || '';
  const pathname = url.split('?')[0];

  if (pathname === `/${SSPATH}`) {
    // SS-AEAD over WS：v2ray-plugin 把原始 SS 流包进 WS 消息
    const session = createSsAeadSession(
      (enc) => { try { ws.send(enc); } catch (e) {} },
      () => { try { ws.close(); } catch (e) {} }
    );
    ws.on('message', (data) => session.push(Buffer.from(data)));
    ws.on('error', () => session.destroy());
    ws.on('close', () => session.destroy());
    return;
  }

  if (!url.startsWith(`/${WSPATH}`)) { ws.close(); return; }

  const duplex = createWebSocketStream(ws);
  const send = (b) => { try { ws.send(b); } catch (e) {} };
  ws.once('message', msg => {
    if (!dispatchFirstBytes(send, duplex, Buffer.from(msg))) ws.close();
  }).on('error', () => { });
});

// upgrade 路由：HU 路径优先（它也是 WSPATH 前缀，必须先判），其余 WS 路径进 ws
httpServer.on('upgrade', (req, socket, head) => {
  const pathname = (req.url || '').split('?')[0];
  if (pathname === `/${HUPATH}`) { handleHttpUpgrade(req, socket, head); return; }
  if (pathname === `/${SSPATH}` || pathname.startsWith(`/${WSPATH}`)) {
    wss.handleUpgrade(req, socket, head, (ws) => wss.emit('connection', ws, req));
    return;
  }
  socket.destroy();
});

// 添加自动保活任务
async function addAccessTask() {
  if (!AUTO_ACCESS) return;
  if (!DOMAIN) return;
  const fullURL = `https://${DOMAIN}/${SUB_PATH}`;
  try {
    const res = await axios.post("https://oooo.serv00.net/add-url", { url: fullURL }, { headers: { 'Content-Type': 'application/json' } });
    console.log('Automatic Access Task added successfully');
  } catch (error) { }
}

// NZ-Agent: Proto 定义 
const PROTO_CONTENT = `
syntax = "proto3";
option go_package = "./proto";
package proto;

service NezhaService {
  rpc ReportSystemState(stream State) returns (stream Receipt) {}
  rpc ReportSystemInfo(Host) returns (Receipt) {}
  rpc RequestTask(stream TaskResult) returns (stream Task) {}
  rpc IOStream(stream IOStreamData) returns (stream IOStreamData) {}
  rpc ReportGeoIP(GeoIP) returns (GeoIP) {}
  rpc ReportSystemInfo2(Host) returns (Uint64Receipt) {}
}

message Host {
  string platform = 1;
  string platform_version = 2;
  repeated string cpu = 3;
  uint64 mem_total = 4;
  uint64 disk_total = 5;
  uint64 swap_total = 6;
  string arch = 7;
  string virtualization = 8;
  uint64 boot_time = 9;
  string version = 10;
  repeated string gpu = 11;
}

message State {
  double cpu = 1;
  uint64 mem_used = 2;
  uint64 swap_used = 3;
  uint64 disk_used = 4;
  uint64 net_in_transfer = 5;
  uint64 net_out_transfer = 6;
  uint64 net_in_speed = 7;
  uint64 net_out_speed = 8;
  uint64 uptime = 9;
  double load1 = 10;
  double load5 = 11;
  double load15 = 12;
  uint64 tcp_conn_count = 13;
  uint64 udp_conn_count = 14;
  uint64 process_count = 15;
  repeated State_SensorTemperature temperatures = 16;
  repeated double gpu = 17;
}

message State_SensorTemperature {
  string name = 1;
  double temperature = 2;
}

message Task {
  uint64 id = 1;
  uint64 type = 2;
  string data = 3;
}

message TaskResult {
  uint64 id = 1;
  uint64 type = 2;
  float delay = 3;
  string data = 4;
  bool successful = 5;
}

message Receipt { bool proced = 1; }
message Uint64Receipt { uint64 data = 1; }
message IOStreamData { bytes data = 1; }

message GeoIP {
  bool use6 = 1;
  IP ip = 2;
  string country_code = 3;
  uint64 dashboard_boot_time = 4;
}

message IP {
  string ipv4 = 1;
  string ipv6 = 2;
}
`;

function loadProto() {
    const tmpFile = path.join(os.tmpdir(), `nezha_${process.pid}.proto`);
    fs.writeFileSync(tmpFile, PROTO_CONTENT);
    try {
        const packageDefinition = protoLoader.loadSync(tmpFile, {
            keepCase: false, longs: Number, enums: Number, defaults: true, oneofs: true,
        });
        const protoDescriptor = grpc.loadPackageDefinition(packageDefinition);
        return protoDescriptor.proto;
    } finally {
        try { fs.unlinkSync(tmpFile); } catch (e) {}
    }
}

// NZ-Agent: gRPC 认证
function buildMetadata() {
    const meta = new grpc.Metadata();
    meta.add('client-secret', NEZHA_KEY);
    meta.add('client-uuid', UUID);
    meta.add('client_secret', NEZHA_KEY);
    meta.add('client_uuid', UUID);
    return meta;
}

// NZ-Agent: 系统监控
let netInTransfer = 0, netOutTransfer = 0;
let netInSpeed = 0, netOutSpeed = 0;
let lastNetUpdate = 0;
let activeIOStreams = 0;
let lastReportedIP = null;

const EXCLUDE_INTERFACES = ['lo', 'tun', 'docker', 'veth', 'br-', 'vmbr', 'vnet', 'kube', 'Meta', 'tailscale', 'fw', 'tap'];
const EXPECT_FS_TYPES = new Set(['apfs', 'ext4', 'ext3', 'ext2', 'f2fs', 'reiserfs', 'jfs', 'bcachefs', 'btrfs', 'fuseblk', 'zfs', 'simfs', 'ntfs', 'fat32', 'exfat', 'xfs', 'fuse.rclone']);

function shouldExcludeInterface(name) { return EXCLUDE_INTERFACES.some(ex => name.includes(ex)); }

function getArch() {
    switch (process.arch) {
        case 'x64': return 'x86_64';
        case 'arm64': return 'aarch64';
        case 'ia32': return 'i386';
        default: return process.arch;
    }
}

async function getHost() {
    const [osInfo, cpuInfo, memInfo, fsSize] = await Promise.all([
        si.osInfo(), si.cpu(), si.mem(), si.fsSize(),
    ]);
    let platform = osInfo.distro || process.platform;
    let platformVersion = osInfo.release || '';
    const cpuStr = `${cpuInfo.manufacturer} ${cpuInfo.brand} ${cpuInfo.cores} Physical Core`;
    let diskTotal = 0;
    for (const fs of fsSize) {
        if (EXPECT_FS_TYPES.has((fs.type || '').toLowerCase())) diskTotal += fs.size || 0;
    }
    const bootTime = Math.floor(Date.now() / 1000 - os.uptime());
    return {
        platform, platformVersion, cpu: [cpuStr], memTotal: memInfo.total,
        diskTotal, swapTotal: memInfo.swaptotal || 0, arch: getArch(),
        virtualization: '', bootTime, version: AGENT_VERSION, gpu: [],
    };
}

async function trackNetworkSpeed() {
    try {
        const networkStats = await si.networkStats();
        let innerIn = 0, innerOut = 0;
        for (const iface of networkStats) {
            if (shouldExcludeInterface(iface.iface)) continue;
            innerIn += iface.rx_bytes || 0;
            innerOut += iface.tx_bytes || 0;
        }
        const now = Math.floor(Date.now() / 1000);
        if (lastNetUpdate > 0) {
            const diff = now - lastNetUpdate;
            if (diff > 0) {
                netInSpeed = Math.max(0, (innerIn - netInTransfer) / diff);
                netOutSpeed = Math.max(0, (innerOut - netOutTransfer) / diff);
            }
        }
        netInTransfer = innerIn;
        netOutTransfer = innerOut;
        lastNetUpdate = now;
    } catch (e) { }
}

function getConnCount() {
    if (process.platform === 'linux') {
        try {
            const tcp = fs.readFileSync('/proc/net/tcp', 'utf8');
            const tcp6 = fs.readFileSync('/proc/net/tcp6', 'utf8');
            const udp = fs.readFileSync('/proc/net/udp', 'utf8');
            const udp6 = fs.readFileSync('/proc/net/udp6', 'utf8');
            const tcpCount = Math.max(0, tcp.split('\n').length - 2) + Math.max(0, tcp6.split('\n').length - 2);
            const udpCount = Math.max(0, udp.split('\n').length - 2) + Math.max(0, udp6.split('\n').length - 2);
            return [tcpCount, udpCount];
        } catch (e) { return [0, 0]; }
    }
    return [0, 0];
}

function getProcessCountSync() {
    if (process.platform === 'linux') {
        try {
            const dirs = fs.readdirSync('/proc');
            let count = 0;
            for (let i = 0; i < dirs.length; i++) { if (/^\d+$/.test(dirs[i])) count++; }
            return count;
        } catch (e) { return 0; }
    }
    return -1;
}

async function getState() {
    const [currentLoad, memInfo, fsSize] = await Promise.all([
        si.currentLoad(), si.mem(), si.fsSize(),
    ]);
    const cpu = currentLoad.currentLoad || 0;
    let memUsed;
    if (process.platform === 'linux' && memInfo.active) {
        memUsed = memInfo.active;
    } else if (process.platform === 'linux') {
        memUsed = Math.max(0, (memInfo.used || 0) - (memInfo.buffcache || 0));
    } else {
        memUsed = memInfo.used || 0;
    }
    const swapUsed = memInfo.swapused || 0;
    let diskUsed = 0;
    for (const fs of fsSize) {
        if (EXPECT_FS_TYPES.has((fs.type || '').toLowerCase())) diskUsed += fs.used || 0;
    }
    const load = os.loadavg();
    let processCount = getProcessCountSync();
    if (processCount < 0) {
        try {
            const processes = await si.processes();
            processCount = processes.all || 0;
        } catch (e) { processCount = 0; }
    }
    const uptime = Math.floor(os.uptime());
    const [tcpConn, udpConn] = getConnCount();
    return {
        cpu, memUsed, swapUsed, diskUsed, netInTransfer, netOutTransfer,
        netInSpeed: Math.floor(netInSpeed), netOutSpeed: Math.floor(netOutSpeed),
        uptime, load1: load[0] || 0, load5: load[1] || 0, load15: load[2] || 0,
        tcpConnCount: tcpConn, udpConnCount: udpConn, processCount, temperatures: [], gpu: [],
    };
}

// NZ-Agent: GeoIP
function makeLookup(family) {
    return (hostname, opts, callback) => { dns.lookup(hostname, { family }, callback); };
}

function parseIPFromResponse(body, family) {
    const trimmed = body.trim();
    if (family === 4 && net.isIPv4(trimmed)) return trimmed;
    if (family === 6 && net.isIPv6(trimmed)) return trimmed;
    const lines = trimmed.split('\n');
    for (const line of lines) {
        if (line.startsWith('ip=')) {
            const ip = line.substring(3).trim();
            if (family === 4 && net.isIPv4(ip)) return ip;
            if (family === 6 && net.isIPv6(ip)) return ip;
        }
    }
    return '';
}

async function fetchIP() {
    const ipv4Endpoints = ['https://ipv4.ip.sb/ip', 'https://blog.cloudflare.com/cdn-cgi/trace', 'https://developers.cloudflare.com/cdn-cgi/trace'];
    const ipv6Endpoints = ['https://ipv6.ip.sb/ip', 'https://blog.cloudflare.com/cdn-cgi/trace', 'https://developers.cloudflare.com/cdn-cgi/trace'];
    const fetchFromEndpoints = async (endpoints, family) => {
        for (const url of endpoints) {
            const ip = await new Promise((resolve) => {
                const req = https.get(url, { timeout: 10000, headers: { 'User-Agent': 'Mozilla/5.0' }, lookup: makeLookup(family) }, (res) => {
                    let data = '';
                    res.on('data', (chunk) => data += chunk);
                    res.on('end', () => { resolve(parseIPFromResponse(data, family)); });
                });
                req.on('error', () => resolve(''));
                req.on('timeout', () => { req.destroy(); resolve(''); });
            });
            if (ip) return ip;
        }
        return '';
    };
    const [ipv4, ipv6] = await Promise.all([fetchFromEndpoints(ipv4Endpoints, 4), fetchFromEndpoints(ipv6Endpoints, 6)]);
    return { ipv4, ipv6 };
}

async function reportGeoIP(client, metadata, forceUpdate = false) {
    try {
        const { ipv4, ipv6 } = await fetchIP();
        const currentIPKey = ipv4 || ipv6 || '';
        if (!forceUpdate && lastReportedIP !== null && currentIPKey === lastReportedIP) return true;
        if (!ipv4 && !ipv6) { log('[GeoIP] 外部 IP 获取失败，发送空 IP（服务端将使用连接地址）'); }
        else { log('[GeoIP] 获取到 IP:', currentIPKey, '强制更新:', forceUpdate); }
        const geoIPReq = { use6: false, ip: { ipv4: ipv4 || '', ipv6: ipv6 || '' } };
        const success = await new Promise((resolve) => {
            const timer = setTimeout(() => { logErr('[GeoIP] RPC 超时'); resolve(false); }, 15000);
            client.ReportGeoIP(geoIPReq, metadata, (err, resp) => {
                clearTimeout(timer);
                if (err) { logErr('[GeoIP] 上报失败:', err.message); resolve(false); }
                else resolve(true);
            });
        });
        if (success) { lastReportedIP = currentIPKey; log('[GeoIP] 上报成功, IP:', currentIPKey || '(空，使用连接地址)'); }
        return success;
    } catch (e) { logErr('[GeoIP] 异常:', e.message); return false; }
}

// NZ-Agent: 终端任务
const TaskType = { TerminalGRPC: 8, FM: 11 };

function handleTerminalTask(task, client, metadata) {
    let terminal;
    try { terminal = JSON.parse(task.data); } catch (e) { logErr('[Terminal] 任务解析错误:', e.message); return; }

    const ioStream = client.IOStream(metadata);
    let streamClosed = false;
    let ptyProcess = null;
    let keepAlive = null;
    activeIOStreams++;

    function cleanup() {
        if (streamClosed) return;
        streamClosed = true;
        activeIOStreams--;
        if (keepAlive) clearInterval(keepAlive);
        try { ioStream.end(); } catch (e) {}
        if (ptyProcess) { try { ptyProcess.kill(); } catch (e) {} }
    }

    ioStream.on('error', (err) => { logErr('[Terminal] IOStream 错误:', err.message); cleanup(); });
    ioStream.on('end', () => { cleanup(); });
    ioStream.on('status', (status) => {
        if (status.code !== 0 && status.code !== grpc.status.OK) { logErr('[Terminal] IOStream 状态异常:', status.code, status.details); cleanup(); }
    });

    const streamIDData = Buffer.concat([Buffer.from([0xff, 0x05, 0xff, 0x05]), Buffer.from(terminal.StreamID || '')]);
    try { ioStream.write({ data: streamIDData }); }
    catch (e) { logErr('[Terminal] 发送 StreamID 失败:', e.message); cleanup(); return; }

    const shell = process.env.SHELL || (process.platform === 'win32' ? 'powershell.exe' : 'bash');
    let ptyModule = null;
    try { ptyModule = require('node-pty'); } catch (e) { }

    if (ptyModule) {
        try {
            ptyProcess = ptyModule.spawn(shell, [], {
                name: 'xterm', cols: 80, rows: 40,
                cwd: process.env.HOME || process.cwd(),
                env: { ...process.env, TERM: 'xterm' },
            });
        } catch (e) { logErr('[Terminal] PTY 启动失败:', e.message); }
    }

    if (!ptyProcess) {
        logWarn('[Terminal] node-pty 不可用，使用降级模式');
        let child = null;
        const spawnEnv = { ...process.env, TERM: 'xterm' };
        const spawnCwd = process.env.HOME || process.cwd();

        if (process.platform !== 'win32') {
            const tryStart = (cmd, args) => {
                try {
                    const c = spawn(cmd, args, { cwd: spawnCwd, env: spawnEnv, stdio: ['pipe', 'pipe', 'pipe'], detached: true });
                    if (c.pid) return c;
                    return null;
                } catch (e) { return null; }
            };
            child = tryStart('script', ['-qfc', `${shell} -i`, '/dev/null']);
            if (!child) {
                log('[Terminal] script 不可用，尝试 python3 pty');
                child = tryStart('python3', ['-c', 'import pty,os,sys;pty.spawn([os.environ.get("SHELL","/bin/bash"),"-i"])']);
            }
            if (!child) {
                child = tryStart('python', ['-c', 'import pty,os,sys;pty.spawn([os.environ.get("SHELL","/bin/bash"),"-i"])']);
            }
            if (!child) {
                logErr('[Terminal] 无法创建伪终端（script/python 均不可用）');
                activeIOStreams--;
                try { ioStream.end(); } catch (e) {}
                return;
            }
        } else {
            child = spawn(shell, [], { cwd: spawnCwd, env: spawnEnv, stdio: ['pipe', 'pipe', 'pipe'], shell: true });
        }

        child.on('error', (err) => { logErr('[Terminal] 子进程启动失败:', err.message); });

        ptyProcess = {
            write: (data) => { try { child.stdin.write(data); } catch (e) {} },
            onData: (cb) => { child.stdout.on('data', cb); child.stderr.on('data', cb); },
            resize: () => {},
            kill: () => {
                try {
                    if (process.platform !== 'win32' && child.pid) { try { process.kill(-child.pid, 'SIGKILL'); } catch (e) {} }
                    child.kill('SIGKILL');
                } catch (e) {}
            },
            onExit: (cb) => {
                child.on('exit', (code) => cb({ exitCode: code || 0 }));
                child.on('error', (err) => { logErr('[Terminal] 子进程错误:', err.message); cb({ exitCode: -1 }); });
            },
        };
    }

    log('[Terminal] 初始化, StreamID:', terminal.StreamID);

    ptyProcess.onData((data) => {
        if (streamClosed) return;
        try { ioStream.write({ data: Buffer.from(data) }); } catch (e) { }
    });

    ioStream.on('data', (msg) => {
        const data = Buffer.from(msg.data || []);
        if (data.length === 0) return;
        switch (data[0]) {
            case 0: try { ptyProcess.write(data.slice(1)); } catch (e) {} break;
            case 1: try { const resize = JSON.parse(data.slice(1).toString()); if (ptyProcess.resize) ptyProcess.resize(resize.Cols || 80, resize.Rows || 40); } catch (e) {} break;
        }
    });

    keepAlive = setInterval(() => {
        if (streamClosed) return;
        try { ioStream.write({ data: Buffer.alloc(0) }); } catch (e) {}
    }, 30000);

    ptyProcess.onExit((e) => { log('[Terminal] 退出, StreamID:', terminal.StreamID, 'code:', e.exitCode); cleanup(); });
}

// NZ-Agent: SFTP
const FM_NZFN = Buffer.from([0x4E, 0x5A, 0x46, 0x4E]);
const FM_NZTD = Buffer.from([0x4E, 0x5A, 0x54, 0x44]);
const FM_NERR = Buffer.from([0x4E, 0x45, 0x52, 0x52]);
const FM_NZUP = Buffer.from([0x4E, 0x5A, 0x55, 0x50]);

function handleFMTask(task, client, metadata) {
    let fmTask;
    try { fmTask = JSON.parse(task.data); } catch (e) { logErr('[FM] 任务解析错误:', e.message); return; }

    const ioStream = client.IOStream(metadata);
    let streamClosed = false;
    let uploadState = null;
    activeIOStreams++;

    const streamIDData = Buffer.concat([Buffer.from([0xff, 0x05, 0xff, 0x05]), Buffer.from(fmTask.StreamID || '')]);
    try { ioStream.write({ data: streamIDData }); }
    catch (e) { logErr('[FM] 发送 StreamID 失败:', e.message); activeIOStreams--; return; }

    log('[FM] 初始化, StreamID:', fmTask.StreamID);

    const keepAlive = setInterval(() => {
        if (streamClosed) return;
        try { ioStream.write({ data: Buffer.alloc(0) }); } catch (e) {}
    }, 30000);

    function sendError(msg) {
        if (streamClosed) return;
        try { ioStream.write({ data: Buffer.concat([FM_NERR, Buffer.from(msg)]) }); } catch (e) {}
    }

    function listDir(dir) {
        try {
            const entries = fs.readdirSync(dir, { withFileTypes: true });
            const parts = [];
            const pathBuf = Buffer.from(dir);
            const pathLen = Buffer.alloc(4);
            pathLen.writeUInt32BE(pathBuf.length, 0);
            parts.push(FM_NZFN, pathLen, pathBuf);
            for (const entry of entries) {
                const isDir = entry.isDirectory() ? 1 : 0;
                const nameBuf = Buffer.from(entry.name);
                parts.push(Buffer.from([isDir, nameBuf.length & 0xFF]), nameBuf);
            }
            ioStream.write({ data: Buffer.concat(parts) });
        } catch (err) {
            const homeDir = os.homedir() + path.sep;
            if (dir !== homeDir) listDir(homeDir);
            else sendError(err.message);
        }
    }

    function downloadFile(filePath) {
        try {
            const stat = fs.statSync(filePath);
            if (stat.size <= 0) { sendError('requested file is empty'); return; }
            const sizeBuf = Buffer.alloc(8);
            sizeBuf.writeBigUInt64BE(BigInt(stat.size), 0);
            ioStream.write({ data: Buffer.concat([FM_NZTD, sizeBuf]) });
            const stream = fs.createReadStream(filePath, { highWaterMark: 1024 * 1024 });
            stream.on('data', (chunk) => {
                if (streamClosed) { stream.destroy(); return; }
                ioStream.write({ data: chunk });
            });
            stream.on('error', (err) => sendError(err.message));
        } catch (err) { sendError(err.message); }
    }

    function startUpload(data) {
        if (data.length < 8) { sendError('data is invalid'); return; }
        const fileSize = Number(data.readBigUInt64BE(0));
        const filePath = data.slice(8).toString();
        try {
            const dir = path.dirname(filePath);
            if (dir && !fs.existsSync(dir)) fs.mkdirSync(dir, { recursive: true });
            const writeStream = fs.createWriteStream(filePath);
            uploadState = { writeStream, fileSize, received: 0, finished: false };
            writeStream.on('error', (err) => { if (uploadState) { sendError(err.message); uploadState = null; } });
            writeStream.on('finish', () => {
                if (uploadState && !uploadState.finished) {
                    uploadState.finished = true;
                    log('[FM] 文件接收完成');
                    ioStream.write({ data: FM_NZUP });
                    uploadState = null;
                }
            });
            log('[FM] 接收文件:', filePath, '大小:', fileSize);
        } catch (err) { sendError(err.message); }
    }

    ioStream.on('data', (msg) => {
        const data = Buffer.from(msg.data || []);
        if (data.length === 0) return;
        if (uploadState) {
            const ok = uploadState.writeStream.write(data);
            uploadState.received += data.length;
            if (!ok) uploadState.writeStream.once('drain', () => {});
            if (uploadState.received >= uploadState.fileSize) uploadState.writeStream.end();
            return;
        }
        switch (data[0]) {
            case 0: listDir(data.slice(1).toString()); break;
            case 1: downloadFile(data.slice(1).toString()); break;
            case 2: startUpload(data.slice(1)); break;
        }
    });

    const cleanup = () => {
        clearInterval(keepAlive);
        if (!streamClosed) {
            streamClosed = true;
            activeIOStreams--;
            if (uploadState) { try { uploadState.writeStream.destroy(); } catch (e) {} uploadState = null; }
        }
    };
    ioStream.on('error', (err) => { logErr('[FM] IOStream 错误:', err.message); cleanup(); });
    ioStream.on('end', () => { log('[FM] IOStream 结束, StreamID:', fmTask.StreamID); cleanup(); });
}

// NZ-Agent: 任务分发 
function dispatchTask(task, taskStream, client, metadata) {
    switch (task.type) {
        case TaskType.TerminalGRPC: handleTerminalTask(task, client, metadata); break;
        case TaskType.FM: handleFMTask(task, client, metadata); break;
    }
}

// NZ-Agent: 辅助函数
function sleep(ms) { return new Promise(resolve => setTimeout(resolve, ms)); }

function callWithTimeout(fn, timeoutMs) {
    return new Promise((resolve, reject) => {
        const timer = setTimeout(() => reject(new Error('timeout')), timeoutMs);
        fn((err, resp) => { clearTimeout(timer); if (err) reject(err); else resolve(resp); });
    });
}

// NZ-Agent: 主循环
async function startNezhaAgent() {
    if (!NEZHA_SERVER || !NEZHA_KEY) {
        console.log('[Nezha] NEZHA_SERVER 或 NEZHA_KEY 未配置，跳过哪吒 agent');
        return;
    }

    log('[Nezha] 服务器:', NEZHA_SERVER);
    log('[Nezha] TLS:', shouldUseTLS(NEZHA_SERVER) ? '启用' : '禁用');
    log('[Nezha] UUID:', UUID);

    const proto = loadProto();
    const useTLS = shouldUseTLS(NEZHA_SERVER);
    const credentials = useTLS ? grpc.credentials.createSsl() : grpc.credentials.createInsecure();
    const metadata = buildMetadata();

    let lastReportHostInfo = 0;
    let lastReportIPInfo = 0;
    let geoipReported = false;
    let prevDashboardBootTime = 0;

    while (true) {
        let client = null;
        let taskStream = null;
        let stateStream = null;
        let workerCancelled = false;

        try {
            client = new proto.NezhaService(NEZHA_SERVER, credentials);
            console.log('nzbot is running...');

            const hostInfo = await getHost();
            let dashboardBootTime = 0;
            try {
                const receipt = await callWithTimeout(
                    (cb) => client.ReportSystemInfo2(hostInfo, metadata, cb), NETWORK_TIMEOUT
                );
                dashboardBootTime = receipt.data || 0;
                log('[Agent] 上报系统信息成功, Dashboard BootTime:', dashboardBootTime);
            } catch (err) {
                logErr('[Agent] 上报系统信息失败:', err.message);
                throw err;
            }

            geoipReported = false;
            prevDashboardBootTime = dashboardBootTime;

            try {
                const success = await reportGeoIP(client, metadata, true);
                if (success) { lastReportIPInfo = Date.now(); geoipReported = true; }
            } catch (e) { logErr('[GeoIP] 首次上报异常:', e.message); }

            taskStream = client.RequestTask(metadata);
            log('[Agent] RequestTask strem connect');

            stateStream = client.ReportSystemState(metadata);
            log('[Agent] ReportSystemState strem connect');

            taskStream.on('data', (task) => { dispatchTask(task, taskStream, client, metadata); });
            taskStream.on('error', (err) => { logErr('[Agent] RequestTask strem error:', err.message); workerCancelled = true; });
            taskStream.on('end', () => { log('[Agent] RequestTask strem finished'); workerCancelled = true; });

            const stateLoop = (async () => {
                while (!workerCancelled) {
                    try {
                        await trackNetworkSpeed();
                        const state = await getState();
                        await new Promise((resolve, reject) => {
                            stateStream.write(state, (err) => { if (err) reject(err); else resolve(); });
                        });
                        await new Promise((resolve, reject) => {
                            const timer = setTimeout(() => {
                                stateStream.removeListener('data', onReceipt);
                                stateStream.removeListener('error', onError);
                                reject(new Error('receipt timeout'));
                            }, NETWORK_TIMEOUT);
                            const onReceipt = (msg) => { clearTimeout(timer); stateStream.removeListener('error', onError); resolve(msg); };
                            const onError = (err) => { clearTimeout(timer); stateStream.removeListener('data', onReceipt); reject(err); };
                            stateStream.once('data', onReceipt);
                            stateStream.once('error', onError);
                        });
                        const now = Date.now();
                        if (now - lastReportHostInfo > 10 * 60 * 1000) {
                            try {
                                const hostRefresh = await getHost();
                                await callWithTimeout((cb) => client.ReportSystemInfo2(hostRefresh, metadata, cb), 10000);
                                lastReportHostInfo = now;
                            } catch (e) { }
                        }
                        if (now - lastReportIPInfo > IP_REPORT_PERIOD * 1000 || !geoipReported) {
                            const forceUpdate = !geoipReported;
                            const success = await reportGeoIP(client, metadata, forceUpdate);
                            if (success) { lastReportIPInfo = now; geoipReported = true; }
                        }
                    } catch (err) {
                        logErr('[Agent] error:', err.message);
                        workerCancelled = true;
                        break;
                    }
                    await sleep(REPORT_DELAY * 1000);
                }
            })();

            await stateLoop;

        } catch (err) {
            logErr('[Agent] connect error:', err.message);
        } finally {
            if (activeIOStreams > 0) {
                log(`[Agent] 等待 ${activeIOStreams} 个活跃 IOStream 会话结束...`);
                const waitStart = Date.now();
                while (activeIOStreams > 0 && Date.now() - waitStart < 5000) await sleep(100);
                if (activeIOStreams > 0) logWarn(`[Agent] 仍有 ${activeIOStreams} 个 IOStream 会话未结束，强制关闭`);
            }
            try { if (taskStream) taskStream.end(); } catch (e) {}
            try { if (stateStream) stateStream.end(); } catch (e) {}
            try { if (client) client.close(); } catch (e) {}
        }

        log('[Agent] retry connect...');
        await sleep(RETRY_DELAY);
    }
}

// start service
httpServer.listen(PORT, () => {
  startNezhaAgent().catch(err => console.error('error', err));
  addAccessTask();
  console.log(`Server is running on ${PORT}`);
});
