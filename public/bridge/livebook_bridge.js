// ============================================================================
// livemd.page Host-side Multi-Tab Livebook HTTP/1.1 + WebSocket Bridge
// Serves HTTP requests and direct MessagePort WebSockets from ALL browser tabs
// through the single elected Host Tab's unkernel VM (vm.connect(8080/8081)).
// ============================================================================

const latin1Enc = (s) => {
  const b = new Uint8Array(s.length);
  for (let i = 0; i < s.length; i++) b[i] = s.charCodeAt(i) & 0xff;
  return b;
};

const latin1Dec = (b) => {
  let out = "";
  for (let i = 0; i < b.length; i += 8192) {
    out += String.fromCharCode(...b.subarray(i, i + 8192));
  }
  return out;
};

function concatBytes(a, b) {
  if (!a.length) return b;
  if (!b.length) return a;
  const out = new Uint8Array(a.length + b.length);
  out.set(a, 0);
  out.set(b, a.length);
  return out;
}

function indexOfBytes(haystack, needle) {
  outer: for (let i = 0; i <= haystack.length - needle.length; i++) {
    for (let j = 0; j < needle.length; j++) {
      if (haystack[i + j] !== needle[j]) continue outer;
    }
    return i;
  }
  return -1;
}

const CRLF2 = new Uint8Array([13, 10, 13, 10]);
const CRLF = new Uint8Array([13, 10]);

class StreamBuffer {
  constructor(reader) {
    this.reader = reader;
    this.buf = new Uint8Array(0);
    this.eof = false;
  }

  async ensure(n) {
    while (this.buf.length < n && !this.eof) {
      const { value, done } = await this.reader.read();
      if (done) {
        this.eof = true;
        break;
      }
      if (value && value.length) this.buf = concatBytes(this.buf, value);
    }
    return this.buf.length >= n;
  }

  async readUntil(markerBytes, maxBytes = 65536) {
    while (true) {
      const idx = indexOfBytes(this.buf, markerBytes);
      if (idx !== -1) {
        const chunk = this.buf.subarray(0, idx);
        this.buf = this.buf.subarray(idx + markerBytes.length);
        return chunk;
      }
      if (this.buf.length > maxBytes) throw new Error("HTTP header too large");
      if (this.eof) return null;
      const { value, done } = await this.reader.read();
      if (done) {
        this.eof = true;
        return null;
      }
      if (value && value.length) this.buf = concatBytes(this.buf, value);
    }
  }

  async readExact(n) {
    const ok = await this.ensure(n);
    if (!ok) throw new Error("Unexpected EOF");
    const out = this.buf.slice(0, n);
    this.buf = this.buf.subarray(n);
    return out;
  }

  async readRest() {
    const chunks = [];
    if (this.buf.length) {
      chunks.push(this.buf);
      this.buf = new Uint8Array(0);
    }
    while (!this.eof) {
      const { value, done } = await this.reader.read();
      if (done) {
        this.eof = true;
        break;
      }
      if (value && value.length) chunks.push(value);
    }
    let total = 0;
    for (const c of chunks) total += c.length;
    const out = new Uint8Array(total);
    let off = 0;
    for (const c of chunks) {
      out.set(c, off);
      off += c.length;
    }
    return out;
  }
}

export class CookieJar {
  constructor() {
    this.cookies = new Map();
  }

  ingestSetCookie(headerValue) {
    if (!headerValue) return;
    const parts = headerValue.split(";");
    const pair = parts[0].trim();
    const eq = pair.indexOf("=");
    if (eq <= 0) return;
    const name = pair.slice(0, eq).trim();
    const val = pair.slice(eq + 1).trim();
    const attrs = parts.slice(1).map((p) => p.trim().toLowerCase());
    if (attrs.some((a) => a === "max-age=0" || a.startsWith("max-age=-"))) {
      this.cookies.delete(name);
    } else {
      this.cookies.set(name, val);
    }
  }

  headerValue() {
    if (!this.cookies.size) return "";
    return Array.from(this.cookies.entries())
      .map(([k, v]) => `${k}=${v}`)
      .join("; ");
  }
}

// Bound concurrent vsock HTTP connections so parallel font/asset bursts from Host
// + P2P Guests never overwhelm unkernel vsock or trigger early EOF before headers.
const MAX_CONCURRENT_GUEST_HTTP = 6;
let activeGuestHttp = 0;
const guestHttpQueue = [];

function withGuestHttpSlot(fn) {
  return new Promise((resolve, reject) => {
    const run = async () => {
      activeGuestHttp++;
      try {
        resolve(await fn());
      } catch (err) {
        reject(err);
      } finally {
        activeGuestHttp--;
        const next = guestHttpQueue.shift();
        if (next) next();
      }
    };
    if (activeGuestHttp < MAX_CONCURRENT_GUEST_HTTP) run();
    else guestHttpQueue.push(run);
  });
}

async function guestHttpRequestOnce(vm, port, req, cookieJar, hostHeader = "127.0.0.1:8080") {
  const sock = await vm.connect(port);
  const writer = sock.writable.getWriter();
  const sb = new StreamBuffer(sock.readable.getReader());

  try {
    const method = (req.method || "GET").toUpperCase();
    const path = req.path || "/";
    const bodyBytes = req.body ? new Uint8Array(req.body) : null;

    const skip = new Set(["host", "connection", "content-length", "transfer-encoding", "cookie"]);
    let head = `${method} ${path} HTTP/1.1\r\nHost: ${hostHeader}\r\n`;
    let hasAcceptEncoding = false;
    for (const [k, v] of req.headers || []) {
      const lk = k.toLowerCase();
      if (skip.has(lk)) continue;
      if (lk === "accept-encoding") hasAcceptEncoding = true;
      head += `${k}: ${v}\r\n`;
    }
    if (!hasAcceptEncoding) head += "Accept-Encoding: gzip, identity\r\n";

    const cookieStr = cookieJar ? cookieJar.headerValue() : "";
    if (cookieStr) head += `Cookie: ${cookieStr}\r\n`;

    if (bodyBytes && bodyBytes.byteLength > 0) {
      head += `Content-Length: ${bodyBytes.byteLength}\r\n`;
    } else if (method === "POST" || method === "PUT" || method === "PATCH") {
      head += "Content-Length: 0\r\n";
    }
    head += "Connection: close\r\n\r\n";

    const headBytes = latin1Enc(head);
    if (bodyBytes && bodyBytes.byteLength > 0) {
      await writer.write(concatBytes(headBytes, bodyBytes));
    } else {
      await writer.write(headBytes);
    }
    await writer.close().catch(() => {});

    const rawHead = await sb.readUntil(CRLF2);
    if (!rawHead) throw new Error("Guest closed connection before HTTP response headers");

    const lines = latin1Dec(rawHead).split("\r\n");
    const statusLine = lines[0] || "";
    const m = /^HTTP\/\d+\.\d+\s+(\d{3})(?:\s+(.*))?$/.exec(statusLine);
    if (!m) throw new Error(`Malformed HTTP status line: ${statusLine}`);
    const status = Number(m[1]);
    const statusText = m[2] || "";

    const headers = [];
    let contentLength = null;
    let isChunked = false;
    for (let i = 1; i < lines.length; i++) {
      const idx = lines[i].indexOf(":");
      if (idx <= 0) continue;
      const name = lines[i].slice(0, idx).trim();
      const val = lines[i].slice(idx + 1).trim();
      const lk = name.toLowerCase();
      if (lk === "set-cookie" && cookieJar) cookieJar.ingestSetCookie(val);
      if (lk === "content-length") contentLength = Number(val);
      if (lk === "transfer-encoding" && val.toLowerCase().includes("chunked")) isChunked = true;
      headers.push([name, val]);
    }

    let body = new Uint8Array(0);
    if (method !== "HEAD" && status !== 204 && status !== 304 && !(status >= 100 && status < 200)) {
      if (isChunked) {
        const chunks = [];
        while (true) {
          const lineBytes = await sb.readUntil(CRLF, 4096);
          if (!lineBytes) break;
          const sizeHex = latin1Dec(lineBytes).split(";")[0].trim();
          const size = parseInt(sizeHex, 16);
          if (!Number.isFinite(size) || size === 0) {
            await sb.readUntil(CRLF, 4096).catch(() => {});
            break;
          }
          chunks.push(await sb.readExact(size));
          await sb.readExact(2);
        }
        let total = 0;
        for (const c of chunks) total += c.length;
        body = new Uint8Array(total);
        let off = 0;
        for (const c of chunks) {
          body.set(c, off);
          off += c.length;
        }
      } else if (contentLength !== null && Number.isFinite(contentLength)) {
        body = contentLength > 0 ? await sb.readExact(contentLength) : new Uint8Array(0);
      } else {
        body = await sb.readRest();
      }
    }

    return { status, statusText, headers, body };
  } finally {
    try { writer.releaseLock(); } catch {}
    try { sock.close(); } catch {}
  }
}

export async function guestHttpRequest(vm, port, req, cookieJar, hostHeader = "127.0.0.1:8080", opts = {}) {
  const method = (req.method || "GET").toUpperCase();
  const idempotent = method === "GET" || method === "HEAD";
  const maxAttempts = idempotent ? 4 : 2;
  const onServerDown = typeof opts.onServerDown === "function" ? opts.onServerDown : null;
  let recoveredOnce = false;
  let lastErr;
  for (let attempt = 0; attempt < maxAttempts; attempt++) {
    try {
      return await withGuestHttpSlot(() => guestHttpRequestOnce(vm, port, req, cookieJar, hostHeader));
    } catch (err) {
      lastErr = err;
      const msg = String(err?.message || err);
      const isConnRefused = msg.includes("ECONNREFUSED") || msg.includes("Connection refused");
      if (isConnRefused && onServerDown && !recoveredOnce) {
        recoveredOnce = true;
        try {
          await onServerDown();
          continue;
        } catch {}
      }
      const retryable =
        isConnRefused ||
        msg.includes("Guest closed connection before HTTP response headers") ||
        msg.includes("Unexpected EOF") ||
        msg.includes("reset") ||
        msg.includes("closed");
      if ((!idempotent && !isConnRefused) || !retryable || attempt + 1 >= maxAttempts) throw err;
      await new Promise((r) => setTimeout(r, 200 * (attempt + 1)));
    }
  }
  throw lastErr;
}

function encodeClientWsFrame(opcode, payloadBytes) {
  const len = payloadBytes.length;
  const mask = new Uint8Array(4);
  crypto.getRandomValues(mask);

  let headerLen = 2 + 4;
  if (len >= 126 && len <= 65535) headerLen += 2;
  else if (len > 65535) headerLen += 8;

  const frame = new Uint8Array(headerLen + len);
  frame[0] = 0x80 | (opcode & 0x0f);
  let off = 2;
  if (len < 126) {
    frame[1] = 0x80 | len;
  } else if (len <= 65535) {
    frame[1] = 0x80 | 126;
    frame[2] = (len >>> 8) & 0xff;
    frame[3] = len & 0xff;
    off = 4;
  } else {
    frame[1] = 0x80 | 127;
    const big = BigInt(len);
    for (let i = 0; i < 8; i++) {
      frame[2 + i] = Number((big >> BigInt(56 - i * 8)) & 0xffn);
    }
    off = 10;
  }

  frame.set(mask, off);
  off += 4;
  for (let i = 0; i < len; i++) {
    frame[off + i] = payloadBytes[i] ^ mask[i & 3];
  }
  return frame;
}

async function readServerWsFrame(sb) {
  const ok = await sb.ensure(2);
  if (!ok) return null;
  const h = await sb.readExact(2);
  const fin = Boolean(h[0] & 0x80);
  const opcode = h[0] & 0x0f;
  const masked = Boolean(h[1] & 0x80);
  let len = h[1] & 0x7f;

  if (len === 126) {
    const ext = await sb.readExact(2);
    len = (ext[0] << 8) | ext[1];
  } else if (len === 127) {
    const ext = await sb.readExact(8);
    let big = 0n;
    for (let i = 0; i < 8; i++) big = (big << 8n) | BigInt(ext[i]);
    len = Number(big);
  }

  const maskKey = masked ? await sb.readExact(4) : null;
  const payload = len > 0 ? await sb.readExact(len) : new Uint8Array(0);
  if (maskKey) {
    for (let i = 0; i < payload.length; i++) payload[i] ^= maskKey[i & 3];
  }
  return { fin, opcode, payload };
}

export async function openGuestWebSocket(vm, port, path, protocols, origin, cookieJar, clientPort, hostHeader, opts = {}) {
  const onServerDown = typeof opts.onServerDown === "function" ? opts.onServerDown : null;
  let sock;
  try {
    sock = await vm.connect(port);
  } catch (err) {
    const msg = String(err?.message || err);
    if ((msg.includes("ECONNREFUSED") || msg.includes("Connection refused")) && onServerDown) {
      try {
        await onServerDown();
        sock = await vm.connect(port);
      } catch (retryErr) {
        try {
          clientPort.postMessage({ type: "error", message: String(retryErr?.message || retryErr) });
          clientPort.postMessage({ type: "close", code: 1006, reason: String(retryErr?.message || retryErr), wasClean: false });
          clientPort.close();
        } catch {}
        return;
      }
    } else {
      try {
        clientPort.postMessage({ type: "error", message: msg });
        clientPort.postMessage({ type: "close", code: 1006, reason: msg, wasClean: false });
        clientPort.close();
      } catch {}
      return;
    }
  }
  const writer = sock.writable.getWriter();
  const sb = new StreamBuffer(sock.readable.getReader());
  const utf8Dec = new TextDecoder();
  const utf8Enc = new TextEncoder();
  let closed = false;

  const cleanup = (code = 1006, reason = "", wasClean = false) => {
    if (closed) return;
    closed = true;
    try {
      clientPort.postMessage({ type: "close", code, reason, wasClean });
      clientPort.close();
    } catch {}
    try { writer.releaseLock(); } catch {}
    try { sock.close(); } catch {}
  };

  try {
    const keyBytes = new Uint8Array(16);
    crypto.getRandomValues(keyBytes);
    const wsKey = btoa(String.fromCharCode(...keyBytes));

    let req =
      `GET ${path} HTTP/1.1\r\n` +
      `Host: ${hostHeader}\r\n` +
      `Upgrade: websocket\r\n` +
      `Connection: Upgrade\r\n` +
      `Sec-WebSocket-Key: ${wsKey}\r\n` +
      `Sec-WebSocket-Version: 13\r\n`;
    if (origin) req += `Origin: ${origin}\r\n`;
    if (protocols && protocols.length) req += `Sec-WebSocket-Protocol: ${protocols.join(", ")}\r\n`;
    const cookieStr = cookieJar ? cookieJar.headerValue() : "";
    if (cookieStr) req += `Cookie: ${cookieStr}\r\n`;
    req += "\r\n";

    await writer.write(latin1Enc(req));

    const rawHead = await sb.readUntil(CRLF2);
    if (!rawHead) throw new Error("EOF during WebSocket handshake");
    const lines = latin1Dec(rawHead).split("\r\n");
    if (!lines[0].includes(" 101 ")) {
      throw new Error(`WebSocket upgrade rejected: ${lines[0]}`);
    }

    let selectedProtocol = "";
    for (let i = 1; i < lines.length; i++) {
      const idx = lines[i].indexOf(":");
      if (idx <= 0) continue;
      const k = lines[i].slice(0, idx).trim().toLowerCase();
      const v = lines[i].slice(idx + 1).trim();
      if (k === "sec-websocket-protocol") selectedProtocol = v;
      if (k === "set-cookie" && cookieJar) cookieJar.ingestSetCookie(v);
    }

    clientPort.onmessage = async (ev) => {
      const m = ev.data;
      if (!m || closed) return;
      try {
        if (m.type === "send") {
          const opcode = m.binary ? 0x2 : 0x1;
          const bytes = m.binary ? new Uint8Array(m.data) : utf8Enc.encode(m.data);
          await writer.write(encodeClientWsFrame(opcode, bytes));
        } else if (m.type === "close") {
          const code = m.code ?? 1000;
          const rBytes = utf8Enc.encode(m.reason || "");
          const payload = new Uint8Array(2 + rBytes.length);
          payload[0] = (code >>> 8) & 0xff;
          payload[1] = code & 0xff;
          payload.set(rBytes, 2);
          await writer.write(encodeClientWsFrame(0x8, payload));
          cleanup(code, m.reason || "", true);
        }
      } catch {
        cleanup(1006, "write error", false);
      }
    };
    clientPort.start();
    clientPort.postMessage({ type: "open", protocol: selectedProtocol });

    let fragOpcode = null;
    let fragChunks = [];

    while (!closed) {
      const frame = await readServerWsFrame(sb);
      if (!frame) {
        cleanup(1006, "EOF", false);
        break;
      }

      if (frame.opcode === 0x9) {
        await writer.write(encodeClientWsFrame(0xA, frame.payload)).catch(() => {});
        continue;
      }
      if (frame.opcode === 0xA) continue;
      if (frame.opcode === 0x8) {
        let code = 1000;
        let reason = "";
        if (frame.payload.length >= 2) {
          code = (frame.payload[0] << 8) | frame.payload[1];
          reason = utf8Dec.decode(frame.payload.subarray(2));
        }
        await writer.write(encodeClientWsFrame(0x8, frame.payload.subarray(0, 2))).catch(() => {});
        cleanup(code, reason, true);
        break;
      }

      if (frame.opcode === 0x1 || frame.opcode === 0x2) {
        if (frame.fin) {
          if (frame.opcode === 0x1) {
            clientPort.postMessage({ type: "message", binary: false, data: utf8Dec.decode(frame.payload) });
          } else {
            const buf = frame.payload.buffer.slice(
              frame.payload.byteOffset,
              frame.payload.byteOffset + frame.payload.byteLength
            );
            clientPort.postMessage({ type: "message", binary: true, data: buf }, [buf]);
          }
        } else {
          fragOpcode = frame.opcode;
          fragChunks = [frame.payload];
        }
      } else if (frame.opcode === 0x0 && fragOpcode !== null) {
        fragChunks.push(frame.payload);
        if (frame.fin) {
          let total = 0;
          for (const c of fragChunks) total += c.length;
          const full = new Uint8Array(total);
          let off = 0;
          for (const c of fragChunks) {
            full.set(c, off);
            off += c.length;
          }
          if (fragOpcode === 0x1) {
            clientPort.postMessage({ type: "message", binary: false, data: utf8Dec.decode(full) });
          } else {
            clientPort.postMessage({ type: "message", binary: true, data: full.buffer }, [full.buffer]);
          }
          fragOpcode = null;
          fragChunks = [];
        }
      }
    }
  } catch (err) {
    try {
      clientPort.postMessage({ type: "error", message: String(err?.message || err) });
    } catch {}
    cleanup(1006, String(err?.message || err), false);
  }
}

export async function ensureServiceWorkerReady(swUrl = "/sw.js") {
  if (!("serviceWorker" in navigator)) {
    throw new Error(
      `Service Workers require HTTPS or localhost. Current origin (${location.origin}) is not a secure context.`
    );
  }
  const reg = await navigator.serviceWorker.register(swUrl, { scope: "/" });
  reg.update().catch(() => {});
  await navigator.serviceWorker.ready;
  if (!navigator.serviceWorker.controller) {
    await new Promise((resolve) => {
      navigator.serviceWorker.addEventListener("controllerchange", resolve, { once: true });
    });
  }
  return reg;
}

export async function queryBridgeHost() {
  if (!("serviceWorker" in navigator) || !navigator.serviceWorker.controller) {
    return { hasHost: false };
  }
  return new Promise((resolve) => {
    const mc = new MessageChannel();
    const timer = setTimeout(() => {
      mc.port1.close();
      resolve({ hasHost: false });
    }, 1500);
    mc.port1.onmessage = (ev) => {
      clearTimeout(timer);
      mc.port1.close();
      resolve(ev.data || { hasHost: false });
    };
    navigator.serviceWorker.controller.postMessage({ type: "livebook-bridge-query" }, [mc.port2]);
  });
}

export function createLivebookHostBridge({
  vm,
  port = 8080,
  iframePort = 8081,
  transport = "websocket",
  swUrl = "/sw.js",
  shimSourceUrl = "/bridge/ws_shim.js",
  onRpc = null,
  onServerDown = null,
}) {
  const cookieJar = new CookieJar();
  const hostHeader = typeof location !== "undefined" ? location.host : `127.0.0.1:${port}`;
  let currentTransport = transport;
  let swPingTimer = null;

  const onSwMessage = async (event) => {
    const msg = event.data;
    if (!msg || typeof msg !== "object") return;

    if (msg.type === "livebook-bridge-probe") {
      const replyPort = event.ports[0];
      if (replyPort) {
        replyPort.postMessage({ role: "host", transport: currentTransport });
        replyPort.close();
      }
      return;
    }

    if (msg.type === "livebook-http-request") {
      const replyPort = event.ports[0];
      if (!replyPort) return;
      try {
        const targetPort = msg.path && msg.path.startsWith("/iframe/") ? iframePort : port;
        const res = await guestHttpRequest(vm, targetPort, msg, cookieJar, hostHeader, { onServerDown });
        const bodyBuf = res.body.buffer.slice(res.body.byteOffset, res.body.byteOffset + res.body.byteLength);
        replyPort.postMessage(
          { status: res.status, statusText: res.statusText, headers: res.headers, body: bodyBuf },
          [bodyBuf]
        );
      } catch (err) {
        replyPort.postMessage({ error: String(err?.message || err) });
      }
      return;
    }

    if (msg.type === "livebook-ws-open") {
      const clientPort = event.ports[0];
      if (!clientPort) return;
      openGuestWebSocket(vm, port, msg.path, msg.protocols, msg.origin, cookieJar, clientPort, hostHeader, { onServerDown });
      return;
    }

    if (msg.type === "livemd-rpc" && onRpc) {
      const rpcPort = event.ports[0];
      if (!rpcPort) return;
      onRpc(msg, rpcPort);
    }
  };

  const onWindowMessage = (event) => {
    if (event.origin !== window.location.origin) return;
    const msg = event.data;
    if (!msg || msg.type !== "livebook-ws-open") return;
    const clientPort = event.ports[0];
    if (!clientPort) return;
    openGuestWebSocket(vm, port, msg.path, msg.protocols, msg.origin, cookieJar, clientPort, hostHeader, { onServerDown });
  };

  async function registerAsHost() {
    await ensureServiceWorkerReady(swUrl);
    navigator.serviceWorker.addEventListener("message", onSwMessage);
    window.addEventListener("message", onWindowMessage);
    const res = await sendBridgeConfig(currentTransport);
    if (!swPingTimer) {
      swPingTimer = setInterval(() => {
        try {
          navigator.serviceWorker.controller?.postMessage({
            type: "livebook-bridge-register",
            transport: currentTransport,
            shimSourceUrl,
          });
        } catch {}
      }, 20000);
    }
    return res;
  }

  async function sendBridgeConfig(nextTransport) {
    currentTransport = nextTransport;
    if (!("serviceWorker" in navigator) || !navigator.serviceWorker.controller) {
      return { ok: false };
    }
    return new Promise((resolve) => {
      const mc = new MessageChannel();
      mc.port1.onmessage = (ev) => {
        mc.port1.close();
        resolve(ev.data);
      };
      navigator.serviceWorker.controller.postMessage(
        { type: "livebook-bridge-register", transport: currentTransport, shimSourceUrl },
        [mc.port2]
      );
    });
  }

  function destroy() {
    if (swPingTimer) {
      clearInterval(swPingTimer);
      swPingTimer = null;
    }
    if ("serviceWorker" in navigator) {
      navigator.serviceWorker.removeEventListener("message", onSwMessage);
      try {
        navigator.serviceWorker.controller?.postMessage({ type: "livebook-bridge-unregister" });
      } catch {}
    }
    window.removeEventListener("message", onWindowMessage);
  }

  return {
    cookieJar,
    registerAsHost,
    setTransport: sendBridgeConfig,
    getTransport: () => currentTransport,
    destroy,
  };
}
