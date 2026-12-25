// ============================================================================
// livemd.page Host-side Multi-Tab Livebook HTTP/1.1 + WebSocket Bridge
// Serves HTTP requests and direct MessagePort WebSockets from all browser tabs
// through the single elected Host Tab's unkernel VM (vm.connect(8080/8081)).
// ============================================================================

export const MAX_GUEST_HTTP_BODY = 64 * 1024 * 1024;
export const MAX_GUEST_WS_FRAME = 16 * 1024 * 1024;
export const MAX_GUEST_WS_MSG = 32 * 1024 * 1024;
export const MAX_WS_PENDING_WRITE_BYTES = 8 * 1024 * 1024;
export const MAX_GUEST_HTTP_HEADERS = 128;
export const GUEST_HTTP_TIMEOUT_MS = 45000;
export const GUEST_WS_HANDSHAKE_TIMEOUT_MS = 15000;
export const MAX_COOKIES = 64;
export const MAX_COOKIE_LENGTH = 4096;
export const MAX_COOKIE_JAR_CHARS = 32 * 1024;

const CRLF2 = new Uint8Array([13, 10, 13, 10]);
const CRLF = new Uint8Array([13, 10]);
const HTTP_METHOD_RE = /^[A-Z]+$/;
const HTTP_TOKEN_RE = /^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$/;
const WS_PROTO_RE = HTTP_TOKEN_RE;
const SW_CLAIM_TIMEOUT_MS = 1500;
const SW_CLAIM_RELOAD_KEY = "livemd_sw_claim_reload_ts";
const SW_CLAIM_RELOAD_WINDOW_MS = 15000;

export const latin1Enc = (s) => {
  if (typeof s !== "string") {
    throw new TypeError("latin1Enc expects a string");
  }
  const b = new Uint8Array(s.length);
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i);
    if (c > 0xff) {
      throw new Error(
        `Invalid non-Latin1 code unit U+${c.toString(16).toUpperCase().padStart(4, "0")} in HTTP wire data`
      );
    }
    b[i] = c;
  }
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

function indexOfBytes(haystack, needle, startOffset = 0, haystackLen = haystack.length) {
  const start = Math.max(0, startOffset);
  const limit = haystackLen - needle.length;
  outer: for (let i = start; i <= limit; i++) {
    for (let j = 0; j < needle.length; j++) {
      if (haystack[i + j] !== needle[j]) continue outer;
    }
    return i;
  }
  return -1;
}

export function isValidHttpMethod(method) {
  return typeof method === "string" && HTTP_METHOD_RE.test(method);
}

export function isValidHttpPath(p) {
  return typeof p === "string" && /^\/[\x21-\x7e]*$/.test(p);
}

export function isValidHttpHeaderName(name) {
  return typeof name === "string" && HTTP_TOKEN_RE.test(name);
}

export function isValidHttpHeaderValue(v) {
  if (typeof v !== "string") return false;
  for (let i = 0; i < v.length; i++) {
    const c = v.charCodeAt(i);
    if ((c < 0x20 && c !== 0x09) || c === 0x7f || c > 0xff) return false;
  }
  return true;
}

export function isValidHostHeader(hostHeader) {
  return (
    typeof hostHeader === "string" &&
    hostHeader.length > 0 &&
    hostHeader.length <= 255 &&
    /^[\x21-\x7e]+$/.test(hostHeader)
  );
}

export function validateWsProtocols(protocols) {
  if (protocols == null) return [];
  if (!Array.isArray(protocols)) return null;
  const out = [];
  for (const p of protocols) {
    if (typeof p !== "string" || !WS_PROTO_RE.test(p)) return null;
    out.push(p);
  }
  return out;
}

function constantTimeEqual(a, b) {
  if (typeof a !== "string" || typeof b !== "string") return false;
  let diff = a.length ^ b.length;
  const maxLen = Math.max(a.length, b.length);
  for (let i = 0; i < maxLen; i++) {
    const ca = i < a.length ? a.charCodeAt(i) : 0;
    const cb = i < b.length ? b.charCodeAt(i) : 0;
    diff |= ca ^ cb;
  }
  return diff === 0;
}

function rejectWsClientPort(clientPort, reason, code = 1008) {
  try {
    clientPort.postMessage({ type: "error", message: reason });
    clientPort.postMessage({ type: "close", code, reason, wasClean: false });
    clientPort.close();
  } catch {}
}

export class StreamBuffer {
  constructor(reader) {
    this.reader = reader;
    this.chunks = [];
    this.headIdx = 0;
    this.headOffset = 0;
    this.totalLen = 0;
    this.eof = false;
  }

  _push(chunk) {
    if (!chunk || !chunk.byteLength) return;
    const bytes = chunk instanceof Uint8Array ? chunk : new Uint8Array(chunk);
    this.chunks.push(bytes);
    this.totalLen += bytes.byteLength;
  }

  _unshift(chunk) {
    if (!chunk || !chunk.byteLength) return;
    const bytes = chunk instanceof Uint8Array ? chunk : new Uint8Array(chunk);
    if (this.headIdx > 0) {
      this.headIdx--;
      this.chunks[this.headIdx] = bytes;
    } else {
      this.chunks.unshift(bytes);
    }
    this.headOffset = 0;
    this.totalLen += bytes.byteLength;
  }

  _compactQueue() {
    if (this.headIdx >= this.chunks.length) {
      this.chunks.length = 0;
      this.headIdx = 0;
      this.headOffset = 0;
    } else if (this.headIdx > 64 && this.headIdx * 2 >= this.chunks.length) {
      this.chunks = this.chunks.slice(this.headIdx);
      this.headIdx = 0;
    }
  }

  async _pullNextChunk() {
    if (this.headIdx < this.chunks.length) {
      const first = this.chunks[this.headIdx];
      const slice = this.headOffset === 0 ? first : first.subarray(this.headOffset);
      this.headIdx++;
      this.headOffset = 0;
      this.totalLen -= slice.byteLength;
      this._compactQueue();
      return slice;
    }
    if (this.eof) return null;
    while (true) {
      const { value, done } = await this.reader.read();
      if (done) {
        this.eof = true;
        return null;
      }
      if (value && value.byteLength) {
        return value instanceof Uint8Array ? value : new Uint8Array(value);
      }
    }
  }

  _take(n) {
    if (n === 0) return new Uint8Array(0);
    const first = this.chunks[this.headIdx];
    const firstAvail = first.byteLength - this.headOffset;
    if (n <= firstAvail) {
      const out =
        this.headOffset === 0 && n === first.byteLength
          ? first
          : first.slice(this.headOffset, this.headOffset + n);
      this.headOffset += n;
      this.totalLen -= n;
      if (this.headOffset >= first.byteLength) {
        this.headIdx++;
        this.headOffset = 0;
        this._compactQueue();
      }
      return out;
    }

    const out = new Uint8Array(n);
    let off = 0;
    let remaining = n;
    while (remaining > 0) {
      const chunk = this.chunks[this.headIdx];
      const avail = chunk.byteLength - this.headOffset;
      if (avail <= remaining) {
        out.set(this.headOffset === 0 ? chunk : chunk.subarray(this.headOffset), off);
        off += avail;
        remaining -= avail;
        this.totalLen -= avail;
        this.headIdx++;
        this.headOffset = 0;
      } else {
        out.set(chunk.subarray(this.headOffset, this.headOffset + remaining), off);
        this.headOffset += remaining;
        this.totalLen -= remaining;
        remaining = 0;
      }
    }
    this._compactQueue();
    return out;
  }

  async ensure(n) {
    while (this.totalLen < n && !this.eof) {
      const { value, done } = await this.reader.read();
      if (done) {
        this.eof = true;
        break;
      }
      if (value && value.byteLength) this._push(value);
    }
    return this.totalLen >= n;
  }

  async readUntil(markerBytes, maxBytes = 65536) {
    // Fast path checks the head chunk in place without copying trailing body bytes
    if (this.headIdx < this.chunks.length) {
      const first = this.chunks[this.headIdx];
      const avail = first.byteLength - this.headOffset;
      const searchEnd = this.headOffset + Math.min(avail, maxBytes + markerBytes.length);
      const idx = indexOfBytes(first, markerBytes, this.headOffset, searchEnd);
      if (idx !== -1) {
        const matchLen = idx - this.headOffset;
        if (matchLen > maxBytes) throw new Error("HTTP header too large");
        const chunk = first.slice(this.headOffset, idx);
        this.headOffset = idx + markerBytes.length;
        this.totalLen -= matchLen + markerBytes.length;
        if (this.headOffset >= first.byteLength) {
          this.headIdx++;
          this.headOffset = 0;
          this._compactQueue();
        }
        return chunk;
      }
      if (avail > maxBytes) throw new Error("HTTP header too large");
    }

    // Power-of-two growable buffer + incremental scanOffset for O(N) scanning
    const capLimit = maxBytes + markerBytes.length;
    let cap = 256;
    let arr = new Uint8Array(cap);
    let len = 0;
    let scanOffset = 0;

    while (true) {
      const chunk = await this._pullNextChunk();
      if (!chunk) return null;

      const toCopy = Math.min(chunk.byteLength, capLimit - len);
      const tail = toCopy < chunk.byteLength ? chunk.subarray(toCopy) : null;
      const needed = len + toCopy;
      if (needed > cap) {
        while (cap < needed) cap *= 2;
        const next = new Uint8Array(cap);
        if (len > 0) next.set(arr.subarray(0, len), 0);
        arr = next;
      }
      arr.set(toCopy === chunk.byteLength ? chunk : chunk.subarray(0, toCopy), len);
      len = needed;

      const idx = indexOfBytes(arr, markerBytes, scanOffset, len);
      if (idx !== -1) {
        if (idx > maxBytes) throw new Error("HTTP header too large");
        const out = arr.slice(0, idx);
        if (tail && tail.byteLength) this._unshift(tail);
        const remStart = idx + markerBytes.length;
        if (remStart < len) this._unshift(arr.slice(remStart, len));
        return out;
      }

      if (len > maxBytes || tail !== null) {
        throw new Error("HTTP header too large");
      }
      scanOffset = Math.max(0, len - (markerBytes.length - 1));
    }
  }

  async readExact(n) {
    if (!Number.isSafeInteger(n) || n < 0) {
      throw new Error(`Invalid byte length (${n})`);
    }
    if (n === 0) return new Uint8Array(0);
    const ok = await this.ensure(n);
    if (!ok) throw new Error("Unexpected EOF");
    return this._take(n);
  }

  async readRest(maxBytes = MAX_GUEST_HTTP_BODY) {
    if (this.totalLen > maxBytes) {
      throw new Error(`Guest HTTP response body exceeds maximum size (${maxBytes} bytes)`);
    }
    while (!this.eof) {
      const { value, done } = await this.reader.read();
      if (done) {
        this.eof = true;
        break;
      }
      if (value && value.byteLength) {
        if (this.totalLen + value.byteLength > maxBytes) {
          throw new Error(`Guest HTTP response body exceeds maximum size (${maxBytes} bytes)`);
        }
        this._push(value);
      }
    }
    return this._take(this.totalLen);
  }
}

export class CookieJar {
  constructor({
    maxCookies = MAX_COOKIES,
    maxCookieLength = MAX_COOKIE_LENGTH,
    maxTotalChars = MAX_COOKIE_JAR_CHARS,
  } = {}) {
    this.maxCookies = maxCookies;
    this.maxCookieLength = maxCookieLength;
    this.maxTotalChars = maxTotalChars;
    this.cookies = new Map(); // name -> { value, expiresAt }
    this.totalPairChars = 0;
  }

  _deleteKey(name) {
    const entry = this.cookies.get(name);
    if (!entry) return;
    this.totalPairChars -= name.length + 1 + entry.value.length;
    this.cookies.delete(name);
  }

  _pruneExpired(nowMs = Date.now()) {
    for (const [name, entry] of Array.from(this.cookies.entries())) {
      if (entry && entry.expiresAt !== null && entry.expiresAt <= nowMs) {
        this._deleteKey(name);
      }
    }
  }

  ingestSetCookie(headerValue, nowMs = Date.now()) {
    if (!headerValue || typeof headerValue !== "string") return;
    if (!isValidHttpHeaderValue(headerValue)) return;

    const parts = headerValue.split(";");
    const pair = parts[0].trim();
    const eq = pair.indexOf("=");
    if (eq <= 0) return;

    const name = pair.slice(0, eq).trim();
    const val = pair.slice(eq + 1).trim();
    if (!HTTP_TOKEN_RE.test(name) || !isValidHttpHeaderValue(val)) return;

    let expired = false;
    let hasMaxAge = false;
    let expiresAt = null;
    for (let i = 1; i < parts.length; i++) {
      const rawAttr = parts[i].trim();
      if (!rawAttr) continue;
      const attrEq = rawAttr.indexOf("=");
      if (attrEq <= 0) continue;
      const attrName = rawAttr.slice(0, attrEq).trim().toLowerCase();
      const attrVal = rawAttr.slice(attrEq + 1).trim();
      if (attrName === "max-age") {
        if (/^-?\d+$/.test(attrVal)) {
          hasMaxAge = true;
          const secs = Number(attrVal);
          if (secs <= 0) {
            expired = true;
            expiresAt = null;
          } else {
            expired = false;
            expiresAt = nowMs + secs * 1000;
          }
        }
      } else if (attrName === "expires" && !hasMaxAge) {
        const expiresMs = Date.parse(attrVal);
        if (Number.isFinite(expiresMs)) {
          if (expiresMs <= nowMs) {
            expired = true;
            expiresAt = null;
          } else {
            expiresAt = expiresMs;
          }
        }
      }
    }

    if (expired) {
      this._deleteKey(name);
      return;
    }

    const entrySize = name.length + 1 + val.length;
    if (
      this.maxCookies <= 0 ||
      name.length + val.length > this.maxCookieLength ||
      entrySize > this.maxTotalChars
    ) {
      return;
    }

    if (this.cookies.has(name)) {
      this._deleteKey(name);
    }

    if (
      this.cookies.size >= this.maxCookies ||
      this.totalPairChars + entrySize + this.cookies.size * 2 > this.maxTotalChars
    ) {
      this._pruneExpired(nowMs);
    }

    while (
      this.cookies.size > 0 &&
      (this.cookies.size >= this.maxCookies ||
        this.totalPairChars + entrySize + this.cookies.size * 2 > this.maxTotalChars)
    ) {
      const oldestKey = this.cookies.keys().next().value;
      if (oldestKey === undefined) break;
      this._deleteKey(oldestKey);
    }

    this.cookies.set(name, { value: val, expiresAt });
    this.totalPairChars += entrySize;
  }

  headerValue(nowMs = Date.now()) {
    this._pruneExpired(nowMs);
    if (!this.cookies.size) return "";
    return Array.from(this.cookies.entries())
      .map(([k, entry]) => `${k}=${entry.value}`)
      .join("; ");
  }

  clear() {
    this.cookies.clear();
    this.totalPairChars = 0;
  }
}

// Bound concurrent vsock HTTP connections so parallel font/asset bursts from Host
// and P2P Guests never overwhelm unkernel vsock or trigger early EOF before headers.
// Long-held Phoenix LongPoll paths use a separate generous pool so open LongPolls
// never starve static assets or API calls.
export const MAX_CONCURRENT_GUEST_HTTP = 8;
export const MAX_CONCURRENT_GUEST_LONGPOLL = 16;
const GUEST_LONGPOLL_PATH_RE = /^\/(?:live|socket)\/longpoll(?:\/|\?|$)/;

function makeAbortError(message = "Guest HTTP request aborted") {
  const err = new Error(message);
  err.name = "AbortError";
  err.aborted = true;
  return err;
}

function createSlotSemaphore(limit) {
  let active = 0;
  const queue = [];
  return function withSlot(fn, signal = null) {
    if (signal?.aborted) {
      return Promise.reject(makeAbortError());
    }
    return new Promise((resolve, reject) => {
      let started = false;
      let queuedEntry = null;
      const onAbort = () => {
        if (started) return;
        if (queuedEntry) {
          const idx = queue.indexOf(queuedEntry);
          if (idx !== -1) queue.splice(idx, 1);
          queuedEntry = null;
        }
        reject(makeAbortError());
      };
      const run = async () => {
        started = true;
        queuedEntry = null;
        signal?.removeEventListener?.("abort", onAbort);
        if (signal?.aborted) {
          reject(makeAbortError());
          const next = queue.shift();
          if (next) next();
          return;
        }
        active++;
        try {
          resolve(await fn());
        } catch (err) {
          reject(err);
        } finally {
          active--;
          const next = queue.shift();
          if (next) next();
        }
      };
      if (active < limit) {
        run();
      } else {
        queuedEntry = run;
        signal?.addEventListener?.("abort", onAbort, { once: true });
        queue.push(run);
      }
    });
  };
}

const withGuestHttpSlot = createSlotSemaphore(MAX_CONCURRENT_GUEST_HTTP);
const withGuestLongpollSlot = createSlotSemaphore(MAX_CONCURRENT_GUEST_LONGPOLL);

async function guestHttpRequestOnce(
  vm,
  port,
  req,
  cookieJar,
  hostHeader = "127.0.0.1:8080",
  state = null,
  opts = {}
) {
  const externalSignal = opts.signal || req?.signal || null;
  if (externalSignal?.aborted) {
    throw makeAbortError();
  }

  const method = String(req.method || "GET").toUpperCase();
  if (!isValidHttpMethod(method)) {
    throw new Error("Invalid HTTP request method");
  }
  const path = req.path || "/";
  if (!isValidHttpPath(path)) {
    throw new Error("Invalid HTTP request path");
  }
  if (!isValidHostHeader(hostHeader)) {
    throw new Error("Invalid HTTP Host header");
  }
  const bodyBytes = req.body ? new Uint8Array(req.body) : null;

  const rawHeaders = Array.isArray(req.headers) ? req.headers : [];
  if (rawHeaders.length > MAX_GUEST_HTTP_HEADERS) {
    throw new Error("Too many HTTP request headers");
  }

  const skip = new Set([
    "host",
    "connection",
    "keep-alive",
    "content-length",
    "transfer-encoding",
    "cookie",
    "upgrade",
    "expect",
    "te",
    "trailer",
    "proxy-authorization",
    "proxy-connection",
    "proxy-authenticate",
  ]);
  let head = `${method} ${path} HTTP/1.1\r\nHost: ${hostHeader}\r\n`;
  let hasAcceptEncoding = false;
  for (const entry of rawHeaders) {
    if (!Array.isArray(entry) || entry.length < 2) continue;
    const k = entry[0];
    const v = entry[1];
    if (!isValidHttpHeaderName(k)) {
      throw new Error("Invalid HTTP header name");
    }
    const valStr = String(v);
    if (!isValidHttpHeaderValue(valStr)) {
      throw new Error(`Invalid HTTP header value (${k})`);
    }
    const lk = k.toLowerCase();
    if (skip.has(lk)) continue;
    if (lk === "accept-encoding") hasAcceptEncoding = true;
    head += `${k}: ${valStr}\r\n`;
  }
  // Livebook Plug.Static ships precompressed .gz static assets in EROFS (for example app.js.gz and app.css.gz)
  // without uncompressed duplicates, so default requests must advertise gzip alongside identity.
  if (!hasAcceptEncoding) head += "Accept-Encoding: gzip, identity\r\n";

  const cookieStr = cookieJar ? cookieJar.headerValue() : "";
  if (cookieStr) {
    if (!isValidHttpHeaderValue(cookieStr)) {
      throw new Error("Invalid Cookie header value");
    }
    head += `Cookie: ${cookieStr}\r\n`;
  }

  if (bodyBytes && bodyBytes.byteLength > 0) {
    head += `Content-Length: ${bodyBytes.byteLength}\r\n`;
  } else if (method === "POST" || method === "PUT" || method === "PATCH") {
    head += "Content-Length: 0\r\n";
  }
  head += "Connection: close\r\n\r\n";

  const headBytes = latin1Enc(head);

  const rawTimeout = opts.timeoutMs ?? req.timeoutMs;
  const timeoutMs =
    Number.isFinite(Number(rawTimeout)) && Number(rawTimeout) > 0
      ? Number(rawTimeout)
      : GUEST_HTTP_TIMEOUT_MS;
  const ac = typeof AbortController === "function" ? new AbortController() : null;
  let sock = null;
  let writer = null;
  let reader = null;
  let timer = null;
  let timedOut = false;
  let aborted = false;
  let rejectCancel = null;

  const abortSocketResources = (reasonMsg = "Guest HTTP request cancelled") => {
    try { writer?.abort(new Error(reasonMsg)).catch(() => {}); } catch {}
    try { writer?.releaseLock(); } catch {}
    try { reader?.cancel(new Error(reasonMsg)).catch(() => {}); } catch {}
    try { reader?.releaseLock(); } catch {}
    try { sock?.close(); } catch {}
  };

  const cancelPromise = new Promise((_, reject) => {
    rejectCancel = reject;
  });
  cancelPromise.catch(() => {});

  timer = setTimeout(() => {
    timedOut = true;
    try { ac?.abort(new Error("Guest HTTP request timed out")); } catch {}
    abortSocketResources("Guest HTTP request timed out");
    rejectCancel?.(new Error(`Guest HTTP request timed out after ${timeoutMs}ms`));
  }, timeoutMs);

  const onExternalAbort = () => {
    aborted = true;
    try { ac?.abort(makeAbortError()); } catch {}
    abortSocketResources("Guest HTTP request aborted");
    rejectCancel?.(makeAbortError());
  };
  externalSignal?.addEventListener?.("abort", onExternalAbort, { once: true });

  const exchangePromise = (async () => {
    const connectPromise = Promise.resolve().then(() => vm.connect(port));
    connectPromise.then(
      (lateSock) => {
        if (timedOut || aborted || ac?.signal?.aborted || externalSignal?.aborted) {
          try { lateSock?.close(); } catch {}
        }
      },
      () => {}
    );
    try {
      sock = await Promise.race([connectPromise, cancelPromise]);
    } catch (err) {
      if (!timedOut && !aborted && state) state.connectFailed = true;
      throw err;
    }

    if (aborted || externalSignal?.aborted) {
      try { sock?.close(); } catch {}
      throw makeAbortError();
    }
    if (timedOut || ac?.signal?.aborted) {
      try { sock?.close(); } catch {}
      throw new Error(`Guest HTTP request timed out after ${timeoutMs}ms`);
    }

    writer = sock.writable.getWriter();
    reader = sock.readable.getReader();
    const sb = new StreamBuffer(reader);

    try {
      if (state) state.wrote = true;
      if (bodyBytes && bodyBytes.byteLength > 0) {
        await writer.write(concatBytes(headBytes, bodyBytes));
      } else {
        await writer.write(headBytes);
      }
      // Do not half-close writable before reading response headers because strict
      // HTTP/1.1 servers treat an early client FIN as disconnect before response headers.

      const rawHead = await sb.readUntil(CRLF2);
      if (!rawHead) throw new Error("Guest closed connection before HTTP response headers");

      const lines = latin1Dec(rawHead).split("\r\n");
      const statusLine = lines[0] || "";
      const m = /^HTTP\/\d+\.\d+\s+(\d{3})(?:\s+(.*))?$/.exec(statusLine);
      if (!m) throw new Error(`Malformed HTTP status line (${statusLine})`);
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
        if (lk === "content-length") {
          const clStr = val.trim();
          if (!/^\d+$/.test(clStr)) {
            throw new Error(`Malformed Content-Length header (${val})`);
          }
          const parsedCl = Number(clStr);
          if (!Number.isSafeInteger(parsedCl) || parsedCl < 0) {
            throw new Error(`Invalid Content-Length header (${val})`);
          }
          if (contentLength !== null && contentLength !== parsedCl) {
            throw new Error("Conflicting Content-Length headers");
          }
          contentLength = parsedCl;
        }
        if (lk === "transfer-encoding" && val.toLowerCase().includes("chunked")) isChunked = true;
        headers.push([name, val]);
      }

      let body = new Uint8Array(0);
      if (
        method !== "HEAD" &&
        status !== 204 &&
        status !== 205 &&
        status !== 304 &&
        !(status >= 100 && status < 200)
      ) {
        if (isChunked) {
          const chunks = [];
          let total = 0;
          while (true) {
            const lineBytes = await sb.readUntil(CRLF, 4096);
            if (!lineBytes) throw new Error("Unexpected EOF in chunked response");
            const sizeHex = latin1Dec(lineBytes).split(";")[0].trim();
            if (!/^[0-9a-fA-F]+$/.test(sizeHex)) {
              throw new Error(`Malformed HTTP chunk size (${sizeHex})`);
            }
            const size = parseInt(sizeHex, 16);
            if (!Number.isSafeInteger(size) || size < 0) {
              throw new Error(`Invalid HTTP chunk size (${sizeHex})`);
            }
            if (size === 0) {
              while (true) {
                const trailer = await sb.readUntil(CRLF, 4096).catch(() => null);
                if (!trailer || trailer.length === 0) break;
              }
              break;
            }
            if (size > MAX_GUEST_HTTP_BODY || total + size > MAX_GUEST_HTTP_BODY) {
              throw new Error(
                `Guest HTTP chunked response body exceeds maximum size (${MAX_GUEST_HTTP_BODY} bytes)`
              );
            }
            chunks.push(await sb.readExact(size));
            const term = await sb.readExact(2);
            if (term[0] !== 13 || term[1] !== 10) {
              throw new Error("Malformed HTTP chunk terminator");
            }
            total += size;
          }
          body = new Uint8Array(total);
          let off = 0;
          for (const c of chunks) {
            body.set(c, off);
            off += c.length;
          }
        } else if (contentLength !== null) {
          if (contentLength > MAX_GUEST_HTTP_BODY) {
            throw new Error(
              `Guest HTTP response body exceeds maximum size (${MAX_GUEST_HTTP_BODY} bytes)`
            );
          }
          body = contentLength > 0 ? await sb.readExact(contentLength) : new Uint8Array(0);
        } else {
          body = await sb.readRest(MAX_GUEST_HTTP_BODY);
        }
      }

      return { status, statusText, headers, body };
    } finally {
      try { writer?.releaseLock(); } catch {}
      try { reader?.releaseLock(); } catch {}
      try { sock?.close(); } catch {}
    }
  })();
  exchangePromise.catch(() => {});

  try {
    return await Promise.race([exchangePromise, cancelPromise]);
  } finally {
    if (timer !== null) {
      clearTimeout(timer);
      timer = null;
    }
    externalSignal?.removeEventListener?.("abort", onExternalAbort);
    if (timedOut || aborted) {
      abortSocketResources(aborted ? "Guest HTTP request aborted" : "Guest HTTP request timed out");
    }
  }
}

function sleepAbortable(ms, signal = null) {
  if (signal?.aborted) return Promise.reject(makeAbortError());
  return new Promise((resolve, reject) => {
    const t = setTimeout(() => {
      signal?.removeEventListener?.("abort", onAbort);
      resolve();
    }, ms);
    const onAbort = () => {
      clearTimeout(t);
      reject(makeAbortError());
    };
    signal?.addEventListener?.("abort", onAbort, { once: true });
  });
}

export async function guestHttpRequest(
  vm,
  port,
  req,
  cookieJar,
  hostHeader = "127.0.0.1:8080",
  opts = {}
) {
  const signal = opts.signal || req?.signal || null;
  if (signal?.aborted) {
    throw makeAbortError();
  }
  const method = String(req.method || "GET").toUpperCase();
  const idempotent = method === "GET" || method === "HEAD";
  const maxAttempts = idempotent ? 4 : 2;
  const onServerDown = typeof opts.onServerDown === "function" ? opts.onServerDown : null;
  const runWithSlot = GUEST_LONGPOLL_PATH_RE.test(req?.path || "")
    ? withGuestLongpollSlot
    : withGuestHttpSlot;
  let recoveredOnce = false;
  let lastErr;
  for (let attempt = 0; attempt < maxAttempts; attempt++) {
    if (signal?.aborted) throw makeAbortError();
    const state = { connectFailed: false, wrote: false };
    try {
      return await runWithSlot(
        () => guestHttpRequestOnce(vm, port, req, cookieJar, hostHeader, state, opts),
        signal
      );
    } catch (err) {
      lastErr = err;
      if (signal?.aborted || err?.aborted || err?.name === "AbortError") {
        throw err;
      }
      const msg = String(err?.message || err);
      const isConnRefused = msg.includes("ECONNREFUSED") || msg.includes("Connection refused");
      if (isConnRefused && !state.wrote && onServerDown && !recoveredOnce) {
        recoveredOnce = true;
        try {
          await onServerDown();
          if (signal?.aborted) throw makeAbortError();
          continue;
        } catch (recErr) {
          if (signal?.aborted || recErr?.aborted) throw recErr;
        }
      }
      const retryable = idempotent
        ? isConnRefused ||
          msg.includes("Guest closed connection before HTTP response headers") ||
          msg.includes("Unexpected EOF") ||
          msg.includes("reset") ||
          msg.includes("closed")
        : !state.wrote && state.connectFailed && isConnRefused;
      if (!retryable || attempt + 1 >= maxAttempts) throw err;
      await sleepAbortable(200 * (attempt + 1), signal);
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
    if (big > BigInt(MAX_GUEST_WS_FRAME)) {
      const err = new Error(`WebSocket frame exceeds maximum size (${MAX_GUEST_WS_FRAME} bytes)`);
      err.wsCode = 1009;
      throw err;
    }
    len = Number(big);
  }

  if (!Number.isSafeInteger(len) || len < 0 || len > MAX_GUEST_WS_FRAME) {
    const err = new Error(`WebSocket frame exceeds maximum size (${MAX_GUEST_WS_FRAME} bytes)`);
    err.wsCode = 1009;
    throw err;
  }

  const maskKey = masked ? await sb.readExact(4) : null;
  const payload = len > 0 ? await sb.readExact(len) : new Uint8Array(0);
  if (maskKey) {
    for (let i = 0; i < payload.length; i++) payload[i] ^= maskKey[i & 3];
  }
  return { fin, opcode, payload };
}

export async function openGuestWebSocket(
  vm,
  port,
  path,
  protocols,
  origin,
  cookieJar,
  clientPort,
  hostHeader,
  opts = {}
) {
  if (!isValidHttpPath(path)) {
    rejectWsClientPort(clientPort, "Invalid WebSocket path", 1008);
    return;
  }
  const validProtos = validateWsProtocols(protocols);
  if (validProtos === null) {
    rejectWsClientPort(clientPort, "Invalid WebSocket protocol", 1008);
    return;
  }
  const effectiveHost = hostHeader || `127.0.0.1:${port}`;
  if (!isValidHostHeader(effectiveHost)) {
    rejectWsClientPort(clientPort, "Invalid Host header", 1008);
    return;
  }
  if (origin && !isValidHttpHeaderValue(String(origin))) {
    rejectWsClientPort(clientPort, "Invalid Origin header", 1008);
    return;
  }

  const onServerDown = typeof opts.onServerDown === "function" ? opts.onServerDown : null;
  const activeConnections = opts.activeConnections || null;
  const rawHandshakeTimeout = opts.handshakeTimeoutMs;
  const handshakeTimeoutMs =
    Number.isFinite(Number(rawHandshakeTimeout)) && Number(rawHandshakeTimeout) > 0
      ? Number(rawHandshakeTimeout)
      : GUEST_WS_HANDSHAKE_TIMEOUT_MS;

  let closed = false;
  let sock = null;
  let writer = null;
  let reader = null;
  let handshakeTimer = null;
  let writeChain = Promise.resolve();
  let pendingWriteBytes = 0;
  const maxPendingWriteBytes =
    Number.isFinite(Number(opts.maxPendingWriteBytes)) && Number(opts.maxPendingWriteBytes) > 0
      ? Number(opts.maxPendingWriteBytes)
      : MAX_WS_PENDING_WRITE_BYTES;

  const clearHandshakeTimer = () => {
    if (handshakeTimer !== null) {
      clearTimeout(handshakeTimer);
      handshakeTimer = null;
    }
  };

  const cleanup = (code = 1006, reason = "", wasClean = false) => {
    clearHandshakeTimer();
    if (closed) return;
    closed = true;
    pendingWriteBytes = 0;
    if (activeConnections) activeConnections.delete(cleanup);
    try {
      clientPort.postMessage({ type: "close", code, reason, wasClean });
      clientPort.close();
    } catch {}
    try { writer?.releaseLock(); } catch {}
    try { reader?.cancel().catch(() => {}); } catch {}
    try { reader?.releaseLock(); } catch {}
    try { sock?.close(); } catch {}
  };

  const enqueueGuestWrite = (wireFrame, { closeAfter = false, closeCode = 1000, closeReason = "" } = {}) => {
    if (closed || !writer) return;
    const frameBytes = wireFrame.byteLength;
    if (pendingWriteBytes + frameBytes > maxPendingWriteBytes) {
      try {
        clientPort.postMessage({
          type: "error",
          message: "WebSocket write queue exceeded 8 MiB limit",
        });
      } catch {}
      cleanup(1009, "WebSocket write queue exceeded 8 MiB limit", false);
      return;
    }
    pendingWriteBytes += frameBytes;
    writeChain = writeChain
      .then(() => {
        if (!closed && writer) return writer.write(wireFrame);
      })
      .catch(() => {
        if (!closeAfter) cleanup(1006, "write error", false);
      })
      .finally(() => {
        pendingWriteBytes = Math.max(0, pendingWriteBytes - frameBytes);
        if (closeAfter) cleanup(closeCode, closeReason, true);
      });
  };

  if (activeConnections) activeConnections.add(cleanup);

  // Attach pre-handshake close handler before connecting/upgrading so aborted tabs release sockets immediately
  clientPort.onmessage = (ev) => {
    const m = ev.data;
    if (!m || closed) return;
    if (m.type === "close") {
      cleanup(m.code ?? 1000, m.reason || "", true);
    }
  };
  clientPort.start();

  try {
    sock = await vm.connect(port);
  } catch (err) {
    const msg = String(err?.message || err);
    if ((msg.includes("ECONNREFUSED") || msg.includes("Connection refused")) && onServerDown && !closed) {
      try {
        await onServerDown();
        if (!closed) {
          sock = await vm.connect(port);
        }
      } catch (retryErr) {
        if (activeConnections) activeConnections.delete(cleanup);
        if (!closed) {
          closed = true;
          rejectWsClientPort(clientPort, String(retryErr?.message || retryErr), 1006);
        }
        return;
      }
    } else {
      if (activeConnections) activeConnections.delete(cleanup);
      if (!closed) {
        closed = true;
        rejectWsClientPort(clientPort, msg, 1006);
      }
      return;
    }
  }

  if (closed || !sock) {
    try { sock?.close(); } catch {}
    return;
  }

  writer = sock.writable.getWriter();
  reader = sock.readable.getReader();
  const sb = new StreamBuffer(reader);
  const utf8Dec = new TextDecoder();
  const utf8Enc = new TextEncoder();

  try {
    const keyBytes = new Uint8Array(16);
    crypto.getRandomValues(keyBytes);
    const wsKey = btoa(String.fromCharCode(...keyBytes));

    let req =
      `GET ${path} HTTP/1.1\r\n` +
      `Host: ${effectiveHost}\r\n` +
      `Upgrade: websocket\r\n` +
      `Connection: Upgrade\r\n` +
      `Sec-WebSocket-Key: ${wsKey}\r\n` +
      `Sec-WebSocket-Version: 13\r\n`;
    if (origin) req += `Origin: ${origin}\r\n`;
    if (validProtos.length) req += `Sec-WebSocket-Protocol: ${validProtos.join(", ")}\r\n`;
    const cookieStr = cookieJar ? cookieJar.headerValue() : "";
    if (cookieStr) {
      if (!isValidHttpHeaderValue(cookieStr)) {
        throw new Error("Invalid Cookie header value");
      }
      req += `Cookie: ${cookieStr}\r\n`;
    }
    req += "\r\n";

    await writer.write(latin1Enc(req));
    if (closed) return;

    let handshakeTimedOut = false;
    const readHeadPromise = sb.readUntil(CRLF2);
    readHeadPromise.catch(() => {});
    const rawHead = await Promise.race([
      readHeadPromise,
      new Promise((resolve) => {
        handshakeTimer = setTimeout(() => {
          handshakeTimedOut = true;
          cleanup(1006, "WebSocket handshake timeout", false);
          resolve(null);
        }, handshakeTimeoutMs);
      }),
    ]);
    clearHandshakeTimer();
    if (handshakeTimedOut || closed) return;
    if (!rawHead) throw new Error("EOF during WebSocket handshake");
    const lines = latin1Dec(rawHead).split("\r\n");
    if (!lines[0].includes(" 101 ")) {
      throw new Error(`WebSocket upgrade rejected (${lines[0]})`);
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

    clientPort.onmessage = (ev) => {
      const m = ev.data;
      if (!m || closed) return;
      try {
        if (m.type === "send") {
          const opcode = m.binary ? 0x2 : 0x1;
          const bytes = m.binary ? new Uint8Array(m.data) : utf8Enc.encode(m.data);
          enqueueGuestWrite(encodeClientWsFrame(opcode, bytes));
        } else if (m.type === "close") {
          const code = m.code ?? 1000;
          const reason = m.reason || "";
          const rBytes = utf8Enc.encode(reason).subarray(0, 123);
          const payload = new Uint8Array(2 + rBytes.length);
          payload[0] = (code >>> 8) & 0xff;
          payload[1] = code & 0xff;
          payload.set(rBytes, 2);
          enqueueGuestWrite(encodeClientWsFrame(0x8, payload), {
            closeAfter: true,
            closeCode: code,
            closeReason: reason,
          });
        }
      } catch {
        cleanup(1006, "write error", false);
      }
    };
    clientPort.start();
    clientPort.postMessage({ type: "open", protocol: selectedProtocol });

    let fragOpcode = null;
    let fragChunks = [];
    let fragBytes = 0;

    while (!closed) {
      const frame = await readServerWsFrame(sb);
      if (!frame) {
        cleanup(1006, "EOF", false);
        break;
      }

      if (frame.opcode === 0x9) {
        const pong = encodeClientWsFrame(0xA, frame.payload);
        writeChain = writeChain
          .then(() => {
            if (!closed && writer) return writer.write(pong);
          })
          .catch(() => {});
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
        const echoClose = encodeClientWsFrame(0x8, frame.payload.subarray(0, 2));
        await writeChain
          .then(() => {
            if (!closed && writer) return writer.write(echoClose);
          })
          .catch(() => {});
        cleanup(code, reason, true);
        break;
      }

      if (frame.opcode === 0x1 || frame.opcode === 0x2) {
        if (frame.fin) {
          if (frame.opcode === 0x1) {
            clientPort.postMessage({ type: "message", binary: false, data: utf8Dec.decode(frame.payload) });
          } else {
            const buf =
              frame.payload.byteOffset === 0 && frame.payload.byteLength === frame.payload.buffer.byteLength
                ? frame.payload.buffer
                : frame.payload.buffer.slice(
                    frame.payload.byteOffset,
                    frame.payload.byteOffset + frame.payload.byteLength
                  );
            clientPort.postMessage({ type: "message", binary: true, data: buf }, [buf]);
          }
        } else {
          fragOpcode = frame.opcode;
          fragChunks = [frame.payload];
          fragBytes = frame.payload.byteLength;
          if (fragBytes > MAX_GUEST_WS_MSG) {
            fragOpcode = null;
            fragChunks = [];
            fragBytes = 0;
            const err = new Error(`WebSocket message exceeds maximum size (${MAX_GUEST_WS_MSG} bytes)`);
            err.wsCode = 1009;
            throw err;
          }
        }
      } else if (frame.opcode === 0x0 && fragOpcode !== null) {
        fragBytes += frame.payload.byteLength;
        if (fragBytes > MAX_GUEST_WS_MSG) {
          fragOpcode = null;
          fragChunks = [];
          fragBytes = 0;
          const err = new Error(`WebSocket message exceeds maximum size (${MAX_GUEST_WS_MSG} bytes)`);
          err.wsCode = 1009;
          throw err;
        }
        fragChunks.push(frame.payload);
        if (frame.fin) {
          const full = new Uint8Array(fragBytes);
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
          fragBytes = 0;
        }
      }
    }
  } catch (err) {
    const closeCode = typeof err?.wsCode === "number" ? err.wsCode : 1006;
    const reason = String(err?.message || err);
    if (!closed && closeCode === 1009 && writer) {
      const closePayload = new Uint8Array(2);
      closePayload[0] = (1009 >>> 8) & 0xff;
      closePayload[1] = 1009 & 0xff;
      await writeChain
        .then(() => {
          if (!closed && writer) return writer.write(encodeClientWsFrame(0x8, closePayload));
        })
        .catch(() => {});
    }
    if (!closed) {
      try {
        clientPort.postMessage({ type: "error", message: reason });
      } catch {}
    }
    cleanup(closeCode, reason, false);
  }
}

export async function ensureServiceWorkerReady(swUrl = "/sw.js", opts = {}) {
  const nav = opts.navigator ?? (typeof navigator !== "undefined" ? navigator : undefined);
  const win = opts.window ?? (typeof window !== "undefined" ? window : undefined);
  const storage =
    opts.sessionStorage ??
    (typeof sessionStorage !== "undefined" ? sessionStorage : win?.sessionStorage);

  if (!nav || !("serviceWorker" in nav) || !nav.serviceWorker) {
    const isSecure = Boolean(
      win &&
        (win.isSecureContext === true ||
          win.location?.protocol === "https:" ||
          win.location?.hostname === "localhost" ||
          win.location?.hostname === "127.0.0.1" ||
          win.location?.hostname === "[::1]")
    );
    if (isSecure) {
      const err = new Error(
        "This in-app browser disables Service Workers. Open this link in Safari or Chrome to continue (the full URL including #key= will be preserved)."
      );
      err.code = "IN_APP_WEBVIEW";
      throw err;
    }
    const err = new Error("Service Workers require HTTPS or localhost.");
    err.code = "INSECURE_CONTEXT";
    throw err;
  }

  const reg = await nav.serviceWorker.register(swUrl, { scope: "/" });
  reg.update?.().catch(() => {});
  const readyReg = (await nav.serviceWorker.ready) || reg;

  if (!nav.serviceWorker.controller) {
    const claimTimeoutMs =
      Number.isFinite(Number(opts.claimTimeoutMs)) && Number(opts.claimTimeoutMs) > 0
        ? Number(opts.claimTimeoutMs)
        : SW_CLAIM_TIMEOUT_MS;
    const activeWorker = readyReg?.active || reg?.active || null;
    const controlled = await new Promise((resolve) => {
      if (nav.serviceWorker.controller) {
        resolve(true);
        return;
      }
      let settled = false;
      const finish = (ok) => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        nav.serviceWorker.removeEventListener("controllerchange", onControllerChange);
        resolve(ok);
      };
      const onControllerChange = () => {
        if (nav.serviceWorker.controller) finish(true);
      };
      nav.serviceWorker.addEventListener("controllerchange", onControllerChange);
      const timer = setTimeout(
        () => finish(Boolean(nav.serviceWorker.controller)),
        claimTimeoutMs
      );
      if (activeWorker && typeof activeWorker.postMessage === "function") {
        try {
          activeWorker.postMessage({ type: "livemd-claim" });
        } catch {}
      }
    });

    if (!controlled && !nav.serviceWorker.controller) {
      const now = Date.now();
      let recentlyReloaded = false;
      try {
        const prev = Number(storage?.getItem(SW_CLAIM_RELOAD_KEY) || "0");
        if (Number.isFinite(prev) && prev > 0 && now - prev < SW_CLAIM_RELOAD_WINDOW_MS) {
          recentlyReloaded = true;
        }
      } catch {}

      if (!recentlyReloaded && opts.allowReload !== false) {
        let recorded = false;
        try {
          storage?.setItem(SW_CLAIM_RELOAD_KEY, String(now));
          recorded = true;
        } catch {}
        const doReload =
          typeof opts.reload === "function"
            ? opts.reload
            : win && typeof win.location?.reload === "function"
              ? () => win.location.reload()
              : null;
        if (recorded && doReload) {
          doReload();
          return new Promise(() => {});
        }
      }

      const err = new Error(
        "Service Worker control could not be acquired (for example after Shift+Reload or private browsing restrictions). Reload the page normally to continue."
      );
      err.code = "SW_UNCONTROLLED";
      throw err;
    }
  }
  return reg;
}

export async function queryBridgeHost() {
  if (typeof navigator === "undefined" || !("serviceWorker" in navigator) || !navigator.serviceWorker.controller) {
    return { hasHost: false };
  }
  return new Promise((resolve) => {
    const mc = new MessageChannel();
    const timer = setTimeout(() => {
      try { mc.port1.close(); } catch {}
      resolve({ hasHost: false });
    }, 1500);
    mc.port1.onmessage = (ev) => {
      clearTimeout(timer);
      try { mc.port1.close(); } catch {}
      resolve(ev.data || { hasHost: false });
    };
    try {
      navigator.serviceWorker.controller.postMessage({ type: "livebook-bridge-query" }, [mc.port2]);
    } catch {
      clearTimeout(timer);
      try { mc.port1.close(); } catch {}
      resolve({ hasHost: false });
    }
  });
}

function mintBridgeToken() {
  if (typeof crypto !== "undefined" && typeof crypto.randomUUID === "function") {
    return crypto.randomUUID();
  }
  if (typeof crypto !== "undefined" && typeof crypto.getRandomValues === "function") {
    const bytes = new Uint8Array(16);
    crypto.getRandomValues(bytes);
    return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
  }
  return `${Date.now()}-${Math.random().toString(36).slice(2)}`;
}

export function createLivebookHostBridge({
  vm,
  port = 8080,
  iframePort = 8081,
  transport = "websocket",
  swUrl = "/sw.js",
  shimSourceUrl = "/bridge/ws_shim.js",
  getIframeWindow = null,
  onRpc = null,
  onServerDown = null,
}) {
  const cookieJar = new CookieJar();
  const hostHeader = typeof location !== "undefined" ? location.host : `127.0.0.1:${port}`;
  const wsToken = mintBridgeToken();
  const activeWsCleanups = new Set();
  let currentTransport = transport;
  let swPingTimer = null;

  const closeAllGuestWebSockets = (reason = "Bridge closed") => {
    for (const closeFn of Array.from(activeWsCleanups)) {
      try {
        closeFn(1001, reason, true);
      } catch {}
    }
    activeWsCleanups.clear();
  };

  const onSwMessage = async (event) => {
    if (event?.isTrusted !== true) return;
    if (typeof ServiceWorker !== "undefined" && !(event.source instanceof ServiceWorker)) return;
    if (event.origin && typeof window !== "undefined" && event.origin !== window.location.origin) {
      return;
    }
    const msg = event.data;
    if (!msg || typeof msg !== "object") return;

    if (msg.type === "livebook-bridge-probe") {
      const replyPort = event.ports && event.ports[0];
      if (replyPort) {
        try {
          replyPort.postMessage({ role: "host", transport: currentTransport, wsToken });
          replyPort.close();
        } catch {}
      }
      return;
    }

    if (msg.type === "livebook-http-request") {
      const replyPort = event.ports && event.ports[0];
      if (!replyPort) return;
      try {
        const targetPort = msg.path && msg.path.startsWith("/iframe/") ? iframePort : port;
        const res = await guestHttpRequest(vm, targetPort, msg, cookieJar, hostHeader, { onServerDown });
        const bodyBuf =
          res.body.byteOffset === 0 && res.body.byteLength === res.body.buffer.byteLength
            ? res.body.buffer
            : res.body.buffer.slice(res.body.byteOffset, res.body.byteOffset + res.body.byteLength);
        replyPort.postMessage(
          { status: res.status, statusText: res.statusText, headers: res.headers, body: bodyBuf },
          [bodyBuf]
        );
      } catch (err) {
        try {
          replyPort.postMessage({ error: String(err?.message || err) });
        } catch {}
      } finally {
        try {
          replyPort.close();
        } catch {}
      }
      return;
    }

    if (msg.type === "livebook-ws-open") {
      const clientPort = event.ports && event.ports[0];
      if (!clientPort) return;
      if (typeof msg.wsToken !== "string" || !wsToken || !constantTimeEqual(msg.wsToken, wsToken)) {
        rejectWsClientPort(clientPort, "Missing or invalid WebSocket token", 4403);
        return;
      }
      if (!isValidHttpPath(msg.path)) {
        rejectWsClientPort(clientPort, "Invalid WebSocket path", 1008);
        return;
      }
      const validProtos = validateWsProtocols(msg.protocols);
      if (validProtos === null) {
        rejectWsClientPort(clientPort, "Invalid WebSocket protocol", 1008);
        return;
      }
      const pinnedOrigin =
        typeof window !== "undefined" && window.location ? window.location.origin : msg.origin;
      openGuestWebSocket(vm, port, msg.path, validProtos, pinnedOrigin, cookieJar, clientPort, hostHeader, {
        onServerDown,
        activeConnections: activeWsCleanups,
      });
      return;
    }

    if (msg.type === "livemd-rpc" && onRpc) {
      const rpcPort = event.ports && event.ports[0];
      if (!rpcPort) return;
      onRpc(msg, rpcPort);
    }
  };

  const onWindowMessage = (event) => {
    if (event?.isTrusted !== true) return;
    if (typeof window !== "undefined" && event.origin !== window.location.origin) return;
    const msg = event.data;
    if (!msg || msg.type !== "livebook-ws-open") return;
    const clientPort = event.ports && event.ports[0];
    if (!clientPort) return;

    if (typeof getIframeWindow === "function") {
      const expectedWin = getIframeWindow();
      if (!expectedWin || event.source !== expectedWin) {
        rejectWsClientPort(clientPort, "Unauthorized WebSocket frame", 1008);
        return;
      }
    } else {
      let isOwnedChild = false;
      try {
        isOwnedChild = Boolean(
          typeof window !== "undefined" &&
            event.source &&
            event.source !== window &&
            event.source.parent === window
        );
      } catch {}
      if (!isOwnedChild) {
        rejectWsClientPort(clientPort, "Unauthorized WebSocket source", 1008);
        return;
      }
    }

    if (typeof msg.wsToken !== "string" || !wsToken || !constantTimeEqual(msg.wsToken, wsToken)) {
      rejectWsClientPort(clientPort, "Missing or mismatched wsToken", 1008);
      return;
    }
    if (!isValidHttpPath(msg.path)) {
      rejectWsClientPort(clientPort, "Invalid WebSocket path", 1008);
      return;
    }
    const validProtos = validateWsProtocols(msg.protocols);
    if (validProtos === null) {
      rejectWsClientPort(clientPort, "Invalid WebSocket protocol", 1008);
      return;
    }

    const pinnedOrigin =
      typeof window !== "undefined" && window.location ? window.location.origin : msg.origin;
    openGuestWebSocket(vm, port, msg.path, validProtos, pinnedOrigin, cookieJar, clientPort, hostHeader, {
      onServerDown,
      activeConnections: activeWsCleanups,
    });
  };

  async function registerAsHost() {
    await ensureServiceWorkerReady(swUrl);
    navigator.serviceWorker.addEventListener("message", onSwMessage);
    navigator.serviceWorker.startMessages?.();
    window.addEventListener("message", onWindowMessage);
    const res = await sendBridgeConfig(currentTransport);
    if (!swPingTimer) {
      swPingTimer = setInterval(() => {
        try {
          navigator.serviceWorker.controller?.postMessage({
            type: "livebook-bridge-register",
            transport: currentTransport,
            shimSourceUrl,
            wsToken,
          });
        } catch {}
      }, 20000);
    }
    return res;
  }

  async function sendBridgeConfig(nextTransport) {
    currentTransport = nextTransport;
    if (typeof navigator === "undefined" || !("serviceWorker" in navigator) || !navigator.serviceWorker.controller) {
      return { ok: false };
    }
    return new Promise((resolve) => {
      const mc = new MessageChannel();
      const timer = setTimeout(() => {
        try { mc.port1.close(); } catch {}
        resolve({ ok: false });
      }, 3000);
      mc.port1.onmessage = (ev) => {
        clearTimeout(timer);
        try { mc.port1.close(); } catch {}
        resolve(ev.data);
      };
      try {
        navigator.serviceWorker.controller.postMessage(
          { type: "livebook-bridge-register", transport: currentTransport, shimSourceUrl, wsToken },
          [mc.port2]
        );
      } catch {
        clearTimeout(timer);
        try { mc.port1.close(); } catch {}
        resolve({ ok: false });
      }
    });
  }

  function destroy() {
    closeAllGuestWebSockets("Bridge destroyed");
    if (swPingTimer) {
      clearInterval(swPingTimer);
      swPingTimer = null;
    }
    if (typeof navigator !== "undefined" && "serviceWorker" in navigator) {
      navigator.serviceWorker.removeEventListener("message", onSwMessage);
      try {
        navigator.serviceWorker.controller?.postMessage({ type: "livebook-bridge-unregister" });
      } catch {}
    }
    if (typeof window !== "undefined") {
      window.removeEventListener("message", onWindowMessage);
    }
  }

  return {
    cookieJar,
    registerAsHost,
    setTransport: sendBridgeConfig,
    getTransport: () => currentTransport,
    getWsToken: () => wsToken,
    destroy,
  };
}
