// ============================================================================
// livemd.page P2P WebRTC DataChannel Multiplexer, Crypto & Compression
// Binary mux frame format (10-byte header + payload, <= 16 KiB safe SCTP chunks)
//   [type u8][streamId u32le][flags u8][payloadLen u32le][payload...]
// Dedicated per-WebSocket DataChannel binary frame format
//   [fin(0x80)|opcode(0x0f) u8][payload...]
// ============================================================================

export const FRAME_CTRL = 1;
export const FRAME_HTTP_REQ = 2;
export const FRAME_HTTP_RES = 3;
export const FRAME_WS_DATA = 4;

export const FLAG_FIN = 1;
export const FLAG_BIN = 2;
export const FLAG_GZIP = 4;

export const MAX_SCTP_MESSAGE_BYTES = 16 * 1024;
export const FRAME_HEADER_BYTES = 10;
export const MAX_FRAME_PAYLOAD_BYTES = MAX_SCTP_MESSAGE_BYTES - FRAME_HEADER_BYTES; // 16374 bytes
const CHUNK_SIZE = MAX_FRAME_PAYLOAD_BYTES;
export const PRE_AUTH_MAX_CTRL_BYTES = 16 * 1024;
export const MAX_CTRL_BYTES = 512 * 1024;
export const BYE_DRAIN_CAP_MS = 250;

export const WS_DC_FLAG_FIN = 0x80;
export const WS_DC_MAX_PAYLOAD_BYTES = MAX_SCTP_MESSAGE_BYTES - 1; // 16383 bytes
export const WS_OP = Object.freeze({
  TEXT: 0x01,
  BINARY: 0x02,
  CLOSE: 0x08,
});

const HIGH_WATER_MARK = 512 * 1024;
const LOW_WATER_MARK = 128 * 1024;

export const ROOM_ID_RE = /^[A-Za-z0-9_-]{12,64}$/;
export const NONCE_HEX_RE = /^[0-9a-fA-F]{32,128}$/;
export const DTLS_FP_SHA256_RE = /^[0-9a-fA-F]{2}(?::[0-9a-fA-F]{2}){31}$/;
const SDP_FP_SHA256_LINE_RE =
  /^[ \t]*a=fingerprint:sha-256[ \t]+([0-9a-fA-F]{2}(?::[0-9a-fA-F]{2}){31})[ \t]*$/i;
const ICE_URL_SCHEME_RE = /^(?:stuns?|turns?):/i;
export const HTTP_TOKEN_RE = /^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$/;

export const DEFAULT_ICE_SERVERS = Object.freeze([
  Object.freeze({ urls: "stun:stun.cloudflare.com:3478" }),
  Object.freeze({ urls: "stun:stun.l.google.com:19302" }),
]);

const INCOMPRESSIBLE_MIME_PREFIXES = [
  "image/png",
  "image/jpeg",
  "image/jpg",
  "image/webp",
  "image/gif",
  "image/avif",
  "audio/",
  "video/",
  "font/woff",
  "application/zip",
  "application/gzip",
  "application/x-gzip",
  "application/zstd",
  "application/br",
  "application/pdf",
  "application/octet-stream",
  "application/wasm",
];

const utf8Enc = new TextEncoder();
const utf8Dec = new TextDecoder();

export function toUint8Array(data) {
  if (data instanceof Uint8Array) return data;
  if (data instanceof ArrayBuffer) return new Uint8Array(data);
  if (ArrayBuffer.isView(data)) {
    return new Uint8Array(data.buffer, data.byteOffset, data.byteLength);
  }
  throw new TypeError("Expected Uint8Array, ArrayBuffer, or ArrayBufferView");
}

export function bytesToBase64Url(bytes) {
  const arr = toUint8Array(bytes);
  let bin = "";
  for (let i = 0; i < arr.length; i += 8192) {
    bin += String.fromCharCode(...arr.subarray(i, i + 8192));
  }
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

export function base64UrlToBytes(str) {
  if (typeof str !== "string" || !/^[A-Za-z0-9_-]+$/.test(str)) {
    throw new Error("Invalid base64url string");
  }
  const pad = str.length % 4 === 0 ? "" : "=".repeat(4 - (str.length % 4));
  const b64 = str.replace(/-/g, "+").replace(/_/g, "/") + pad;
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

export function bytesToHex(bytes) {
  const arr = toUint8Array(bytes);
  let out = "";
  for (let i = 0; i < arr.length; i++) {
    out += arr[i].toString(16).padStart(2, "0");
  }
  return out;
}

export function randomNonceHex(byteLen = 16) {
  const b = new Uint8Array(byteLen);
  crypto.getRandomValues(b);
  return bytesToHex(b);
}

export function generateRoomCredentials() {
  const idBytes = new Uint8Array(16); // 128-bit roomId (22 base64url chars)
  const keyBytes = new Uint8Array(32); // 256-bit secret (43 base64url chars)
  const hostTokenBytes = new Uint8Array(32); // 64 hex chars
  crypto.getRandomValues(idBytes);
  crypto.getRandomValues(keyBytes);
  crypto.getRandomValues(hostTokenBytes);
  return {
    roomId: bytesToBase64Url(idBytes),
    roomKeyB64: bytesToBase64Url(keyBytes),
    hostToken: bytesToHex(hostTokenBytes),
  };
}

async function importRoomHmacKey(roomKeyB64) {
  if (typeof roomKeyB64 !== "string" || roomKeyB64.length < 16) {
    throw new Error("Invalid room key");
  }
  const rawKey = base64UrlToBytes(roomKeyB64);
  if (rawKey.byteLength < 16) {
    throw new Error("Room key is too short");
  }
  return crypto.subtle.importKey(
    "raw",
    rawKey,
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"]
  );
}

export async function sha256Hex(str) {
  const digest = await crypto.subtle.digest("SHA-256", utf8Enc.encode(String(str ?? "")));
  return bytesToHex(new Uint8Array(digest));
}

export async function deriveKnockToken(roomKeyB64, roomId) {
  if (typeof roomId !== "string" || !ROOM_ID_RE.test(roomId)) {
    throw new Error("Invalid roomId");
  }
  const key = await importRoomHmacKey(roomKeyB64);
  const sig = await crypto.subtle.sign("HMAC", key, utf8Enc.encode(`livemd-knock:${roomId}`));
  return bytesToHex(new Uint8Array(sig));
}

export function extractSdpFingerprints(sdp) {
  if (typeof sdp !== "string" || !sdp) return "";
  const lines = sdp.split(/\r\n|\r|\n/);
  let found = "";
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    if (!line) continue;
    // Fail closed if any a=fingerprint line is non-SHA-256, malformed, or conflicting
    if (/^[ \t]*a=fingerprint:/i.test(line)) {
      const m = SDP_FP_SHA256_LINE_RE.exec(line);
      if (!m) return "";
      const normalized = m[1].toUpperCase();
      if (found && found !== normalized) {
        return "";
      }
      found = normalized;
    }
  }
  return found;
}

function normalizeFingerprintList(fpInput) {
  const parts = Array.isArray(fpInput)
    ? fpInput.map((x) => String(x || "").trim())
    : typeof fpInput === "string"
      ? fpInput.split(",").map((x) => x.trim())
      : [];
  let found = "";
  for (const part of parts) {
    if (!part || !DTLS_FP_SHA256_RE.test(part)) return "";
    const normalized = part.toUpperCase();
    if (found && found !== normalized) return "";
    found = normalized;
  }
  return found;
}

export async function computeMutualAuthProof(
  roomKeyB64,
  roomId,
  role,
  nonceA,
  nonceB,
  hostFp,
  guestFp
) {
  if (typeof roomId !== "string" || !ROOM_ID_RE.test(roomId)) {
    throw new Error("Invalid roomId");
  }
  if (role !== "host" && role !== "guest") {
    throw new Error("Invalid auth role");
  }
  if (typeof nonceA !== "string" || !NONCE_HEX_RE.test(nonceA)) {
    throw new Error("Invalid nonceA");
  }
  if (typeof nonceB !== "string" || !NONCE_HEX_RE.test(nonceB)) {
    throw new Error("Invalid nonceB");
  }
  const normHostFp = normalizeFingerprintList(hostFp);
  const normGuestFp = normalizeFingerprintList(guestFp);
  if (!normHostFp || !normGuestFp) {
    throw new Error("Missing or invalid SHA-256 DTLS fingerprint");
  }
  const key = await importRoomHmacKey(roomKeyB64);
  const canonical =
    `livemd-p2p-v2|${role}|${roomId}|${nonceA.toLowerCase()}|${nonceB.toLowerCase()}|${normHostFp}|${normGuestFp}`;
  const sig = await crypto.subtle.sign("HMAC", key, utf8Enc.encode(canonical));
  return bytesToHex(new Uint8Array(sig));
}

export async function computeRoomProof(roomKeyB64, roomId, nonce) {
  const key = await importRoomHmacKey(roomKeyB64);
  const sig = await crypto.subtle.sign("HMAC", key, utf8Enc.encode(`${roomId}:${nonce}`));
  return bytesToHex(new Uint8Array(sig));
}

export function constantTimeEqual(a, b) {
  if (typeof a === "string" && typeof b === "string") {
    let diff = a.length ^ b.length;
    const maxLen = Math.max(a.length, b.length);
    for (let i = 0; i < maxLen; i++) {
      const ca = i < a.length ? a.charCodeAt(i) : 0;
      const cb = i < b.length ? b.charCodeAt(i) : 0;
      diff |= ca ^ cb;
    }
    return diff === 0;
  }
  if (a instanceof Uint8Array && b instanceof Uint8Array) {
    let diff = a.length ^ b.length;
    const maxLen = Math.max(a.length, b.length);
    for (let i = 0; i < maxLen; i++) {
      const ba = i < a.length ? a[i] : 0;
      const bb = i < b.length ? b[i] : 0;
      diff |= ba ^ bb;
    }
    return diff === 0;
  }
  return false;
}

export function concatUint8Arrays(chunks, totalLength = null) {
  if (!chunks.length) return new Uint8Array(0);
  if (chunks.length === 1) return chunks[0];
  let total = totalLength;
  if (total == null) {
    total = 0;
    for (const c of chunks) total += c.byteLength;
  }
  const out = new Uint8Array(total);
  let off = 0;
  for (const c of chunks) {
    out.set(c, off);
    off += c.byteLength;
  }
  return out;
}

export function buildSignalUrl(signalingBaseUrl, { roomId, role } = {}) {
  const raw = String(signalingBaseUrl || "").trim();
  if (!raw) throw new Error("Signaling URL is required");
  const baseHref =
    typeof globalThis.location !== "undefined" && typeof globalThis.location?.href === "string"
      ? globalThis.location.href
      : "https://livemd.page/";
  const u = new URL(raw, baseHref);
  if (u.protocol === "http:") u.protocol = "ws:";
  else if (u.protocol === "https:") u.protocol = "wss:";
  else if (u.protocol !== "ws:" && u.protocol !== "wss:") {
    throw new Error(`Unsupported signaling URL protocol: ${u.protocol}`);
  }
  const cleanPath = u.pathname.replace(/\/+$/, "");
  u.pathname = cleanPath.endsWith("/__signal") ? cleanPath : `${cleanPath}/__signal`;
  if (roomId) u.searchParams.set("room", String(roomId));
  if (role) u.searchParams.set("role", String(role));
  return u.toString();
}

function sanitizeIceServerEntry(entry) {
  if (!entry || typeof entry !== "object") return null;
  const rawUrls =
    typeof entry.urls === "string"
      ? [entry.urls]
      : Array.isArray(entry.urls)
        ? entry.urls
        : null;
  if (!rawUrls || rawUrls.length === 0) return null;
  const urls = [];
  for (const raw of rawUrls) {
    if (typeof raw !== "string") continue;
    const trimmed = raw.trim();
    if (trimmed && ICE_URL_SCHEME_RE.test(trimmed)) {
      urls.push(trimmed);
    }
  }
  if (urls.length === 0) return null;
  const out = { urls: urls.length === 1 ? urls[0] : urls };
  if (typeof entry.username === "string" && entry.username.length > 0) {
    out.username = entry.username;
  }
  if (typeof entry.credential === "string" && entry.credential.length > 0) {
    out.credential = entry.credential;
  }
  if (typeof entry.credentialType === "string" && entry.credentialType.length > 0) {
    out.credentialType = entry.credentialType;
  }
  return out;
}

export function mergeIceServers(dynamicIceServers, fallbackIceServers = DEFAULT_ICE_SERVERS) {
  const dynList = Array.isArray(dynamicIceServers)
    ? dynamicIceServers
    : Array.isArray(dynamicIceServers?.iceServers)
      ? dynamicIceServers.iceServers
      : [];
  const fbList = Array.isArray(fallbackIceServers) ? fallbackIceServers : [];
  const merged = [];
  const seen = new Set();

  const pushAll = (list) => {
    for (const item of list) {
      const clean = sanitizeIceServerEntry(item);
      if (!clean) continue;
      const key = JSON.stringify(clean);
      if (seen.has(key)) continue;
      seen.add(key);
      merged.push(clean);
    }
  };

  pushAll(dynList);
  pushAll(fbList);
  return merged.length > 0 ? merged : DEFAULT_ICE_SERVERS.map((s) => ({ ...s }));
}

export function isValidHttpHeaderValue(v) {
  if (typeof v !== "string") return false;
  for (let i = 0; i < v.length; i++) {
    const c = v.charCodeAt(i);
    if ((c < 0x20 && c !== 0x09) || c === 0x7f || c > 0xff) return false;
  }
  return true;
}

export function validateWsProtocols(protocols) {
  if (protocols == null) return [];
  if (!Array.isArray(protocols) || protocols.length > 16) return null;
  const out = [];
  for (const p of protocols) {
    if (typeof p !== "string" || !HTTP_TOKEN_RE.test(p)) return null;
    out.push(p);
  }
  return out;
}

// ----------------------------------------------------------------------------
// Gzip Compression Helpers (Native CompressionStream / DecompressionStream)
// ----------------------------------------------------------------------------

export function isGzipSupported() {
  return typeof CompressionStream === "function" && typeof DecompressionStream === "function";
}

export function isCompressibleMime(contentType) {
  const mime = String(contentType || "").split(";")[0].trim().toLowerCase();
  if (!mime) return true;
  for (const prefix of INCOMPRESSIBLE_MIME_PREFIXES) {
    if (mime.startsWith(prefix)) return false;
  }
  return true;
}

export async function maybeGzipBytes(inputBytes, contentTypeOrOpts = {}) {
  const bytes = inputBytes instanceof Uint8Array ? inputBytes : toUint8Array(inputBytes || new Uint8Array(0));
  const opts =
    typeof contentTypeOrOpts === "string"
      ? { contentType: contentTypeOrOpts }
      : contentTypeOrOpts && typeof contentTypeOrOpts === "object"
        ? contentTypeOrOpts
        : {};
  const contentType = opts.contentType || "";
  const contentEncoding = String(opts.contentEncoding || "").trim().toLowerCase();

  if (
    !isGzipSupported() ||
    bytes.byteLength < 1024 ||
    (contentEncoding && contentEncoding !== "identity") ||
    !isCompressibleMime(contentType)
  ) {
    return { bytes, gzipped: false };
  }

  try {
    const cs = new CompressionStream("gzip");
    const writer = cs.writable.getWriter();
    const writeDone = writer
      .write(bytes)
      .then(() => writer.close())
      .catch(() => {});
    const reader = cs.readable.getReader();
    const chunks = [];
    let total = 0;
    while (true) {
      const { value, done } = await reader.read();
      if (done) break;
      if (value && value.byteLength) {
        const chunk = toUint8Array(value);
        chunks.push(chunk);
        total += chunk.byteLength;
      }
    }
    await writeDone;
    if (total > 0 && total < bytes.byteLength) {
      return { bytes: concatUint8Arrays(chunks, total), gzipped: true };
    }
    return { bytes, gzipped: false };
  } catch {
    return { bytes, gzipped: false };
  }
}

export async function maybeGunzipBytes(inputBytes, optsOrMaxBytes = {}) {
  const bytes = inputBytes instanceof Uint8Array ? inputBytes : toUint8Array(inputBytes || new Uint8Array(0));
  if (optsOrMaxBytes === false || bytes.byteLength === 0) return bytes;

  const isGzipped =
    typeof optsOrMaxBytes === "object" && optsOrMaxBytes !== null && "gzipped" in optsOrMaxBytes
      ? Boolean(optsOrMaxBytes.gzipped)
      : true;
  if (!isGzipped) return bytes;

  const maxOutputBytes =
    typeof optsOrMaxBytes === "number"
      ? optsOrMaxBytes
      : typeof optsOrMaxBytes?.maxOutputBytes === "number"
        ? optsOrMaxBytes.maxOutputBytes
        : 64 * 1024 * 1024;

  if (typeof DecompressionStream !== "function") {
    throw new Error("DecompressionStream('gzip') is not supported in this browser");
  }

  const ds = new DecompressionStream("gzip");
  const writer = ds.writable.getWriter();
  let writeErr = null;
  const writeDone = writer
    .write(bytes)
    .then(() => writer.close())
    .catch((err) => {
      writeErr = err;
    });
  const reader = ds.readable.getReader();
  const chunks = [];
  let total = 0;

  try {
    while (true) {
      const { value, done } = await reader.read();
      if (done) break;
      if (value && value.byteLength) {
        const chunk = toUint8Array(value);
        if (total + chunk.byteLength > maxOutputBytes) {
          await reader.cancel().catch(() => {});
          await writer.abort().catch(() => {});
          throw new RangeError(`Decompressed payload exceeds max size (${maxOutputBytes} bytes)`);
        }
        chunks.push(chunk);
        total += chunk.byteLength;
      }
    }
    await writeDone;
    if (writeErr) throw writeErr;
    return concatUint8Arrays(chunks, total);
  } finally {
    try { reader.releaseLock(); } catch {}
    try { writer.releaseLock(); } catch {}
  }
}

// ----------------------------------------------------------------------------
// Multiplexed Binary Frame Encoding / Decoding
// ----------------------------------------------------------------------------

export function encodeFrame(type, streamId, flags, payload) {
  const body = payload instanceof Uint8Array
    ? payload
    : payload != null
      ? toUint8Array(payload)
      : new Uint8Array(0);
  if (body.byteLength > MAX_FRAME_PAYLOAD_BYTES) {
    throw new RangeError(
      `Frame payload ${body.byteLength} exceeds max ${MAX_FRAME_PAYLOAD_BYTES} bytes`
    );
  }
  const frame = new Uint8Array(FRAME_HEADER_BYTES + body.byteLength);
  const dv = new DataView(frame.buffer);
  frame[0] = type & 0xff;
  dv.setUint32(1, streamId >>> 0, true);
  frame[5] = flags & 0xff;
  dv.setUint32(6, body.byteLength >>> 0, true);
  if (body.byteLength) frame.set(body, FRAME_HEADER_BYTES);
  return frame;
}

export function decodeFrame(data) {
  const u8 = data instanceof ArrayBuffer
    ? new Uint8Array(data)
    : ArrayBuffer.isView(data)
      ? new Uint8Array(data.buffer, data.byteOffset, data.byteLength)
      : null;
  if (!u8 || u8.byteLength < FRAME_HEADER_BYTES || u8.byteLength > MAX_SCTP_MESSAGE_BYTES) {
    return null;
  }
  const dv = new DataView(u8.buffer, u8.byteOffset, u8.byteLength);
  const type = u8[0];
  const streamId = dv.getUint32(1, true);
  const flags = u8[5];
  const payloadLen = dv.getUint32(6, true);
  if (payloadLen !== u8.byteLength - FRAME_HEADER_BYTES) {
    return null;
  }
  const payload = u8.subarray(FRAME_HEADER_BYTES);
  return { type, streamId, flags, payload };
}

export class ChunkReassembler {
  constructor(maxBytes) {
    this.maxBytes = maxBytes;
    this.maxChunks = Math.ceil(maxBytes / 1024) + 64;
    this.chunks = [];
    this.totalBytes = 0;
  }

  push(payloadBytes, fin) {
    const chunk = toUint8Array(payloadBytes);
    if (!fin && chunk.byteLength === 0) {
      this.reset();
      const err = new RangeError("Empty non-FIN chunk disallowed");
      err.code = "empty_chunk";
      throw err;
    }
    if (this.totalBytes + chunk.byteLength > this.maxBytes) {
      this.reset();
      const err = new RangeError(`Chunked stream exceeded max size (${this.maxBytes} bytes)`);
      err.code = "too_large";
      throw err;
    }
    if (this.chunks.length >= this.maxChunks) {
      this.reset();
      const err = new RangeError(`Chunked stream exceeded max chunk count (${this.maxChunks})`);
      err.code = "too_many_chunks";
      throw err;
    }
    if (chunk.byteLength > 0) {
      const copy = new Uint8Array(chunk.byteLength);
      copy.set(chunk);
      this.chunks.push(copy);
      this.totalBytes += copy.byteLength;
    }
    if (!fin) return null;
    const out = concatUint8Arrays(this.chunks, this.totalBytes);
    this.reset();
    return out;
  }

  reset() {
    this.chunks = [];
    this.totalBytes = 0;
  }
}

// ----------------------------------------------------------------------------
// Dedicated Per-WebSocket DataChannel Framing & Backpressure
// ----------------------------------------------------------------------------

export function encodeWsChunks(opcode, payloadBytes) {
  const op = opcode & 0x0f;
  const bytes = payloadBytes ? toUint8Array(payloadBytes) : new Uint8Array(0);
  if (bytes.byteLength === 0) {
    const out = new Uint8Array(1);
    out[0] = WS_DC_FLAG_FIN | op;
    return [out];
  }
  const frames = [];
  for (let off = 0; off < bytes.byteLength; off += WS_DC_MAX_PAYLOAD_BYTES) {
    const end = Math.min(off + WS_DC_MAX_PAYLOAD_BYTES, bytes.byteLength);
    const isLast = end >= bytes.byteLength;
    const frame = new Uint8Array(1 + (end - off));
    frame[0] = (isLast ? WS_DC_FLAG_FIN : 0) | op;
    frame.set(bytes.subarray(off, end), 1);
    frames.push(frame);
  }
  return frames;
}

export function encodeWsCloseChunk(code = 1000, reason = "") {
  const rBytes = utf8Enc.encode(String(reason || "")).subarray(0, 123);
  const payload = new Uint8Array(2 + rBytes.length);
  payload[0] = (code >>> 8) & 0xff;
  payload[1] = code & 0xff;
  payload.set(rBytes, 2);
  return encodeWsChunks(WS_OP.CLOSE, payload)[0];
}

export function decodeWsClosePayload(payloadBytes) {
  const bytes = toUint8Array(payloadBytes);
  if (bytes.byteLength < 2) return { code: 1000, reason: "" };
  const code = (bytes[0] << 8) | bytes[1];
  const reason = bytes.byteLength > 2 ? utf8Dec.decode(bytes.subarray(2)) : "";
  return { code, reason };
}

export function createWsFrameReassembler({ maxMessageBytes = 8 * 1024 * 1024 } = {}) {
  const maxChunks = Math.ceil(maxMessageBytes / 1024) + 64;
  let activeOpcode = null;
  let chunks = [];
  let totalBytes = 0;

  const reset = () => {
    activeOpcode = null;
    chunks = [];
    totalBytes = 0;
  };

  return {
    push(raw) {
      const bytes = toUint8Array(raw);
      if (bytes.byteLength < 1 || bytes.byteLength > MAX_SCTP_MESSAGE_BYTES) {
        reset();
        const err = new Error(`Invalid WS DataChannel chunk size: ${bytes.byteLength}`);
        err.wsCode = 1002;
        throw err;
      }
      const fin = Boolean(bytes[0] & WS_DC_FLAG_FIN);
      const opcode = bytes[0] & 0x0f;
      if (opcode !== WS_OP.TEXT && opcode !== WS_OP.BINARY && opcode !== WS_OP.CLOSE) {
        reset();
        const err = new Error(`Unsupported WS DataChannel opcode: ${opcode}`);
        err.wsCode = 1002;
        throw err;
      }
      if (activeOpcode !== null && activeOpcode !== opcode) {
        reset();
        const err = new Error("Interleaved WS DataChannel frame opcodes");
        err.wsCode = 1002;
        throw err;
      }
      const slice = bytes.subarray(1);
      if (!fin && slice.byteLength === 0) {
        reset();
        const err = new Error("Empty non-FIN WebSocket chunk disallowed");
        err.wsCode = 1002;
        throw err;
      }
      if (totalBytes + slice.byteLength > maxMessageBytes) {
        reset();
        const err = new Error(`WebSocket message exceeds maximum size (${maxMessageBytes} bytes)`);
        err.wsCode = 1009;
        throw err;
      }
      if (chunks.length >= maxChunks) {
        reset();
        const err = new Error(`WebSocket message exceeds maximum chunk count (${maxChunks})`);
        err.wsCode = 1009;
        throw err;
      }
      activeOpcode = opcode;
      if (slice.byteLength > 0) {
        const copy = new Uint8Array(slice.byteLength);
        copy.set(slice);
        chunks.push(copy);
        totalBytes += copy.byteLength;
      }
      if (!fin) return null;
      const out = {
        opcode: activeOpcode,
        payload: concatUint8Arrays(chunks, totalBytes),
      };
      reset();
      return out;
    },
    reset,
  };
}

export async function sendWithBackpressure(dc, bytes) {
  if (!dc || dc.readyState !== "open") {
    throw new Error("DataChannel is not open");
  }
  if (typeof dc.bufferedAmount === "number" && dc.bufferedAmount > HIGH_WATER_MARK) {
    try {
      dc.bufferedAmountLowThreshold = LOW_WATER_MARK;
    } catch {}
    await new Promise((resolve, reject) => {
      let settled = false;
      const cleanup = () => {
        dc.removeEventListener?.("bufferedamountlow", onLow);
        dc.removeEventListener?.("close", onClose);
        dc.removeEventListener?.("error", onClose);
      };
      const finish = (err) => {
        if (settled) return;
        settled = true;
        cleanup();
        if (err) reject(err);
        else resolve();
      };
      const onLow = () => finish(null);
      const onClose = () => finish(new Error("DataChannel closed during backpressure"));

      dc.addEventListener?.("bufferedamountlow", onLow);
      dc.addEventListener?.("close", onClose);
      dc.addEventListener?.("error", onClose);

      if (dc.readyState !== "open") onClose();
      else if (dc.bufferedAmount <= LOW_WATER_MARK) onLow();
    });
  }
  if (dc.readyState !== "open") {
    throw new Error("DataChannel is not open");
  }
  dc.send(bytes);
}

export async function sendFramesWithBackpressure(dc, frames) {
  for (const frame of frames) {
    await sendWithBackpressure(dc, frame);
  }
}

export async function waitDataChannelDrain(dc, maxWaitMs = BYE_DRAIN_CAP_MS) {
  if (!dc || dc.readyState !== "open") return;
  if (typeof dc.bufferedAmount !== "number" || dc.bufferedAmount <= 0) return;
  await new Promise((resolve) => {
    let settled = false;
    const finish = () => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      clearInterval(poll);
      dc.removeEventListener?.("bufferedamountlow", onLow);
      dc.removeEventListener?.("close", finish);
      dc.removeEventListener?.("error", finish);
      resolve();
    };
    const onLow = () => {
      if (typeof dc.bufferedAmount !== "number" || dc.bufferedAmount <= 0) {
        finish();
      }
    };
    try {
      dc.bufferedAmountLowThreshold = 0;
    } catch {}
    dc.addEventListener?.("bufferedamountlow", onLow);
    dc.addEventListener?.("close", finish);
    dc.addEventListener?.("error", finish);
    const poll = setInterval(() => {
      if (
        dc.readyState !== "open" ||
        typeof dc.bufferedAmount !== "number" ||
        dc.bufferedAmount <= 0
      ) {
        finish();
      }
    }, 10);
    poll.unref?.();
    const timer = setTimeout(finish, maxWaitMs);
    timer.unref?.();
  });
}

// ----------------------------------------------------------------------------
// Control + HTTP/WS Multiplexer on the Main "livemd-p2p" DataChannel
// ----------------------------------------------------------------------------

export function createDataChannelMux(
  dc,
  { onCtrl, onChunk, onClose, maxCtrlBytes = MAX_CTRL_BYTES, getMaxCtrlBytes = null } = {}
) {
  dc.binaryType = "arraybuffer";
  try {
    dc.bufferedAmountLowThreshold = LOW_WATER_MARK;
  } catch {}

  let sendChain = Promise.resolve();
  let closed = false;

  const waitLowWater = () =>
    new Promise((resolve) => {
      if (closed || dc.readyState !== "open" || dc.bufferedAmount <= HIGH_WATER_MARK) {
        resolve();
        return;
      }
      const done = () => {
        dc.removeEventListener?.("bufferedamountlow", done);
        dc.removeEventListener?.("close", done);
        resolve();
      };
      dc.addEventListener?.("bufferedamountlow", done, { once: true });
      dc.addEventListener?.("close", done, { once: true });
    });

  const enqueue = (fn) => {
    sendChain = sendChain.then(fn, fn);
    return sendChain;
  };

  function closeChannel() {
    if (closed) return;
    closed = true;
    ctrlParts = [];
    ctrlBytes = 0;
    try { dc.close(); } catch {}
  }

  function sendCtrl(obj) {
    const raw = utf8Enc.encode(JSON.stringify(obj));
    return enqueue(async () => {
      if (closed || dc.readyState !== "open") return;
      if (dc.bufferedAmount > HIGH_WATER_MARK) await waitLowWater();
      if (closed || dc.readyState !== "open") return;
      if (raw.byteLength <= CHUNK_SIZE) {
        dc.send(encodeFrame(FRAME_CTRL, 0, FLAG_FIN, raw));
        return;
      }
      for (let off = 0; off < raw.byteLength; off += CHUNK_SIZE) {
        if (dc.bufferedAmount > HIGH_WATER_MARK) await waitLowWater();
        if (closed || dc.readyState !== "open") return;
        const end = Math.min(raw.byteLength, off + CHUNK_SIZE);
        const flags = end >= raw.byteLength ? FLAG_FIN : 0;
        dc.send(encodeFrame(FRAME_CTRL, 0, flags, raw.subarray(off, end)));
      }
    });
  }

  function sendCtrlSync(obj) {
    if (closed || dc.readyState !== "open") return false;
    const raw = utf8Enc.encode(JSON.stringify(obj));
    if (raw.byteLength > CHUNK_SIZE) return false;
    try {
      dc.send(encodeFrame(FRAME_CTRL, 0, FLAG_FIN, raw));
      return true;
    } catch {
      return false;
    }
  }

  function sendChunks(type, streamId, bytes, extraFlags = 0) {
    const u8 = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes || 0);
    return enqueue(async () => {
      if (closed || dc.readyState !== "open") return;
      if (u8.byteLength === 0) {
        if (dc.bufferedAmount > HIGH_WATER_MARK) await waitLowWater();
        if (closed || dc.readyState !== "open") return;
        dc.send(encodeFrame(type, streamId, extraFlags | FLAG_FIN, u8));
        return;
      }
      for (let off = 0; off < u8.byteLength; off += CHUNK_SIZE) {
        if (dc.bufferedAmount > HIGH_WATER_MARK) await waitLowWater();
        if (closed || dc.readyState !== "open") return;
        const end = Math.min(u8.byteLength, off + CHUNK_SIZE);
        const flags = extraFlags | (end >= u8.byteLength ? FLAG_FIN : 0);
        dc.send(encodeFrame(type, streamId, flags, u8.subarray(off, end)));
      }
    });
  }

  let ctrlParts = [];
  let ctrlBytes = 0;

  dc.onmessage = (ev) => {
    if (closed) return;
    const f = decodeFrame(ev.data);
    if (!f) {
      closeChannel();
      onClose?.();
      return;
    }
    if (f.type === FRAME_CTRL) {
      if (f.streamId !== 0) {
        closeChannel();
        onClose?.();
        return;
      }
      const activeLimit =
        typeof getMaxCtrlBytes === "function" ? getMaxCtrlBytes() : maxCtrlBytes;
      const maxCtrlChunks = Math.ceil(activeLimit / 1024) + 64;
      const isFin = Boolean(f.flags & FLAG_FIN);
      if (
        (!isFin && f.payload.byteLength === 0) ||
        ctrlBytes + f.payload.byteLength > activeLimit ||
        ctrlParts.length >= maxCtrlChunks
      ) {
        closeChannel();
        onClose?.();
        return;
      }
      if (f.payload.byteLength > 0) {
        const copy = new Uint8Array(f.payload.byteLength);
        copy.set(f.payload);
        ctrlParts.push(copy);
        ctrlBytes += copy.byteLength;
      }
      if (isFin) {
        const merged = ctrlParts.length === 1 ? ctrlParts[0] : concatUint8Arrays(ctrlParts, ctrlBytes);
        ctrlParts = [];
        ctrlBytes = 0;
        let obj;
        try {
          obj = JSON.parse(utf8Dec.decode(merged));
        } catch {
          closeChannel();
          onClose?.();
          return;
        }
        if (!obj || typeof obj !== "object" || Array.isArray(obj)) {
          closeChannel();
          onClose?.();
          return;
        }
        onCtrl?.(obj);
      }
      return;
    }
    onChunk?.(f);
  };

  dc.onclose = () => {
    if (closed) return;
    closed = true;
    ctrlParts = [];
    ctrlBytes = 0;
    onClose?.();
  };

  dc.onerror = () => {
    if (closed) return;
    closed = true;
    ctrlParts = [];
    ctrlBytes = 0;
    onClose?.();
  };

  return {
    sendCtrl,
    sendCtrlSync,
    sendChunks,
    waitDrain: (maxWaitMs = BYE_DRAIN_CAP_MS) => waitDataChannelDrain(dc, maxWaitMs),
    close: closeChannel,
    isOpen: () => !closed && dc.readyState === "open",
  };
}
