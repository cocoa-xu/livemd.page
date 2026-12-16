// ============================================================================
// livemd.page P2P WebRTC DataChannel Multiplexer & Room HMAC Auth
// Binary frame format (6-byte header + payload, 16 KiB safe SCTP chunks):
//   [type: u8][streamId: u32le][flags: u8][payload...]
// ============================================================================

export const FRAME_CTRL = 1;
export const FRAME_HTTP_REQ = 2;
export const FRAME_HTTP_RES = 3;
export const FRAME_WS_DATA = 4;

export const FLAG_FIN = 1;
export const FLAG_BIN = 2;

const CHUNK_SIZE = 16 * 1024;
const HIGH_WATER_MARK = 512 * 1024;
const LOW_WATER_MARK = 128 * 1024;

const utf8Enc = new TextEncoder();
const utf8Dec = new TextDecoder();

function bytesToBase64Url(bytes) {
  let bin = "";
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function base64UrlToBytes(str) {
  const pad = str.length % 4 === 0 ? "" : "=".repeat(4 - (str.length % 4));
  const b64 = str.replace(/-/g, "+").replace(/_/g, "/") + pad;
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

export function generateRoomCredentials() {
  const idBytes = new Uint8Array(12);
  const keyBytes = new Uint8Array(16);
  crypto.getRandomValues(idBytes);
  crypto.getRandomValues(keyBytes);
  return {
    roomId: bytesToBase64Url(idBytes),
    roomKeyB64: bytesToBase64Url(keyBytes),
  };
}

export function randomNonceHex(byteLen = 16) {
  const b = new Uint8Array(byteLen);
  crypto.getRandomValues(b);
  return Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");
}

export async function computeRoomProof(roomKeyB64, roomId, nonce) {
  const rawKey = base64UrlToBytes(roomKeyB64);
  const key = await crypto.subtle.importKey(
    "raw",
    rawKey,
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"]
  );
  const sig = await crypto.subtle.sign("HMAC", key, utf8Enc.encode(`${roomId}:${nonce}`));
  return Array.from(new Uint8Array(sig), (x) => x.toString(16).padStart(2, "0")).join("");
}

export function constantTimeEqual(a, b) {
  if (typeof a !== "string" || typeof b !== "string" || a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  }
  return diff === 0;
}

export function concatUint8Arrays(chunks) {
  let total = 0;
  for (const c of chunks) total += c.byteLength;
  const out = new Uint8Array(total);
  let off = 0;
  for (const c of chunks) {
    out.set(c, off);
    off += c.byteLength;
  }
  return out;
}

function encodeFrame(type, streamId, flags, payload) {
  const body = payload instanceof Uint8Array ? payload : new Uint8Array(0);
  const frame = new Uint8Array(6 + body.byteLength);
  frame[0] = type;
  new DataView(frame.buffer).setUint32(1, streamId >>> 0, true);
  frame[5] = flags & 0xff;
  if (body.byteLength) frame.set(body, 6);
  return frame;
}

export function decodeFrame(data) {
  const u8 = data instanceof ArrayBuffer
    ? new Uint8Array(data)
    : ArrayBuffer.isView(data)
    ? new Uint8Array(data.buffer, data.byteOffset, data.byteLength)
    : null;
  if (!u8 || u8.byteLength < 6) return null;
  const type = u8[0];
  const streamId = new DataView(u8.buffer, u8.byteOffset, u8.byteLength).getUint32(1, true);
  const flags = u8[5];
  const payload = u8.subarray(6);
  return { type, streamId, flags, payload };
}

export function createDataChannelMux(dc, { onCtrl, onChunk, onClose } = {}) {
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
        dc.removeEventListener("bufferedamountlow", done);
        dc.removeEventListener("close", done);
        resolve();
      };
      dc.addEventListener("bufferedamountlow", done, { once: true });
      dc.addEventListener("close", done, { once: true });
    });

  const enqueue = (fn) => {
    sendChain = sendChain.then(fn, fn);
    return sendChain;
  };

  function sendCtrl(obj) {
    const raw = utf8Enc.encode(JSON.stringify(obj));
    return enqueue(async () => {
      if (closed || dc.readyState !== "open") return;
      if (dc.bufferedAmount > HIGH_WATER_MARK) await waitLowWater();
      if (closed || dc.readyState !== "open") return;
      // Split large control JSON if needed (rare, e.g. big headers), otherwise single FIN frame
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
  dc.onmessage = (ev) => {
    const f = decodeFrame(ev.data);
    if (!f) return;
    if (f.type === FRAME_CTRL) {
      ctrlParts.push(f.payload);
      if (f.flags & FLAG_FIN) {
        const merged = ctrlParts.length === 1 ? ctrlParts[0] : concatUint8Arrays(ctrlParts);
        ctrlParts = [];
        try {
          const obj = JSON.parse(utf8Dec.decode(merged));
          onCtrl?.(obj);
        } catch {}
      }
      return;
    }
    onChunk?.(f);
  };

  dc.onclose = () => {
    if (closed) return;
    closed = true;
    onClose?.();
  };

  dc.onerror = () => {
    if (closed) return;
    closed = true;
    onClose?.();
  };

  return {
    sendCtrl,
    sendChunks,
    close() {
      if (closed) return;
      closed = true;
      try { dc.close(); } catch {}
    },
    isOpen: () => !closed && dc.readyState === "open",
  };
}
