// ============================================================================
// Off-Main-Thread Zstd Decompression Worker (Fallback for hosts/browsers
// without native HTTP Content-Encoding: zstd / br)
//
// - Computes SHA-256 of both compressed input bytes and decompressed raw bytes
//   off the main thread via WebCrypto
// - Zero-copy ArrayBuffer transfer on success
// - Returns input ArrayBuffer on error so caller fallback never sees detached
//   memory
// ============================================================================

import { decompress } from "/vendor/fzstd.mjs";

async function digestSha256Hex(bytes) {
  if (typeof crypto === "undefined" || !crypto?.subtle || typeof crypto.subtle.digest !== "function") {
    return null;
  }
  try {
    const digestBuf = await crypto.subtle.digest("SHA-256", bytes);
    const digestBytes = new Uint8Array(digestBuf);
    let hex = "";
    for (let i = 0; i < digestBytes.length; i++) {
      hex += digestBytes[i].toString(16).padStart(2, "0");
    }
    return hex;
  } catch {
    return null;
  }
}

self.addEventListener("message", async (event) => {
  const msg = event.data;
  if (!msg || !msg.buffer) {
    self.postMessage({ id: msg?.id, ok: false, error: "missing input buffer" });
    return;
  }
  const { id, buffer, byteOffset = 0, byteLength, expectedCompressedSha256 = null } = msg;
  const len = byteLength ?? buffer.byteLength - byteOffset;
  let input = null;
  try {
    input = new Uint8Array(buffer, byteOffset, len);
    const compressedSha256 = await digestSha256Hex(input);
    if (
      typeof expectedCompressedSha256 === "string" &&
      expectedCompressedSha256.length === 64 &&
      compressedSha256 &&
      compressedSha256 !== expectedCompressedSha256.toLowerCase()
    ) {
      const returnBuf = input.buffer;
      const transfer =
        returnBuf instanceof ArrayBuffer && returnBuf.byteLength > 0 ? [returnBuf] : [];
      self.postMessage(
        {
          id,
          ok: false,
          integrityError: true,
          compressedSha256,
          error: `Compressed snapshot SHA-256 mismatch (got ${compressedSha256.slice(0, 12)}..., expected ${expectedCompressedSha256.slice(0, 12)}...)`,
          buffer: transfer.length ? returnBuf : null,
          byteOffset,
          byteLength: len,
        },
        transfer
      );
      return;
    }

    const out = decompress(input);
    const rawSha256 = await digestSha256Hex(out);
    const outBuf =
      out.byteOffset === 0 && out.byteLength === out.buffer.byteLength
        ? out.buffer
        : out.slice().buffer;
    self.postMessage(
      { ok: true, id, buffer: outBuf, sha256: rawSha256, rawSha256, compressedSha256 },
      [outBuf]
    );
  } catch (err) {
    const returnBuf = input ? input.buffer : buffer;
    const transfer =
      returnBuf instanceof ArrayBuffer && returnBuf.byteLength > 0 ? [returnBuf] : [];
    try {
      self.postMessage(
        {
          id,
          ok: false,
          error: err?.message || String(err),
          buffer: transfer.length ? returnBuf : null,
          byteOffset,
          byteLength: len,
        },
        transfer
      );
    } catch {
      self.postMessage({ id, ok: false, error: err?.message || String(err) });
    }
  }
});

// Signal main thread that /vendor/fzstd.mjs imported cleanly and worker is ready
self.postMessage({ type: "ready" });
