// ============================================================================
// OPFS Warm Snapshot Cache (livemd-snap-cache/<preset>-<sha256>.kwsnap)
//
// Caches decompressed raw .kwsnap bytes in Origin Private File System so repeat
// boots skip BOTH network transfer AND zstd decompression (0 network, 0 zstd).
// - Isolated directory ("livemd-snap-cache") separate from livemd_system and
//   livemd_drive OPFS disks
// - Strictly keyed by preset + manifest sha256
// - Validates "KWSN" 4-byte magic header on read & write
// - Atomic .tmp + move() writes with Web Locks coordination
// - Quota-aware prefix-isolated eviction so OPFS disk space never leaks
// - Gracefully degrades on browsers/modes without OPFS or on QuotaExceededError
// ============================================================================

export const OPFS_SNAP_CACHE_DIR = "livemd-snap-cache";
const CACHE_DIR = OPFS_SNAP_CACHE_DIR;
const LOCK_PREFIX = "livemd-snap-cache";
const KWSN_MAGIC = [0x4b, 0x57, 0x53, 0x4e]; // "KWSN"
const ZSTD_MAGIC = [0x28, 0xb5, 0x2f, 0xfd]; // zstd frame magic
const STREAM_YIELD_BYTES = 4 * 1024 * 1024; // Yield to main thread every ~4 MiB

// FIPS 180-4 SHA-256 round constants
const SHA256_K = new Uint32Array([
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
]);

/**
 * Pure-JS incremental SHA-256 hasher (FIPS 180-4) with O(1) memory (~4 KiB state).
 * Supports streaming arbitrary chunk boundaries across multi-hundred-MiB files.
 */
export function createSha256() {
  let h0 = 0x6a09e667;
  let h1 = 0xbb67ae85;
  let h2 = 0x3c6ef372;
  let h3 = 0xa54ff53a;
  let h4 = 0x510e527f;
  let h5 = 0x9b05688c;
  let h6 = 0x1f83d9ab;
  let h7 = 0x5be0cd19;

  const w = new Uint32Array(64);
  const block = new Uint8Array(64);
  const blockView = new DataView(block.buffer);
  let blockLen = 0;
  let totalBytes = 0;
  let finalizedHex = null;

  function compress(src, off) {
    for (let i = 0; i < 16; i++) {
      const p = off + (i << 2);
      w[i] = ((src[p] << 24) | (src[p + 1] << 16) | (src[p + 2] << 8) | src[p + 3]) >>> 0;
    }
    for (let i = 16; i < 64; i++) {
      const v15 = w[i - 15];
      const v2 = w[i - 2];
      const s0 = ((v15 >>> 7) | (v15 << 25)) ^ ((v15 >>> 18) | (v15 << 14)) ^ (v15 >>> 3);
      const s1 = ((v2 >>> 17) | (v2 << 15)) ^ ((v2 >>> 19) | (v2 << 13)) ^ (v2 >>> 10);
      w[i] = (w[i - 16] + s0 + w[i - 7] + s1) >>> 0;
    }
    let a = h0, b = h1, c = h2, d = h3, e = h4, f = h5, g = h6, h = h7;
    for (let i = 0; i < 64; i++) {
      const S1 = ((e >>> 6) | (e << 26)) ^ ((e >>> 11) | (e << 21)) ^ ((e >>> 25) | (e << 7));
      const ch = (e & f) ^ (~e & g);
      const t1 = (h + S1 + ch + SHA256_K[i] + w[i]) | 0;
      const S0 = ((a >>> 2) | (a << 30)) ^ ((a >>> 13) | (a << 19)) ^ ((a >>> 22) | (a << 10));
      const maj = (a & b) ^ (a & c) ^ (b & c);
      const t2 = (S0 + maj) | 0;
      h = g; g = f; f = e; e = (d + t1) | 0;
      d = c; c = b; b = a; a = (t1 + t2) | 0;
    }
    h0 = (h0 + a) | 0; h1 = (h1 + b) | 0; h2 = (h2 + c) | 0; h3 = (h3 + d) | 0;
    h4 = (h4 + e) | 0; h5 = (h5 + f) | 0; h6 = (h6 + g) | 0; h7 = (h7 + h) | 0;
  }

  return {
    update(data) {
      if (finalizedHex !== null) throw new Error("SHA-256 hasher already finalized");
      const bytes =
        data instanceof Uint8Array
          ? data
          : ArrayBuffer.isView(data)
            ? new Uint8Array(data.buffer, data.byteOffset, data.byteLength)
            : new Uint8Array(data);
      let off = 0;
      const len = bytes.byteLength;
      if (len === 0) return this;
      totalBytes += len;

      if (blockLen > 0) {
        const take = Math.min(64 - blockLen, len);
        block.set(bytes.subarray(0, take), blockLen);
        blockLen += take;
        off += take;
        if (blockLen === 64) {
          compress(block, 0);
          blockLen = 0;
        }
      }
      while (off + 64 <= len) {
        compress(bytes, off);
        off += 64;
      }
      if (off < len) {
        block.set(bytes.subarray(off), 0);
        blockLen = len - off;
      }
      return this;
    },
    digestHex() {
      if (finalizedHex !== null) return finalizedHex;
      block[blockLen++] = 0x80;
      if (blockLen > 56) {
        block.fill(0, blockLen, 64);
        compress(block, 0);
        blockLen = 0;
      }
      block.fill(0, blockLen, 56);
      const bitHi = Math.floor(totalBytes / 0x20000000) >>> 0;
      const bitLo = (totalBytes << 3) >>> 0;
      blockView.setUint32(56, bitHi, false);
      blockView.setUint32(60, bitLo, false);
      compress(block, 0);
      finalizedHex = [h0, h1, h2, h3, h4, h5, h6, h7]
        .map((v) => (v >>> 0).toString(16).padStart(8, "0"))
        .join("");
      return finalizedHex;
    },
  };
}

function sanitizePresetToken(val) {
  return String(val || "").replace(/[^a-zA-Z0-9_-]/g, "");
}

function sanitizeSha256(val) {
  return String(val || "").replace(/[^a-fA-F0-9]/g, "").toLowerCase();
}

function makeFileName(presetKey, sha256) {
  const p = sanitizePresetToken(presetKey);
  const s = sanitizeSha256(sha256);
  if (!p || !s) return null;
  return `${p}-${s}.kwsnap`;
}

export function hasKwsnMagic(bytes) {
  return (
    bytes instanceof Uint8Array &&
    bytes.byteLength >= 8 &&
    bytes[0] === KWSN_MAGIC[0] &&
    bytes[1] === KWSN_MAGIC[1] &&
    bytes[2] === KWSN_MAGIC[2] &&
    bytes[3] === KWSN_MAGIC[3]
  );
}

export function hasZstdMagic(bytes) {
  return (
    bytes instanceof Uint8Array &&
    bytes.byteLength >= 4 &&
    bytes[0] === ZSTD_MAGIC[0] &&
    bytes[1] === ZSTD_MAGIC[1] &&
    bytes[2] === ZSTD_MAGIC[2] &&
    bytes[3] === ZSTD_MAGIC[3]
  );
}

/**
 * Determine whether a snapshot restore failure indicates on-disk/payload
 * corruption (safe to evict and self-heal) versus transient resource/lock/abort
 * errors (should NOT evict a healthy cached snapshot).
 */
export function isCorruptSnapshotRestoreError(err) {
  if (!err) return false;
  const name = String(err?.name || "");
  const causeName = String(err?.cause?.name || "");
  if (
    name === "AbortError" ||
    causeName === "AbortError" ||
    name === "NoModificationAllowedError" ||
    causeName === "NoModificationAllowedError" ||
    name === "QuotaExceededError" ||
    causeName === "QuotaExceededError" ||
    name === "RangeError"
  ) {
    return false;
  }
  const msg = `${err?.message || err || ""} ${err?.cause?.message || ""}`.toLowerCase();
  if (
    msg.includes("aborted") ||
    msg.includes("nomodificationallowed") ||
    msg.includes("quotaexceeded") ||
    msg.includes("quota exceeded") ||
    msg.includes("out of memory") ||
    msg.includes("cannot allocate") ||
    msg.includes("could not allocate") ||
    msg.includes("createsyncaccesshandle")
  ) {
    return false;
  }
  return (
    msg.includes("not an unkernel snapshot") ||
    msg.includes("not a kernel snapshot") ||
    msg.includes("bad magic") ||
    msg.includes("magic") ||
    msg.includes("sha256") ||
    msg.includes("sha-256") ||
    msg.includes("unexpected end") ||
    msg.includes("eof") ||
    msg.includes("trailing data") ||
    msg.includes("truncated") ||
    msg.includes("invalid header") ||
    msg.includes("corrupt") ||
    msg.includes("malformed") ||
    msg.includes("invalid snapshot")
  );
}

function isOpfsReadable() {
  return (
    typeof navigator !== "undefined" &&
    Boolean(navigator.storage) &&
    typeof navigator.storage.getDirectory === "function"
  );
}

export function isOpfsSnapCacheSupported() {
  return (
    isOpfsReadable() &&
    typeof FileSystemFileHandle !== "undefined" &&
    typeof FileSystemFileHandle.prototype?.createWritable === "function"
  );
}

async function getCacheDir(create) {
  if (create ? !isOpfsSnapCacheSupported() : !isOpfsReadable()) return null;
  const root = await navigator.storage.getDirectory();
  return root.getDirectoryHandle(CACHE_DIR, { create });
}

function isLockContentionError(err) {
  return err?.name === "NoModificationAllowedError";
}

/**
 * Remove a cached snapshot entry from OPFS (e.g. if decode/restore fails).
 * Guarded by an exclusive Web Lock so we never remove a file currently in use
 * by another tab's active reader/writer. Never throws; returns true if removed.
 */
export async function removeCachedSnap(
  presetKey,
  sha256,
  { expectedBytes = null, onlyIfInvalid = false } = {}
) {
  const fileName = makeFileName(presetKey, sha256);
  if (!fileName || !isOpfsReadable()) return false;

  const exp =
    typeof expectedBytes === "object" && expectedBytes !== null
      ? expectedBytes.expectedBytes
      : expectedBytes;

  const doRemove = async () => {
    try {
      const dir = await getCacheDir(false);
      if (!dir) return false;
      if (onlyIfInvalid) {
        let fh;
        try {
          fh = await dir.getFileHandle(fileName, { create: false });
        } catch {
          return false;
        }
        const file = await fh.getFile();
        const hasExpected = typeof exp === "number" && exp > 0;
        if (file && file.size >= 64 && (!hasExpected || file.size === exp)) {
          const head = new Uint8Array(await file.slice(0, 8).arrayBuffer());
          if (hasKwsnMagic(head)) {
            return false;
          }
        }
      }
      await dir.removeEntry(fileName);
      return true;
    } catch {
      return false;
    }
  };

  if (typeof navigator !== "undefined" && navigator.locks && typeof navigator.locks.request === "function") {
    try {
      return await navigator.locks.request(
        `${LOCK_PREFIX}:${fileName}`,
        { mode: "exclusive", ifAvailable: true },
        async (lock) => {
          if (!lock) return false;
          return doRemove();
        }
      );
    } catch {
      return false;
    }
  }

  return doRemove();
}

/**
 * Verify a cached .kwsnap entry exists in OPFS and passes size + 8-byte "KWSN"
 * magic check WITHOUT reading the entire snapshot into main-thread JS RAM.
 * Returns { path: "livemd-snap-cache/<fileName>", size } on hit, or null on miss.
 */
export async function getCachedSnapPath(presetKey, sha256, expectedBytes = null) {
  const fileName = makeFileName(presetKey, sha256);
  if (!fileName || !isOpfsReadable()) return null;

  const exp =
    typeof expectedBytes === "object" && expectedBytes !== null
      ? expectedBytes.expectedBytes
      : expectedBytes;

  let shouldRemoveCorrupt = false;

  const doCheck = async () => {
    try {
      const dir = await getCacheDir(false);
      if (!dir) return null;
      const fh = await dir.getFileHandle(fileName, { create: false });
      const file = await fh.getFile();
      const hasExpected = typeof exp === "number" && exp > 0;
      if (!file || file.size < 64 || (hasExpected && file.size !== exp)) {
        shouldRemoveCorrupt = true;
        return null;
      }
      const head = new Uint8Array(await file.slice(0, 8).arrayBuffer());
      if (!hasKwsnMagic(head)) {
        shouldRemoveCorrupt = true;
        return null;
      }
      return { path: `${CACHE_DIR}/${fileName}`, size: file.size };
    } catch {
      return null;
    }
  };

  let result = null;
  if (typeof navigator !== "undefined" && navigator.locks && typeof navigator.locks.request === "function") {
    try {
      result = await navigator.locks.request(
        `${LOCK_PREFIX}:${fileName}`,
        { mode: "shared", ifAvailable: true },
        async (lock) => {
          if (!lock) return null;
          return doCheck();
        }
      );
    } catch {
      return null;
    }
  } else {
    result = await doCheck();
  }

  if (shouldRemoveCorrupt) {
    await removeCachedSnap(presetKey, sha256, { expectedBytes: exp, onlyIfInvalid: true });
  }
  return result;
}

async function evictStaleEntries(dir, presetKey, targetFileName, activeShas, activeTmpName = null) {
  const safePreset = sanitizePresetToken(presetKey);
  const escapedPreset = safePreset.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  // Match ONLY `<safePreset>-<64hex>.kwsnap(.tmp)` so prefix collisions cannot evict sibling presets
  const samePresetSnapRe = new RegExp(`^${escapedPreset}-[a-f0-9]{64}\\.kwsnap(?:\\.tmp)?$`, "i");
  let validShaSet = null;
  if (activeShas instanceof Set) {
    validShaSet = new Set();
    for (const rawSha of activeShas) {
      const cleanSha = sanitizeSha256(rawSha);
      if (cleanSha.length === 64) validShaSet.add(cleanSha);
    }
  }

  try {
    if (typeof dir.entries !== "function") return;
    const toRemove = [];
    for await (const [name] of dir.entries()) {
      if (name === targetFileName || (activeTmpName && name === activeTmpName)) continue;
      if (samePresetSnapRe.test(name)) {
        toRemove.push(name);
        continue;
      }
      if (validShaSet && validShaSet.size > 0 && name.endsWith(".kwsnap")) {
        const m = /-([a-f0-9]{64})\.kwsnap$/i.exec(name);
        const sha = m ? sanitizeSha256(m[1]) : "";
        if (!sha || !validShaSet.has(sha)) {
          toRemove.push(name);
        }
      }
    }
    const hasLocks =
      typeof navigator !== "undefined" &&
      Boolean(navigator.locks && typeof navigator.locks.request === "function");
    for (const name of toRemove) {
      if (hasLocks) {
        const canonicalName = name.replace(/\.tmp$/, "");
        const lockKey = `${LOCK_PREFIX}:${canonicalName}`;
        try {
          await navigator.locks.request(
            lockKey,
            { mode: "exclusive", ifAvailable: true },
            async (lock) => {
              if (!lock) return;
              await dir.removeEntry(name).catch(() => {});
            }
          );
        } catch {}
      } else {
        await dir.removeEntry(name).catch(() => {});
      }
    }
  } catch {}
}

function createAbortError() {
  const err = new Error("OPFS snapshot cache stream aborted");
  err.name = "AbortError";
  return err;
}

async function cancelUnlockedStream(stream) {
  if (!stream || stream.locked || typeof stream.cancel !== "function") return;
  try {
    await stream.cancel();
  } catch {}
}

/**
 * Stream a decompressed raw .kwsnap directly from a ReadableStream into OPFS
 * with O(1) JS memory (<= 1 chunk in RAM), incremental SHA-256 verification,
 * 8-byte KWSN magic validation across arbitrary chunk boundaries, ~4 MiB main-
 * thread yields, AbortSignal support, and atomic commit/cleanup.
 * Never throws; returns true if verified and cached, false otherwise.
 */
export async function writeCachedSnapStream(
  presetKey,
  sha256,
  readableStream,
  { expectedBytes = null, activeShas = null, onLog = null, signal = null } = {}
) {
  const rawSha = String(sha256 || "").trim();
  if (!/^[a-f0-9]{64}$/i.test(rawSha)) {
    await cancelUnlockedStream(readableStream);
    return false;
  }
  const fileName = makeFileName(presetKey, rawSha);
  const expectedSha = sanitizeSha256(rawSha);
  const hasExpected = typeof expectedBytes === "number" && expectedBytes > 0;

  if (
    !fileName ||
    expectedSha.length !== 64 ||
    !readableStream ||
    typeof readableStream.getReader !== "function" ||
    !isOpfsSnapCacheSupported() ||
    signal?.aborted
  ) {
    await cancelUnlockedStream(readableStream);
    return false;
  }

  const doWriteStream = async () => {
    let dir = null;
    let writable = null;
    let writableClosed = false;
    let writeTargetName = null;
    let useTempMove = false;
    let fh = null;
    const tmpName = `${fileName}.tmp`;

    try {
      if (signal?.aborted) {
        await cancelUnlockedStream(readableStream);
        return false;
      }

      dir = await getCacheDir(true);
      if (!dir) {
        await cancelUnlockedStream(readableStream);
        return false;
      }

      // Check storage quota BEFORE evicting existing entries; only evict early if space is tight
      let evictedEarly = false;
      if (hasExpected && typeof navigator.storage?.estimate === "function") {
        try {
          let est = await navigator.storage.estimate();
          if (typeof est.quota === "number" && typeof est.usage === "number") {
            let free = est.quota - est.usage;
            if (free < expectedBytes * 1.1) {
              await evictStaleEntries(dir, presetKey, fileName, activeShas, tmpName);
              evictedEarly = true;
              if (signal?.aborted) {
                await cancelUnlockedStream(readableStream);
                return false;
              }
              est = await navigator.storage.estimate();
              free = typeof est.quota === "number" && typeof est.usage === "number" ? est.quota - est.usage : free;
              if (free < expectedBytes * 1.1) {
                onLog?.(
                  `[opfs-cache] Skipping cache write (free ${(free / 1048576).toFixed(0)} MiB < needed ${(expectedBytes / 1048576).toFixed(0)} MiB)`
                );
                await cancelUnlockedStream(readableStream);
                return false;
              }
            }
          }
        } catch {}
      }

      const protoHasMove =
        typeof FileSystemFileHandle !== "undefined" &&
        typeof FileSystemFileHandle.prototype?.move === "function";

      if (protoHasMove) {
        fh = await dir.getFileHandle(tmpName, { create: true });
        if (typeof fh.move === "function") {
          useTempMove = true;
          writeTargetName = tmpName;
        } else {
          await dir.removeEntry(tmpName).catch(() => {});
          fh = await dir.getFileHandle(fileName, { create: true });
          writeTargetName = fileName;
        }
      } else {
        fh = await dir.getFileHandle(fileName, { create: true });
        writeTargetName = fileName;
      }

      if (typeof fh.createWritable !== "function") {
        if (useTempMove) await dir.removeEntry(tmpName).catch(() => {});
        await cancelUnlockedStream(readableStream);
        return false;
      }

      writable = await fh.createWritable();

      const reader = readableStream.getReader();
      const onAbort = () => {
        reader.cancel().catch(() => {});
      };
      if (signal) {
        if (signal.aborted) {
          onAbort();
        } else {
          signal.addEventListener("abort", onAbort, { once: true });
        }
      }

      const hasher = createSha256();
      const head = new Uint8Array(8);
      let headLen = 0;
      let magicChecked = false;
      let totalBytes = 0;
      let bytesSinceYield = 0;

      try {
        while (true) {
          if (signal?.aborted) {
            await reader.cancel().catch(() => {});
            throw createAbortError();
          }
          const { value, done } = await reader.read();
          if (signal?.aborted) {
            await reader.cancel().catch(() => {});
            throw createAbortError();
          }
          if (done) break;
          if (!value || value.byteLength === 0) continue;

          const chunk =
            value instanceof Uint8Array
              ? value
              : ArrayBuffer.isView(value)
                ? new Uint8Array(value.buffer, value.byteOffset, value.byteLength)
                : new Uint8Array(value);

          // Validate 8-byte KWSN magic across arbitrary chunk boundaries
          if (!magicChecked) {
            const take = Math.min(8 - headLen, chunk.byteLength);
            head.set(chunk.subarray(0, take), headLen);
            headLen += take;
            if (headLen >= 4) {
              if (
                head[0] !== KWSN_MAGIC[0] ||
                head[1] !== KWSN_MAGIC[1] ||
                head[2] !== KWSN_MAGIC[2] ||
                head[3] !== KWSN_MAGIC[3]
              ) {
                await reader.cancel().catch(() => {});
                throw new Error("Invalid KWSN magic in snapshot stream");
              }
            }
            if (headLen === 8) {
              magicChecked = true;
              if (!hasKwsnMagic(head)) {
                await reader.cancel().catch(() => {});
                throw new Error("Invalid KWSN magic in snapshot stream");
              }
            }
          }

          totalBytes += chunk.byteLength;
          if (hasExpected && totalBytes > expectedBytes) {
            await reader.cancel().catch(() => {});
            throw new Error(`Snapshot stream exceeded expected size (${totalBytes} > ${expectedBytes})`);
          }

          hasher.update(chunk);
          await writable.write(chunk);

          bytesSinceYield += chunk.byteLength;
          if (bytesSinceYield >= STREAM_YIELD_BYTES) {
            bytesSinceYield = 0;
            await new Promise((r) => setTimeout(r, 0));
            if (signal?.aborted) {
              await reader.cancel().catch(() => {});
              throw createAbortError();
            }
          }
        }
      } finally {
        signal?.removeEventListener("abort", onAbort);
        try {
          reader.releaseLock();
        } catch {}
      }

      if (signal?.aborted) {
        throw createAbortError();
      }
      if (!magicChecked || totalBytes < 64) {
        throw new Error(`Snapshot stream too short (${totalBytes} bytes)`);
      }
      if (hasExpected && totalBytes !== expectedBytes) {
        throw new Error(`Snapshot byte length mismatch (got ${totalBytes}, expected ${expectedBytes})`);
      }

      const computedSha256 = hasher.digestHex();
      if (computedSha256 !== expectedSha) {
        throw new Error(
          `Snapshot SHA-256 mismatch (got ${computedSha256.slice(0, 12)}..., expected ${expectedSha.slice(0, 12)}...)`
        );
      }

      await writable.close();
      writableClosed = true;

      if (useTempMove) {
        if (signal?.aborted) {
          await dir.removeEntry(tmpName).catch(() => {});
          throw createAbortError();
        }
        await fh.move(fileName);
      }
      if (!evictedEarly) {
        await evictStaleEntries(dir, presetKey, fileName, activeShas, null);
      }
      return true;
    } catch (err) {
      if (writable && !writableClosed) {
        try {
          await writable.abort();
        } catch {}
      }
      await cancelUnlockedStream(readableStream);
      if (dir && writeTargetName) {
        // Never delete an active target file on lock contention; temp files are always ours to remove
        if (useTempMove || !isLockContentionError(err)) {
          await dir.removeEntry(writeTargetName).catch(() => {});
        }
      }
      if (err?.name !== "AbortError") {
        onLog?.(`[opfs-cache] Stream cache write skipped (${err?.message || err})`);
      }
      return false;
    }
  };

  if (typeof navigator !== "undefined" && navigator.locks && typeof navigator.locks.request === "function") {
    try {
      return await navigator.locks.request(
        `${LOCK_PREFIX}:${fileName}`,
        { mode: "exclusive", ifAvailable: true },
        async (lock) => {
          if (!lock) {
            onLog?.(`[opfs-cache] Skipping cache write (another tab holds lock for ${fileName})`);
            await cancelUnlockedStream(readableStream);
            return false;
          }
          return doWriteStream();
        }
      );
    } catch (err) {
      await cancelUnlockedStream(readableStream);
      onLog?.(`[opfs-cache] Lock error, skipping cache write (${err?.message || err})`);
      return false;
    }
  }

  return doWriteStream();
}

/**
 * Persist a decompressed raw .kwsnap into OPFS with mandatory SHA-256
 * verification, atomic .tmp + move() commit, and stale entry eviction.
 * Never throws; returns true if verified and cached, false otherwise.
 */
export async function writeCachedSnap(
  presetKey,
  sha256,
  rawBytes,
  {
    expectedBytes = null,
    activeShas = null,
    onLog = null,
    signal = null,
    preverifiedSha256 = null,
  } = {}
) {
  const fileName = makeFileName(presetKey, sha256);
  const rawSha = String(sha256 || "").trim().toLowerCase();
  const expectedSha = /^[a-f0-9]{64}$/.test(rawSha) ? rawSha : "";
  const hasExpected = typeof expectedBytes === "number" && expectedBytes > 0;

  if (
    !fileName ||
    !expectedSha ||
    !hasKwsnMagic(rawBytes) ||
    !isOpfsSnapCacheSupported() ||
    signal?.aborted
  ) {
    return false;
  }

  if (hasExpected && rawBytes.byteLength !== expectedBytes) {
    onLog?.(
      `[opfs-cache] Cache write skipped, snapshot byte length mismatch (got ${rawBytes.byteLength}, expected ${expectedBytes})`
    );
    return false;
  }

  // Skip redundant pure-JS hashing only when caller provides a valid 64-hex
  // preverifiedSha256 matching expectedSha (e.g. verified via WebCrypto off-main-thread).
  let skipHashing = false;
  if (preverifiedSha256 !== null && preverifiedSha256 !== undefined && preverifiedSha256 !== "") {
    const normPreverified = String(preverifiedSha256).trim().toLowerCase();
    if (!/^[a-f0-9]{64}$/.test(normPreverified) || normPreverified !== expectedSha) {
      onLog?.("[opfs-cache] Cache write skipped, preverified SHA-256 mismatch");
      return false;
    }
    skipHashing = true;
  }

  // Strictly verify SHA-256 digest before persisting into OPFS
  if (!skipHashing) {
    try {
      const hasher = createSha256();
      for (let off = 0; off < rawBytes.byteLength; off += STREAM_YIELD_BYTES) {
        if (signal?.aborted) return false;
        const end = Math.min(off + STREAM_YIELD_BYTES, rawBytes.byteLength);
        hasher.update(rawBytes.subarray(off, end));
        if (end < rawBytes.byteLength) {
          await new Promise((r) => setTimeout(r, 0));
        }
      }
      if (signal?.aborted) return false;
      const computedSha = hasher.digestHex();
      if (computedSha !== expectedSha) {
        onLog?.(
          `[opfs-cache] Cache write skipped, snapshot SHA-256 mismatch (got ${computedSha.slice(0, 12)}..., expected ${expectedSha.slice(0, 12)}...)`
        );
        return false;
      }
    } catch (err) {
      onLog?.(`[opfs-cache] Cache write skipped (${err?.message || err})`);
      return false;
    }
  }

  const doWrite = async () => {
    let dir = null;
    let writable = null;
    let writableClosed = false;
    let writeTargetName = null;
    let useTempMove = false;
    let fh = null;
    const tmpName = `${fileName}.tmp`;

    try {
      if (signal?.aborted) {
        throw createAbortError();
      }

      dir = await getCacheDir(true);
      if (!dir) return false;

      // Check storage quota BEFORE evicting existing entries; only evict early if space is tight
      let evictedEarly = false;
      if (typeof navigator.storage?.estimate === "function") {
        try {
          let est = await navigator.storage.estimate();
          if (typeof est.quota === "number" && typeof est.usage === "number") {
            let free = est.quota - est.usage;
            if (free < rawBytes.byteLength * 1.1) {
              await evictStaleEntries(dir, presetKey, fileName, activeShas, tmpName);
              evictedEarly = true;
              if (signal?.aborted) {
                return false;
              }
              est = await navigator.storage.estimate();
              free = typeof est.quota === "number" && typeof est.usage === "number" ? est.quota - est.usage : free;
              if (free < rawBytes.byteLength * 1.1) {
                onLog?.(
                  `[opfs-cache] Skipping cache write (free ${(free / 1048576).toFixed(0)} MiB < needed ${(rawBytes.byteLength / 1048576).toFixed(0)} MiB)`
                );
                return false;
              }
            }
          }
        } catch {}
      }
      if (signal?.aborted) {
        throw createAbortError();
      }

      const protoHasMove =
        typeof FileSystemFileHandle !== "undefined" &&
        typeof FileSystemFileHandle.prototype?.move === "function";

      if (protoHasMove) {
        fh = await dir.getFileHandle(tmpName, { create: true });
        if (typeof fh.move === "function") {
          useTempMove = true;
          writeTargetName = tmpName;
        } else {
          await dir.removeEntry(tmpName).catch(() => {});
          fh = await dir.getFileHandle(fileName, { create: true });
          writeTargetName = fileName;
        }
      } else {
        fh = await dir.getFileHandle(fileName, { create: true });
        writeTargetName = fileName;
      }

      if (typeof fh.createWritable !== "function") {
        if (useTempMove) await dir.removeEntry(tmpName).catch(() => {});
        return false;
      }

      writable = await fh.createWritable();
      if (signal?.aborted) {
        throw createAbortError();
      }
      await writable.write(rawBytes);
      if (signal?.aborted) {
        throw createAbortError();
      }
      await writable.close();
      writableClosed = true;

      if (useTempMove) {
        if (signal?.aborted) {
          throw createAbortError();
        }
        await fh.move(fileName);
      }
      if (!evictedEarly) {
        await evictStaleEntries(dir, presetKey, fileName, activeShas, null);
      }
      return true;
    } catch (err) {
      if (writable && !writableClosed) {
        try {
          await writable.abort();
        } catch {}
      }
      if (dir && writeTargetName) {
        // Never delete an active target file on lock contention; temp files are always ours to remove
        if (useTempMove || !isLockContentionError(err)) {
          await dir.removeEntry(writeTargetName).catch(() => {});
        }
      }
      if (err?.name !== "AbortError") {
        onLog?.(`[opfs-cache] Cache write skipped (${err?.message || err})`);
      }
      return false;
    }
  };

  if (typeof navigator !== "undefined" && navigator.locks && typeof navigator.locks.request === "function") {
    try {
      return await navigator.locks.request(
        `${LOCK_PREFIX}:${fileName}`,
        { mode: "exclusive", ifAvailable: true },
        async (lock) => {
          if (!lock) {
            onLog?.(`[opfs-cache] Skipping cache write (another tab holds lock for ${fileName})`);
            return false;
          }
          return doWrite();
        }
      );
    } catch (err) {
      onLog?.(`[opfs-cache] Lock error, skipping cache write (${err?.message || err})`);
      return false;
    }
  }

  return doWrite();
}

// ============================================================================
// 3-Tier OPFS Quota Pressure Monitoring, Persistence Negotiation, and Cache GC
// ============================================================================

export const SAFARI_STORAGE_TIP_STORAGE_KEY = "livemd_safari_storage_tip_dismissed";
export const STORAGE_TIER1A_RATIO = 0.75;
export const STORAGE_TIER1A_MIN_FREE_BYTES = 250 * 1024 * 1024;
export const STORAGE_TIER1B_RATIO = 0.85;
export const STORAGE_TIER1B_MIN_FREE_BYTES = 150 * 1024 * 1024;
export const STORAGE_TIER3_RATIO = 0.90;
export const STORAGE_TIER3_MIN_FREE_BYTES = 80 * 1024 * 1024;

let silentPersistAttempted = false;
let lastIdleQuotaSweepAtMs = 0;
let idleQuotaSweepInFlight = null;

function detectStoragePlatform(
  nav = typeof navigator !== "undefined" ? navigator : null,
  win = typeof window !== "undefined" ? window : null
) {
  const ua = String(nav?.userAgent || "");
  const isFirefox = /firefox|fxios/i.test(ua);
  const isSafari =
    /safari/i.test(ua) &&
    !/chrome|crios|chromium|android|edg|edga|edgios|opr|opera|firefox|fxios/i.test(ua);
  let isStandalone = Boolean(nav?.standalone === true);
  if (!isStandalone && typeof win?.matchMedia === "function") {
    try {
      isStandalone = Boolean(
        win.matchMedia("(display-mode: standalone)")?.matches ||
          win.matchMedia("(display-mode: fullscreen)")?.matches
      );
    } catch {}
  }
  return { isSafari, isFirefox, isStandalone };
}

export function withSnapLock(
  fileName,
  mode,
  fn,
  { onLocked = null, onError = null, nav = null } = {}
) {
  const lockApi = nav ? nav.locks : typeof navigator !== "undefined" ? navigator.locks : null;
  if (lockApi && typeof lockApi.request === "function") {
    return Promise.resolve()
      .then(() =>
        lockApi.request(`${LOCK_PREFIX}:${fileName}`, { mode, ifAvailable: true }, async (lock) => {
          if (!lock) return onLocked ? await onLocked() : false;
          return fn();
        })
      )
      .catch((err) => (onError ? onError(err) : false));
  }
  return Promise.resolve().then(fn);
}

export function isTier1APressure(state) {
  if (!state || typeof state !== "object") return false;
  const ratioHit =
    typeof state.ratio === "number" &&
    Number.isFinite(state.ratio) &&
    state.ratio >= STORAGE_TIER1A_RATIO;
  const freeHit =
    typeof state.freeBytes === "number" &&
    Number.isFinite(state.freeBytes) &&
    state.freeBytes < STORAGE_TIER1A_MIN_FREE_BYTES;
  return ratioHit || freeHit;
}

export function isTier1BPressure(state) {
  if (!state || typeof state !== "object") return false;
  const ratioHit =
    typeof state.ratio === "number" &&
    Number.isFinite(state.ratio) &&
    state.ratio >= STORAGE_TIER1B_RATIO;
  const freeHit =
    typeof state.freeBytes === "number" &&
    Number.isFinite(state.freeBytes) &&
    state.freeBytes < STORAGE_TIER1B_MIN_FREE_BYTES;
  return ratioHit || freeHit;
}

export function isTier3Pressure(state) {
  if (!state || typeof state !== "object") return false;
  const ratioHit =
    typeof state.ratio === "number" &&
    Number.isFinite(state.ratio) &&
    state.ratio >= STORAGE_TIER3_RATIO;
  const freeHit =
    typeof state.freeBytes === "number" &&
    Number.isFinite(state.freeBytes) &&
    state.freeBytes < STORAGE_TIER3_MIN_FREE_BYTES;
  return ratioHit || freeHit;
}

export function formatStorageBytes(bytes) {
  if (typeof bytes !== "number" || !Number.isFinite(bytes) || bytes < 0) return "";
  if (bytes < 1024 * 1024) {
    const kb = Math.max(0, Math.round(bytes / 1024));
    return `${kb} KB`;
  }
  if (bytes < 1024 * 1024 * 1024) {
    const mb = bytes / (1024 * 1024);
    return mb >= 100 ? `${Math.round(mb)} MB` : `${mb.toFixed(1)} MB`;
  }
  const gb = bytes / (1024 * 1024 * 1024);
  return gb >= 100 ? `${Math.round(gb)} GB` : `${gb.toFixed(1)} GB`;
}

export function formatStorageQuota(usage, quota) {
  if (
    typeof usage !== "number" ||
    !Number.isFinite(usage) ||
    usage < 0 ||
    typeof quota !== "number" ||
    !Number.isFinite(quota) ||
    quota <= 0
  ) {
    return "";
  }
  return `${formatStorageBytes(usage)} / ${formatStorageBytes(quota)}`;
}

export async function getStorageResilienceState({
  nav = typeof navigator !== "undefined" ? navigator : null,
  win = typeof window !== "undefined" ? window : null,
} = {}) {
  const { isSafari, isFirefox, isStandalone } = detectStoragePlatform(nav, win);
  const storage = nav?.storage || null;
  const supported = Boolean(
    storage && (typeof storage.estimate === "function" || typeof storage.persisted === "function")
  );
  const canPersist = Boolean(storage && typeof storage.persist === "function");

  let persisted = null;
  if (storage && typeof storage.persisted === "function") {
    try {
      persisted = Boolean(await storage.persisted());
    } catch {
      persisted = null;
    }
  }

  let usage = null;
  let quota = null;
  if (storage && typeof storage.estimate === "function") {
    try {
      const est = await storage.estimate();
      if (typeof est?.usage === "number" && Number.isFinite(est.usage) && est.usage >= 0) {
        usage = est.usage;
      }
      if (typeof est?.quota === "number" && Number.isFinite(est.quota) && est.quota > 0) {
        quota = est.quota;
      }
    } catch {}
  }

  const ratio =
    usage !== null && quota !== null && quota > 0 ? Math.min(1, Math.max(0, usage / quota)) : null;
  const freeBytes = usage !== null && quota !== null ? Math.max(0, quota - usage) : null;
  const base = {
    supported,
    canPersist,
    persisted,
    usage,
    quota,
    ratio,
    freeBytes,
    isSafari,
    isFirefox,
    isStandalone,
  };
  const pressureLevel = isTier3Pressure(base)
    ? "critical"
    : isTier1BPressure(base)
      ? "high"
      : isTier1APressure(base)
        ? "elevated"
        : "normal";

  return { ...base, pressureLevel };
}

export function resetStoragePersistenceSession() {
  silentPersistAttempted = false;
}

export async function requestStoragePersistence({
  interactive = false,
  force = false,
  nav = typeof navigator !== "undefined" ? navigator : null,
  win = typeof window !== "undefined" ? window : null,
} = {}) {
  const { isFirefox } = detectStoragePlatform(nav, win);
  const storage = nav?.storage || null;
  if (!storage || typeof storage.persist !== "function") {
    return {
      supported: false,
      persisted: false,
      attempted: false,
      skipped: true,
      reason: "unsupported",
    };
  }

  let currentPersisted = false;
  if (typeof storage.persisted === "function") {
    try {
      currentPersisted = Boolean(await storage.persisted());
    } catch {
      currentPersisted = false;
    }
  }
  if (currentPersisted) {
    return {
      supported: true,
      persisted: true,
      attempted: false,
      skipped: false,
      reason: "already-persisted",
    };
  }

  if (isFirefox && !interactive) {
    return {
      supported: true,
      persisted: false,
      attempted: false,
      skipped: true,
      reason: "firefox-requires-gesture",
    };
  }

  if (!interactive && !force && silentPersistAttempted) {
    return {
      supported: true,
      persisted: false,
      attempted: false,
      skipped: true,
      reason: "already-attempted",
    };
  }

  if (!interactive) {
    silentPersistAttempted = true;
  }

  try {
    const granted = Boolean(await storage.persist());
    return {
      supported: true,
      persisted: granted,
      attempted: true,
      skipped: false,
      reason: granted ? "granted" : "denied",
    };
  } catch {
    return {
      supported: true,
      persisted: false,
      attempted: true,
      skipped: false,
      reason: "error",
    };
  }
}

export function shouldShowSafariStorageTip(
  state,
  {
    storage = typeof localStorage !== "undefined" ? localStorage : null,
    dismissedKey = SAFARI_STORAGE_TIP_STORAGE_KEY,
  } = {}
) {
  if (!state || !state.isSafari || state.isStandalone || state.persisted !== false) {
    return false;
  }
  try {
    if (storage && storage.getItem(dismissedKey) === "1") {
      return false;
    }
  } catch {}
  return true;
}

export function dismissSafariStorageTip({
  storage = typeof localStorage !== "undefined" ? localStorage : null,
  dismissedKey = SAFARI_STORAGE_TIP_STORAGE_KEY,
} = {}) {
  try {
    storage?.setItem(dismissedKey, "1");
    return true;
  } catch {
    return false;
  }
}

async function removeCacheEntryGuarded(dir, name, nav) {
  const canonicalName = name.replace(/\.tmp$/, "");
  return withSnapLock(
    canonicalName,
    "exclusive",
    async () => {
      try {
        await dir.removeEntry(name);
        return true;
      } catch {
        return false;
      }
    },
    { nav }
  );
}

export async function pruneOpfsSnapshotCache({
  activeFileName = null,
  keepCurrent = true,
  onlyIfPressured = false,
  nav = typeof navigator !== "undefined" ? navigator : null,
  win = typeof window !== "undefined" ? window : null,
  onLog = null,
} = {}) {
  const normalizedActive =
    typeof activeFileName === "string" && activeFileName.trim()
      ? activeFileName.trim().replace(/^livemd-snap-cache\//, "")
      : null;

  const stateBefore = await getStorageResilienceState({ nav, win });
  const evictValidSnaps = !onlyIfPressured || !keepCurrent || isTier1APressure(stateBefore);

  const emptyResult = {
    tierApplied: "none",
    removedFiles: [],
    freedBytes: 0,
    stateBefore,
    stateAfter: stateBefore,
  };

  if (!(nav?.storage && typeof nav.storage.getDirectory === "function")) {
    return emptyResult;
  }

  let dir = null;
  try {
    const root = await nav.storage.getDirectory();
    dir = await root.getDirectoryHandle(CACHE_DIR, { create: false });
  } catch {
    dir = null;
  }
  if (!dir || typeof dir.entries !== "function") {
    return emptyResult;
  }

  const entries = [];
  try {
    for await (const [name, handle] of dir.entries()) {
      let size = 0;
      if (handle && typeof handle.getFile === "function") {
        try {
          const f = await handle.getFile();
          if (typeof f?.size === "number" && Number.isFinite(f.size) && f.size >= 0) {
            size = f.size;
          }
        } catch {}
      }
      entries.push({ name, size });
    }
  } catch {
    return emptyResult;
  }

  const removedFiles = [];
  let freedBytes = 0;
  let tierApplied = "none";

  for (const item of entries) {
    const isTmp = item.name.endsWith(".tmp");
    const isOther = !normalizedActive || item.name !== normalizedActive;
    if (isTmp || (evictValidSnaps && isOther)) {
      const removed = await removeCacheEntryGuarded(dir, item.name, nav);
      if (removed) {
        removedFiles.push(item.name);
        freedBytes += item.size;
        if (evictValidSnaps) {
          if (tierApplied === "none" || tierApplied === "tmp") tierApplied = "tier1a";
        } else if (tierApplied === "none") {
          tierApplied = "tmp";
        }
      }
    }
  }

  if (evictValidSnaps) {
    const stateMid = await getStorageResilienceState({ nav, win });
    const activeEntry = normalizedActive
      ? entries.find((item) => item.name === normalizedActive && !item.name.endsWith(".tmp"))
      : null;
    if (activeEntry && (!keepCurrent || isTier1BPressure(stateMid))) {
      const removed = await removeCacheEntryGuarded(dir, activeEntry.name, nav);
      if (removed) {
        removedFiles.push(activeEntry.name);
        freedBytes += activeEntry.size;
        tierApplied = "tier1b";
      }
    }
  }

  const stateAfter =
    removedFiles.length > 0 || evictValidSnaps
      ? await getStorageResilienceState({ nav, win })
      : stateBefore;
  if (removedFiles.length > 0) {
    const freedLabel = formatStorageBytes(freedBytes);
    onLog?.(
      `[opfs-cache] Pruned ${removedFiles.length} cached snapshot file(s) (${freedLabel || "0 KB"}, ${tierApplied})`
    );
  }

  return {
    tierApplied,
    removedFiles,
    freedBytes,
    stateBefore,
    stateAfter,
  };
}

function classifyPressureTier(state) {
  if (isTier3Pressure(state)) return "tier3";
  if (isTier1BPressure(state)) return "tier1b";
  if (isTier1APressure(state)) return "tier1a";
  return "ok";
}

/**
 * Inspect OPFS storage quota pressure across Tier 1A, Tier 1B, and Tier 3
 * thresholds, optionally running automatic cache pruning before reporting the
 * resulting state. Never throws.
 */
export async function checkOpfsQuotaPressure({
  activeFileName = null,
  autoPrune = true,
  keepCurrent = true,
  onLog = null,
  onPressure = null,
  nav = typeof navigator !== "undefined" ? navigator : null,
  win = typeof window !== "undefined" ? window : null,
} = {}) {
  try {
    let pruneRes = null;
    let state;
    if (autoPrune) {
      pruneRes = await pruneOpfsSnapshotCache({
        activeFileName,
        keepCurrent,
        onlyIfPressured: keepCurrent,
        nav,
        win,
        onLog,
      });
      state = pruneRes.stateAfter || pruneRes.stateBefore;
    } else {
      state = await getStorageResilienceState({ nav, win });
    }

    const tier = classifyPressureTier(state);
    const result = {
      state,
      tier,
      pressureLevel: state.pressureLevel,
      isTier1A: isTier1APressure(state),
      isTier1B: isTier1BPressure(state),
      isTier3: isTier3Pressure(state),
      pruned: Boolean(pruneRes && pruneRes.removedFiles.length > 0),
      tierApplied: pruneRes ? pruneRes.tierApplied : "none",
      removedFiles: pruneRes ? pruneRes.removedFiles : [],
      freedBytes: pruneRes ? pruneRes.freedBytes : 0,
      pruneRes,
    };

    if (typeof onPressure === "function" && tier !== "ok") {
      try {
        onPressure(result);
      } catch {}
    }

    return result;
  } catch {
    const fallbackState = {
      supported: false,
      canPersist: false,
      persisted: null,
      usage: null,
      quota: null,
      ratio: null,
      freeBytes: null,
      isSafari: false,
      isFirefox: false,
      isStandalone: false,
      pressureLevel: "normal",
    };
    return {
      state: fallbackState,
      tier: "ok",
      pressureLevel: "normal",
      isTier1A: false,
      isTier1B: false,
      isTier3: false,
      pruned: false,
      tierApplied: "none",
      removedFiles: [],
      freedBytes: 0,
      pruneRes: null,
    };
  }
}

export function resetIdleQuotaSweepState() {
  lastIdleQuotaSweepAtMs = 0;
  idleQuotaSweepInFlight = null;
}

/**
 * Schedule a debounced idle-time OPFS quota pressure check and cache sweep.
 * Returns { cancel, promise } where cancel() aborts a pending sweep and
 * promise resolves to the checkOpfsQuotaPressure result or null if skipped.
 */
export function scheduleIdleQuotaSweep({
  activeFileName = null,
  keepCurrent = true,
  autoPrune = true,
  delayMs = 250,
  idleTimeoutMs = 3000,
  minIntervalMs = 30_000,
  force = false,
  signal = null,
  onLog = null,
  onPressure = null,
  onComplete = null,
  nav = typeof navigator !== "undefined" ? navigator : null,
  win = typeof window !== "undefined" ? window : null,
} = {}) {
  if (signal?.aborted) {
    return { cancel() {}, promise: Promise.resolve(null) };
  }
  const nowMs = Date.now();
  if (!force && lastIdleQuotaSweepAtMs > 0 && nowMs - lastIdleQuotaSweepAtMs < minIntervalMs) {
    return { cancel() {}, promise: Promise.resolve(null) };
  }
  if (idleQuotaSweepInFlight && !force) {
    return { cancel() {}, promise: idleQuotaSweepInFlight };
  }

  let settled = false;
  let scheduledHandle = null;
  let scheduledIsIdle = false;
  let resolveOuter = null;

  const schedRoot = win || (typeof globalThis !== "undefined" ? globalThis : null);
  const reqIdle = typeof schedRoot?.requestIdleCallback === "function" ? schedRoot.requestIdleCallback.bind(schedRoot) : null;
  const cancelIdle = typeof schedRoot?.cancelIdleCallback === "function" ? schedRoot.cancelIdleCallback.bind(schedRoot) : null;

  const clearScheduled = () => {
    if (scheduledHandle === null) return;
    if (scheduledIsIdle && cancelIdle) {
      try {
        cancelIdle(scheduledHandle);
      } catch {}
    } else {
      clearTimeout(scheduledHandle);
    }
    scheduledHandle = null;
  };

  const onAbort = () => {
    cancel();
  };

  const cancel = () => {
    if (settled) return;
    settled = true;
    clearScheduled();
    signal?.removeEventListener?.("abort", onAbort);
    resolveOuter?.(null);
  };

  const promise = new Promise((resolve) => {
    resolveOuter = resolve;
    signal?.addEventListener?.("abort", onAbort, { once: true });

    const runSweep = () => {
      scheduledHandle = null;
      if (settled || signal?.aborted) {
        cancel();
        return;
      }
      signal?.removeEventListener?.("abort", onAbort);
      lastIdleQuotaSweepAtMs = Date.now();

      const activeRun = checkOpfsQuotaPressure({
        activeFileName,
        autoPrune,
        keepCurrent,
        onLog,
        onPressure,
        nav,
        win,
      })
        .then((res) => {
          if (typeof onComplete === "function") {
            try {
              onComplete(res);
            } catch {}
          }
          return res;
        })
        .finally(() => {
          if (idleQuotaSweepInFlight === activeRun) {
            idleQuotaSweepInFlight = null;
          }
        });

      idleQuotaSweepInFlight = activeRun;
      settled = true;
      resolve(activeRun);
    };

    if (reqIdle) {
      scheduledIsIdle = true;
      scheduledHandle = reqIdle(runSweep, { timeout: Math.max(0, Number(idleTimeoutMs) || 3000) });
    } else {
      scheduledIsIdle = false;
      scheduledHandle = setTimeout(runSweep, Math.max(0, Number(delayMs) || 0));
    }
  });

  return { cancel, promise };
}
