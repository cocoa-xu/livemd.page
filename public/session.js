// ============================================================================
// livemd.page, Local VM Session Store (Single-Slot IndexedDB Snapshot),
// Persistent Network MAC, SemVer Image Manifest Pinning, SHA-256 Verified
// Preboot Fetching & Off-Main-Thread Zstd Decompression
// ============================================================================

import { createSha256 } from "./opfs_snap_cache.js";

const DB_NAME = "livemd_page_vm_session_v1";
const STORE_NAME = "session";
const SLOT_KEY = "current";

const LS_MAC = "livemd_net_mac";
const LS_MAC_CUSTOM = "livemd_net_mac_custom";
const LS_PINNED_MANIFEST = "livemd_pinned_manifest_v1";
const LS_FRESH_BOOT = "livemd_fresh_boot_once";
const LS_UI_STATE = "livemd_ui_state_v1";
const PREBOOT_CACHE_NAME = "livemd_preboot_v1";

export const PREBOOT_DEFAULT_MAC = "02:4c:69:76:65:01";

export const SUPPORTED_PG_MAJORS = Object.freeze([17, 18, 19]);
export const DEFAULT_PG_MAJOR = 19;

export const PG_MAJOR_CONFIG = Object.freeze({
  17: Object.freeze({
    major: 17,
    imageKey: "postgres",
    device: "/dev/wde",
    mountDir: "/opt/postgres-17",
    dataDir: "/data/databases/postgres/17/main",
  }),
  18: Object.freeze({
    major: 18,
    imageKey: "postgres18",
    device: "/dev/wdf",
    mountDir: "/opt/postgres-18",
    dataDir: "/data/databases/postgres/18/main",
  }),
  19: Object.freeze({
    major: 19,
    imageKey: "postgres19",
    device: "/dev/wdg",
    mountDir: "/opt/postgres-19",
    dataDir: "/data/databases/postgres/19/main",
  }),
});

export function parsePgMajor(raw) {
  if (raw === null || raw === undefined || raw === "") return null;
  const n = typeof raw === "number" ? raw : Number(String(raw).trim());
  if (!Number.isInteger(n)) return null;
  return SUPPORTED_PG_MAJORS.includes(n) ? n : null;
}

export function normalizePgMajor(raw, fallback = DEFAULT_PG_MAJOR) {
  const parsed = parsePgMajor(raw);
  if (parsed !== null) return parsed;
  return parsePgMajor(fallback) ?? DEFAULT_PG_MAJOR;
}

/**
 * Resolve PostgreSQL lazy EROFS disk slots from a manifest in fixed deterministic
 * order [17, 18, 19] (/dev/wde, /dev/wdf, /dev/wdg), preserving strict slot-count
 * compatibility for preboot snapshots, resumed sessions, and cold boots.
 */
export function getManifestPostgresSlots(
  manifest,
  { restoreSnap = null, includePostgres = undefined, includePostgresMajors = undefined } = {}
) {
  const images = manifest?.images || {};
  const available = [];
  for (const major of SUPPORTED_PG_MAJORS) {
    const cfg = PG_MAJOR_CONFIG[major];
    const image = images[cfg.imageKey];
    if (!image || typeof image.url !== "string" || !image.url.trim()) {
      break;
    }
    available.push({ ...cfg, image });
  }
  if (available.length === 0) return [];
  if (includePostgres === false) return [];

  if (Array.isArray(includePostgresMajors)) {
    const wanted = new Set(includePostgresMajors.map((m) => parsePgMajor(m)).filter((m) => m !== null));
    const selected = [];
    for (const slot of available) {
      if (!wanted.has(slot.major)) break;
      selected.push(slot);
    }
    return selected;
  }

  if (includePostgres === true) {
    return available;
  }

  if (!restoreSnap) {
    return available;
  }

  const pb = manifest?.preboot;
  if (Array.isArray(pb?.postgresVersions)) {
    const wanted = new Set(pb.postgresVersions.map((m) => parsePgMajor(m)).filter((m) => m !== null));
    const selected = [];
    for (const slot of available) {
      if (!wanted.has(slot.major)) break;
      selected.push(slot);
    }
    return selected;
  }

  if (pb?.hasPostgresSlot === true) {
    return available[0]?.major === 17 ? [available[0]] : [];
  }

  return [];
}

export function getManifestDefaultPgMajor(manifest) {
  const slots = getManifestPostgresSlots(manifest, { restoreSnap: null });
  const declared =
    parsePgMajor(manifest?.defaultPgMajor) ?? parsePgMajor(manifest?.preboot?.defaultPgMajor);
  if (declared !== null && (slots.length === 0 || slots.some((s) => s.major === declared))) {
    return declared;
  }
  if (slots.length > 0) {
    return slots[slots.length - 1].major;
  }
  return DEFAULT_PG_MAJOR;
}

let zstdWorkerReqId = 1;

/**
 * Build fetch init options for cross-origin manifest, snapshot, and kernel
 * asset requests so main-thread and worker fetches share the same HTTP cache
 * partition and reject unexpected redirects.
 */
export function buildAssetFetchInit(extra = {}) {
  return {
    credentials: "same-origin",
    redirect: "error",
    ...extra,
  };
}

function normalizeSha256Hex(raw) {
  if (typeof raw !== "string") return "";
  const trimmed = raw.trim().toLowerCase();
  return /^[a-f0-9]{64}$/.test(trimmed) ? trimmed : "";
}

function createAbortError(message = "Snapshot operation aborted") {
  const err = new Error(message);
  err.name = "AbortError";
  return err;
}

/**
 * Compute lowercase 64-char SHA-256 hex digest using WebCrypto
 * `crypto.subtle.digest("SHA-256", bytes)` with pure-JS fallback when subtle
 * crypto is unavailable.
 */
export async function sha256Hex(bytes) {
  const view =
    bytes instanceof Uint8Array
      ? bytes
      : bytes instanceof ArrayBuffer
        ? new Uint8Array(bytes)
        : ArrayBuffer.isView(bytes)
          ? new Uint8Array(bytes.buffer, bytes.byteOffset, bytes.byteLength)
          : new Uint8Array(bytes || 0);

  if (typeof crypto !== "undefined" && crypto?.subtle && typeof crypto.subtle.digest === "function") {
    const digestBuf = await crypto.subtle.digest("SHA-256", view);
    const digestBytes = new Uint8Array(digestBuf);
    let hex = "";
    for (let i = 0; i < digestBytes.length; i++) {
      hex += digestBytes[i].toString(16).padStart(2, "0");
    }
    return hex;
  }

  return createSha256().update(view).digestHex();
}

/**
 * Resolve the virtual/raw `.kwsnap` URL for native HTTP Content-Encoding: zstd/br
 * downloads. Prefers `preboot.rawUrl` when present, otherwise derives `.kwsnap` /
 * `.kwsnap3` from a `.kwsnap.zst` / `.kwsnap3.zst` URL while enforcing same-origin
 * safety.
 */
export function resolveNativePrebootUrl(preboot, baseUrl = null) {
  if (!preboot || typeof preboot !== "object") return null;

  const fallbackOrigin =
    typeof globalThis.location?.href === "string" && globalThis.location.href.startsWith("http")
      ? globalThis.location.href
      : "https://livemd.page/";

  let effectiveBase = fallbackOrigin;
  let expectedOrigin = null;
  if (typeof baseUrl === "string" && baseUrl.trim()) {
    try {
      const b = new URL(baseUrl.trim(), fallbackOrigin);
      effectiveBase = b.href;
      expectedOrigin = b.origin;
    } catch {
      return null;
    }
  } else if (typeof preboot.url === "string" && /^https?:\/\//i.test(preboot.url.trim())) {
    try {
      const u = new URL(preboot.url.trim());
      effectiveBase = u.href;
      expectedOrigin = u.origin;
    } catch {
      return null;
    }
  } else if (typeof globalThis.location?.origin === "string" && globalThis.location.origin !== "null") {
    expectedOrigin = globalThis.location.origin;
  }

  let candidate = null;
  let wasRelative = false;

  if (typeof preboot.rawUrl === "string" && preboot.rawUrl.trim()) {
    candidate = preboot.rawUrl.trim();
    wasRelative = candidate.startsWith("/") && !candidate.startsWith("//");
  } else if (typeof preboot.url === "string" && preboot.url.trim()) {
    const rawUrlStr = preboot.url.trim();
    wasRelative = rawUrlStr.startsWith("/") && !rawUrlStr.startsWith("//");
    try {
      const parsed = new URL(rawUrlStr, effectiveBase);
      if (
        !parsed.pathname.endsWith(".kwsnap.zst") &&
        !parsed.pathname.endsWith(".kwsnap3.zst")
      ) {
        return null;
      }
      parsed.pathname = parsed.pathname.slice(0, -".zst".length);
      candidate = wasRelative ? parsed.pathname + parsed.search : parsed.href;
    } catch {
      return null;
    }
  }

  if (!candidate) return null;

  try {
    const resolved = new URL(candidate, effectiveBase);
    if (resolved.protocol !== "https:" && resolved.protocol !== "http:") {
      return null;
    }
    const locOrigin =
      typeof globalThis.location?.origin === "string" && globalThis.location.origin !== "null"
        ? globalThis.location.origin
        : null;
    if (expectedOrigin && resolved.origin !== expectedOrigin && resolved.origin !== locOrigin) {
      return null;
    }
    if (wasRelative || (locOrigin && resolved.origin === locOrigin && !baseUrl && !/^https?:\/\//i.test(preboot.url || ""))) {
      return resolved.pathname + resolved.search;
    }
    return resolved.href;
  } catch {
    return null;
  }
}

/**
 * Decompress a zstd-compressed snapshot off the main thread via `/zstd_worker.js`
 * with zero-copy ArrayBuffer transfer and automatic main-thread `/vendor/fzstd.mjs`
 * fallback if Worker creation/handshake/execution fails.
 *
 * Enforces optional `expectedCompressedSha256` and `expectedRawSha256` integrity
 * checks on BOTH worker and fallback paths.
 */
export async function decompressZstdOffMainThread(
  zstBytes,
  {
    expectedCompressedSha256 = null,
    expectedRawSha256 = null,
    signal = null,
    workerUrl = "/zstd_worker.js",
  } = {}
) {
  if (signal?.aborted) {
    throw createAbortError("Snapshot decompression aborted");
  }
  const inputBytes =
    zstBytes instanceof Uint8Array
      ? zstBytes
      : zstBytes instanceof ArrayBuffer
        ? new Uint8Array(zstBytes)
        : ArrayBuffer.isView(zstBytes)
          ? new Uint8Array(zstBytes.buffer, zstBytes.byteOffset, zstBytes.byteLength)
          : null;
  if (!inputBytes || inputBytes.byteLength === 0) {
    throw new Error("Empty zstd snapshot buffer");
  }

  const normExpCompressed = expectedCompressedSha256 ? normalizeSha256Hex(expectedCompressedSha256) : null;
  if (expectedCompressedSha256 && !normExpCompressed) {
    throw new Error("Invalid expectedCompressedSha256 format");
  }
  const normExpRaw = expectedRawSha256 ? normalizeSha256Hex(expectedRawSha256) : null;
  if (expectedRawSha256 && !normExpRaw) {
    throw new Error("Invalid expectedRawSha256 format");
  }

  let fallbackBytes = inputBytes;

  if (typeof Worker === "function") {
    let worker = null;
    let activeTimer = null;
    let activeReject = null;
    const onAbort = () => {
      if (activeTimer !== null) {
        clearTimeout(activeTimer);
        activeTimer = null;
      }
      if (worker) {
        try { worker.terminate(); } catch {}
        worker = null;
      }
      const rej = activeReject;
      activeReject = null;
      if (rej) rej(createAbortError("Snapshot decompression aborted"));
    };

    try {
      if (signal?.aborted) {
        throw createAbortError("Snapshot decompression aborted");
      }
      worker = new Worker(workerUrl, { type: "module" });
      if (signal) {
        if (signal.aborted) {
          onAbort();
          throw createAbortError("Snapshot decompression aborted");
        }
        signal.addEventListener("abort", onAbort, { once: true });
      }

      // Phase 1: Wait for worker "ready" handshake BEFORE transferring buffer
      await new Promise((resolve, reject) => {
        if (signal?.aborted) {
          reject(createAbortError("Snapshot decompression aborted"));
          return;
        }
        activeReject = reject;
        const finish = (fn, val) => {
          if (activeTimer !== null) {
            clearTimeout(activeTimer);
            activeTimer = null;
          }
          activeReject = null;
          fn(val);
        };
        activeTimer = setTimeout(() => {
          finish(reject, new Error("Zstd worker ready handshake timed out"));
        }, 5000);
        worker.onmessage = (ev) => {
          if (ev.data?.type === "ready") {
            finish(resolve);
          }
        };
        worker.onerror = (ev) => {
          finish(reject, new Error(ev?.message || "Zstd worker failed to load"));
        };
        worker.onmessageerror = () => {
          finish(reject, new Error("Zstd worker message deserialization error"));
        };
      });

      if (signal?.aborted) {
        throw createAbortError("Snapshot decompression aborted");
      }

      // Phase 2: Transfer owned buffer for off-main-thread decompression + SHA-256
      const id = zstdWorkerReqId++;
      const owned =
        fallbackBytes.byteOffset === 0 && fallbackBytes.byteLength === fallbackBytes.buffer.byteLength
          ? fallbackBytes
          : fallbackBytes.slice();
      const transferBuf = owned.buffer;
      const ownedLen = owned.byteLength;

      const workerRes = await new Promise((resolve, reject) => {
        if (signal?.aborted) {
          reject(createAbortError("Snapshot decompression aborted"));
          return;
        }
        activeReject = reject;
        const finish = (fn, val) => {
          if (activeTimer !== null) {
            clearTimeout(activeTimer);
            activeTimer = null;
          }
          activeReject = null;
          fn(val);
        };
        activeTimer = setTimeout(() => {
          finish(reject, new Error("Zstd worker decompression timed out (30s)"));
        }, 30000);
        worker.onmessage = (ev) => {
          const m = ev.data;
          if (!m || m.id !== id) return;
          if (m.ok && m.buffer) {
            const rawSha256 =
              typeof m.rawSha256 === "string"
                ? m.rawSha256
                : typeof m.sha256 === "string"
                  ? m.sha256
                  : null;
            const compressedSha256 =
              typeof m.compressedSha256 === "string" ? m.compressedSha256 : null;
            finish(resolve, {
              bytes: new Uint8Array(m.buffer),
              sha256: rawSha256,
              rawSha256,
              compressedSha256,
            });
          } else {
            if (m.buffer instanceof ArrayBuffer && m.buffer.byteLength > 0) {
              fallbackBytes = new Uint8Array(
                m.buffer,
                m.byteOffset || 0,
                m.byteLength ?? m.buffer.byteLength
              );
            }
            const err = new Error(m.error || "Zstd worker decompression failed");
            if (m.integrityError) err.integrityError = true;
            finish(reject, err);
          }
        };
        worker.onerror = (ev) => {
          finish(reject, new Error(ev?.message || "Zstd worker runtime error"));
        };
        worker.onmessageerror = () => {
          finish(reject, new Error("Zstd worker response deserialization error"));
        };
        worker.postMessage(
          {
            id,
            buffer: transferBuf,
            byteOffset: 0,
            byteLength: ownedLen,
            expectedCompressedSha256: normExpCompressed,
          },
          [transferBuf]
        );
      });

      if (normExpCompressed) {
        if (!workerRes.compressedSha256) {
          const err = new Error("Worker did not compute compressed snapshot SHA-256");
          err.integrityError = true;
          throw err;
        }
        if (workerRes.compressedSha256.toLowerCase() !== normExpCompressed) {
          const err = new Error(
            `Compressed snapshot SHA-256 mismatch (got ${workerRes.compressedSha256.slice(0, 12)}..., expected ${normExpCompressed.slice(0, 12)}...)`
          );
          err.integrityError = true;
          throw err;
        }
      }

      let rawSha256 = workerRes.rawSha256;
      if (normExpRaw) {
        if (!rawSha256) {
          rawSha256 = await sha256Hex(workerRes.bytes);
        }
        if (rawSha256.toLowerCase() !== normExpRaw) {
          const err = new Error(
            `Decompressed snapshot SHA-256 mismatch (got ${rawSha256.slice(0, 12)}..., expected ${normExpRaw.slice(0, 12)}...)`
          );
          err.integrityError = true;
          throw err;
        }
      }

      return {
        bytes: workerRes.bytes,
        sha256: rawSha256,
        rawSha256,
        compressedSha256: workerRes.compressedSha256,
      };
    } catch (workerErr) {
      if (workerErr?.name === "AbortError" || signal?.aborted) {
        throw workerErr?.name === "AbortError" ? workerErr : createAbortError("Snapshot decompression aborted");
      }
      if (workerErr?.integrityError) {
        throw workerErr;
      }
      if (!fallbackBytes || fallbackBytes.byteLength === 0) {
        throw workerErr;
      }
    } finally {
      if (activeTimer !== null) {
        clearTimeout(activeTimer);
        activeTimer = null;
      }
      activeReject = null;
      signal?.removeEventListener("abort", onAbort);
      if (worker) {
        try { worker.terminate(); } catch {}
        worker = null;
      }
    }
  }

  if (signal?.aborted) {
    throw createAbortError("Snapshot decompression aborted");
  }
  if (!fallbackBytes || fallbackBytes.byteLength === 0) {
    throw new Error("Zstd snapshot buffer is empty or detached");
  }

  const compressedSha256 = await sha256Hex(fallbackBytes);
  if (signal?.aborted) {
    throw createAbortError("Snapshot decompression aborted");
  }
  if (normExpCompressed && compressedSha256 !== normExpCompressed) {
    throw new Error(
      `Compressed snapshot SHA-256 mismatch (got ${compressedSha256.slice(0, 12)}..., expected ${normExpCompressed.slice(0, 12)}...)`
    );
  }

  const { decompress } = await import("./vendor/fzstd.mjs");
  if (signal?.aborted) {
    throw createAbortError("Snapshot decompression aborted");
  }
  const outBytes = decompress(fallbackBytes);
  const rawSha256 = await sha256Hex(outBytes);
  if (signal?.aborted) {
    throw createAbortError("Snapshot decompression aborted");
  }
  if (normExpRaw && rawSha256 !== normExpRaw) {
    throw new Error(
      `Decompressed snapshot SHA-256 mismatch (got ${rawSha256.slice(0, 12)}..., expected ${normExpRaw.slice(0, 12)}...)`
    );
  }

  return { bytes: outBytes, sha256: rawSha256, rawSha256, compressedSha256 };
}

function openSessionDb() {
  return new Promise((resolve, reject) => {
    if (typeof indexedDB === "undefined") {
      reject(new Error("IndexedDB unavailable"));
      return;
    }
    const req = indexedDB.open(DB_NAME, 1);
    req.onupgradeneeded = () => {
      const db = req.result;
      if (!db.objectStoreNames.contains(STORE_NAME)) {
        db.createObjectStore(STORE_NAME);
      }
    };
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error || new Error("Failed to open session DB"));
  });
}

function idbReq(req) {
  return new Promise((resolve, reject) => {
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error || new Error("IndexedDB operation failed"));
  });
}

export async function saveVmSession(meta, snapshotBytes, signal) {
  if (signal?.aborted) throw new Error("Snapshot commit aborted");
  const db = await openSessionDb();
  try {
    const tx = db.transaction(STORE_NAME, "readwrite");
    const store = tx.objectStore(STORE_NAME);
    const bytes = snapshotBytes instanceof Uint8Array ? snapshotBytes : new Uint8Array(snapshotBytes);
    const record = {
      meta: { ...meta, savedAt: Date.now(), bytes: bytes.byteLength },
      bytes,
    };
    await idbReq(store.put(record, SLOT_KEY));
    await new Promise((resolve, reject) => {
      tx.oncomplete = resolve;
      tx.onerror = () => reject(tx.error || new Error("Session write failed"));
      tx.onabort = () => reject(tx.error || new Error("Session write aborted"));
    });
    return record.meta;
  } finally {
    db.close();
  }
}

export async function loadVmSession() {
  try {
    const db = await openSessionDb();
    try {
      const tx = db.transaction(STORE_NAME, "readonly");
      const rec = await idbReq(tx.objectStore(STORE_NAME).get(SLOT_KEY));
      return rec && rec.meta && rec.bytes ? rec : null;
    } finally {
      db.close();
    }
  } catch {
    return null;
  }
}

export async function clearVmSession() {
  try {
    const db = await openSessionDb();
    try {
      const tx = db.transaction(STORE_NAME, "readwrite");
      await idbReq(tx.objectStore(STORE_NAME).delete(SLOT_KEY));
      await new Promise((resolve) => {
        tx.oncomplete = resolve;
        tx.onerror = resolve;
        tx.onabort = resolve;
      });
    } finally {
      db.close();
    }
  } catch {}
}

export function generateLocalMac() {
  const b = new Uint8Array(6);
  crypto.getRandomValues(b);
  b[0] = (b[0] | 0x02) & 0xfe;
  return Array.from(b, (x) => x.toString(16).padStart(2, "0")).join(":");
}

export function getOrCreateNetMac() {
  const custom = localStorage.getItem(LS_MAC_CUSTOM) === "1";
  const saved = localStorage.getItem(LS_MAC);
  if (custom && saved && /^([0-9a-f]{2}:){5}[0-9a-f]{2}$/i.test(saved)) {
    return saved.toLowerCase();
  }
  localStorage.setItem(LS_MAC, PREBOOT_DEFAULT_MAC);
  return PREBOOT_DEFAULT_MAC;
}

export function randomizeNetMac() {
  const mac = generateLocalMac();
  localStorage.setItem(LS_MAC, mac);
  localStorage.setItem(LS_MAC_CUSTOM, "1");
  return mac;
}

export function resetNetMacToDefault() {
  localStorage.setItem(LS_MAC, PREBOOT_DEFAULT_MAC);
  localStorage.removeItem(LS_MAC_CUSTOM);
  return PREBOOT_DEFAULT_MAC;
}

export async function fetchPrebootSnapshotBytes(preboot, onProgress = null) {
  if (!preboot?.url) throw new Error("Missing preboot URL");
  const expectedSha = normalizeSha256Hex(preboot?.sha256);
  if (!expectedSha) {
    throw new Error("Missing or invalid preboot snapshot SHA-256");
  }
  const url = preboot.url;
  const expectedBytes =
    typeof preboot.bytes === "number" && preboot.bytes > 0 ? preboot.bytes : null;
  let evictedStaleHit = false;

  if (typeof caches !== "undefined") {
    try {
      const cache = await caches.open(PREBOOT_CACHE_NAME);
      const hit = await cache.match(url);
      if (hit && hit.ok) {
        const bytes = new Uint8Array(await hit.arrayBuffer());
        const sizeOk = expectedBytes === null || bytes.byteLength === expectedBytes;
        const actualSha = sizeOk ? await sha256Hex(bytes) : "";
        if (sizeOk && actualSha === expectedSha) {
          onProgress?.({
            cached: true,
            loaded: bytes.byteLength,
            total: expectedBytes || bytes.byteLength,
          });
          return { bytes, cached: true, sha256: actualSha };
        }
        await cache.delete(url).catch(() => {});
        evictedStaleHit = true;
      }
    } catch {}
  }

  const res = await fetch(
    url,
    buildAssetFetchInit({
      mode: "cors",
      cache: evictedStaleHit ? "no-store" : "force-cache",
    })
  );
  if (!res.ok) throw new Error(`Preboot snapshot HTTP ${res.status}`);

  const total = Number(res.headers.get("content-length")) || expectedBytes || 0;
  let bytes;
  if (res.body && typeof res.body.getReader === "function") {
    const reader = res.body.getReader();
    const chunks = [];
    let loaded = 0;
    while (true) {
      const { value, done } = await reader.read();
      if (done) break;
      if (value && value.byteLength) {
        chunks.push(value);
        loaded += value.byteLength;
        onProgress?.({ cached: false, loaded, total });
      }
    }
    bytes = new Uint8Array(loaded);
    let off = 0;
    for (const c of chunks) {
      bytes.set(c, off);
      off += c.byteLength;
    }
  } else {
    bytes = new Uint8Array(await res.arrayBuffer());
    onProgress?.({ cached: false, loaded: bytes.byteLength, total: bytes.byteLength });
  }

  if (expectedBytes !== null && bytes.byteLength !== expectedBytes) {
    await evictPrebootCache(url);
    throw new Error(
      `Preboot snapshot byte length mismatch (got ${bytes.byteLength}, expected ${expectedBytes})`
    );
  }

  const actualSha = await sha256Hex(bytes);
  if (actualSha !== expectedSha) {
    await evictPrebootCache(url);
    throw new Error(
      `Preboot snapshot SHA-256 mismatch (got ${actualSha.slice(0, 12)}..., expected ${expectedSha.slice(0, 12)}...)`
    );
  }

  if (typeof caches !== "undefined") {
    try {
      const cache = await caches.open(PREBOOT_CACHE_NAME);
      const keys = await cache.keys();
      for (const k of keys) {
        if (k.url !== url) await cache.delete(k).catch(() => {});
      }
      await cache.put(
        url,
        new Response(bytes, {
          status: 200,
          headers: {
            "Content-Type": "application/octet-stream",
            "Cache-Control": "public, max-age=31536000, immutable",
          },
        })
      );
    } catch {}
  }

  return { bytes, cached: false, sha256: actualSha };
}

export async function evictPrebootCache(url = null) {
  if (typeof caches === "undefined") return;
  try {
    const cache = await caches.open(PREBOOT_CACHE_NAME);
    if (url) {
      await cache.delete(url);
    } else {
      for (const k of await cache.keys()) await cache.delete(k);
    }
  } catch {}
}

export function saveUiState(state) {
  try {
    localStorage.setItem(LS_UI_STATE, JSON.stringify({ ...state, updatedAt: Date.now() }));
  } catch {}
}

export function loadUiState() {
  try {
    const raw = localStorage.getItem(LS_UI_STATE);
    return raw ? JSON.parse(raw) : null;
  } catch {
    return null;
  }
}

export function setFreshBootOnce() {
  try {
    sessionStorage.setItem(LS_FRESH_BOOT, "1");
  } catch {}
}

export function consumeFreshBootOnce() {
  try {
    const v = sessionStorage.getItem(LS_FRESH_BOOT);
    if (v) {
      sessionStorage.removeItem(LS_FRESH_BOOT);
      return true;
    }
  } catch {}
  return false;
}

function isLoopbackOriginHost(hostname) {
  const h = String(hostname || "").toLowerCase();
  return h === "localhost" || h === "127.0.0.1" || h === "::1" || h === "[::1]";
}

/**
 * Validate that every non-empty URL in a manifest uses https: (or http: only
 * for loopback origins explicitly present in allowedOrigins) and has an origin
 * present in allowedOrigins.
 */
export function validateManifestOrigins(manifest, allowedOrigins) {
  if (!manifest || typeof manifest !== "object") {
    return { ok: false, error: "Invalid manifest object" };
  }
  const rawAllowed = Array.isArray(allowedOrigins)
    ? allowedOrigins
    : allowedOrigins instanceof Set
      ? Array.from(allowedOrigins)
      : typeof allowedOrigins === "string"
        ? [allowedOrigins]
        : [];
  const allowedSet = new Set();
  for (const item of rawAllowed) {
    if (typeof item !== "string" || !item.trim()) continue;
    try {
      const parsedOrigin = new URL(item.trim());
      if (parsedOrigin.protocol === "https:") {
        allowedSet.add(parsedOrigin.origin);
      } else if (parsedOrigin.protocol === "http:" && isLoopbackOriginHost(parsedOrigin.hostname)) {
        allowedSet.add(parsedOrigin.origin);
      }
    } catch {}
  }
  if (allowedSet.size === 0) {
    return { ok: false, error: "No valid allowed manifest origins configured" };
  }

  const urlsToCheck = [
    ["images.debian.url", manifest.images?.debian?.url],
    ["images.runtime.url", manifest.images?.runtime?.url],
    ["images.postgres.url", manifest.images?.postgres?.url],
    ["images.postgres18.url", manifest.images?.postgres18?.url],
    ["images.postgres19.url", manifest.images?.postgres19?.url],
    ["kernels.smp.url", manifest.kernels?.smp?.url],
    ["kernels.smp.brUrl", manifest.kernels?.smp?.brUrl],
    ["kernels.smp.gzUrl", manifest.kernels?.smp?.gzUrl],
    ["kernels.up.url", manifest.kernels?.up?.url],
    ["kernels.up.brUrl", manifest.kernels?.up?.brUrl],
    ["kernels.up.gzUrl", manifest.kernels?.up?.gzUrl],
    ["preboot.url", manifest.preboot?.url],
    ["preboot.rawUrl", manifest.preboot?.rawUrl],
    ["preboot.brUrl", manifest.preboot?.brUrl],
  ];

  const locOrigin =
    typeof globalThis.location?.origin === "string" && globalThis.location.origin !== "null"
      ? globalThis.location.origin
      : null;

  for (const [field, raw] of urlsToCheck) {
    if (raw === undefined || raw === null || raw === "") continue;
    if (typeof raw !== "string") {
      return { ok: false, error: `Manifest field ${field} must be a URL string` };
    }
    const trimmed = raw.trim();
    if (!trimmed) continue;
    let parsed;
    try {
      if (trimmed.startsWith("/") && !trimmed.startsWith("//") && locOrigin) {
        parsed = new URL(trimmed, locOrigin);
      } else {
        parsed = new URL(trimmed);
      }
    } catch {
      return { ok: false, error: `Manifest field ${field} is not a valid URL` };
    }
    if (parsed.username || parsed.password) {
      return { ok: false, error: `Manifest field ${field} must not contain credentials` };
    }
    const protocolOk =
      parsed.protocol === "https:" ||
      (parsed.protocol === "http:" && isLoopbackOriginHost(parsed.hostname));
    if (!protocolOk) {
      return { ok: false, error: `Manifest field ${field} uses disallowed scheme (${parsed.protocol})` };
    }
    if (!allowedSet.has(parsed.origin)) {
      return {
        ok: false,
        error: `Manifest field ${field} origin ${parsed.origin} is not allowed`,
      };
    }
  }

  return { ok: true };
}

export function getPinnedManifest({ allowedOrigins = null } = {}) {
  try {
    const raw = localStorage.getItem(LS_PINNED_MANIFEST);
    if (!raw) return null;
    const parsed = JSON.parse(raw);
    if (!parsed || typeof parsed !== "object") {
      localStorage.removeItem(LS_PINNED_MANIFEST);
      return null;
    }
    if (allowedOrigins) {
      const check = validateManifestOrigins(parsed, allowedOrigins);
      if (!check.ok) {
        localStorage.removeItem(LS_PINNED_MANIFEST);
        return null;
      }
    }
    return parsed;
  } catch {
    try { localStorage.removeItem(LS_PINNED_MANIFEST); } catch {}
    return null;
  }
}

export function setPinnedManifest(manifest) {
  try {
    if (manifest) {
      localStorage.setItem(LS_PINNED_MANIFEST, JSON.stringify(manifest));
    } else {
      localStorage.removeItem(LS_PINNED_MANIFEST);
    }
  } catch {}
}

export function buildFallbackManifest(cfg) {
  return {
    version: cfg.imageVersion || "0.1.0",
    fallback: true,
    images: {
      debian: { version: "13", url: cfg.distros.debian, sha256: "" },
      runtime: { version: cfg.imageVersion || "0.1.0", url: cfg.distros.runtime, sha256: "" },
    },
  };
}

export async function fetchImageManifest(
  manifestUrl,
  timeoutMs = 4500,
  { allowedOrigins = null, cache = null } = {}
) {
  if (!manifestUrl) return null;
  if (allowedOrigins) {
    const urlCheck = validateManifestOrigins(
      { images: { debian: { url: manifestUrl } } },
      allowedOrigins
    );
    if (!urlCheck.ok) return null;
  }
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), timeoutMs);
  try {
    const fetchOpts = buildAssetFetchInit({
      signal: ctrl.signal,
      ...(typeof cache === "string" && cache ? { cache } : {}),
    });
    const res = await fetch(manifestUrl, fetchOpts);
    if (!res.ok) return null;
    const data = await res.json();
    if (!data?.version || !data?.images?.debian?.url || !data?.images?.runtime?.url) {
      return null;
    }
    if (allowedOrigins) {
      const check = validateManifestOrigins(data, allowedOrigins);
      if (!check.ok) return null;
    }
    return data;
  } catch {
    return null;
  } finally {
    clearTimeout(timer);
  }
}

export async function fetchAppVersion(timeoutMs = 3500) {
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), timeoutMs);
  try {
    const res = await fetch(
      "/version.json",
      buildAssetFetchInit({
        cache: "no-store",
        signal: ctrl.signal,
      })
    );
    if (!res.ok) return null;
    return await res.json();
  } catch {
    return null;
  } finally {
    clearTimeout(timer);
  }
}

export function formatRelativeAge(ts) {
  if (!ts) return "";
  const sec = Math.max(0, Math.floor((Date.now() - ts) / 1000));
  if (sec < 60) return "just now";
  const min = Math.floor(sec / 60);
  if (min < 60) return `${min}m ago`;
  const hr = Math.floor(min / 60);
  if (hr < 24) return `${hr}h ago`;
  return `${Math.floor(hr / 24)}d ago`;
}
