// ============================================================================
// livemd.page, Local VM Session Store (Single-Slot IndexedDB Snapshot),
// Persistent Network MAC, SemVer Image Manifest Pinning & Update Checks
// ============================================================================

const DB_NAME = "livemd_page_vm_session_v1";
const STORE_NAME = "session";
const SLOT_KEY = "current";

const LS_MAC = "livemd_net_mac";
const LS_PINNED_MANIFEST = "livemd_pinned_manifest_v1";
const LS_FRESH_BOOT = "livemd_fresh_boot_once";
const LS_UI_STATE = "livemd_ui_state_v1";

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
  const saved = localStorage.getItem(LS_MAC);
  if (saved && /^([0-9a-f]{2}:){5}[0-9a-f]{2}$/i.test(saved)) {
    return saved.toLowerCase();
  }
  const mac = generateLocalMac();
  localStorage.setItem(LS_MAC, mac);
  return mac;
}

export function randomizeNetMac() {
  const mac = generateLocalMac();
  localStorage.setItem(LS_MAC, mac);
  return mac;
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

export function getPinnedManifest() {
  try {
    const raw = localStorage.getItem(LS_PINNED_MANIFEST);
    return raw ? JSON.parse(raw) : null;
  } catch {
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

export async function fetchImageManifest(manifestUrl, timeoutMs = 4500) {
  if (!manifestUrl) return null;
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), timeoutMs);
  try {
    const res = await fetch(manifestUrl, { cache: "no-cache", signal: ctrl.signal });
    if (!res.ok) return null;
    const data = await res.json();
    if (!data?.version || !data?.images?.debian?.url || !data?.images?.runtime?.url) {
      return null;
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
    const res = await fetch("/version.json", { cache: "no-store", signal: ctrl.signal });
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
