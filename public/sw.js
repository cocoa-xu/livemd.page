// ============================================================================
// livemd.page Multi-Tab & P2P WebRTC Shared Service Worker
//
// Routing guarantees (Chrome, Safari/WebKit, Firefox)
//   - Local Single-VM Multi-Tab
//       ONE elected Host Tab registers via `livebook-bridge-register`.
//       All normal /livebook/* traffic routes zero-hop to that Host Tab.
//   - Remote P2P Guest Tabs (`?join=<room>#key=<secret>` or `/s/<room>#key=<secret>`)
//       Each Guest Tab gets a unique `p2pSid` and loads its iframe with
//       `?__p2p=<p2pSid>`. sw.js identifies P2P requests via
//         1. URL `?__p2p=<sid>` (stripped before forwarding to Livebook)
//         2. `p2pFrameToSid` (by `event.clientId` / `event.resultingClientId`)
//         3. `Referer` URL `?__p2p=<sid>` (Safari-safe fallback on subresources)
//       sw.js preserves `__p2p=<sid>` across 302 Location redirects and passes
//       `data-p2p-sid="<sid>"` into ws_shim.js so WebSockets never leak to a
//       local VM tab and never fail with "runtime is not running yet" on Safari.
// ============================================================================

const BASE_PATH = "/livebook";
const SHIM_PATH = `${BASE_PATH}/__bridge__/ws_shim.js`;
const P2P_PARAM = "__p2p";
const HOST_NAV_NONCE_PARAM = "__lm_nav";
const HOST_NAV_NONCE_TTL_MS = 30_000;
const HOST_NAV_NONCE_MAX = 64;
const SAFE_NAV_NONCE_RE = /^[a-f0-9]{32}$/;
const MAX_PROXY_REQUEST_BODY_BYTES = 16 * 1024 * 1024;
const MAX_GUNZIP_OUTPUT_BYTES = 64 * 1024 * 1024;
const HANDOFF_REQUESTER_TTL_MS = 60_000;
const HANDOFF_REQUESTER_MAX = 32;

const P2P_ALLOWED_HOSTS = new Set(["live.livemd.page", "live-staging.livemd.page"]);
const IPV4_OCTET_RE = "(?:25[0-5]|2[0-4]\\d|1\\d\\d|[1-9]?\\d)";
const PRIVATE_LAN_HOST_RE = new RegExp(
  `^(?:10\\.${IPV4_OCTET_RE}\\.${IPV4_OCTET_RE}\\.${IPV4_OCTET_RE}|192\\.168\\.${IPV4_OCTET_RE}\\.${IPV4_OCTET_RE}|172\\.(?:1[6-9]|2\\d|3[01])\\.${IPV4_OCTET_RE}\\.${IPV4_OCTET_RE})$`
);

const WS_PROTO_RE = /^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$/;
const SAFE_TOKEN_RE = /^[A-Za-z0-9_-]{8,128}$/;
const SAFE_P2P_SID_RE = /^[A-Za-z0-9_-]{4,128}$/;
const LOCALHOST_VM_ORIGIN_RE = /^https?:\/\/(?:127\.0\.0\.1|localhost):(?:8080|8081)(?=$|[/?#])/i;
const TOP_SHELL_EXACT_PATHS = new Set(["/", "/index.html", "/share", "/share.html"]);
const HOST_SHELL_EXACT_PATHS = new Set(["/", "/index.html"]);
const SHARE_ROOM_PATH_RE = /^\/s\/[A-Za-z0-9_-]{12,64}\/?$/;
const OPFS_HANDOFF_RELAY_TYPES = new Set([
  "livemd-opfs-handoff-ack",
  "livemd-opfs-handoff-busy",
  "livemd-opfs-handoff-ready",
]);
const SANDBOX_SAFE_SUBRESOURCE_MIMES = new Set([
  "application/javascript",
  "text/javascript",
  "text/css",
  "application/json",
  "application/wasm",
  "image/png",
  "image/jpeg",
  "image/gif",
  "image/webp",
  "image/avif",
  "font/woff2",
  "font/woff",
  "font/ttf",
  "application/octet-stream",
]);
const SANDBOX_DOC_DESTINATIONS = new Set(["document", "iframe", "frame", "object", "embed"]);
const REDIRECT_FOLLOW_STATUSES = new Set([301, 302, 303, 307, 308]);

const SHIM_SOURCE_URL = "/bridge/ws_shim.js";
let hostClientId = null;
let hostWsToken = "";
let bridgeTransport = "websocket"; // "websocket" | "longpoll"
let opfsOwnerClientId = null;
let lastPruneAt = 0;
let cachedShimBytes = null;
let cachedShimPromise = null;

// Per-session P2P guest routing tables and host-owned iframe tracking
const p2pSidToTab = new Map(); // p2pSid -> { clientId, transport, wsToken }
const p2pTabToSid = new Map(); // guestTabClientId -> p2pSid
const p2pFrameToSid = new Map(); // childIframeClientId -> p2pSid
const p2pSessionToSid = new Map(); // Livebook sessionId -> p2pSid (for sandboxed Kino v6.html imports)
const hostOwnedFrames = new Set(); // child iframe clientIds embedded directly by hostClientId
const pendingHostNavNonces = new Map(); // nonce -> expiresAt (single-use, minted only by eligible Host/Peer shells)
const pendingHandoffRequesters = new Map(); // requesterId -> { clientId, ts, replyPort, fwdPort, timer }

function isValidWsPath(p) {
  return typeof p === "string" && /^\/[\x21-\x7e]*$/.test(p);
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

function isLocalDevHost(host) {
  const h = String(host || "").toLowerCase();
  if (!h) return false;
  return (
    h === "localhost" ||
    h === "127.0.0.1" ||
    h === "::1" ||
    h === "[::1]" ||
    (h.endsWith(".local") && h.length > 6) ||
    PRIVATE_LAN_HOST_RE.test(h)
  );
}

function isP2pGuestOriginAllowed() {
  const host = String(self.location?.hostname || "").toLowerCase();
  if (!host) return false;
  return P2P_ALLOWED_HOSTS.has(host) || isLocalDevHost(host);
}

function isSameOriginWindowClient(client) {
  if (!client || client.type !== "window") return false;
  if (typeof client.url !== "string" || !client.url) return false;
  try {
    const parsed = new URL(client.url);
    return parsed.origin === self.location.origin;
  } catch {
    return false;
  }
}

function validateWsProtocols(protocols) {
  if (protocols == null) return [];
  if (!Array.isArray(protocols)) return null;
  const out = [];
  for (const p of protocols) {
    if (typeof p !== "string" || !WS_PROTO_RE.test(p)) return null;
    out.push(p);
  }
  return out;
}

function rejectWsPort(port, code, reason) {
  try {
    port.postMessage({ type: "error", message: reason });
    port.postMessage({ type: "close", code, reason, wasClean: false });
    port.close();
  } catch {}
}

function replyForbiddenPort(event, extra = null) {
  const replyPort = event && event.ports && event.ports[0];
  if (!replyPort) return;
  try {
    replyPort.postMessage(
      extra ? { ...extra, ok: false, error: "Forbidden caller" } : { ok: false, error: "Forbidden caller" }
    );
    replyPort.close();
  } catch {}
}

function normalizePathSegments(rawPathname) {
  const collapsed = String(rawPathname || "")
    .replace(/\\/g, "/")
    .replace(/\/+/g, "/")
    .toLowerCase();
  const rawSegs = collapsed.split("/");
  const resolved = [];
  for (const rawSeg of rawSegs) {
    if (!rawSeg) continue;
    const seg = rawSeg.split(";")[0];
    if (!seg || seg === ".") continue;
    if (seg === "..") {
      if (resolved.length > 0) resolved.pop();
      continue;
    }
    resolved.push(seg);
  }
  return resolved.length > 0 ? `/${resolved.join("/")}` : "/";
}

function hasDotDotSegment(rawPathname) {
  const collapsed = String(rawPathname || "").replace(/\\/g, "/");
  for (const rawSeg of collapsed.split("/")) {
    if (!rawSeg) continue;
    const seg = rawSeg.split(";")[0];
    if (seg === "..") return true;
  }
  return false;
}

function matchesStaticShellNormalized(rawPathname) {
  const pathname = normalizePathSegments(rawPathname);
  return (
    pathname === "/" ||
    pathname === "/index.html" ||
    pathname === "/app.js" ||
    pathname === "/app.css" ||
    pathname === "/ai_assistant.js" ||
    pathname === "/browser_fs.js" ||
    pathname === "/config.js" ||
    pathname === "/export_import.js" ||
    pathname === "/opfs_snap_cache.js" ||
    pathname === "/pkg_proxy.js" ||
    pathname === "/qr_svg.js" ||
    pathname === "/runtime_config.js" ||
    pathname === "/session.js" ||
    pathname === "/sw.js" ||
    pathname === "/ui_dropdown.js" ||
    pathname === "/zstd_worker.js" ||
    pathname === "/version.json" ||
    pathname === "/favicon.svg" ||
    pathname === "/og-image.png" ||
    pathname === "/robots.txt" ||
    pathname === "/share" ||
    pathname === "/share.html" ||
    pathname === "/share_viewer.js" ||
    pathname === "/terms" ||
    pathname === "/terms.html" ||
    pathname === "/privacy" ||
    pathname === "/abuse" ||
    pathname === "/.well-known/security.txt" ||
    pathname === "/url_ssrf.js" ||
    pathname === "/trust_store.js" ||
    pathname === "/s" ||
    pathname.startsWith("/s/") ||
    pathname === "/bridge" ||
    pathname.startsWith("/bridge/") ||
    pathname === "/collab" ||
    pathname.startsWith("/collab/") ||
    pathname === "/vendor" ||
    pathname.startsWith("/vendor/") ||
    pathname === "/unkernel" ||
    pathname.startsWith("/unkernel/") ||
    pathname === "/dist" ||
    pathname.startsWith("/dist/") ||
    pathname === "/distros" ||
    pathname.startsWith("/distros/")
  );
}

function isStaticShellPath(rawPathname, { failClosed = false } = {}) {
  const raw = String(rawPathname || "").split("?")[0].split("#")[0];
  if (matchesStaticShellNormalized(raw)) return true;
  let current = raw;
  let converged = false;
  for (let pass = 0; pass < 4; pass++) {
    let next;
    try {
      next = decodeURIComponent(current);
    } catch {
      return failClosed;
    }
    if (matchesStaticShellNormalized(next)) return true;
    if (next === current) {
      converged = true;
      break;
    }
    current = next;
  }
  if (!converged) {
    try {
      if (decodeURIComponent(current) !== current) return failClosed;
    } catch {
      return failClosed;
    }
  }
  return false;
}

function inspectDecodedPath(rawPathname) {
  const raw = String(rawPathname || "").split("?")[0].split("#")[0];
  let current = raw;
  let hasTraversal = raw.includes("\\") || hasDotDotSegment(raw);
  const rawNorm = normalizePathSegments(raw);
  let touchesLivebook = rawNorm === BASE_PATH || rawNorm.startsWith(BASE_PATH + "/");
  let converged = false;

  for (let pass = 0; pass < 4; pass++) {
    let next;
    try {
      next = decodeURIComponent(current);
    } catch {
      return { ok: false, decoded: "", hasTraversal: true, touchesLivebook: true };
    }
    if (next.includes("\\") || hasDotDotSegment(next)) {
      hasTraversal = true;
    }
    const norm = normalizePathSegments(next);
    if (norm === BASE_PATH || norm.startsWith(BASE_PATH + "/")) {
      touchesLivebook = true;
    }
    if (next === current) {
      converged = true;
      break;
    }
    current = next;
  }

  if (!converged) {
    try {
      if (decodeURIComponent(current) !== current) {
        return { ok: false, decoded: "", hasTraversal: true, touchesLivebook: true };
      }
    } catch {
      return { ok: false, decoded: "", hasTraversal: true, touchesLivebook: true };
    }
  }

  return { ok: true, decoded: current, hasTraversal, touchesLivebook };
}

function isAllowedShellFrameType(client) {
  return Boolean(client && (client.frameType === "top-level" || client.frameType === "auxiliary"));
}

function isAllowedNestedNavPath(rawPathname) {
  const raw = String(rawPathname || "").split("?")[0].split("#")[0];
  if (raw !== BASE_PATH && !raw.startsWith(BASE_PATH + "/")) {
    return false;
  }
  const info = inspectDecodedPath(raw);
  if (!info.ok || info.hasTraversal) {
    return false;
  }
  const norm = normalizePathSegments(info.decoded);
  return norm === BASE_PATH || norm.startsWith(BASE_PATH + "/");
}

function isEligibleShellClient(client) {
  if (!client || !client.id) return false;
  if (client.type !== "window") return false;
  if (!isAllowedShellFrameType(client)) return false;
  if (typeof client.url !== "string" || !client.url) return false;
  let parsed;
  try {
    parsed = new URL(client.url);
  } catch {
    return false;
  }
  if (parsed.origin !== self.location.origin) return false;
  const info = inspectDecodedPath(parsed.pathname);
  if (!info.ok || info.hasTraversal || info.touchesLivebook) return false;
  const decodedPath = info.decoded;
  return TOP_SHELL_EXACT_PATHS.has(decodedPath) || SHARE_ROOM_PATH_RE.test(decodedPath);
}

function isEligibleHostShellClient(client) {
  if (!isEligibleShellClient(client)) return false;
  if (p2pTabToSid.has(client.id) || p2pFrameToSid.has(client.id)) return false;
  let parsed;
  try {
    parsed = new URL(client.url);
  } catch {
    return false;
  }
  if (parsed.searchParams.has("join")) return false;
  const info = inspectDecodedPath(parsed.pathname);
  if (!info.ok || info.hasTraversal || info.touchesLivebook) return false;
  return HOST_SHELL_EXACT_PATHS.has(info.decoded);
}

function pruneExpiredHostNavNonces(now = Date.now()) {
  for (const [nonce, exp] of pendingHostNavNonces.entries()) {
    if (exp <= now) pendingHostNavNonces.delete(nonce);
  }
  while (pendingHostNavNonces.size >= HOST_NAV_NONCE_MAX) {
    const oldestKey = pendingHostNavNonces.keys().next().value;
    if (!oldestKey) break;
    pendingHostNavNonces.delete(oldestKey);
  }
}

function mintHostNavNonce() {
  const now = Date.now();
  pruneExpiredHostNavNonces(now);
  const bytes = new Uint8Array(16);
  if (typeof crypto !== "undefined" && typeof crypto.getRandomValues === "function") {
    crypto.getRandomValues(bytes);
  } else {
    for (let i = 0; i < bytes.length; i++) bytes[i] = Math.floor(Math.random() * 256);
  }
  const nonce = Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
  pendingHostNavNonces.set(nonce, now + HOST_NAV_NONCE_TTL_MS);
  return nonce;
}

function consumeHostNavNonce(rawNonce) {
  if (typeof rawNonce !== "string") return false;
  const nonce = rawNonce.trim().toLowerCase();
  if (!SAFE_NAV_NONCE_RE.test(nonce)) return false;
  const now = Date.now();
  const exp = pendingHostNavNonces.get(nonce);
  if (!exp) return false;
  pendingHostNavNonces.delete(nonce);
  return exp > now;
}

function appendHostNavNonce(pathOrUrl, nonce) {
  if (!nonce) return pathOrUrl;
  try {
    const u = new URL(pathOrUrl, self.location.origin);
    u.searchParams.set(HOST_NAV_NONCE_PARAM, nonce);
    return u.pathname + u.search + u.hash;
  } catch {
    const sep = pathOrUrl.includes("?") ? "&" : "?";
    return `${pathOrUrl}${sep}${HOST_NAV_NONCE_PARAM}=${encodeURIComponent(nonce)}`;
  }
}

function closePendingHandoffEntry(entry) {
  if (!entry) return;
  if (entry.timer) {
    clearTimeout(entry.timer);
    entry.timer = null;
  }
  try { entry.replyPort?.close(); } catch {}
  try { entry.fwdPort?.close(); } catch {}
  entry.replyPort = null;
  entry.fwdPort = null;
}

function prunePendingHandoffRequesters(liveIds = null) {
  const now = Date.now();
  for (const [reqId, entry] of Array.from(pendingHandoffRequesters.entries())) {
    if (
      !entry ||
      now - entry.ts > HANDOFF_REQUESTER_TTL_MS ||
      (liveIds && !liveIds.has(entry.clientId))
    ) {
      closePendingHandoffEntry(entry);
      pendingHandoffRequesters.delete(reqId);
    }
  }
  while (pendingHandoffRequesters.size > HANDOFF_REQUESTER_MAX) {
    const oldestKey = pendingHandoffRequesters.keys().next().value;
    if (oldestKey === undefined) break;
    closePendingHandoffEntry(pendingHandoffRequesters.get(oldestKey));
    pendingHandoffRequesters.delete(oldestKey);
  }
}

function unregisterP2pClient(clientId) {
  const sid = p2pTabToSid.get(clientId);
  if (!sid) return;
  p2pTabToSid.delete(clientId);
  const existing = p2pSidToTab.get(sid);
  if (!existing || existing.clientId === clientId) {
    p2pSidToTab.delete(sid);
    for (const [fid, fsid] of Array.from(p2pFrameToSid.entries())) {
      if (fsid === sid) p2pFrameToSid.delete(fid);
    }
    for (const [sessId, ssid] of Array.from(p2pSessionToSid.entries())) {
      if (ssid === sid) p2pSessionToSid.delete(sessId);
    }
  }
}

function clearHostBridgeState() {
  hostClientId = null;
  hostWsToken = "";
  hostOwnedFrames.clear();
  pendingHostNavNonces.clear();
}

function classifySandboxedLivebookPath(rawStripped, strippedInfo) {
  let isIframeAsset = false;
  let isPublicAsset = false;
  let isPublicSessionAsset = false;
  const checkCandidate = (candidate) => {
    const cleaned = String(candidate || "").replace(/\\/g, "/");
    const firstSeg = cleaned.replace(/^\/+/, "").split("/")[0].split(";")[0].toLowerCase();
    if (firstSeg === "iframe") isIframeAsset = true;
    if (firstSeg === "public") isPublicAsset = true;
    const norm = normalizePathSegments(cleaned);
    if (norm === "/iframe" || norm.startsWith("/iframe/")) isIframeAsset = true;
    if (norm === "/public" || norm.startsWith("/public/")) isPublicAsset = true;
    if (norm.startsWith("/public/sessions/")) isPublicSessionAsset = true;
  };

  const base = String(rawStripped || "").split("?")[0].split("#")[0];
  checkCandidate(base);
  let current = base;
  for (let pass = 0; pass < 4; pass++) {
    let next;
    try {
      next = decodeURIComponent(current);
    } catch {
      break;
    }
    checkCandidate(next);
    if (next === current) break;
    current = next;
  }
  if (strippedInfo && strippedInfo.ok) {
    checkCandidate(strippedInfo.decoded);
  }
  return {
    isIframeAsset,
    isPublicAsset,
    isPublicSessionAsset,
    isSandboxedPublicAsset: isIframeAsset || isPublicAsset,
  };
}

function pruneMapsAgainstLiveIds(liveIds) {
  if (hostClientId && !liveIds.has(hostClientId)) {
    clearHostBridgeState();
  }
  if (opfsOwnerClientId && !liveIds.has(opfsOwnerClientId)) {
    opfsOwnerClientId = null;
  }
  for (const fid of Array.from(hostOwnedFrames)) {
    if (!liveIds.has(fid)) hostOwnedFrames.delete(fid);
  }
  for (const [cid, sid] of Array.from(p2pTabToSid.entries())) {
    if (!liveIds.has(cid)) {
      p2pTabToSid.delete(cid);
      const tabEntry = p2pSidToTab.get(sid);
      if (tabEntry && tabEntry.clientId === cid) {
        p2pSidToTab.delete(sid);
      }
    }
  }
  for (const [sid, entry] of Array.from(p2pSidToTab.entries())) {
    if (!entry || !liveIds.has(entry.clientId)) {
      p2pSidToTab.delete(sid);
    }
  }
  for (const [fid, sid] of Array.from(p2pFrameToSid.entries())) {
    if (!liveIds.has(fid) || !p2pSidToTab.has(sid)) {
      p2pFrameToSid.delete(fid);
    }
  }
  for (const [sessId, sid] of Array.from(p2pSessionToSid.entries())) {
    if (!p2pSidToTab.has(sid)) {
      p2pSessionToSid.delete(sessId);
    }
  }
  prunePendingHandoffRequesters(liveIds);
}

function schedulePrune(event) {
  if (event && typeof event.waitUntil === "function") {
    event.waitUntil(pruneStaleClients());
  } else {
    void pruneStaleClients();
  }
}

async function pruneStaleClients(force = false) {
  if (
    !hostClientId &&
    !opfsOwnerClientId &&
    p2pTabToSid.size === 0 &&
    p2pSidToTab.size === 0 &&
    p2pFrameToSid.size === 0 &&
    p2pSessionToSid.size === 0 &&
    hostOwnedFrames.size === 0 &&
    pendingHandoffRequesters.size === 0
  ) {
    return;
  }
  const now = Date.now();
  if (
    !force &&
    now - lastPruneAt < 10_000 &&
    p2pTabToSid.size < 16 &&
    p2pFrameToSid.size < 32 &&
    p2pSessionToSid.size < 32 &&
    hostOwnedFrames.size < 32
  ) {
    return;
  }
  lastPruneAt = now;
  try {
    const live = await self.clients.matchAll({ type: "window", includeUncontrolled: true });
    const liveIds = new Set(live.map((c) => c.id));
    pruneMapsAgainstLiveIds(liveIds);
  } catch {}
}

self.addEventListener("install", (event) => {
  event.waitUntil(self.skipWaiting());
});

self.addEventListener("activate", (event) => {
  event.waitUntil(self.clients.claim().then(() => pruneStaleClients(true)));
});

async function discoverBridgeClients(excludeClientId = "") {
  const all = await self.clients.matchAll({ type: "window", includeUncontrolled: true });
  const liveIds = new Set(all.map((c) => c.id));
  pruneMapsAgainstLiveIds(liveIds);
  lastPruneAt = Date.now();

  const appWindows = all.filter(
    (c) => (!excludeClientId || c.id !== excludeClientId) && isEligibleShellClient(c)
  );
  await Promise.all(
    appWindows.map(
      (win) =>
        new Promise((resolve) => {
          const mc = new MessageChannel();
          const timer = setTimeout(() => {
            try { mc.port1.close(); } catch {}
            try { mc.port2.close(); } catch {}
            resolve();
          }, 1200);
          mc.port1.onmessage = (ev) => {
            clearTimeout(timer);
            try { mc.port1.close(); } catch {}
            const resp = ev.data;
            if (resp?.role === "host" && isEligibleHostShellClient(win)) {
              if (hostClientId !== win.id) {
                clearHostBridgeState();
              }
              hostClientId = win.id;
              if (resp.transport === "websocket" || resp.transport === "longpoll") {
                bridgeTransport = resp.transport;
              }
              if (typeof resp.wsToken === "string" && SAFE_TOKEN_RE.test(resp.wsToken)) {
                if (hostWsToken && hostWsToken !== resp.wsToken) {
                  pendingHostNavNonces.clear();
                }
                hostWsToken = resp.wsToken;
              }
            } else if (resp?.role === "p2p-guest" && resp.p2pSid && isP2pGuestOriginAllowed()) {
              const sid = String(resp.p2pSid).trim();
              if (SAFE_P2P_SID_RE.test(sid)) {
                const tok =
                  typeof resp.wsToken === "string" && SAFE_TOKEN_RE.test(resp.wsToken)
                    ? resp.wsToken
                    : "";
                p2pTabToSid.set(win.id, sid);
                p2pSidToTab.set(sid, {
                  clientId: win.id,
                  transport: resp.transport === "longpoll" ? "longpoll" : "websocket",
                  wsToken: tok,
                });
              }
            }
            resolve();
          };
          try {
            win.postMessage({ type: "livebook-bridge-probe" }, [mc.port2]);
          } catch {
            clearTimeout(timer);
            try { mc.port1.close(); } catch {}
            try { mc.port2.close(); } catch {}
            resolve();
          }
        })
    )
  );
}

async function getHostClient(allowDiscover = true, excludeClientId = "") {
  if (hostClientId) {
    const c = await self.clients.get(hostClientId);
    if (c && isEligibleHostShellClient(c)) return c;
    clearHostBridgeState();
  }
  if (allowDiscover) {
    await discoverBridgeClients(excludeClientId);
    if (hostClientId) {
      const c = await self.clients.get(hostClientId);
      if (c && isEligibleHostShellClient(c)) return c;
      clearHostBridgeState();
    }
  }
  return null;
}

function extractP2pSidFromUrl(rawUrl) {
  if (!rawUrl) return "";
  try {
    const u = new URL(rawUrl, self.location.origin);
    const sid = (u.searchParams.get(P2P_PARAM) || "").trim();
    return SAFE_P2P_SID_RE.test(sid) ? sid : "";
  } catch {
    return "";
  }
}

function appendP2pParam(pathOrUrl, sid) {
  if (!sid) return pathOrUrl;
  try {
    const u = new URL(pathOrUrl, self.location.origin);
    if (!u.searchParams.has(P2P_PARAM)) {
      u.searchParams.set(P2P_PARAM, sid);
    }
    return u.pathname + u.search + u.hash;
  } catch {
    const sep = pathOrUrl.includes("?") ? "&" : "?";
    return `${pathOrUrl}${sep}${P2P_PARAM}=${encodeURIComponent(sid)}`;
  }
}

function extractSessionIdFromPath(strippedPath) {
  const p = strippedPath || "";
  const m1 = /^\/(?:public\/)?sessions\/(?!node\/)([a-z0-9]{8,})(?:\/|\?|$)/i.exec(p);
  if (m1) return m1[1];
  const m2 = /^\/apps\/[^/]+\/sessions\/([a-z0-9]{8,})(?:\/|\?|$)/i.exec(p);
  return m2 ? m2[1] : "";
}

function sanitizeRedirectLocation(
  rawValue,
  { isP2p = false, p2pSid = "", baseUrl = self.location.origin } = {}
) {
  if (typeof rawValue !== "string") {
    return { ok: false, reason: "Invalid redirect location" };
  }
  const trimmed = rawValue.trim();
  if (!trimmed || /[\x00-\x1f\x7f]/.test(trimmed)) {
    return { ok: false, reason: "Invalid redirect location" };
  }
  if (/^[\\/]{2}/.test(trimmed) || /^\/\\/.test(trimmed)) {
    return { ok: false, reason: "Protocol-relative redirect blocked" };
  }

  let candidate = trimmed;
  let strippedLocalVmOrigin = false;
  if (LOCALHOST_VM_ORIGIN_RE.test(candidate)) {
    candidate = candidate.replace(LOCALHOST_VM_ORIGIN_RE, "");
    if (!candidate) {
      candidate = "/";
    } else if (candidate.startsWith("?") || candidate.startsWith("#")) {
      candidate = "/" + candidate;
    }
    if (/^[\\/]{2}/.test(candidate) || /^\/\\/.test(candidate)) {
      return { ok: false, reason: "Invalid redirect location" };
    }
    strippedLocalVmOrigin = true;
  }

  let lu;
  try {
    lu = new URL(candidate, baseUrl || self.location.origin);
  } catch {
    return { ok: false, reason: "Invalid redirect location" };
  }

  if (lu.protocol !== "http:" && lu.protocol !== "https:") {
    return { ok: false, reason: "Disallowed redirect scheme" };
  }

  if (lu.origin !== self.location.origin) {
    if (isP2p) {
      return { ok: false, reason: "Cross-origin redirect blocked in P2P session" };
    }
    return { ok: true, location: lu.href };
  }

  const isRelativeCandidate =
    !strippedLocalVmOrigin && !candidate.startsWith("/") && !/^https?:/i.test(candidate);
  if (
    isRelativeCandidate &&
    hasDotDotSegment(candidate) &&
    lu.pathname !== BASE_PATH &&
    !lu.pathname.startsWith(BASE_PATH + "/")
  ) {
    return { ok: false, reason: "Path traversal redirect blocked" };
  }

  const info = inspectDecodedPath(lu.pathname);
  if (!info.ok || info.hasTraversal) {
    return { ok: false, reason: "Path traversal redirect blocked" };
  }

  let finalPath;
  if (strippedLocalVmOrigin && lu.pathname === "/") {
    finalPath = `${BASE_PATH}/`;
  } else {
    if (isStaticShellPath(lu.pathname, { failClosed: true })) {
      return { ok: false, reason: "Shell escape redirect blocked" };
    }
    const safePath = "/" + lu.pathname.replace(/^\/+/, "");
    finalPath =
      safePath === BASE_PATH || safePath.startsWith(BASE_PATH + "/")
        ? safePath
        : `${BASE_PATH}${safePath}`;
    if (isStaticShellPath(finalPath, { failClosed: true })) {
      return { ok: false, reason: "Shell escape redirect blocked" };
    }
  }

  lu.searchParams.delete(HOST_NAV_NONCE_PARAM);
  if (isP2p && p2pSid) {
    const existingP2p = lu.searchParams.getAll(P2P_PARAM);
    if (existingP2p.some((val) => val !== p2pSid)) {
      return { ok: false, reason: "Cross-session redirect blocked" };
    }
    const redirSess = extractSessionIdFromPath(finalPath.slice(BASE_PATH.length) || "/");
    if (redirSess) p2pSessionToSid.set(redirSess, p2pSid);
    lu.searchParams.set(P2P_PARAM, p2pSid);
  } else {
    lu.searchParams.delete(P2P_PARAM);
  }

  return { ok: true, location: finalPath + lu.search + lu.hash };
}

async function resolveP2pBySid(
  sid,
  resultingClientId = "",
  allowDiscover = true,
  isTopLevelDocNav = false
) {
  if (!isP2pGuestOriginAllowed()) {
    return {
      client: null,
      transport: "websocket",
      isP2p: true,
      p2pSid: sid,
      wsToken: "",
      registeredWsToken: "",
    };
  }
  let entry = p2pSidToTab.get(sid);
  if (!entry && allowDiscover) {
    await discoverBridgeClients();
    entry = p2pSidToTab.get(sid);
  }
  if (entry) {
    const client = await self.clients.get(entry.clientId);
    if (client && isEligibleShellClient(client)) {
      if (!isTopLevelDocNav && resultingClientId && resultingClientId !== entry.clientId) {
        p2pFrameToSid.set(resultingClientId, sid);
      }
      const tok = entry.wsToken || "";
      return {
        client,
        transport: entry.transport || "websocket",
        isP2p: true,
        p2pSid: sid,
        wsToken: isTopLevelDocNav ? "" : tok,
        registeredWsToken: tok,
      };
    }
    unregisterP2pClient(entry.clientId);
  }
  // P2P request whose host tab is gone MUST NEVER fall back to a local VM
  return {
    client: null,
    transport: "websocket",
    isP2p: true,
    p2pSid: sid,
    wsToken: "",
    registeredWsToken: "",
  };
}

async function resolveBridgeTarget({
  explicitSid = "",
  referrer = "",
  sourceClientId = "",
  resultingClientId = "",
  replacesClientId = "",
  strippedPath = "",
  navNonceValid = false,
  isSandboxedPublicAsset = false,
  strippedOk = true,
  isTopLevelDocNav = false,
}) {
  // 1. Explicit ?__p2p=<sid> (from iframe URL or ws_shim.js)
  if (explicitSid) {
    if (!SAFE_P2P_SID_RE.test(explicitSid)) {
      return {
        client: null,
        transport: "websocket",
        isP2p: true,
        p2pSid: "",
        wsToken: "",
        registeredWsToken: "",
      };
    }
    return resolveP2pBySid(explicitSid, resultingClientId, true, isTopLevelDocNav);
  }

  // 2. Known P2P top tab or tracked child iframe (including nested Kino iframes)
  let sid = "";
  if (sourceClientId) {
    if (p2pTabToSid.has(sourceClientId)) sid = p2pTabToSid.get(sourceClientId);
    else if (p2pFrameToSid.has(sourceClientId)) sid = p2pFrameToSid.get(sourceClientId);
  }
  if (!sid && resultingClientId && p2pFrameToSid.has(resultingClientId)) {
    sid = p2pFrameToSid.get(resultingClientId);
  }

  // 3. Safari/WebKit fallback inspecting Referer URL for ?__p2p=<sid>
  if (!sid && referrer) {
    sid = extractP2pSidFromUrl(referrer);
  }

  // 4. Sandboxed Kino iframe (opaque origin, no Referer) matching /public/sessions/<sessionId>/...
  if (!sid && strippedPath) {
    const sessId = extractSessionIdFromPath(strippedPath);
    if (sessId && p2pSessionToSid.has(sessId)) {
      sid = p2pSessionToSid.get(sessId);
    }
  }

  if (sid) {
    if (!isTopLevelDocNav && sourceClientId && !p2pTabToSid.has(sourceClientId)) {
      p2pFrameToSid.set(sourceClientId, sid);
    }
    return resolveP2pBySid(sid, resultingClientId, true, isTopLevelDocNav);
  }

  // 5. Normal local VM Host Tab (never grant hostWsToken/navAuthorized to top-level /livebook/* docs)
  const host = await getHostClient();
  let tokenForCaller = "";
  let navAuthorized = false;
  if (!isTopLevelDocNav && host && hostWsToken && !isSandboxedPublicAsset && strippedOk) {
    let isAuthorizedWorkspaceFrame =
      sourceClientId === host.id ||
      hostOwnedFrames.has(sourceClientId) ||
      Boolean(replacesClientId && hostOwnedFrames.has(replacesClientId)) ||
      Boolean(navNonceValid);
    if (!isAuthorizedWorkspaceFrame && sourceClientId) {
      try {
        const srcClient = await self.clients.get(sourceClientId);
        if (srcClient && isEligibleHostShellClient(srcClient)) {
          isAuthorizedWorkspaceFrame = true;
        }
      } catch {}
    }
    if (isAuthorizedWorkspaceFrame) {
      navAuthorized = true;
      tokenForCaller = hostWsToken;
    }
  }
  return {
    client: host,
    transport: bridgeTransport,
    isP2p: false,
    p2pSid: "",
    wsToken: tokenForCaller,
    registeredWsToken: host ? hostWsToken : "",
    navAuthorized,
  };
}

function handleOpfsHandoffRelay(event, msg) {
  const src = event.source;
  if (!isEligibleHostShellClient(src)) {
    replyForbiddenPort(event);
    return;
  }
  const activeOwnerId = opfsOwnerClientId || hostClientId;
  if (!activeOwnerId || src.id !== activeOwnerId) {
    replyForbiddenPort(event);
    return;
  }
  const requesterId =
    typeof msg.requesterId === "string" && msg.requesterId.length >= 1 && msg.requesterId.length <= 80
      ? msg.requesterId
      : "";
  if (!requesterId) return;

  const relayType = msg.type;
  const status =
    relayType === "livemd-opfs-handoff-ready"
      ? "ready"
      : relayType === "livemd-opfs-handoff-busy"
        ? "busy"
        : "ack";

  if (relayType === "livemd-opfs-handoff-ready") {
    if (opfsOwnerClientId === src.id) opfsOwnerClientId = null;
    if (hostClientId === src.id) {
      clearHostBridgeState();
    }
  }

  prunePendingHandoffRequesters();
  const pending = pendingHandoffRequesters.get(requesterId);
  if (!pending || !pending.clientId || pending.clientId === src.id) {
    return;
  }

  const requesterClientId = pending.clientId;
  const replyPayload = {
    ok: true,
    type: relayType,
    status,
    requesterId,
    fromClientId: src.id,
  };

  if (pending.replyPort) {
    try {
      pending.replyPort.postMessage(replyPayload);
    } catch {}
  }

  if (relayType === "livemd-opfs-handoff-ack") {
    pending.ts = Date.now();
  } else {
    closePendingHandoffEntry(pending);
    pendingHandoffRequesters.delete(requesterId);
  }

  const task = (async () => {
    try {
      const targetClient = await self.clients.get(requesterClientId);
      if (!targetClient || targetClient.id === src.id || !isEligibleHostShellClient(targetClient)) {
        closePendingHandoffEntry(pendingHandoffRequesters.get(requesterId));
        pendingHandoffRequesters.delete(requesterId);
        return;
      }
      targetClient.postMessage(replyPayload);
    } catch {}
  })();

  if (typeof event.waitUntil === "function") {
    event.waitUntil(task);
  } else {
    void task;
  }
}

self.addEventListener("message", (event) => {
  const msg = event.data;
  if (!msg || typeof msg !== "object") return;

  if (msg.type === "livemd-claim") {
    const replyPort = event.ports && event.ports[0];
    if (!isEligibleShellClient(event.source)) {
      replyForbiddenPort(event);
      return;
    }
    const task = self.clients
      .claim()
      .then(() => {
        if (replyPort) {
          try {
            replyPort.postMessage({ ok: true });
            replyPort.close();
          } catch {}
        }
      })
      .catch((err) => {
        if (replyPort) {
          try {
            replyPort.postMessage({ ok: false, error: String(err?.message || err) });
            replyPort.close();
          } catch {}
        }
      });
    if (typeof event.waitUntil === "function") {
      event.waitUntil(task);
    }
    return;
  }

  if (msg.type === "livebook-bridge-register") {
    if (!isEligibleHostShellClient(event.source)) {
      replyForbiddenPort(event);
      return;
    }
    const nextHostId = event.source.id;
    if (hostClientId !== nextHostId) {
      clearHostBridgeState();
    }
    hostClientId = nextHostId;
    opfsOwnerClientId = nextHostId;
    unregisterP2pClient(hostClientId);
    if (msg.transport === "websocket" || msg.transport === "longpoll") {
      bridgeTransport = msg.transport;
    }
    if (typeof msg.wsToken === "string" && SAFE_TOKEN_RE.test(msg.wsToken)) {
      if (hostWsToken && hostWsToken !== msg.wsToken) {
        pendingHostNavNonces.clear();
      }
      hostWsToken = msg.wsToken;
    }
    schedulePrune(event);
    if (event.ports && event.ports[0]) {
      try {
        event.ports[0].postMessage({
          ok: true,
          clientId: hostClientId,
          transport: bridgeTransport,
        });
        event.ports[0].close();
      } catch {}
    }
    return;
  }

  if (msg.type === "livebook-bridge-unregister") {
    if (!isEligibleHostShellClient(event.source)) {
      replyForbiddenPort(event);
      return;
    }
    if (event.source.id === hostClientId) {
      clearHostBridgeState();
    }
    if (event.source.id === opfsOwnerClientId) {
      opfsOwnerClientId = null;
    }
    if (event.ports && event.ports[0]) {
      try {
        event.ports[0].postMessage({ ok: true });
        event.ports[0].close();
      } catch {}
    }
    return;
  }

  if (msg.type === "livebook-p2p-register" || msg.type === "livebook-p2p-ping") {
    if (!isP2pGuestOriginAllowed() || !isEligibleShellClient(event.source)) {
      replyForbiddenPort(event);
      return;
    }
    const id = event.source.id;
    const sid = String(msg.p2pSid || "").trim();
    const sidValid = SAFE_P2P_SID_RE.test(sid);
    if (id && sidValid) {
      if (hostClientId === id) {
        clearHostBridgeState();
      }
      if (opfsOwnerClientId === id) {
        opfsOwnerClientId = null;
      }
      const prevSid = p2pTabToSid.get(id);
      if (prevSid && prevSid !== sid) {
        p2pSidToTab.delete(prevSid);
      }
      const prevEntry = p2pSidToTab.get(sid);
      const nextToken =
        typeof msg.wsToken === "string" && SAFE_TOKEN_RE.test(msg.wsToken)
          ? msg.wsToken
          : prevEntry && prevEntry.clientId === id
            ? prevEntry.wsToken || ""
            : "";
      p2pTabToSid.set(id, sid);
      p2pSidToTab.set(sid, {
        clientId: id,
        transport: msg.transport === "longpoll" ? "longpoll" : "websocket",
        wsToken: nextToken,
      });
      schedulePrune(event);
    }
    if (event.ports && event.ports[0]) {
      try {
        event.ports[0].postMessage({
          ok: Boolean(id && sidValid),
          clientId: id || null,
          p2pSid: sidValid ? sid : "",
        });
        event.ports[0].close();
      } catch {}
    }
    return;
  }

  if (msg.type === "livebook-p2p-unregister") {
    if (!isEligibleShellClient(event.source)) {
      replyForbiddenPort(event);
      return;
    }
    unregisterP2pClient(event.source.id);
    if (event.ports && event.ports[0]) {
      try {
        event.ports[0].postMessage({ ok: true });
        event.ports[0].close();
      } catch {}
    }
    return;
  }

  if (msg.type === "livemd-mint-nav-nonce") {
    const replyPort = event.ports && event.ports[0];
    if (!replyPort) return;
    if (!isEligibleHostShellClient(event.source)) {
      replyForbiddenPort(event, { ok: false, nonce: "" });
      return;
    }
    try {
      replyPort.postMessage({ ok: true, nonce: mintHostNavNonce() });
      replyPort.close();
    } catch {}
    return;
  }

  if (msg.type === "livebook-bridge-query") {
    const replyPort = event.ports && event.ports[0];
    if (!replyPort) return;
    if (!isEligibleShellClient(event.source)) {
      replyForbiddenPort(event, { hasHost: false, hostClientId: null });
      return;
    }
    const task = getHostClient().then((client) => {
      try {
        replyPort.postMessage({
          hasHost: Boolean(client),
          hostClientId: client ? client.id : null,
          transport: bridgeTransport,
        });
        replyPort.close();
      } catch {}
    });
    if (typeof event.waitUntil === "function") {
      event.waitUntil(task);
    }
    return;
  }

  if (msg.type === "livemd-opfs-owner-claim") {
    if (!isEligibleHostShellClient(event.source)) {
      replyForbiddenPort(event);
      return;
    }
    const src = event.source;
    if (!opfsOwnerClientId || opfsOwnerClientId === src.id) {
      opfsOwnerClientId = src.id;
      schedulePrune(event);
      if (event.ports && event.ports[0]) {
        try {
          event.ports[0].postMessage({ ok: true, ownerClientId: opfsOwnerClientId });
          event.ports[0].close();
        } catch {}
      }
      return;
    }
    const existingOwnerId = opfsOwnerClientId;
    const replyPort = event.ports && event.ports[0];
    const task = (async () => {
      let claimed = false;
      try {
        const liveOwner = await self.clients.get(existingOwnerId);
        if (!liveOwner || !isEligibleHostShellClient(liveOwner)) {
          if (!opfsOwnerClientId || opfsOwnerClientId === existingOwnerId) {
            opfsOwnerClientId = src.id;
            claimed = true;
          }
        }
      } catch {}
      await pruneStaleClients();
      if (replyPort) {
        try {
          replyPort.postMessage({ ok: claimed, ownerClientId: opfsOwnerClientId });
          replyPort.close();
        } catch {}
      }
    })();
    if (typeof event.waitUntil === "function") {
      event.waitUntil(task);
    }
    return;
  }

  if (msg.type === "livemd-opfs-owner-release") {
    if (!isEligibleHostShellClient(event.source)) {
      replyForbiddenPort(event);
      return;
    }
    if (opfsOwnerClientId === event.source.id) {
      opfsOwnerClientId = null;
    }
    if (event.ports && event.ports[0]) {
      try {
        event.ports[0].postMessage({ ok: true });
        event.ports[0].close();
      } catch {}
    }
    return;
  }

  if (msg.type === "livemd-opfs-handoff-request") {
    if (!isEligibleHostShellClient(event.source)) {
      replyForbiddenPort(event);
      return;
    }
    const src = event.source;
    const replyPort = (event.ports && event.ports[0]) || null;
    const requesterId =
      typeof msg.requesterId === "string" && msg.requesterId.length >= 1 && msg.requesterId.length <= 80
        ? msg.requesterId
        : `req_${Date.now()}_${Math.random().toString(36).slice(2, 10)}`;

    const task = (async () => {
      prunePendingHandoffRequesters();
      const prevReq = pendingHandoffRequesters.get(requesterId);
      if (prevReq && prevReq.clientId !== src.id) {
        try {
          const livePrev = await self.clients.get(prevReq.clientId);
          if (livePrev && isEligibleHostShellClient(livePrev)) {
            if (replyPort) {
              try {
                replyPort.postMessage({ ok: false, status: "busy", error: "Duplicate handoff requester" });
                replyPort.close();
              } catch {}
            }
            return;
          }
        } catch {
          return;
        }
      }

      if (prevReq) {
        closePendingHandoffEntry(prevReq);
        pendingHandoffRequesters.delete(requesterId);
      }

      let targetOwner = null;
      const candidateOwnerIds = [];
      if (opfsOwnerClientId && opfsOwnerClientId !== src.id) candidateOwnerIds.push(opfsOwnerClientId);
      if (hostClientId && hostClientId !== src.id && !candidateOwnerIds.includes(hostClientId)) {
        candidateOwnerIds.push(hostClientId);
      }

      for (const ownerId of candidateOwnerIds) {
        try {
          const ownerClient = await self.clients.get(ownerId);
          if (ownerClient && isEligibleHostShellClient(ownerClient)) {
            targetOwner = ownerClient;
            opfsOwnerClientId = ownerClient.id;
            break;
          }
          if (opfsOwnerClientId === ownerId) opfsOwnerClientId = null;
          if (hostClientId === ownerId) {
            clearHostBridgeState();
          }
        } catch {}
      }

      if (!targetOwner) {
        const discoveredHost = await getHostClient(true, src.id);
        if (discoveredHost && discoveredHost.id !== src.id) {
          targetOwner = discoveredHost;
          opfsOwnerClientId = discoveredHost.id;
        }
      }

      if (!targetOwner) {
        const noPeerPayload = {
          ok: true,
          status: "no-peer",
          type: "livemd-opfs-handoff-no-peer",
          requesterId,
        };
        if (replyPort) {
          try {
            replyPort.postMessage(noPeerPayload);
            replyPort.close();
          } catch {}
        } else {
          try {
            src.postMessage(noPeerPayload);
          } catch {}
        }
        return;
      }

      const pendingEntry = {
        clientId: src.id,
        ts: Date.now(),
        replyPort,
        fwdPort: null,
        timer: null,
      };
      pendingHandoffRequesters.set(requesterId, pendingEntry);
      prunePendingHandoffRequesters();

      const reqPayload = {
        type: "livemd-opfs-handoff-request",
        requesterId,
        fromClientId: src.id,
      };

      if (replyPort) {
        const fwdMc = new MessageChannel();
        pendingEntry.fwdPort = fwdMc.port1;
        pendingEntry.timer = setTimeout(() => {
          if (pendingHandoffRequesters.get(requesterId) !== pendingEntry) return;
          pendingHandoffRequesters.delete(requesterId);
          try {
            replyPort.postMessage({
              ok: false,
              status: "busy",
              type: "livemd-opfs-handoff-busy",
              requesterId,
              error: "OPFS handoff timed out",
            });
          } catch {}
          closePendingHandoffEntry(pendingEntry);
        }, HANDOFF_REQUESTER_TTL_MS);

        fwdMc.port1.onmessage = (ev) => {
          const data = ev.data || {};
          const rawStatus =
            data.status ||
            (data.type === "livemd-opfs-handoff-ready"
              ? "ready"
              : data.type === "livemd-opfs-handoff-busy"
                ? "busy"
                : data.type === "livemd-opfs-handoff-ack"
                  ? "ack"
                  : "");
          if (rawStatus !== "ack" && rawStatus !== "busy" && rawStatus !== "ready") return;
          const outType = `livemd-opfs-handoff-${rawStatus}`;
          if (rawStatus === "ready") {
            if (opfsOwnerClientId === targetOwner.id) opfsOwnerClientId = null;
            if (hostClientId === targetOwner.id) {
              clearHostBridgeState();
            }
          }
          try {
            replyPort.postMessage({
              ok: true,
              status: rawStatus,
              type: outType,
              requesterId,
              fromClientId: targetOwner.id,
            });
          } catch {}
          if (rawStatus === "ack") {
            pendingEntry.ts = Date.now();
          } else {
            pendingHandoffRequesters.delete(requesterId);
            closePendingHandoffEntry(pendingEntry);
          }
        };

        try {
          targetOwner.postMessage(reqPayload, [fwdMc.port2]);
        } catch {
          pendingHandoffRequesters.delete(requesterId);
          try {
            replyPort.postMessage({
              ok: true,
              status: "no-peer",
              type: "livemd-opfs-handoff-no-peer",
              requesterId,
            });
          } catch {}
          closePendingHandoffEntry(pendingEntry);
        }
      } else {
        try {
          targetOwner.postMessage(reqPayload);
        } catch {
          pendingHandoffRequesters.delete(requesterId);
          try {
            src.postMessage({
              ok: true,
              status: "no-peer",
              type: "livemd-opfs-handoff-no-peer",
              requesterId,
            });
          } catch {}
        }
      }
    })();

    if (typeof event.waitUntil === "function") {
      event.waitUntil(task);
    }
    return;
  }

  if (OPFS_HANDOFF_RELAY_TYPES.has(msg.type)) {
    handleOpfsHandoffRelay(event, msg);
    return;
  }

  // Zero-hop WebSocket tunnel (explicit p2pSid wins first, then clientId tracking, then local VM Host)
  if (msg.type === "livebook-ws-open") {
    const wsPort = event.ports && event.ports[0];
    if (!wsPort) return;
    if (!isSameOriginWindowClient(event.source)) {
      rejectWsPort(wsPort, 4403, "Forbidden WebSocket caller");
      return;
    }
    if (!isValidWsPath(msg.path)) {
      rejectWsPort(wsPort, 1008, "Invalid WebSocket path");
      return;
    }
    const validProtos = validateWsProtocols(msg.protocols);
    if (validProtos === null) {
      rejectWsPort(wsPort, 1008, "Invalid WebSocket protocol");
      return;
    }
    const providedToken = typeof msg.wsToken === "string" ? msg.wsToken : "";
    if (!providedToken || !SAFE_TOKEN_RE.test(providedToken)) {
      rejectWsPort(wsPort, 4403, "Missing or invalid WebSocket token");
      return;
    }
    const srcId = event.source && event.source.id ? event.source.id : "";
    const explicitSid = String(msg.p2pSid || "").trim();
    const task = resolveBridgeTarget({ explicitSid, sourceClientId: srcId }).then(
      ({ client, isP2p, p2pSid: resolvedSid, registeredWsToken }) => {
        if (!client) {
          const reason = isP2p ? "P2P host disconnected" : "No active Livebook host tab";
          rejectWsPort(wsPort, 1006, reason);
          return;
        }
        const expectedTok = typeof registeredWsToken === "string" ? registeredWsToken : "";
        if (!expectedTok || !constantTimeEqual(providedToken, expectedTok)) {
          rejectWsPort(wsPort, 4403, "Missing or invalid WebSocket token");
          return;
        }
        const effectiveSid = explicitSid || resolvedSid;
        try {
          client.postMessage(
            {
              type: "livebook-ws-open",
              path: msg.path,
              protocols: validProtos,
              origin: self.location.origin,
              wsToken: expectedTok,
              ...(effectiveSid ? { p2pSid: effectiveSid } : {}),
            },
            [wsPort]
          );
        } catch {
          rejectWsPort(wsPort, 1006, "Failed to forward WebSocket request");
        }
      }
    );
    if (typeof event.waitUntil === "function") {
      event.waitUntil(task);
    }
    return;
  }

  // Zero-hop cross-tab control RPC (local VM Host Shell Tab ONLY, never iframes or P2P guest tabs)
  if (msg.type === "livemd-rpc") {
    if (!isEligibleHostShellClient(event.source)) {
      replyForbiddenPort(event);
      return;
    }
    const rpcPort = event.ports && event.ports[0];
    if (!rpcPort) return;
    const task = getHostClient().then((client) => {
      if (client) {
        const transfer = [rpcPort];
        if (msg.payload && msg.payload.buffer instanceof ArrayBuffer) {
          transfer.push(msg.payload.buffer);
        } else if (msg.payload instanceof ArrayBuffer) {
          transfer.push(msg.payload);
        }
        try {
          client.postMessage(msg, transfer);
        } catch {
          try {
            rpcPort.postMessage({ ok: false, error: "Failed to forward RPC to VM host tab" });
            rpcPort.close();
          } catch {}
        }
      } else {
        try {
          rpcPort.postMessage({ ok: false, error: "No active VM host tab" });
          rpcPort.close();
        } catch {}
      }
    });
    if (typeof event.waitUntil === "function") {
      event.waitUntil(task);
    }
  }
});

async function maybeGunzip(bytes, contentEncoding, maxOutputBytes = MAX_GUNZIP_OUTPUT_BYTES) {
  if (!contentEncoding || !contentEncoding.toLowerCase().includes("gzip") || bytes.byteLength < 2) {
    return { bytes, gunzipped: false };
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
        const chunk = value instanceof Uint8Array ? value : new Uint8Array(value);
        if (total + chunk.byteLength > maxOutputBytes) {
          await reader.cancel().catch(() => {});
          await writer.abort().catch(() => {});
          throw new Error(`Decompressed response exceeds maximum size (${maxOutputBytes} bytes)`);
        }
        chunks.push(chunk);
        total += chunk.byteLength;
      }
    }
    await writeDone;
    if (writeErr) throw writeErr;

    if (chunks.length === 0) {
      return { bytes: new Uint8Array(0), gunzipped: true };
    }
    if (chunks.length === 1) {
      return { bytes: chunks[0], gunzipped: true };
    }
    const merged = new Uint8Array(total);
    let offset = 0;
    for (const c of chunks) {
      merged.set(c, offset);
      offset += c.byteLength;
    }
    return { bytes: merged, gunzipped: true };
  } finally {
    try { reader.releaseLock(); } catch {}
    try { writer.releaseLock(); } catch {}
  }
}

const HTML_WS = "[ \\t\\n\\f\\r]";
const SAFE_OPEN_TAG_ATTRS = `(?:${HTML_WS}+[^\\x00-\\x20"'<>/=]+(?:=(?:"[^"<>]*"|'[^'<>]*'|[^\\x00-\\x20"'<>=\\x60/]+))?)*${HTML_WS}*`;
const WS_SHIM_PREAMBLE_RE = new RegExp(
  `^[\\uFEFF${HTML_WS.slice(1, -1)}]*(?:<!doctype(?:${HTML_WS}[^<>]*)?>${HTML_WS}*)?(?:<html${SAFE_OPEN_TAG_ATTRS}>${HTML_WS}*)?(<head${SAFE_OPEN_TAG_ATTRS}>)?`,
  "i"
);

function injectShimIntoHtml(htmlBytes, transport, p2pSid = "", wsToken = "") {
  const dec = new TextDecoder();
  const enc = new TextEncoder();
  const html = dec.decode(htmlBytes);
  const safeTransport = transport === "longpoll" ? "longpoll" : "websocket";
  const sidAttr =
    p2pSid && SAFE_P2P_SID_RE.test(p2pSid)
      ? ` data-p2p-sid="${p2pSid}"`
      : "";
  const tokenAttr =
    typeof wsToken === "string" && SAFE_TOKEN_RE.test(wsToken)
      ? ` data-ws-token="${wsToken}"`
      : "";
  const tag = `<script src="${SHIM_PATH}" data-base-path="${BASE_PATH}" data-transport="${safeTransport}"${sidAttr}${tokenAttr}></script>`;
  const preambleMatch = WS_SHIM_PREAMBLE_RE.exec(html);
  const preamble = preambleMatch ? preambleMatch[0] : "";
  const matchedHead = Boolean(preambleMatch && preambleMatch[1]);
  const rest = html.slice(preamble.length);
  const patched = matchedHead
    ? `${preamble}\n    ${tag}${rest}`
    : `${preamble}${tag}\n${rest}`;
  return enc.encode(patched);
}

function appendVaryHeader(headers, value) {
  const existing = headers.get("Vary");
  if (!existing) {
    headers.set("Vary", value);
    return;
  }
  const tokens = existing
    .split(",")
    .map((part) => part.trim().toLowerCase())
    .filter(Boolean);
  if (!tokens.includes(value.toLowerCase())) {
    headers.set("Vary", `${existing}, ${value}`);
  }
}

async function getCachedShimBytes() {
  if (cachedShimBytes) return cachedShimBytes;
  if (!cachedShimPromise) {
    cachedShimPromise = fetch(SHIM_SOURCE_URL)
      .then(async (r) => {
        if (!r.ok) {
          const err = new Error(`Failed to fetch ws_shim.js (${r.status})`);
          err.status = r.status;
          throw err;
        }
        const buf = await r.arrayBuffer();
        cachedShimBytes = new Uint8Array(buf);
        return cachedShimBytes;
      })
      .finally(() => {
        cachedShimPromise = null;
      });
  }
  return cachedShimPromise;
}

async function readBoundedRequestBody(request) {
  const rawCl = request.headers.get("content-length");
  if (rawCl !== null) {
    const clNum = Number(rawCl.trim());
    if (Number.isFinite(clNum) && clNum > MAX_PROXY_REQUEST_BODY_BYTES) {
      return { tooLarge: true, buffer: null };
    }
  }

  if (request.body && typeof request.body.getReader === "function") {
    const reader = request.body.getReader();
    const chunks = [];
    let totalBytes = 0;
    try {
      while (true) {
        const { value, done } = await reader.read();
        if (done) break;
        if (!value || !value.byteLength) continue;
        const chunk = value instanceof Uint8Array ? value : new Uint8Array(value);
        totalBytes += chunk.byteLength;
        if (totalBytes > MAX_PROXY_REQUEST_BODY_BYTES) {
          await reader.cancel().catch(() => {});
          return { tooLarge: true, buffer: null };
        }
        chunks.push(chunk);
      }
    } finally {
      try { reader.releaseLock(); } catch {}
    }

    if (chunks.length === 0) {
      return { tooLarge: false, buffer: new ArrayBuffer(0) };
    }
    if (
      chunks.length === 1 &&
      chunks[0].buffer instanceof ArrayBuffer &&
      chunks[0].byteOffset === 0 &&
      chunks[0].byteLength === chunks[0].buffer.byteLength
    ) {
      return { tooLarge: false, buffer: chunks[0].buffer };
    }
    const merged = new Uint8Array(totalBytes);
    let offset = 0;
    for (const c of chunks) {
      merged.set(c, offset);
      offset += c.byteLength;
    }
    return { tooLarge: false, buffer: merged.buffer };
  }

  const buf = await request.arrayBuffer();
  if (buf.byteLength > MAX_PROXY_REQUEST_BODY_BYTES) {
    return { tooLarge: true, buffer: null };
  }
  return { tooLarge: false, buffer: buf };
}

async function handleLivebookFetch(event, request, url) {
  if (url.pathname === BASE_PATH) {
    return new Response(null, {
      status: 302,
      headers: {
        Location: `${BASE_PATH}/${url.search}`,
        "Cross-Origin-Embedder-Policy": "require-corp",
        "Cross-Origin-Resource-Policy": "same-origin",
      },
    });
  }

  const explicitSid = (url.searchParams.get(P2P_PARAM) || "").trim();
  const navNonce = (url.searchParams.get(HOST_NAV_NONCE_PARAM) || "").trim();
  // Unconditionally consume single-use __lm_nav on the very first navigate request carrying it,
  // before SHIM_PATH, path validation, sandbox classification, or pre-authorized short-circuit.
  const consumedNavNonceValid =
    request.mode === "navigate" && navNonce ? consumeHostNavNonce(navNonce) : false;

  if (url.pathname === SHIM_PATH) {
    try {
      const body = await getCachedShimBytes();
      return new Response(body, {
        status: 200,
        headers: {
          "Content-Type": "application/javascript; charset=utf-8",
          "Cache-Control": "no-store",
          "X-Content-Type-Options": "nosniff",
          "Cross-Origin-Embedder-Policy": "require-corp",
          "Cross-Origin-Resource-Policy": "same-origin",
        },
      });
    } catch (err) {
      return new Response("Livebook shim unavailable", {
        status: err?.status && err.status >= 400 ? err.status : 502,
        headers: {
          "Content-Type": "text/plain; charset=utf-8",
          "Cache-Control": "no-store",
          "X-Content-Type-Options": "nosniff",
          "Cross-Origin-Embedder-Policy": "require-corp",
          "Cross-Origin-Resource-Policy": "same-origin",
        },
      });
    }
  }

  const rawStripped = url.pathname.slice(BASE_PATH.length) || "/";
  const strippedInfo = inspectDecodedPath(rawStripped);
  if (!strippedInfo.ok || strippedInfo.hasTraversal) {
    if (event.resultingClientId) hostOwnedFrames.delete(event.resultingClientId);
    return new Response("Forbidden (invalid or traversal path)", {
      status: 403,
      headers: {
        "Content-Type": "text/plain; charset=utf-8",
        "X-Content-Type-Options": "nosniff",
        "Cross-Origin-Embedder-Policy": "require-corp",
        "Cross-Origin-Resource-Policy": "same-origin",
      },
    });
  }

  // Compute sandboxed/public classification conservatively across raw and decoded forms
  // BEFORE resolveBridgeTarget so /iframe/* and /public/* can NEVER receive hostWsToken
  // or enter hostOwnedFrames.
  const {
    isIframeAsset,
    isPublicSessionAsset,
    isSandboxedPublicAsset,
  } = classifySandboxedLivebookPath(rawStripped, strippedInfo);

  const rawReqOrigin = request.headers.get("origin");
  const reqOrigin = rawReqOrigin !== null ? rawReqOrigin.trim() : "";
  const isOpaqueNullOrigin = reqOrigin === "null";
  const isSameOriginHeader = reqOrigin === self.location.origin;
  const isCrossOriginNonNull = Boolean(reqOrigin) && !isOpaqueNullOrigin && !isSameOriginHeader;

  if (isSandboxedPublicAsset && isCrossOriginNonNull) {
    if (event.resultingClientId) hostOwnedFrames.delete(event.resultingClientId);
    return new Response("Forbidden (cross-origin request to sandboxed asset blocked)", {
      status: 403,
      headers: {
        "Content-Type": "text/plain; charset=utf-8",
        "X-Content-Type-Options": "nosniff",
        "Cross-Origin-Embedder-Policy": "require-corp",
        "Cross-Origin-Resource-Policy": "same-origin",
      },
    });
  }

  const isTopLevelDocNav =
    request.mode === "navigate" && request.destination === "document";

  let { client, transport, isP2p, p2pSid, wsToken, navAuthorized } = await resolveBridgeTarget({
    explicitSid,
    referrer: request.referrer || "",
    sourceClientId: event.clientId || "",
    resultingClientId: event.resultingClientId || "",
    replacesClientId: event.replacesClientId || "",
    strippedPath: rawStripped,
    navNonceValid: consumedNavNonceValid,
    isSandboxedPublicAsset,
    strippedOk: strippedInfo.ok,
    isTopLevelDocNav,
  });

  // Sandboxed Kino iframes (/livebook/iframe/v6.html and /livebook/public/sessions/*) have opaque
  // origin and omit Referer. Only route /public/sessions/<id>/* to a P2P tab when p2pSessionToSid
  // already maps <id> (resolved above); static /iframe/* may fall back to an active P2P bridge.
  // Never fall back to getHostClient(false) when a cross-origin non-null Origin header is present.
  if (!client && !explicitSid && isSandboxedPublicAsset && !isCrossOriginNonNull) {
    client = await getHostClient(false);
    if (!client && !isPublicSessionAsset && isP2pGuestOriginAllowed()) {
      for (const [sid, entry] of p2pSidToTab.entries()) {
        const c = await self.clients.get(entry.clientId);
        if (c && isEligibleShellClient(c)) {
          client = c;
          isP2p = true;
          p2pSid = sid;
          wsToken = "";
          break;
        }
      }
    }
  }

  if (!client) {
    const msg = isP2p
      ? "<h2>P2P collaboration session disconnected</h2><p>The host browser closed sharing or the connection dropped. Ask the host for a fresh invite link.</p>"
      : '<h2>Livebook runtime is not running yet</h2><p>Open <a href="/">livemd.page</a> first to start the shared browser Linux VM.</p>';
    return new Response(
      `<!doctype html><meta charset="utf-8"><title>livemd.page</title><body style="font-family:system-ui,sans-serif;padding:40px;text-align:center;">${msg}</body>`,
      {
        status: 503,
        headers: {
          "Content-Type": "text/html; charset=utf-8",
          "Cache-Control": "no-store",
          "Cross-Origin-Embedder-Policy": "require-corp",
          "Cross-Origin-Resource-Policy": "same-origin",
        },
      }
    );
  }

  // Strip internal __p2p and __lm_nav routing params before forwarding to Livebook
  const forwardParams = new URLSearchParams(url.search);
  forwardParams.delete(P2P_PARAM);
  forwardParams.delete(HOST_NAV_NONCE_PARAM);
  const forwardSearch = forwardParams.toString();
  const strippedPath =
    (url.pathname.slice(BASE_PATH.length) || "/") + (forwardSearch ? `?${forwardSearch}` : "");

  const reqHeaders = [];
  for (const [k, v] of request.headers.entries()) {
    reqHeaders.push([k, v]);
  }

  let bodyBuf = null;
  if (request.method !== "GET" && request.method !== "HEAD") {
    const bounded = await readBoundedRequestBody(request);
    if (bounded.tooLarge) {
      return new Response("Payload Too Large", {
        status: 413,
        headers: {
          "Content-Type": "text/plain; charset=utf-8",
          "Cross-Origin-Embedder-Policy": "require-corp",
          "Cross-Origin-Resource-Policy": "same-origin",
        },
      });
    }
    bodyBuf = bounded.buffer;
  }

  // Remember sessionId -> p2pSid so sandboxed Kino v6.html module imports know which P2P room owns the session
  if (isP2p && p2pSid) {
    const sessId = extractSessionIdFromPath(strippedPath);
    if (sessId) p2pSessionToSid.set(sessId, p2pSid);
  }

  const sendHttpToClient = (targetClient) =>
    new Promise((resolve, reject) => {
      const mc = new MessageChannel();
      const timer = setTimeout(() => {
        try { mc.port1.close(); } catch {}
        try { mc.port2.close(); } catch {}
        reject(new Error("Livebook bridge timeout (65s)"));
      }, 65000);

      mc.port1.onmessage = (ev) => {
        clearTimeout(timer);
        try { mc.port1.close(); } catch {}
        resolve(ev.data);
      };

      const bodyPayload = bodyBuf && bodyBuf.byteLength > 0 ? bodyBuf : null;
      const transfer = [mc.port2];
      if (bodyPayload) transfer.push(bodyPayload);

      try {
        targetClient.postMessage(
          {
            type: "livebook-http-request",
            method: request.method,
            path: strippedPath,
            headers: reqHeaders,
            body: bodyPayload,
          },
          transfer
        );
      } catch (err) {
        clearTimeout(timer);
        try { mc.port1.close(); } catch {}
        try { mc.port2.close(); } catch {}
        reject(err);
      }
    });

  const reply = await sendHttpToClient(client);

  if (!reply || reply.error) {
    const errText = String(reply?.error || "Unknown bridge error");
    const accept = (request.headers.get("accept") || "").toLowerCase();
    const wantsHtml = request.mode === "navigate" || accept.includes("text/html");
    if (!wantsHtml) {
      return new Response(`Livebook guest error (${errText})`, {
        status: 502,
        headers: {
          "Content-Type": "text/plain; charset=utf-8",
          "Cross-Origin-Embedder-Policy": "require-corp",
          "Cross-Origin-Resource-Policy": "same-origin",
        },
      });
    }

    let isOtherTabHost = false;
    if (!isP2p) {
      try {
        const allWins = await self.clients.matchAll({ type: "window", includeUncontrolled: true });
        const appTabs = allWins.filter((w) => isEligibleHostShellClient(w));
        if (appTabs.length > 1) {
          isOtherTabHost = !event.clientId || event.clientId !== hostClientId;
        }
      } catch {}
    }

    const esc = (s) =>
      String(s || "")
        .replace(/&/g, "&amp;")
        .replace(/</g, "&lt;")
        .replace(/>/g, "&gt;")
        .replace(/"/g, "&quot;")
        .replace(/'/g, "&#39;");

    const title = isP2p
      ? "Could not reach the shared Livebook session"
      : isOtherTabHost
        ? "Livebook is not responding in the Host tab"
        : "Livebook is not responding";

    const bodyText = isP2p
      ? "The host browser Livebook server did not respond. Ask the host to check their tab, or retry in a moment."
      : isOtherTabHost
        ? "Another open livemd.page tab is currently running the shared VM, and its Livebook server did not respond. Close that other tab or open Settings in the top bar and select Take Over Here."
        : "The local Livebook server inside the browser VM could not be reached. It may still be starting or restarting. If you have another livemd.page tab open, closing the older tab can also help.";

    const retryHref = `${url.pathname}${url.search}`;

    const html =
      `<!doctype html><meta charset="utf-8"><title>${esc(title)}</title>` +
      `<body style="margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;font-family:-apple-system,BlinkMacSystemFont,Segoe UI,system-ui,sans-serif;background:#f8fafc;color:#0f172a;padding:24px;">` +
      `<div style="max-width:460px;width:100%;background:#ffffff;border:1px solid #e2e8f0;border-radius:12px;padding:24px;box-shadow:0 4px 16px rgba(15,23,42,0.06);">` +
      `<h2 style="margin:0 0 10px;font-size:17px;font-weight:600;">${esc(title)}</h2>` +
      `<p style="margin:0 0 18px;font-size:13.5px;line-height:1.55;color:#475569;">${esc(bodyText)}</p>` +
      `<div style="display:flex;gap:8px;flex-wrap:wrap;margin-bottom:14px;">` +
      `<a href="${esc(retryHref)}" style="display:inline-block;padding:8px 14px;border-radius:8px;border:1px solid #cbd5e1;background:#fff;color:#0f172a;text-decoration:none;font-size:13px;font-weight:500;">Retry</a>` +
      `</div>` +
      `<details style="font-size:12px;color:#64748b;"><summary style="cursor:pointer;">Technical details</summary>` +
      `<pre style="margin:8px 0 0;padding:10px;border-radius:8px;background:#f1f5f9;color:#334155;overflow:auto;white-space:pre-wrap;word-break:break-word;font-family:ui-monospace,SFMono-Regular,Menlo,monospace;">${esc(errText)}</pre>` +
      `</details></div>` +
      `</body>`;

    return new Response(html, {
      status: 502,
      headers: {
        "Content-Type": "text/html; charset=utf-8",
        "Cache-Control": "no-store",
        "X-Content-Type-Options": "nosniff",
        "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; base-uri 'self'; form-action 'none'",
        "Cross-Origin-Embedder-Policy": "require-corp",
        "Cross-Origin-Resource-Policy": "same-origin",
      },
    });
  }

  const status = reply.status || 200;
  const outHeaders = new Headers();
  let contentType = "";
  let contentEncoding = "";
  for (const [k, v] of reply.headers || []) {
    const rawName = String(k || "").trim();
    const lk = rawName.toLowerCase();
    if (
      !lk ||
      lk === "set-cookie" ||
      lk === "transfer-encoding" ||
      lk === "connection" ||
      lk === "keep-alive" ||
      lk === "x-frame-options" ||
      lk === "refresh" ||
      lk === "x-content-type-options" ||
      lk === "access-control-allow-origin" ||
      lk === "access-control-allow-credentials" ||
      (isSandboxedPublicAsset && lk === "content-security-policy")
    ) {
      continue;
    }
    if (lk === "content-type") {
      if (!contentType) {
        const candidateCt = String(v || "").trim();
        if (candidateCt) {
          try {
            outHeaders.set("Content-Type", candidateCt);
            contentType = outHeaders.get("Content-Type") || "";
          } catch {}
        }
      }
      continue;
    }
    if (lk === "content-encoding") contentEncoding = v;
    if (lk === "location") {
      const checked = sanitizeRedirectLocation(v, {
        isP2p,
        p2pSid,
        baseUrl: request.url,
      });
      if (!checked.ok) {
        if (event.resultingClientId) hostOwnedFrames.delete(event.resultingClientId);
        return new Response(`Forbidden (${checked.reason})`, {
          status: 403,
          headers: {
            "Content-Type": "text/plain; charset=utf-8",
            "X-Content-Type-Options": "nosniff",
            "Cross-Origin-Embedder-Policy": "require-corp",
            "Cross-Origin-Resource-Policy": "same-origin",
          },
        });
      }
      let nextLoc = checked.location;
      if (
        REDIRECT_FOLLOW_STATUSES.has(status) &&
        !isP2p &&
        !isTopLevelDocNav &&
        navAuthorized &&
        request.mode === "navigate" &&
        nextLoc.startsWith(BASE_PATH + "/")
      ) {
        const subRaw = nextLoc.slice(BASE_PATH.length).split(/[?#]/)[0] || "/";
        const subInfo = inspectDecodedPath(subRaw);
        const subClass = classifySandboxedLivebookPath(subRaw, subInfo);
        if (subInfo.ok && !subInfo.hasTraversal && !subClass.isSandboxedPublicAsset) {
          nextLoc = appendHostNavNonce(nextLoc, mintHostNavNonce());
        }
      }
      outHeaders.set("Location", nextLoc);
      continue;
    }
    try {
      outHeaders.append(rawName, v);
    } catch {}
  }

  outHeaders.set("X-Content-Type-Options", "nosniff");
  outHeaders.set("Cross-Origin-Embedder-Policy", "require-corp");
  const committedCt = outHeaders.get("Content-Type") || "";
  const hasCommaContentType = committedCt.includes(",");
  const effectiveMime = hasCommaContentType
    ? ""
    : committedCt.split(";")[0].trim().toLowerCase();
  const isDocLikeRequest =
    request.mode === "navigate" || SANDBOX_DOC_DESTINATIONS.has(request.destination || "");
  if (isSandboxedPublicAsset) {
    // Sandboxed Kino iframes run with opaque origin ("null") and import /public/sessions/* modules.
    // Cross-origin non-null Origin requests were already rejected with 403 above.
    outHeaders.set("Cross-Origin-Resource-Policy", "cross-origin");
    appendVaryHeader(outHeaders, "Origin");
    if (isOpaqueNullOrigin) {
      outHeaders.set("Access-Control-Allow-Origin", "null");
    }
    if (
      isDocLikeRequest ||
      hasCommaContentType ||
      !effectiveMime ||
      !SANDBOX_SAFE_SUBRESOURCE_MIMES.has(effectiveMime)
    ) {
      outHeaders.set("Content-Security-Policy", isIframeAsset ? "sandbox allow-scripts" : "sandbox");
    }
  } else {
    outHeaders.set("Cross-Origin-Resource-Policy", "same-origin");
  }

  // Register resultingClientId in hostOwnedFrames ONLY after confirming a 2xx response
  // on a verified, non-sandboxed nested workspace path (never on top-level docs, 3xx, /public/*, or /iframe/*).
  if (event.resultingClientId) {
    if (
      !isP2p &&
      !isTopLevelDocNav &&
      navAuthorized &&
      !isSandboxedPublicAsset &&
      status >= 200 &&
      status < 300 &&
      event.resultingClientId !== client.id
    ) {
      hostOwnedFrames.add(event.resultingClientId);
    } else {
      hostOwnedFrames.delete(event.resultingClientId);
    }
  }

  let bodyBytes = reply.body ? new Uint8Array(reply.body) : new Uint8Array(0);

  if (bodyBytes.byteLength >= 2 && contentEncoding.toLowerCase().includes("gzip")) {
    const { bytes: plainBytes, gunzipped } = await maybeGunzip(bodyBytes, contentEncoding);
    if (gunzipped) {
      bodyBytes = plainBytes;
      outHeaders.delete("Content-Encoding");
      outHeaders.set("Content-Length", String(bodyBytes.byteLength));
    }
  }

  if (
    !isSandboxedPublicAsset &&
    strippedInfo.ok &&
    !strippedInfo.hasTraversal &&
    status >= 200 &&
    status < 300 &&
    effectiveMime === "text/html" &&
    !outHeaders.has("content-encoding")
  ) {
    bodyBytes = injectShimIntoHtml(bodyBytes, transport, isP2p ? p2pSid : "", wsToken);
    outHeaders.set("Content-Length", String(bodyBytes.byteLength));
  }

  const nullBodyStatus =
    status === 204 ||
    status === 205 ||
    status === 304 ||
    (status >= 300 && status < 400 && bodyBytes.byteLength === 0);
  return new Response(nullBodyStatus ? null : bodyBytes, {
    status,
    statusText: reply.statusText || "",
    headers: outHeaders,
  });
}

self.addEventListener("fetch", (event) => {
  const url = new URL(event.request.url);
  if (url.origin !== self.location.origin) return;

  const isNestedNav =
    event.request.mode === "navigate" && event.request.destination !== "document";
  if (isNestedNav && !isAllowedNestedNavPath(url.pathname)) {
    event.respondWith(
      new Response("Forbidden (only /livebook paths may load in a nested frame)", {
        status: 403,
        headers: {
          "Content-Type": "text/plain; charset=utf-8",
          "Cross-Origin-Resource-Policy": "same-origin",
        },
      })
    );
    return;
  }

  if (url.pathname !== BASE_PATH && !url.pathname.startsWith(BASE_PATH + "/")) return;

  event.respondWith(
    handleLivebookFetch(event, event.request, url).catch((err) => {
      return new Response(`Livebook SW proxy error (${err?.message || err})`, {
        status: 502,
        headers: {
          "Content-Type": "text/plain; charset=utf-8",
          "Cross-Origin-Embedder-Policy": "require-corp",
          "Cross-Origin-Resource-Policy": "same-origin",
        },
      });
    })
  );
});
