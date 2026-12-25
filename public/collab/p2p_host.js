// ============================================================================
// livemd.page P2P WebRTC Collaboration Host
// Shares the local Linux VM's Livebook (ports 8080/8081) peer-to-peer over
// WebRTC DataChannels. Each guest gets an isolated CookieJar so Livebook's
// built-in multiplayer editing shows distinct users, cursors, and colors.
// Guests NEVER get access to Host OPFS Files RPC, Settings, or Shell PTY.
// ============================================================================
import { CookieJar, guestHttpRequest, openGuestWebSocket } from "../bridge/livebook_bridge.js";
import {
  BYE_DRAIN_CAP_MS,
  ChunkReassembler,
  DEFAULT_ICE_SERVERS,
  FLAG_BIN,
  FLAG_FIN,
  FLAG_GZIP,
  FRAME_HTTP_REQ,
  FRAME_HTTP_RES,
  FRAME_WS_DATA,
  HTTP_TOKEN_RE,
  MAX_CTRL_BYTES,
  NONCE_HEX_RE,
  PRE_AUTH_MAX_CTRL_BYTES,
  WS_OP,
  buildSignalUrl,
  computeMutualAuthProof,
  constantTimeEqual,
  createDataChannelMux,
  createWsFrameReassembler,
  decodeWsClosePayload,
  deriveKnockToken,
  encodeWsChunks,
  encodeWsCloseChunk,
  extractSdpFingerprints,
  generateRoomCredentials,
  isValidHttpHeaderValue,
  maybeGzipBytes,
  mergeIceServers,
  randomNonceHex,
  sendFramesWithBackpressure,
  sendWithBackpressure,
  sha256Hex,
  validateWsProtocols,
  waitDataChannelDrain,
} from "./p2p_mux.js";

const utf8Enc = new TextEncoder();
const utf8Dec = new TextDecoder();
const utf8StrictDec = new TextDecoder("utf-8", { fatal: true });

export const MAX_PEERS = 10;
export const MAX_CONCURRENT_PEER_HTTP = 16;
export const MAX_PEER_WS = 12;
export const MAX_PEER_HTTP_REQ_BYTES = 16 * 1024 * 1024;
export const MAX_PEER_WS_MSG_BYTES = 8 * 1024 * 1024;
export const MAX_GUEST_HTTP_HEADERS = 128;
export const HTTP_STREAM_TIMEOUT_MS = 20000;

const MAX_PEER_ALLOWED_SESSIONS = 64;
const SESSION_ID_RE = /^[A-Za-z0-9_-]{1,128}$/;
const MAX_WS_OPEN_JSON_BYTES = 16 * 1024;
const WS_CHANNEL_LABEL_RE = /^ws:[A-Za-z0-9_-]{1,32}$/;
const APPROVAL_WAIT_TIMEOUT_MS = 5 * 60 * 1000;
const AUTH_TIMEOUT_MS = 10000;
const PEER_CONNECT_TIMEOUT_MS = 20000;
const SIGNAL_CONNECT_TIMEOUT_MS = 10000;
const SIGNAL_PING_INTERVAL_MS = 25000;
const SIGNAL_RECONNECT_DELAYS_MS = Object.freeze([1000, 2000, 4000, 8000, 15000]);
const NON_FATAL_SIGNAL_ERROR_CODES = new Set([
  "peer_not_found",
  "invalid_signal_payload",
  "awaiting_approval",
]);

const STRIP_GUEST_REQ_HEADERS = new Set([
  "host",
  "origin",
  "referer",
  "cookie",
  "connection",
  "keep-alive",
  "transfer-encoding",
  "content-length",
  "accept-encoding",
  "upgrade",
  "expect",
  "te",
  "trailer",
  "proxy-authenticate",
  "proxy-authorization",
  "proxy-connection",
  "x-forwarded-for",
  "x-forwarded-host",
  "x-forwarded-proto",
]);

const STRIP_GUEST_RES_HEADERS = new Set([
  "set-cookie",
  "connection",
  "transfer-encoding",
  "keep-alive",
  "upgrade",
  "proxy-authenticate",
  "proxy-authorization",
  "te",
  "trailer",
]);

function normalizeApprovalDeniedReason(reason) {
  if (reason === "timeout" || reason === "capacity" || reason === "reroute") return reason;
  if (typeof reason === "string") {
    const low = reason.toLowerCase();
    if (low.includes("full") || low.includes("capacity")) return "capacity";
    if (low.includes("timeout") || low.includes("timed out")) return "timeout";
    if (low.includes("reroute")) return "reroute";
  }
  return "declined";
}

function normalizeByeReason(reason) {
  if (reason === "kicked" || reason === "reroute") return reason;
  return "host-stopped";
}

function hasTurnServer(list) {
  if (!Array.isArray(list)) return false;
  for (const item of list) {
    const urls =
      typeof item?.urls === "string"
        ? [item.urls]
        : Array.isArray(item?.urls)
          ? item.urls
          : [];
    if (urls.some((u) => typeof u === "string" && /^turns?:/i.test(u.trim()))) {
      return true;
    }
  }
  return false;
}

function sanitizeHostResponseHeaders(headers) {
  if (!Array.isArray(headers)) return [];
  const out = [];
  for (const pair of headers) {
    if (!Array.isArray(pair) || pair.length < 2) continue;
    const name = String(pair[0] || "").trim();
    if (!name || STRIP_GUEST_RES_HEADERS.has(name.toLowerCase())) continue;
    out.push([name, String(pair[1] ?? "")]);
  }
  return out;
}

function escapeHtml(s) {
  return String(s ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function hasControlChars(str) {
  for (let i = 0; i < str.length; i++) {
    const c = str.charCodeAt(i);
    if (c < 0x20 || c === 0x7f) return true;
  }
  return false;
}

function checkDecodedPathPass(pathname) {
  if (hasControlChars(pathname)) {
    return { action: "deny", reason: "Malformed request path" };
  }
  if (pathname.includes("?") || pathname.includes("#")) {
    return { action: "deny", reason: "Malformed request path" };
  }
  if (pathname.includes("\\") || /%2f|%5c/i.test(pathname)) {
    return { action: "deny", reason: "Invalid path traversal" };
  }
  const segments = pathname.replace(/\/+/g, "/").split("/");
  for (const seg of segments) {
    if (!seg) continue;
    const base = seg.split(";")[0];
    if (seg === "." || seg === ".." || base === "." || base === "..") {
      return { action: "deny", reason: "Invalid path traversal" };
    }
  }
  return null;
}

function normalizeSharePathname(rawPath, maxLen = 4096) {
  if (typeof rawPath !== "string" || rawPath.length === 0 || rawPath.length > maxLen) {
    return { ok: false, reason: "Malformed request path", pathname: "", normalizedPath: "" };
  }
  if (
    hasControlChars(rawPath) ||
    rawPath.includes("#") ||
    !rawPath.startsWith("/") ||
    !/^\/[\x21-\x7e]*$/.test(rawPath)
  ) {
    return { ok: false, reason: "Malformed request path", pathname: "", normalizedPath: "" };
  }

  const qIdx = rawPath.indexOf("?");
  const rawPathname = qIdx === -1 ? rawPath : rawPath.slice(0, qIdx);
  const rawSearch = qIdx === -1 ? "" : rawPath.slice(qIdx);

  const pass0 = checkDecodedPathPass(rawPathname);
  if (pass0) return { ok: false, reason: pass0.reason, pathname: "", normalizedPath: "" };

  let current = rawPathname;
  let converged = false;
  for (let pass = 1; pass <= 4; pass++) {
    let next;
    try {
      next = decodeURIComponent(current);
    } catch {
      return { ok: false, reason: "Malformed request path", pathname: "", normalizedPath: "" };
    }
    const check = checkDecodedPathPass(next);
    if (check) return { ok: false, reason: check.reason, pathname: "", normalizedPath: "" };
    if (next === current) {
      converged = true;
      break;
    }
    current = next;
  }

  if (!converged) {
    let next;
    try {
      next = decodeURIComponent(current);
    } catch {
      return { ok: false, reason: "Malformed request path", pathname: "", normalizedPath: "" };
    }
    if (next !== current) {
      return { ok: false, reason: "Excessive URL encoding", pathname: "", normalizedPath: "" };
    }
  }

  if (!current.startsWith("/")) {
    return { ok: false, reason: "Malformed request path", pathname: "", normalizedPath: "" };
  }

  const pathname = current.replace(/\/+/g, "/");
  let encodedPathname;
  try {
    const parsedUrl = new URL(pathname, "http://local");
    if (!parsedUrl.pathname.startsWith("/")) {
      return { ok: false, reason: "Invalid URL", pathname: "", normalizedPath: "" };
    }
    encodedPathname = encodeURI(pathname);
  } catch {
    return { ok: false, reason: "Invalid URL", pathname: "", normalizedPath: "" };
  }

  const normalizedPath = `${encodedPathname}${rawSearch}`;
  if (!/^\/[\x21-\x7e]*$/.test(normalizedPath)) {
    return { ok: false, reason: "Malformed request path", pathname: "", normalizedPath: "" };
  }

  return { ok: true, reason: "", pathname, normalizedPath };
}

function hasAllowedSessionId(allowedSessionIds, sessionId) {
  if (!sessionId || !SESSION_ID_RE.test(sessionId) || !allowedSessionIds) return false;
  if (allowedSessionIds instanceof Set) return allowedSessionIds.has(sessionId);
  if (Array.isArray(allowedSessionIds)) return allowedSessionIds.includes(sessionId);
  return false;
}

// Normalize and validate a Livebook HTTP request path against the Host shareScope.
// Multi-pass URL decoding (up to 4 passes until stable) with strict fail-closed validation.
// Runs normalizeSharePathname even in full mode to block traversal, encoded slashes, and backslashes.
export function evaluateShareAccess(
  rawPath,
  { shareMode = "full", appSlug = "", allowSource = false, allowedSessionIds = null } = {}
) {
  const norm = normalizeSharePathname(rawPath, 4096);
  if (!norm.ok) {
    return { action: "deny", reason: norm.reason };
  }
  const { pathname, normalizedPath } = norm;

  if (shareMode === "full") {
    return { action: "allow", pathname, normalizedPath };
  }

  const cleanSlug = String(appSlug || "").trim();

  // Static and public assets required by Livebook Apps and Kino widgets.
  // Never allow /live/* or /socket/* over HTTP to prevent longpoll policy bypasses.
  if (
    pathname.startsWith("/assets/") ||
    pathname.startsWith("/images/") ||
    pathname.startsWith("/favicons/") ||
    pathname.startsWith("/iframe/") ||
    pathname === "/public/health"
  ) {
    return { action: "allow", pathname, normalizedPath };
  }

  // Restrict /public/sessions/<id>/* strictly to tracked shared app session IDs.
  const pubSessMatch = /^\/public\/sessions\/([A-Za-z0-9_-]{1,128})(?:\/|$)/.exec(pathname);
  if (pubSessMatch) {
    if (hasAllowedSessionId(allowedSessionIds, pubSessMatch[1])) {
      return { action: "allow", pathname, normalizedPath };
    }
    return {
      action: "deny",
      reason: "Session assets are restricted to the shared app session.",
    };
  }

  const isAppSourceRoute = /^\/apps\/[^/]+\/sessions\/[^/]+\/source(?:\/|;|$)/i.test(pathname);

  if (shareMode === "app" && cleanSlug && !cleanSlug.includes("/") && !cleanSlug.includes("..")) {
    const appBase = `/apps/${cleanSlug}`;
    if (pathname === "/" || pathname === "/apps" || pathname === "/apps/") {
      return { action: "redirect", location: appBase };
    }
    if (pathname === appBase || pathname.startsWith(`${appBase}/`)) {
      if (!allowSource && isAppSourceRoute) {
        return { action: "deny", reason: "App source viewing is disabled by host" };
      }
      return { action: "allow", pathname, normalizedPath };
    }
    return { action: "deny", reason: `This invite is restricted to the "${cleanSlug}" app only.` };
  }

  if (shareMode === "apps") {
    if (pathname === "/") {
      return { action: "redirect", location: "/apps" };
    }
    if (pathname === "/apps" || pathname.startsWith("/apps/")) {
      if (!allowSource && isAppSourceRoute) {
        return { action: "deny", reason: "App source viewing is disabled by host" };
      }
      return { action: "allow", pathname, normalizedPath };
    }
    return { action: "deny", reason: "This invite is restricted to deployed Livebook apps only." };
  }

  return { action: "deny", reason: "Forbidden by host share policy" };
}

// Validate WebSocket upgrade paths. In non-full share modes, ONLY /live/websocket and
// /socket/websocket are allowed (never /live/longpoll, /socket/longpoll, or other paths).
export function isWsPathAllowed(wsPath, scope = { shareMode: "full" }) {
  if (typeof wsPath !== "string" || wsPath.length === 0 || wsPath.length > 2048) return false;
  if (hasControlChars(wsPath) || wsPath.includes(" ") || wsPath.includes("#") || !wsPath.startsWith("/")) {
    return false;
  }
  if (!scope || scope.shareMode === "full") {
    return evaluateShareAccess(wsPath, scope).action === "allow";
  }
  const norm = normalizeSharePathname(wsPath, 2048);
  if (!norm.ok) return false;
  return norm.pathname === "/live/websocket" || norm.pathname === "/socket/websocket";
}

function isAllowedWsTopic(topic) {
  if (typeof topic !== "string" || !topic) return false;
  return (
    topic === "phoenix" ||
    topic === "js_view" ||
    (topic.startsWith("js_view:") && topic.length > 8) ||
    (topic.startsWith("lvu:") && topic.length > 4) ||
    (topic.startsWith("lv:") && topic.length > 3)
  );
}

function checkWsTargetUrl(targetUrl, scope) {
  if (typeof targetUrl !== "string" || !targetUrl.trim()) return false;
  if (hasControlChars(targetUrl)) return false;
  let u;
  try {
    u = new URL(targetUrl, "http://local");
  } catch {
    return false;
  }
  if (u.protocol !== "http:" && u.protocol !== "https:") return false;
  let p = u.pathname;
  if (p === "/livebook") p = "/";
  else if (p.startsWith("/livebook/")) p = p.slice("/livebook".length);
  const verdict = evaluateShareAccess(p, scope);
  return verdict.action === "allow";
}

function validatePayloadNavigationUrls(payload, scope) {
  if (payload.url !== undefined && payload.url !== null) {
    if (!checkWsTargetUrl(payload.url, scope)) return false;
  }
  if (payload.redirect !== undefined && payload.redirect !== null) {
    if (!checkWsTargetUrl(payload.redirect, scope)) return false;
  }
  if (payload.to !== undefined && payload.to !== null) {
    if (!checkWsTargetUrl(payload.to, scope)) return false;
  }
  return true;
}

// Inspect Phoenix V2 JSON text frames on /live/websocket and /socket/websocket to enforce
// topic allowlisting and prevent cross-app live_navigate / live_patch / live_redirect.
// Strictly fails closed on malformed JSON, disallowed topics, URL-less lv:* phx_join,
// or invalid target URLs whenever shareMode !== "full".
export function isWsClientFrameAllowed(textData, scope) {
  if (!scope || scope.shareMode === "full") return true;
  if (typeof textData !== "string") return false;
  let parsed;
  try {
    parsed = JSON.parse(textData);
  } catch {
    return false;
  }
  if (!Array.isArray(parsed) || parsed.length !== 5) return false;

  const topic = parsed[2];
  const event = parsed[3];
  const payload = parsed[4];

  if (typeof topic !== "string" || typeof event !== "string" || !event) return false;
  if (!isAllowedWsTopic(topic)) return false;
  if (!payload || typeof payload !== "object" || Array.isArray(payload)) return false;

  const isLvTopic = topic.startsWith("lv:") && topic.length > 3;

  // LiveView joins MUST declare a validated url or redirect (never permit URL-less lv:* phx_join)
  if (event === "phx_join" && isLvTopic) {
    const hasUrl = payload.url !== undefined && payload.url !== null;
    const hasRedirect = payload.redirect !== undefined && payload.redirect !== null;
    if (!hasUrl && !hasRedirect) return false;
  }

  // LiveView client navigation events MUST carry a validated url, redirect, or to target
  if (event === "live_patch" || event === "live_redirect") {
    const hasUrl = payload.url !== undefined && payload.url !== null;
    const hasRedirect = payload.redirect !== undefined && payload.redirect !== null;
    const hasTo = payload.to !== undefined && payload.to !== null;
    if (!hasUrl && !hasRedirect && !hasTo) return false;
  }

  return validatePayloadNavigationUrls(payload, scope);
}

const BLOCKED_BINARY_WS_EVENTS = new Set([
  "phx_join",
  "live_patch",
  "live_redirect",
]);

// Inspect Phoenix V2 client binary push frames when shareMode !== "full".
// Format: [kind=0, joinRefLen, refLen, topicLen, eventLen, joinRef, ref, topic, event, payload...]
// Fails closed on malformed headers, disallowed topics, or navigation/join events.
export function isWsBinaryClientFrameAllowed(rawBytes, scope) {
  if (!scope || scope.shareMode === "full") return true;
  let bytes;
  try {
    bytes =
      rawBytes instanceof Uint8Array
        ? rawBytes
        : rawBytes instanceof ArrayBuffer
          ? new Uint8Array(rawBytes)
          : ArrayBuffer.isView(rawBytes)
            ? new Uint8Array(rawBytes.buffer, rawBytes.byteOffset, rawBytes.byteLength)
            : null;
  } catch {
    return false;
  }
  if (!bytes || bytes.byteLength < 5) return false;
  if (bytes[0] !== 0) return false;

  const joinRefLen = bytes[1];
  const refLen = bytes[2];
  const topicLen = bytes[3];
  const eventLen = bytes[4];
  const headerEnd = 5 + joinRefLen + refLen + topicLen + eventLen;
  if (headerEnd > bytes.byteLength || topicLen === 0 || eventLen === 0) {
    return false;
  }

  const refStart = 5 + joinRefLen;
  const topicStart = refStart + refLen;
  const eventStart = topicStart + topicLen;
  let topic;
  let event;
  try {
    if (joinRefLen > 0) utf8StrictDec.decode(bytes.subarray(5, refStart));
    if (refLen > 0) utf8StrictDec.decode(bytes.subarray(refStart, topicStart));
    topic = utf8StrictDec.decode(bytes.subarray(topicStart, eventStart));
    event = utf8StrictDec.decode(bytes.subarray(eventStart, headerEnd));
  } catch {
    return false;
  }

  if (!isAllowedWsTopic(topic)) return false;
  if (BLOCKED_BINARY_WS_EVENTS.has(event)) return false;

  const payloadBytes = bytes.subarray(headerEnd);
  if (topic.startsWith("lv:") && payloadBytes.byteLength > 1024 * 1024) {
    return false;
  }
  if (payloadBytes.byteLength > 0 && payloadBytes.byteLength <= 1024 * 1024) {
    let firstNonWs = 0;
    while (
      firstNonWs < payloadBytes.byteLength &&
      (payloadBytes[firstNonWs] === 0x20 ||
        payloadBytes[firstNonWs] === 0x09 ||
        payloadBytes[firstNonWs] === 0x0a ||
        payloadBytes[firstNonWs] === 0x0d)
    ) {
      firstNonWs++;
    }
    if (firstNonWs < payloadBytes.byteLength && payloadBytes[firstNonWs] === 0x7b) {
      try {
        const parsed = JSON.parse(utf8StrictDec.decode(payloadBytes));
        if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
          if (!validatePayloadNavigationUrls(parsed, scope)) return false;
        }
      } catch {
        // Non-JSON raw binary payload (e.g. lvu:* upload chunk or js_view binary)
      }
    }
  }

  return true;
}

function getHeaderValue(headers, nameLower) {
  if (!Array.isArray(headers)) return "";
  for (const pair of headers) {
    if (Array.isArray(pair) && typeof pair[0] === "string" && pair[0].toLowerCase() === nameLower) {
      return String(pair[1] ?? "");
    }
  }
  return "";
}

function sanitizeGuestHeaders(headers) {
  if (!Array.isArray(headers)) return [];
  const out = [];
  for (const pair of headers) {
    if (!Array.isArray(pair) || pair.length < 2) continue;
    const name = String(pair[0] || "").trim();
    const val = String(pair[1] ?? "");
    if (!name || !HTTP_TOKEN_RE.test(name) || !isValidHttpHeaderValue(val)) continue;
    if (STRIP_GUEST_REQ_HEADERS.has(name.toLowerCase())) continue;
    out.push([name, val]);
  }
  return out;
}

async function inspectPeerStats(pc) {
  if (!pc || typeof pc.getStats !== "function") {
    return { mode: "P2P Direct", rttMs: null };
  }
  try {
    const report = await pc.getStats();
    let selectedPairId = null;
    let activePair = null;
    const candidates = new Map();

    report.forEach((stat) => {
      if (stat.type === "transport" && stat.selectedCandidatePairId) {
        selectedPairId = stat.selectedCandidatePairId;
      } else if (stat.type === "local-candidate" || stat.type === "remote-candidate") {
        candidates.set(stat.id, stat);
      }
    });

    report.forEach((stat) => {
      if (stat.type !== "candidate-pair") return;
      if (selectedPairId && stat.id === selectedPairId) {
        activePair = stat;
      } else if (!activePair && stat.state === "succeeded" && stat.nominated) {
        activePair = stat;
      } else if (!activePair && stat.state === "succeeded") {
        activePair = stat;
      }
    });

    if (!activePair) return { mode: "P2P Direct", rttMs: null };
    const rttMs =
      typeof activePair.currentRoundTripTime === "number" && Number.isFinite(activePair.currentRoundTripTime)
        ? Math.max(0, Math.round(activePair.currentRoundTripTime * 1000))
        : null;
    const local = candidates.get(activePair.localCandidateId);
    const remote = candidates.get(activePair.remoteCandidateId);
    let mode = "P2P Direct";
    if (local || remote) {
      const lt = local?.candidateType;
      const rt = remote?.candidateType;
      if (lt === "relay" || rt === "relay") mode = "Relay";
      else if (lt === "host" && rt === "host") mode = "LAN";
      else mode = "P2P Direct";
    }
    return { mode, rttMs };
  } catch {
    return { mode: "P2P Direct", rttMs: null };
  }
}

export function createP2pHost({
  vm,
  signalingBaseUrl,
  shareOrigin = "",
  usePathShareUrl = false,
  hostName = "Host",
  port = 8080,
  iframePort = 8081,
  autoApprove = false,
  shareMode = "full", // "app" | "apps" | "full"
  appSlug = "",
  allowSource = false,
  sharedSessionIds = null,
  httpStreamTimeoutMs = HTTP_STREAM_TIMEOUT_MS,
  getCurrentRoute = () => "/",
  onServerDown = null,
  onStateChange = () => {},
  onJoinRequest = () => {},
  onError = () => {},
  WebSocketImpl = null,
  RTCPeerConnectionImpl = null,
}) {
  const WsCtor = WebSocketImpl || globalThis.WebSocket;
  const PcCtor = RTCPeerConnectionImpl || globalThis.RTCPeerConnection;

  const hostHeader = typeof location !== "undefined" ? location.host : `127.0.0.1:${port}`;
  const hostOrigin = typeof location !== "undefined" ? location.origin : `http://${hostHeader}`;
  const normalizedShareOrigin = String(shareOrigin || "").trim().replace(/\/+$/, "");

  const peers = new Map(); // peerId -> GuestPeer (approved / handshaking / connected)
  const pendingPeers = new Map(); // peerId -> { peerId, name, status: "pending", joinedAt, iceServers, waitTimer }

  let roomId = "";
  let roomKeyB64 = "";
  let hostToken = "";
  let roomKnockHash = "";
  let inviteUrl = "";

  let signalWs = null;
  let pingTimer = null;
  let signalConnectTimer = null;
  let signalReconnectTimer = null;
  let signalReconnectAttempt = 0;
  let signalReadySince = 0;
  let signalMissedPongs = 0;
  let sessionGen = 0;
  let pendingStartAbort = null;
  let iceServers = DEFAULT_ICE_SERVERS.map((s) => ({ ...s }));

  let active = false;
  let stopped = true;
  let autoApproveFlag = Boolean(autoApprove);
  let displayHostName = String(hostName || "Host").slice(0, 40);
  const shareScope = {
    shareMode: shareMode === "app" || shareMode === "apps" ? shareMode : "full",
    appSlug: String(appSlug || "").trim(),
    allowSource: Boolean(allowSource),
  };

  const initialSharedSessionIds = new Set(
    Array.isArray(sharedSessionIds) || sharedSessionIds instanceof Set
      ? Array.from(sharedSessionIds).filter((id) => typeof id === "string" && SESSION_ID_RE.test(id))
      : []
  );

  function wipeCredentials() {
    roomId = "";
    roomKeyB64 = "";
    hostToken = "";
    roomKnockHash = "";
    inviteUrl = "";
  }

  function recordAllowedAppSessionId(peer, sessionId) {
    if (!peer || !peer.allowedAppSessionIds) return;
    if (typeof sessionId !== "string" || !SESSION_ID_RE.test(sessionId)) return;
    if (peer.allowedAppSessionIds.has(sessionId)) {
      peer.allowedAppSessionIds.delete(sessionId);
    }
    peer.allowedAppSessionIds.add(sessionId);
    while (peer.allowedAppSessionIds.size > MAX_PEER_ALLOWED_SESSIONS) {
      const oldest = peer.allowedAppSessionIds.keys().next().value;
      if (oldest === undefined) break;
      peer.allowedAppSessionIds.delete(oldest);
    }
  }

  function isAllowedAppSlugMatch(slug) {
    if (!slug) return false;
    if (shareScope.shareMode === "apps") return true;
    if (shareScope.shareMode === "app") return slug === shareScope.appSlug;
    return false;
  }

  function recordAppSessionsFromText(peer, text) {
    if (!peer || shareScope.shareMode === "full" || typeof text !== "string" || !text) return;
    const appSessRe = /\/apps\/([^/"'\s?#\\]+)\/sessions\/([A-Za-z0-9_-]{1,128})(?:[/"'\s?#\\]|$)/g;
    let m;
    while ((m = appSessRe.exec(text)) !== null) {
      if (isAllowedAppSlugMatch(m[1])) {
        recordAllowedAppSessionId(peer, m[2]);
      }
    }
    const pubSessRe = /\/public\/sessions\/([A-Za-z0-9_-]{1,128})\//g;
    while ((m = pubSessRe.exec(text)) !== null) {
      recordAllowedAppSessionId(peer, m[1]);
    }
  }

  function recordAppSessionsFromLocation(peer, locationHeader) {
    if (!peer || shareScope.shareMode === "full" || typeof locationHeader !== "string" || !locationHeader) {
      return;
    }
    try {
      const u = new URL(locationHeader, "http://local");
      let p = u.pathname;
      if (p.startsWith("/livebook/")) p = p.slice("/livebook".length);
      const m = /^\/apps\/([^/]+)\/sessions\/([A-Za-z0-9_-]{1,128})(?:\/|$)/.exec(p);
      if (m && isAllowedAppSlugMatch(m[1])) {
        recordAllowedAppSessionId(peer, m[2]);
      }
    } catch {}
  }

  function buildInviteUrl(id, keyB64) {
    const currentOrigin = hostOrigin.replace(/\/+$/, "");
    const targetOrigin = normalizedShareOrigin || currentOrigin;
    const usePath = Boolean(usePathShareUrl) || (normalizedShareOrigin && normalizedShareOrigin !== currentOrigin);
    if (usePath) {
      return `${targetOrigin}/s/${encodeURIComponent(id)}#key=${encodeURIComponent(keyB64)}`;
    }
    return `${targetOrigin}/?join=${encodeURIComponent(id)}#key=${encodeURIComponent(keyB64)}`;
  }

  function allocateFreshCredentials() {
    const creds = generateRoomCredentials();
    roomId = creds.roomId;
    roomKeyB64 = creds.roomKeyB64;
    hostToken = creds.hostToken;
    roomKnockHash = "";
    inviteUrl = buildInviteUrl(roomId, roomKeyB64);
  }

  function getLandingRoute() {
    if (shareScope.shareMode === "app" && shareScope.appSlug) {
      return `/apps/${shareScope.appSlug}`;
    }
    if (shareScope.shareMode === "apps") {
      return "/apps";
    }
    return getCurrentRoute() || "/";
  }

  function snapshotState() {
    const connected = [];
    const pending = [];
    for (const p of pendingPeers.values()) {
      pending.push({
        peerId: p.peerId,
        name: p.name,
        status: "pending",
        joinedAt: p.joinedAt,
      });
    }
    for (const p of peers.values()) {
      if (p.authenticated && p.status === "connected") {
        connected.push({
          peerId: p.peerId,
          name: p.name,
          status: "connected",
          joinedAt: p.joinedAt,
          mode: p.mode || null,
          rttMs: p.rttMs ?? null,
        });
      }
    }
    return {
      active: active && !stopped,
      roomId,
      inviteUrl,
      shareUrl: inviteUrl,
      hostName: displayHostName,
      autoApprove: autoApproveFlag,
      shareMode: shareScope.shareMode,
      appSlug: shareScope.appSlug,
      allowSource: shareScope.allowSource,
      connected,
      pending,
    };
  }

  function emitState() {
    onStateChange(snapshotState());
  }

  function signalSend(obj) {
    if (!signalWs || signalWs.readyState !== 1) return false;
    try {
      signalWs.send(JSON.stringify(obj));
      return true;
    } catch {
      return false;
    }
  }

  function clearSignalTimers() {
    if (pingTimer) {
      clearInterval(pingTimer);
      pingTimer = null;
    }
    if (signalConnectTimer) {
      clearTimeout(signalConnectTimer);
      signalConnectTimer = null;
    }
    if (signalReconnectTimer) {
      clearTimeout(signalReconnectTimer);
      signalReconnectTimer = null;
    }
  }

  function clearPendingEntry(peerId) {
    const entry = pendingPeers.get(peerId);
    if (!entry) return null;
    pendingPeers.delete(peerId);
    if (entry.waitTimer) {
      clearTimeout(entry.waitTimer);
      entry.waitTimer = null;
    }
    return entry;
  }

  function clearAllPendingPeers() {
    for (const entry of pendingPeers.values()) {
      if (entry.waitTimer) clearTimeout(entry.waitTimer);
    }
    pendingPeers.clear();
  }

  function cleanupPeer(peerId, { keepDcUntilDrain = false } = {}) {
    const p = peers.get(peerId);
    if (!p) return;
    p.closed = true;
    peers.delete(peerId);

    try {
      p.abortController?.abort(new Error("Peer closed"));
    } catch {}

    if (p.connectTimer) {
      clearTimeout(p.connectTimer);
      p.connectTimer = null;
    }
    if (p.authTimer) {
      clearTimeout(p.authTimer);
      p.authTimer = null;
    }
    if (p.disconnectTimer) {
      clearTimeout(p.disconnectTimer);
      p.disconnectTimer = null;
    }
    if (p.hbTimer) {
      clearInterval(p.hbTimer);
      p.hbTimer = null;
    }

    for (const w of p.wsMap.values()) {
      try {
        w.reassembler?.reset();
        w.port.postMessage({ type: "close", code: 1001, reason: "Peer closed" });
        w.port.close();
      } catch {}
    }
    p.wsMap.clear();

    for (const teardownWs of Array.from(p.wsChannelCleanups)) {
      try {
        teardownWs();
      } catch {}
    }
    p.wsChannelCleanups.clear();

    for (const item of p.httpPending.values()) {
      if (item.uploadTimer) {
        clearTimeout(item.uploadTimer);
        item.uploadTimer = null;
      }
      item.reassembler?.reset();
    }
    p.httpPending.clear();
    p.activeHttpIds.clear();
    p.cookieJar?.clear?.();

    if (keepDcUntilDrain && p.ctrlDc && p.ctrlDc.readyState === "open" && p.ctrlDc.bufferedAmount > 0) {
      p.ctrlDc.onmessage = null;
      void waitDataChannelDrain(p.ctrlDc, BYE_DRAIN_CAP_MS).finally(() => {
        try { p.mux?.close(); } catch {}
        try { p.pc?.close(); } catch {}
      });
    } else {
      try { p.mux?.close(); } catch {}
      try { p.pc?.close(); } catch {}
    }
    emitState();
  }

  async function sendByeAndClosePeer(peer, byeReason = "host-stopped", detail = "", drainCapMs = BYE_DRAIN_CAP_MS) {
    if (!peer || peer.closed) return false;
    const normalized = normalizeByeReason(byeReason);
    if (peer.authenticated && peer.mux?.isOpen()) {
      peer.closingBye = true;
      try {
        peer.mux.sendCtrlSync({
          op: "bye",
          reason: normalized,
          ...(detail ? { detail } : {}),
        });
        await peer.mux.waitDrain(drainCapMs);
      } catch {}
    }
    cleanupPeer(peer.peerId);
    return true;
  }

  function sendByeSyncAndClosePeer(peer, byeReason = "host-stopped", detail = "") {
    if (!peer || peer.closed) return false;
    const normalized = normalizeByeReason(byeReason);
    let sentBye = false;
    if (peer.authenticated && !peer.closingBye && peer.mux?.isOpen()) {
      peer.closingBye = true;
      sentBye = peer.mux.sendCtrlSync({
        op: "bye",
        reason: normalized,
        ...(detail ? { detail } : {}),
      });
    }
    cleanupPeer(peer.peerId, { keepDcUntilDrain: sentBye });
    return true;
  }

  function sendHttpStatus(peer, id, status, statusText, textBody = "") {
    if (peer.closed || !peer.mux?.isOpen()) return;
    const body = textBody ? utf8Enc.encode(textBody) : new Uint8Array(0);
    peer.mux.sendCtrl({
      op: "http-res",
      id,
      status,
      statusText,
      headers: [["Content-Type", "text/plain; charset=utf-8"]],
      hasBody: body.byteLength > 0,
    });
    if (body.byteLength > 0) {
      peer.mux.sendChunks(FRAME_HTTP_RES, id, body);
    }
  }

  async function executeGuestHttp(peer, reqMeta, bodyBytes) {
    const id = reqMeta.id;
    const reqPath = typeof reqMeta.path === "string" ? reqMeta.path : "/";
    const method = String(reqMeta.method || "GET").toUpperCase();

    if (!HTTP_TOKEN_RE.test(method)) {
      sendHttpStatus(peer, id, 400, "Bad Request", "Invalid HTTP method");
      return;
    }

    if (Array.isArray(reqMeta.headers) && reqMeta.headers.length > MAX_GUEST_HTTP_HEADERS) {
      sendHttpStatus(peer, id, 431, "Request Header Fields Too Large", "Too many HTTP request headers");
      return;
    }

    const verdict = evaluateShareAccess(reqPath, {
      ...shareScope,
      allowedSessionIds: peer.allowedAppSessionIds,
    });
    if (verdict.action === "redirect") {
      if (peer.closed || !peer.mux?.isOpen()) return;
      peer.mux.sendCtrl({
        op: "http-res",
        id,
        status: 302,
        statusText: "Found",
        headers: [["Location", verdict.location]],
        hasBody: false,
      });
      return;
    }
    if (verdict.action === "deny") {
      if (peer.closed || !peer.mux?.isOpen()) return;
      const appHome =
        shareScope.shareMode === "app" && shareScope.appSlug
          ? `/livebook/apps/${encodeURIComponent(shareScope.appSlug)}`
          : "/livebook/apps";
      const html = utf8Enc.encode(
        `<!doctype html><meta charset="utf-8"><title>Restricted App Session</title>` +
          `<body style="font-family:system-ui,sans-serif;padding:48px 24px;text-align:center;color:#0f172a;">` +
          `<h2>App-Only Shared Session</h2><p>${escapeHtml(verdict.reason)}</p>` +
          `<p><a href="${escapeHtml(appHome)}" style="color:#4f46e5;">Return to Shared App</a></p></body>`
      );
      peer.mux.sendCtrl({
        op: "http-res",
        id,
        status: 403,
        statusText: "Forbidden",
        headers: [["Content-Type", "text/html; charset=utf-8"]],
        hasBody: true,
      });
      peer.mux.sendChunks(FRAME_HTTP_RES, id, html);
      return;
    }

    if (peer.activeHttpCount >= MAX_CONCURRENT_PEER_HTTP) {
      sendHttpStatus(peer, id, 429, "Too Many Requests", "Too many concurrent HTTP requests");
      return;
    }

    peer.activeHttpCount++;
    peer.activeHttpIds.add(id);
    try {
      const targetPort = verdict.pathname.startsWith("/iframe/") ? iframePort : port;
      const cleanHeaders = sanitizeGuestHeaders(reqMeta.headers);
      const res = await guestHttpRequest(
        vm,
        targetPort,
        {
          method,
          path: verdict.normalizedPath,
          headers: cleanHeaders,
          body: bodyBytes && bodyBytes.byteLength > 0 ? bodyBytes : null,
        },
        peer.cookieJar,
        hostHeader,
        { onServerDown, signal: peer.abortController?.signal || null }
      );
      if (peer.closed || !peer.mux?.isOpen()) return;

      const rawBody = res.body instanceof Uint8Array ? res.body : new Uint8Array(res.body || 0);
      const contentType = getHeaderValue(res.headers, "content-type");
      const contentEncoding = getHeaderValue(res.headers, "content-encoding");

      // Track shared app session IDs only from Livebook responses to allowed /apps/* routes.
      if (shareScope.shareMode !== "full" && (verdict.pathname === "/apps" || verdict.pathname.startsWith("/apps/"))) {
        if (res.status >= 300 && res.status < 400) {
          recordAppSessionsFromLocation(peer, getHeaderValue(res.headers, "location"));
        } else if (res.status >= 200 && res.status < 300) {
          const directAppSess = /^\/apps\/([^/]+)\/sessions\/([A-Za-z0-9_-]{1,128})(?:\/|$)/.exec(
            verdict.pathname
          );
          if (directAppSess && isAllowedAppSlugMatch(directAppSess[1])) {
            recordAllowedAppSessionId(peer, directAppSess[2]);
          }
          const ctLower = contentType.toLowerCase();
          if (
            rawBody.byteLength > 0 &&
            rawBody.byteLength <= 2 * 1024 * 1024 &&
            (!contentEncoding || contentEncoding.trim().toLowerCase() === "identity") &&
            (ctLower.includes("text/html") || ctLower.includes("application/json") || ctLower.includes("text/plain"))
          ) {
            recordAppSessionsFromText(peer, utf8Dec.decode(rawBody));
          }
        }
      }

      const safeResHeaders = sanitizeHostResponseHeaders(res.headers);

      let outBody = rawBody;
      let gzipped = false;
      if (peer.acceptsGzip === true && rawBody.byteLength >= 1024) {
        const gzRes = await maybeGzipBytes(rawBody, { contentType, contentEncoding });
        outBody = gzRes.bytes;
        gzipped = gzRes.gzipped;
      }

      if (peer.closed || !peer.mux?.isOpen()) return;
      const hasBody = outBody.byteLength > 0;
      peer.mux.sendCtrl({
        op: "http-res",
        id,
        status: res.status,
        statusText: res.statusText,
        headers: safeResHeaders,
        hasBody,
        ...(gzipped ? { gzip: true } : {}),
      });
      if (hasBody) {
        peer.mux.sendChunks(FRAME_HTTP_RES, id, outBody, gzipped ? FLAG_GZIP : 0);
      }
    } catch (err) {
      if (peer.closed || !peer.mux?.isOpen()) return;
      peer.mux.sendCtrl({
        op: "http-res",
        id,
        error: String(err?.message || err),
      });
    } finally {
      peer.activeHttpIds.delete(id);
      peer.activeHttpCount = Math.max(0, peer.activeHttpCount - 1);
    }
  }

  // Fallback multiplexed WebSocket handler over the main "livemd-p2p" DataChannel
  function handleGuestWsOpen(peer, msg) {
    const wsId = msg.id;
    if (!Number.isSafeInteger(wsId) || wsId < 1 || wsId > 0xffffffff) {
      return;
    }
    if (peer.wsMap.has(wsId)) {
      peer.mux?.sendCtrl({
        op: "ws-close",
        id: wsId,
        code: 1008,
        reason: "Duplicate WebSocket stream ID",
        wasClean: true,
      });
      return;
    }
    const wsPath = typeof msg.path === "string" ? msg.path : "/live/websocket";
    if (!isWsPathAllowed(wsPath, shareScope)) {
      peer.mux?.sendCtrl({
        op: "ws-close",
        id: wsId,
        code: 4403,
        reason: "Restricted by host share policy",
        wasClean: true,
      });
      return;
    }
    const validProtos = validateWsProtocols(msg.protocols);
    if (validProtos === null) {
      peer.mux?.sendCtrl({
        op: "ws-close",
        id: wsId,
        code: 1008,
        reason: "Invalid WebSocket protocol",
        wasClean: true,
      });
      return;
    }
    if (peer.wsMap.size + peer.wsChannelCleanups.size >= MAX_PEER_WS) {
      peer.mux?.sendCtrl({
        op: "ws-close",
        id: wsId,
        code: 1013,
        reason: "Too many concurrent WebSockets",
        wasClean: true,
      });
      return;
    }

    const mc = new MessageChannel();
    const localPort = mc.port1;
    const entry = {
      port: localPort,
      reassembler: new ChunkReassembler(MAX_PEER_WS_MSG_BYTES),
    };
    peer.wsMap.set(wsId, entry);

    localPort.onmessage = (ev) => {
      const m = ev.data;
      if (!m || peer.closed || !peer.mux?.isOpen()) return;
      if (m.type === "open") {
        peer.mux.sendCtrl({ op: "ws-open-ok", id: wsId, protocol: m.protocol || "" });
      } else if (m.type === "message") {
        if (!m.binary && shareScope.shareMode !== "full") {
          recordAppSessionsFromText(peer, String(m.data || ""));
        }
        const bytes = m.binary ? new Uint8Array(m.data) : utf8Enc.encode(String(m.data || ""));
        peer.mux.sendChunks(FRAME_WS_DATA, wsId, bytes, m.binary ? FLAG_BIN : 0);
      } else if (m.type === "error") {
        peer.mux.sendCtrl({ op: "ws-error", id: wsId, message: m.message || "WebSocket error" });
      } else if (m.type === "close") {
        peer.wsMap.delete(wsId);
        entry.reassembler.reset();
        peer.mux.sendCtrl({
          op: "ws-close",
          id: wsId,
          code: m.code ?? 1000,
          reason: m.reason || "",
          wasClean: Boolean(m.wasClean),
        });
        try { localPort.close(); } catch {}
      }
    };
    localPort.start();

    openGuestWebSocket(
      vm,
      port,
      wsPath,
      validProtos,
      hostOrigin,
      peer.cookieJar,
      mc.port2,
      hostHeader,
      { onServerDown }
    );
  }

  // Dedicated per-WebSocket DataChannel ("ws:<id>") eliminating HTTP/Kino head-of-line blocking
  function handleDedicatedWsChannel(peer, dc) {
    dc.binaryType = "arraybuffer";

    if (peer.wsMap.size + peer.wsChannelCleanups.size >= MAX_PEER_WS) {
      const reject = () => {
        try {
          dc.send(JSON.stringify({ type: "ws-close", code: 1013, reason: "Too many concurrent WebSockets" }));
        } catch {}
        try { dc.close(); } catch {}
      };
      if (dc.readyState === "open") reject();
      else dc.onopen = reject;
      return;
    }

    let closed = false;
    let opened = false;
    let wsOpenedSent = false;
    let localPort = null;
    let sendChain = Promise.resolve();
    const reassembler = createWsFrameReassembler({ maxMessageBytes: MAX_PEER_WS_MSG_BYTES });

    function sendWsCloseJson(code, reason) {
      if (dc.readyState !== "open") return;
      try {
        dc.send(JSON.stringify({ type: "ws-close", code, reason }));
      } catch {}
    }

    const teardown = () => {
      if (closed) return;
      closed = true;
      if (handshakeTimer) {
        clearTimeout(handshakeTimer);
        handshakeTimer = null;
      }
      peer.wsChannelCleanups.delete(teardown);
      reassembler.reset();
      if (localPort) {
        try {
          localPort.postMessage({ type: "close", code: 1001, reason: "Channel closed" });
          localPort.close();
        } catch {}
        localPort = null;
      }
      try { dc.close(); } catch {}
    };

    let handshakeTimer = setTimeout(() => {
      if (!opened && !closed) {
        sendWsCloseJson(1008, "WebSocket open handshake timeout");
        teardown();
      }
    }, 5000);
    handshakeTimer.unref?.();

    peer.wsChannelCleanups.add(teardown);
    dc.onclose = () => teardown();
    dc.onerror = () => teardown();

    dc.onmessage = (ev) => {
      if (closed || peer.closed) return;

      if (!opened) {
        if (typeof ev.data !== "string") {
          sendWsCloseJson(1008, "Expected ws-open handshake JSON");
          teardown();
          return;
        }
        if (ev.data.length > MAX_WS_OPEN_JSON_BYTES || utf8Enc.encode(ev.data).byteLength > MAX_WS_OPEN_JSON_BYTES) {
          sendWsCloseJson(1009, "ws-open handshake too large");
          teardown();
          return;
        }
        let openMsg;
        try {
          openMsg = JSON.parse(ev.data);
        } catch {
          sendWsCloseJson(1008, "Invalid ws-open JSON");
          teardown();
          return;
        }
        if (!openMsg || openMsg.type !== "ws-open") {
          sendWsCloseJson(1008, "Expected ws-open message");
          teardown();
          return;
        }
        const wsPath = typeof openMsg.path === "string" ? openMsg.path : "/live/websocket";
        if (!isWsPathAllowed(wsPath, shareScope)) {
          sendWsCloseJson(4403, "Restricted by host share policy");
          teardown();
          return;
        }
        const validProtos = validateWsProtocols(openMsg.protocols);
        if (validProtos === null) {
          sendWsCloseJson(1008, "Invalid WebSocket protocol");
          teardown();
          return;
        }

        opened = true;
        if (handshakeTimer) {
          clearTimeout(handshakeTimer);
          handshakeTimer = null;
        }

        const mc = new MessageChannel();
        localPort = mc.port1;
        localPort.onmessage = (portEv) => {
          const m = portEv.data;
          if (!m || closed || peer.closed) return;
          if (m.type === "open") {
            if (dc.readyState !== "open") {
              teardown();
              return;
            }
            try {
              dc.send(JSON.stringify({ type: "ws-opened", protocol: m.protocol || "" }));
              wsOpenedSent = true;
            } catch {
              teardown();
            }
          } else if (m.type === "message") {
            if (!m.binary && shareScope.shareMode !== "full") {
              recordAppSessionsFromText(peer, String(m.data || ""));
            }
            const op = m.binary ? WS_OP.BINARY : WS_OP.TEXT;
            const bytes = m.binary ? new Uint8Array(m.data) : utf8Enc.encode(String(m.data || ""));
            const chunks = encodeWsChunks(op, bytes);
            sendChain = sendChain
              .then(() => {
                if (!closed && dc.readyState === "open") return sendFramesWithBackpressure(dc, chunks);
              })
              .catch(() => teardown());
          } else if (m.type === "close") {
            const code = m.code ?? 1000;
            const reason = m.reason || "";
            if (dc.readyState === "open") {
              sendChain = sendChain
                .then(() => {
                  if (closed || dc.readyState !== "open") return;
                  if (!wsOpenedSent) {
                    sendWsCloseJson(code, reason);
                  } else {
                    return sendWithBackpressure(dc, encodeWsCloseChunk(code, reason));
                  }
                })
                .catch(() => {})
                .finally(() => teardown());
            } else {
              teardown();
            }
          }
        };
        localPort.start();

        openGuestWebSocket(
          vm,
          port,
          wsPath,
          validProtos,
          hostOrigin,
          peer.cookieJar,
          mc.port2,
          hostHeader,
          { onServerDown }
        );
        return;
      }

      if (typeof ev.data === "string") {
        teardown();
        return;
      }

      let assembled;
      try {
        assembled = reassembler.push(ev.data);
      } catch (err) {
        const code = typeof err?.wsCode === "number" ? err.wsCode : 1002;
        if (dc.readyState === "open") {
          try { dc.send(encodeWsCloseChunk(code, String(err?.message || err))); } catch {}
        }
        teardown();
        return;
      }
      if (!assembled || !localPort) return;

      if (assembled.opcode === WS_OP.TEXT) {
        const txt = utf8Dec.decode(assembled.payload);
        if (!isWsClientFrameAllowed(txt, shareScope)) {
          if (dc.readyState === "open") {
            try { dc.send(encodeWsCloseChunk(4403, "Restricted to shared app")); } catch {}
          }
          teardown();
          return;
        }
        localPort.postMessage({ type: "send", binary: false, data: txt });
      } else if (assembled.opcode === WS_OP.BINARY) {
        if (!isWsBinaryClientFrameAllowed(assembled.payload, shareScope)) {
          if (dc.readyState === "open") {
            try { dc.send(encodeWsCloseChunk(4403, "Restricted to shared app")); } catch {}
          }
          teardown();
          return;
        }
        const buf = assembled.payload.buffer.slice(
          assembled.payload.byteOffset,
          assembled.payload.byteOffset + assembled.payload.byteLength
        );
        localPort.postMessage({ type: "send", binary: true, data: buf }, [buf]);
      } else if (assembled.opcode === WS_OP.CLOSE) {
        const { code, reason } = decodeWsClosePayload(assembled.payload);
        try {
          localPort.postMessage({ type: "close", code, reason });
        } catch {}
        teardown();
      }
    };
  }

  function attachControlDataChannel(peer, dc) {
    peer.ctrlDc = dc;
    const mux = createDataChannelMux(dc, {
      getMaxCtrlBytes: () => (peer.authenticated ? MAX_CTRL_BYTES : PRE_AUTH_MAX_CTRL_BYTES),
      onCtrl: async (msg) => {
        if (!msg || typeof msg !== "object" || peer.closed) return;

        if (msg.op === "auth-hello") {
          if (peer.authAttempted || peer.authenticated || peer.status !== "authenticating") {
            cleanupPeer(peer.peerId);
            return;
          }
          peer.authAttempted = true;

          const guestNonce = typeof msg.guestNonce === "string" ? msg.guestNonce : "";
          const guestProof = typeof msg.guestProof === "string" ? msg.guestProof : "";
          if (!NONCE_HEX_RE.test(guestNonce) || !/^[0-9a-fA-F]{64}$/.test(guestProof)) {
            mux.sendCtrl({ op: "rejected", reason: "Invalid authentication message" });
            setTimeout(() => cleanupPeer(peer.peerId), 80);
            return;
          }

          const currentHostFp = extractSdpFingerprints(peer.pc?.localDescription?.sdp);
          const currentGuestFp = extractSdpFingerprints(peer.pc?.remoteDescription?.sdp);
          if (
            !peer.hostFp ||
            !peer.guestFp ||
            currentHostFp !== peer.hostFp ||
            currentGuestFp !== peer.guestFp
          ) {
            mux.sendCtrl({ op: "rejected", reason: "DTLS fingerprint mismatch" });
            setTimeout(() => cleanupPeer(peer.peerId), 80);
            return;
          }

          let expectedGuestProof = "";
          try {
            expectedGuestProof = await computeMutualAuthProof(
              roomKeyB64,
              roomId,
              "guest",
              peer.hostNonce,
              guestNonce,
              peer.hostFp,
              peer.guestFp
            );
          } catch {
            expectedGuestProof = "";
          }
          if (peer.closed) return;

          if (!expectedGuestProof || !constantTimeEqual(guestProof.toLowerCase(), expectedGuestProof)) {
            mux.sendCtrl({ op: "rejected", reason: "Invalid invite key or DTLS binding" });
            setTimeout(() => cleanupPeer(peer.peerId), 80);
            return;
          }

          if (peer.authTimer) {
            clearTimeout(peer.authTimer);
            peer.authTimer = null;
          }

          const providedName = typeof msg.name === "string" ? msg.name.trim().slice(0, 40) : "";
          if (providedName) peer.name = providedName;
          peer.acceptsGzip = Boolean(msg.gzip);

          const hostProof = await computeMutualAuthProof(
            roomKeyB64,
            roomId,
            "host",
            peer.hostNonce,
            guestNonce,
            peer.hostFp,
            peer.guestFp
          );
          if (peer.closed) return;

          peer.authenticated = true;
          peer.status = "connected";
          peer.joinedAt = Date.now();

          mux.sendCtrl({
            op: "approved",
            hostProof,
            hostName: displayHostName,
            route: getLandingRoute(),
            shareMode: shareScope.shareMode,
            appSlug: shareScope.appSlug,
          });
          emitState();
          return;
        }

        // Strict fail-closed drop on any non-auth control frame before mutual DTLS auth completes
        if (!peer.authenticated || peer.status !== "connected") {
          cleanupPeer(peer.peerId);
          return;
        }

        if (msg.op === "hb") {
          mux.sendCtrl({ op: "hb-ack", ...(typeof msg.ts === "number" ? { ts: msg.ts } : {}) });
          return;
        }
        if (msg.op === "hb-ack") return;

        if (msg.op === "http-req") {
          const reqId = msg.id;
          if (!Number.isSafeInteger(reqId) || reqId < 1 || reqId > 0xffffffff) {
            return;
          }
          if (peer.httpPending.has(reqId) || peer.activeHttpIds.has(reqId)) {
            sendHttpStatus(peer, reqId, 400, "Bad Request", "Duplicate HTTP request ID");
            return;
          }
          if (peer.activeHttpCount + peer.httpPending.size >= MAX_CONCURRENT_PEER_HTTP) {
            sendHttpStatus(peer, reqId, 429, "Too Many Requests", "Too many concurrent HTTP requests");
            return;
          }
          if (msg.hasBody) {
            const pendingItem = {
              meta: msg,
              reassembler: new ChunkReassembler(MAX_PEER_HTTP_REQ_BYTES),
              uploadTimer: null,
            };
            if (Number.isFinite(httpStreamTimeoutMs) && httpStreamTimeoutMs > 0) {
              pendingItem.uploadTimer = setTimeout(() => {
                pendingItem.uploadTimer = null;
                if (peer.closed || peer.httpPending.get(reqId) !== pendingItem) return;
                peer.httpPending.delete(reqId);
                pendingItem.reassembler.reset();
                sendHttpStatus(peer, reqId, 408, "Request Timeout", "HTTP request upload timed out");
              }, httpStreamTimeoutMs);
              pendingItem.uploadTimer.unref?.();
            }
            peer.httpPending.set(reqId, pendingItem);
          } else {
            void executeGuestHttp(peer, msg, null);
          }
          return;
        }

        if (msg.op === "ws-open") {
          handleGuestWsOpen(peer, msg);
          return;
        }

        if (msg.op === "ws-close") {
          const wsId = msg.id;
          if (!Number.isSafeInteger(wsId) || wsId < 1 || wsId > 0xffffffff) return;
          const w = peer.wsMap.get(wsId);
          if (w) {
            peer.wsMap.delete(wsId);
            w.reassembler?.reset();
            try {
              w.port.postMessage({ type: "close", code: msg.code ?? 1000, reason: msg.reason || "" });
              w.port.close();
            } catch {}
          }
        }
      },
      onChunk: (frame) => {
        if (peer.closed) return;
        // Strict fail-closed drop on any binary data chunk before mutual auth completes
        if (!peer.authenticated || peer.status !== "connected") {
          cleanupPeer(peer.peerId);
          return;
        }

        if (frame.type === FRAME_HTTP_REQ) {
          const item = peer.httpPending.get(frame.streamId);
          if (!item) return;
          let body = null;
          try {
            body = item.reassembler.push(frame.payload, Boolean(frame.flags & FLAG_FIN));
          } catch (err) {
            if (item.uploadTimer) {
              clearTimeout(item.uploadTimer);
              item.uploadTimer = null;
            }
            peer.httpPending.delete(frame.streamId);
            const status = err?.code === "empty_chunk" ? 400 : 413;
            const statusText = status === 400 ? "Bad Request" : "Payload Too Large";
            sendHttpStatus(peer, frame.streamId, status, statusText, String(err?.message || err));
            return;
          }
          if (body !== null) {
            if (item.uploadTimer) {
              clearTimeout(item.uploadTimer);
              item.uploadTimer = null;
            }
            peer.httpPending.delete(frame.streamId);
            void executeGuestHttp(peer, item.meta, body);
          }
          return;
        }

        if (frame.type === FRAME_WS_DATA) {
          const w = peer.wsMap.get(frame.streamId);
          if (!w) return;
          let full = null;
          try {
            full = w.reassembler.push(frame.payload, Boolean(frame.flags & FLAG_FIN));
          } catch (err) {
            peer.wsMap.delete(frame.streamId);
            const code = err?.code === "empty_chunk" ? 1002 : 1009;
            const reason = String(err?.message || "WebSocket message too large");
            try {
              w.port.postMessage({ type: "close", code, reason });
              w.port.close();
            } catch {}
            peer.mux?.sendCtrl({
              op: "ws-close",
              id: frame.streamId,
              code,
              reason,
              wasClean: false,
            });
            return;
          }
          if (full !== null) {
            const isBin = Boolean(frame.flags & FLAG_BIN);
            if (isBin) {
              if (!isWsBinaryClientFrameAllowed(full, shareScope)) {
                peer.wsMap.delete(frame.streamId);
                try {
                  w.port.postMessage({ type: "close", code: 4403, reason: "Restricted by host share policy" });
                  w.port.close();
                } catch {}
                peer.mux?.sendCtrl({
                  op: "ws-close",
                  id: frame.streamId,
                  code: 4403,
                  reason: "Restricted to shared app",
                  wasClean: true,
                });
                return;
              }
              const buf = full.buffer.slice(full.byteOffset, full.byteOffset + full.byteLength);
              w.port.postMessage({ type: "send", binary: true, data: buf }, [buf]);
            } else {
              const txt = utf8Dec.decode(full);
              if (!isWsClientFrameAllowed(txt, shareScope)) {
                peer.wsMap.delete(frame.streamId);
                try {
                  w.port.postMessage({ type: "close", code: 4403, reason: "Restricted by host share policy" });
                  w.port.close();
                } catch {}
                peer.mux?.sendCtrl({
                  op: "ws-close",
                  id: frame.streamId,
                  code: 4403,
                  reason: "Restricted to shared app",
                  wasClean: true,
                });
                return;
              }
              w.port.postMessage({ type: "send", binary: false, data: txt });
            }
          }
        }
      },
      onClose: () => cleanupPeer(peer.peerId),
    });

    peer.mux = mux;
    peer.hbTimer = setInterval(() => {
      if (peer.authenticated && mux.isOpen()) mux.sendCtrl({ op: "hb", ts: Date.now() });
    }, 10000);
    peer.hbTimer.unref?.();

    const onOpen = () => {
      if (peer.closed) return;
      if (peer.connectTimer) {
        clearTimeout(peer.connectTimer);
        peer.connectTimer = null;
      }

      const hostFp = extractSdpFingerprints(peer.pc?.localDescription?.sdp);
      const guestFp = extractSdpFingerprints(peer.pc?.remoteDescription?.sdp);
      if (!hostFp || !guestFp) {
        cleanupPeer(peer.peerId);
        return;
      }

      peer.hostFp = hostFp;
      peer.guestFp = guestFp;
      peer.hostNonce = randomNonceHex(32);

      peer.authTimer = setTimeout(() => {
        if (!peer.closed && !peer.authenticated) {
          try { mux.sendCtrl({ op: "rejected", reason: "Authentication timeout" }); } catch {}
          setTimeout(() => cleanupPeer(peer.peerId), 60);
        }
      }, AUTH_TIMEOUT_MS);
      peer.authTimer.unref?.();

      if (mux.isOpen()) {
        mux.sendCtrl({ op: "auth-challenge", hostNonce: peer.hostNonce, roomId });
      }
    };

    if (dc.readyState === "open") onOpen();
    else dc.onopen = onOpen;
  }

  // Starts WebRTC ONLY AFTER explicit Host approval (or when autoApprove is true)
  function startPeerWebRtc(peerId, guestName, peerIceServers) {
    if (stopped || peers.has(peerId)) return null;

    const pc = new PcCtor({ iceServers: peerIceServers || iceServers });
    const p = {
      peerId,
      name: String(guestName || "Guest").trim().slice(0, 40) || "Guest",
      status: "authenticating",
      authenticated: false,
      authAttempted: false,
      acceptsGzip: false,
      closed: false,
      closingBye: false,
      joinedAt: Date.now(),
      pc,
      ctrlDc: null,
      mux: null,
      hostNonce: "",
      hostFp: "",
      guestFp: "",
      mode: null,
      rttMs: null,
      remoteDescSet: false,
      answerReceived: false,
      pendingIce: [],
      connectTimer: null,
      authTimer: null,
      disconnectTimer: null,
      hbTimer: null,
      abortController: typeof AbortController === "function" ? new AbortController() : null,
      cookieJar: new CookieJar(),
      allowedAppSessionIds: new Set(initialSharedSessionIds),
      activeHttpCount: 0,
      activeHttpIds: new Set(),
      httpPending: new Map(),
      wsMap: new Map(),
      wsChannelCleanups: new Set(),
    };
    peers.set(peerId, p);

    p.connectTimer = setTimeout(() => {
      if (!p.closed && !p.authenticated) {
        cleanupPeer(peerId);
      }
    }, PEER_CONNECT_TIMEOUT_MS);
    p.connectTimer.unref?.();

    pc.onicecandidate = (ev) => {
      if (p.closed || !ev || !ev.candidate || !ev.candidate.candidate) return;
      const cand = typeof ev.candidate.toJSON === "function" ? ev.candidate.toJSON() : ev.candidate;
      signalSend({
        type: "signal",
        to: peerId,
        payload: { type: "candidate", candidate: cand },
      });
    };

    pc.onconnectionstatechange = () => {
      if (p.closed) return;
      const st = pc.connectionState;
      if (st === "connected") {
        if (p.disconnectTimer) {
          clearTimeout(p.disconnectTimer);
          p.disconnectTimer = null;
        }
      } else if (st === "disconnected") {
        if (!p.disconnectTimer) {
          p.disconnectTimer = setTimeout(() => {
            if (!p.closed && pc.connectionState !== "connected") cleanupPeer(peerId);
          }, 15000);
          p.disconnectTimer.unref?.();
        }
      } else if (st === "failed" || st === "closed") {
        cleanupPeer(peerId);
      }
    };

    // Host initiates the ordered control DataChannel before creating the WebRTC offer
    const ctrlDc = pc.createDataChannel("livemd-p2p", { ordered: true });
    attachControlDataChannel(p, ctrlDc);

    // Accept dedicated per-WS DataChannels opened dynamically by authenticated guests
    pc.ondatachannel = (ev) => {
      const dc = ev?.channel;
      if (!dc) return;
      if (p.closed || !p.authenticated) {
        try { dc.close(); } catch {}
        return;
      }
      const label = String(dc.label || "");
      if (!WS_CHANNEL_LABEL_RE.test(label)) {
        try { dc.close(); } catch {}
        return;
      }
      handleDedicatedWsChannel(p, dc);
    };

    void (async () => {
      try {
        const offer = await pc.createOffer();
        if (p.closed) return;
        await pc.setLocalDescription(offer);
        if (p.closed) return;
        const sdp = pc.localDescription?.sdp || offer.sdp;
        if (!extractSdpFingerprints(sdp)) {
          cleanupPeer(peerId);
          return;
        }
        signalSend({
          type: "signal",
          to: peerId,
          payload: { type: "offer", sdp },
        });
      } catch (err) {
        if (!p.closed) {
          cleanupPeer(peerId);
          console.warn("[p2p-host] offer error:", err);
        }
      }
    })();

    return p;
  }

  function approvePeer(peerId) {
    if (stopped || !signalWs || signalWs.readyState !== 1) return false;
    const entry = clearPendingEntry(peerId);
    if (!entry) return false;
    if (peers.size >= MAX_PEERS) {
      signalSend({
        type: "signal",
        to: peerId,
        payload: { type: "approval-denied", reason: "capacity" },
      });
      emitState();
      return false;
    }
    startPeerWebRtc(peerId, entry.name, entry.iceServers);
    emitState();
    return true;
  }

  function declinePeer(peerId, reason = "declined") {
    const entry = clearPendingEntry(peerId);
    if (entry) {
      signalSend({
        type: "signal",
        to: peerId,
        payload: { type: "approval-denied", reason: normalizeApprovalDeniedReason(reason) },
      });
      emitState();
      return true;
    }
    const p = peers.get(peerId);
    if (!p) return false;
    sendByeSyncAndClosePeer(p, "kicked", typeof reason === "string" ? reason : "Removed by host.");
    return true;
  }

  function kickPeer(peerId) {
    return declinePeer(peerId, "Removed by host.");
  }

  function scheduleSignalReconnect(myGen, wsUrl) {
    if (myGen !== sessionGen || stopped || !active) return;
    if (signalReconnectTimer) {
      clearTimeout(signalReconnectTimer);
      signalReconnectTimer = null;
    }
    if (signalReconnectAttempt >= SIGNAL_RECONNECT_DELAYS_MS.length) {
      onError(
        new Error(
          "Signaling server disconnected. Connected guests stay active, but new guests cannot join until you restart sharing."
        )
      );
      return;
    }
    const delayMs = SIGNAL_RECONNECT_DELAYS_MS[signalReconnectAttempt++];
    signalReconnectTimer = setTimeout(() => {
      signalReconnectTimer = null;
      if (myGen !== sessionGen || stopped || !active) return;
      attachSignalSocket(myGen, wsUrl, { isReconnect: true });
    }, delayMs);
    signalReconnectTimer.unref?.();
  }

  function attachSignalSocket(
    myGen,
    wsUrl,
    { isReconnect = false, onReady = null, onFail = null, onAbort = null } = {}
  ) {
    clearSignalTimers();
    let ready = false;
    let closeHandled = false;
    signalMissedPongs = 0;

    let ws;
    try {
      ws = new WsCtor(wsUrl);
    } catch (err) {
      if (!isReconnect) onFail?.(err);
      else scheduleSignalReconnect(myGen, wsUrl);
      return null;
    }
    signalWs = ws;

    const connectTimer = setTimeout(() => {
      if (signalConnectTimer === connectTimer) signalConnectTimer = null;
      if (ready || closeHandled) return;
      if (myGen !== sessionGen) {
        try { ws.close(); } catch {}
        if (!isReconnect) onAbort?.(new Error("Live sharing stopped"));
        return;
      }
      try { ws.close(); } catch {}
      if (!isReconnect) onFail?.(new Error("Timed out connecting to collaboration signaling server."));
      else handleClosed();
    }, SIGNAL_CONNECT_TIMEOUT_MS);
    if (isReconnect) connectTimer.unref?.();
    signalConnectTimer = connectTimer;

    const handleClosed = (closeCode = 1006) => {
      if (closeHandled) return;
      closeHandled = true;
      clearTimeout(connectTimer);
      if (signalConnectTimer === connectTimer) signalConnectTimer = null;
      if (signalWs === ws) {
        if (pingTimer) {
          clearInterval(pingTimer);
          pingTimer = null;
        }
        signalWs = null;
      }
      if (myGen !== sessionGen) {
        if (!isReconnect && !ready) {
          onAbort?.(new Error("Live sharing stopped"));
        }
        return;
      }

      if (signalReadySince > 0 && Date.now() - signalReadySince >= 10000) {
        signalReconnectAttempt = 0;
      }
      signalReadySince = 0;

      if (!isReconnect && !ready) {
        onFail?.(new Error(`Signaling connection closed (${closeCode})`));
        return;
      }

      // NEVER drop already-connected authenticated WebRTC peers on signaling disconnect!
      if (!stopped && active) {
        let changed = false;
        if (pendingPeers.size > 0) {
          clearAllPendingPeers();
          changed = true;
        }
        for (const p of Array.from(peers.values())) {
          if (!p.authenticated) {
            cleanupPeer(p.peerId);
            changed = true;
          }
        }
        if (changed) emitState();
        scheduleSignalReconnect(myGen, wsUrl);
      }
    };

    ws.onopen = () => {
      if (myGen !== sessionGen || stopped || signalWs !== ws) {
        try { ws.close(); } catch {}
        if (myGen !== sessionGen && !isReconnect && !ready) {
          onAbort?.(new Error("Live sharing stopped"));
        }
        return;
      }
      pingTimer = setInterval(() => {
        if (myGen !== sessionGen || signalWs !== ws) return;
        if (signalMissedPongs >= 2) {
          try { ws.close(); } catch {}
          handleClosed(4000);
          return;
        }
        signalMissedPongs++;
        signalSend({ type: "ping" });
      }, SIGNAL_PING_INTERVAL_MS);
      pingTimer.unref?.();

      signalSend({
        type: "host-open",
        roomId,
        knockHash: roomKnockHash,
        hostToken,
      });
    };

    ws.onmessage = async (ev) => {
      if (myGen !== sessionGen || stopped || signalWs !== ws) return;
      let msg;
      try {
        msg = JSON.parse(String(ev.data));
      } catch {
        return;
      }
      if (!msg || typeof msg !== "object") return;

      if (msg.type === "pong") {
        signalMissedPongs = 0;
        return;
      }

      if (msg.type === "room-ready" && msg.roomId === roomId) {
        clearTimeout(connectTimer);
        if (signalConnectTimer === connectTimer) signalConnectTimer = null;
        ready = true;
        signalReadySince = Date.now();
        signalMissedPongs = 0;
        if (msg.iceServers) {
          iceServers = mergeIceServers(msg.iceServers, DEFAULT_ICE_SERVERS);
        }
        if (!isReconnect) {
          signalReconnectAttempt = 0;
          active = true;
          emitState();
          onReady?.();
        }
        return;
      }

      if (msg.type === "peer-joined" && typeof msg.peerId === "string") {
        if (!ready) return;
        const peerId = msg.peerId;
        if (peers.has(peerId) || pendingPeers.has(peerId)) return;
        const guestName = String(msg.name || "Guest").trim().slice(0, 40) || "Guest";
        if (Array.isArray(msg.iceServers) && msg.iceServers.length) {
          if (hasTurnServer(msg.iceServers) || !hasTurnServer(iceServers)) {
            iceServers = mergeIceServers(msg.iceServers, DEFAULT_ICE_SERVERS);
          }
        }
        const peerIce = iceServers;

        if (peers.size + pendingPeers.size >= MAX_PEERS) {
          signalSend({
            type: "signal",
            to: peerId,
            payload: { type: "approval-denied", reason: "capacity" },
          });
          return;
        }

        if (autoApproveFlag) {
          startPeerWebRtc(peerId, guestName, peerIce);
          emitState();
          return;
        }

        // Pre-WebRTC approval queue prevents RTCPeerConnection creation before host approval
        const entry = {
          peerId,
          name: guestName,
          status: "pending",
          joinedAt: Date.now(),
          iceServers: peerIce,
          waitTimer: null,
        };
        entry.waitTimer = setTimeout(() => {
          if (pendingPeers.get(peerId) === entry) {
            declinePeer(peerId, "timeout");
          }
        }, APPROVAL_WAIT_TIMEOUT_MS);
        entry.waitTimer.unref?.();

        pendingPeers.set(peerId, entry);
        signalSend({
          type: "signal",
          to: peerId,
          payload: { type: "approval-pending" },
        });
        emitState();
        onJoinRequest({
          peerId,
          name: guestName,
          approve: () => approvePeer(peerId),
          decline: (reason) => declinePeer(peerId, reason),
        });
        return;
      }

      if (msg.type === "signal" && typeof msg.from === "string" && msg.payload) {
        if (!ready) return;
        const peer = peers.get(msg.from);
        if (!peer || peer.closed) return;
        const payload = msg.payload;
        try {
          if (payload.type === "answer" && typeof payload.sdp === "string") {
            // Ignore stray post-auth signaling answer instead of dropping a live peer
            if (peer.authenticated) {
              return;
            }
            if (peer.answerReceived || peer.remoteDescSet) {
              cleanupPeer(msg.from);
              return;
            }
            if (!extractSdpFingerprints(payload.sdp)) {
              cleanupPeer(msg.from);
              return;
            }
            peer.answerReceived = true;
            await peer.pc.setRemoteDescription({ type: "answer", sdp: payload.sdp });
            if (peer.closed) return;
            peer.remoteDescSet = true;
            const queued = peer.pendingIce.splice(0);
            for (const c of queued) {
              if (peer.closed) return;
              await peer.pc.addIceCandidate(c).catch(() => {});
            }
          } else if (payload.type === "candidate" && payload.candidate) {
            if (peer.remoteDescSet) {
              await peer.pc.addIceCandidate(payload.candidate).catch(() => {});
            } else if (peer.pendingIce.length < 128) {
              peer.pendingIce.push(payload.candidate);
            }
          }
        } catch (err) {
          if (!peer.closed) {
            cleanupPeer(msg.from);
            console.warn("[p2p-host] signal error", err);
          }
        }
        return;
      }

      if (msg.type === "peer-left" && typeof msg.peerId === "string") {
        if (clearPendingEntry(msg.peerId)) {
          emitState();
        }
        const p = peers.get(msg.peerId);
        // Once authenticated & live over WebRTC, guest intentionally closes its signaling socket
        if (p && !p.authenticated) {
          cleanupPeer(msg.peerId);
        }
        return;
      }

      if (msg.type === "error") {
        const errCode = typeof msg.code === "string" ? msg.code : "";
        const errMsg = msg.message || errCode || "Signaling error";
        if (!isReconnect && !ready) {
          onFail?.(new Error(errMsg));
        } else if (ready && NON_FATAL_SIGNAL_ERROR_CODES.has(errCode)) {
          return;
        } else {
          onError(new Error(errMsg));
        }
      }
    };

    ws.onerror = () => {
      if (myGen !== sessionGen) {
        if (!isReconnect && !ready) {
          onAbort?.(new Error("Live sharing stopped"));
        }
        return;
      }
      if (!isReconnect && !ready) {
        onFail?.(new Error("Could not connect to collaboration signaling server."));
      }
    };

    ws.onclose = (ev) => {
      handleClosed(ev?.code ?? 1006);
    };

    return ws;
  }

  async function start() {
    if (active && !stopped) return snapshotState();
    const myGen = ++sessionGen;
    const prevAbort = pendingStartAbort;
    pendingStartAbort = null;
    prevAbort?.(new Error("Live sharing stopped"));
    const prevWs = signalWs;
    signalWs = null;
    if (prevWs) {
      try { prevWs.close(1000, "Restarting live sharing"); } catch {}
    }

    stopped = false;
    active = false;
    signalReconnectAttempt = 0;
    signalReadySince = 0;

    if (!roomId || !roomKeyB64 || !hostToken) {
      allocateFreshCredentials();
    }

    const knockToken = await deriveKnockToken(roomKeyB64, roomId);
    const knockHash = await sha256Hex(knockToken);
    if (myGen !== sessionGen || stopped) {
      throw new Error("Live sharing stopped");
    }
    roomKnockHash = knockHash;

    const wsUrl = buildSignalUrl(signalingBaseUrl, { roomId, role: "host" });

    await new Promise((resolve, reject) => {
      let settled = false;
      const abortStart = (err) => {
        if (settled) return;
        settled = true;
        if (pendingStartAbort === abortStart) pendingStartAbort = null;
        reject(err instanceof Error ? err : new Error(String(err)));
      };
      pendingStartAbort = abortStart;
      attachSignalSocket(myGen, wsUrl, {
        isReconnect: false,
        onReady: () => {
          if (settled) return;
          settled = true;
          if (pendingStartAbort === abortStart) pendingStartAbort = null;
          resolve();
        },
        onAbort: abortStart,
        onFail: (err) => {
          if (settled) return;
          settled = true;
          if (pendingStartAbort === abortStart) pendingStartAbort = null;
          if (myGen === sessionGen) {
            stopped = true;
            active = false;
            clearSignalTimers();
            wipeCredentials();
            emitState();
          }
          reject(err instanceof Error ? err : new Error(String(err)));
        },
      });
    });

    return snapshotState();
  }

  function stop() {
    sessionGen++;
    const wasActive = active || !stopped;
    stopped = true;
    active = false;
    const abortPending = pendingStartAbort;
    pendingStartAbort = null;
    clearSignalTimers();
    clearAllPendingPeers();

    for (const peer of Array.from(peers.values())) {
      sendByeSyncAndClosePeer(peer, "host-stopped");
    }

    const ws = signalWs;
    signalWs = null;
    if (ws) {
      try {
        if (ws.readyState === 1) {
          ws.send(JSON.stringify({ type: "host-close" }));
        }
      } catch {}
      try {
        ws.close(1000, "Host stopped sharing");
      } catch {}
    }

    iceServers = DEFAULT_ICE_SERVERS.map((s) => ({ ...s }));
    wipeCredentials();

    if (wasActive) emitState();
    abortPending?.(new Error("Live sharing stopped"));
  }

  async function stopWithBye(reason = "host-stopped") {
    const byeReason = normalizeByeReason(reason);
    const myGen = sessionGen;
    stopped = true;
    active = false;
    clearSignalTimers();
    clearAllPendingPeers();
    const activePeers = Array.from(peers.values());
    if (activePeers.length > 0) {
      await Promise.all(activePeers.map((peer) => sendByeAndClosePeer(peer, byeReason)));
    }
    if (myGen === sessionGen) {
      stop();
    }
  }

  async function rotateLink() {
    await stopWithBye("host-stopped");
    allocateFreshCredentials();
    return await start();
  }

  async function getConnectionStats(peerId = null) {
    if (peerId) {
      const p = peers.get(peerId);
      if (!p || !p.authenticated || p.closed) return null;
      const st = await inspectPeerStats(p.pc);
      p.mode = st.mode;
      p.rttMs = st.rttMs;
      return { peerId: p.peerId, name: p.name, mode: st.mode, rttMs: st.rttMs };
    }
    const results = [];
    for (const p of peers.values()) {
      if (!p.authenticated || p.closed) continue;
      const st = await inspectPeerStats(p.pc);
      p.mode = st.mode;
      p.rttMs = st.rttMs;
      results.push({ peerId: p.peerId, name: p.name, mode: st.mode, rttMs: st.rttMs });
    }
    const primary = results[0] || null;
    return {
      peers: results,
      mode: primary ? primary.mode : null,
      rttMs: primary ? primary.rttMs : null,
    };
  }

  return {
    start,
    stop,
    stopWithBye,
    rotateLink,
    getConnectionStats,
    approvePeer,
    declinePeer,
    kickPeer,
    setAutoApprove(val) {
      autoApproveFlag = Boolean(val);
      if (autoApproveFlag) {
        for (const peerId of Array.from(pendingPeers.keys())) {
          approvePeer(peerId);
        }
      }
      emitState();
    },
    setHostName(name) {
      displayHostName = String(name || "Host").trim().slice(0, 40) || "Host";
      emitState();
    },
    getState: snapshotState,
  };
}
