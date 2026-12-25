// ============================================================================
// livemd.page P2P WebRTC Collaboration Guest
// Connects directly to a Host browser's Livebook over DTLS-encrypted WebRTC
// DataChannels. Boots ZERO Linux VM and touches ZERO local OPFS storage.
// Features:
//   - Pre-WebRTC approval wait (zero RTCPeerConnection or IP leak until admitted)
//   - Mutual 256-bit DTLS-fingerprint-bound authentication inside DataChannel
//   - Dedicated per-WebSocket DataChannels ("ws:<id>") with mux fallback
//   - Transparent gzip decompression & bounded static ETag cache (128 / 24 MiB)
//   - Live connection mode (LAN / P2P Direct / Relay) & RTT metrics via getStats
// ============================================================================
import { ensureServiceWorkerReady } from "../bridge/livebook_bridge.js";
import {
  ChunkReassembler,
  DEFAULT_ICE_SERVERS,
  FLAG_BIN,
  FLAG_FIN,
  FLAG_GZIP,
  FRAME_HTTP_REQ,
  FRAME_HTTP_RES,
  FRAME_WS_DATA,
  MAX_CTRL_BYTES,
  NONCE_HEX_RE,
  PRE_AUTH_MAX_CTRL_BYTES,
  ROOM_ID_RE,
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
  isGzipSupported,
  maybeGunzipBytes,
  mergeIceServers,
  randomNonceHex,
  sendFramesWithBackpressure,
  sendWithBackpressure,
  toUint8Array,
} from "./p2p_mux.js";

const SECRET_STORAGE_PREFIX = "livemd_share_key_";

function clearRoomSecretFromStorage(roomId, storage = null) {
  if (typeof roomId !== "string" || !roomId) return;
  const store = storage || (typeof sessionStorage !== "undefined" ? sessionStorage : null);
  if (!store || typeof store.removeItem !== "function") return;
  try {
    store.removeItem(`${SECRET_STORAGE_PREFIX}${roomId}`);
  } catch {}
}

function formatApprovalDeniedReason(rawReason) {
  if (rawReason === "timeout") return "Host approval timed out.";
  if (rawReason === "capacity") return "Room is full.";
  if (rawReason === "reroute") return "Session was rerouted by the host.";
  if (rawReason === "declined" || !rawReason) return "Host declined your join request.";
  return String(rawReason);
}

function formatByeReason(ctrl) {
  if (typeof ctrl?.detail === "string" && ctrl.detail.trim()) return ctrl.detail.trim();
  if (ctrl?.reason === "kicked") return "Removed by host.";
  if (ctrl?.reason === "reroute") return "Session was rerouted by the host.";
  return "Host ended the live sharing session.";
}

const utf8Enc = new TextEncoder();
const utf8Dec = new TextDecoder();

const CONNECT_TIMEOUT_MS = 25000;
const APPROVAL_WAIT_TIMEOUT_MS = 5 * 60 * 1000;
const STATS_POLL_MS = 2000;
const MAX_HTTP_RES_BYTES = 64 * 1024 * 1024;
const MAX_WS_MSG_BYTES = 8 * 1024 * 1024;

const ETAG_CACHE_MAX_ENTRIES = 128;
const ETAG_CACHE_MAX_BYTES = 24 * 1024 * 1024;
const ETAG_CACHE_MAX_ENTRY_BYTES = 6 * 1024 * 1024;

function isStaticCacheablePath(rawPath) {
  if (typeof rawPath !== "string") return false;
  return (
    rawPath.startsWith("/assets/") ||
    rawPath.startsWith("/images/") ||
    rawPath.startsWith("/favicons/") ||
    rawPath.startsWith("/iframe/")
  );
}

function getHeader(headers, targetLower) {
  if (!Array.isArray(headers)) return null;
  for (const pair of headers) {
    if (Array.isArray(pair) && typeof pair[0] === "string" && pair[0].toLowerCase() === targetLower) {
      return String(pair[1] ?? "");
    }
  }
  return null;
}

function rejectWsClientPort(clientPort, reason, code = 1008) {
  try {
    clientPort.postMessage({ type: "error", message: reason });
    clientPort.postMessage({ type: "close", code, reason, wasClean: false });
    clientPort.close();
  } catch {}
}

class EtagCache {
  constructor() {
    this.entries = new Map(); // path -> { etag, status, statusText, headers, body: Uint8Array }
    this.totalBytes = 0;
  }

  get(path) {
    const entry = this.entries.get(path);
    if (!entry) return null;
    this.entries.delete(path);
    this.entries.set(path, entry);
    return entry;
  }

  set(path, entry) {
    if (!entry || !entry.etag || !entry.body) return;
    const size = entry.body.byteLength;
    if (size > ETAG_CACHE_MAX_ENTRY_BYTES) return;
    if (this.entries.has(path)) {
      this.totalBytes -= this.entries.get(path).body.byteLength;
      this.entries.delete(path);
    }
    this.entries.set(path, entry);
    this.totalBytes += size;
    while (this.entries.size > ETAG_CACHE_MAX_ENTRIES || this.totalBytes > ETAG_CACHE_MAX_BYTES) {
      const oldestKey = this.entries.keys().next().value;
      if (oldestKey === undefined) break;
      const oldest = this.entries.get(oldestKey);
      this.entries.delete(oldestKey);
      this.totalBytes -= oldest.body.byteLength;
    }
  }

  clear() {
    this.entries.clear();
    this.totalBytes = 0;
  }
}

export function createP2pGuest({
  roomId,
  roomKeyB64,
  signalingBaseUrl,
  guestName = "Guest",
  swUrl = "/sw.js",
  shimSourceUrl = "/bridge/ws_shim.js",
  wsToken = "",
  getIframeWindow = null,
  onStatus = () => {},
  onApprovalPending = () => {},
  onApproved = () => {},
  onDisconnected = () => {},
  onMetrics = () => {},
  storage = null,
  WebSocketImpl = null,
  RTCPeerConnectionImpl = null,
}) {
  const WsCtor = WebSocketImpl || globalThis.WebSocket;
  const PcCtor = RTCPeerConnectionImpl || globalThis.RTCPeerConnection;

  const p2pSid = `p2p_${randomNonceHex(12)}`;
  const cleanGuestName = String(guestName || "Guest").trim().slice(0, 40) || "Guest";
  const expectedWsToken =
    typeof wsToken === "string" && wsToken.trim().length >= 8
      ? wsToken.trim()
      : randomNonceHex(16);

  let signalWs = null;
  let pc = null;
  let mux = null;
  let iceServers = DEFAULT_ICE_SERVERS.map((s) => ({ ...s }));
  let pingTimer = null;
  let swKeepaliveTimer = null;
  let hbTimer = null;
  let statsTimer = null;
  let connectTimer = null;
  let disconnectTimer = null;
  let signalCloseTimer = null;

  let destroyed = false;
  let approved = false;
  let offerReceived = false;
  let remoteDescSet = false;
  let pendingAuth = null;
  let lastMode = null;
  let lastRttMs = null;
  let nextStreamId = 1;
  let nextWsDcId = 1;
  let bridgeRegistered = false;

  const pendingIce = [];
  const httpWaiters = new Map(); // id -> { replyPort, meta, chunks, totalBytes, gzipped, timer, method, path, cacheHit }
  const wsMap = new Map(); // wsId -> { port, chunks } (mux fallback)
  const dedicatedWsCleanups = new Set();
  const etagCache = new EtagCache();

  function clearConnectTimer() {
    if (connectTimer) {
      clearTimeout(connectTimer);
      connectTimer = null;
    }
  }

  function resetConnectTimer(timeoutMs, reason) {
    clearConnectTimer();
    if (!Number.isFinite(timeoutMs) || timeoutMs <= 0) return;
    connectTimer = setTimeout(() => {
      connectTimer = null;
      if (!destroyed && !approved) {
        disconnect(reason);
      }
    }, timeoutMs);
    connectTimer.unref?.();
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

  function handleSwHttpRequest(msg, replyPort) {
    if (!mux || !mux.isOpen() || !approved) {
      replyPort.postMessage({ error: "Not connected to remote Livebook host" });
      replyPort.close();
      return;
    }

    const id = nextStreamId++;
    if (nextStreamId > 0x7fffffff) nextStreamId = 1;
    const method = String(msg.method || "GET").toUpperCase();
    const reqPath = typeof msg.path === "string" ? msg.path : "/";
    const outHeaders = Array.isArray(msg.headers) ? msg.headers.map(([k, v]) => [k, v]) : [];

    let cacheHit = null;
    if (method === "GET" && isStaticCacheablePath(reqPath) && !getHeader(outHeaders, "if-none-match")) {
      const hit = etagCache.get(reqPath);
      if (hit) {
        cacheHit = hit;
        outHeaders.push(["If-None-Match", hit.etag]);
      }
    }

    const bodyBytes = msg.body ? new Uint8Array(msg.body) : null;
    const hasBody = Boolean(bodyBytes && bodyBytes.byteLength > 0);

    const timer = setTimeout(() => {
      const w = httpWaiters.get(id);
      if (!w) return;
      httpWaiters.delete(id);
      try {
        w.replyPort.postMessage({ error: "P2P request timed out (60s)" });
        w.replyPort.close();
      } catch {}
    }, 60000);

    httpWaiters.set(id, {
      replyPort,
      meta: null,
      reassembler: new ChunkReassembler(MAX_HTTP_RES_BYTES),
      body: null,
      gzipped: false,
      timer,
      method,
      path: reqPath,
      cacheHit,
    });

    mux.sendCtrl({
      op: "http-req",
      id,
      method,
      path: reqPath,
      headers: outHeaders,
      hasBody,
    });
    if (hasBody) {
      mux.sendChunks(FRAME_HTTP_REQ, id, bodyBytes);
    }
  }

  function openMuxWebSocket(msg, clientPort) {
    const wsId = nextStreamId++;
    if (nextStreamId > 0x7fffffff) nextStreamId = 1;
    wsMap.set(wsId, {
      port: clientPort,
      reassembler: new ChunkReassembler(MAX_WS_MSG_BYTES),
    });

    clientPort.onmessage = (ev) => {
      const m = ev.data;
      if (!m || !mux?.isOpen()) return;
      if (m.type === "send") {
        const bytes = m.binary ? new Uint8Array(m.data) : utf8Enc.encode(String(m.data || ""));
        mux.sendChunks(FRAME_WS_DATA, wsId, bytes, m.binary ? FLAG_BIN : 0);
      } else if (m.type === "close") {
        wsMap.delete(wsId);
        mux.sendCtrl({ op: "ws-close", id: wsId, code: m.code ?? 1000, reason: m.reason || "" });
        try { clientPort.close(); } catch {}
      }
    };
    clientPort.start();

    mux.sendCtrl({
      op: "ws-open",
      id: wsId,
      path: msg.path || "/live/websocket",
      protocols: msg.protocols || [],
      origin: typeof location !== "undefined" ? location.origin : "",
    });
  }

  function handleSwWsOpen(msg, clientPort) {
    if (!mux || !mux.isOpen() || !approved || !pc) {
      rejectWsClientPort(clientPort, "Not connected to remote Livebook host", 1006);
      return;
    }

    // Prefer dedicated per-WS ordered DataChannel ("ws:<id>") to avoid head-of-line blocking
    let dc = null;
    if (typeof pc.createDataChannel === "function") {
      try {
        const dcId = nextWsDcId++;
        dc = pc.createDataChannel(`ws:${dcId}`, { ordered: true });
      } catch {
        dc = null;
      }
    }

    if (!dc) {
      openMuxWebSocket(msg, clientPort);
      return;
    }

    dc.binaryType = "arraybuffer";
    let wsClosed = false;
    let wsOpened = false;
    let sendChain = Promise.resolve();
    const reassembler = createWsFrameReassembler({ maxMessageBytes: MAX_WS_MSG_BYTES });

    const cleanup = (code = 1006, reason = "", wasClean = false) => {
      if (wsClosed) return;
      wsClosed = true;
      dedicatedWsCleanups.delete(cleanup);
      reassembler.reset();
      try {
        clientPort.postMessage({ type: "close", code, reason, wasClean });
        clientPort.close();
      } catch {}
      try { dc.close(); } catch {}
    };

    dedicatedWsCleanups.add(cleanup);

    const sendOpenHandshake = () => {
      if (wsClosed) return;
      try {
        dc.send(
          JSON.stringify({
            type: "ws-open",
            path: msg.path || "/live/websocket",
            protocols: Array.isArray(msg.protocols) ? msg.protocols : [],
          })
        );
      } catch {
        cleanup(1006, "Failed to open WebSocket channel", false);
      }
    };

    if (dc.readyState === "open") sendOpenHandshake();
    else dc.onopen = sendOpenHandshake;

    dc.onmessage = (ev) => {
      if (wsClosed) return;

      if (!wsOpened) {
        if (typeof ev.data !== "string") {
          cleanup(1002, "Unexpected binary frame before ws-opened", false);
          return;
        }
        let openReply;
        try {
          openReply = JSON.parse(ev.data);
        } catch {
          cleanup(1002, "Invalid ws-opened JSON", false);
          return;
        }
        if (openReply?.type === "ws-opened") {
          wsOpened = true;
          clientPort.onmessage = (portEv) => {
            const m = portEv.data;
            if (!m || wsClosed) return;
            if (m.type === "send") {
              const opcode = m.binary ? WS_OP.BINARY : WS_OP.TEXT;
              const payloadBytes = m.binary ? toUint8Array(m.data) : utf8Enc.encode(String(m.data || ""));
              const chunks = encodeWsChunks(opcode, payloadBytes);
              sendChain = sendChain
                .then(() => {
                  if (!wsClosed) return sendFramesWithBackpressure(dc, chunks);
                })
                .catch(() => cleanup(1006, "WebSocket send error", false));
            } else if (m.type === "close") {
              const code = m.code ?? 1000;
              const reason = m.reason || "";
              const closeChunk = encodeWsCloseChunk(code, reason);
              sendChain = sendChain
                .then(() => {
                  if (!wsClosed && dc.readyState === "open") {
                    return sendWithBackpressure(dc, closeChunk);
                  }
                })
                .catch(() => {})
                .finally(() => cleanup(code, reason, true));
            }
          };
          clientPort.start?.();
          clientPort.postMessage({ type: "open", protocol: openReply.protocol || "" });
          return;
        }
        if (openReply?.type === "ws-close") {
          cleanup(Number(openReply.code) || 1006, String(openReply.reason || ""), false);
          return;
        }
        cleanup(1002, "Unexpected WebSocket handshake message", false);
        return;
      }

      if (typeof ev.data === "string") {
        cleanup(1002, "Unexpected text frame on WebSocket channel", false);
        return;
      }

      let assembled;
      try {
        assembled = reassembler.push(ev.data);
      } catch (err) {
        cleanup(typeof err?.wsCode === "number" ? err.wsCode : 1002, String(err?.message || err), false);
        return;
      }
      if (!assembled) return;

      if (assembled.opcode === WS_OP.TEXT) {
        clientPort.postMessage({
          type: "message",
          binary: false,
          data: utf8Dec.decode(assembled.payload),
        });
      } else if (assembled.opcode === WS_OP.BINARY) {
        const buf =
          assembled.payload.byteOffset === 0 &&
          assembled.payload.byteLength === assembled.payload.buffer.byteLength
            ? assembled.payload.buffer
            : assembled.payload.buffer.slice(
                assembled.payload.byteOffset,
                assembled.payload.byteOffset + assembled.payload.byteLength
              );
        clientPort.postMessage({ type: "message", binary: true, data: buf }, [buf]);
      } else if (assembled.opcode === WS_OP.CLOSE) {
        const { code, reason } = decodeWsClosePayload(assembled.payload);
        cleanup(code, reason, true);
      }
    };

    dc.onclose = () => cleanup(1006, "WebSocket channel closed", false);
    dc.onerror = () => cleanup(1006, "WebSocket channel error", false);
  }

  const onSwMessage = (event) => {
    if (destroyed) return;
    if (event?.isTrusted !== true) return;
    if (typeof ServiceWorker !== "undefined" && !(event.source instanceof ServiceWorker)) return;
    if (event.origin && event.origin !== window.location.origin) return;
    const msg = event.data;
    if (!msg || typeof msg !== "object") return;
    if (msg.type === "livebook-bridge-probe") {
      const replyPort = event.ports?.[0];
      if (replyPort) {
        replyPort.postMessage({
          role: "p2p-guest",
          p2pSid,
          transport: "websocket",
          ...(expectedWsToken ? { wsToken: expectedWsToken } : {}),
        });
        replyPort.close();
      }
      return;
    }
    if (msg.type === "livebook-http-request" && event.ports?.[0]) {
      handleSwHttpRequest(msg, event.ports[0]);
    } else if (msg.type === "livebook-ws-open" && event.ports?.[0]) {
      const clientPort = event.ports[0];
      if (
        !expectedWsToken ||
        typeof msg.wsToken !== "string" ||
        !constantTimeEqual(msg.wsToken, expectedWsToken)
      ) {
        rejectWsClientPort(clientPort, "Missing or invalid WebSocket token", 4403);
        return;
      }
      handleSwWsOpen(msg, clientPort);
    }
  };

  const onWindowMessage = (event) => {
    if (destroyed) return;
    if (event?.isTrusted !== true) return;
    if (event.origin !== window.location.origin) return;
    const msg = event.data;
    if (!msg || typeof msg !== "object" || msg.type !== "livebook-ws-open") return;
    const clientPort = event.ports?.[0];
    if (!clientPort) return;

    if (typeof getIframeWindow === "function") {
      const expectedWin = getIframeWindow();
      if (!expectedWin || event.source !== expectedWin) {
        rejectWsClientPort(clientPort, "Unauthorized WebSocket source", 1008);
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

    if (expectedWsToken) {
      if (typeof msg.wsToken !== "string" || !constantTimeEqual(msg.wsToken, expectedWsToken)) {
        rejectWsClientPort(clientPort, "Missing or invalid WebSocket token", 1008);
        return;
      }
    } else if (typeof msg.p2pSid !== "string" || !constantTimeEqual(msg.p2pSid, p2pSid)) {
      rejectWsClientPort(clientPort, "Mismatched P2P session ID", 1008);
      return;
    }

    handleSwWsOpen(msg, clientPort);
  };

  const onControllerChange = () => {
    if (destroyed) return;
    try {
      navigator.serviceWorker.controller?.postMessage({
        type: "livebook-p2p-register",
        p2pSid,
        transport: "websocket",
        shimSourceUrl,
        ...(expectedWsToken ? { wsToken: expectedWsToken } : {}),
      });
    } catch {}
  };

  function unregisterP2pBridge() {
    if (swKeepaliveTimer) {
      clearInterval(swKeepaliveTimer);
      swKeepaliveTimer = null;
    }
    if (!bridgeRegistered) return;
    bridgeRegistered = false;
    if (typeof navigator !== "undefined" && "serviceWorker" in navigator) {
      navigator.serviceWorker.removeEventListener("message", onSwMessage);
      navigator.serviceWorker.removeEventListener("controllerchange", onControllerChange);
      try {
        navigator.serviceWorker.controller?.postMessage({ type: "livebook-p2p-unregister" });
      } catch {}
    }
    if (typeof window !== "undefined") {
      window.removeEventListener("message", onWindowMessage);
    }
  }

  async function registerP2pBridge() {
    if (destroyed) return { ok: false };
    await ensureServiceWorkerReady(swUrl);
    if (destroyed) {
      unregisterP2pBridge();
      return { ok: false };
    }
    if (!bridgeRegistered) {
      bridgeRegistered = true;
      navigator.serviceWorker.addEventListener("message", onSwMessage);
      navigator.serviceWorker.addEventListener("controllerchange", onControllerChange);
      navigator.serviceWorker.startMessages?.();
      window.addEventListener("message", onWindowMessage);
    }

    const regMsg = {
      type: "livebook-p2p-register",
      p2pSid,
      transport: "websocket",
      shimSourceUrl,
      ...(expectedWsToken ? { wsToken: expectedWsToken } : {}),
    };

    const sendReg = () =>
      new Promise((resolve) => {
        if (!navigator.serviceWorker.controller) {
          resolve({ ok: false });
          return;
        }
        const mc = new MessageChannel();
        const timer = setTimeout(() => {
          try { mc.port1.close(); } catch {}
          resolve({ ok: false });
        }, 2000);
        timer.unref?.();
        mc.port1.onmessage = (ev) => {
          clearTimeout(timer);
          mc.port1.close();
          resolve(ev.data);
        };
        navigator.serviceWorker.controller.postMessage(regMsg, [mc.port2]);
      });

    let res;
    try {
      res = await sendReg();
    } catch (err) {
      unregisterP2pBridge();
      throw err;
    }

    if (destroyed) {
      unregisterP2pBridge();
      return { ok: false };
    }

    if (swKeepaliveTimer) {
      clearInterval(swKeepaliveTimer);
      swKeepaliveTimer = null;
    }
    if (destroyed) {
      unregisterP2pBridge();
      return { ok: false };
    }
    swKeepaliveTimer = setInterval(() => {
      if (destroyed) return;
      try {
        navigator.serviceWorker.controller?.postMessage({
          type: "livebook-p2p-ping",
          p2pSid,
          transport: "websocket",
          shimSourceUrl,
          ...(expectedWsToken ? { wsToken: expectedWsToken } : {}),
        });
      } catch {}
    }, 15000);
    swKeepaliveTimer.unref?.();
    return res;
  }

  async function finishHttp(id) {
    const w = httpWaiters.get(id);
    if (!w || !w.meta) return;
    clearTimeout(w.timer);
    httpWaiters.delete(id);

    try {
      let body = w.body instanceof Uint8Array ? w.body : new Uint8Array(0);
      w.reassembler?.reset();
      const isGzip = Boolean(w.meta.gzip || w.gzipped);
      if (isGzip && body.byteLength > 0) {
        body = await maybeGunzipBytes(body, MAX_HTTP_RES_BYTES);
      }

      const status = Number(w.meta.status) || 200;
      const statusText = String(w.meta.statusText || "");
      const headers = Array.isArray(w.meta.headers) ? w.meta.headers : [];

      if (status === 304 && w.cacheHit) {
        const cachedCopy = new Uint8Array(w.cacheHit.body.byteLength);
        cachedCopy.set(w.cacheHit.body);
        const bodyBuf = cachedCopy.buffer;
        w.replyPort.postMessage(
          {
            status: w.cacheHit.status,
            statusText: w.cacheHit.statusText,
            headers: w.cacheHit.headers,
            body: bodyBuf,
          },
          [bodyBuf]
        );
        w.replyPort.close();
        return;
      }

      if (w.method === "GET" && status === 200 && isStaticCacheablePath(w.path)) {
        const etag = getHeader(headers, "etag");
        const cacheCtrl = (getHeader(headers, "cache-control") || "").toLowerCase();
        if (etag && !cacheCtrl.includes("no-store")) {
          const cachedCopy = new Uint8Array(body.byteLength);
          cachedCopy.set(body);
          etagCache.set(w.path, { etag, status, statusText, headers, body: cachedCopy });
        }
      }

      const bodyBuf =
        body.byteOffset === 0 && body.byteLength === body.buffer.byteLength
          ? body.buffer
          : body.buffer.slice(body.byteOffset, body.byteOffset + body.byteLength);
      w.replyPort.postMessage(
        {
          status,
          statusText,
          headers,
          body: bodyBuf,
        },
        [bodyBuf]
      );
      w.replyPort.close();
    } catch (err) {
      try {
        w.replyPort.postMessage({ error: String(err?.message || err) });
        w.replyPort.close();
      } catch {}
    }
  }

  async function pollStatsOnce() {
    if (destroyed || !pc || !approved) return;
    let nextMode = lastMode;
    let nextRtt = lastRttMs;
    try {
      if (typeof pc.getStats === "function") {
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

        if (activePair) {
          if (typeof activePair.currentRoundTripTime === "number" && Number.isFinite(activePair.currentRoundTripTime)) {
            nextRtt = Math.max(0, Math.round(activePair.currentRoundTripTime * 1000));
          }
          const local = candidates.get(activePair.localCandidateId);
          const remote = candidates.get(activePair.remoteCandidateId);
          if (local || remote) {
            const lt = local?.candidateType;
            const rt = remote?.candidateType;
            if (lt === "relay" || rt === "relay") nextMode = "Relay";
            else if (lt === "host" && rt === "host") nextMode = "LAN";
            else nextMode = "P2P Direct";
          }
        }
      }
    } catch {}

    lastMode = nextMode || "P2P Direct";
    lastRttMs = nextRtt;
    try {
      onMetrics({ mode: lastMode, rttMs: lastRttMs });
    } catch {}
  }

  function startStatsPolling() {
    if (statsTimer) clearInterval(statsTimer);
    void pollStatsOnce();
    statsTimer = setInterval(() => {
      void pollStatsOnce();
    }, STATS_POLL_MS);
    statsTimer.unref?.();
  }

  function attachControlDataChannel(dc) {
    mux = createDataChannelMux(dc, {
      getMaxCtrlBytes: () => (approved ? MAX_CTRL_BYTES : PRE_AUTH_MAX_CTRL_BYTES),
      onCtrl: async (ctrl) => {
        if (!ctrl || typeof ctrl !== "object" || destroyed) return;

        if (ctrl.op === "bye") {
          disconnect(formatByeReason(ctrl));
          return;
        }

        if (ctrl.op === "hb") {
          if (!approved) {
            disconnect("Unexpected pre-auth protocol message.");
            return;
          }
          mux.sendCtrl({ op: "hb-ack", ...(typeof ctrl.ts === "number" ? { ts: ctrl.ts } : {}) });
          return;
        }
        if (ctrl.op === "hb-ack") {
          if (!approved) {
            disconnect("Unexpected pre-auth protocol message.");
            return;
          }
          if (typeof ctrl.ts === "number" && lastRttMs === null) {
            lastRttMs = Math.max(0, Date.now() - ctrl.ts);
            try { onMetrics({ mode: lastMode || "P2P Direct", rttMs: lastRttMs }); } catch {}
          }
          return;
        }

        if (ctrl.op === "auth-challenge") {
          if (approved || pendingAuth) {
            disconnect("Host sent duplicate authentication challenge.", { authFailed: true });
            return;
          }
          const hostNonce = typeof ctrl.hostNonce === "string" ? ctrl.hostNonce : "";
          if (ctrl.roomId !== roomId || !NONCE_HEX_RE.test(hostNonce)) {
            disconnect("Host sent invalid authentication challenge.", { authFailed: true });
            return;
          }

          const guestFp = extractSdpFingerprints(pc?.localDescription?.sdp);
          const hostFp = extractSdpFingerprints(pc?.remoteDescription?.sdp);
          if (!guestFp || !hostFp) {
            disconnect("Authentication failed because WebRTC DTLS fingerprints are missing.", {
              authFailed: true,
            });
            return;
          }

          onStatus("Verifying invite key with host...");
          const guestNonce = randomNonceHex(32);
          pendingAuth = { hostNonce, guestNonce, hostFp, guestFp };

          let guestProof = "";
          try {
            guestProof = await computeMutualAuthProof(
              roomKeyB64,
              roomId,
              "guest",
              hostNonce,
              guestNonce,
              hostFp,
              guestFp
            );
          } catch {
            disconnect("Could not compute invite key proof.", { authFailed: true });
            return;
          }
          if (destroyed) return;

          mux.sendCtrl({
            op: "auth-hello",
            guestNonce,
            guestProof,
            name: cleanGuestName,
            gzip: isGzipSupported(),
          });
          return;
        }

        if (ctrl.op === "rejected") {
          const reason = ctrl.reason || "Host declined your join request.";
          const authFailed =
            !approved &&
            /invite key|dtls|fingerprint|authentication|binding/i.test(String(reason));
          disconnect(reason, { authFailed });
          return;
        }

        if (ctrl.op === "approved") {
          const authCtx = pendingAuth;
          pendingAuth = null;
          if (!authCtx || approved) {
            disconnect("Host verification failed.", { authFailed: true });
            return;
          }

          const currentGuestFp = extractSdpFingerprints(pc?.localDescription?.sdp);
          const currentHostFp = extractSdpFingerprints(pc?.remoteDescription?.sdp);
          const hostProof = typeof ctrl.hostProof === "string" ? ctrl.hostProof : "";
          let expectedHostProof = "";
          try {
            expectedHostProof = await computeMutualAuthProof(
              roomKeyB64,
              roomId,
              "host",
              authCtx.hostNonce,
              authCtx.guestNonce,
              authCtx.hostFp,
              authCtx.guestFp
            );
          } catch {
            expectedHostProof = "";
          }
          if (destroyed) return;

          const fpStable =
            Boolean(currentGuestFp && currentHostFp) &&
            currentGuestFp === authCtx.guestFp &&
            currentHostFp === authCtx.hostFp;
          const hostValid =
            fpStable &&
            /^[0-9a-fA-F]{64}$/.test(hostProof) &&
            Boolean(expectedHostProof) &&
            constantTimeEqual(hostProof.toLowerCase(), expectedHostProof);

          if (!hostValid) {
            disconnect("Host verification failed. Remote peer does not match the share link.", {
              authFailed: true,
            });
            return;
          }

          clearConnectTimer();
          approved = true;
          onStatus(`Connected to ${ctrl.hostName || "Host"}'s Livebook (P2P)`);

          hbTimer = setInterval(() => {
            if (mux?.isOpen()) mux.sendCtrl({ op: "hb", ts: Date.now() });
          }, 10000);
          hbTimer.unref?.();

          startStatsPolling();

          // Release signaling slot after brief trickle-ICE settle window
          signalCloseTimer = setTimeout(() => {
            signalCloseTimer = null;
            if (approved && !destroyed) {
              try { signalWs?.close(1000, "P2P established"); } catch {}
              signalWs = null;
            }
          }, 5000);
          signalCloseTimer.unref?.();

          onApproved({
            hostName: ctrl.hostName || "Host",
            route: ctrl.route || "/",
            p2pSid,
            shareMode: ctrl.shareMode || "full",
            appSlug: ctrl.appSlug || "",
          });
          return;
        }

        // Strict fail-closed drop on any non-auth control frame before mutual auth completes
        if (!approved) {
          disconnect("Unexpected pre-auth protocol message.");
          return;
        }

        if (ctrl.op === "http-res") {
          const w = httpWaiters.get(ctrl.id);
          if (!w) return;
          if (ctrl.error) {
            clearTimeout(w.timer);
            httpWaiters.delete(ctrl.id);
            w.reassembler?.reset();
            try {
              w.replyPort.postMessage({ error: ctrl.error });
              w.replyPort.close();
            } catch {}
            return;
          }
          w.meta = ctrl;
          if (ctrl.gzip) w.gzipped = true;
          if (!ctrl.hasBody) {
            w.body = new Uint8Array(0);
            void finishHttp(ctrl.id);
          } else if (w.body !== null) {
            void finishHttp(ctrl.id);
          }
          return;
        }

        if (ctrl.op === "ws-open-ok") {
          const w = wsMap.get(ctrl.id);
          if (w) w.port.postMessage({ type: "open", protocol: ctrl.protocol || "" });
          return;
        }

        if (ctrl.op === "ws-error") {
          const w = wsMap.get(ctrl.id);
          if (w) w.port.postMessage({ type: "error", message: ctrl.message || "WebSocket error" });
          return;
        }

        if (ctrl.op === "ws-close") {
          const w = wsMap.get(ctrl.id);
          if (w) {
            wsMap.delete(ctrl.id);
            w.reassembler?.reset();
            try {
              w.port.postMessage({
                type: "close",
                code: ctrl.code ?? 1000,
                reason: ctrl.reason || "",
                wasClean: Boolean(ctrl.wasClean),
              });
              w.port.close();
            } catch {}
          }
        }
      },
      onChunk: (frame) => {
        if (destroyed) return;
        if (!approved) {
          disconnect("Unexpected pre-auth data frame.");
          return;
        }

        if (frame.type === FRAME_HTTP_RES) {
          const w = httpWaiters.get(frame.streamId);
          if (!w) return;
          if (frame.flags & FLAG_GZIP) w.gzipped = true;
          let fullBody = null;
          try {
            fullBody = w.reassembler.push(frame.payload, Boolean(frame.flags & FLAG_FIN));
          } catch (err) {
            clearTimeout(w.timer);
            httpWaiters.delete(frame.streamId);
            try {
              w.replyPort.postMessage({
                error: String(err?.message || "P2P HTTP response exceeded size limit"),
              });
              w.replyPort.close();
            } catch {}
            return;
          }
          if (fullBody !== null) {
            w.body = fullBody;
            if (w.meta) void finishHttp(frame.streamId);
          }
          return;
        }

        if (frame.type === FRAME_WS_DATA) {
          const w = wsMap.get(frame.streamId);
          if (!w) return;
          let full = null;
          try {
            full = w.reassembler.push(frame.payload, Boolean(frame.flags & FLAG_FIN));
          } catch (err) {
            wsMap.delete(frame.streamId);
            const code = err?.code === "empty_chunk" ? 1002 : 1009;
            const reason = String(err?.message || "WebSocket message too large");
            try {
              w.port.postMessage({ type: "error", message: reason });
              w.port.postMessage({
                type: "close",
                code,
                reason,
                wasClean: false,
              });
              w.port.close();
            } catch {}
            mux?.sendCtrl({
              op: "ws-close",
              id: frame.streamId,
              code,
              reason,
            });
            return;
          }
          if (full !== null) {
            const isBin = Boolean(frame.flags & FLAG_BIN);
            if (isBin) {
              const buf = full.buffer.slice(full.byteOffset, full.byteOffset + full.byteLength);
              w.port.postMessage({ type: "message", binary: true, data: buf }, [buf]);
            } else {
              w.port.postMessage({ type: "message", binary: false, data: utf8Dec.decode(full) });
            }
          }
        }
      },
      onClose: () => disconnect("Host ended the live sharing session."),
    });
  }

  function createPeerConnection() {
    if (pc || destroyed) return pc;
    pc = new PcCtor({ iceServers });

    pc.onicecandidate = (iceEv) => {
      if (destroyed || !iceEv || !iceEv.candidate || !iceEv.candidate.candidate) return;
      const cand = typeof iceEv.candidate.toJSON === "function" ? iceEv.candidate.toJSON() : iceEv.candidate;
      signalSend({
        type: "signal",
        to: "host",
        payload: { type: "candidate", candidate: cand },
      });
    };

    pc.onconnectionstatechange = () => {
      if (destroyed || !pc) return;
      const st = pc.connectionState;
      if (st === "connected") {
        if (disconnectTimer) {
          clearTimeout(disconnectTimer);
          disconnectTimer = null;
        }
      } else if (st === "disconnected") {
        if (!disconnectTimer) {
          disconnectTimer = setTimeout(() => {
            if (!destroyed && pc && pc.connectionState !== "connected") {
              disconnect("P2P connection to host was lost.");
            }
          }, 15000);
          disconnectTimer.unref?.();
        }
      } else if (st === "failed" || st === "closed") {
        disconnect("P2P connection to host failed. Both browsers may be behind a strict firewall.");
      }
    };

    // Host initiates the "livemd-p2p" DataChannel; Guest receives it here
    pc.ondatachannel = (ev) => {
      const dc = ev?.channel;
      if (!dc || destroyed) return;
      if (dc.label === "livemd-p2p" && !mux) {
        attachControlDataChannel(dc);
        return;
      }
      try { dc.close(); } catch {}
    };

    return pc;
  }

  function disconnect(reason = "Disconnected from host", { authFailed = false } = {}) {
    if (destroyed) return;
    destroyed = true;
    approved = false;
    pendingAuth = null;

    if (authFailed) {
      clearRoomSecretFromStorage(roomId, storage);
    }

    clearConnectTimer();
    if (pingTimer) {
      clearInterval(pingTimer);
      pingTimer = null;
    }
    if (swKeepaliveTimer) {
      clearInterval(swKeepaliveTimer);
      swKeepaliveTimer = null;
    }
    if (hbTimer) {
      clearInterval(hbTimer);
      hbTimer = null;
    }
    if (statsTimer) {
      clearInterval(statsTimer);
      statsTimer = null;
    }
    if (disconnectTimer) {
      clearTimeout(disconnectTimer);
      disconnectTimer = null;
    }
    if (signalCloseTimer) {
      clearTimeout(signalCloseTimer);
      signalCloseTimer = null;
    }

    for (const w of httpWaiters.values()) {
      clearTimeout(w.timer);
      w.reassembler?.reset();
      try {
        w.replyPort.postMessage({ error: reason });
        w.replyPort.close();
      } catch {}
    }
    httpWaiters.clear();

    for (const w of wsMap.values()) {
      w.reassembler?.reset();
      try {
        w.port.postMessage({ type: "close", code: 1001, reason, wasClean: false });
        w.port.close();
      } catch {}
    }
    wsMap.clear();

    for (const closeWs of Array.from(dedicatedWsCleanups)) {
      try { closeWs(1001, reason, false); } catch {}
    }
    dedicatedWsCleanups.clear();

    unregisterP2pBridge();

    try { mux?.close(); } catch {}
    try { pc?.close(); } catch {}
    try { signalWs?.close(1000, reason); } catch {}
    mux = null;
    pc = null;
    signalWs = null;
    etagCache.clear();

    onDisconnected(reason, { authFailed });
  }

  async function connect() {
    if (!roomId || !ROOM_ID_RE.test(String(roomId)) || !roomKeyB64) {
      throw new Error("Invite link is missing a valid room ID or secret key (#key=...).");
    }

    onStatus("Registering local browser bridge...");
    await registerP2pBridge();
    if (destroyed) {
      unregisterP2pBridge();
      return;
    }

    let knockToken;
    let ws;
    try {
      onStatus("Connecting to signaling room...");
      knockToken = await deriveKnockToken(roomKeyB64, roomId);
      if (destroyed) {
        unregisterP2pBridge();
        return;
      }

      const wsUrl = buildSignalUrl(signalingBaseUrl, { roomId, role: "viewer" });
      ws = new WsCtor(wsUrl);
      signalWs = ws;
    } catch (err) {
      unregisterP2pBridge();
      throw err;
    }

    resetConnectTimer(CONNECT_TIMEOUT_MS, "Timed out connecting to host.");

    ws.onopen = () => {
      if (destroyed || signalWs !== ws) {
        try { ws.close(); } catch {}
        return;
      }
      signalSend({
        type: "viewer-join",
        roomId,
        knockToken,
        name: cleanGuestName,
      });
    };

    ws.onmessage = async (ev) => {
      if (destroyed || signalWs !== ws) return;
      let msg;
      try {
        msg = JSON.parse(String(ev.data));
      } catch {
        return;
      }
      if (!msg || typeof msg !== "object") return;

      if (msg.type === "joined") {
        if (msg.iceServers) {
          iceServers = mergeIceServers(msg.iceServers, DEFAULT_ICE_SERVERS);
        }
        return;
      }

      if (msg.type === "signal" && msg.from === "host" && msg.payload) {
        const payload = msg.payload;

        if (payload.type === "approval-pending") {
          if (approved || offerReceived) return;
          resetConnectTimer(APPROVAL_WAIT_TIMEOUT_MS, "Timed out waiting for host approval.");
          onStatus("Waiting for host approval...");
          try { onApprovalPending(); } catch {}
          return;
        }

        if (payload.type === "approval-denied") {
          if (approved) return;
          disconnect(formatApprovalDeniedReason(payload.reason));
          return;
        }

        if (payload.type === "offer") {
          if (offerReceived || remoteDescSet || approved) {
            disconnect("Unexpected renegotiation offer from host.");
            return;
          }
          if (typeof payload.sdp !== "string" || !extractSdpFingerprints(payload.sdp)) {
            disconnect("Host offer is missing a valid SHA-256 DTLS fingerprint.", {
              authFailed: true,
            });
            return;
          }
          // Post-approval TURN delivery from signaling server
          if (msg.iceServers && !pc) {
            iceServers = mergeIceServers(msg.iceServers, iceServers);
          }

          resetConnectTimer(CONNECT_TIMEOUT_MS, "Timed out establishing WebRTC P2P tunnel.");
          onStatus("Establishing direct WebRTC P2P tunnel...");
          createPeerConnection();
          if (!pc) return;

          try {
            offerReceived = true;
            await pc.setRemoteDescription({ type: "offer", sdp: payload.sdp });
            if (destroyed || !pc) return;
            remoteDescSet = true;
            const queued = pendingIce.splice(0);
            for (const c of queued) {
              if (destroyed || !pc) return;
              await pc.addIceCandidate(c).catch(() => {});
            }
            if (destroyed || !pc) return;
            const answer = await pc.createAnswer();
            if (destroyed || !pc) return;
            await pc.setLocalDescription(answer);
            if (destroyed || !pc) return;
            const answerSdp = pc.localDescription?.sdp || answer.sdp;
            signalSend({
              type: "signal",
              to: "host",
              payload: { type: "answer", sdp: answerSdp },
            });
          } catch (err) {
            if (!destroyed) {
              disconnect(`WebRTC negotiation failed (${err?.message || err})`);
            }
          }
          return;
        }

        if (payload.type === "candidate" && payload.candidate) {
          if (remoteDescSet && pc) {
            await pc.addIceCandidate(payload.candidate).catch(() => {});
          } else if (pendingIce.length < 128) {
            pendingIce.push(payload.candidate);
          }
          return;
        }
        return;
      }

      if (msg.type === "host-offline" || msg.type === "host-left") {
        if (!approved) {
          disconnect("Host closed the live sharing session.");
        }
        return;
      }

      if (msg.type === "kicked") {
        disconnect(msg.reason || "Removed by host.");
        return;
      }

      if (msg.type === "error") {
        if (!approved) {
          const authFailed = msg.code === "unauthorized" || msg.code === "suspended";
          disconnect(msg.message || msg.code || "Host is offline or room is no longer active.", {
            authFailed,
          });
        }
      }
    };

    ws.onerror = () => {
      if (!approved && !destroyed) {
        disconnect("Could not reach collaboration room. Check that the host is still sharing.");
      }
    };

    ws.onclose = (ev) => {
      if (pingTimer) {
        clearInterval(pingTimer);
        pingTimer = null;
      }
      if (signalWs === ws) signalWs = null;
      if (!approved && !destroyed) {
        if (ev?.code === 4403) {
          disconnect("Suspended for policy violation.", { authFailed: true });
          return;
        }
        const msg =
          ev?.code === 4003
            ? "Removed by host."
            : "Host is offline or room is no longer active.";
        disconnect(msg);
      }
    };

    pingTimer = setInterval(() => {
      signalSend({ type: "ping" });
    }, 25000);
    pingTimer.unref?.();
  }

  return {
    connect,
    disconnect,
    getP2pSid: () => p2pSid,
    getWsToken: () => expectedWsToken,
  };
}
