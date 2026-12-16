// ============================================================================
// livemd.page P2P WebRTC Collaboration Host
// Shares the local Linux VM's Livebook (ports 8080/8081) peer-to-peer over
// WebRTC DataChannels. Each guest gets an isolated CookieJar so Livebook's
// built-in multiplayer editing shows distinct users, cursors, and colors.
// Guests NEVER get access to Host OPFS Files RPC, Settings, or Shell PTY.
// ============================================================================
import { CookieJar, guestHttpRequest, openGuestWebSocket } from "/bridge/livebook_bridge.js";
import {
  FLAG_BIN,
  FLAG_FIN,
  FRAME_HTTP_REQ,
  FRAME_HTTP_RES,
  FRAME_WS_DATA,
  computeRoomProof,
  concatUint8Arrays,
  constantTimeEqual,
  createDataChannelMux,
  generateRoomCredentials,
  randomNonceHex,
} from "/collab/p2p_mux.js";

const utf8Enc = new TextEncoder();
const utf8Dec = new TextDecoder();

// Normalize and validate a Livebook request path against the Host's shareScope.
// Returns { action: "allow" } | { action: "redirect", location } | { action: "deny", reason }.
export function evaluateShareAccess(rawPath, { shareMode = "full", appSlug = "", allowSource = false } = {}) {
  if (shareMode === "full") return { action: "allow" };

  let decoded;
  try {
    decoded = decodeURIComponent(String(rawPath || "/"));
  } catch {
    return { action: "deny", reason: "Malformed request path" };
  }
  if (decoded.includes("..") || decoded.includes("\\")) {
    return { action: "deny", reason: "Invalid path traversal" };
  }

  let pathname;
  try {
    pathname = new URL(String(rawPath || "/"), "http://local").pathname;
  } catch {
    return { action: "deny", reason: "Invalid URL" };
  }
  pathname = pathname.replace(/\/+/g, "/");
  const cleanSlug = String(appSlug || "").trim();

  // Static & public assets required by Livebook Apps and Kino widgets
  if (
    pathname.startsWith("/assets/") ||
    pathname.startsWith("/images/") ||
    pathname.startsWith("/favicons/") ||
    pathname.startsWith("/iframe/") ||
    pathname.startsWith("/public/sessions/") ||
    pathname === "/public/health" ||
    pathname.startsWith("/live/") ||
    pathname.startsWith("/socket/")
  ) {
    return { action: "allow" };
  }

  if (shareMode === "app" && cleanSlug) {
    const appBase = `/apps/${cleanSlug}`;
    if (pathname === "/" || pathname === "/apps" || pathname === "/apps/") {
      return { action: "redirect", location: appBase };
    }
    if (pathname === appBase || pathname === `${appBase}/` || pathname.startsWith(`${appBase}/`)) {
      if (!allowSource && /^\/apps\/[^/]+\/sessions\/[^/]+\/source(?:\/|$)/.test(pathname)) {
        return { action: "deny", reason: "App source viewing is disabled by host" };
      }
      return { action: "allow" };
    }
    return { action: "deny", reason: `This invite is restricted to the "${cleanSlug}" app only.` };
  }

  if (shareMode === "apps") {
    if (pathname === "/") {
      return { action: "redirect", location: "/apps" };
    }
    if (pathname === "/apps" || pathname === "/apps/" || pathname.startsWith("/apps/")) {
      if (!allowSource && /^\/apps\/[^/]+\/sessions\/[^/]+\/source(?:\/|$)/.test(pathname)) {
        return { action: "deny", reason: "App source viewing is disabled by host" };
      }
      return { action: "allow" };
    }
    return { action: "deny", reason: "This invite is restricted to deployed Livebook apps only." };
  }

  return { action: "deny", reason: "Forbidden by host share policy" };
}

// Inspect Phoenix LiveView phx_join messages on /live/websocket to prevent cross-app live_navigate
export function isWsClientFrameAllowed(textData, scope) {
  if (!scope || scope.shareMode === "full") return true;
  if (typeof textData !== "string" || !textData.includes("phx_join")) return true;
  try {
    const parsed = JSON.parse(textData);
    if (!Array.isArray(parsed) || parsed[3] !== "phx_join") return true;
    const payload = parsed[4];
    const targetUrl = payload?.url || payload?.redirect;
    if (!targetUrl) return true;
    let p = new URL(targetUrl, "http://local").pathname;
    if (p === "/livebook") p = "/";
    else if (p.startsWith("/livebook/")) p = p.slice("/livebook".length);
    const verdict = evaluateShareAccess(p, scope);
    return verdict.action === "allow";
  } catch {
    return true;
  }
}

export function createP2pHost({
  vm,
  signalingBaseUrl,
  hostName = "Host",
  port = 8080,
  iframePort = 8081,
  autoApprove = false,
  shareMode = "full", // "app" | "apps" | "full"
  appSlug = "",
  allowSource = false,
  getCurrentRoute = () => "/",
  onServerDown = null,
  onStateChange = () => {},
  onJoinRequest = () => {},
  onError = () => {},
}) {
  const { roomId, roomKeyB64 } = generateRoomCredentials();
  const hostHeader = typeof location !== "undefined" ? location.host : `127.0.0.1:${port}`;
  const peers = new Map(); // peerId -> GuestPeer
  let signalWs = null;
  let pingTimer = null;
  let iceServers = [
    { urls: "stun:stun.cloudflare.com:3478" },
    { urls: "stun:stun.l.google.com:19302" },
  ];
  let stopped = false;
  let autoApproveFlag = Boolean(autoApprove);
  let displayHostName = String(hostName || "Host").slice(0, 40);
  const shareScope = {
    shareMode: shareMode === "app" || shareMode === "apps" ? shareMode : "full",
    appSlug: String(appSlug || "").trim(),
    allowSource: Boolean(allowSource),
  };

  function getLandingRoute() {
    if (shareScope.shareMode === "app" && shareScope.appSlug) {
      return `/apps/${shareScope.appSlug}`;
    }
    if (shareScope.shareMode === "apps") {
      return "/apps";
    }
    return getCurrentRoute() || "/";
  }

  const inviteUrl = `${location.origin}/?join=${encodeURIComponent(roomId)}#key=${encodeURIComponent(roomKeyB64)}`;

  function snapshotState() {
    const connected = [];
    const pending = [];
    for (const p of peers.values()) {
      const info = {
        peerId: p.peerId,
        name: p.name,
        status: p.status,
        joinedAt: p.joinedAt,
      };
      if (p.status === "connected") connected.push(info);
      else if (p.status === "pending") pending.push(info);
    }
    return {
      active: !stopped,
      roomId,
      inviteUrl,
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
    if (!signalWs || signalWs.readyState !== WebSocket.OPEN) return;
    try {
      signalWs.send(JSON.stringify(obj));
    } catch {}
  }

  function cleanupPeer(peerId) {
    const p = peers.get(peerId);
    if (!p) return;
    peers.delete(peerId);
    if (p.disconnectTimer) {
      clearTimeout(p.disconnectTimer);
      p.disconnectTimer = null;
    }
    if (p.hbTimer) {
      clearInterval(p.hbTimer);
      p.hbTimer = null;
    }
    for (const w of p.wsMap.values()) {
      try { w.port.postMessage({ type: "close", code: 1001, reason: "Peer closed" }); w.port.close(); } catch {}
    }
    p.wsMap.clear();
    p.httpPending.clear();
    try { p.mux?.close(); } catch {}
    try { p.pc?.close(); } catch {}
    emitState();
  }

  function approvePeer(peerId) {
    const p = peers.get(peerId);
    if (!p || p.status !== "pending" || !p.mux?.isOpen()) return false;
    p.status = "connected";
    p.joinedAt = Date.now();
    p.mux.sendCtrl({
      op: "approved",
      hostName: displayHostName,
      route: getLandingRoute(),
      shareMode: shareScope.shareMode,
      appSlug: shareScope.appSlug,
    });
    emitState();
    return true;
  }

  function declinePeer(peerId, reason = "Host declined your join request") {
    const p = peers.get(peerId);
    if (!p) return;
    try {
      p.mux?.sendCtrl({ op: "rejected", reason });
    } catch {}
    signalSend({ type: "kick", to: peerId, reason });
    setTimeout(() => cleanupPeer(peerId), 80);
  }

  function kickPeer(peerId) {
    declinePeer(peerId, "Removed by host");
  }

  async function executeGuestHttp(peer, reqMeta, bodyBytes) {
    const id = reqMeta.id;
    const reqPath = reqMeta.path || "/";
    const verdict = evaluateShareAccess(reqPath, shareScope);
    if (verdict.action === "redirect") {
      if (!peer.mux?.isOpen()) return;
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
      if (!peer.mux?.isOpen()) return;
      const appHome = shareScope.shareMode === "app" && shareScope.appSlug ? `/livebook/apps/${shareScope.appSlug}` : "/livebook/apps";
      const html = utf8Enc.encode(
        `<!doctype html><meta charset="utf-8"><title>Restricted App Session</title>` +
          `<body style="font-family:system-ui,sans-serif;padding:48px 24px;text-align:center;color:#0f172a;">` +
          `<h2>App-Only Shared Session</h2><p>${verdict.reason}</p>` +
          `<p><a href="${appHome}" style="color:#4f46e5;">Return to Shared App</a></p></body>`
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

    try {
      const targetPort = reqPath.startsWith("/iframe/") ? iframePort : port;
      const res = await guestHttpRequest(
        vm,
        targetPort,
        {
          method: reqMeta.method || "GET",
          path: reqPath,
          headers: reqMeta.headers || [],
          body: bodyBytes && bodyBytes.byteLength > 0 ? bodyBytes : null,
        },
        peer.cookieJar,
        hostHeader,
        { onServerDown }
      );
      if (!peer.mux?.isOpen()) return;
      const hasBody = res.body && res.body.byteLength > 0;
      peer.mux.sendCtrl({
        op: "http-res",
        id,
        status: res.status,
        statusText: res.statusText,
        headers: res.headers,
        hasBody,
      });
      if (hasBody) {
        peer.mux.sendChunks(FRAME_HTTP_RES, id, res.body);
      }
    } catch (err) {
      if (!peer.mux?.isOpen()) return;
      peer.mux.sendCtrl({
        op: "http-res",
        id,
        error: String(err?.message || err),
      });
    }
  }

  function handleGuestWsOpen(peer, msg) {
    const wsId = msg.id;
    const wsPath = msg.path || "/live/websocket";
    if (
      shareScope.shareMode !== "full" &&
      !wsPath.startsWith("/live/websocket") &&
      !wsPath.startsWith("/socket/websocket")
    ) {
      peer.mux?.sendCtrl({ op: "ws-close", id: wsId, code: 4403, reason: "Restricted by host share policy", wasClean: true });
      return;
    }
    const mc = new MessageChannel();
    const localPort = mc.port1;
    const entry = { port: localPort, chunks: [] };
    peer.wsMap.set(wsId, entry);

    localPort.onmessage = (ev) => {
      const m = ev.data;
      if (!m || !peer.mux?.isOpen()) return;
      if (m.type === "open") {
        peer.mux.sendCtrl({ op: "ws-open-ok", id: wsId, protocol: m.protocol || "" });
      } else if (m.type === "message") {
        const bytes = m.binary ? new Uint8Array(m.data) : utf8Enc.encode(String(m.data || ""));
        peer.mux.sendChunks(FRAME_WS_DATA, wsId, bytes, m.binary ? FLAG_BIN : 0);
      } else if (m.type === "error") {
        peer.mux.sendCtrl({ op: "ws-error", id: wsId, message: m.message || "WebSocket error" });
      } else if (m.type === "close") {
        peer.wsMap.delete(wsId);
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
      msg.path || "/live/websocket",
      msg.protocols || [],
      msg.origin || location.origin,
      peer.cookieJar,
      mc.port2,
      hostHeader,
      { onServerDown }
    );
  }

  function attachDataChannel(peer, dc) {
    const nonce = randomNonceHex(16);
    peer.nonce = nonce;

    const mux = createDataChannelMux(dc, {
      onCtrl: async (msg) => {
        if (!msg || typeof msg !== "object") return;

        if (msg.op === "auth-hello" && peer.status === "authenticating") {
          const expected = await computeRoomProof(roomKeyB64, roomId, peer.nonce);
          if (!constantTimeEqual(String(msg.proof || ""), expected)) {
            mux.sendCtrl({ op: "rejected", reason: "Invalid invite key" });
            setTimeout(() => cleanupPeer(peer.peerId), 80);
            return;
          }
          peer.name = String(msg.name || "Guest").trim().slice(0, 40) || "Guest";
          if (autoApproveFlag) {
            peer.status = "pending";
            approvePeer(peer.peerId);
          } else {
            peer.status = "pending";
            emitState();
            onJoinRequest({
              peerId: peer.peerId,
              name: peer.name,
              approve: () => approvePeer(peer.peerId),
              decline: () => declinePeer(peer.peerId),
            });
          }
          return;
        }

        // Reject any traffic before explicit Host approval
        if (peer.status !== "connected") return;

        if (msg.op === "hb") {
          mux.sendCtrl({ op: "hb-ack" });
          return;
        }
        if (msg.op === "hb-ack") return;

        if (msg.op === "http-req") {
          if (msg.hasBody) {
            peer.httpPending.set(msg.id, { meta: msg, chunks: [] });
          } else {
            executeGuestHttp(peer, msg, null);
          }
          return;
        }

        if (msg.op === "ws-open") {
          handleGuestWsOpen(peer, msg);
          return;
        }

        if (msg.op === "ws-close") {
          const w = peer.wsMap.get(msg.id);
          if (w) {
            peer.wsMap.delete(msg.id);
            try {
              w.port.postMessage({ type: "close", code: msg.code ?? 1000, reason: msg.reason || "" });
              w.port.close();
            } catch {}
          }
        }
      },
      onChunk: (frame) => {
        if (peer.status !== "connected") return;

        if (frame.type === FRAME_HTTP_REQ) {
          const item = peer.httpPending.get(frame.streamId);
          if (!item) return;
          if (frame.payload.byteLength) item.chunks.push(frame.payload);
          if (frame.flags & FLAG_FIN) {
            peer.httpPending.delete(frame.streamId);
            const body = item.chunks.length ? concatUint8Arrays(item.chunks) : new Uint8Array(0);
            executeGuestHttp(peer, item.meta, body);
          }
          return;
        }

        if (frame.type === FRAME_WS_DATA) {
          const w = peer.wsMap.get(frame.streamId);
          if (!w) return;
          if (frame.payload.byteLength) w.chunks.push(frame.payload);
          if (frame.flags & FLAG_FIN) {
            const full = w.chunks.length === 1 ? w.chunks[0] : concatUint8Arrays(w.chunks);
            w.chunks = [];
            const isBin = Boolean(frame.flags & FLAG_BIN);
            if (isBin) {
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
      if (mux.isOpen()) mux.sendCtrl({ op: "hb" });
    }, 10000);
    const sendChallenge = () => {
      if (mux.isOpen()) {
        mux.sendCtrl({ op: "auth-challenge", nonce, roomId });
      }
    };
    if (dc.readyState === "open") sendChallenge();
    else dc.onopen = sendChallenge;
  }

  function getOrCreatePeer(peerId) {
    let p = peers.get(peerId);
    if (p) return p;

    const pc = new RTCPeerConnection({ iceServers });
    p = {
      peerId,
      name: "Connecting...",
      status: "authenticating",
      joinedAt: Date.now(),
      pc,
      mux: null,
      nonce: "",
      remoteDescSet: false,
      pendingIce: [],
      disconnectTimer: null,
      hbTimer: null,
      cookieJar: new CookieJar(),
      httpPending: new Map(),
      wsMap: new Map(),
    };
    peers.set(peerId, p);

    pc.onicecandidate = (ev) => {
      if (ev.candidate && ev.candidate.candidate) {
        signalSend({ type: "ice", to: peerId, payload: ev.candidate });
      }
    };
    pc.onconnectionstatechange = () => {
      const st = pc.connectionState;
      if (st === "connected") {
        if (p.disconnectTimer) {
          clearTimeout(p.disconnectTimer);
          p.disconnectTimer = null;
        }
      } else if (st === "disconnected") {
        // Grace period for transient WiFi/Safari ICE renegotiation before tearing down
        if (!p.disconnectTimer) {
          p.disconnectTimer = setTimeout(() => {
            if (pc.connectionState !== "connected") cleanupPeer(peerId);
          }, 15000);
        }
      } else if (st === "failed" || st === "closed") {
        cleanupPeer(peerId);
      }
    };
    pc.ondatachannel = (ev) => {
      attachDataChannel(p, ev.channel);
    };

    return p;
  }

  async function start() {
    const base = signalingBaseUrl.replace(/\/+$/, "");
    const wsUrl = `${base}/room/${encodeURIComponent(roomId)}?role=host`;

    await new Promise((resolve, reject) => {
      let settled = false;
      const ws = new WebSocket(wsUrl);
      signalWs = ws;

      const fail = (err) => {
        if (!settled) {
          settled = true;
          reject(err);
        } else {
          onError(err);
        }
      };

      ws.onmessage = async (ev) => {
        let msg;
        try {
          msg = JSON.parse(ev.data);
        } catch {
          return;
        }

        if (msg.type === "welcome") {
          if (Array.isArray(msg.iceServers) && msg.iceServers.length) {
            iceServers = msg.iceServers;
          }
          if (!settled) {
            settled = true;
            emitState();
            resolve();
          }
          return;
        }

        if (msg.type === "offer" && msg.from && msg.payload) {
          try {
            const peer = getOrCreatePeer(msg.from);
            await peer.pc.setRemoteDescription(new RTCSessionDescription(msg.payload));
            peer.remoteDescSet = true;
            for (const c of peer.pendingIce) {
              await peer.pc.addIceCandidate(new RTCIceCandidate(c)).catch(() => {});
            }
            peer.pendingIce = [];
            const answer = await peer.pc.createAnswer();
            await peer.pc.setLocalDescription(answer);
            signalSend({ type: "answer", to: msg.from, payload: peer.pc.localDescription });
          } catch (err) {
            cleanupPeer(msg.from);
            console.warn("[p2p-host] offer error:", err);
          }
          return;
        }

        if (msg.type === "ice" && msg.from && msg.payload) {
          const peer = peers.get(msg.from);
          if (!peer) return;
          if (peer.remoteDescSet) {
            await peer.pc.addIceCandidate(new RTCIceCandidate(msg.payload)).catch(() => {});
          } else {
            peer.pendingIce.push(msg.payload);
          }
          return;
        }

        if (msg.type === "peer-left" && msg.peerId) {
          const p = peers.get(msg.peerId);
          // Once the P2P DataChannel is live and approved, the Guest closes its signaling socket
          // to save resources; only clean up here if the WebRTC handshake never completed.
          if (p && p.status !== "connected" && !p.mux?.isOpen()) {
            cleanupPeer(msg.peerId);
          }
        }
      };

      ws.onerror = () => fail(new Error("Could not connect to collaboration signaling server."));
      ws.onclose = (ev) => {
        if (pingTimer) {
          clearInterval(pingTimer);
          pingTimer = null;
        }
        if (!settled) {
          fail(new Error(`Signaling connection closed (${ev.code})`));
        } else if (!stopped) {
          onError(new Error("Signaling server disconnected. New guests cannot join until you restart sharing."));
        }
      };

      pingTimer = setInterval(() => {
        signalSend({ type: "ping" });
      }, 25000);
    });

    return snapshotState();
  }

  function stop() {
    if (stopped) return;
    stopped = true;
    if (pingTimer) {
      clearInterval(pingTimer);
      pingTimer = null;
    }
    for (const peerId of Array.from(peers.keys())) {
      cleanupPeer(peerId);
    }
    try {
      signalWs?.close(1000, "Host stopped sharing");
    } catch {}
    signalWs = null;
    emitState();
  }

  return {
    start,
    stop,
    approvePeer,
    declinePeer,
    kickPeer,
    setAutoApprove(val) {
      autoApproveFlag = Boolean(val);
      if (autoApproveFlag) {
        for (const p of peers.values()) {
          if (p.status === "pending") approvePeer(p.peerId);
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
