// ============================================================================
// livemd.page P2P WebRTC Collaboration Guest
// Connects directly to a Host browser's Livebook over DTLS-encrypted WebRTC
// DataChannels. Boots ZERO Linux VM and touches ZERO local OPFS storage.
// Registers per-tab routing in sw.js (`livebook-p2p-register`) so joining a
// friend's notebook never interferes with the user's own local VM tabs.
// ============================================================================
import { ensureServiceWorkerReady } from "/bridge/livebook_bridge.js";
import {
  FLAG_BIN,
  FLAG_FIN,
  FRAME_HTTP_REQ,
  FRAME_HTTP_RES,
  FRAME_WS_DATA,
  computeRoomProof,
  concatUint8Arrays,
  createDataChannelMux,
} from "/collab/p2p_mux.js";

const utf8Enc = new TextEncoder();
const utf8Dec = new TextDecoder();

export function createP2pGuest({
  roomId,
  roomKeyB64,
  signalingBaseUrl,
  guestName = "Guest",
  swUrl = "/sw.js",
  shimSourceUrl = "/bridge/ws_shim.js",
  onStatus = () => {},
  onApproved = () => {},
  onDisconnected = () => {},
}) {
  const p2pSid = `p2p_${Math.random().toString(36).slice(2, 10)}`;
  let signalWs = null;
  let pc = null;
  let mux = null;
  let pingTimer = null;
  let swKeepaliveTimer = null;
  let hbTimer = null;
  let disconnectTimer = null;
  let signalCloseTimer = null;
  let destroyed = false;
  let approved = false;
  let nextStreamId = 1;

  const httpWaiters = new Map(); // id -> { replyPort, meta, chunks, timer }
  const wsMap = new Map(); // wsId -> { port, chunks }

  function signalSend(obj) {
    if (!signalWs || signalWs.readyState !== WebSocket.OPEN) return;
    try {
      signalWs.send(JSON.stringify(obj));
    } catch {}
  }

  function handleSwHttpRequest(msg, replyPort) {
    if (!mux || !mux.isOpen() || !approved) {
      replyPort.postMessage({ error: "Not connected to remote Livebook host" });
      replyPort.close();
      return;
    }

    const id = nextStreamId++;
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

    httpWaiters.set(id, { replyPort, meta: null, chunks: [], timer });

    mux.sendCtrl({
      op: "http-req",
      id,
      method: msg.method || "GET",
      path: msg.path || "/",
      headers: msg.headers || [],
      hasBody,
    });
    if (hasBody) {
      mux.sendChunks(FRAME_HTTP_REQ, id, bodyBytes);
    }
  }

  function handleSwWsOpen(msg, clientPort) {
    if (!mux || !mux.isOpen() || !approved) {
      try {
        clientPort.postMessage({ type: "error", message: "Not connected to remote Livebook host" });
        clientPort.postMessage({ type: "close", code: 1006, reason: "Disconnected", wasClean: false });
        clientPort.close();
      } catch {}
      return;
    }

    const wsId = nextStreamId++;
    wsMap.set(wsId, { port: clientPort, chunks: [] });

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
      origin: msg.origin || location.origin,
    });
  }

  const onSwMessage = (event) => {
    const msg = event.data;
    if (!msg || typeof msg !== "object") return;
    if (msg.type === "livebook-bridge-probe") {
      const replyPort = event.ports[0];
      if (replyPort) {
        replyPort.postMessage({ role: "p2p-guest", p2pSid, transport: "websocket" });
        replyPort.close();
      }
      return;
    }
    if (msg.type === "livebook-http-request" && event.ports[0]) {
      handleSwHttpRequest(msg, event.ports[0]);
    } else if (msg.type === "livebook-ws-open" && event.ports[0]) {
      handleSwWsOpen(msg, event.ports[0]);
    }
  };

  const onWindowMessage = (event) => {
    if (event.origin !== window.location.origin) return;
    const msg = event.data;
    if (msg?.type === "livebook-ws-open" && event.ports[0]) {
      handleSwWsOpen(msg, event.ports[0]);
    }
  };

  async function registerP2pBridge() {
    await ensureServiceWorkerReady(swUrl);
    navigator.serviceWorker.addEventListener("message", onSwMessage);
    window.addEventListener("message", onWindowMessage);
    const sendReg = () =>
      new Promise((resolve) => {
        if (!navigator.serviceWorker.controller) {
          resolve({ ok: false });
          return;
        }
        const mc = new MessageChannel();
        mc.port1.onmessage = (ev) => {
          mc.port1.close();
          resolve(ev.data);
        };
        navigator.serviceWorker.controller.postMessage(
          { type: "livebook-p2p-register", p2pSid, transport: "websocket", shimSourceUrl },
          [mc.port2]
        );
      });
    const res = await sendReg();
    // Re-ping SW periodically so if Safari restarts an idle SW, p2pSid mapping stays live
    swKeepaliveTimer = setInterval(() => {
      if (destroyed) return;
      try {
        navigator.serviceWorker.controller?.postMessage({
          type: "livebook-p2p-ping",
          p2pSid,
          transport: "websocket",
          shimSourceUrl,
        });
      } catch {}
    }, 15000);
    return res;
  }

  function finishHttp(id) {
    const w = httpWaiters.get(id);
    if (!w || !w.meta) return;
    clearTimeout(w.timer);
    httpWaiters.delete(id);
    const body = w.chunks.length ? concatUint8Arrays(w.chunks) : new Uint8Array(0);
    const bodyBuf = body.buffer.slice(body.byteOffset, body.byteOffset + body.byteLength);
    try {
      w.replyPort.postMessage(
        {
          status: w.meta.status,
          statusText: w.meta.statusText,
          headers: w.meta.headers,
          body: bodyBuf,
        },
        [bodyBuf]
      );
      w.replyPort.close();
    } catch {}
  }

  function disconnect(reason = "Disconnected from host") {
    if (destroyed) return;
    destroyed = true;
    approved = false;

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
      try { w.replyPort.postMessage({ error: reason }); w.replyPort.close(); } catch {}
    }
    httpWaiters.clear();

    for (const w of wsMap.values()) {
      try {
        w.port.postMessage({ type: "close", code: 1001, reason, wasClean: false });
        w.port.close();
      } catch {}
    }
    wsMap.clear();

    if ("serviceWorker" in navigator) {
      navigator.serviceWorker.removeEventListener("message", onSwMessage);
      try {
        navigator.serviceWorker.controller?.postMessage({ type: "livebook-p2p-unregister" });
      } catch {}
    }
    window.removeEventListener("message", onWindowMessage);

    try { mux?.close(); } catch {}
    try { pc?.close(); } catch {}
    try { signalWs?.close(1000, reason); } catch {}
    mux = null;
    pc = null;
    signalWs = null;

    onDisconnected(reason);
  }

  async function connect() {
    if (!roomId || !roomKeyB64) {
      throw new Error("Invite link is missing room ID or secret key (#key=...).");
    }

    onStatus("Registering local browser bridge...");
    await registerP2pBridge();

    onStatus("Connecting to signaling room...");
    const base = signalingBaseUrl.replace(/\/+$/, "");
    const wsUrl = `${base}/room/${encodeURIComponent(roomId)}?role=guest`;

    const ws = new WebSocket(wsUrl);
    signalWs = ws;

    let remoteDescSet = false;
    const pendingIce = [];

    ws.onmessage = async (ev) => {
      if (destroyed) return;
      let msg;
      try {
        msg = JSON.parse(ev.data);
      } catch {
        return;
      }

      if (msg.type === "welcome") {
        const iceServers =
          Array.isArray(msg.iceServers) && msg.iceServers.length
            ? msg.iceServers
            : [
                { urls: "stun:stun.cloudflare.com:3478" },
                { urls: "stun:stun.l.google.com:19302" },
              ];

        onStatus("Establishing direct WebRTC P2P tunnel...");
        pc = new RTCPeerConnection({ iceServers });

        pc.onicecandidate = (iceEv) => {
          if (iceEv.candidate && iceEv.candidate.candidate) {
            signalSend({ type: "ice", payload: iceEv.candidate });
          }
        };
        pc.onconnectionstatechange = () => {
          const st = pc.connectionState;
          if (st === "connected") {
            if (disconnectTimer) {
              clearTimeout(disconnectTimer);
              disconnectTimer = null;
            }
          } else if (st === "disconnected") {
            if (!disconnectTimer) {
              disconnectTimer = setTimeout(() => {
                if (pc && pc.connectionState !== "connected") {
                  disconnect("P2P connection to host was lost.");
                }
              }, 15000);
            }
          } else if (st === "failed" || st === "closed") {
            disconnect("P2P connection to host failed. If both devices are behind strict NAT/firewalls, configure TURN on collab.livemd.page.");
          }
        };

        const dc = pc.createDataChannel("livemd-p2p", { ordered: true });
        mux = createDataChannelMux(dc, {
          onCtrl: async (ctrl) => {
            if (!ctrl || typeof ctrl !== "object") return;
            if (ctrl.op === "hb") {
              mux.sendCtrl({ op: "hb-ack" });
              return;
            }
            if (ctrl.op === "hb-ack") return;

            if (ctrl.op === "auth-challenge") {
              onStatus("Verifying invite key with host...");
              const proof = await computeRoomProof(roomKeyB64, roomId, ctrl.nonce);
              mux.sendCtrl({
                op: "auth-hello",
                name: String(guestName || "Guest").trim().slice(0, 40) || "Guest",
                proof,
              });
              onStatus("Waiting for host approval...");
              return;
            }

            if (ctrl.op === "rejected") {
              disconnect(ctrl.reason || "Host declined your join request.");
              return;
            }

            if (ctrl.op === "approved") {
              approved = true;
              onStatus(`Connected to ${ctrl.hostName || "Host"}'s Livebook (P2P)`);
              hbTimer = setInterval(() => {
                if (mux?.isOpen()) mux.sendCtrl({ op: "hb" });
              }, 10000);
              // Give trickle ICE 20s to finish gathering before closing signaling socket
              signalCloseTimer = setTimeout(() => {
                if (approved && pc?.connectionState === "connected") {
                  try { signalWs?.close(1000, "P2P established"); } catch {}
                }
              }, 20000);
              onApproved({
                hostName: ctrl.hostName || "Host",
                route: ctrl.route || "/",
                p2pSid,
                shareMode: ctrl.shareMode || "full",
                appSlug: ctrl.appSlug || "",
              });
              return;
            }

            if (ctrl.op === "http-res") {
              const w = httpWaiters.get(ctrl.id);
              if (!w) return;
              if (ctrl.error) {
                clearTimeout(w.timer);
                httpWaiters.delete(ctrl.id);
                try {
                  w.replyPort.postMessage({ error: ctrl.error });
                  w.replyPort.close();
                } catch {}
                return;
              }
              w.meta = ctrl;
              if (!ctrl.hasBody) finishHttp(ctrl.id);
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
            if (frame.type === FRAME_HTTP_RES) {
              const w = httpWaiters.get(frame.streamId);
              if (!w) return;
              if (frame.payload.byteLength) w.chunks.push(frame.payload);
              if (frame.flags & FLAG_FIN) finishHttp(frame.streamId);
              return;
            }

            if (frame.type === FRAME_WS_DATA) {
              const w = wsMap.get(frame.streamId);
              if (!w) return;
              if (frame.payload.byteLength) w.chunks.push(frame.payload);
              if (frame.flags & FLAG_FIN) {
                const full = w.chunks.length === 1 ? w.chunks[0] : concatUint8Arrays(w.chunks);
                w.chunks = [];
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

        const offer = await pc.createOffer();
        await pc.setLocalDescription(offer);
        signalSend({ type: "offer", payload: pc.localDescription });
        return;
      }

      if (msg.type === "answer" && msg.payload && pc) {
        await pc.setRemoteDescription(new RTCSessionDescription(msg.payload));
        remoteDescSet = true;
        for (const c of pendingIce) {
          await pc.addIceCandidate(new RTCIceCandidate(c)).catch(() => {});
        }
        pendingIce.length = 0;
        return;
      }

      if (msg.type === "ice" && msg.payload && pc) {
        if (remoteDescSet) {
          await pc.addIceCandidate(new RTCIceCandidate(msg.payload)).catch(() => {});
        } else {
          pendingIce.push(msg.payload);
        }
        return;
      }

      if (msg.type === "host-left") {
        disconnect("Host closed the live sharing session.");
      } else if (msg.type === "kicked") {
        disconnect(msg.reason || "Removed by host.");
      }
    };

    ws.onerror = () => {
      if (!approved) {
        disconnect("Could not reach collaboration room. Check that the host is still sharing.");
      }
    };
    ws.onclose = (ev) => {
      if (pingTimer) {
        clearInterval(pingTimer);
        pingTimer = null;
      }
      if (!approved && !destroyed) {
        const msg =
          ev.code === 4003
            ? "Removed by host."
            : "Host is offline or room is no longer active.";
        disconnect(msg);
      }
    };

    pingTimer = setInterval(() => {
      signalSend({ type: "ping" });
    }, 25000);
  }

  return {
    connect,
    disconnect,
  };
}
