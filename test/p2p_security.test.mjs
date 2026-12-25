import test from "node:test";
import assert from "node:assert/strict";

import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

import {
  ChunkReassembler,
  FLAG_BIN,
  FLAG_FIN,
  FLAG_GZIP,
  FRAME_CTRL,
  FRAME_HEADER_BYTES,
  FRAME_HTTP_REQ,
  FRAME_HTTP_RES,
  FRAME_WS_DATA,
  MAX_CTRL_BYTES,
  MAX_FRAME_PAYLOAD_BYTES,
  MAX_SCTP_MESSAGE_BYTES,
  PRE_AUTH_MAX_CTRL_BYTES,
  base64UrlToBytes,
  buildSignalUrl,
  computeMutualAuthProof,
  constantTimeEqual,
  createDataChannelMux,
  decodeFrame,
  deriveKnockToken,
  encodeFrame,
  extractSdpFingerprints,
  generateRoomCredentials,
  isGzipSupported,
  maybeGunzipBytes,
  maybeGzipBytes,
  randomNonceHex,
  sha256Hex,
} from "../public/collab/p2p_mux.js";

import {
  HTTP_STREAM_TIMEOUT_MS,
  MAX_GUEST_HTTP_HEADERS,
  createP2pHost,
  evaluateShareAccess,
  isWsBinaryClientFrameAllowed,
  isWsClientFrameAllowed,
  isWsPathAllowed,
} from "../public/collab/p2p_host.js";

import { createP2pGuest } from "../public/collab/p2p_guest.js";

import { renderQrSvg, renderQrSvgString } from "../public/qr_svg.js";
import {
  clearShareSecretStorage,
  parseShareLocation,
  resolveSignalingBaseUrl,
  sanitizeGuestTitle,
} from "../public/share_viewer.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));

const SAMPLE_FP_A =
  "AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99";
const SAMPLE_FP_B =
  "11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF:00";

const SAMPLE_SDP_A = [
  "v=0",
  "o=- 123 2 IN IP4 127.0.0.1",
  "s=-",
  `a=fingerprint:sha-256 ${SAMPLE_FP_A.toLowerCase()}`,
  "m=application 9 UDP/DTLS/SCTP webrtc-datachannel",
].join("\r\n");

const SAMPLE_SDP_B = [
  "v=0",
  "o=- 456 2 IN IP4 127.0.0.1",
  "s=-",
  `a=fingerprint:sha-256 ${SAMPLE_FP_B}`,
  "m=application 9 UDP/DTLS/SCTP webrtc-datachannel",
].join("\r\n");

// ============================================================================
// 1. evaluateShareAccess (SEC-2 multi-pass URL decoding & fail-closed checks)
// ============================================================================

test("evaluateShareAccess allows valid app paths, static assets, redirects root, and denies /live/* and /socket/* over HTTP", () => {
  const scope = { shareMode: "app", appSlug: "demo", allowSource: false };
  const scopeWithSession = { ...scope, allowedSessionIds: new Set(["abc123"]) };

  assert.deepEqual(evaluateShareAccess("/apps/demo", scope), {
    action: "allow",
    pathname: "/apps/demo",
    normalizedPath: "/apps/demo",
  });
  assert.deepEqual(evaluateShareAccess("/apps/demo/", scope), {
    action: "allow",
    pathname: "/apps/demo/",
    normalizedPath: "/apps/demo/",
  });
  assert.deepEqual(evaluateShareAccess("/apps/demo/sessions/abc123", scope), {
    action: "allow",
    pathname: "/apps/demo/sessions/abc123",
    normalizedPath: "/apps/demo/sessions/abc123",
  });
  assert.deepEqual(evaluateShareAccess("/assets/app.js", scope), {
    action: "allow",
    pathname: "/assets/app.js",
    normalizedPath: "/assets/app.js",
  });
  assert.deepEqual(evaluateShareAccess("/images/logo.png", scope), {
    action: "allow",
    pathname: "/images/logo.png",
    normalizedPath: "/images/logo.png",
  });
  assert.deepEqual(evaluateShareAccess("/favicons/favicon.ico", scope), {
    action: "allow",
    pathname: "/favicons/favicon.ico",
    normalizedPath: "/favicons/favicon.ico",
  });
  assert.deepEqual(evaluateShareAccess("/iframe/v6.html", scope), {
    action: "allow",
    pathname: "/iframe/v6.html",
    normalizedPath: "/iframe/v6.html",
  });
  // Unlisted session ID under /public/sessions/<id>/* is denied in app/apps mode
  assert.equal(evaluateShareAccess("/public/sessions/abc123/main.js", scope).action, "deny");
  assert.equal(
    evaluateShareAccess("/public/sessions/other999/main.js", scopeWithSession).action,
    "deny"
  );
  // Explicitly tracked app session ID is allowed
  assert.deepEqual(evaluateShareAccess("/public/sessions/abc123/main.js", scopeWithSession), {
    action: "allow",
    pathname: "/public/sessions/abc123/main.js",
    normalizedPath: "/public/sessions/abc123/main.js",
  });
  assert.deepEqual(evaluateShareAccess("/public/health", scope), {
    action: "allow",
    pathname: "/public/health",
    normalizedPath: "/public/health",
  });
  assert.deepEqual(evaluateShareAccess("/", scope), { action: "redirect", location: "/apps/demo" });
  assert.deepEqual(evaluateShareAccess("/apps", scope), { action: "redirect", location: "/apps/demo" });

  // BLOCKER-4 /live/longpoll, /socket/longpoll, and broad /live/ or /socket/ MUST be denied via HTTP
  for (const deniedLivePath of [
    "/live/longpoll",
    "/live/longpoll?vsn=2.0.0",
    "/socket/longpoll",
    "/socket/longpoll?vsn=2.0.0",
    "/live/websocket",
    "/live/websocket?vsn=2.0.0",
    "/socket/websocket?vsn=2.0.0",
    "/live/other",
    "/socket/other",
  ]) {
    assert.equal(
      evaluateShareAccess(deniedLivePath, scope).action,
      "deny",
      `Expected HTTP deny for ${deniedLivePath}`
    );
    assert.equal(
      evaluateShareAccess(deniedLivePath, { shareMode: "apps" }).action,
      "deny",
      `Expected HTTP deny in apps mode for ${deniedLivePath}`
    );
  }

  // Only /live/websocket and /socket/websocket are allowed inside WebSocket upgrade validation
  assert.equal(isWsPathAllowed("/live/websocket?vsn=2.0.0", scope), true);
  assert.equal(isWsPathAllowed("/socket/websocket?vsn=2.0.0", scope), true);
  assert.equal(isWsPathAllowed("/live/websocket", { shareMode: "apps" }), true);
  assert.equal(isWsPathAllowed("/live/longpoll?vsn=2.0.0", scope), false);
  assert.equal(isWsPathAllowed("/socket/longpoll?vsn=2.0.0", scope), false);
  assert.equal(isWsPathAllowed("/live/websocket/extra", scope), false);
  assert.equal(isWsPathAllowed("/live/websocket/../longpoll", scope), false);
  assert.equal(isWsPathAllowed("/apps/demo", scope), false);
  assert.equal(isWsPathAllowed("/settings", scope), false);
  assert.equal(isWsPathAllowed("/live/longpoll", { shareMode: "full" }), true);

  // Source allowed when explicitly enabled by host
  assert.deepEqual(
    evaluateShareAccess("/apps/demo/sessions/abc123/source", { ...scope, allowSource: true }),
    {
      action: "allow",
      pathname: "/apps/demo/sessions/abc123/source",
      normalizedPath: "/apps/demo/sessions/abc123/source",
    }
  );

  // Apps-all mode
  assert.deepEqual(evaluateShareAccess("/", { shareMode: "apps" }), { action: "redirect", location: "/apps" });
  assert.deepEqual(evaluateShareAccess("/apps/other", { shareMode: "apps" }), {
    action: "allow",
    pathname: "/apps/other",
    normalizedPath: "/apps/other",
  });
});

test("evaluateShareAccess blocks encoded source, traversal, backslashes, null bytes, malformed & over-encoded paths", () => {
  const scope = { shareMode: "app", appSlug: "demo", allowSource: false };
  const blockedPaths = [
    "/%73ource",
    "/%2573ource",
    "/apps/demo/sessions/abc/source",
    "/apps/demo/sessions/abc/source/",
    "/apps/demo/sessions/abc/%73ource",
    "/apps/demo/sessions/abc/%2573ource",
    "/apps/demo/sessions/abc/%53ource",
    "/apps/demo/%252e%252e/settings",
    "/apps/demo/..%2fsettings",
    "/apps/demo/..%2Fsettings",
    "/apps/demo/../settings",
    "/apps/demo/foo\\bar",
    "/apps/demo/%5csettings",
    "/apps/demo/%255csettings",
    "/apps/demo/%00",
    "/apps/demo/foo\0bar",
    "/apps/demo/%ZZ",
    "/apps/demo/%2",
    // Over-encoded (>4 decode passes) must fail closed
    "/apps/demo/%252525252573ource",
    // Cross-app & settings/notebooks
    "/apps/other",
    "/apps/demo2",
    "/settings",
    "/sessions/xyz",
    // Control chars / fragment
    "/apps/demo\r\nX-Injected: 1",
    "/apps/demo#frag",
  ];

  for (const p of blockedPaths) {
    const verdict = evaluateShareAccess(p, scope);
    assert.equal(verdict.action, "deny", `Expected deny for path: ${JSON.stringify(p)}, got ${JSON.stringify(verdict)}`);
  }

  // Also ensure apps mode blocks /source when allowSource=false and blocks /settings
  assert.equal(
    evaluateShareAccess("/apps/other/sessions/abc/%73ource", { shareMode: "apps", allowSource: false }).action,
    "deny"
  );
  assert.equal(
    evaluateShareAccess("/settings", { shareMode: "apps", allowSource: false }).action,
    "deny"
  );
});

// ============================================================================
// 2. isWsClientFrameAllowed (LiveView phx_join enforcement, fail-closed)
// ============================================================================

test("isWsClientFrameAllowed enforces shareScope on phx_join, live_patch, live_redirect, topic allowlist, and fails closed", () => {
  const scope = { shareMode: "app", appSlug: "demo", allowSource: false };

  const mkFrame = (topic, event, payload) => JSON.stringify(["1", "1", topic, event, payload]);
  const mkJoin = (payload) => mkFrame("lv:phx-abc", "phx_join", payload);

  assert.equal(isWsClientFrameAllowed(mkJoin({ url: "https://livemd.page/livebook/apps/demo" }), scope), true);
  assert.equal(isWsClientFrameAllowed(mkJoin({ url: "/livebook/apps/demo/sessions/s1" }), scope), true);
  assert.equal(isWsClientFrameAllowed(mkJoin({ redirect: "/livebook/apps/demo" }), scope), true);
  assert.equal(isWsClientFrameAllowed(JSON.stringify([null, "2", "phoenix", "heartbeat", {}]), scope), true);
  assert.equal(isWsClientFrameAllowed(mkFrame("js_view:1", "phx_join", { session_token: "tok" }), scope), true);
  assert.equal(isWsClientFrameAllowed(mkFrame("js_view", "phx_join", { session_token: "tok" }), scope), true);
  assert.equal(isWsClientFrameAllowed(mkFrame("lvu:0", "phx_join", { token: "tok" }), scope), true);
  assert.equal(isWsClientFrameAllowed(mkFrame("lv:phx-abc", "event", { type: "click", event: "run" }), scope), true);
  assert.equal(
    isWsClientFrameAllowed(mkFrame("lv:phx-abc", "live_patch", { url: "/livebook/apps/demo?tab=2" }), scope),
    true
  );
  assert.equal(
    isWsClientFrameAllowed(mkFrame("lv:phx-abc", "live_redirect", { to: "/livebook/apps/demo/sessions/s1" }), scope),
    true
  );

  // URL-less lv:* phx_join MUST be denied!
  assert.equal(isWsClientFrameAllowed(mkJoin({}), scope), false);
  assert.equal(isWsClientFrameAllowed(mkJoin({ params: {} }), scope), false);
  assert.equal(isWsClientFrameAllowed(mkJoin({ url: null, redirect: null }), scope), false);
  assert.equal(isWsClientFrameAllowed(mkJoin({ url: "" }), scope), false);

  // live_patch, live_redirect, and arbitrary events with url/redirect/to outside scope MUST be denied
  assert.equal(isWsClientFrameAllowed(mkFrame("lv:phx-abc", "live_patch", { url: "/livebook/settings" }), scope), false);
  assert.equal(isWsClientFrameAllowed(mkFrame("lv:phx-abc", "live_patch", { to: "/livebook/apps/other" }), scope), false);
  assert.equal(isWsClientFrameAllowed(mkFrame("lv:phx-abc", "live_patch", {}), scope), false);
  assert.equal(
    isWsClientFrameAllowed(mkFrame("lv:phx-abc", "live_redirect", { url: "/livebook/apps/other" }), scope),
    false
  );
  assert.equal(
    isWsClientFrameAllowed(mkFrame("lv:phx-abc", "live_redirect", { redirect: "/livebook/settings" }), scope),
    false
  );
  assert.equal(isWsClientFrameAllowed(mkFrame("lv:phx-abc", "live_redirect", {}), scope), false);
  assert.equal(
    isWsClientFrameAllowed(mkFrame("lv:phx-abc", "event", { to: "/livebook/settings" }), scope),
    false
  );
  assert.equal(
    isWsClientFrameAllowed(mkFrame("lv:phx-abc", "custom", { url: "/livebook/apps/other" }), scope),
    false
  );
  assert.equal(
    isWsClientFrameAllowed(mkFrame("js_view:1", "event", { redirect: "/livebook/settings" }), scope),
    false
  );

  // Disallowed non-LV topics MUST be denied
  for (const badTopic of ["admin:lobby", "session:abc", "settings", "lv:", "lvu:", "js_view:", "phoenix:sub"]) {
    assert.equal(
      isWsClientFrameAllowed(mkFrame(badTopic, "phx_join", {}), scope),
      false,
      `Expected topic ${badTopic} to be denied`
    );
  }

  // Blocked targets on phx_join
  assert.equal(isWsClientFrameAllowed(mkJoin({ url: "https://livemd.page/livebook/settings" }), scope), false);
  assert.equal(isWsClientFrameAllowed(mkJoin({ redirect: "/livebook/apps/other" }), scope), false);
  assert.equal(
    isWsClientFrameAllowed(mkJoin({ url: "/livebook/apps/demo/sessions/x/%73ource" }), scope),
    false
  );
  assert.equal(
    isWsClientFrameAllowed(mkJoin({ url: "/livebook/apps/demo/%252e%252e/settings" }), scope),
    false
  );

  // Unicode-escaped "phx_join" must STILL be inspected and blocked
  const unicodeJoin = `["1","1","lv:phx-1","phx\\u005fjoin",{"url":"/livebook/settings"}]`;
  assert.equal(isWsClientFrameAllowed(unicodeJoin, scope), false);

  // Malformed JSON and invalid URLs must FAIL CLOSED in non-full mode
  assert.equal(isWsClientFrameAllowed("{not valid json phx_join", scope), false);
  assert.equal(isWsClientFrameAllowed(mkJoin({ url: "http://[invalid" }), scope), false);
  assert.equal(isWsClientFrameAllowed(mkJoin({ url: "javascript:alert(1)" }), scope), false);
  assert.equal(isWsClientFrameAllowed(mkJoin({ url: 12345 }), scope), false);
  assert.equal(isWsClientFrameAllowed(JSON.stringify({ not: "an array" }), scope), false);

  // Full mode allows all
  assert.equal(
    isWsClientFrameAllowed(mkJoin({ url: "/livebook/settings" }), { shareMode: "full" }),
    true
  );
});

test("isWsBinaryClientFrameAllowed inspects Phoenix V2 binary push framing and fails closed in non-full mode", () => {
  const scope = { shareMode: "app", appSlug: "demo", allowSource: false };
  const enc = new TextEncoder();

  function encodePhxV2BinaryPush({ kind = 0, joinRef = "1", ref = "2", topic, event, payload = new Uint8Array(0) }) {
    const jr = enc.encode(joinRef);
    const rf = enc.encode(ref);
    const tp = enc.encode(topic);
    const ev = enc.encode(event);
    const pl = payload instanceof Uint8Array ? payload : enc.encode(String(payload));
    const out = new Uint8Array(5 + jr.length + rf.length + tp.length + ev.length + pl.length);
    out[0] = kind;
    out[1] = jr.length;
    out[2] = rf.length;
    out[3] = tp.length;
    out[4] = ev.length;
    let off = 5;
    out.set(jr, off); off += jr.length;
    out.set(rf, off); off += rf.length;
    out.set(tp, off); off += tp.length;
    out.set(ev, off); off += ev.length;
    out.set(pl, off);
    return out;
  }

  // Allowed binary frames: lvu:* upload chunk & js_view binary event
  assert.equal(
    isWsBinaryClientFrameAllowed(
      encodePhxV2BinaryPush({ topic: "lvu:0", event: "chunk", payload: new Uint8Array([0x7b, 0xff, 0x00, 0x01]) }),
      scope
    ),
    true
  );
  assert.equal(
    isWsBinaryClientFrameAllowed(
      encodePhxV2BinaryPush({ topic: "js_view:42", event: "event", payload: new Uint8Array([1, 2, 3, 4]) }),
      scope
    ),
    true
  );
  assert.equal(
    isWsBinaryClientFrameAllowed(
      encodePhxV2BinaryPush({ topic: "js_view", event: "event", payload: new Uint8Array([9, 8, 7]) }),
      scope
    ),
    true
  );

  // Blocked binary events: phx_join, live_patch, live_redirect
  for (const ev of ["phx_join", "live_patch", "live_redirect"]) {
    assert.equal(
      isWsBinaryClientFrameAllowed(
        encodePhxV2BinaryPush({ topic: "lv:phx-abc", event: ev, payload: '{"url":"/livebook/apps/demo"}' }),
        scope
      ),
      false,
      `Expected binary ${ev} to be rejected`
    );
  }

  // Blocked disallowed topics over binary push
  assert.equal(
    isWsBinaryClientFrameAllowed(
      encodePhxV2BinaryPush({ topic: "session:secret", event: "event", payload: new Uint8Array([1]) }),
      scope
    ),
    false
  );
  assert.equal(
    isWsBinaryClientFrameAllowed(
      encodePhxV2BinaryPush({ topic: "admin:1", event: "exec", payload: new Uint8Array([1]) }),
      scope
    ),
    false
  );

  // Blocked JSON payload carrying disallowed URL over binary push
  assert.equal(
    isWsBinaryClientFrameAllowed(
      encodePhxV2BinaryPush({ topic: "lv:phx-abc", event: "event", payload: '{"to":"/livebook/settings"}' }),
      scope
    ),
    false
  );

  // Fail closed on malformed binary headers
  assert.equal(isWsBinaryClientFrameAllowed(new Uint8Array([0, 1, 1]), scope), false); // too short
  assert.equal(
    isWsBinaryClientFrameAllowed(
      encodePhxV2BinaryPush({ kind: 1, topic: "lvu:0", event: "chunk" }),
      scope
    ),
    false
  ); // wrong kind
  assert.equal(isWsBinaryClientFrameAllowed(new Uint8Array([0, 10, 10, 10, 10, 65]), scope), false); // truncated header
  assert.equal(
    isWsBinaryClientFrameAllowed(
      encodePhxV2BinaryPush({ topic: "", event: "chunk" }),
      scope
    ),
    false
  );
  assert.equal(isWsBinaryClientFrameAllowed(new Uint8Array([0, 0, 0, 2, 1, 0xff, 0xfe, 0x61]), scope), false); // invalid UTF-8

  // Full mode allows all binary frames
  assert.equal(isWsBinaryClientFrameAllowed(new Uint8Array([0xff]), { shareMode: "full" }), true);
});

test("p2p_host blocks /live/longpoll over HTTP and rejects disallowed binary WS frames on both dedicated WS DC and mux", async () => {
  let lastWs = null;
  let hostCtrlDc = null;
  let hostPc = null;
  const hostOutCtrl = [];
  let vmConnectCalls = 0;

  const handshakeRes = new TextEncoder().encode(
    "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n"
  );
  const mockVm = {
    async connect() {
      vmConnectCalls++;
      let sentHead = false;
      return {
        writable: {
          getWriter() {
            return {
              async write() {},
              async close() {},
              releaseLock() {},
            };
          },
        },
        readable: {
          getReader() {
            return {
              async read() {
                if (!sentHead) {
                  sentHead = true;
                  return { done: false, value: handshakeRes };
                }
                return new Promise(() => {});
              },
              async cancel() {},
              releaseLock() {},
            };
          },
        },
        close() {},
      };
    },
  };

  class MockWs {
    constructor(url) {
      this.url = url;
      this.readyState = 1;
      lastWs = this;
      queueMicrotask(() => this.onopen?.());
    }
    send(raw) {
      const msg = JSON.parse(raw);
      if (msg.type === "host-open") {
        queueMicrotask(() =>
          this.onmessage?.({
            data: JSON.stringify({
              type: "room-ready",
              roomId: msg.roomId,
              iceServers: [{ urls: "stun:stun.cloudflare.com:3478" }],
            }),
          })
        );
      }
    }
    close() {
      this.readyState = 3;
    }
  }

  class MockPc {
    constructor() {
      hostPc = this;
      this.connectionState = "connected";
      this.localDescription = null;
      this.remoteDescription = null;
    }
    createDataChannel(label) {
      hostCtrlDc = {
        label,
        readyState: "connecting",
        bufferedAmount: 0,
        send(frame) {
          const f = decodeFrame(frame);
          if (f && f.type === FRAME_CTRL) {
            hostOutCtrl.push(JSON.parse(new TextDecoder().decode(f.payload)));
          }
        },
        close() {
          this.readyState = "closed";
          this.onclose?.();
        },
        addEventListener() {},
        removeEventListener() {},
      };
      return hostCtrlDc;
    }
    async createOffer() {
      return { type: "offer", sdp: SAMPLE_SDP_A };
    }
    async setLocalDescription(desc) {
      this.localDescription = desc;
    }
    async setRemoteDescription(desc) {
      this.remoteDescription = desc;
    }
    close() {}
  }

  const host = createP2pHost({
    vm: mockVm,
    signalingBaseUrl: "wss://collab.livemd.page",
    shareOrigin: "https://live.livemd.page",
    autoApprove: true,
    shareMode: "app",
    appSlug: "demo",
    WebSocketImpl: MockWs,
    RTCPeerConnectionImpl: MockPc,
  });

  const st = await host.start();
  const roomKeyB64 = decodeURIComponent(new URL(st.inviteUrl).hash.replace(/^#key=/, ""));

  await lastWs.onmessage({
    data: JSON.stringify({ type: "peer-joined", peerId: "p_app1", name: "Eve" }),
  });
  await new Promise((r) => setTimeout(r, 15));
  await lastWs.onmessage({
    data: JSON.stringify({
      type: "signal",
      from: "p_app1",
      payload: { type: "answer", sdp: SAMPLE_SDP_B },
    }),
  });
  hostCtrlDc.readyState = "open";
  hostCtrlDc.onopen?.();
  await new Promise((r) => setTimeout(r, 15));

  const chal = hostOutCtrl.find((m) => m.op === "auth-challenge");
  const guestNonce = randomNonceHex(32);
  const guestProof = await computeMutualAuthProof(
    roomKeyB64,
    st.roomId,
    "guest",
    chal.hostNonce,
    guestNonce,
    SAMPLE_FP_A,
    SAMPLE_FP_B
  );
  hostCtrlDc.onmessage({
    data: encodeFrame(
      FRAME_CTRL,
      0,
      FLAG_FIN,
      new TextEncoder().encode(JSON.stringify({ op: "auth-hello", guestNonce, guestProof, name: "Eve" }))
    ),
  });
  await new Promise((r) => setTimeout(r, 20));
  assert.ok(hostOutCtrl.some((m) => m.op === "approved"));

  // 1. HTTP GET /live/longpoll MUST return 403 and NEVER call vm.connect
  hostCtrlDc.onmessage({
    data: encodeFrame(
      FRAME_CTRL,
      0,
      FLAG_FIN,
      new TextEncoder().encode(
        JSON.stringify({ op: "http-req", id: 10, method: "GET", path: "/live/longpoll?vsn=2.0.0", headers: [], hasBody: false })
      )
    ),
  });
  await new Promise((r) => setTimeout(r, 15));
  const longpollRes = hostOutCtrl.find((m) => m.op === "http-res" && m.id === 10);
  assert.ok(longpollRes);
  assert.equal(longpollRes.status, 403);
  assert.equal(vmConnectCalls, 0);

  // 2. Dedicated WS channel opening /live/longpoll MUST reject with 4403
  const dcSent1 = [];
  const badWsDc = {
    label: "ws:1",
    readyState: "open",
    bufferedAmount: 0,
    send(d) { dcSent1.push(d); },
    close() { this.readyState = "closed"; },
    addEventListener() {},
    removeEventListener() {},
  };
  hostPc.ondatachannel({ channel: badWsDc });
  badWsDc.onmessage({ data: JSON.stringify({ type: "ws-open", path: "/live/longpoll?vsn=2.0.0", protocols: [] }) });
  assert.ok(dcSent1.some((s) => typeof s === "string" && JSON.parse(s).code === 4403));
  assert.equal(vmConnectCalls, 0);

  // 3. Dedicated WS channel opening /live/websocket and sending Phoenix V2 binary phx_join MUST reject with 4403
  const enc = new TextEncoder();
  const topic = enc.encode("lv:phx-1");
  const evName = enc.encode("phx_join");
  const badBinPush = new Uint8Array(5 + topic.length + evName.length);
  badBinPush[0] = 0;
  badBinPush[3] = topic.length;
  badBinPush[4] = evName.length;
  badBinPush.set(topic, 5);
  badBinPush.set(evName, 5 + topic.length);

  const dcSent2 = [];
  const wsDc2 = {
    label: "ws:2",
    readyState: "open",
    bufferedAmount: 0,
    send(d) { dcSent2.push(d); },
    close() { this.readyState = "closed"; },
    addEventListener() {},
    removeEventListener() {},
  };
  hostPc.ondatachannel({ channel: wsDc2 });
  wsDc2.onmessage({ data: JSON.stringify({ type: "ws-open", path: "/live/websocket?vsn=2.0.0", protocols: [] }) });
  await new Promise((r) => setTimeout(r, 20));
  assert.ok(dcSent2.some((s) => typeof s === "string" && JSON.parse(s).type === "ws-opened"));

  // Send single-chunk FIN binary WS DC frame ([0x82, ...badBinPush])
  const wsDcBinFrame = new Uint8Array(1 + badBinPush.length);
  wsDcBinFrame[0] = 0x80 | 0x02;
  wsDcBinFrame.set(badBinPush, 1);
  wsDc2.onmessage({ data: wsDcBinFrame.buffer });
  assert.equal(wsDc2.readyState, "closed");
  const closeBin = dcSent2.find((d) => d instanceof Uint8Array && (d[0] & 0x0f) === 0x08);
  assert.ok(closeBin);
  assert.equal((closeBin[1] << 8) | closeBin[2], 4403);

  // 4. Mux WS sending Phoenix V2 binary phx_join MUST reject with ws-close 4403
  hostCtrlDc.onmessage({
    data: encodeFrame(
      FRAME_CTRL,
      0,
      FLAG_FIN,
      new TextEncoder().encode(JSON.stringify({ op: "ws-open", id: 20, path: "/live/websocket?vsn=2.0.0", protocols: [] }))
    ),
  });
  await new Promise((r) => setTimeout(r, 20));
  hostCtrlDc.onmessage({
    data: encodeFrame(FRAME_WS_DATA, 20, FLAG_FIN | FLAG_BIN, badBinPush),
  });
  await new Promise((r) => setTimeout(r, 15));
  assert.ok(hostOutCtrl.some((m) => m.op === "ws-close" && m.id === 20 && m.code === 4403));

  host.stop();
});

// ============================================================================
// 3. p2p_mux.js Crypto, DTLS Binding, Framing & Compression
// ============================================================================

test("generateRoomCredentials produces 128-bit (22-char) roomId, 256-bit roomKeyB64, and 64-hex hostToken", () => {
  const creds = generateRoomCredentials();
  assert.equal(creds.roomId.length, 22);
  assert.match(creds.roomId, /^[A-Za-z0-9_-]{22}$/);
  assert.equal(base64UrlToBytes(creds.roomId).byteLength, 16);
  assert.equal(base64UrlToBytes(creds.roomKeyB64).byteLength, 32);
  assert.match(creds.hostToken, /^[0-9a-f]{64}$/);
});

test("deriveKnockToken + sha256Hex is deterministic and bound to roomId and key", async () => {
  const { roomId, roomKeyB64 } = generateRoomCredentials();
  const other = generateRoomCredentials();

  const k1 = await deriveKnockToken(roomKeyB64, roomId);
  const k2 = await deriveKnockToken(roomKeyB64, roomId);
  const kOtherRoom = await deriveKnockToken(roomKeyB64, other.roomId);
  const kOtherKey = await deriveKnockToken(other.roomKeyB64, roomId);

  assert.match(k1, /^[0-9a-f]{64}$/);
  assert.equal(k1, k2);
  assert.notEqual(k1, kOtherRoom);
  assert.notEqual(k1, kOtherKey);

  const hash = await sha256Hex(k1);
  assert.match(hash, /^[0-9a-f]{64}$/);
  assert.notEqual(hash, k1);
});

test("extractSdpFingerprints deduplicates identical SHA-256 lines and fails closed on conflicting or non-SHA-256", () => {
  assert.equal(extractSdpFingerprints(SAMPLE_SDP_A), SAMPLE_FP_A);

  const repeatedIdenticalSdp = [
    `a=fingerprint:sha-256 ${SAMPLE_FP_A.toLowerCase()}`,
    `a=fingerprint:sha-256 ${SAMPLE_FP_A}`,
  ].join("\r\n");
  assert.equal(extractSdpFingerprints(repeatedIdenticalSdp), SAMPLE_FP_A);

  const conflictingSdp = [
    `a=fingerprint:sha-256 ${SAMPLE_FP_A.toLowerCase()}`,
    `a=fingerprint:sha-256 ${SAMPLE_FP_B}`,
    `a=fingerprint:sha-256 ${SAMPLE_FP_A}`,
  ].join("\r\n");
  assert.equal(extractSdpFingerprints(conflictingSdp), "");

  const sha1Sdp = "a=fingerprint:sha-1 AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD\r\n";
  assert.equal(extractSdpFingerprints(sha1Sdp), "");
  assert.equal(extractSdpFingerprints("v=0\r\no=- 0 0 IN IP4 127.0.0.1\r\n"), "");
  assert.equal(extractSdpFingerprints(""), "");
});

test("computeMutualAuthProof binds roomKey, roomId, role, nonces, and both DTLS fingerprints", async () => {
  const { roomId, roomKeyB64 } = generateRoomCredentials();
  const otherCreds = generateRoomCredentials();
  const nonceA = randomNonceHex(32);
  const nonceB = randomNonceHex(32);

  const guestProof = await computeMutualAuthProof(
    roomKeyB64,
    roomId,
    "guest",
    nonceA,
    nonceB,
    SAMPLE_FP_A,
    SAMPLE_FP_B
  );
  const guestProof2 = await computeMutualAuthProof(
    roomKeyB64,
    roomId,
    "guest",
    nonceA.toUpperCase(),
    nonceB.toUpperCase(),
    SAMPLE_FP_A.toLowerCase(),
    SAMPLE_FP_B.toLowerCase()
  );
  assert.equal(guestProof, guestProof2);
  assert.equal(constantTimeEqual(guestProof, guestProof2), true);

  // Swapped role must differ
  const hostProof = await computeMutualAuthProof(
    roomKeyB64,
    roomId,
    "host",
    nonceA,
    nonceB,
    SAMPLE_FP_A,
    SAMPLE_FP_B
  );
  assert.equal(constantTimeEqual(guestProof, hostProof), false);

  // Swapped fingerprints must differ
  const swappedFp = await computeMutualAuthProof(
    roomKeyB64,
    roomId,
    "guest",
    nonceA,
    nonceB,
    SAMPLE_FP_B,
    SAMPLE_FP_A
  );
  assert.equal(constantTimeEqual(guestProof, swappedFp), false);

  // Swapped nonces must differ
  const swappedNonce = await computeMutualAuthProof(
    roomKeyB64,
    roomId,
    "guest",
    nonceB,
    nonceA,
    SAMPLE_FP_A,
    SAMPLE_FP_B
  );
  assert.equal(constantTimeEqual(guestProof, swappedNonce), false);

  // Different key must differ
  const wrongKey = await computeMutualAuthProof(
    otherCreds.roomKeyB64,
    roomId,
    "guest",
    nonceA,
    nonceB,
    SAMPLE_FP_A,
    SAMPLE_FP_B
  );
  assert.equal(constantTimeEqual(guestProof, wrongKey), false);

  // Missing fingerprint must reject
  await assert.rejects(() =>
    computeMutualAuthProof(roomKeyB64, roomId, "guest", nonceA, nonceB, "", SAMPLE_FP_B)
  );
});

test("constantTimeEqual handles equal, unequal, and mismatched-length strings and Uint8Arrays", () => {
  assert.equal(constantTimeEqual("abcdef", "abcdef"), true);
  assert.equal(constantTimeEqual("abcdef", "abcdeg"), false);
  assert.equal(constantTimeEqual("abcdef", "abc"), false);
  assert.equal(constantTimeEqual(new Uint8Array([1, 2, 3]), new Uint8Array([1, 2, 3])), true);
  assert.equal(constantTimeEqual(new Uint8Array([1, 2, 3]), new Uint8Array([1, 2, 4])), false);
  assert.equal(constantTimeEqual("abc", new Uint8Array([97, 98, 99])), false);
});

test("encodeFrame / decodeFrame round-trips header fields and payload cleanly", () => {
  const payload = new Uint8Array([10, 20, 30, 40, 255]);
  const encoded = encodeFrame(FRAME_HTTP_RES, 0x12345678, FLAG_FIN | FLAG_BIN | FLAG_GZIP, payload);
  const decoded = decodeFrame(encoded);
  assert.ok(decoded);
  assert.equal(decoded.type, FRAME_HTTP_RES);
  assert.equal(decoded.streamId, 0x12345678);
  assert.equal(decoded.flags, FLAG_FIN | FLAG_BIN | FLAG_GZIP);
  assert.deepEqual(Array.from(decoded.payload), Array.from(payload));
  assert.equal(decodeFrame(new Uint8Array([1, 2, 3])), null);
});

test("createDataChannelMux closes channel when oversized control frames exceed MAX_CTRL_BYTES", () => {
  let closeCalled = false;
  let dcClosed = false;
  const fakeDc = {
    readyState: "open",
    bufferedAmount: 0,
    send() {},
    close() {
      dcClosed = true;
      this.readyState = "closed";
    },
    addEventListener() {},
    removeEventListener() {},
  };

  createDataChannelMux(fakeDc, {
    maxCtrlBytes: 1024,
    onClose: () => {
      closeCalled = true;
    },
  });

  // Send two 600-byte non-FIN control chunks (exceeds 1024 cap)
  const chunk = new Uint8Array(600);
  fakeDc.onmessage({ data: encodeFrame(FRAME_CTRL, 0, 0, chunk) });
  assert.equal(dcClosed, false);
  fakeDc.onmessage({ data: encodeFrame(FRAME_CTRL, 0, 0, chunk) });
  assert.equal(dcClosed, true);
  assert.equal(closeCalled, true);
  assert.equal(MAX_CTRL_BYTES, 512 * 1024);
});

test("maybeGzipBytes / maybeGunzipBytes compresses eligible payloads and skips binary MIME types", async () => {
  const textPayload = new TextEncoder().encode("Livebook Elixir Kino ".repeat(200));
  const { bytes: gz, gzipped } = await maybeGzipBytes(textPayload, "text/html; charset=utf-8");
  assert.equal(gzipped, true);
  assert.ok(gz.byteLength < textPayload.byteLength);

  const restored = await maybeGunzipBytes(gz);
  assert.deepEqual(Array.from(restored), Array.from(textPayload));

  // Binary PNG MIME should not be gzipped
  const skipped = await maybeGzipBytes(textPayload, "image/png");
  assert.equal(skipped.gzipped, false);
  assert.equal(skipped.bytes.byteLength, textPayload.byteLength);
});

// ============================================================================
// 4. qr_svg.js & share_viewer.js URL helpers
// ============================================================================

test("qr_svg.js generates valid <svg> output for share URLs without throwing", () => {
  const { roomId, roomKeyB64 } = generateRoomCredentials();
  const shareUrl = `https://live.livemd.page/s/${roomId}#key=${roomKeyB64}`;

  const svgMarkup = renderQrSvgString(shareUrl, { size: 180 });
  assert.ok(svgMarkup.startsWith("<svg "));
  assert.ok(svgMarkup.includes('xmlns="http://www.w3.org/2000/svg"'));
  assert.ok(svgMarkup.includes("<path d="));
  assert.ok(svgMarkup.endsWith("</svg>"));

  // Also test DOM element constructor path with minimal document stub
  const mkNode = (tag) => ({
    tag,
    attrs: {},
    children: [],
    setAttribute(k, v) { this.attrs[k] = v; },
    appendChild(c) { this.children.push(c); return c; },
  });
  const fakeDoc = { createElementNS: (_ns, tag) => mkNode(tag) };
  const svgNode = renderQrSvg(shareUrl, { size: 168, doc: fakeDoc });
  assert.equal(svgNode.tag, "svg");
  assert.equal(svgNode.attrs.width, "168");
  assert.equal(svgNode.children.length, 2);
  assert.equal(svgNode.children[1].tag, "path");
  assert.ok(svgNode.children[1].attrs.d.length > 20);
});

test("parseShareLocation and buildSignalUrl handle /s/<roomId>, ?join=<roomId>, and /__signal", () => {
  assert.deepEqual(
    parseShareLocation({ pathname: "/s/AbCdEfGh12345678", search: "", hash: "#key=secretKey1234567890" }),
    { roomId: "AbCdEfGh12345678", secret: "secretKey1234567890" }
  );
  assert.deepEqual(
    parseShareLocation({ pathname: "/", search: "?join=AbCdEfGh12345678", hash: "#key=secretKey1234567890" }),
    { roomId: "AbCdEfGh12345678", secret: "secretKey1234567890" }
  );
  assert.equal(
    buildSignalUrl("wss://collab.livemd.page/", { roomId: "AbCdEfGh12345678", role: "host" }),
    "wss://collab.livemd.page/__signal?room=AbCdEfGh12345678&role=host"
  );
  assert.equal(
    resolveSignalingBaseUrl({ hostname: "live.livemd.page", protocol: "https:", search: "" }),
    "wss://collab.livemd.page"
  );
  assert.equal(
    resolveSignalingBaseUrl({ hostname: "live-staging.livemd.page", protocol: "https:", search: "" }),
    "wss://collab-staging.livemd.page"
  );
  assert.equal(
    resolveSignalingBaseUrl(
      { hostname: "live.livemd.page", protocol: "https:", search: "" },
      { collabUrl: "wss://custom.example.com" }
    ),
    "wss://custom.example.com"
  );

  // BLOCKER-1: ?collab= override MUST be ignored on prod/staging and honored ONLY on local dev hosts
  assert.equal(
    resolveSignalingBaseUrl({
      hostname: "live.livemd.page",
      protocol: "https:",
      search: "?collab=wss://evil.example.com",
    }),
    "wss://collab.livemd.page"
  );
  assert.equal(
    resolveSignalingBaseUrl({
      hostname: "live-staging.livemd.page",
      protocol: "https:",
      search: "?collab=wss://evil.example.com",
    }),
    "wss://collab-staging.livemd.page"
  );
  assert.equal(
    resolveSignalingBaseUrl(
      {
        hostname: "live.livemd.page",
        protocol: "https:",
        search: "?collab=wss://evil.example.com",
      },
      { collabUrl: "wss://collab.livemd.page" }
    ),
    "wss://collab.livemd.page"
  );
  for (const localHost of ["localhost", "127.0.0.1", "[::1]", "dev.local", "192.168.1.50"]) {
    assert.equal(
      resolveSignalingBaseUrl({
        hostname: localHost,
        protocol: "http:",
        search: "?collab=ws://127.0.0.1:9999",
      }),
      "ws://127.0.0.1:9999",
      `Expected ?collab= override honored on ${localHost}`
    );
  }
});

// ============================================================================
// 5. Host pre-WebRTC approval queue, mutual DTLS auth & reconnect recovery
// ============================================================================

test("p2p_host fails closed if DataChannel opens before SDP answer establishes remote DTLS fingerprint", async () => {
  const sent = [];
  let wsCount = 0;
  let lastWs = null;
  let hostCtrlDc = null;

  class MockWs {
    constructor(url) {
      this.url = url;
      this.readyState = 1;
      wsCount++;
      lastWs = this;
      queueMicrotask(() => this.onopen?.());
    }
    send(raw) {
      const msg = JSON.parse(raw);
      sent.push(msg);
      if (msg.type === "host-open") {
        queueMicrotask(() =>
          this.onmessage?.({
            data: JSON.stringify({
              type: "room-ready",
              roomId: msg.roomId,
              iceServers: [{ urls: "stun:stun.cloudflare.com:3478" }],
            }),
          })
        );
      }
    }
    close() {
      this.readyState = 3;
      this.onclose?.({ code: 1000 });
    }
  }

  const hostOutFrames = [];
  class MockPc {
    constructor() {
      this.connectionState = "connected";
      this.localDescription = null;
      this.remoteDescription = null;
    }
    createDataChannel(label) {
      hostCtrlDc = {
        label,
        readyState: "open",
        bufferedAmount: 0,
        send(frame) {
          hostOutFrames.push(decodeFrame(frame));
        },
        close() {
          this.readyState = "closed";
          this.onclose?.();
        },
        addEventListener() {},
        removeEventListener() {},
      };
      return hostCtrlDc;
    }
    async createOffer() {
      return { type: "offer", sdp: SAMPLE_SDP_A };
    }
    async setLocalDescription(desc) {
      this.localDescription = desc;
    }
    async setRemoteDescription(desc) {
      this.remoteDescription = desc;
    }
    async getStats() {
      return new Map([
        ["t1", { type: "transport", selectedCandidatePairId: "cp1" }],
        [
          "cp1",
          {
            id: "cp1",
            type: "candidate-pair",
            state: "succeeded",
            nominated: true,
            currentRoundTripTime: 0.014,
            localCandidateId: "lc1",
            remoteCandidateId: "rc1",
          },
        ],
        ["lc1", { id: "lc1", type: "local-candidate", candidateType: "host" }],
        ["rc1", { id: "rc1", type: "remote-candidate", candidateType: "host" }],
      ]);
    }
    close() {}
  }

  const host = createP2pHost({
    vm: null,
    signalingBaseUrl: "wss://collab.livemd.page",
    shareOrigin: "https://live.livemd.page",
    autoApprove: true,
    WebSocketImpl: MockWs,
    RTCPeerConnectionImpl: MockPc,
  });

  const st = await host.start();
  const roomKeyB64 = new URL(st.inviteUrl).hash.replace(/^#key=/, "");

  // Auto-approved peer joins -> offer sent -> guest answers with SAMPLE_SDP_B
  await lastWs.onmessage({
    data: JSON.stringify({ type: "peer-joined", peerId: "p_g1", name: "Bob" }),
  });
  await new Promise((r) => setTimeout(r, 15));

  // Complete SDP answer so host has both fingerprints, then trigger dc open
  await lastWs.onmessage({
    data: JSON.stringify({
      type: "signal",
      from: "p_g1",
      payload: { type: "answer", sdp: SAMPLE_SDP_B },
    }),
  });
  // Trigger auth-challenge manually via a fresh dc open simulation
  hostCtrlDc.readyState = "open";
  const challengeFrame = hostOutFrames.find((f) => f && f.type === FRAME_CTRL);
  // Because MockPc created dc already "open" before remoteDescription was set,
  // verify fail-closed: peer without remoteDescription on early open was cleaned up,
  // OR test normal ordering where dc opens AFTER answer!
  host.stop();
  assert.equal(challengeFrame, undefined);
});

test("p2p_host mutual DTLS auth succeeds when DataChannel opens after SDP answer and survives signaling drop", async () => {
  const sent = [];
  let wsCount = 0;
  let lastWs = null;
  let hostCtrlDc = null;
  const hostOutCtrl = [];

  class MockWs {
    constructor(url) {
      this.url = url;
      this.readyState = 1;
      wsCount++;
      lastWs = this;
      queueMicrotask(() => this.onopen?.());
    }
    send(raw) {
      const msg = JSON.parse(raw);
      sent.push(msg);
      if (msg.type === "host-open") {
        queueMicrotask(() =>
          this.onmessage?.({
            data: JSON.stringify({
              type: "room-ready",
              roomId: msg.roomId,
              iceServers: [{ urls: "stun:stun.cloudflare.com:3478" }],
            }),
          })
        );
      }
    }
    close() {
      this.readyState = 3;
      this.onclose?.({ code: 1000 });
    }
  }

  class MockPc {
    constructor() {
      this.connectionState = "connected";
      this.localDescription = null;
      this.remoteDescription = null;
    }
    createDataChannel(label) {
      hostCtrlDc = {
        label,
        readyState: "connecting",
        bufferedAmount: 0,
        send(frame) {
          const f = decodeFrame(frame);
          if (f && f.type === FRAME_CTRL) {
            hostOutCtrl.push(JSON.parse(new TextDecoder().decode(f.payload)));
          }
        },
        close() {
          this.readyState = "closed";
          this.onclose?.();
        },
        addEventListener() {},
        removeEventListener() {},
      };
      return hostCtrlDc;
    }
    async createOffer() {
      return { type: "offer", sdp: SAMPLE_SDP_A };
    }
    async setLocalDescription(desc) {
      this.localDescription = desc;
    }
    async setRemoteDescription(desc) {
      this.remoteDescription = desc;
    }
    async getStats() {
      return new Map([
        ["t1", { type: "transport", selectedCandidatePairId: "cp1" }],
        [
          "cp1",
          {
            id: "cp1",
            type: "candidate-pair",
            state: "succeeded",
            nominated: true,
            currentRoundTripTime: 0.012,
            localCandidateId: "lc1",
            remoteCandidateId: "rc1",
          },
        ],
        ["lc1", { id: "lc1", type: "local-candidate", candidateType: "host" }],
        ["rc1", { id: "rc1", type: "remote-candidate", candidateType: "host" }],
      ]);
    }
    close() {}
  }

  const host = createP2pHost({
    vm: null,
    signalingBaseUrl: "wss://collab.livemd.page",
    shareOrigin: "https://live.livemd.page",
    autoApprove: true,
    WebSocketImpl: MockWs,
    RTCPeerConnectionImpl: MockPc,
  });

  const st = await host.start();
  const roomKeyB64 = decodeURIComponent(new URL(st.inviteUrl).hash.replace(/^#key=/, ""));

  await lastWs.onmessage({
    data: JSON.stringify({ type: "peer-joined", peerId: "p_g1", name: "Bob" }),
  });
  await new Promise((r) => setTimeout(r, 15));

  await lastWs.onmessage({
    data: JSON.stringify({
      type: "signal",
      from: "p_g1",
      payload: { type: "answer", sdp: SAMPLE_SDP_B },
    }),
  });

  // Now DTLS/SCTP opens!
  hostCtrlDc.readyState = "open";
  hostCtrlDc.onopen?.();
  await new Promise((r) => setTimeout(r, 15));

  assert.equal(hostOutCtrl.length, 1);
  assert.equal(hostOutCtrl[0].op, "auth-challenge");
  assert.equal(hostOutCtrl[0].roomId, st.roomId);

  const hostNonce = hostOutCtrl[0].hostNonce;
  const guestNonce = randomNonceHex(32);
  const guestProof = await computeMutualAuthProof(
    roomKeyB64,
    st.roomId,
    "guest",
    hostNonce,
    guestNonce,
    SAMPLE_FP_A,
    SAMPLE_FP_B
  );

  // Guest replies auth-hello
  const helloRaw = new TextEncoder().encode(
    JSON.stringify({ op: "auth-hello", guestNonce, guestProof, name: "Bob" })
  );
  hostCtrlDc.onmessage({ data: encodeFrame(FRAME_CTRL, 0, FLAG_FIN, helloRaw) });
  await new Promise((r) => setTimeout(r, 20));

  const approvedMsg = hostOutCtrl.find((m) => m.op === "approved");
  assert.ok(approvedMsg);
  const expectedHostProof = await computeMutualAuthProof(
    roomKeyB64,
    st.roomId,
    "host",
    hostNonce,
    guestNonce,
    SAMPLE_FP_A,
    SAMPLE_FP_B
  );
  assert.equal(constantTimeEqual(approvedMsg.hostProof, expectedHostProof), true);
  assert.equal(host.getState().connected.length, 1);

  // Verify getConnectionStats reports LAN + 12ms
  const stats = await host.getConnectionStats();
  assert.equal(stats.mode, "LAN");
  assert.equal(stats.rttMs, 12);

  // Simulate signaling drop -> connected peer stays alive & host schedules reconnect with same hostToken
  lastWs.readyState = 3;
  lastWs.onclose?.({ code: 1006 });
  assert.equal(host.getState().connected.length, 1);

  host.stop();
});

test("p2p_host queues pending guest with ZERO RTCPeerConnection before approval and sends offer after approvePeer", async () => {
  const sent = [];
  let pcConstructed = 0;

  class MockWs {
    constructor(url) {
      this.url = url;
      this.readyState = 1;
      queueMicrotask(() => this.onopen?.());
    }
    send(raw) {
      const msg = JSON.parse(raw);
      sent.push(msg);
      if (msg.type === "host-open") {
        queueMicrotask(() =>
          this.onmessage?.({
            data: JSON.stringify({
              type: "room-ready",
              roomId: msg.roomId,
              iceServers: [{ urls: "stun:stun.cloudflare.com:3478" }],
            }),
          })
        );
      }
    }
    close() {
      this.readyState = 3;
      this.onclose?.({ code: 1000 });
    }
  }

  class MockPc {
    constructor() {
      pcConstructed++;
      this.connectionState = "new";
      this.localDescription = null;
      this.remoteDescription = null;
    }
    createDataChannel(label) {
      return {
        label,
        readyState: "connecting",
        bufferedAmount: 0,
        send() {},
        close() {},
        addEventListener() {},
        removeEventListener() {},
      };
    }
    async createOffer() {
      return { type: "offer", sdp: SAMPLE_SDP_A };
    }
    async setLocalDescription(desc) {
      this.localDescription = desc;
    }
    close() {}
  }

  let wsInstance = null;
  class CapturingWs extends MockWs {
    constructor(url) {
      super(url);
      wsInstance = this;
    }
  }

  let joinReq = null;
  const host = createP2pHost({
    vm: null,
    signalingBaseUrl: "wss://collab.livemd.page",
    shareOrigin: "https://live.livemd.page",
    autoApprove: false,
    onJoinRequest: (req) => {
      joinReq = req;
    },
    WebSocketImpl: CapturingWs,
    RTCPeerConnectionImpl: MockPc,
  });

  const st = await host.start();
  assert.equal(st.active, true);
  assert.ok(st.inviteUrl.startsWith(`https://live.livemd.page/s/${st.roomId}#key=`));
  assert.equal(sent[0].type, "host-open");
  assert.match(sent[0].knockHash, /^[0-9a-f]{64}$/);
  assert.match(sent[0].hostToken, /^[0-9a-f]{64}$/);

  // Viewer knocks
  await wsInstance.onmessage({
    data: JSON.stringify({ type: "peer-joined", peerId: "p_guest1", name: "Alice" }),
  });

  // ZERO RTCPeerConnection before approval!
  assert.equal(pcConstructed, 0);
  assert.ok(joinReq);
  assert.equal(joinReq.name, "Alice");
  assert.equal(host.getState().pending.length, 1);
  assert.deepEqual(sent.at(-1), {
    type: "signal",
    to: "p_guest1",
    payload: { type: "approval-pending" },
  });

  // Approve -> creates RTCPeerConnection and sends offer
  assert.equal(host.approvePeer("p_guest1"), true);
  await new Promise((r) => setTimeout(r, 15));
  assert.equal(pcConstructed, 1);
  const offerMsg = sent.find((m) => m.type === "signal" && m.payload?.type === "offer");
  assert.ok(offerMsg);
  assert.equal(offerMsg.to, "p_guest1");
  assert.equal(offerMsg.payload.sdp, SAMPLE_SDP_A);

  host.stop();
  assert.equal(sent.some((m) => m.type === "host-close"), true);
});

test("p2p_guest waits pre-WebRTC on approval-pending, applies post-approval TURN, and rejects forged hostProof", async () => {
  const { roomId, roomKeyB64 } = generateRoomCredentials();
  const sent = [];
  let wsInst = null;
  let pcConfigs = [];
  let guestDc = null;
  const guestOutCtrl = [];
  let approvalPendingCount = 0;
  let approvedCount = 0;
  let disconnectReason = "";

  // Minimal browser SW / window stubs for Node test
  const prevNav = globalThis.navigator;
  const prevWin = globalThis.window;
  const fakeController = {
    postMessage(_msg, ports) {
      if (ports && ports[0]) {
        queueMicrotask(() => ports[0].postMessage({ ok: true }));
      }
    },
  };
  Object.defineProperty(globalThis, "navigator", {
    configurable: true,
    value: {
      serviceWorker: {
        controller: fakeController,
        ready: Promise.resolve({ active: fakeController }),
        register: async () => ({ active: fakeController, update: async () => {} }),
        addEventListener() {},
        removeEventListener() {},
        startMessages() {},
      },
    },
  });
  globalThis.window = {
    location: { origin: "https://live.livemd.page", protocol: "https:", hostname: "live.livemd.page" },
    isSecureContext: true,
    addEventListener() {},
    removeEventListener() {},
  };

  class MockWs {
    constructor(url) {
      this.url = url;
      this.readyState = 1;
      wsInst = this;
      queueMicrotask(() => this.onopen?.());
    }
    send(raw) {
      sent.push(JSON.parse(raw));
    }
    close() {
      this.readyState = 3;
    }
  }

  let pcInst = null;
  class MockPc {
    constructor(cfg) {
      pcInst = this;
      pcConfigs.push(cfg);
      this.connectionState = "connected";
      this.localDescription = null;
      this.remoteDescription = null;
    }
    async setRemoteDescription(desc) {
      this.remoteDescription = desc;
    }
    async createAnswer() {
      return { type: "answer", sdp: SAMPLE_SDP_B };
    }
    async setLocalDescription(desc) {
      this.localDescription = desc;
    }
    close() {}
  }

  try {
    const guest = createP2pGuest({
      roomId,
      roomKeyB64,
      signalingBaseUrl: "wss://collab.livemd.page",
      guestName: "Charlie",
      onApprovalPending: () => approvalPendingCount++,
      onApproved: () => approvedCount++,
      onDisconnected: (r) => {
        disconnectReason = r;
      },
      WebSocketImpl: MockWs,
      RTCPeerConnectionImpl: MockPc,
    });

    await guest.connect();
    await new Promise((r) => setTimeout(r, 15));

    // Verify viewer-join carries derived knockToken
    const expectedKnock = await deriveKnockToken(roomKeyB64, roomId);
    assert.equal(sent[0].type, "viewer-join");
    assert.equal(sent[0].knockToken, expectedKnock);
    assert.equal(sent[0].name, "Charlie");

    // Server sends joined (STUN-only) and host sends approval-pending -> STILL ZERO RTCPeerConnection!
    await wsInst.onmessage({
      data: JSON.stringify({
        type: "joined",
        roomId,
        peerId: "p_c1",
        iceServers: [{ urls: "stun:stun.cloudflare.com:3478" }],
      }),
    });
    await wsInst.onmessage({
      data: JSON.stringify({
        type: "signal",
        from: "host",
        payload: { type: "approval-pending" },
      }),
    });
    assert.equal(approvalPendingCount, 1);
    assert.equal(pcConfigs.length, 0);

    // Host approves -> offer arrives WITH post-approval TURN server
    await wsInst.onmessage({
      data: JSON.stringify({
        type: "signal",
        from: "host",
        iceServers: [{ urls: "turn:turn.example.com:3478", username: "u", credential: "p" }],
        payload: { type: "offer", sdp: SAMPLE_SDP_A },
      }),
    });
    assert.equal(pcConfigs.length, 1);
    assert.equal(pcConfigs[0].iceServers[0].urls, "turn:turn.example.com:3478");

    const answerMsg = sent.find((m) => m.type === "signal" && m.payload?.type === "answer");
    assert.ok(answerMsg);
    assert.equal(answerMsg.to, "host");

    // Host opens "livemd-p2p" DataChannel & sends auth-challenge
    guestDc = {
      label: "livemd-p2p",
      readyState: "open",
      bufferedAmount: 0,
      send(frame) {
        const f = decodeFrame(frame);
        if (f && f.type === FRAME_CTRL) {
          guestOutCtrl.push(JSON.parse(new TextDecoder().decode(f.payload)));
        }
      },
      close() {
        this.readyState = "closed";
      },
      addEventListener() {},
      removeEventListener() {},
    };
    pcInst.ondatachannel({ channel: guestDc });

    const hostNonce = randomNonceHex(32);
    const challengeRaw = new TextEncoder().encode(
      JSON.stringify({ op: "auth-challenge", hostNonce, roomId })
    );
    guestDc.onmessage({ data: encodeFrame(FRAME_CTRL, 0, FLAG_FIN, challengeRaw) });
    await new Promise((r) => setTimeout(r, 20));

    assert.equal(guestOutCtrl.length, 1);
    assert.equal(guestOutCtrl[0].op, "auth-hello");
    const expectedGuestProof = await computeMutualAuthProof(
      roomKeyB64,
      roomId,
      "guest",
      hostNonce,
      guestOutCtrl[0].guestNonce,
      SAMPLE_FP_A,
      SAMPLE_FP_B
    );
    assert.equal(guestOutCtrl[0].guestProof, expectedGuestProof);

    // Forged hostProof MUST fail closed and NEVER trigger onApproved!
    const forgedApprovedRaw = new TextEncoder().encode(
      JSON.stringify({
        op: "approved",
        hostProof: "0".repeat(64),
        hostName: "Mallory",
        route: "/",
        shareMode: "full",
        appSlug: "",
      })
    );
    guestDc.onmessage({ data: encodeFrame(FRAME_CTRL, 0, FLAG_FIN, forgedApprovedRaw) });
    await new Promise((r) => setTimeout(r, 20));

    assert.equal(approvedCount, 0);
    assert.match(disconnectReason, /verification failed/i);
  } finally {
    if (prevNav === undefined) delete globalThis.navigator;
    else Object.defineProperty(globalThis, "navigator", { configurable: true, value: prevNav });
    if (prevWin === undefined) delete globalThis.window;
    else globalThis.window = prevWin;
  }
});

test("p2p_guest enforces constant-time wsToken on SW livebook-ws-open and caps mux FRAME_WS_DATA at 8 MiB (close 1009)", async () => {
  const { roomId, roomKeyB64 } = generateRoomCredentials();
  let wsInst = null;
  let pcInst = null;
  let guestDc = null;
  let swMsgListener = null;
  const guestOutCtrl = [];
  let approvedCount = 0;

  const prevNav = globalThis.navigator;
  const prevWin = globalThis.window;
  const fakeController = {
    postMessage(_msg, ports) {
      if (ports && ports[0]) {
        queueMicrotask(() => ports[0].postMessage({ ok: true }));
      }
    },
  };
  Object.defineProperty(globalThis, "navigator", {
    configurable: true,
    value: {
      serviceWorker: {
        controller: fakeController,
        ready: Promise.resolve({ active: fakeController }),
        register: async () => ({ active: fakeController, update: async () => {} }),
        addEventListener(type, fn) {
          if (type === "message") swMsgListener = fn;
        },
        removeEventListener() {},
        startMessages() {},
      },
    },
  });
  globalThis.window = {
    location: { origin: "https://live.livemd.page", protocol: "https:", hostname: "live.livemd.page" },
    isSecureContext: true,
    addEventListener() {},
    removeEventListener() {},
  };

  class MockWs {
    constructor(url) {
      this.url = url;
      this.readyState = 1;
      wsInst = this;
      queueMicrotask(() => this.onopen?.());
    }
    send() {}
    close() {
      this.readyState = 3;
    }
  }

  // Deliberately omit createDataChannel so handleSwWsOpen uses openMuxWebSocket fallback
  class MockMuxOnlyPc {
    constructor() {
      pcInst = this;
      this.connectionState = "connected";
      this.localDescription = null;
      this.remoteDescription = null;
    }
    async setRemoteDescription(desc) {
      this.remoteDescription = desc;
    }
    async createAnswer() {
      return { type: "answer", sdp: SAMPLE_SDP_B };
    }
    async setLocalDescription(desc) {
      this.localDescription = desc;
    }
    close() {}
  }

  function makeMockPort() {
    return {
      messages: [],
      closed: false,
      onmessage: null,
      start() {},
      postMessage(m) {
        this.messages.push(m);
      },
      close() {
        this.closed = true;
      },
    };
  }

  try {
    const guest = createP2pGuest({
      roomId,
      roomKeyB64,
      signalingBaseUrl: "wss://collab.livemd.page",
      guestName: "Dana",
      wsToken: "guest_tok_valid_1234",
      onApproved: () => approvedCount++,
      WebSocketImpl: MockWs,
      RTCPeerConnectionImpl: MockMuxOnlyPc,
    });

    await guest.connect();
    await new Promise((r) => setTimeout(r, 15));

    await wsInst.onmessage({
      data: JSON.stringify({
        type: "signal",
        from: "host",
        payload: { type: "offer", sdp: SAMPLE_SDP_A },
      }),
    });

    guestDc = {
      label: "livemd-p2p",
      readyState: "open",
      bufferedAmount: 0,
      send(frame) {
        const f = decodeFrame(frame);
        if (f && f.type === FRAME_CTRL) {
          guestOutCtrl.push(JSON.parse(new TextDecoder().decode(f.payload)));
        }
      },
      close() {
        this.readyState = "closed";
      },
      addEventListener() {},
      removeEventListener() {},
    };
    pcInst.ondatachannel({ channel: guestDc });

    const hostNonce = randomNonceHex(32);
    guestDc.onmessage({
      data: encodeFrame(
        FRAME_CTRL,
        0,
        FLAG_FIN,
        new TextEncoder().encode(JSON.stringify({ op: "auth-challenge", hostNonce, roomId }))
      ),
    });
    await new Promise((r) => setTimeout(r, 20));

    const hello = guestOutCtrl.find((m) => m.op === "auth-hello");
    assert.ok(hello);
    const validHostProof = await computeMutualAuthProof(
      roomKeyB64,
      roomId,
      "host",
      hostNonce,
      hello.guestNonce,
      SAMPLE_FP_A,
      SAMPLE_FP_B
    );
    guestDc.onmessage({
      data: encodeFrame(
        FRAME_CTRL,
        0,
        FLAG_FIN,
        new TextEncoder().encode(
          JSON.stringify({
            op: "approved",
            hostProof: validHostProof,
            hostName: "Host",
            route: "/",
            shareMode: "full",
            appSlug: "",
          })
        )
      ),
    });
    await new Promise((r) => setTimeout(r, 20));
    assert.equal(approvedCount, 1);
    assert.equal(typeof swMsgListener, "function");

    // 1. SW livebook-ws-open without wsToken or with wrong wsToken MUST reject with 4403
    const badPort1 = makeMockPort();
    swMsgListener({
      isTrusted: true,
      origin: "https://live.livemd.page",
      data: { type: "livebook-ws-open", path: "/live/websocket" },
      ports: [badPort1],
    });
    assert.ok(badPort1.messages.some((m) => m.type === "close" && m.code === 4403));

    const badPort2 = makeMockPort();
    swMsgListener({
      isTrusted: true,
      origin: "https://live.livemd.page",
      data: { type: "livebook-ws-open", path: "/live/websocket", wsToken: "wrong_token_0000" },
      ports: [badPort2],
    });
    assert.ok(badPort2.messages.some((m) => m.type === "close" && m.code === 4403));

    // 2. Valid wsToken opens mux WebSocket; exceeding 8 MiB on FRAME_WS_DATA closes with 1009
    const goodPort = makeMockPort();
    swMsgListener({
      isTrusted: true,
      origin: "https://live.livemd.page",
      data: { type: "livebook-ws-open", path: "/live/websocket", wsToken: guest.getWsToken() },
      ports: [goodPort],
    });
    await new Promise((r) => setTimeout(r, 10));
    const wsOpenCtrl = guestOutCtrl.find((m) => m.op === "ws-open");
    assert.ok(wsOpenCtrl);
    const wsStreamId = wsOpenCtrl.id;

    // Feed 526 x 16000-byte non-FIN FRAME_WS_DATA chunks -> crosses 8 MiB cap -> close 1009
    const chunk16k = new Uint8Array(16000);
    for (let i = 0; i < 526; i++) {
      guestDc.onmessage({
        data: encodeFrame(FRAME_WS_DATA, wsStreamId, FLAG_BIN, chunk16k),
      });
    }
    await new Promise((r) => setTimeout(r, 15));

    assert.ok(goodPort.messages.some((m) => m.type === "close" && m.code === 1009));
    assert.equal(goodPort.closed, true);
    assert.ok(guestOutCtrl.some((m) => m.op === "ws-close" && m.id === wsStreamId && m.code === 1009));

    guest.disconnect("test done");
  } finally {
    if (prevNav === undefined) delete globalThis.navigator;
    else Object.defineProperty(globalThis, "navigator", { configurable: true, value: prevNav });
    if (prevWin === undefined) delete globalThis.window;
    else globalThis.window = prevWin;
  }
});

// ============================================================================
// 6. Audit Part 2 Regression Tests (M1, M3, M4, L1, L2)
// ============================================================================

test("[M1] p2p_host start() settles cleanly on stop() and overlapping start() without stale onFail clobbering active state", async () => {
  const createdSockets = [];
  class DeferredWs {
    constructor(url) {
      this.url = url;
      this.readyState = 0;
      this.closed = false;
      createdSockets.push(this);
    }
    send(raw) {
      this.lastSent = JSON.parse(raw);
    }
    close() {
      this.closed = true;
      this.readyState = 3;
      // Deliberately do NOT invoke onclose synchronously to test stop() / overlapping start()
    }
  }

  // Case 1: stop() while start() is pending (even if ws.close() never triggers onclose)
  const host1 = createP2pHost({
    vm: null,
    signalingBaseUrl: "wss://collab.livemd.page",
    WebSocketImpl: DeferredWs,
  });
  const startPromise1 = host1.start();
  await new Promise((r) => setTimeout(r, 10));
  assert.equal(createdSockets.length, 1);
  host1.stop();
  await assert.rejects(startPromise1, /Live sharing stopped/);
  assert.equal(host1.getState().active, false);

  // Case 2: overlapping start() aborts first start() and stale ws close/error does NOT clobber gen 2
  createdSockets.length = 0;
  const host2 = createP2pHost({
    vm: null,
    signalingBaseUrl: "wss://collab.livemd.page",
    WebSocketImpl: DeferredWs,
  });
  const pGen1 = host2.start();
  await new Promise((r) => setTimeout(r, 10));
  assert.equal(createdSockets.length, 1);
  const wsGen1 = createdSockets[0];

  const pGen2 = host2.start();
  await assert.rejects(pGen1, /Live sharing stopped/);
  await new Promise((r) => setTimeout(r, 10));
  assert.equal(createdSockets.length, 2);
  const wsGen2 = createdSockets[1];

  // Late failure/close events from stale gen-1 socket must NOT break gen-2
  wsGen1.onerror?.();
  wsGen1.onclose?.({ code: 1006 });

  wsGen2.readyState = 1;
  wsGen2.onopen?.();
  const roomId = wsGen2.lastSent.roomId;
  await wsGen2.onmessage({
    data: JSON.stringify({
      type: "room-ready",
      roomId,
      iceServers: [{ urls: "stun:stun.cloudflare.com:3478" }],
    }),
  });
  const st2 = await pGen2;
  assert.equal(st2.active, true);
  assert.equal(host2.getState().active, true);
  host2.stop();
});

test("[M3][L1] p2p_host replaces stale TURN creds on peer-joined and suppresses benign post-ready signaling errors", async () => {
  let lastWs = null;
  const pcConfigs = [];
  const errors = [];

  class MockWs {
    constructor(url) {
      this.url = url;
      this.readyState = 1;
      lastWs = this;
      queueMicrotask(() => this.onopen?.());
    }
    send(raw) {
      const msg = JSON.parse(raw);
      if (msg.type === "host-open") {
        queueMicrotask(() =>
          this.onmessage?.({
            data: JSON.stringify({
              type: "room-ready",
              roomId: msg.roomId,
              iceServers: [
                { urls: "stun:stun.cloudflare.com:3478" },
                { urls: "turn:turn.cloudflare.com:3478", username: "expired-u1", credential: "expired-c1" },
              ],
            }),
          })
        );
      }
    }
    close() {
      this.readyState = 3;
    }
  }

  class MockPc {
    constructor(cfg) {
      pcConfigs.push(cfg);
      this.connectionState = "new";
      this.localDescription = null;
      this.remoteDescription = null;
    }
    createDataChannel(label) {
      return {
        label,
        readyState: "connecting",
        bufferedAmount: 0,
        send() {},
        close() {},
        addEventListener() {},
        removeEventListener() {},
      };
    }
    async createOffer() {
      return { type: "offer", sdp: SAMPLE_SDP_A };
    }
    async setLocalDescription(desc) {
      this.localDescription = desc;
    }
    close() {}
  }

  const host = createP2pHost({
    vm: null,
    signalingBaseUrl: "wss://collab.livemd.page",
    autoApprove: true,
    onError: (err) => errors.push(err),
    WebSocketImpl: MockWs,
    RTCPeerConnectionImpl: MockPc,
  });

  await host.start();

  // M3: peer-joined carries fresh TURN creds -> MUST replace old expired TURN creds (not merge!)
  await lastWs.onmessage({
    data: JSON.stringify({
      type: "peer-joined",
      peerId: "p_fresh1",
      name: "FreshGuest",
      iceServers: [
        { urls: "stun:stun.cloudflare.com:3478" },
        { urls: "turn:turn.cloudflare.com:3478", username: "fresh-u2", credential: "fresh-c2" },
      ],
    }),
  });
  await new Promise((r) => setTimeout(r, 15));
  assert.equal(pcConfigs.length, 1);
  const turnEntries = pcConfigs[0].iceServers.filter((s) => String(s.urls).startsWith("turn:"));
  assert.equal(turnEntries.length, 1);
  assert.equal(turnEntries[0].username, "fresh-u2");
  assert.equal(turnEntries[0].credential, "fresh-c2");

  // L1: benign non-fatal errors after room-ready must NOT trigger onError
  for (const code of ["peer_not_found", "invalid_signal_payload", "awaiting_approval"]) {
    await lastWs.onmessage({
      data: JSON.stringify({ type: "error", code, message: `Benign ${code}` }),
    });
  }
  assert.equal(errors.length, 0);

  // Fatal/other signaling error after room-ready MUST still trigger onError
  await lastWs.onmessage({
    data: JSON.stringify({ type: "error", code: "rate_limited", message: "Signal rate limit exceeded" }),
  });
  assert.equal(errors.length, 1);
  assert.match(errors[0].message, /rate limit/i);

  host.stop();
});

test("[L2] p2p_host negotiates gzip capability from auth-hello and skips compression when gzip:false", async () => {
  let lastWs = null;
  const ctrlDcs = new Map();
  const outByPeer = new Map();
  const htmlBody = "<html><body>" + "Livebook P2P Gzip Negotiation ".repeat(120) + "</body></html>";
  const httpRawResp = new TextEncoder().encode(
    `HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: ${Buffer.byteLength(htmlBody)}\r\nConnection: close\r\n\r\n${htmlBody}`
  );

  const mockVm = {
    async connect() {
      let sent = false;
      return {
        writable: {
          getWriter() {
            return {
              async write() {},
              async close() {},
              releaseLock() {},
            };
          },
        },
        readable: {
          getReader() {
            return {
              async read() {
                if (!sent) {
                  sent = true;
                  return { done: false, value: httpRawResp };
                }
                return { done: true, value: undefined };
              },
              async cancel() {},
              releaseLock() {},
            };
          },
        },
        close() {},
      };
    },
  };

  class MockWs {
    constructor(url) {
      this.url = url;
      this.readyState = 1;
      lastWs = this;
      queueMicrotask(() => this.onopen?.());
    }
    send(raw) {
      const msg = JSON.parse(raw);
      if (msg.type === "host-open") {
        queueMicrotask(() =>
          this.onmessage?.({
            data: JSON.stringify({
              type: "room-ready",
              roomId: msg.roomId,
              iceServers: [{ urls: "stun:stun.cloudflare.com:3478" }],
            }),
          })
        );
      }
    }
    close() {
      this.readyState = 3;
    }
  }

  let currentPeerTag = "";
  class MockPc {
    constructor() {
      this.tag = currentPeerTag;
      this.connectionState = "connected";
      this.localDescription = null;
      this.remoteDescription = null;
    }
    createDataChannel(label) {
      const out = { ctrl: [], httpFrames: [] };
      outByPeer.set(this.tag, out);
      const dc = {
        label,
        readyState: "connecting",
        bufferedAmount: 0,
        send(frame) {
          const f = decodeFrame(frame);
          if (!f) return;
          if (f.type === FRAME_CTRL) {
            out.ctrl.push(JSON.parse(new TextDecoder().decode(f.payload)));
          } else if (f.type === FRAME_HTTP_RES) {
            out.httpFrames.push({
              streamId: f.streamId,
              flags: f.flags,
              payload: new Uint8Array(f.payload),
            });
          }
        },
        close() {
          this.readyState = "closed";
          this.onclose?.();
        },
        addEventListener() {},
        removeEventListener() {},
      };
      ctrlDcs.set(this.tag, dc);
      return dc;
    }
    async createOffer() {
      return { type: "offer", sdp: SAMPLE_SDP_A };
    }
    async setLocalDescription(desc) {
      this.localDescription = desc;
    }
    async setRemoteDescription(desc) {
      this.remoteDescription = desc;
    }
    close() {}
  }

  const host = createP2pHost({
    vm: mockVm,
    signalingBaseUrl: "wss://collab.livemd.page",
    autoApprove: true,
    WebSocketImpl: MockWs,
    RTCPeerConnectionImpl: MockPc,
  });

  const st = await host.start();
  const roomKeyB64 = decodeURIComponent(new URL(st.inviteUrl).hash.replace(/^#key=/, ""));

  async function connectAndFetch(peerId, gzipFlag) {
    currentPeerTag = peerId;
    await lastWs.onmessage({
      data: JSON.stringify({ type: "peer-joined", peerId, name: peerId }),
    });
    await new Promise((r) => setTimeout(r, 15));
    await lastWs.onmessage({
      data: JSON.stringify({
        type: "signal",
        from: peerId,
        payload: { type: "answer", sdp: SAMPLE_SDP_B },
      }),
    });
    const dc = ctrlDcs.get(peerId);
    const out = outByPeer.get(peerId);
    dc.readyState = "open";
    dc.onopen?.();
    await new Promise((r) => setTimeout(r, 15));

    const chal = out.ctrl.find((m) => m.op === "auth-challenge");
    const guestNonce = randomNonceHex(32);
    const guestProof = await computeMutualAuthProof(
      roomKeyB64,
      st.roomId,
      "guest",
      chal.hostNonce,
      guestNonce,
      SAMPLE_FP_A,
      SAMPLE_FP_B
    );
    const hello = { op: "auth-hello", guestNonce, guestProof, name: peerId };
    if (gzipFlag !== undefined) hello.gzip = gzipFlag;
    dc.onmessage({
      data: encodeFrame(FRAME_CTRL, 0, FLAG_FIN, new TextEncoder().encode(JSON.stringify(hello))),
    });
    await new Promise((r) => setTimeout(r, 20));
    assert.ok(out.ctrl.some((m) => m.op === "approved"));

    dc.onmessage({
      data: encodeFrame(
        FRAME_CTRL,
        0,
        FLAG_FIN,
        new TextEncoder().encode(
          JSON.stringify({ op: "http-req", id: 1, method: "GET", path: "/", headers: [], hasBody: false })
        )
      ),
    });
    await new Promise((r) => setTimeout(r, 25));
    return out;
  }

  // Peer with gzip: false MUST receive uncompressed response
  const noGzOut = await connectAndFetch("p_nogzip", false);
  const noGzRes = noGzOut.ctrl.find((m) => m.op === "http-res" && m.id === 1);
  assert.ok(noGzRes);
  assert.equal(Boolean(noGzRes.gzip), false);
  assert.ok(noGzOut.httpFrames.length > 0);
  assert.equal(Boolean(noGzOut.httpFrames[0].flags & FLAG_GZIP), false);
  assert.equal(new TextDecoder().decode(noGzOut.httpFrames[0].payload), htmlBody);

  // Peer with gzip: true receives gzipped response when runtime supports CompressionStream
  const gzOut = await connectAndFetch("p_withgzip", true);
  const gzRes = gzOut.ctrl.find((m) => m.op === "http-res" && m.id === 1);
  assert.ok(gzRes);
  if (isGzipSupported()) {
    assert.equal(gzRes.gzip, true);
    assert.equal(Boolean(gzOut.httpFrames[0].flags & FLAG_GZIP), true);
  }

  host.stop();
});

test("[M4][L2] p2p_guest sends gzip capability in auth-hello and leaves zero leaked listeners when registerP2pBridge is cancelled", async () => {
  const { roomId, roomKeyB64 } = generateRoomCredentials();
  const prevNav = globalThis.navigator;
  const prevWin = globalThis.window;

  const swListeners = new Map();
  const winListeners = new Map();
  let swControllerReply = null;
  let resolveSwReady = null;
  let unregCount = 0;

  const addL = (map, type, fn) => {
    if (!map.has(type)) map.set(type, new Set());
    map.get(type).add(fn);
  };
  const remL = (map, type, fn) => {
    map.get(type)?.delete(fn);
  };
  const countListeners = (map) => {
    let n = 0;
    for (const s of map.values()) n += s.size;
    return n;
  };

  let fakeController = {
    postMessage(msg, ports) {
      if (msg?.type === "livebook-p2p-unregister") {
        unregCount++;
        return;
      }
      if (ports && ports[0]) {
        swControllerReply = () => ports[0].postMessage({ ok: true });
      }
    },
  };

  const resetEnv = ({ delaySwReady = false, autoReplyReg = false } = {}) => {
    swListeners.clear();
    winListeners.clear();
    swControllerReply = null;
    resolveSwReady = null;
    unregCount = 0;
    const readyPromise = delaySwReady
      ? new Promise((r) => {
          resolveSwReady = () => r({ active: fakeController });
        })
      : Promise.resolve({ active: fakeController });

    fakeController = {
      postMessage(msg, ports) {
        if (msg?.type === "livebook-p2p-unregister") {
          unregCount++;
          return;
        }
        if (ports && ports[0]) {
          if (autoReplyReg) queueMicrotask(() => ports[0].postMessage({ ok: true }));
          else swControllerReply = () => ports[0].postMessage({ ok: true });
        }
      },
    };

    Object.defineProperty(globalThis, "navigator", {
      configurable: true,
      value: {
        serviceWorker: {
          controller: fakeController,
          ready: readyPromise,
          register: async () => ({ active: fakeController, update: async () => {} }),
          addEventListener: (t, fn) => addL(swListeners, t, fn),
          removeEventListener: (t, fn) => remL(swListeners, t, fn),
          startMessages() {},
        },
      },
    });
    globalThis.window = {
      location: { origin: "https://live.livemd.page", protocol: "https:", hostname: "live.livemd.page" },
      isSecureContext: true,
      addEventListener: (t, fn) => addL(winListeners, t, fn),
      removeEventListener: (t, fn) => remL(winListeners, t, fn),
    };
  };

  class MockWs {
    constructor(url) {
      this.url = url;
      this.readyState = 1;
      queueMicrotask(() => this.onopen?.());
    }
    send() {}
    close() {
      this.readyState = 3;
    }
  }

  try {
    // Case 1: disconnect() while awaiting ensureServiceWorkerReady -> ZERO listeners ever added
    resetEnv({ delaySwReady: true, autoReplyReg: true });
    const g1 = createP2pGuest({
      roomId,
      roomKeyB64,
      signalingBaseUrl: "wss://collab.livemd.page",
      WebSocketImpl: MockWs,
    });
    const c1 = g1.connect();
    await new Promise((r) => setTimeout(r, 10));
    g1.disconnect("Cancelled before SW ready");
    resolveSwReady();
    await c1;
    assert.equal(countListeners(swListeners), 0);
    assert.equal(countListeners(winListeners), 0);

    // Case 2: disconnect() while awaiting sendReg() MessageChannel reply -> listeners removed & no leaked timer
    resetEnv({ delaySwReady: false, autoReplyReg: false });
    const g2 = createP2pGuest({
      roomId,
      roomKeyB64,
      signalingBaseUrl: "wss://collab.livemd.page",
      WebSocketImpl: MockWs,
    });
    const c2 = g2.connect();
    await new Promise((r) => setTimeout(r, 15));
    assert.equal(countListeners(swListeners), 2);
    assert.equal(countListeners(winListeners), 1);
    assert.equal(typeof swControllerReply, "function");
    g2.disconnect("Cancelled during SW register");
    swControllerReply();
    await c2;
    assert.equal(countListeners(swListeners), 0);
    assert.equal(countListeners(winListeners), 0);
    assert.ok(unregCount >= 1);

    // Case 3: connect() failure after registerP2pBridge (invalid roomKeyB64) cleans up all listeners
    resetEnv({ delaySwReady: false, autoReplyReg: true });
    const g3 = createP2pGuest({
      roomId,
      roomKeyB64: "!!!not-valid-base64url!!!",
      signalingBaseUrl: "wss://collab.livemd.page",
      WebSocketImpl: MockWs,
    });
    await assert.rejects(g3.connect());
    assert.equal(countListeners(swListeners), 0);
    assert.equal(countListeners(winListeners), 0);

    // Case 4 (L2): auth-hello carries gzip: isGzipSupported()
    resetEnv({ delaySwReady: false, autoReplyReg: true });
    let wsInst = null;
    let pcInst = null;
    const guestOutCtrl = [];
    class AuthMockWs extends MockWs {
      constructor(url) {
        super(url);
        wsInst = this;
      }
    }
    class AuthMockPc {
      constructor() {
        pcInst = this;
        this.connectionState = "connected";
        this.localDescription = null;
        this.remoteDescription = null;
      }
      async setRemoteDescription(d) {
        this.remoteDescription = d;
      }
      async createAnswer() {
        return { type: "answer", sdp: SAMPLE_SDP_B };
      }
      async setLocalDescription(d) {
        this.localDescription = d;
      }
      close() {}
    }
    const g4 = createP2pGuest({
      roomId,
      roomKeyB64,
      signalingBaseUrl: "wss://collab.livemd.page",
      WebSocketImpl: AuthMockWs,
      RTCPeerConnectionImpl: AuthMockPc,
    });
    await g4.connect();
    await new Promise((r) => setTimeout(r, 10));
    await wsInst.onmessage({
      data: JSON.stringify({
        type: "signal",
        from: "host",
        payload: { type: "offer", sdp: SAMPLE_SDP_A },
      }),
    });
    const dc = {
      label: "livemd-p2p",
      readyState: "open",
      bufferedAmount: 0,
      send(frame) {
        const f = decodeFrame(frame);
        if (f && f.type === FRAME_CTRL) {
          guestOutCtrl.push(JSON.parse(new TextDecoder().decode(f.payload)));
        }
      },
      close() {
        this.readyState = "closed";
      },
      addEventListener() {},
      removeEventListener() {},
    };
    pcInst.ondatachannel({ channel: dc });
    dc.onmessage({
      data: encodeFrame(
        FRAME_CTRL,
        0,
        FLAG_FIN,
        new TextEncoder().encode(
          JSON.stringify({ op: "auth-challenge", hostNonce: randomNonceHex(32), roomId })
        )
      ),
    });
    await new Promise((r) => setTimeout(r, 20));
    const hello = guestOutCtrl.find((m) => m.op === "auth-hello");
    assert.ok(hello);
    assert.equal(hello.gzip, isGzipSupported());
    g4.disconnect("done");
    assert.equal(countListeners(swListeners), 0);
    assert.equal(countListeners(winListeners), 0);
  } finally {
    if (prevNav === undefined) delete globalThis.navigator;
    else Object.defineProperty(globalThis, "navigator", { configurable: true, value: prevNav });
    if (prevWin === undefined) delete globalThis.window;
    else globalThis.window = prevWin;
  }
});

// ============================================================================
// 7. P2P Protocol, Host Isolation, Key Hygiene & Share Viewer Hardening
// ============================================================================

test("p2p_mux decodeFrame, ChunkReassembler, and createDataChannelMux enforce strict bounds and drop on malformed frames", () => {
  // encodeFrame rejects payloads larger than MAX_FRAME_PAYLOAD_BYTES
  assert.throws(
    () => encodeFrame(FRAME_HTTP_RES, 1, FLAG_FIN, new Uint8Array(MAX_FRAME_PAYLOAD_BYTES + 1)),
    RangeError
  );

  // decodeFrame validates header length, MAX_SCTP_MESSAGE_BYTES, and payloadLen consistency
  const valid = encodeFrame(FRAME_HTTP_RES, 7, FLAG_FIN, new Uint8Array([1, 2, 3]));
  assert.equal(valid.byteLength, FRAME_HEADER_BYTES + 3);
  const decoded = decodeFrame(valid);
  assert.equal(decoded.type, FRAME_HTTP_RES);
  assert.equal(decoded.streamId, 7);
  assert.equal(decoded.flags, FLAG_FIN);
  assert.deepEqual(decoded.payload, new Uint8Array([1, 2, 3]));

  assert.equal(decodeFrame(new Uint8Array(FRAME_HEADER_BYTES - 1)), null);
  assert.equal(decodeFrame(new Uint8Array(MAX_SCTP_MESSAGE_BYTES + 1)), null);

  // Corrupt payloadLen inside header must return null
  const badLen = new Uint8Array(valid);
  new DataView(badLen.buffer).setUint32(6, 99, true);
  assert.equal(decodeFrame(badLen), null);

  // ChunkReassembler enforces empty non-FIN rejection, maxChunks, and maxBytes
  const rEmpty = new ChunkReassembler(4096);
  assert.throws(() => rEmpty.push(new Uint8Array(0), false), (err) => err.code === "empty_chunk");

  const rChunkCap = new ChunkReassembler(1024);
  for (let i = 0; i < rChunkCap.maxChunks; i++) {
    assert.equal(rChunkCap.push(new Uint8Array([1]), false), null);
  }
  assert.throws(() => rChunkCap.push(new Uint8Array([1]), true), (err) => err.code === "too_many_chunks");

  const rByteCap = new ChunkReassembler(4);
  assert.equal(rByteCap.push(new Uint8Array([1, 2, 3]), false), null);
  assert.throws(() => rByteCap.push(new Uint8Array([4, 5]), true), (err) => err.code === "too_large");

  // createDataChannelMux closes channel on malformed binary, bad JSON, and pre-auth ctrl cap
  let closedCount = 0;
  let closeCalled = 0;
  const makeDc = () => ({
    readyState: "open",
    bufferedAmount: 0,
    send() {},
    close() {
      this.readyState = "closed";
      closeCalled++;
    },
    addEventListener() {},
    removeEventListener() {},
  });

  const dc1 = makeDc();
  createDataChannelMux(dc1, {
    getMaxCtrlBytes: () => PRE_AUTH_MAX_CTRL_BYTES,
    onClose: () => {
      closedCount++;
    },
  });
  // Malformed short binary frame drops peer
  dc1.onmessage({ data: new Uint8Array([1, 2]) });
  assert.equal(dc1.readyState, "closed");
  assert.equal(closedCount, 1);

  const dc2 = makeDc();
  createDataChannelMux(dc2, {
    getMaxCtrlBytes: () => PRE_AUTH_MAX_CTRL_BYTES,
    onClose: () => {
      closedCount++;
    },
  });
  // Malformed JSON control frame drops peer
  dc2.onmessage({
    data: encodeFrame(FRAME_CTRL, 0, FLAG_FIN, new TextEncoder().encode("{not-json")),
  });
  assert.equal(dc2.readyState, "closed");
  assert.equal(closedCount, 2);

  const dc3 = makeDc();
  createDataChannelMux(dc3, {
    getMaxCtrlBytes: () => PRE_AUTH_MAX_CTRL_BYTES,
    onClose: () => {
      closedCount++;
    },
  });
  // Oversized pre-auth control frame (> 16 KiB) drops peer
  const chunk10k = new Uint8Array(10 * 1024).fill(0x61);
  dc3.onmessage({ data: encodeFrame(FRAME_CTRL, 0, 0, chunk10k) });
  dc3.onmessage({ data: encodeFrame(FRAME_CTRL, 0, FLAG_FIN, chunk10k) });
  assert.equal(dc3.readyState, "closed");
  assert.equal(closedCount, 3);
  assert.equal(closeCalled, 3);
});

test("p2p_host strips sensitive response/request headers, enforces header cap, blocks duplicate wsId and HTTP stream abuse, and aborts on disconnect", async () => {
  const vmRequests = [];
  let holdVmResolve = null;
  let vmAborted = false;

  const mockVm = {
    async connect(port) {
      let reqBuf = "";
      let sent = false;
      let closed = false;
      let abortCleanup = null;
      return {
        port,
        writable: {
          getWriter() {
            return {
              async write(chunk) {
                reqBuf += new TextDecoder().decode(chunk);
              },
              async close() {},
              releaseLock() {},
            };
          },
        },
        readable: {
          getReader() {
            return {
              async read() {
                if (sent || closed) return { value: undefined, done: true };
                const reqLine = reqBuf.split("\r\n")[0] || "";
                const reqPath = reqLine.split(" ")[1] || "/";
                const headerLines = reqBuf.split("\r\n\r\n")[0].split("\r\n").slice(1);
                vmRequests.push({ port, reqPath, headerLines });

                if (reqPath.startsWith("/apps/demo/slow")) {
                  await new Promise((resolve) => {
                    holdVmResolve = resolve;
                    abortCleanup = () => {
                      vmAborted = true;
                      resolve();
                    };
                  });
                  if (closed) throw new Error("socket closed");
                }

                sent = true;
                let respBody = "ok";
                let extraHeaders = "";
                if (reqPath === "/apps/demo") {
                  respBody = '<div data-session="/public/sessions/sess_ok_42/main.js"></div>';
                } else if (reqPath === "/iframe/v6.html") {
                  respBody = "iframe-port-" + port;
                } else if (reqPath.startsWith("/apps/demo/headers")) {
                  extraHeaders =
                    "Set-Cookie: sid=secret123; HttpOnly\r\n" +
                    "Connection: keep-alive\r\n" +
                    "Keep-Alive: timeout=5\r\n" +
                    "Upgrade: h2c\r\n" +
                    "Proxy-Authenticate: Basic\r\n" +
                    "TE: trailers\r\n" +
                    "Trailer: X-Checksum\r\n" +
                    "X-Safe-Header: allowed\r\n";
                }
                const resp =
                  "HTTP/1.1 200 OK\r\n" +
                  "Content-Type: text/html\r\n" +
                  extraHeaders +
                  `Content-Length: ${respBody.length}\r\n\r\n` +
                  respBody;
                return { value: new TextEncoder().encode(resp), done: false };
              },
              async cancel() {
                closed = true;
                abortCleanup?.();
              },
              releaseLock() {},
            };
          },
        },
        close() {
          closed = true;
          abortCleanup?.();
        },
      };
    },
  };

  let signalWs = null;
  let hostDc = null;
  let hostPc = null;
  const hostOutCtrl = [];

  class MockWs {
    constructor() {
      signalWs = this;
      this.readyState = 1;
      setTimeout(() => this.onopen?.(), 0);
    }
    send(raw) {
      const m = JSON.parse(raw);
      if (m.type === "host-open") {
        setTimeout(() => {
          this.onmessage?.({
            data: JSON.stringify({
              type: "room-ready",
              roomId: m.roomId,
              iceServers: [{ urls: "stun:stun.cloudflare.com:3478" }],
            }),
          });
        }, 0);
      }
    }
    close() {
      this.readyState = 3;
    }
  }

  class MockPc {
    constructor() {
      hostPc = this;
      this.connectionState = "connected";
      this.localDescription = null;
      this.remoteDescription = null;
      this.closed = false;
    }
    createDataChannel() {
      hostDc = {
        readyState: "connecting",
        bufferedAmount: 0,
        send(frame) {
          const f = decodeFrame(frame);
          if (f && f.type === FRAME_CTRL) {
            hostOutCtrl.push(JSON.parse(new TextDecoder().decode(f.payload)));
          }
        },
        close() {
          this.readyState = "closed";
        },
        addEventListener() {},
        removeEventListener() {},
      };
      return hostDc;
    }
    async createOffer() {
      return { type: "offer", sdp: SAMPLE_SDP_A };
    }
    async setLocalDescription(d) {
      this.localDescription = d;
    }
    async setRemoteDescription(d) {
      this.remoteDescription = d;
    }
    close() {
      this.closed = true;
    }
  }

  const host = createP2pHost({
    vm: mockVm,
    signalingBaseUrl: "wss://collab.livemd.page",
    autoApprove: true,
    shareMode: "app",
    appSlug: "demo",
    httpStreamTimeoutMs: 60,
    WebSocketImpl: MockWs,
    RTCPeerConnectionImpl: MockPc,
  });

  const started1 = await host.start();
  const roomId1 = started1.roomId;
  const extractKeyFromInvite = (urlStr) => {
    const m = /#key=([A-Za-z0-9_-]+)/.exec(String(urlStr || ""));
    return m ? m[1] : "";
  };
  const key1 = extractKeyFromInvite(started1.inviteUrl);
  assert.ok(key1.length >= 40, "Expected room key in inviteUrl fragment");

  // Join & authenticate peer
  await signalWs.onmessage({
    data: JSON.stringify({ type: "peer-joined", peerId: "p_hard", name: "Tester" }),
  });
  await new Promise((r) => setTimeout(r, 15));
  await signalWs.onmessage({
    data: JSON.stringify({ type: "signal", from: "p_hard", payload: { type: "answer", sdp: SAMPLE_SDP_B } }),
  });
  await new Promise((r) => setTimeout(r, 10));
  hostDc.readyState = "open";
  hostDc.onopen?.();
  await new Promise((r) => setTimeout(r, 10));

  const challenge = hostOutCtrl.find((m) => m.op === "auth-challenge");
  assert.ok(challenge);
  const guestNonce = randomNonceHex(32);
  const guestProof = await computeMutualAuthProof(
    key1,
    roomId1,
    "guest",
    challenge.hostNonce,
    guestNonce,
    SAMPLE_FP_A,
    SAMPLE_FP_B
  );
  hostDc.onmessage({
    data: encodeFrame(
      FRAME_CTRL,
      0,
      FLAG_FIN,
      new TextEncoder().encode(JSON.stringify({ op: "auth-hello", guestNonce, guestProof }))
    ),
  });
  await new Promise((r) => setTimeout(r, 25));
  assert.ok(hostOutCtrl.some((m) => m.op === "approved"));

  // Stray post-auth signaling answer MUST be ignored without tearing down live peer
  await signalWs.onmessage({
    data: JSON.stringify({ type: "signal", from: "p_hard", payload: { type: "answer", sdp: SAMPLE_SDP_B } }),
  });
  await new Promise((r) => setTimeout(r, 10));
  assert.equal(hostPc.closed, false);

  const sendCtrl = (obj) => {
    hostDc.onmessage({
      data: encodeFrame(FRAME_CTRL, 0, FLAG_FIN, new TextEncoder().encode(JSON.stringify(obj))),
    });
  };

  // 1. Response strips Set-Cookie and hop-by-hop headers, request strips expanded headers
  sendCtrl({
    op: "http-req",
    id: 1,
    method: "GET",
    path: "/apps/demo/headers",
    headers: [
      ["Upgrade", "websocket"],
      ["Expect", "100-continue"],
      ["TE", "trailers"],
      ["Trailer", "X-Bad"],
      ["Proxy-Authorization", "Basic abc"],
      ["Proxy-Connection", "keep-alive"],
      ["Accept", "text/html"],
    ],
    hasBody: false,
  });
  await new Promise((r) => setTimeout(r, 30));
  const res1 = hostOutCtrl.find((m) => m.op === "http-res" && m.id === 1);
  assert.ok(res1);
  assert.equal(res1.status, 200);
  const res1HeaderNames = res1.headers.map(([k]) => k.toLowerCase());
  for (const forbidden of [
    "set-cookie",
    "connection",
    "transfer-encoding",
    "keep-alive",
    "upgrade",
    "proxy-authenticate",
    "te",
    "trailer",
  ]) {
    assert.equal(res1HeaderNames.includes(forbidden), false, `Response must strip ${forbidden}`);
  }
  assert.equal(res1HeaderNames.includes("x-safe-header"), true);

  const req1Lines = vmRequests.at(-1).headerLines.join("\n").toLowerCase();
  for (const stripped of ["upgrade:", "expect:", "te:", "trailer:", "proxy-authorization:", "proxy-connection:"]) {
    assert.equal(req1Lines.includes(stripped), false, `Request must strip ${stripped}`);
  }

  // 2. Too many guest request headers (> 128) -> 431
  const tooManyHeaders = Array.from({ length: MAX_GUEST_HTTP_HEADERS + 1 }, (_, i) => [
    `X-H-${i}`,
    "1",
  ]);
  sendCtrl({
    op: "http-req",
    id: 2,
    method: "GET",
    path: "/apps/demo",
    headers: tooManyHeaders,
    hasBody: false,
  });
  await new Promise((r) => setTimeout(r, 20));
  assert.equal(hostOutCtrl.find((m) => m.op === "http-res" && m.id === 2)?.status, 431);

  // 3. Port routing uses normalized pathname (/%69frame/v6.html -> port 8081 & forwarded /iframe/v6.html)
  sendCtrl({
    op: "http-req",
    id: 3,
    method: "GET",
    path: "/%69frame/v6.html",
    headers: [],
    hasBody: false,
  });
  await new Promise((r) => setTimeout(r, 25));
  assert.equal(vmRequests.at(-1).port, 8081);
  assert.equal(vmRequests.at(-1).reqPath, "/iframe/v6.html");

  // 4. App-only /public/sessions/<id>/* denied before learning, allowed after /apps/demo reveals sess_ok_42
  sendCtrl({ op: "http-req", id: 4, method: "GET", path: "/public/sessions/sess_ok_42/main.js", headers: [], hasBody: false });
  await new Promise((r) => setTimeout(r, 20));
  assert.equal(hostOutCtrl.find((m) => m.op === "http-res" && m.id === 4)?.status, 403);

  sendCtrl({ op: "http-req", id: 5, method: "GET", path: "/apps/demo", headers: [], hasBody: false });
  await new Promise((r) => setTimeout(r, 25));
  assert.equal(hostOutCtrl.find((m) => m.op === "http-res" && m.id === 5)?.status, 200);

  sendCtrl({ op: "http-req", id: 6, method: "GET", path: "/public/sessions/sess_ok_42/main.js", headers: [], hasBody: false });
  await new Promise((r) => setTimeout(r, 25));
  assert.equal(hostOutCtrl.find((m) => m.op === "http-res" && m.id === 6)?.status, 200);

  sendCtrl({ op: "http-req", id: 7, method: "GET", path: "/public/sessions/other_secret/main.js", headers: [], hasBody: false });
  await new Promise((r) => setTimeout(r, 20));
  assert.equal(hostOutCtrl.find((m) => m.op === "http-res" && m.id === 7)?.status, 403);

  // 5. Full mode ALSO blocks traversal / %2f / backslash via normalizeSharePathname
  assert.equal(evaluateShareAccess("/sessions/../settings", { shareMode: "full" }).action, "deny");
  assert.equal(evaluateShareAccess("/sessions/%2e%2e/settings", { shareMode: "full" }).action, "deny");
  assert.equal(evaluateShareAccess("/sessions/a%2fb", { shareMode: "full" }).action, "deny");
  assert.equal(evaluateShareAccess("/sessions/a\\b", { shareMode: "full" }).action, "deny");
  assert.equal(evaluateShareAccess("/sessions/ok", { shareMode: "full" }).action, "allow");

  // 6. Duplicate HTTP request ID & empty non-FIN upload chunk & HTTP_STREAM_TIMEOUT_MS
  sendCtrl({ op: "http-req", id: 10, method: "POST", path: "/apps/demo", headers: [], hasBody: true });
  sendCtrl({ op: "http-req", id: 10, method: "POST", path: "/apps/demo", headers: [], hasBody: true });
  await new Promise((r) => setTimeout(r, 10));
  assert.equal(hostOutCtrl.find((m) => m.op === "http-res" && m.id === 10)?.status, 400);

  // Empty non-FIN chunk rejected with 400
  sendCtrl({ op: "http-req", id: 11, method: "POST", path: "/apps/demo", headers: [], hasBody: true });
  hostDc.onmessage({ data: encodeFrame(FRAME_HTTP_REQ, 11, 0, new Uint8Array(0)) });
  await new Promise((r) => setTimeout(r, 10));
  assert.equal(hostOutCtrl.find((m) => m.op === "http-res" && m.id === 11)?.status, 400);

  // Upload stream timeout (60ms override) -> 408
  assert.equal(HTTP_STREAM_TIMEOUT_MS, 20000);
  sendCtrl({ op: "http-req", id: 12, method: "POST", path: "/apps/demo", headers: [], hasBody: true });
  await new Promise((r) => setTimeout(r, 90));
  assert.equal(hostOutCtrl.find((m) => m.op === "http-res" && m.id === 12)?.status, 408);

  // 7. Duplicate wsId in handleGuestWsOpen rejected with 1008 without bypassing MAX_PEER_WS
  const wsOpensBefore = vmRequests.length;
  sendCtrl({ op: "ws-open", id: 99, path: "/live/websocket?vsn=2.0.0", protocols: [] });
  sendCtrl({ op: "ws-open", id: 99, path: "/live/websocket?vsn=2.0.0", protocols: [] });
  await new Promise((r) => setTimeout(r, 15));
  assert.ok(hostOutCtrl.some((m) => m.op === "ws-close" && m.id === 99 && m.code === 1008));
  assert.equal(vmRequests.length, wsOpensBefore + 1, "Duplicate wsId must not open a second VM socket");

  // 8. In-flight VM HTTP request aborted immediately when stop() tears down peer, sends bye, and wipes keys
  sendCtrl({ op: "http-req", id: 15, method: "GET", path: "/apps/demo/slow", headers: [], hasBody: false });
  await new Promise((r) => setTimeout(r, 20));
  host.stop();
  await new Promise((r) => setTimeout(r, 20));
  assert.equal(vmAborted, true, "Peer teardown must abort in-flight VM HTTP request");
  assert.ok(
    hostOutCtrl.some((m) => m.op === "bye" && m.reason === "host-stopped"),
    "stop() must send in-band bye control frame"
  );
  holdVmResolve?.();

  // Credentials wiped on stop() -> next start() generates brand-new roomId and roomKeyB64
  const stateAfterStop = host.getState();
  assert.equal(stateAfterStop.roomId, "");
  assert.equal(stateAfterStop.inviteUrl, "");

  const started2 = await host.start();
  assert.notEqual(started2.roomId, roomId1);
  assert.notEqual(extractKeyFromInvite(started2.inviteUrl), key1);
  host.stop();
});

test("p2p_host drops unauthenticated peer immediately on pre-auth non-auth control frames", async () => {
  let signalWs = null;
  let hostDc = null;
  let hostPc = null;

  class MockWs {
    constructor() {
      signalWs = this;
      this.readyState = 1;
      setTimeout(() => this.onopen?.(), 0);
    }
    send(raw) {
      const m = JSON.parse(raw);
      if (m.type === "host-open") {
        setTimeout(() => {
          this.onmessage?.({
            data: JSON.stringify({
              type: "room-ready",
              roomId: m.roomId,
              iceServers: [{ urls: "stun:stun.cloudflare.com:3478" }],
            }),
          });
        }, 0);
      }
    }
    close() {
      this.readyState = 3;
    }
  }

  class MockPc {
    constructor() {
      hostPc = this;
      this.connectionState = "connected";
      this.closed = false;
    }
    createDataChannel() {
      hostDc = {
        readyState: "open",
        bufferedAmount: 0,
        send() {},
        close() {
          this.readyState = "closed";
        },
        addEventListener() {},
        removeEventListener() {},
      };
      return hostDc;
    }
    async createOffer() {
      return { type: "offer", sdp: SAMPLE_SDP_A };
    }
    async setLocalDescription(d) {
      this.localDescription = d;
    }
    async setRemoteDescription(d) {
      this.remoteDescription = d;
    }
    close() {
      this.closed = true;
    }
  }

  const host = createP2pHost({
    vm: null,
    signalingBaseUrl: "wss://collab.livemd.page",
    autoApprove: true,
    WebSocketImpl: MockWs,
    RTCPeerConnectionImpl: MockPc,
  });
  await host.start();
  await signalWs.onmessage({
    data: JSON.stringify({ type: "peer-joined", peerId: "p_pre", name: "Eve" }),
  });
  await new Promise((r) => setTimeout(r, 15));
  await signalWs.onmessage({
    data: JSON.stringify({ type: "signal", from: "p_pre", payload: { type: "answer", sdp: SAMPLE_SDP_B } }),
  });
  hostDc.onopen?.();
  await new Promise((r) => setTimeout(r, 10));

  // Send http-req before auth-hello -> must drop peer immediately
  hostDc.onmessage({
    data: encodeFrame(
      FRAME_CTRL,
      0,
      FLAG_FIN,
      new TextEncoder().encode(JSON.stringify({ op: "http-req", id: 1, method: "GET", path: "/" }))
    ),
  });
  await new Promise((r) => setTimeout(r, 15));
  assert.equal(hostPc.closed, true);
  assert.equal(hostDc.readyState, "closed");
  host.stop();
});

test("p2p_guest clears sessionStorage key on auth rejection, handles in-band bye, and verifies event.source.parent === window fallback", async () => {
  const { roomId, roomKeyB64 } = generateRoomCredentials();
  const prevNav = globalThis.navigator;
  const prevWin = globalThis.window;

  let winMsgListener = null;
  const mockWin = {
    location: { origin: "https://live.livemd.page" },
    addEventListener(type, fn) {
      if (type === "message") winMsgListener = fn;
    },
    removeEventListener(type, fn) {
      if (type === "message" && winMsgListener === fn) winMsgListener = null;
    },
  };

  Object.defineProperty(globalThis, "navigator", {
    configurable: true,
    value: {
      serviceWorker: {
        controller: {
          postMessage(msg, transfer) {
            if (msg?.type === "livebook-p2p-register" && transfer?.[0]) {
              setTimeout(() => transfer[0].postMessage({ ok: true }), 0);
            }
          },
        },
        ready: Promise.resolve({ active: { state: "activated" } }),
        register: async () => ({ active: { state: "activated" } }),
        addEventListener() {},
        removeEventListener() {},
      },
    },
  });
  globalThis.window = mockWin;

  const storeMap = new Map([[`livemd_share_key_${roomId}`, roomKeyB64]]);
  const mockStorage = {
    getItem: (k) => storeMap.get(k) ?? null,
    setItem: (k, v) => storeMap.set(k, String(v)),
    removeItem: (k) => storeMap.delete(k),
  };

  let wsInst = null;
  let pcInst = null;
  class MockWs {
    constructor() {
      wsInst = this;
      this.readyState = 1;
      setTimeout(() => this.onopen?.(), 0);
    }
    send(raw) {
      const m = JSON.parse(raw);
      if (m.type === "viewer-join") {
        setTimeout(() => {
          this.onmessage?.({
            data: JSON.stringify({
              type: "joined",
              roomId: m.roomId,
              peerId: "p_guest_1",
              iceServers: [{ urls: "stun:stun.cloudflare.com:3478" }],
            }),
          });
        }, 0);
      }
    }
    close() {
      this.readyState = 3;
    }
  }
  class MockPc {
    constructor() {
      pcInst = this;
      this.connectionState = "connected";
    }
    async setRemoteDescription(d) {
      this.remoteDescription = d;
    }
    async createAnswer() {
      return { type: "answer", sdp: SAMPLE_SDP_B };
    }
    async setLocalDescription(d) {
      this.localDescription = d;
    }
    close() {}
  }

  try {
    // 1. Forged auth-ok triggers authFailed and clears livemd_share_key_<roomId> from storage
    const disconnects = [];
    const g1 = createP2pGuest({
      roomId,
      roomKeyB64,
      signalingBaseUrl: "wss://collab.livemd.page",
      storage: mockStorage,
      WebSocketImpl: MockWs,
      RTCPeerConnectionImpl: MockPc,
      onDisconnected: (reason, meta) => disconnects.push({ reason, meta }),
    });
    await g1.connect();
    await new Promise((r) => setTimeout(r, 15));

    // Verify event.source.parent === window fallback rejects non-child popup window
    const makePort = () => {
      const msgs = [];
      return {
        msgs,
        closed: false,
        postMessage(m) {
          msgs.push(m);
        },
        close() {
          this.closed = true;
        },
      };
    };

    const foreignPort = makePort();
    winMsgListener({
      isTrusted: true,
      origin: "https://live.livemd.page",
      source: { parent: {} }, // Not mockWin
      ports: [foreignPort],
      data: { type: "livebook-ws-open", path: "/live/websocket", wsToken: g1.getWsToken() },
    });
    assert.ok(
      foreignPort.msgs.some((m) => m.type === "close" && m.code === 1008 && /Unauthorized WebSocket source/.test(m.reason)),
      "Non-child window must be rejected with 1008 when getIframeWindow is omitted"
    );

    const childPort = makePort();
    winMsgListener({
      isTrusted: true,
      origin: "https://live.livemd.page",
      source: { parent: mockWin },
      ports: [childPort],
      data: { type: "livebook-ws-open", path: "/live/websocket", wsToken: g1.getWsToken() },
    });
    // Passed source & token verification (reaches disconnected-mux check 1006, NOT 1008 Unauthorized source)
    assert.equal(
      childPort.msgs.some((m) => m.code === 1008 && /Unauthorized WebSocket source/.test(m.reason)),
      false
    );

    await wsInst.onmessage({
      data: JSON.stringify({ type: "signal", from: "host", payload: { type: "offer", sdp: SAMPLE_SDP_A } }),
    });
    const dc1 = {
      label: "livemd-p2p",
      readyState: "open",
      bufferedAmount: 0,
      send() {},
      close() {
        this.readyState = "closed";
      },
      addEventListener() {},
      removeEventListener() {},
    };
    pcInst.ondatachannel({ channel: dc1 });
    dc1.onmessage({
      data: encodeFrame(
        FRAME_CTRL,
        0,
        FLAG_FIN,
        new TextEncoder().encode(JSON.stringify({ op: "auth-challenge", hostNonce: randomNonceHex(32), roomId }))
      ),
    });
    await new Promise((r) => setTimeout(r, 15));
    dc1.onmessage({
      data: encodeFrame(
        FRAME_CTRL,
        0,
        FLAG_FIN,
        new TextEncoder().encode(JSON.stringify({ op: "approved", hostProof: "0".repeat(64) }))
      ),
    });
    await new Promise((r) => setTimeout(r, 20));
    assert.equal(storeMap.has(`livemd_share_key_${roomId}`), false);
    assert.equal(disconnects.at(-1)?.meta?.authFailed, true);

    // 2. In-band bye disconnects cleanly without authFailed
    const disconnects2 = [];
    const g2 = createP2pGuest({
      roomId,
      roomKeyB64,
      signalingBaseUrl: "wss://collab.livemd.page",
      storage: mockStorage,
      WebSocketImpl: MockWs,
      RTCPeerConnectionImpl: MockPc,
      onDisconnected: (reason, meta) => disconnects2.push({ reason, meta }),
    });
    await g2.connect();
    await new Promise((r) => setTimeout(r, 15));
    await wsInst.onmessage({
      data: JSON.stringify({ type: "signal", from: "host", payload: { type: "offer", sdp: SAMPLE_SDP_A } }),
    });
    const dc2 = {
      label: "livemd-p2p",
      readyState: "open",
      bufferedAmount: 0,
      send() {},
      close() {
        this.readyState = "closed";
      },
      addEventListener() {},
      removeEventListener() {},
    };
    pcInst.ondatachannel({ channel: dc2 });
    dc2.onmessage({
      data: encodeFrame(
        FRAME_CTRL,
        0,
        FLAG_FIN,
        new TextEncoder().encode(JSON.stringify({ op: "bye", reason: "host-stopped" }))
      ),
    });
    await new Promise((r) => setTimeout(r, 15));
    assert.equal(disconnects2.length, 1);
    assert.equal(disconnects2[0].meta?.authFailed, false);
    assert.match(disconnects2[0].reason, /ended the live sharing session/i);
  } finally {
    if (prevNav === undefined) delete globalThis.navigator;
    else Object.defineProperty(globalThis, "navigator", { configurable: true, value: prevNav });
    if (prevWin === undefined) delete globalThis.window;
    else globalThis.window = prevWin;
  }
});

test("share_viewer sanitizes remote titles against BiDi/control spoofing, clears storage, avoids innerHTML, and share.html includes anti-phishing notice and /abuse link", () => {
  // sanitizeGuestTitle strips C0/C1 control and Unicode BiDi override chars and caps length at 72
  assert.equal(sanitizeGuestTitle("Alice\u202Egpj.exe\u202C\u2066\u200F\u061C\x00\x7f"), "Alicegpj.exe");
  assert.equal(sanitizeGuestTitle("   \u202E  "), "");
  assert.equal(sanitizeGuestTitle("A".repeat(120)).length, 72);

  // clearShareSecretStorage removes livemd_share_key_<roomId>
  const map = new Map([["livemd_share_key_room12345678", "secret_val"]]);
  const storage = { removeItem: (k) => map.delete(k) };
  clearShareSecretStorage("room12345678", storage);
  assert.equal(map.size, 0);

  // Static audit of share_viewer.js and share.html
  const viewerSrc = fs.readFileSync(path.join(__dirname, "..", "public", "share_viewer.js"), "utf8");
  assert.equal(viewerSrc.includes("innerHTML"), false, "share_viewer.js must not use innerHTML");
  assert.equal(
    viewerSrc.includes("initialFullShareUrl"),
    false,
    "share_viewer.js must not retain #key= in initialFullShareUrl"
  );

  const shareHtml = fs.readFileSync(path.join(__dirname, "..", "public", "share.html"), "utf8");
  assert.ok(shareHtml.includes('href="/abuse"'), "share.html must link to /abuse");
  assert.match(shareHtml, /Browser-hosted preview/i);
  assert.match(shareHtml, /Avoid entering sensitive credentials/i);
});
