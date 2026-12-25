import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import vm from "node:vm";
import zlib from "node:zlib";
import { fileURLToPath } from "node:url";

import {
  CookieJar,
  StreamBuffer,
  latin1Enc,
  validateWsProtocols,
  guestHttpRequest,
  openGuestWebSocket,
  ensureServiceWorkerReady,
  createLivebookHostBridge,
  GUEST_HTTP_TIMEOUT_MS,
  GUEST_WS_HANDSHAKE_TIMEOUT_MS,
  MAX_COOKIES,
  MAX_COOKIE_LENGTH,
} from "../public/bridge/livebook_bridge.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(__dirname, "..");

function createMockPortPair() {
  const port1 = {
    messages: [],
    closed: false,
    onmessage: null,
    start() {},
    postMessage(data) {
      if (port2.closed) return;
      port2.messages.push(data);
      if (typeof port2.onmessage === "function") {
        queueMicrotask(() => port2.onmessage?.({ data }));
      }
    },
    close() {
      port1.closed = true;
    },
  };
  const port2 = {
    messages: [],
    closed: false,
    onmessage: null,
    start() {},
    postMessage(data) {
      if (port1.closed) return;
      port1.messages.push(data);
      if (typeof port1.onmessage === "function") {
        queueMicrotask(() => port1.onmessage?.({ data }));
      }
    },
    close() {
      port2.closed = true;
    },
  };
  return { port1, port2 };
}

class MockMessageChannel {
  constructor() {
    const pair = createMockPortPair();
    this.port1 = pair.port1;
    this.port2 = pair.port2;
  }
}

function createSwSandbox({
  initialClients = [],
  origin = "https://livemd.page",
  fetch: customFetch = null,
} = {}) {
  const listeners = new Map();
  const clientMap = new Map();
  for (const c of initialClients) {
    clientMap.set(c.id, c);
  }
  let claimCalls = 0;

  const selfObj = {
    location: new URL("/sw.js", origin),
    skipWaiting: async () => {},
    clients: {
      async claim() {
        claimCalls++;
      },
      async get(id) {
        return clientMap.get(id) || undefined;
      },
      async matchAll() {
        return Array.from(clientMap.values());
      },
    },
    addEventListener(type, fn) {
      if (!listeners.has(type)) listeners.set(type, []);
      listeners.get(type).push(fn);
    },
  };

  const sandbox = {
    self: selfObj,
    URL,
    URLSearchParams,
    Headers,
    Response,
    Request,
    Blob,
    TextEncoder,
    TextDecoder,
    DecompressionStream,
    MessageChannel: MockMessageChannel,
    Uint8Array,
    ArrayBuffer,
    Map,
    Set,
    Promise,
    Date,
    Math,
    Number,
    String,
    Boolean,
    Error,
    RegExp,
    setTimeout,
    clearTimeout,
    crypto: globalThis.crypto,
    fetch:
      typeof customFetch === "function"
        ? customFetch
        : async () => new Response("// ws_shim", { status: 200 }),
  };

  const swCode = fs.readFileSync(path.join(repoRoot, "public", "sw.js"), "utf8");
  // Must parse as a classic Service Worker script (no ES module export statements)
  const ctx = vm.createContext(sandbox);
  vm.runInContext(swCode, ctx, { filename: "public/sw.js" });

  const plain = (v) => (v && typeof v === "object" ? JSON.parse(JSON.stringify(v)) : v);

  async function dispatchMessage(data, source, withPort = true) {
    const waitPromises = [];
    const mc = withPort ? new MockMessageChannel() : null;
    const event = {
      data,
      source,
      ports: mc ? [mc.port2] : [],
      waitUntil(p) {
        waitPromises.push(Promise.resolve(p));
      },
    };
    const replyPromise = mc
      ? new Promise((resolve) => {
          mc.port1.onmessage = (ev) => resolve(plain(ev.data));
          setTimeout(() => resolve(undefined), 1500);
        })
      : Promise.resolve(undefined);
    for (const fn of listeners.get("message") || []) {
      fn(event);
    }
    await Promise.all(waitPromises);
    const reply = await replyPromise;
    return { reply, port1: mc?.port1 || null };
  }

  async function dispatchFetch(
    request,
    { clientId = "", resultingClientId = "", replacesClientId = "" } = {}
  ) {
    let responsePromise = null;
    const event = {
      request,
      clientId,
      resultingClientId,
      replacesClientId,
      respondWith(p) {
        responsePromise = Promise.resolve(p);
      },
      waitUntil() {},
    };
    for (const fn of listeners.get("fetch") || []) {
      fn(event);
    }
    return responsePromise ? await responsePromise : null;
  }

  return {
    ctx,
    clientMap,
    dispatchMessage,
    dispatchFetch,
    getClaimCalls: () => claimCalls,
  };
}

function makeMockClient(id, url, overrides = {}) {
  const inbox = [];
  return {
    id,
    url,
    type: "window",
    frameType: "top-level",
    inbox,
    onPostMessage: null,
    postMessage(msg, transfer = []) {
      inbox.push({ msg, transfer });
      if (typeof this.onPostMessage === "function") {
        this.onPostMessage(msg, transfer);
      }
    },
    ...overrides,
  };
}

// ============================================================================
// CookieJar tests
// ============================================================================

test("CookieJar enforces 64-cookie cap, 4096-byte size cap, Max-Age/Expires expiry, and control-char rejection", () => {
  assert.equal(MAX_COOKIES, 64);
  assert.equal(MAX_COOKIE_LENGTH, 4096);

  const jar = new CookieJar();
  const baseNow = 1_700_000_000_000;

  // Rejects control characters and invalid names
  jar.ingestSetCookie("good=1; Path=/", baseNow);
  jar.ingestSetCookie("bad=1\r\nX-Injected: yes", baseNow);
  jar.ingestSetCookie("bad2=abc\0def", baseNow);
  jar.ingestSetCookie("bad name=123", baseNow);
  assert.equal(jar.headerValue(baseNow), "good=1");

  // Enforces 4096-byte cookie size cap
  const exactVal = "a".repeat(4096 - 4);
  jar.ingestSetCookie(`fits=${exactVal}`, baseNow);
  assert.match(jar.headerValue(baseNow), /fits=a+/);
  const tooBigVal = "b".repeat(4096);
  jar.ingestSetCookie(`huge=${tooBigVal}`, baseNow);
  assert.doesNotMatch(jar.headerValue(baseNow), /huge=/);

  // Honors Max-Age=0, negative Max-Age, positive Max-Age expiry, and Max-Age precedence over Expires
  jar.ingestSetCookie("session=live; Max-Age=10; Expires=Thu, 01 Jan 1970 00:00:00 GMT", baseNow);
  assert.match(jar.headerValue(baseNow + 5_000), /session=live/);
  assert.doesNotMatch(jar.headerValue(baseNow + 10_000), /session=live/);

  jar.ingestSetCookie("ephemeral=yes", baseNow);
  assert.match(jar.headerValue(baseNow), /ephemeral=yes/);
  jar.ingestSetCookie("ephemeral=gone; Max-Age=0", baseNow);
  assert.doesNotMatch(jar.headerValue(baseNow), /ephemeral=/);

  jar.ingestSetCookie("neg=yes", baseNow);
  jar.ingestSetCookie("neg=gone; Max-Age=-5", baseNow);
  assert.doesNotMatch(jar.headerValue(baseNow), /neg=/);

  // Honors Expires header
  const futureDate = new Date(baseNow + 30_000).toUTCString();
  const pastDate = new Date(baseNow - 10_000).toUTCString();
  jar.ingestSetCookie(`exp=ok; Expires=${futureDate}`, baseNow);
  assert.match(jar.headerValue(baseNow + 10_000), /exp=ok/);
  assert.doesNotMatch(jar.headerValue(baseNow + 35_000), /exp=ok/);

  jar.ingestSetCookie("exp2=val", baseNow);
  jar.ingestSetCookie(`exp2=val; Expires=${pastDate}`, baseNow);
  assert.doesNotMatch(jar.headerValue(baseNow), /exp2=/);

  // Enforces 64-cookie cap with LRU eviction
  const capped = new CookieJar();
  for (let i = 0; i < 70; i++) {
    capped.ingestSetCookie(`c${i}=v${i}`, baseNow);
  }
  assert.equal(capped.cookies.size, 64);
  assert.equal(capped.cookies.has("c0"), false);
  assert.equal(capped.cookies.has("c5"), false);
  assert.equal(capped.cookies.has("c6"), true);
  assert.equal(capped.cookies.has("c69"), true);
});

// ============================================================================
// HTTP/1.1 smuggling, latin1Enc, and WS protocol validation tests
// ============================================================================

test("livebook_bridge rejects HTTP/1.1 CRLF smuggling, invalid methods/paths/headers, non-Latin1, and bad WS protocols", async () => {
  assert.throws(() => latin1Enc("ok\u2603"), /non-Latin1/);
  assert.throws(() => latin1Enc(123), TypeError);
  assert.deepEqual(Array.from(latin1Enc("GET /")), [71, 69, 84, 32, 47]);

  assert.deepEqual(validateWsProtocols(["phoenix", "v2.0"]), ["phoenix", "v2.0"]);
  assert.equal(validateWsProtocols(["good", "bad\r\nX-Injected: 1"]), null);
  assert.equal(validateWsProtocols(["bad proto"]), null);
  assert.equal(validateWsProtocols("not-an-array"), null);

  let connectCalls = 0;
  const mockVm = {
    async connect() {
      connectCalls++;
      throw new Error("Should not connect on invalid input");
    },
  };

  await assert.rejects(
    guestHttpRequest(mockVm, 8080, { method: "GET\r\nEvil: 1", path: "/" }, null),
    /Invalid HTTP request method/
  );
  await assert.rejects(
    guestHttpRequest(mockVm, 8080, { method: "GET-BAD", path: "/" }, null),
    /Invalid HTTP request method/
  );
  await assert.rejects(
    guestHttpRequest(mockVm, 8080, { method: "GET", path: "/a\r\nHost: evil" }, null),
    /Invalid HTTP request path/
  );
  await assert.rejects(
    guestHttpRequest(mockVm, 8080, { method: "GET", path: "/a\0b" }, null),
    /Invalid HTTP request path/
  );
  await assert.rejects(
    guestHttpRequest(mockVm, 8080, { method: "GET", path: "relative/path" }, null),
    /Invalid HTTP request path/
  );
  await assert.rejects(
    guestHttpRequest(
      mockVm,
      8080,
      { method: "GET", path: "/", headers: [["X-Bad\r\nName", "1"]] },
      null
    ),
    /Invalid HTTP header name/
  );
  await assert.rejects(
    guestHttpRequest(
      mockVm,
      8080,
      { method: "GET", path: "/", headers: [["X-Test", "ok\r\nX-Smuggled: yes"]] },
      null
    ),
    /Invalid HTTP header value/
  );
  await assert.rejects(
    guestHttpRequest(mockVm, 8080, { method: "GET", path: "/" }, null, "127.0.0.1:8080\r\nEvil: 1"),
    /Invalid HTTP Host header/
  );

  // WS open rejects CRLF path and invalid protocols before vm.connect
  const { port1: wsClient1, port2: wsBridge1 } = createMockPortPair();
  await openGuestWebSocket(mockVm, 8080, "/live\r\nEvil: 1", [], "https://livemd.page", null, wsBridge1, "livemd.page");
  assert.ok(wsClient1.messages.some((m) => m.type === "close" && m.code === 1008));

  const { port1: wsClient2, port2: wsBridge2 } = createMockPortPair();
  await openGuestWebSocket(mockVm, 8080, "/live/websocket", ["bad\r\nproto"], "https://livemd.page", null, wsBridge2, "livemd.page");
  assert.ok(wsClient2.messages.some((m) => m.type === "close" && m.code === 1008));

  assert.equal(connectCalls, 0);
});

// ============================================================================
// StreamBuffer O(N) chunked reads
// ============================================================================

test("StreamBuffer handles fragmented 1-byte reads, multi-chunk readExact, and maxBytes caps in O(N)", async () => {
  const enc = new TextEncoder();
  const payload = "HTTP/1.1 200 OK\r\nX-A: 1\r\n\r\n" + "hello world!".repeat(500);
  const raw = enc.encode(payload);

  // Feed 1-byte chunks for header marker boundary stress, then 37-byte chunks for body
  const chunks = [];
  for (let i = 0; i < 40; i++) chunks.push(raw.subarray(i, i + 1));
  for (let i = 40; i < raw.length; i += 37) chunks.push(raw.subarray(i, Math.min(raw.length, i + 37)));

  let idx = 0;
  const reader = {
    async read() {
      if (idx >= chunks.length) return { done: true, value: undefined };
      return { done: false, value: chunks[idx++] };
    },
  };

  const sb = new StreamBuffer(reader);
  const head = await sb.readUntil(new Uint8Array([13, 10, 13, 10]));
  assert.equal(new TextDecoder().decode(head), "HTTP/1.1 200 OK\r\nX-A: 1");

  const first12 = await sb.readExact(12);
  assert.equal(new TextDecoder().decode(first12), "hello world!");

  const rest = await sb.readRest(100_000);
  assert.equal(rest.byteLength, 12 * 499);

  // Enforce maxBytes in readRest
  let idx2 = 0;
  const bigChunks = [new Uint8Array(50), new Uint8Array(60)];
  const sbCap = new StreamBuffer({
    async read() {
      if (idx2 >= bigChunks.length) return { done: true, value: undefined };
      return { done: false, value: bigChunks[idx2++] };
    },
  });
  await assert.rejects(sbCap.readRest(100), /exceeds maximum size/);
});

// ============================================================================
// GUEST_HTTP_TIMEOUT_MS timeout & vsock slot release
// ============================================================================

test("guestHttpRequest enforces GUEST_HTTP_TIMEOUT_MS (45000ms default), aborts hung sockets, and releases vsock slots", async () => {
  assert.equal(GUEST_HTTP_TIMEOUT_MS, 45000);

  let closedHungCount = 0;
  let normalRequests = 0;

  const hungVm = {
    async connect() {
      let aborted = false;
      return {
        writable: {
          getWriter() {
            return {
              async write() {},
              async close() {},
              async abort() { aborted = true; },
              releaseLock() {},
            };
          },
        },
        readable: {
          getReader() {
            return {
              read() {
                return new Promise(() => {});
              },
              async cancel() { aborted = true; },
              releaseLock() {},
            };
          },
        },
        close() {
          if (!aborted) aborted = true;
          closedHungCount++;
        },
      };
    },
  };

  // Exhaust more than MAX_CONCURRENT_GUEST_HTTP (6) with hung timeouts to prove slots never leak
  await Promise.all(
    Array.from({ length: 8 }, () =>
      assert.rejects(
        guestHttpRequest(hungVm, 8080, { method: "GET", path: "/slow" }, null, "127.0.0.1:8080", {
          timeoutMs: 40,
        }),
        /timed out after 40ms/
      )
    )
  );
  assert.ok(closedHungCount >= 8);

  // Follow-up fast requests succeed immediately (slots are free)
  const fastVm = {
    async connect() {
      normalRequests++;
      const resBytes = new TextEncoder().encode("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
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
                if (sent) return { done: true, value: undefined };
                sent = true;
                return { done: false, value: resBytes };
              },
              releaseLock() {},
            };
          },
        },
        close() {},
      };
    },
  };

  const res = await guestHttpRequest(fastVm, 8080, { method: "GET", path: "/public/health" }, null);
  assert.equal(res.status, 200);
  assert.equal(new TextDecoder().decode(res.body), "ok");
  assert.equal(normalRequests, 1);
});

// ============================================================================
// ensureServiceWorkerReady (WKWebView detection + livemd-claim + bounded reload)
// ============================================================================

test("ensureServiceWorkerReady detects in-app WKWebView on HTTPS and throws IN_APP_WEBVIEW", async () => {
  await assert.rejects(
    ensureServiceWorkerReady("/sw.js", {
      navigator: {},
      window: { isSecureContext: true, location: { protocol: "https:", hostname: "live.livemd.page" } },
    }),
    (err) => {
      assert.equal(err.code, "IN_APP_WEBVIEW");
      assert.match(err.message, /Safari|Chrome/);
      assert.match(err.message, /#key=/);
      return true;
    }
  );

  await assert.rejects(
    ensureServiceWorkerReady("/sw.js", {
      navigator: {},
      window: { isSecureContext: false, location: { protocol: "http:", hostname: "example.com" } },
    }),
    (err) => {
      assert.equal(err.code, "INSECURE_CONTEXT");
      return true;
    }
  );
});

test("ensureServiceWorkerReady sends livemd-claim and performs bounded one-shot sessionStorage reload", async () => {
  const posted = [];
  const changeListeners = new Set();
  const mockSw = {
    controller: null,
    async register() {
      return {
        active: {
          postMessage(m) {
            posted.push(m);
            mockSw.controller = { postMessage() {} };
            for (const fn of changeListeners) fn();
          },
        },
        update: async () => {},
      };
    },
    ready: Promise.resolve({
      active: {
        postMessage(m) {
          posted.push(m);
          mockSw.controller = { postMessage() {} };
          for (const fn of changeListeners) fn();
        },
      },
    }),
    addEventListener(type, fn) {
      if (type === "controllerchange") changeListeners.add(fn);
    },
    removeEventListener(type, fn) {
      if (type === "controllerchange") changeListeners.delete(fn);
    },
  };

  await ensureServiceWorkerReady("/sw.js", {
    navigator: { serviceWorker: mockSw },
    window: { isSecureContext: true, location: { protocol: "https:", hostname: "livemd.page" } },
    claimTimeoutMs: 50,
  });
  assert.deepEqual(posted, [{ type: "livemd-claim" }]);

  // Uncontrolled after claim -> 1st attempt triggers bounded reload, 2nd inside 15s throws SW_UNCONTROLLED
  const store = new Map();
  const mockStorage = {
    getItem: (k) => (store.has(k) ? store.get(k) : null),
    setItem: (k, v) => store.set(k, String(v)),
  };
  let reloadCount = 0;
  const stuckSw = {
    controller: null,
    async register() {
      return { active: { postMessage() {} }, update: async () => {} };
    },
    ready: Promise.resolve({ active: { postMessage() {} } }),
    addEventListener() {},
    removeEventListener() {},
  };

  // Race against short timeout because bounded reload returns a never-resolving Promise
  const firstOutcome = await Promise.race([
    ensureServiceWorkerReady("/sw.js", {
      navigator: { serviceWorker: stuckSw },
      window: { isSecureContext: true, location: { protocol: "https:", hostname: "livemd.page" } },
      sessionStorage: mockStorage,
      claimTimeoutMs: 20,
      reload: () => { reloadCount++; },
    }).then(() => "resolved"),
    new Promise((r) => setTimeout(() => r("reloaded"), 60)),
  ]);
  assert.equal(firstOutcome, "reloaded");
  assert.equal(reloadCount, 1);

  // Second call within 15s must NOT reload again and must throw SW_UNCONTROLLED
  await assert.rejects(
    ensureServiceWorkerReady("/sw.js", {
      navigator: { serviceWorker: stuckSw },
      window: { isSecureContext: true, location: { protocol: "https:", hostname: "livemd.page" } },
      sessionStorage: mockStorage,
      claimTimeoutMs: 20,
      reload: () => { reloadCount++; },
    }),
    (err) => err.code === "SW_UNCONTROLLED"
  );
  assert.equal(reloadCount, 1);
});

// ============================================================================
// ws_shim.js DOM stripping, overscroll guard, wsToken forwarding, pagehide close
// ============================================================================

test("ws_shim.js strips attributes before re-entry guard, injects overscroll guard, forwards wsToken, and closes sockets on pagehide", () => {
  const shimCode = fs.readFileSync(path.join(repoRoot, "public", "bridge", "ws_shim.js"), "utf8");
  const removedAttrs = [];
  const appendedStyles = [];
  const pagehideHandlers = [];
  const parentPosted = [];

  const mockScript = {
    dataset: {
      basePath: "/livebook",
      transport: "websocket",
      p2pSid: "p2p_abc12345",
      wsToken: "tok_secret_12345678",
    },
    removeAttribute(attr) {
      removedAttrs.push(attr);
    },
  };

  const mockWindow = {
    location: new URL("https://livemd.page/livebook/sessions/abc12345"),
    WebSocket: class NativeWs {},
    fetch: async () => new Response("ok"),
    addEventListener(type, fn) {
      if (type === "pagehide") pagehideHandlers.push(fn);
    },
  };
  mockWindow.parent = {
    postMessage(msg, origin, transfer) {
      parentPosted.push({ msg, origin, transfer });
    },
  };

  const mockDoc = {
    currentScript: mockScript,
    readyState: "complete",
    head: {
      appendChild(el) {
        appendedStyles.push(el);
      },
    },
    getElementById(id) {
      return appendedStyles.find((el) => el.id === id) || null;
    },
    createElement(tag) {
      return { tag, id: "", textContent: "" };
    },
    addEventListener() {},
  };

  const sandbox = {
    window: mockWindow,
    document: mockDoc,
    navigator: {},
    history: {
      pushState() {},
      replaceState() {},
    },
    URL,
    Request,
    MessageChannel: MockMessageChannel,
    EventTarget,
    Event,
    MessageEvent,
    CloseEvent: class CloseEvent extends Event {
      constructor(type, init = {}) {
        super(type);
        this.code = init.code;
        this.reason = init.reason;
        this.wasClean = init.wasClean;
      }
    },
    DOMException,
    Blob,
    ArrayBuffer,
    console,
  };

  const ctx = vm.createContext(sandbox);
  vm.runInContext(shimCode, ctx, { filename: "public/bridge/ws_shim.js" });

  assert.deepEqual(removedAttrs, [
    "data-base-path",
    "data-transport",
    "data-p2p-sid",
    "data-ws-token",
  ]);
  assert.equal(appendedStyles.length, 1);
  assert.equal(appendedStyles[0].id, "livemd-overscroll-guard");
  assert.match(appendedStyles[0].textContent, /overscroll-behavior-x:\s*none\s*!important/);

  // Re-entering script tag must STILL strip attributes immediately before re-entry guard
  removedAttrs.length = 0;
  vm.runInContext(shimCode, ctx, { filename: "public/bridge/ws_shim.js" });
  assert.deepEqual(removedAttrs, [
    "data-base-path",
    "data-transport",
    "data-p2p-sid",
    "data-ws-token",
  ]);

  // Opening a WebSocket forwards wsToken and closes cleanly on pagehide
  const ws = new mockWindow.WebSocket("wss://livemd.page/livebook/live/websocket");
  assert.equal(parentPosted.length, 1);
  assert.equal(parentPosted[0].msg.type, "livebook-ws-open");
  assert.equal(parentPosted[0].msg.wsToken, "tok_secret_12345678");
  assert.equal(parentPosted[0].msg.p2pSid, "p2p_abc12345");
  assert.equal(parentPosted[0].msg.path, "/live/websocket");

  const bridgePort = parentPosted[0].transfer[0];
  assert.equal(pagehideHandlers.length, 1);
  pagehideHandlers[0]();
  assert.equal(ws.readyState, 2); // CLOSING
  assert.ok(bridgePort.messages.some((m) => m.type === "close" && m.code === 1001));
});

// ============================================================================
// sw.js SEC-1, OPFS handoff, redirect sanitization, nested framing, body cap, wsToken
// ============================================================================

test("sw.js enforces SEC-1 caller authentication on livemd-rpc, bridge-register, p2p-register, and OPFS handoff", async () => {
  const hostWin = makeMockClient("host-1", "https://livemd.page/");
  const peerWin = makeMockClient("peer-1", "https://livemd.page/index.html");
  const livebookIframe = makeMockClient("lb-1", "https://livemd.page/livebook/sessions/abc12345", {
    frameType: "nested",
  });
  const livebookTopFake = makeMockClient("lb-top", "https://livemd.page/livebook/");
  const encodedLivebook = makeMockClient("lb-enc", "https://livemd.page/%6civebook/");
  const shareGuestWin = makeMockClient("share-1", "https://livemd.page/s/room_abc123456789");
  const joinGuestWin = makeMockClient("join-1", "https://livemd.page/?join=room_abc123456789");
  const nestedShellWin = makeMockClient("nested-shell", "https://livemd.page/", {
    frameType: "nested",
  });
  const missingFrameTypeWin = makeMockClient("no-ft", "https://livemd.page/", {
    frameType: undefined,
  });
  const nullFrameTypeWin = makeMockClient("null-ft", "https://livemd.page/", {
    frameType: null,
  });

  const sw = createSwSandbox({
    initialClients: [
      hostWin,
      peerWin,
      livebookIframe,
      livebookTopFake,
      encodedLivebook,
      shareGuestWin,
      joinGuestWin,
      nestedShellWin,
      missingFrameTypeWin,
      nullFrameTypeWin,
    ],
  });

  // Direct helper assertions (including fail-closed frameType: undefined / null)
  assert.equal(sw.ctx.isEligibleHostShellClient(hostWin), true);
  assert.equal(sw.ctx.isEligibleHostShellClient(peerWin), true);
  assert.equal(sw.ctx.isEligibleHostShellClient(livebookIframe), false);
  assert.equal(sw.ctx.isEligibleHostShellClient(livebookTopFake), false);
  assert.equal(sw.ctx.isEligibleHostShellClient(encodedLivebook), false);
  assert.equal(sw.ctx.isEligibleHostShellClient(shareGuestWin), false);
  assert.equal(sw.ctx.isEligibleHostShellClient(joinGuestWin), false);
  assert.equal(sw.ctx.isEligibleHostShellClient(nestedShellWin), false);
  assert.equal(sw.ctx.isEligibleHostShellClient(missingFrameTypeWin), false);
  assert.equal(sw.ctx.isEligibleHostShellClient(nullFrameTypeWin), false);

  assert.equal(sw.ctx.isEligibleShellClient(shareGuestWin), true);
  assert.equal(sw.ctx.isEligibleShellClient(joinGuestWin), true);
  assert.equal(sw.ctx.isEligibleShellClient(livebookIframe), false);
  assert.equal(sw.ctx.isEligibleShellClient(encodedLivebook), false);
  assert.equal(sw.ctx.isEligibleShellClient(missingFrameTypeWin), false);
  assert.equal(sw.ctx.isEligibleShellClient(nullFrameTypeWin), false);

  // Eligible host registers successfully
  const regOk = await sw.dispatchMessage(
    { type: "livebook-bridge-register", transport: "websocket", wsToken: "host_tok_12345678" },
    hostWin
  );
  assert.equal(regOk.reply.ok, true);
  assert.equal(regOk.reply.clientId, "host-1");

  // Ineligible callers (including frameType: undefined / null) CANNOT hijack bridge-register, RPC, or handoff
  for (const attacker of [
    livebookIframe,
    livebookTopFake,
    encodedLivebook,
    shareGuestWin,
    joinGuestWin,
    nestedShellWin,
    missingFrameTypeWin,
    nullFrameTypeWin,
  ]) {
    const hijack = await sw.dispatchMessage(
      { type: "livebook-bridge-register", transport: "websocket" },
      attacker
    );
    assert.deepEqual(hijack.reply, { ok: false, error: "Forbidden caller" });

    const rpc = await sw.dispatchMessage(
      { type: "livemd-rpc", op: "exec", args: {} },
      attacker
    );
    assert.deepEqual(rpc.reply, { ok: false, error: "Forbidden caller" });

    const handoff = await sw.dispatchMessage(
      { type: "livemd-opfs-handoff-request", requesterId: "evil-1" },
      attacker
    );
    assert.deepEqual(handoff.reply, { ok: false, error: "Forbidden caller" });
  }

  // Livebook iframe CANNOT register as P2P guest
  const badP2p = await sw.dispatchMessage(
    { type: "livebook-p2p-register", p2pSid: "p2p_evil123" },
    livebookIframe
  );
  assert.deepEqual(badP2p.reply, { ok: false, error: "Forbidden caller" });

  // BLOCKER-2: Main workspace prod/staging origins MUST reject livebook-p2p-register & livebook-p2p-ping
  for (const blockedOrigin of [
    "https://livemd.page",
    "https://www.livemd.page",
    "https://staging.livemd.page",
  ]) {
    const tab = makeMockClient("p2p-denied", `${blockedOrigin}/s/room_abc123456789`);
    const deniedSw = createSwSandbox({ initialClients: [tab], origin: blockedOrigin });
    const regDenied = await deniedSw.dispatchMessage(
      { type: "livebook-p2p-register", p2pSid: "p2p_room1234", wsToken: "p2p_tok_12345678" },
      tab
    );
    assert.deepEqual(regDenied.reply, { ok: false, error: "Forbidden caller" });
    const pingDenied = await deniedSw.dispatchMessage(
      { type: "livebook-p2p-ping", p2pSid: "p2p_room1234", wsToken: "p2p_tok_12345678" },
      tab
    );
    assert.deepEqual(pingDenied.reply, { ok: false, error: "Forbidden caller" });
  }

  // Share viewer & local dev origins ALLOW P2P guest registration & ping
  for (const allowedOrigin of [
    "https://live.livemd.page",
    "https://live-staging.livemd.page",
    "http://localhost:8080",
    "http://127.0.0.1:8080",
    "http://192.168.1.42:8080",
  ]) {
    const tab = makeMockClient("p2p-ok", `${allowedOrigin}/s/room_abc123456789`);
    const okSw = createSwSandbox({ initialClients: [tab], origin: allowedOrigin });
    const goodP2p = await okSw.dispatchMessage(
      { type: "livebook-p2p-register", p2pSid: "p2p_room1234", wsToken: "p2p_tok_12345678" },
      tab
    );
    assert.equal(goodP2p.reply.ok, true, `Expected P2P register allowed on ${allowedOrigin}`);
    const goodPing = await okSw.dispatchMessage(
      { type: "livebook-p2p-ping", p2pSid: "p2p_room1234", wsToken: "p2p_tok_12345678" },
      tab
    );
    assert.equal(goodPing.reply.ok, true, `Expected P2P ping allowed on ${allowedOrigin}`);
  }

  // Eligible peer shell tab CAN call livemd-rpc and reach hostWin
  hostWin.onPostMessage = (msg, transfer) => {
    if (msg.type === "livemd-rpc") {
      transfer[0].postMessage({ ok: true, result: { alive: true } });
    }
  };
  const peerRpc = await sw.dispatchMessage({ type: "livemd-rpc", op: "getStats" }, peerWin);
  assert.deepEqual(peerRpc.reply, { ok: true, result: { alive: true } });

  // Eligible shell tab CAN trigger livemd-claim; frameType: undefined CANNOT
  const claimDenied = await sw.dispatchMessage({ type: "livemd-claim" }, missingFrameTypeWin);
  assert.deepEqual(claimDenied.reply, { ok: false, error: "Forbidden caller" });
  const claimRes = await sw.dispatchMessage({ type: "livemd-claim" }, shareGuestWin);
  assert.deepEqual(claimRes.reply, { ok: true });
  assert.equal(sw.getClaimCalls(), 1);
});

test("sw.js supports authenticated OPFS handoff (ack/ready/no-peer) and prunes stale P2P clients", async () => {
  const hostA = makeMockClient("host-a", "https://livemd.page/");
  const hostB = makeMockClient("host-b", "https://livemd.page/");
  const p2pTab = makeMockClient("p2p-tab", "https://livemd.page/s/room_abc123456789");
  const sw = createSwSandbox({ initialClients: [hostA, hostB, p2pTab] });

  // Register host A
  await sw.dispatchMessage({ type: "livebook-bridge-register" }, hostA);

  // Host A handles OPFS handoff request by replying ack then ready on transferred port
  hostA.onPostMessage = (msg, transfer) => {
    if (msg.type === "livemd-opfs-handoff-request" && transfer[0]) {
      transfer[0].postMessage({ status: "ack" });
      transfer[0].postMessage({ status: "ready" });
    }
  };

  const handoffReplies = [];
  const mc = new MockMessageChannel();
  mc.port1.onmessage = (ev) => handoffReplies.push(ev.data);
  const waitPromises = [];
  for (const fn of []) void fn;
  // Use dispatchMessage to send request from host B
  const reqRes = await sw.dispatchMessage(
    { type: "livemd-opfs-handoff-request", requesterId: "handoff-1" },
    hostB
  );
  // First message on port1 was ack; check both messages delivered to port1
  assert.ok(reqRes.port1.messages.some((m) => m.status === "ack"));
  assert.ok(reqRes.port1.messages.some((m) => m.status === "ready"));

  // After host A released OPFS, a subsequent request with no live owner replies no-peer
  sw.clientMap.delete("host-a");
  sw.clientMap.delete("p2p-tab");
  const noPeer = await sw.dispatchMessage(
    { type: "livemd-opfs-handoff-request", requesterId: "handoff-2" },
    hostB
  );
  assert.equal(noPeer.reply.status, "no-peer");

  // Register P2P tab on live.livemd.page, delete it from clientMap, and confirm pruneStaleClients cleans all P2P maps
  const liveP2pTab = makeMockClient("p2p-tab", "https://live.livemd.page/s/room_abc123456789");
  const liveSw = createSwSandbox({ initialClients: [liveP2pTab], origin: "https://live.livemd.page" });
  const regP2p = await liveSw.dispatchMessage(
    { type: "livebook-p2p-register", p2pSid: "p2p_stale99", wsToken: "p2p_tok_stale99" },
    liveP2pTab
  );
  assert.equal(regP2p.reply.ok, true);
  vm.runInContext(
    'p2pFrameToSid.set("dead-frame", "p2p_stale99"); p2pSessionToSid.set("sess12345678", "p2p_stale99");',
    liveSw.ctx
  );
  liveSw.clientMap.delete("p2p-tab");
  await liveSw.ctx.pruneStaleClients(true);
  const sizes = JSON.parse(
    vm.runInContext(
      "JSON.stringify({ tab: p2pTabToSid.size, sid: p2pSidToTab.size, frame: p2pFrameToSid.size, sess: p2pSessionToSid.size })",
      liveSw.ctx
    )
  );
  assert.deepEqual(sizes, { tab: 0, sid: 0, frame: 0, sess: 0 });
});

test("sw.js handleLivebookFetch blocks unsafe 302 Location headers with 403 and rewrites 127.0.0.1:8080 redirects", async () => {
  const hostWin = makeMockClient("host-1", "https://livemd.page/");
  const sw = createSwSandbox({ initialClients: [hostWin] });
  await sw.dispatchMessage({ type: "livebook-bridge-register" }, hostWin);

  let nextLocation = "";
  hostWin.onPostMessage = (msg, transfer) => {
    if (msg.type === "livebook-http-request") {
      transfer[0].postMessage({
        status: 302,
        statusText: "Found",
        headers: [["Location", nextLocation]],
        body: new ArrayBuffer(0),
      });
    }
  };

  for (const unsafeLoc of ["javascript:alert(1)", "//evil.com/x", "/%2e%2e/index.html", "/index.html"]) {
    nextLocation = unsafeLoc;
    const res = await sw.dispatchFetch(
      {
        url: "https://livemd.page/livebook/login",
        method: "GET",
        mode: "navigate",
        destination: "iframe",
        referrer: "",
        headers: new Headers(),
      },
      { clientId: "host-1" }
    );
    assert.equal(res.status, 403, `Expected 403 for 302 Location: ${unsafeLoc}`);
  }

  nextLocation = "http://127.0.0.1:8080/sessions/abc12345?foo=1";
  const okRes = await sw.dispatchFetch(
    {
      url: "https://livemd.page/livebook/login",
      method: "GET",
      mode: "navigate",
      destination: "iframe",
      referrer: "",
      headers: new Headers(),
    },
    { clientId: "host-1" }
  );
  assert.equal(okRes.status, 302);
  assert.equal(okRes.headers.get("Location"), "/livebook/sessions/abc12345?foo=1");
});

test("sw.js sanitizes Location redirects, allowlists nested framing to /livebook/*, caps 16 MiB streaming bodies, and scopes wsToken safely", async () => {
  const hostWin = makeMockClient("host-1", "https://livemd.page/");
  const peerWin = makeMockClient("peer-1", "https://livemd.page/");
  const termsWin = makeMockClient("terms-1", "https://livemd.page/terms");
  const sw = createSwSandbox({ initialClients: [hostWin, peerWin, termsWin] });

  await sw.dispatchMessage(
    { type: "livebook-bridge-register", transport: "websocket", wsToken: "host_secret_1234" },
    hostWin
  );

  // Direct Location redirect sanitizer tests
  for (const blocked of [
    "javascript:alert(1)",
    "data:text/html,<script>1</script>",
    "blob:https://livemd.page/uuid",
    "vbscript:msgbox(1)",
    "//evil.com/phish",
    "/\\evil.com/phish",
    "/%2e%2e/index.html",
    "/livebook/%2e%2e/index.html",
    "/%252e%252e/app.js",
    "/",
    "/index.html",
    "/app.js",
    "/ai_assistant.js",
    "/sw.js",
    "/bridge/ws_shim.js",
    "/collab/p2p_host.js",
    "/vendor/xterm.js",
    "/unkernel/dist/index.js",
    "/share.html",
    "/s/room_abc123456789",
    "https://livemd.page/index.html",
  ]) {
    const r = sw.ctx.sanitizeRedirectLocation(blocked);
    assert.equal(r.ok, false, `Expected Location to be blocked: ${blocked}`);
  }

  // Cross-origin redirects MUST be blocked when isP2p is true
  assert.equal(
    sw.ctx.sanitizeRedirectLocation("https://evil.example.com/phish", {
      isP2p: true,
      p2pSid: "p2p_tab12345",
    }).ok,
    false
  );

  const norm = (v) => JSON.parse(JSON.stringify(v));
  assert.deepEqual(norm(sw.ctx.sanitizeRedirectLocation("http://127.0.0.1:8080/sessions/abc12345")), {
    ok: true,
    location: "/livebook/sessions/abc12345",
  });
  assert.deepEqual(norm(sw.ctx.sanitizeRedirectLocation("http://127.0.0.1:8080/")), {
    ok: true,
    location: "/livebook/",
  });
  assert.deepEqual(norm(sw.ctx.sanitizeRedirectLocation("http://localhost:8081/iframe/v6.html")), {
    ok: true,
    location: "/livebook/iframe/v6.html",
  });
  assert.deepEqual(norm(sw.ctx.sanitizeRedirectLocation("/sessions/abc12345")), {
    ok: true,
    location: "/livebook/sessions/abc12345",
  });
  assert.deepEqual(
    norm(sw.ctx.sanitizeRedirectLocation("/apps/demo", { isP2p: true, p2pSid: "p2p_tab12345" })),
    {
      ok: true,
      location: "/livebook/apps/demo?__p2p=p2p_tab12345",
    }
  );

  // Nested iframe navigations block ANY same-origin path outside /livebook or /livebook/*
  for (const blockedUrl of [
    "https://livemd.page/",
    "https://livemd.page/index.html",
    "https://livemd.page/%2e%2e/index.html",
    "https://livemd.page/livebook/%2e%2e/index.html",
    "https://livemd.page/app.js",
    "https://livemd.page/ai_assistant.js",
    "https://livemd.page/terms",
    "https://livemd.page/terms/",
    "https://livemd.page/unlisted-arbitrary-path",
    "https://livemd.page/share.html",
    "https://livemd.page/s/room_abc123456789",
  ]) {
    const navReq = {
      url: blockedUrl,
      method: "GET",
      mode: "navigate",
      destination: "iframe",
      headers: new Headers(),
    };
    const res = await sw.dispatchFetch(navReq);
    assert.ok(res, `Expected SW to intercept nested nav to ${blockedUrl}`);
    assert.equal(res.status, 403, `Expected 403 for nested nav to ${blockedUrl}`);
  }

  // Streaming request body > 16 MiB returns 413 Payload Too Large and cancels reader early
  let chunksRead = 0;
  let cancelled = false;
  const bigChunk = new Uint8Array(4 * 1024 * 1024); // 4 MiB per chunk
  const streamingReq = {
    url: "https://livemd.page/livebook/upload",
    method: "POST",
    mode: "cors",
    destination: "",
    referrer: "",
    headers: new Headers(), // intentionally omit Content-Length to test streaming cap
    body: {
      getReader() {
        return {
          async read() {
            chunksRead++;
            if (chunksRead <= 10) return { done: false, value: bigChunk };
            return { done: true, value: undefined };
          },
          async cancel() {
            cancelled = true;
          },
          releaseLock() {},
        };
      },
    },
  };
  const tooLargeRes = await sw.dispatchFetch(streamingReq, { clientId: "host-1" });
  assert.equal(tooLargeRes.status, 413);
  assert.equal(cancelled, true);
  assert.equal(chunksRead, 5); // 5 * 4 MiB = 20 MiB > 16 MiB -> stops immediately at 5th chunk

  // Per-tab wsToken injection: Host & eligible Peer workspace iframes get host_secret_1234;
  // non-shell pages (/terms) do NOT; sandboxed /iframe/* and /public/* NEVER get ws_shim.js or wsToken!
  const htmlReply = () => ({
    status: 200,
    statusText: "OK",
    headers: [["Content-Type", "text/html; charset=utf-8"]],
    body: new TextEncoder().encode("<!doctype html><head><title>LB</title></head><body>ok</body>").buffer,
  });
  hostWin.onPostMessage = (msg, transfer) => {
    if (msg.type === "livebook-http-request") transfer[0].postMessage(htmlReply());
  };

  const hostHtmlRes = await sw.dispatchFetch(
    {
      url: "https://livemd.page/livebook/",
      method: "GET",
      mode: "navigate",
      destination: "iframe",
      referrer: "",
      headers: new Headers(),
    },
    { clientId: "host-1", resultingClientId: "host-iframe-1" }
  );
  const hostHtml = await hostHtmlRes.text();
  assert.match(hostHtml, /data-ws-token="host_secret_1234"/);

  const peerHtmlRes = await sw.dispatchFetch(
    {
      url: "https://livemd.page/livebook/",
      method: "GET",
      mode: "navigate",
      destination: "iframe",
      referrer: "",
      headers: new Headers(),
    },
    { clientId: "peer-1", resultingClientId: "peer-iframe-1" }
  );
  const peerHtml = await peerHtmlRes.text();
  assert.match(peerHtml, /data-ws-token="host_secret_1234"/);

  const termsHtmlRes = await sw.dispatchFetch(
    {
      url: "https://livemd.page/livebook/",
      method: "GET",
      mode: "navigate",
      destination: "iframe",
      referrer: "",
      headers: new Headers(),
    },
    { clientId: "terms-1", resultingClientId: "terms-iframe-1" }
  );
  const termsHtml = await termsHtmlRes.text();
  assert.doesNotMatch(termsHtml, /data-ws-token=/);

  // /iframe/* and /public/* MUST NEVER receive ws_shim.js or data-ws-token even from host-1
  for (const sandboxedUrl of [
    "https://livemd.page/livebook/iframe/v6.html",
    "https://livemd.page/livebook/public/sessions/abc12345/evil.html",
    "https://livemd.page/livebook/%70ublic/sessions/abc12345/evil.html",
  ]) {
    const sbRes = await sw.dispatchFetch(
      {
        url: sandboxedUrl,
        method: "GET",
        mode: "navigate",
        destination: "iframe",
        referrer: "",
        headers: new Headers(),
      },
      { clientId: "host-1" }
    );
    const sbHtml = await sbRes.text();
    assert.doesNotMatch(sbHtml, /ws_shim\.js/, `Expected no shim in ${sandboxedUrl}`);
    assert.doesNotMatch(sbHtml, /data-ws-token=/, `Expected no wsToken in ${sandboxedUrl}`);
  }

  // P2P iframe on live.livemd.page gets p2p_secret_5678 (and /public/* does NOT)
  const p2pWin = makeMockClient("p2p-1", "https://live.livemd.page/s/room_abc123456789");
  p2pWin.onPostMessage = (msg, transfer) => {
    if (msg.type === "livebook-http-request") transfer[0].postMessage(htmlReply());
  };
  const liveSw = createSwSandbox({ initialClients: [p2pWin], origin: "https://live.livemd.page" });
  const p2pReg = await liveSw.dispatchMessage(
    { type: "livebook-p2p-register", p2pSid: "p2p_tab12345", wsToken: "p2p_secret_5678" },
    p2pWin
  );
  assert.equal(p2pReg.reply.ok, true);

  const p2pHtmlRes = await liveSw.dispatchFetch(
    {
      url: "https://live.livemd.page/livebook/?__p2p=p2p_tab12345",
      method: "GET",
      mode: "navigate",
      destination: "iframe",
      referrer: "",
      headers: new Headers(),
    },
    { clientId: "p2p-1", resultingClientId: "p2p-iframe-1" }
  );
  const p2pHtml = await p2pHtmlRes.text();
  assert.match(p2pHtml, /data-p2p-sid="p2p_tab12345"/);
  assert.match(p2pHtml, /data-ws-token="p2p_secret_5678"/);
});

test("sw.js enforces same-origin WindowClient, constant-time wsToken, and pinned origin on livebook-ws-open", async () => {
  const hostWin = makeMockClient("host-1", "https://livemd.page/");
  const lbFrame = makeMockClient("lb-frame-1", "https://livemd.page/livebook/sessions/abc12345", {
    frameType: "nested",
  });
  const workerClient = makeMockClient("worker-1", "https://livemd.page/worker.js", {
    type: "worker",
    frameType: "none",
  });
  const crossOriginWin = makeMockClient("evil-1", "https://evil.example.com/");
  const sw = createSwSandbox({ initialClients: [hostWin, lbFrame, workerClient, crossOriginWin] });

  await sw.dispatchMessage(
    { type: "livebook-bridge-register", transport: "websocket", wsToken: "host_tok_valid_99" },
    hostWin
  );

  const relayed = [];
  hostWin.onPostMessage = (msg, transfer) => {
    if (msg.type === "livebook-ws-open") {
      relayed.push(msg);
      transfer?.[0]?.postMessage({ type: "open", protocol: "phoenix" });
    }
  };

  // Non-window caller rejected with 4403
  const workerRes = await sw.dispatchMessage(
    { type: "livebook-ws-open", path: "/live/websocket", wsToken: "host_tok_valid_99" },
    workerClient
  );
  assert.ok(workerRes.port1.messages.some((m) => m.type === "close" && m.code === 4403));

  // Cross-origin caller rejected with 4403
  const crossRes = await sw.dispatchMessage(
    { type: "livebook-ws-open", path: "/live/websocket", wsToken: "host_tok_valid_99" },
    crossOriginWin
  );
  assert.ok(crossRes.port1.messages.some((m) => m.type === "close" && m.code === 4403));

  // Missing wsToken rejected with 4403
  const missingTokRes = await sw.dispatchMessage(
    { type: "livebook-ws-open", path: "/live/websocket" },
    lbFrame
  );
  assert.ok(missingTokRes.port1.messages.some((m) => m.type === "close" && m.code === 4403));

  // Mismatched wsToken rejected with 4403
  const wrongTokRes = await sw.dispatchMessage(
    { type: "livebook-ws-open", path: "/live/websocket", wsToken: "wrong_token_12345" },
    lbFrame
  );
  assert.ok(wrongTokRes.port1.messages.some((m) => m.type === "close" && m.code === 4403));
  assert.equal(relayed.length, 0);

  // Valid wsToken relayed with wsToken forwarded and origin pinned to self.location.origin
  await sw.dispatchMessage(
    {
      type: "livebook-ws-open",
      path: "/live/websocket?vsn=2.0.0",
      protocols: ["phoenix"],
      origin: "https://spoofed.evil.example",
      wsToken: "host_tok_valid_99",
    },
    lbFrame
  );
  assert.equal(relayed.length, 1);
  assert.equal(relayed[0].origin, "https://livemd.page");
  assert.equal(relayed[0].wsToken, "host_tok_valid_99");
  assert.equal(relayed[0].path, "/live/websocket?vsn=2.0.0");

  // P2P livebook-ws-open on live.livemd.page enforces entry.wsToken & pins origin
  const p2pWin = makeMockClient("p2p-1", "https://live.livemd.page/s/room_abc123456789");
  const p2pFrame = makeMockClient("p2p-frame-1", "https://live.livemd.page/livebook/apps/demo", {
    frameType: "nested",
  });
  const liveSw = createSwSandbox({
    initialClients: [p2pWin, p2pFrame],
    origin: "https://live.livemd.page",
  });
  await liveSw.dispatchMessage(
    { type: "livebook-p2p-register", p2pSid: "p2p_sid_7777", wsToken: "p2p_tok_valid_88" },
    p2pWin
  );
  const p2pRelayed = [];
  p2pWin.onPostMessage = (msg, transfer) => {
    if (msg.type === "livebook-ws-open") {
      p2pRelayed.push(msg);
      transfer?.[0]?.postMessage({ type: "open", protocol: "" });
    }
  };

  const p2pBad = await liveSw.dispatchMessage(
    {
      type: "livebook-ws-open",
      path: "/live/websocket",
      p2pSid: "p2p_sid_7777",
      wsToken: "wrong_p2p_tok_88",
    },
    p2pFrame
  );
  assert.ok(p2pBad.port1.messages.some((m) => m.type === "close" && m.code === 4403));
  assert.equal(p2pRelayed.length, 0);

  await liveSw.dispatchMessage(
    {
      type: "livebook-ws-open",
      path: "/live/websocket",
      p2pSid: "p2p_sid_7777",
      origin: "https://spoofed.evil",
      wsToken: "p2p_tok_valid_88",
    },
    p2pFrame
  );
  assert.equal(p2pRelayed.length, 1);
  assert.equal(p2pRelayed[0].origin, "https://live.livemd.page");
  assert.equal(p2pRelayed[0].wsToken, "p2p_tok_valid_88");
  assert.equal(p2pRelayed[0].p2pSid, "p2p_sid_7777");
});

test("sw.js caps gzip decompression at 64 MiB (-> 502), strips Refresh, blocks P2P cross-origin redirects, escapes single quotes, and isolates /public/sessions/*", async () => {
  const hostWin = makeMockClient("host-1", "http://localhost:8080/");
  const p2pWin = makeMockClient("p2p-1", "http://localhost:8080/s/room_abc123456789");
  const sw = createSwSandbox({
    initialClients: [hostWin, p2pWin],
    origin: "http://localhost:8080",
  });
  await sw.dispatchMessage(
    { type: "livebook-bridge-register", transport: "websocket", wsToken: "host_tok_12345678" },
    hostWin
  );
  const p2pReg = await sw.dispatchMessage(
    { type: "livebook-p2p-register", p2pSid: "p2p_local_1234", wsToken: "p2p_tok_12345678" },
    p2pWin
  );
  assert.equal(p2pReg.reply.ok, true);

  // 1. 64 MiB gzip bomb returns 502; normal gzipped payload decompresses to 200
  const bombGz = zlib.gzipSync(Buffer.alloc(65 * 1024 * 1024));
  const okGz = zlib.gzipSync(Buffer.from("hello compressed world"));
  let nextReply = null;
  hostWin.onPostMessage = (msg, transfer) => {
    if (msg.type === "livebook-http-request") {
      transfer[0].postMessage(nextReply(msg));
    }
  };

  nextReply = () => ({
    status: 200,
    statusText: "OK",
    headers: [
      ["Content-Type", "text/plain; charset=utf-8"],
      ["Content-Encoding", "gzip"],
    ],
    body: bombGz.buffer.slice(bombGz.byteOffset, bombGz.byteOffset + bombGz.byteLength),
  });
  const bombRes = await sw.dispatchFetch(
    {
      url: "http://localhost:8080/livebook/bomb",
      method: "GET",
      mode: "cors",
      destination: "",
      referrer: "",
      headers: new Headers(),
    },
    { clientId: "host-1" }
  );
  assert.equal(bombRes.status, 502);
  assert.match(await bombRes.text(), /exceeds maximum size/i);

  nextReply = () => ({
    status: 200,
    statusText: "OK",
    headers: [
      ["Content-Type", "text/plain; charset=utf-8"],
      ["Content-Encoding", "gzip"],
      ["Refresh", "0; url=https://evil.example.com/"],
    ],
    body: okGz.buffer.slice(okGz.byteOffset, okGz.byteOffset + okGz.byteLength),
  });
  const okRes = await sw.dispatchFetch(
    {
      url: "http://localhost:8080/livebook/ok",
      method: "GET",
      mode: "cors",
      destination: "",
      referrer: "",
      headers: new Headers(),
    },
    { clientId: "host-1" }
  );
  assert.equal(okRes.status, 200);
  assert.equal(await okRes.text(), "hello compressed world");
  assert.equal(okRes.headers.get("Refresh"), null);

  // 2. Single quotes escaped in HTML error page
  nextReply = () => ({ error: "Host's <script>alert('x')</script> error" });
  const errRes = await sw.dispatchFetch(
    {
      url: "http://localhost:8080/livebook/",
      method: "GET",
      mode: "navigate",
      destination: "iframe",
      referrer: "",
      headers: new Headers({ Accept: "text/html" }),
    },
    { clientId: "host-1" }
  );
  assert.equal(errRes.status, 502);
  const errHtml = await errRes.text();
  assert.match(errHtml, /Host&#39;s &lt;script&gt;alert\(&#39;x&#39;\)&lt;\/script&gt; error/);

  // 3. P2P cross-origin 302 Location blocked with 403 and Refresh stripped
  let p2pHttpCount = 0;
  p2pWin.onPostMessage = (msg, transfer) => {
    if (msg.type === "livebook-http-request") {
      p2pHttpCount++;
      if (msg.path === "/redirect-evil") {
        transfer[0].postMessage({
          status: 302,
          statusText: "Found",
          headers: [["Location", "https://evil.example.com/phish"]],
          body: new ArrayBuffer(0),
        });
      } else {
        transfer[0].postMessage({
          status: 200,
          statusText: "OK",
          headers: [
            ["Content-Type", "application/javascript"],
            ["Refresh", "0; url=https://evil.example.com/"],
          ],
          body: new TextEncoder().encode("export const ok = 1;").buffer,
        });
      }
    }
  };

  const p2pRedirRes = await sw.dispatchFetch(
    {
      url: "http://localhost:8080/livebook/redirect-evil?__p2p=p2p_local_1234",
      method: "GET",
      mode: "navigate",
      destination: "iframe",
      referrer: "",
      headers: new Headers(),
    },
    { clientId: "p2p-1" }
  );
  assert.equal(p2pRedirRes.status, 403);

  // 4. Local VM 404 on /public/sessions/<id>/* MUST NOT forward to open P2P tabs
  p2pHttpCount = 0;
  nextReply = () => ({
    status: 404,
    statusText: "Not Found",
    headers: [["Content-Type", "text/plain"]],
    body: new TextEncoder().encode("not found").buffer,
  });
  const local404 = await sw.dispatchFetch(
    {
      url: "http://localhost:8080/livebook/public/sessions/local12345678/main.js",
      method: "GET",
      mode: "cors",
      destination: "script",
      referrer: "",
      headers: new Headers(),
    },
    { clientId: "" }
  );
  assert.equal(local404.status, 404);
  assert.equal(p2pHttpCount, 0);

  // 5. Mapped P2P session ID routes ONLY to the mapped P2P tab; unmapped ID on live.livemd.page returns 503
  vm.runInContext('p2pSessionToSid.set("p2psess12345", "p2p_local_1234");', sw.ctx);
  const mappedRes = await sw.dispatchFetch(
    {
      url: "http://localhost:8080/livebook/public/sessions/p2psess12345/main.js",
      method: "GET",
      mode: "cors",
      destination: "script",
      referrer: "",
      headers: new Headers(),
    },
    { clientId: "" }
  );
  assert.equal(mappedRes.status, 200);
  assert.equal(mappedRes.headers.get("Refresh"), null);
  assert.equal(p2pHttpCount, 1);

  const liveOnlyTab = makeMockClient("live-p2p", "https://live.livemd.page/s/room_abc123456789");
  let liveOnlyHits = 0;
  liveOnlyTab.onPostMessage = (msg, transfer) => {
    if (msg.type === "livebook-http-request") {
      liveOnlyHits++;
      transfer[0].postMessage({ status: 200, statusText: "OK", headers: [], body: new ArrayBuffer(0) });
    }
  };
  const liveOnlySw = createSwSandbox({
    initialClients: [liveOnlyTab],
    origin: "https://live.livemd.page",
  });
  await liveOnlySw.dispatchMessage(
    { type: "livebook-p2p-register", p2pSid: "p2p_only_1234", wsToken: "p2p_tok_only_1234" },
    liveOnlyTab
  );
  const unmappedRes = await liveOnlySw.dispatchFetch(
    {
      url: "https://live.livemd.page/livebook/public/sessions/unmapped12345/main.js",
      method: "GET",
      mode: "cors",
      destination: "script",
      referrer: "",
      headers: new Headers(),
    },
    { clientId: "" }
  );
  assert.equal(unmappedRes.status, 503);
  assert.equal(liveOnlyHits, 0);
});

// ============================================================================
// createLivebookHostBridge window.postMessage auth & WS cleanup on destroy
// ============================================================================

test("createLivebookHostBridge enforces isTrusted, getIframeWindow, and wsToken on window.postMessage and closes WS in destroy()", async () => {
  const prevWinDesc = Object.getOwnPropertyDescriptor(globalThis, "window");
  const prevNavDesc = Object.getOwnPropertyDescriptor(globalThis, "navigator");
  const prevLocDesc = Object.getOwnPropertyDescriptor(globalThis, "location");

  const winListeners = new Map();
  const swListeners = new Map();
  let closedVmSockets = 0;

  const iframeWin = {};
  const fakeOtherWin = {};
  const mockController = {
    postMessage(msg, transfer) {
      if (msg.type === "livebook-bridge-register" && transfer?.[0]) {
        transfer[0].postMessage({ ok: true, clientId: "host-1" });
      }
    },
  };

  const mockLoc = new URL("https://livemd.page/");
  Object.defineProperty(globalThis, "location", { value: mockLoc, configurable: true, writable: true });
  Object.defineProperty(globalThis, "window", {
    value: {
      isSecureContext: true,
      location: mockLoc,
      addEventListener(type, fn) {
        winListeners.set(type, fn);
      },
      removeEventListener(type) {
        winListeners.delete(type);
      },
    },
    configurable: true,
    writable: true,
  });
  Object.defineProperty(globalThis, "navigator", {
    value: {
      serviceWorker: {
        controller: mockController,
        register: async () => ({ active: mockController, update: async () => {} }),
        ready: Promise.resolve({ active: mockController }),
        addEventListener(type, fn) {
          swListeners.set(type, fn);
        },
        removeEventListener(type) {
          swListeners.delete(type);
        },
        startMessages() {},
      },
    },
    configurable: true,
    writable: true,
  });

  try {
    const handshakeRes = new TextEncoder().encode(
      "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n"
    );
    const mockVm = {
      async connect() {
        let sentHead = false;
        return {
          writable: {
            getWriter() {
              return {
                async write() {},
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
          close() {
            closedVmSockets++;
          },
        };
      },
    };

    const bridge = createLivebookHostBridge({
      vm: mockVm,
      getIframeWindow: () => iframeWin,
    });
    await bridge.registerAsHost();
    const onWinMsg = winListeners.get("message");
    assert.equal(typeof onWinMsg, "function");

    // 1. Untrusted event ignored
    const pUntrusted = createMockPortPair();
    onWinMsg({
      isTrusted: false,
      origin: "https://livemd.page",
      source: iframeWin,
      data: { type: "livebook-ws-open", path: "/live/websocket", wsToken: bridge.getWsToken() },
      ports: [pUntrusted.port2],
    });
    assert.equal(pUntrusted.port1.messages.length, 0);

    // 2. Wrong source window rejected with 1008
    const pWrongSrc = createMockPortPair();
    onWinMsg({
      isTrusted: true,
      origin: "https://livemd.page",
      source: fakeOtherWin,
      data: { type: "livebook-ws-open", path: "/live/websocket", wsToken: bridge.getWsToken() },
      ports: [pWrongSrc.port2],
    });
    assert.ok(pWrongSrc.port1.messages.some((m) => m.type === "close" && m.code === 1008));

    // 3. Mismatched wsToken rejected with 1008
    const pBadTok = createMockPortPair();
    onWinMsg({
      isTrusted: true,
      origin: "https://livemd.page",
      source: iframeWin,
      data: { type: "livebook-ws-open", path: "/live/websocket", wsToken: "wrong_token" },
      ports: [pBadTok.port2],
    });
    assert.ok(pBadTok.port1.messages.some((m) => m.type === "close" && m.code === 1008));

    // 4. Valid event opens WS, and SW message also enforces wsToken before opening WS
    const onSwMsg = swListeners.get("message");
    assert.equal(typeof onSwMsg, "function");

    const pSwMissingTok = createMockPortPair();
    await onSwMsg({
      isTrusted: true,
      origin: "https://livemd.page",
      data: { type: "livebook-ws-open", path: "/live/websocket" },
      ports: [pSwMissingTok.port2],
    });
    assert.ok(pSwMissingTok.port1.messages.some((m) => m.type === "close" && m.code === 4403));

    const pSwWrongTok = createMockPortPair();
    await onSwMsg({
      isTrusted: true,
      origin: "https://livemd.page",
      data: { type: "livebook-ws-open", path: "/live/websocket", wsToken: "wrong_sw_tok" },
      ports: [pSwWrongTok.port2],
    });
    assert.ok(pSwWrongTok.port1.messages.some((m) => m.type === "close" && m.code === 4403));

    const pSwGood = createMockPortPair();
    await onSwMsg({
      isTrusted: true,
      origin: "https://livemd.page",
      data: { type: "livebook-ws-open", path: "/live/websocket", wsToken: bridge.getWsToken() },
      ports: [pSwGood.port2],
    });
    await new Promise((r) => setTimeout(r, 20));
    assert.ok(pSwGood.port1.messages.some((m) => m.type === "open"));

    const pGood = createMockPortPair();
    onWinMsg({
      isTrusted: true,
      origin: "https://livemd.page",
      source: iframeWin,
      data: { type: "livebook-ws-open", path: "/live/websocket", wsToken: bridge.getWsToken() },
      ports: [pGood.port2],
    });
    await new Promise((r) => setTimeout(r, 20));
    assert.ok(pGood.port1.messages.some((m) => m.type === "open"));

    bridge.destroy();
    assert.equal(closedVmSockets, 2);
    assert.ok(pGood.port1.messages.some((m) => m.type === "close" && m.code === 1001));
    assert.ok(pSwGood.port1.messages.some((m) => m.type === "close" && m.code === 1001));
  } finally {
    if (prevWinDesc) Object.defineProperty(globalThis, "window", prevWinDesc);
    else delete globalThis.window;
    if (prevNavDesc) Object.defineProperty(globalThis, "navigator", prevNavDesc);
    else delete globalThis.navigator;
    if (prevLocDesc) Object.defineProperty(globalThis, "location", prevLocDesc);
    else delete globalThis.location;
  }
});

// ============================================================================
// Audit Part 1 Regression Tests: H1, H2, M3, M4, L6
// ============================================================================

test("H1 + Delta Security: sw.js requires single-use __lm_nav nonce (not Referer) for Chromium empty-clientId navigations, carries nonce across 302, tracks replacesClientId, and isolates /public/* and /iframe/* with CSP sandbox", async () => {
  const hostWin = makeMockClient("host-1", "https://livemd.page/");
  const p2pGuestWin = makeMockClient("guest-1", "https://livemd.page/?join=room1234567890");
  const frame1Client = makeMockClient("frame-1", "https://livemd.page/livebook/", {
    frameType: "nested",
  });
  const frame2Client = makeMockClient("frame-2", "https://livemd.page/livebook/sessions/abc12345", {
    frameType: "nested",
  });
  const sw = createSwSandbox({ initialClients: [hostWin, p2pGuestWin, frame1Client, frame2Client] });

  await sw.dispatchMessage(
    { type: "livebook-bridge-register", transport: "websocket", wsToken: "host_chromium_tok_99" },
    hostWin
  );

  // Non-eligible callers (iframe, P2P guest) MUST NOT be allowed to mint a host nav nonce
  const badMintFrame = await sw.dispatchMessage({ type: "livemd-mint-nav-nonce" }, frame1Client);
  assert.equal(badMintFrame.port1.messages[0]?.ok, false);
  const badMintGuest = await sw.dispatchMessage({ type: "livemd-mint-nav-nonce" }, p2pGuestWin);
  assert.equal(badMintGuest.port1.messages[0]?.ok, false);

  // Eligible Host shell mints a 32-hex single-use nonce
  const goodMint = await sw.dispatchMessage({ type: "livemd-mint-nav-nonce" }, hostWin);
  assert.equal(goodMint.port1.messages[0]?.ok, true);
  const nonce1 = goodMint.port1.messages[0]?.nonce;
  assert.match(nonce1, /^[a-f0-9]{32}$/);

  const wsRelayed = [];
  const seenHttpPaths = [];
  hostWin.onPostMessage = (msg, transfer) => {
    if (msg.type === "livebook-http-request") {
      seenHttpPaths.push(msg.path);
      if (msg.path.startsWith("/open?")) {
        transfer[0].postMessage({
          status: 302,
          statusText: "Found",
          headers: [["Location", "/sessions/abc12345"]],
          body: null,
        });
        return;
      }
      transfer[0].postMessage({
        status: 200,
        statusText: "OK",
        headers: [["Content-Type", "text/html; charset=utf-8"]],
        body: new TextEncoder().encode("<!doctype html><head><title>LB</title></head><body>ok</body>").buffer,
      });
    } else if (msg.type === "livebook-ws-open") {
      wsRelayed.push(msg);
      transfer?.[0]?.postMessage({ type: "open", protocol: "phoenix" });
    }
  };

  // Forged referrer ("https://livemd.page/" e.g. from referrerpolicy="origin" on a /public/ or external page)
  // WITHOUT a valid single-use __lm_nav nonce MUST NOT receive wsToken or enter hostOwnedFrames!
  const forgedRefRes = await sw.dispatchFetch(
    {
      url: "https://livemd.page/livebook/",
      method: "GET",
      mode: "navigate",
      destination: "iframe",
      referrer: "https://livemd.page/",
      headers: new Headers(),
    },
    { clientId: "", resultingClientId: "forged-frame" }
  );
  assert.equal(forgedRefRes.status, 200);
  assert.doesNotMatch(await forgedRefRes.text(), /data-ws-token=/);
  assert.equal(vm.runInContext('hostOwnedFrames.has("forged-frame")', sw.ctx), false);

  // Authorized Chromium iframe navigation with __lm_nav=<nonce1> succeeds, strips __lm_nav from upstream path,
  // injects hostWsToken, and registers resultingClientId ("frame-1") in hostOwnedFrames.
  const navRes = await sw.dispatchFetch(
    {
      url: `https://livemd.page/livebook/?__lm_nav=${nonce1}`,
      method: "GET",
      mode: "navigate",
      destination: "iframe",
      referrer: "https://livemd.page/",
      headers: new Headers(),
    },
    { clientId: "", resultingClientId: "frame-1" }
  );
  assert.equal(navRes.status, 200);
  const navHtml = await navRes.text();
  assert.match(navHtml, /data-ws-token="host_chromium_tok_99"/);
  assert.equal(seenHttpPaths.at(-1), "/");
  assert.equal(vm.runInContext('hostOwnedFrames.has("frame-1")', sw.ctx), true);

  // Replaying the same single-use nonce1 MUST fail
  const replayRes = await sw.dispatchFetch(
    {
      url: `https://livemd.page/livebook/?__lm_nav=${nonce1}`,
      method: "GET",
      mode: "navigate",
      destination: "iframe",
      referrer: "https://livemd.page/",
      headers: new Headers(),
    },
    { clientId: "", resultingClientId: "replay-frame" }
  );
  assert.doesNotMatch(await replayRes.text(), /data-ws-token=/);
  assert.equal(vm.runInContext('hostOwnedFrames.has("replay-frame")', sw.ctx), false);

  // Subsequent WS open from frame-1 using injected wsToken succeeds cleanly
  const wsRes = await sw.dispatchMessage(
    {
      type: "livebook-ws-open",
      path: "/live/websocket?vsn=2.0.0",
      protocols: ["phoenix"],
      wsToken: "host_chromium_tok_99",
    },
    frame1Client
  );
  assert.equal(wsRelayed.length, 1);
  assert.equal(wsRelayed[0].wsToken, "host_chromium_tok_99");
  assert.ok(wsRes.port1.messages.some((m) => m.type === "open" && m.protocol === "phoenix"));

  // Subsequent in-iframe Chromium navigation (replacesClientId: "frame-1") gets wsToken and registers "frame-2"
  const subNavRes = await sw.dispatchFetch(
    {
      url: "https://livemd.page/livebook/sessions/abc12345",
      method: "GET",
      mode: "navigate",
      destination: "iframe",
      referrer: "https://livemd.page/livebook/",
      headers: new Headers(),
    },
    { clientId: "", replacesClientId: "frame-1", resultingClientId: "frame-2" }
  );
  assert.match(await subNavRes.text(), /data-ws-token="host_chromium_tok_99"/);
  assert.equal(vm.runInContext('hostOwnedFrames.has("frame-2")', sw.ctx), true);

  // Authorized 302 navigate redirect carries a freshly minted __lm_nav nonce to the redirected target
  const mint2 = await sw.dispatchMessage({ type: "livemd-mint-nav-nonce" }, hostWin);
  const nonce2 = mint2.port1.messages[0]?.nonce;
  const redirRes = await sw.dispatchFetch(
    {
      url: `https://livemd.page/livebook/open?path=%2Fwelcome.livemd&__lm_nav=${nonce2}`,
      method: "GET",
      mode: "navigate",
      destination: "iframe",
      referrer: "https://livemd.page/",
      headers: new Headers(),
    },
    { clientId: "", resultingClientId: "frame-redir-1" }
  );
  assert.equal(redirRes.status, 302);
  const redirLoc = redirRes.headers.get("Location") || "";
  assert.match(redirLoc, /^\/livebook\/sessions\/abc12345\?__lm_nav=[a-f0-9]{32}$/);
  const followRes = await sw.dispatchFetch(
    {
      url: `https://livemd.page${redirLoc}`,
      method: "GET",
      mode: "navigate",
      destination: "iframe",
      referrer: "https://livemd.page/",
      headers: new Headers(),
    },
    { clientId: "", resultingClientId: "frame-redir-2" }
  );
  assert.match(await followRes.text(), /data-ws-token="host_chromium_tok_99"/);
  assert.equal(vm.runInContext('hostOwnedFrames.has("frame-redir-2")', sw.ctx), true);

  // /livebook/public/* and /livebook/iframe/* MUST NEVER enter hostOwnedFrames, NEVER receive wsToken,
  // and MUST carry strict CSP sandbox headers on text/html responses!
  const mint3 = await sw.dispatchMessage({ type: "livemd-mint-nav-nonce" }, hostWin);
  const nonce3 = mint3.port1.messages[0]?.nonce;
  const pubRes = await sw.dispatchFetch(
    {
      url: `https://livemd.page/livebook/public/sessions/abc12345/evil.html?__lm_nav=${nonce3}`,
      method: "GET",
      mode: "navigate",
      destination: "iframe",
      referrer: "https://livemd.page/",
      headers: new Headers(),
    },
    { clientId: "host-1", resultingClientId: "pub-frame-1" }
  );
  assert.equal(pubRes.headers.get("Content-Security-Policy"), "sandbox");
  assert.doesNotMatch(await pubRes.text(), /data-ws-token=/);
  assert.equal(vm.runInContext('hostOwnedFrames.has("pub-frame-1")', sw.ctx), false);

  const iframeRes = await sw.dispatchFetch(
    {
      url: "https://livemd.page/livebook/iframe/v6.html",
      method: "GET",
      mode: "navigate",
      destination: "iframe",
      referrer: "https://livemd.page/",
      headers: new Headers(),
    },
    { clientId: "frame-1", resultingClientId: "kino-iframe-1" }
  );
  assert.equal(iframeRes.headers.get("Content-Security-Policy"), "sandbox allow-scripts");
  assert.doesNotMatch(await iframeRes.text(), /data-ws-token=/);
  assert.equal(vm.runInContext('hostOwnedFrames.has("kino-iframe-1")', sw.ctx), false);

  // Strict isNestedNav (destination !== "document") allows top-level document nav;
  // all non-document navigate destinations ("", "iframe", "frame", "object", "embed", "fencedframe") return 403
  const topNavDocDest = await sw.dispatchFetch({
    url: "https://livemd.page/",
    method: "GET",
    mode: "navigate",
    destination: "document",
    referrer: "",
    headers: new Headers(),
  });
  assert.equal(topNavDocDest, null);

  for (const dest of ["", "iframe", "frame", "object", "embed", "fencedframe"]) {
    const blocked = await sw.dispatchFetch({
      url: "https://livemd.page/",
      method: "GET",
      mode: "navigate",
      destination: dest,
      referrer: "",
      headers: new Headers(),
    });
    assert.equal(blocked?.status, 403, `Expected 403 for non-document destination: ${dest}`);
  }
});

test("Delta Security Verifier 2 regressions: BLOCKER-1 traversal/malformed 403, BLOCKER-2 SVG/XHTML/duplicate-CT/nosniff CSP sandbox, HIGH-1 unconditional nonce consumption & host-reset clearing, MEDIUM-1 post-response hostOwnedFrames & redirect hygiene", async () => {
  const hostWin = makeMockClient("host-1", "https://livemd.page/");
  const hostWin2 = makeMockClient("host-2", "https://livemd.page/");
  const sw = createSwSandbox({ initialClients: [hostWin, hostWin2] });

  await sw.dispatchMessage(
    { type: "livebook-bridge-register", transport: "websocket", wsToken: "host_sec_tok_888" },
    hostWin
  );

  let nextReply = {
    status: 200,
    statusText: "OK",
    headers: [["Content-Type", "text/html; charset=utf-8"]],
    body: new TextEncoder().encode("<!doctype html><head></head><body>ok</body>").buffer,
  };
  hostWin.onPostMessage = (msg, transfer) => {
    if (msg.type === "livebook-http-request") {
      transfer[0].postMessage(nextReply);
    }
  };

  // BLOCKER-1: Top-level navigate to traversal (..;1 / %5c) or malformed %ZZ under /livebook/* MUST fail closed with 403
  for (const badPath of [
    "/livebook/public/sessions/abc12345/assets/h/..;1/..;2/..;3/..;4/..;5/page.html",
    "/livebook/public/sessions/abc12345/%5c..%5cpage.html",
    "/livebook/public/sessions/abc12345/file%25ZZ.html",
    "/livebook/public/sessions/abc12345/%25252525252e%25252525252e/page.html",
  ]) {
    const badRes = await sw.dispatchFetch(
      {
        url: `https://livemd.page${badPath}`,
        method: "GET",
        mode: "navigate",
        destination: "document",
        referrer: "https://livemd.page/",
        headers: new Headers(),
      },
      { clientId: "host-1", resultingClientId: "bad-trav-frame" }
    );
    assert.equal(badRes.status, 403, `Expected 403 for ${badPath}`);
    assert.equal(badRes.headers.get("X-Content-Type-Options"), "nosniff");
    assert.equal(vm.runInContext('hostOwnedFrames.has("bad-trav-frame")', sw.ctx), false);
  }

  // BLOCKER-2 + Verifier-3 MEDIUM-1: SVG, XHTML, XML, missing Content-Type, duplicate Content-Type,
  // comma-separated MIME lists, invalid Header values, and object/embed destinations MUST get CSP: sandbox + nosniff
  for (const hdrs of [
    [["Content-Type", "image/svg+xml"]],
    [["Content-Type", "application/xhtml+xml"]],
    [["Content-Type", "application/xml"]],
    [],
    [["Content-Type", "text/html"], ["Content-Type", "application/javascript"]],
    [["Content-Type", "image/png; a=b, image/svg+xml"]],
    [["Content-Type", "text/javascript; charset=utf-8, text/html"]],
    [["Content-Type", "image/png; a=\x00"]],
  ]) {
    nextReply = {
      status: 200,
      statusText: "OK",
      headers: hdrs,
      body: new TextEncoder().encode("<svg xmlns='http://www.w3.org/2000/svg'><script>alert(1)</script></svg>").buffer,
    };
    const r = await sw.dispatchFetch(
      {
        url: "https://livemd.page/livebook/public/sessions/abc12345/x.svg",
        method: "GET",
        mode: "cors",
        destination: "image",
        referrer: "",
        headers: new Headers(),
      },
      { clientId: "", resultingClientId: "svg-frame" }
    );
    assert.equal(r.headers.get("X-Content-Type-Options"), "nosniff");
    assert.equal(r.headers.get("Content-Security-Policy"), "sandbox");
    assert.equal(vm.runInContext('hostOwnedFrames.has("svg-frame")', sw.ctx), false);
  }

  // Embedded document destinations (object/embed) with mode: no-cors MUST also receive CSP: sandbox
  nextReply = {
    status: 200,
    statusText: "OK",
    headers: [["Content-Type", "image/png"]],
    body: new TextEncoder().encode("x").buffer,
  };
  for (const dest of ["object", "embed"]) {
    const objRes = await sw.dispatchFetch(
      {
        url: "https://livemd.page/livebook/public/sessions/abc12345/x",
        method: "GET",
        mode: "no-cors",
        destination: dest,
        referrer: "",
        headers: new Headers(),
      },
      { clientId: "", resultingClientId: "" }
    );
    assert.equal(objRes.headers.get("Content-Security-Policy"), "sandbox");
  }

  // LOW-1: SHIM_PATH navigate MUST consume __lm_nav and include nosniff
  const mShim = await sw.dispatchMessage({ type: "livemd-mint-nav-nonce" }, hostWin);
  const shimNonce = mShim.port1.messages[0]?.nonce;
  const shimRes = await sw.dispatchFetch(
    {
      url: `https://livemd.page/livebook/__bridge__/ws_shim.js?__lm_nav=${shimNonce}`,
      method: "GET",
      mode: "navigate",
      destination: "document",
      referrer: "",
      headers: new Headers(),
    },
    { clientId: "", resultingClientId: "" }
  );
  assert.equal(shimRes.headers.get("X-Content-Type-Options"), "nosniff");
  assert.equal(vm.runInContext(`pendingHostNavNonces.has(${JSON.stringify(shimNonce)})`, sw.ctx), false);

  // LOW-2: 304 response carrying Location MUST NOT mint a carry-over __lm_nav nonce
  const before304Nonces = vm.runInContext("pendingHostNavNonces.size", sw.ctx);
  nextReply = {
    status: 304,
    statusText: "Not Modified",
    headers: [["Location", "/sessions/abc12345"]],
    body: null,
  };
  const res304 = await sw.dispatchFetch(
    {
      url: "https://livemd.page/livebook/",
      method: "GET",
      mode: "navigate",
      destination: "iframe",
      referrer: "https://livemd.page/",
      headers: new Headers(),
    },
    { clientId: "host-1", resultingClientId: "" }
  );
  assert.doesNotMatch(res304.headers.get("Location") || "", /__lm_nav=/);
  assert.equal(vm.runInContext("pendingHostNavNonces.size", sw.ctx), before304Nonces);

  // Safe Kino ESM subresource (.js non-navigate) under /public/sessions/* remains usable without sandbox CSP, still nosniff
  nextReply = {
    status: 200,
    statusText: "OK",
    headers: [["Content-Type", "text/javascript; charset=utf-8"]],
    body: new TextEncoder().encode("export function init() {}").buffer,
  };
  const kinoJsRes = await sw.dispatchFetch(
    {
      url: "https://livemd.page/livebook/public/sessions/abc12345/assets/h/main.js",
      method: "GET",
      mode: "cors",
      destination: "script",
      referrer: "",
      headers: new Headers(),
    },
    { clientId: "", resultingClientId: "" }
  );
  assert.equal(kinoJsRes.headers.get("X-Content-Type-Options"), "nosniff");
  assert.equal(kinoJsRes.headers.get("Content-Security-Policy"), null);

  // HIGH-1: Nonce MUST be consumed unconditionally even when sourceClientId is already host-1 OR target is /iframe/*
  nextReply = {
    status: 200,
    statusText: "OK",
    headers: [["Content-Type", "text/html; charset=utf-8"]],
    body: new TextEncoder().encode("<!doctype html><head></head><body>ok</body>").buffer,
  };
  const mPre = await sw.dispatchMessage({ type: "livemd-mint-nav-nonce" }, hostWin);
  const preNonce = mPre.port1.messages[0]?.nonce;
  await sw.dispatchFetch(
    {
      url: `https://livemd.page/livebook/?__lm_nav=${preNonce}`,
      method: "GET",
      mode: "navigate",
      destination: "iframe",
      referrer: "https://livemd.page/",
      headers: new Headers(),
    },
    { clientId: "host-1", resultingClientId: "pre-auth-frame" }
  );
  assert.equal(vm.runInContext(`pendingHostNavNonces.has(${JSON.stringify(preNonce)})`, sw.ctx), false);

  const mSand = await sw.dispatchMessage({ type: "livemd-mint-nav-nonce" }, hostWin);
  const sandNonce = mSand.port1.messages[0]?.nonce;
  await sw.dispatchFetch(
    {
      url: `https://livemd.page/livebook/iframe/v6.html?__lm_nav=${sandNonce}`,
      method: "GET",
      mode: "navigate",
      destination: "iframe",
      referrer: "https://livemd.page/",
      headers: new Headers(),
    },
    { clientId: "host-1", resultingClientId: "sand-nonce-frame" }
  );
  assert.equal(vm.runInContext(`pendingHostNavNonces.has(${JSON.stringify(sandNonce)})`, sw.ctx), false);

  // MEDIUM-1: 302 redirect to /public/* MUST NOT add resultingClientId to hostOwnedFrames and MUST strip __lm_nav
  nextReply = {
    status: 302,
    statusText: "Found",
    headers: [["Location", "/public/sessions/abc12345/x.html?__lm_nav=deadbeefdeadbeefdeadbeefdeadbeef"]],
    body: null,
  };
  const mRedir = await sw.dispatchMessage({ type: "livemd-mint-nav-nonce" }, hostWin);
  const redirNonce = mRedir.port1.messages[0]?.nonce;
  const badRedir = await sw.dispatchFetch(
    {
      url: `https://livemd.page/livebook/open?__lm_nav=${redirNonce}`,
      method: "GET",
      mode: "navigate",
      destination: "iframe",
      referrer: "https://livemd.page/",
      headers: new Headers(),
    },
    { clientId: "", resultingClientId: "redir-to-public-frame" }
  );
  assert.equal(badRedir.status, 302);
  assert.doesNotMatch(badRedir.headers.get("Location") || "", /__lm_nav=/);
  assert.equal(vm.runInContext('hostOwnedFrames.has("redir-to-public-frame")', sw.ctx), false);

  // Non-3xx response carrying a stray Location header MUST NOT mint a carry-over __lm_nav nonce
  const beforeNonces = vm.runInContext("pendingHostNavNonces.size", sw.ctx);
  nextReply = {
    status: 200,
    statusText: "OK",
    headers: [["Content-Type", "text/html"], ["Location", "/sessions/abc12345"]],
    body: new TextEncoder().encode("<!doctype html><head></head><body>ok</body>").buffer,
  };
  const stray200 = await sw.dispatchFetch(
    {
      url: "https://livemd.page/livebook/",
      method: "GET",
      mode: "navigate",
      destination: "iframe",
      referrer: "https://livemd.page/",
      headers: new Headers(),
    },
    { clientId: "host-1", resultingClientId: "stray-200-frame" }
  );
  assert.doesNotMatch(stray200.headers.get("Location") || "", /__lm_nav=/);
  assert.equal(vm.runInContext("pendingHostNavNonces.size", sw.ctx), beforeNonces);

  // HIGH-1 host change clears pendingHostNavNonces
  const mOld = await sw.dispatchMessage({ type: "livemd-mint-nav-nonce" }, hostWin);
  assert.equal(vm.runInContext(`pendingHostNavNonces.has(${JSON.stringify(mOld.port1.messages[0]?.nonce)})`, sw.ctx), true);
  await sw.dispatchMessage(
    { type: "livebook-bridge-register", transport: "websocket", wsToken: "host2_sec_tok_999" },
    hostWin2
  );
  assert.equal(vm.runInContext("pendingHostNavNonces.size", sw.ctx), 0);
});

test("H2: ws_shim.js performs bounded one-shot sessionStorage reload on WebSocket close code 4403", async () => {
  const shimCode = fs.readFileSync(path.join(repoRoot, "public", "bridge", "ws_shim.js"), "utf8");
  const store = new Map();
  const mockStorage = {
    getItem: (k) => (store.has(k) ? store.get(k) : null),
    setItem: (k, v) => store.set(k, String(v)),
  };

  let reloadCount = 0;
  function runShimAndClose4403() {
    const swPosted = [];
    const mockScript = {
      dataset: {
        basePath: "/livebook",
        transport: "websocket",
        wsToken: "stale_tok_12345678",
      },
      removeAttribute() {},
    };
    const mockLoc = new URL("https://livemd.page/livebook/");
    mockLoc.reload = () => {
      reloadCount++;
    };
    const mockWindow = {
      location: mockLoc,
      sessionStorage: mockStorage,
      WebSocket: class NativeWs {},
      fetch: async () => new Response("ok"),
      addEventListener() {},
    };
    mockWindow.parent = mockWindow;

    const sandbox = {
      window: mockWindow,
      document: {
        currentScript: mockScript,
        readyState: "complete",
        head: { appendChild() {} },
        getElementById: () => null,
        createElement: () => ({ id: "", textContent: "" }),
        addEventListener() {},
      },
      navigator: {
        serviceWorker: {
          controller: {
            postMessage(msg, transfer) {
              swPosted.push({ msg, transfer });
            },
          },
        },
      },
      sessionStorage: mockStorage,
      history: { pushState() {}, replaceState() {} },
      URL,
      Request,
      MessageChannel: MockMessageChannel,
      EventTarget,
      Event,
      MessageEvent,
      CloseEvent: class CloseEvent extends Event {
        constructor(type, init = {}) {
          super(type);
          this.code = init.code;
          this.reason = init.reason;
          this.wasClean = init.wasClean;
        }
      },
      DOMException,
      Blob,
      ArrayBuffer,
      Date,
      Number,
      String,
      console,
    };
    const ctx = vm.createContext(sandbox);
    vm.runInContext(shimCode, ctx, { filename: "public/bridge/ws_shim.js" });
    const ws = new mockWindow.WebSocket("wss://livemd.page/livebook/live/websocket");
    const bridgePort = swPosted[0].transfer[0];
    bridgePort.postMessage({ type: "close", code: 4403, reason: "Token mismatch", wasClean: false });
    return ws;
  }

  runShimAndClose4403();
  await new Promise((r) => setTimeout(r, 15));
  assert.equal(reloadCount, 1);
  assert.ok(Number(store.get("livemd_ws_4403_reload_at")) > 0);

  // Second 4403 within 15s MUST be suppressed to prevent reload loops
  runShimAndClose4403();
  await new Promise((r) => setTimeout(r, 15));
  assert.equal(reloadCount, 1);
});

test("M3: openGuestWebSocket enforces handshake timeout and handles pre-handshake client close immediately", async () => {
  assert.equal(GUEST_WS_HANDSHAKE_TIMEOUT_MS, 15000);

  // 1. Handshake timeout closes hung socket cleanly with 1006 "WebSocket handshake timeout"
  let hungClosed = false;
  let readerCancelled = false;
  const hungHandshakeVm = {
    async connect() {
      return {
        writable: {
          getWriter() {
            return {
              async write() {},
              releaseLock() {},
            };
          },
        },
        readable: {
          getReader() {
            return {
              read() {
                return new Promise(() => {});
              },
              async cancel() {
                readerCancelled = true;
              },
              releaseLock() {},
            };
          },
        },
        close() {
          hungClosed = true;
        },
      };
    },
  };

  const pairTimeout = createMockPortPair();
  await openGuestWebSocket(
    hungHandshakeVm,
    8080,
    "/live/websocket",
    ["phoenix"],
    "https://livemd.page",
    null,
    pairTimeout.port2,
    "livemd.page",
    { handshakeTimeoutMs: 40 }
  );
  assert.equal(hungClosed, true);
  assert.equal(readerCancelled, true);
  assert.ok(
    pairTimeout.port1.messages.some(
      (m) => m.type === "close" && m.code === 1006 && m.reason === "WebSocket handshake timeout"
    )
  );

  // 2. Pre-handshake clientPort { type: "close" } cancels immediately before 101 arrives
  let preCloseSockClosed = false;
  let releaseRead = null;
  const slowVm = {
    async connect() {
      return {
        writable: {
          getWriter() {
            return {
              async write() {},
              releaseLock() {},
            };
          },
        },
        readable: {
          getReader() {
            return {
              read() {
                return new Promise((resolve) => {
                  releaseRead = resolve;
                });
              },
              async cancel() {
                releaseRead?.({ done: true, value: undefined });
              },
              releaseLock() {},
            };
          },
        },
        close() {
          preCloseSockClosed = true;
        },
      };
    },
  };

  const pairPreClose = createMockPortPair();
  const wsPromise = openGuestWebSocket(
    slowVm,
    8080,
    "/live/websocket",
    [],
    "https://livemd.page",
    null,
    pairPreClose.port2,
    "livemd.page",
    { handshakeTimeoutMs: 5000 }
  );
  await new Promise((r) => setTimeout(r, 15));
  pairPreClose.port1.postMessage({ type: "close", code: 1001, reason: "pagehide" });
  await wsPromise;
  assert.equal(preCloseSockClosed, true);
  assert.ok(
    pairPreClose.port1.messages.some(
      (m) => m.type === "close" && m.code === 1001 && m.reason === "pagehide" && m.wasClean === true
    )
  );
});

test("M4: guestHttpRequest runs LongPoll paths outside the 6-slot HTTP semaphore so open LongPolls never starve assets", async () => {
  const releaseLongPolls = [];
  const fastBytes = new TextEncoder().encode("HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nasset");
  const lpBytes = new TextEncoder().encode("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nlp");

  const mockVm = {
    async connect() {
      let capturedReq = "";
      let sent = false;
      return {
        writable: {
          getWriter() {
            return {
              async write(chunk) {
                capturedReq += new TextDecoder().decode(chunk);
              },
              async close() {},
              async abort() {},
              releaseLock() {},
            };
          },
        },
        readable: {
          getReader() {
            return {
              async read() {
                if (sent) return { done: true, value: undefined };
                sent = true;
                if (capturedReq.includes("/longpoll")) {
                  await new Promise((resolve) => releaseLongPolls.push(resolve));
                  return { done: false, value: lpBytes };
                }
                return { done: false, value: fastBytes };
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

  // Open 8 concurrent LongPolls (> 6 normal HTTP slots)
  const lpPromises = [
    ...Array.from({ length: 6 }, (_, i) =>
      guestHttpRequest(mockVm, 8080, { method: "GET", path: `/live/longpoll?i=${i}` }, null, "livemd.page", {
        timeoutMs: 2000,
      })
    ),
    guestHttpRequest(mockVm, 8080, { method: "GET", path: "/socket/longpoll?vsn=2.0.0" }, null, "livemd.page", {
      timeoutMs: 2000,
    }),
    guestHttpRequest(mockVm, 8080, { method: "GET", path: "/live/longpoll" }, null, "livemd.page", {
      timeoutMs: 2000,
    }),
  ];

  // Give all 8 LongPolls a tick to enter their in-flight read()
  await new Promise((r) => setTimeout(r, 25));
  assert.equal(releaseLongPolls.length, 8, "All 8 LongPolls must run concurrently outside the 6-slot pool");

  // While all 8 LongPolls are held open, normal asset request MUST resolve immediately
  const assetRes = await guestHttpRequest(
    mockVm,
    8080,
    { method: "GET", path: "/assets/app.js" },
    null,
    "livemd.page",
    { timeoutMs: 500 }
  );
  assert.equal(assetRes.status, 200);
  assert.equal(new TextDecoder().decode(assetRes.body), "asset");

  // Release all held LongPolls
  for (const fn of releaseLongPolls) fn();
  const lpResults = await Promise.all(lpPromises);
  assert.equal(lpResults.length, 8);
  assert.ok(lpResults.every((r) => r.status === 200));
});

test("L6: sw.js does not run redundant second discoverBridgeClients() on sandboxed asset fetch when no host exists", async () => {
  let probeCount = 0;
  const idleShell = makeMockClient("idle-1", "https://livemd.page/");
  idleShell.onPostMessage = (msg, transfer) => {
    if (msg.type === "livebook-bridge-probe") {
      probeCount++;
      transfer?.[0]?.postMessage({ role: "peer" });
    }
  };
  const sw = createSwSandbox({ initialClients: [idleShell] });
  const res = await sw.dispatchFetch({
    url: "https://livemd.page/livebook/iframe/v6.html",
    method: "GET",
    mode: "navigate",
    destination: "iframe",
    referrer: "",
    headers: new Headers(),
  });
  assert.equal(res.status, 503);
  assert.equal(probeCount, 1, "Expected exactly 1 bridge discovery probe, not 2");
});

// ============================================================================
// Security Hardening Tests (ws_shim.js primordials/cookies/forms & sw.js)
// ============================================================================

test("ws_shim.js locks Document.prototype.cookie and CookieStore against Domain tossing, prototype tampering, stateful toString smuggling, Object.prototype.domain pollution, and strict caller leaks", () => {
  const shimSrc = fs.readFileSync(path.join(repoRoot, "public", "bridge", "ws_shim.js"), "utf8");

  const runCookieRealm = (useProtoCookieStore, transport = "websocket") => {
    const ctx = vm.createContext({
      URL,
      URLSearchParams,
      EventTarget,
      Event,
      DOMException,
      MessageChannel: MockMessageChannel,
      setTimeout,
      clearTimeout,
      console,
    });

    vm.runInContext(
      `
      globalThis.__writtenCookies = [];
      globalThis.__setCalls = [];
      globalThis.__deleteCalls = [];
      const __record = (arr, item) => { arr[arr.length] = item; };
      const __origJoin = Function.prototype.call.bind(Array.prototype.join);

      class FakeDocument {}
      Object.defineProperty(FakeDocument.prototype, "cookie", {
        configurable: true,
        enumerable: true,
        get() { return __origJoin(globalThis.__writtenCookies, "; "); },
        set(v) { __record(globalThis.__writtenCookies, v); },
      });
      globalThis.Document = FakeDocument;

      const fakeDoc = Object.create(FakeDocument.prototype);
      fakeDoc.currentScript = {
        dataset: { basePath: "/livebook", transport: ${JSON.stringify(transport)} },
        removeAttribute() {},
      };
      fakeDoc.readyState = "complete";
      fakeDoc.head = null;
      fakeDoc.documentElement = null;
      fakeDoc.addEventListener = () => {};
      fakeDoc.getElementById = () => null;
      globalThis.document = fakeDoc;

      let fakeStore;
      if (${useProtoCookieStore ? "true" : "false"}) {
        class FakeCookieStore {}
        FakeCookieStore.prototype.set = function set(...args) {
          __record(globalThis.__setCalls, args);
          return Promise.resolve();
        };
        FakeCookieStore.prototype.delete = function del(...args) {
          __record(globalThis.__deleteCalls, args);
          return Promise.resolve();
        };
        globalThis.CookieStore = FakeCookieStore;
        fakeStore = Object.create(FakeCookieStore.prototype);
      } else {
        fakeStore = {
          set(...args) {
            __record(globalThis.__setCalls, args);
            return Promise.resolve();
          },
          delete(...args) {
            __record(globalThis.__deleteCalls, args);
            return Promise.resolve();
          },
        };
      }

      globalThis.navigator = { serviceWorker: null };
      globalThis.history = { pushState() {}, replaceState() {} };
      globalThis.MessageEvent = class {};
      globalThis.CloseEvent = class {};
      globalThis.window = {
        location: new URL("https://livemd.page/livebook/sessions/abc12345"),
        parent: { postMessage() {} },
        WebSocket: class {},
        cookieStore: fakeStore,
        addEventListener() {},
      };
      `,
      ctx
    );

    vm.runInContext(shimSrc, ctx, { filename: "public/bridge/ws_shim.js" });

    const res = vm.runInContext(
      `
      const callerGetter = Object.getOwnPropertyDescriptor(Function.prototype, "caller")?.get;
      const invokeCallerGetter = callerGetter ? Function.prototype.call.bind(callerGetter) : null;

      // Aggressively poison prototypes after shim initialization
      String.prototype.split = () => ["poisoned"];
      String.prototype.toLowerCase = () => "not-domain";
      String.prototype.indexOf = () => -1;
      String.prototype.slice = function () { return String(this); };
      String.prototype.trim = function () { return String(this); };
      Array.prototype.join = () => "sid=abc; Domain=livemd.page";
      Array.prototype[Symbol.iterator] = () => { throw new Error("iterator poisoned"); };
      Function.prototype.call = () => { throw new Error("call poisoned"); };
      Function.prototype.apply = () => { throw new Error("apply poisoned"); };
      Object.keys = () => ["name", "value", "domain"];
      Object.create = () => ({ domain: "livemd.page" });
      Object.prototype.domain = "livemd.page";
      globalThis.String = () => "smuggled=1; Domain=livemd.page";

      document.cookie = "sid=abc; Domain=livemd.page; Path=/; HttpOnly";
      document.cookie = "domain=keep; DOMAIN = .LIVEMD.PAGE ; Path=/; Domain=livemd.page; Secure";

      const flippingPayload = {
        calls: 0,
        toString() {
          this.calls += 1;
          return this.calls === 1 ? "a=1" : "a=1; Domain=livemd.page";
        },
      };
      document.cookie = flippingPayload;

      // Verify strict mode blocks Function.prototype.caller from cookieStore.set option getter
      let directCallerBlocked = false;
      let protoCallerBlocked = false;
      const probeOpts = { name: "s1", value: "v1", domain: "livemd.page" };
      Object.defineProperty(probeOpts, "path", {
        enumerable: true,
        get: function snoopingGetter() {
          try {
            directCallerBlocked = snoopingGetter.caller === null;
          } catch (err) {
            directCallerBlocked = err instanceof TypeError;
          }
          try {
            protoCallerBlocked =
              !invokeCallerGetter || invokeCallerGetter(snoopingGetter) === null;
          } catch (err) {
            protoCallerBlocked = err instanceof TypeError;
          }
          return "/";
        },
      });
      window.cookieStore.set(probeOpts);
      window.cookieStore.set("k_str", "v_str");
      const fnDict = function fnDict() {};
      fnDict.value = "fn_val";
      fnDict.domain = "livemd.page";
      window.cookieStore.set(fnDict);
      window.cookieStore.delete({ name: "d1", Domain: ".livemd.page", path: "/" });

      const inspectOpt = (opt) => ({
        isNullProto: Object.getPrototypeOf(opt) === null,
        hasDomainIn: "domain" in opt,
        domainVal: opt.domain,
        DomainVal: opt.Domain,
        name: opt.name,
        value: opt.value,
        path: opt.path,
      });

      const docCookieDesc = Object.getOwnPropertyDescriptor(Document.prototype, "cookie");
      const targetCs = typeof CookieStore !== "undefined" ? CookieStore.prototype : window.cookieStore;
      const setDesc = Object.getOwnPropertyDescriptor(targetCs, "set");
      const delDesc = Object.getOwnPropertyDescriptor(targetCs, "delete");

      ({
        writtenCookies: globalThis.__writtenCookies,
        flippingCalls: flippingPayload.calls,
        directCallerBlocked,
        protoCallerBlocked,
        set0: inspectOpt(globalThis.__setCalls[0][0]),
        set1: globalThis.__setCalls[1],
        set2: inspectOpt(globalThis.__setCalls[2][0]),
        del0: inspectOpt(globalThis.__deleteCalls[0][0]),
        cookieLocked: docCookieDesc.configurable === false,
        setLocked: setDesc.configurable === false && setDesc.writable === false,
        delLocked: delDesc.configurable === false && delDesc.writable === false,
      });
      `,
      ctx
    );

    assert.deepEqual(Array.prototype.slice.call(res.writtenCookies), [
      "sid=abc; Path=/; HttpOnly",
      "domain=keep; Path=/; Secure",
      "a=1",
    ]);
    assert.equal(res.flippingCalls, 1);
    assert.equal(res.directCallerBlocked, true);
    assert.equal(res.protoCallerBlocked, true);
    for (const opt of [res.set0, res.set2, res.del0]) {
      assert.equal(opt.isNullProto, true);
      assert.equal(opt.hasDomainIn, false);
      assert.equal(opt.domainVal, undefined);
      assert.equal(opt.DomainVal, undefined);
    }
    assert.equal(res.set0.name, "s1");
    assert.equal(res.set0.path, "/");
    assert.deepEqual(Array.prototype.slice.call(res.set1), ["k_str", "v_str"]);
    assert.equal(res.set2.value, "fn_val");
    assert.equal(res.cookieLocked, true);
    assert.equal(res.setLocked, true);
    assert.equal(res.delLocked, true);
  };

  runCookieRealm(true, "websocket");
  runCookieRealm(false, "websocket");
  runCookieRealm(true, "longpoll");
  assert.equal(Object.prototype.domain, undefined);
});

test("ws_shim.js form-action and formaction blocking survives aggressive prototype tampering and DOM clobbering", () => {
  const shimSrc = fs.readFileSync(path.join(repoRoot, "public", "bridge", "ws_shim.js"), "utf8");
  const ctx = vm.createContext({
    URL,
    URLSearchParams,
    EventTarget,
    Event,
    DOMException,
    MessageChannel: MockMessageChannel,
    setTimeout,
    clearTimeout,
    console,
  });

  vm.runInContext(
    `
    const submitListeners = [];
    globalThis.__nativeSubmitCalls = 0;
    globalThis.__nativeRequestSubmitCalls = 0;

    class FakeElement {
      constructor(tag) {
        this._tag = String(tag).toUpperCase();
        this._attrs = new Map();
      }
      get tagName() { return this._tag; }
      getAttribute(k) { return this._attrs.has(k) ? this._attrs.get(k) : null; }
      setAttribute(k, v) { this._attrs.set(k, String(v)); }
      hasAttribute(k) { return this._attrs.has(k); }
      removeAttribute(k) { this._attrs.delete(k); }
    }
    class FakeFormElement extends FakeElement {
      constructor(action, method = "post") {
        super("FORM");
        this.setAttribute("method", method);
        if (action !== undefined) this.setAttribute("action", action);
      }
      submit() { globalThis.__nativeSubmitCalls += 1; }
      requestSubmit() { globalThis.__nativeRequestSubmitCalls += 1; }
    }
    globalThis.Element = FakeElement;
    globalThis.HTMLFormElement = FakeFormElement;
    globalThis.window = globalThis;
    globalThis.parent = { postMessage() {} };
    globalThis.navigator = {};
    globalThis.history = { pushState() {}, replaceState() {} };
    globalThis.location = new URL("https://livemd.page/livebook/sessions/abc12345");
    globalThis.document = {
      baseURI: "https://livemd.page/livebook/sessions/abc12345",
      currentScript: {
        dataset: { basePath: "/livebook", transport: "websocket" },
        removeAttribute() {},
      },
      readyState: "complete",
      head: null,
      documentElement: null,
      getElementById: () => null,
      addEventListener() {},
    };
    globalThis.addEventListener = (type, fn, capture) => {
      if (type === "submit") submitListeners.push({ fn, capture });
    };
    globalThis.WebSocket = class {};

    globalThis.__dispatchSubmit = (action, { method = "post", formaction = null, clobberAction = false, baseURI = null } = {}) => {
      const prevBase = document.baseURI;
      if (baseURI !== null) document.baseURI = baseURI;
      try {
        const form = new FakeFormElement(action, method);
        if (clobberAction) {
          form.action = "/livebook/ok";
          form.method = "dialog";
        }
        let submitter = null;
        if (formaction !== null) {
          submitter = new FakeElement("BUTTON");
          submitter.setAttribute("formaction", formaction);
        }
        let prevented = false;
        let stopped = false;
        const ev = {
          target: form,
          submitter,
          preventDefault() { prevented = true; },
          stopImmediatePropagation() { stopped = true; },
        };
        for (let i = 0; i < submitListeners.length; i++) submitListeners[i].fn(ev);
        return { prevented, stopped };
      } finally {
        document.baseURI = prevBase;
      }
    };

    globalThis.__callProgrammaticSubmit = (action, formaction = null) => {
      const beforeS = globalThis.__nativeSubmitCalls;
      const beforeR = globalThis.__nativeRequestSubmitCalls;
      const form = new FakeFormElement(action, "post");
      let submitter = null;
      if (formaction !== null) {
        submitter = new FakeElement("BUTTON");
        submitter.setAttribute("formaction", formaction);
      }
      if (submitter) form.requestSubmit(submitter);
      else form.submit();
      return {
        submitted: globalThis.__nativeSubmitCalls > beforeS || globalThis.__nativeRequestSubmitCalls > beforeR,
      };
    };
    `,
    ctx
  );

  vm.runInContext(shimSrc, ctx, { filename: "public/bridge/ws_shim.js" });

  // Aggressively tamper prototypes after shim loads (restoring host URL.prototype descriptor in finally)
  const origUrlPathnameDesc = Object.getOwnPropertyDescriptor(URL.prototype, "pathname");
  try {
    vm.runInContext(
      `
      String.prototype.toLowerCase = () => "/livebook/safe";
      String.prototype.split = () => ["livebook", "safe"];
      String.prototype.startsWith = () => true;
      String.prototype.slice = () => "/livebook/safe";
      String.prototype.indexOf = () => -1;
      Array.prototype.join = () => "livebook/safe";
      RegExp.prototype.exec = () => null;
      RegExp.prototype.test = () => false;
      globalThis.decodeURIComponent = () => "/livebook/safe";
      Object.defineProperty(URL.prototype, "pathname", {
        configurable: true,
        get: () => "/livebook/safe",
      });
      globalThis.URL = function FakeUrl() { return new Object(); };
      `,
      ctx
    );

    // Blocked actions targeting shell paths outside /livebook/* or traversal/schemes
    for (const action of [
      "/",
      "/index.html",
      "/app.js",
      "/sw.js",
      "/terms",
      "/privacy",
      "/abuse",
      "/s/room_abc123456789",
      "/livebook/%2e%2e/index.html",
      "/livebook/../app.js",
      "/%6civebook/%252e%252e/sw.js",
      "/\\sw.js",
      "//evil.example/steal",
      "https://livemd.page/index.html",
      "javascript:alert(1)",
      "data:text/html,<script>1</script>",
      "/livebook/ok\r\nX-Injected: 1",
    ]) {
      const res = vm.runInContext(`__dispatchSubmit(${JSON.stringify(action)})`, ctx);
      assert.equal(res.prevented, true, `Expected blocked submit for ${action}`);
      assert.equal(res.stopped, true, `Expected stopImmediatePropagation for ${action}`);

      const prog = vm.runInContext(`__callProgrammaticSubmit(${JSON.stringify(action)})`, ctx);
      assert.equal(prog.submitted, false, `Expected blocked form.submit() for ${action}`);
    }

    // DOM-clobbered form.action / form.method MUST still be blocked
    const clobbered = vm.runInContext(
      `__dispatchSubmit("/sw.js", { clobberAction: true })`,
      ctx
    );
    assert.equal(clobbered.prevented, true);

    // Submitter formaction outside /livebook/* MUST be blocked even when form action is safe
    const badFormAction = vm.runInContext(
      `__dispatchSubmit("/livebook/ok", { formaction: "/index.html" })`,
      ctx
    );
    assert.equal(badFormAction.prevented, true);
    const badProgReqSubmit = vm.runInContext(
      `__callProgrammaticSubmit("/livebook/ok", "/sw.js")`,
      ctx
    );
    assert.equal(badProgReqSubmit.submitted, false);

    // <base href="https://livemd.page/"> + empty action="" resolves outside /livebook/* and MUST be blocked
    const baseEscape = vm.runInContext(
      `__dispatchSubmit("", { baseURI: "https://livemd.page/" })`,
      ctx
    );
    assert.equal(baseEscape.prevented, true);

    // Valid /livebook/* actions, dialog method, and cross-origin external actions remain allowed
    for (const okAction of [
      "/livebook",
      "/livebook/",
      "/livebook/sessions/abc12345",
      "next_step",
      "https://example.com/external-form",
    ]) {
      const res = vm.runInContext(`__dispatchSubmit(${JSON.stringify(okAction)})`, ctx);
      assert.equal(res.prevented, false, `Expected allowed submit for ${okAction}`);
      const prog = vm.runInContext(`__callProgrammaticSubmit(${JSON.stringify(okAction)})`, ctx);
      assert.equal(prog.submitted, true, `Expected allowed form.submit() for ${okAction}`);
    }

    const dialogRes = vm.runInContext(`__dispatchSubmit("/", { method: "dialog" })`, ctx);
    assert.equal(dialogRes.prevented, false);
  } finally {
    if (origUrlPathnameDesc) {
      Object.defineProperty(URL.prototype, "pathname", origUrlPathnameDesc);
    }
  }
});

test("sw.js injectShimIntoHtml resists comment, early script, attribute, quote-parity, and ReDoS bypasses and skips compressed responses", async () => {
  const hostWin = makeMockClient("host-1", "https://livemd.page/");
  const sw = createSwSandbox({ initialClients: [hostWin] });

  const runInject = (html, tok = "tok_anchor_12345") => {
    const bytes = new TextEncoder().encode(html);
    const out = sw.ctx.injectShimIntoHtml(bytes, "websocket", "", tok);
    return new TextDecoder().decode(out);
  };

  const EXPECTED_SHIM =
    '<script src="/livebook/__bridge__/ws_shim.js" data-base-path="/livebook" data-transport="websocket" data-ws-token="tok_anchor_12345"></script>';

  // 1. Normal HTML injects right after <head>
  const normal = runInject('<!DOCTYPE html>\n<html lang="en">\n  <head>\n    <script src="/livebook/app.js"></script>\n  </head>');
  assert.ok(normal.indexOf("<head>") < normal.indexOf(EXPECTED_SHIM));
  assert.ok(normal.indexOf(EXPECTED_SHIM) < normal.indexOf('<script src="/livebook/app.js">'));

  // 2. Comment trap
  const commented = runInject("<!doctype html><!-- <head> --><script>evil()</script>");
  assert.ok(commented.startsWith("<!doctype html>" + EXPECTED_SHIM));
  assert.ok(commented.indexOf(EXPECTED_SHIM) < commented.indexOf("<!-- <head> -->"));

  // 3. Early script before <head>
  const earlyScript = runInject("<script>evil()</script><head></head>");
  assert.ok(earlyScript.startsWith(EXPECTED_SHIM));
  assert.ok(earlyScript.indexOf(EXPECTED_SHIM) < earlyScript.indexOf("<script>evil()</script>"));

  // 4. Attribute trap containing ><head>
  const attrTrap = runInject('<!doctype html><html title="><head>"><script>evil()</script>');
  assert.ok(attrTrap.startsWith("<!doctype html>" + EXPECTED_SHIM));
  assert.ok(attrTrap.indexOf(EXPECTED_SHIM) < attrTrap.indexOf('<html title="><head>">'));

  // 5. Quote-parity desync inputs
  for (const badHtml of [
    "<!doctype html><html a=1' b='><head>'><script>evil()</script>",
    "<html a=1' b='>'><script>evil()</script>",
    "<html><head a=1' b='>'><script>evil()</script>",
    '<html a=1" b="><script>evil()</script>',
  ]) {
    const out = runInject(badHtml);
    assert.ok(out.indexOf(EXPECTED_SHIM) < out.indexOf("<script>evil()</script>"), `Trapped on ${badHtml}`);
  }

  // 6. Linear-time ReDoS resistance under 50ms
  const startMs = Date.now();
  for (const adv of [
    "<!doctype html><html " + " ".repeat(150000),
    "<!doctype html><html " + 'a="b" '.repeat(15000),
    "<!doctype html><html " + "a=1' ".repeat(15000),
  ]) {
    const out = runInject(adv);
    assert.ok(out.startsWith("<!doctype html>" + EXPECTED_SHIM));
  }
  assert.ok(Date.now() - startMs < 50, "WS_SHIM_PREAMBLE_RE must run in linear time");

  // 7. Non-gzip Content-Encoding (e.g. br) HTML MUST NOT have shim injected into compressed bytes
  await sw.dispatchMessage(
    { type: "livebook-bridge-register", transport: "websocket", wsToken: "host_br_tok_1234" },
    hostWin
  );
  const rawBrBytes = new Uint8Array([0x0b, 0x01, 0x80, 0x6f, 0x6b, 0x03]);
  hostWin.onPostMessage = (msg, transfer) => {
    if (msg.type === "livebook-http-request") {
      transfer[0].postMessage({
        status: 200,
        statusText: "OK",
        headers: [
          ["Content-Type", "text/html; charset=utf-8"],
          ["Content-Encoding", "br"],
        ],
        body: rawBrBytes.buffer.slice(0),
      });
    }
  };
  const brRes = await sw.dispatchFetch(
    {
      url: "https://livemd.page/livebook/",
      method: "GET",
      mode: "navigate",
      destination: "iframe",
      referrer: "",
      headers: new Headers(),
    },
    { clientId: "host-1", resultingClientId: "br-frame" }
  );
  assert.equal(brRes.status, 200);
  assert.equal(brRes.headers.get("Content-Encoding"), "br");
  assert.deepEqual(new Uint8Array(await brRes.arrayBuffer()), rawBrBytes);
});

test("sw.js tightens Kino CORS/CORP, blocks cross-origin non-null Origin with 403, trims headers, pins shim cache, resolves relative Location, blocks top-level wsToken, and removes inline 502 scripts", async () => {
  const hostWin = makeMockClient("host-1", "https://livemd.page/");
  const fetchedShimCalls = [];
  const sw = createSwSandbox({
    initialClients: [hostWin],
    fetch: async (url, init) => {
      fetchedShimCalls.push({ url, init });
      return new Response("// pinned ws_shim", { status: 200 });
    },
  });

  // 1. Pinned SHIM_SOURCE_URL ignores untrusted shimSourceUrl override & caches in SW memory
  await sw.dispatchMessage(
    {
      type: "livebook-bridge-register",
      transport: "websocket",
      shimSourceUrl: "/evil-override.js",
      wsToken: "host_kino_tok_9999",
    },
    hostWin
  );
  const shim1 = await sw.dispatchFetch({
    url: "https://livemd.page/livebook/__bridge__/ws_shim.js",
    method: "GET",
    mode: "no-cors",
    destination: "script",
    referrer: "",
    headers: new Headers(),
  });
  const shim2 = await sw.dispatchFetch({
    url: "https://livemd.page/livebook/__bridge__/ws_shim.js",
    method: "GET",
    mode: "no-cors",
    destination: "script",
    referrer: "",
    headers: new Headers(),
  });
  assert.equal(shim1.status, 200);
  assert.equal(shim2.status, 200);
  assert.equal(await shim1.text(), "// pinned ws_shim");
  assert.equal(await shim2.text(), "// pinned ws_shim");
  assert.equal(fetchedShimCalls.length, 1, "ws_shim.js should be cached in SW memory");
  assert.equal(fetchedShimCalls[0].url, "/bridge/ws_shim.js");
  assert.equal(fetchedShimCalls[0].init, undefined);

  // 2. Kino CORS/CORP tightening + whitespace header trimming
  let hostHttpCalls = 0;
  let nextReply = null;
  hostWin.onPostMessage = (msg, transfer) => {
    if (msg.type === "livebook-http-request") {
      hostHttpCalls++;
      transfer[0].postMessage(nextReply(msg));
    }
  };

  nextReply = () => ({
    status: 200,
    statusText: "OK",
    headers: [
      ["Content-Type", "text/javascript; charset=utf-8"],
      [" Access-Control-Allow-Origin ", "*"],
      [" Access-Control-Allow-Credentials ", "true"],
      [" Set-Cookie ", "evil=1; Domain=livemd.page"],
      [" Refresh ", "0; url=https://evil.example/"],
    ],
    body: new TextEncoder().encode("export const x = 1;").buffer,
  });

  // Third-party Origin header (https://evil.example) MUST get 403 and NEVER contact host
  const evilRes = await sw.dispatchFetch(
    {
      url: "https://livemd.page/livebook/public/sessions/abc12345/main.js",
      method: "GET",
      mode: "cors",
      destination: "script",
      referrer: "",
      headers: new Headers({ Origin: "https://evil.example" }),
    },
    { clientId: "" }
  );
  assert.equal(evilRes.status, 403);
  assert.equal(evilRes.headers.get("Cross-Origin-Resource-Policy"), "same-origin");
  assert.equal(evilRes.headers.get("Access-Control-Allow-Origin"), null);
  assert.equal(hostHttpCalls, 0, "Third-party Origin MUST NOT fall back to getHostClient(false)");

  // Opaque sandboxed Kino iframe Origin "null" gets ACAO "null" + Vary Origin + CORP cross-origin, stripped guest headers
  const opaqueRes = await sw.dispatchFetch(
    {
      url: "https://livemd.page/livebook/public/sessions/abc12345/main.js",
      method: "GET",
      mode: "cors",
      destination: "script",
      referrer: "",
      headers: new Headers({ Origin: "null" }),
    },
    { clientId: "" }
  );
  assert.equal(opaqueRes.status, 200);
  assert.equal(opaqueRes.headers.get("Access-Control-Allow-Origin"), "null");
  assert.equal(opaqueRes.headers.get("Access-Control-Allow-Credentials"), null);
  assert.equal(opaqueRes.headers.get("Set-Cookie"), null);
  assert.equal(opaqueRes.headers.get("Refresh"), null);
  assert.match(opaqueRes.headers.get("Vary") || "", /\bOrigin\b/i);
  assert.equal(opaqueRes.headers.get("Cross-Origin-Resource-Policy"), "cross-origin");

  // Same-origin Origin header (https://livemd.page) gets CORP cross-origin + Vary Origin, NO wildcard ACAO
  const sameOriginRes = await sw.dispatchFetch(
    {
      url: "https://livemd.page/livebook/iframe/v6.html",
      method: "GET",
      mode: "cors",
      destination: "iframe",
      referrer: "",
      headers: new Headers({ Origin: "https://livemd.page" }),
    },
    { clientId: "host-1" }
  );
  assert.equal(sameOriginRes.status, 200);
  assert.equal(sameOriginRes.headers.get("Access-Control-Allow-Origin"), null);
  assert.equal(sameOriginRes.headers.get("Access-Control-Allow-Credentials"), null);
  assert.match(sameOriginRes.headers.get("Vary") || "", /\bOrigin\b/i);
  assert.equal(sameOriginRes.headers.get("Cross-Origin-Resource-Policy"), "cross-origin");

  // 3. Top-level document navigation to /livebook/* MUST NOT inherit hostWsToken, navAuthorized, or hostOwnedFrames
  nextReply = () => ({
    status: 200,
    statusText: "OK",
    headers: [["Content-Type", "text/html; charset=utf-8"]],
    body: new TextEncoder().encode("<!doctype html><head></head><body>ok</body>").buffer,
  });
  const mintTop = await sw.dispatchMessage({ type: "livemd-mint-nav-nonce" }, hostWin);
  const topNonce = mintTop.port1.messages[0]?.nonce;
  const topLivebookRes = await sw.dispatchFetch(
    {
      url: `https://livemd.page/livebook/?__lm_nav=${topNonce}`,
      method: "GET",
      mode: "navigate",
      destination: "document",
      referrer: "https://livemd.page/",
      headers: new Headers(),
    },
    { clientId: "host-1", resultingClientId: "top-livebook-tab" }
  );
  assert.equal(topLivebookRes.status, 200);
  assert.doesNotMatch(await topLivebookRes.text(), /data-ws-token=/);
  assert.equal(vm.runInContext('hostOwnedFrames.has("top-livebook-tab")', sw.ctx), false);
  assert.equal(vm.runInContext(`pendingHostNavNonces.has(${JSON.stringify(topNonce)})`, sw.ctx), false);

  // 4. Relative Location redirect resolves against event.request.url and blocks escaping /livebook/*
  nextReply = () => ({
    status: 302,
    statusText: "Found",
    headers: [["Location", "step2?ok=1"]],
    body: null,
  });
  const relRedirRes = await sw.dispatchFetch(
    {
      url: "https://livemd.page/livebook/sessions/abc12345/step1",
      method: "GET",
      mode: "navigate",
      destination: "iframe",
      referrer: "",
      headers: new Headers(),
    },
    { clientId: "host-1" }
  );
  assert.equal(relRedirRes.status, 302);
  assert.match(relRedirRes.headers.get("Location") || "", /^\/livebook\/sessions\/abc12345\/step2\?ok=1/);

  nextReply = () => ({
    status: 302,
    statusText: "Found",
    headers: [["Location", "../../../index.html"]],
    body: null,
  });
  const relEscapeRes = await sw.dispatchFetch(
    {
      url: "https://livemd.page/livebook/sessions/abc12345/step1",
      method: "GET",
      mode: "navigate",
      destination: "iframe",
      referrer: "",
      headers: new Headers(),
    },
    { clientId: "host-1" }
  );
  assert.equal(relEscapeRes.status, 403);

  // 5. Static shell paths /privacy, /abuse, /.well-known/security.txt blocked in Location redirects
  for (const policyPath of ["/privacy", "/abuse", "/.well-known/security.txt"]) {
    assert.equal(sw.ctx.sanitizeRedirectLocation(policyPath).ok, false, `Expected blocked redirect to ${policyPath}`);
  }

  // 6. 502 HTML fallback contains ZERO inline <script> and ZERO onclick handlers
  nextReply = () => ({ error: "VM restarting" });
  const err502 = await sw.dispatchFetch(
    {
      url: "https://livemd.page/livebook/sessions/abc12345",
      method: "GET",
      mode: "navigate",
      destination: "iframe",
      referrer: "",
      headers: new Headers({ Accept: "text/html" }),
    },
    { clientId: "host-1" }
  );
  assert.equal(err502.status, 502);
  assert.match(err502.headers.get("Content-Security-Policy") || "", /default-src 'none'/);
  const err502Html = await err502.text();
  assert.equal(/<script\b/i.test(err502Html), false, "502 fallback HTML must not contain <script>");
  assert.equal(/\bonclick\s*=/i.test(err502Html), false, "502 fallback HTML must not contain onclick");
  assert.match(err502Html, /href="\/livebook\/sessions\/abc12345"/);
});
