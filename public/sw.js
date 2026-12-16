// ============================================================================
// livemd.page Multi-Tab & P2P WebRTC Shared Service Worker
//
// Routing:
//   - Local Single-VM Multi-Tab:
//       ONE elected Host Tab registers via `livebook-bridge-register`.
//       All local tabs route /livebook/* HTTP, livebook-ws-open, and livemd-rpc
//       zero-hop to that Host Tab.
//   - Remote P2P Guest Tabs (`?join=<room>#key=<secret>`):
//       Each Guest Tab registers via `livebook-p2p-register`. Its child
//       Livebook iframe (and nested Kino iframes) are tracked via
//       `p2pFrameToTab` so a user can join remote P2P Livebooks in one tab
//       WITHOUT disturbing their own local VM running in other tabs!
// ============================================================================

const BASE_PATH = "/livebook";
const SHIM_PATH = `${BASE_PATH}/__bridge__/ws_shim.js`;

let hostClientId = null;
let bridgeTransport = "websocket"; // "websocket" | "longpoll"
let shimSourceUrl = "/bridge/ws_shim.js";

// Per-tab P2P guest routing: allows local VM tabs and P2P guest tabs to coexist
const p2pHostTabs = new Map(); // guestTabClientId -> { transport }
const p2pFrameToTab = new Map(); // childIframeClientId -> guestTabClientId

self.addEventListener("install", (event) => {
  event.waitUntil(self.skipWaiting());
});

self.addEventListener("activate", (event) => {
  event.waitUntil(self.clients.claim());
});

async function getHostClient() {
  if (hostClientId) {
    const c = await self.clients.get(hostClientId);
    if (c) return c;
    hostClientId = null;
  }
  return null;
}

async function resolveBridgeClient(sourceClientId, resultingClientId = "") {
  let p2pTabId = null;
  if (sourceClientId) {
    if (p2pHostTabs.has(sourceClientId)) {
      p2pTabId = sourceClientId;
    } else if (p2pFrameToTab.has(sourceClientId)) {
      p2pTabId = p2pFrameToTab.get(sourceClientId);
    }
  }
  if (!p2pTabId && resultingClientId && p2pFrameToTab.has(resultingClientId)) {
    p2pTabId = p2pFrameToTab.get(resultingClientId);
  }

  if (p2pTabId) {
    const c = await self.clients.get(p2pTabId);
    if (c) {
      if (resultingClientId && resultingClientId !== p2pTabId) {
        p2pFrameToTab.set(resultingClientId, p2pTabId);
      }
      const meta = p2pHostTabs.get(p2pTabId);
      return { client: c, transport: meta?.transport || "websocket", isP2p: true };
    }
    p2pHostTabs.delete(p2pTabId);
    for (const [fid, tid] of p2pFrameToTab.entries()) {
      if (tid === p2pTabId) p2pFrameToTab.delete(fid);
    }
  }

  const host = await getHostClient();
  return { client: host, transport: bridgeTransport, isP2p: false };
}

self.addEventListener("message", (event) => {
  const msg = event.data;
  if (!msg || typeof msg !== "object") return;

  if (msg.type === "livebook-bridge-register") {
    hostClientId = event.source && event.source.id ? event.source.id : hostClientId;
    if (msg.transport) bridgeTransport = msg.transport;
    if (msg.shimSourceUrl) shimSourceUrl = msg.shimSourceUrl;
    if (event.ports && event.ports[0]) {
      event.ports[0].postMessage({ ok: true, clientId: hostClientId, transport: bridgeTransport });
    }
    return;
  }

  if (msg.type === "livebook-bridge-unregister") {
    if (event.source && event.source.id === hostClientId) {
      hostClientId = null;
    }
    return;
  }

  if (msg.type === "livebook-p2p-register") {
    const id = event.source && event.source.id;
    if (id) {
      p2pHostTabs.set(id, { transport: msg.transport || "websocket" });
      if (msg.shimSourceUrl) shimSourceUrl = msg.shimSourceUrl;
    }
    if (event.ports && event.ports[0]) {
      event.ports[0].postMessage({ ok: Boolean(id), clientId: id || null });
    }
    return;
  }

  if (msg.type === "livebook-p2p-unregister") {
    const id = event.source && event.source.id;
    if (id) {
      p2pHostTabs.delete(id);
      for (const [fid, tid] of p2pFrameToTab.entries()) {
        if (tid === id) p2pFrameToTab.delete(fid);
      }
    }
    return;
  }

  if (msg.type === "livebook-bridge-query") {
    const replyPort = event.ports && event.ports[0];
    if (!replyPort) return;
    event.waitUntil(
      getHostClient().then((client) => {
        replyPort.postMessage({
          hasHost: Boolean(client),
          hostClientId: client ? client.id : null,
          transport: bridgeTransport,
        });
        replyPort.close();
      })
    );
    return;
  }

  // Zero-hop WebSocket tunnel: route to P2P guest tab if caller is a P2P iframe, else local VM Host Tab
  if (msg.type === "livebook-ws-open") {
    const wsPort = event.ports && event.ports[0];
    if (!wsPort) return;
    const srcId = event.source && event.source.id ? event.source.id : "";
    event.waitUntil(
      resolveBridgeClient(srcId).then(({ client }) => {
        if (client) {
          client.postMessage(msg, [wsPort]);
        } else {
          try {
            wsPort.postMessage({ type: "error", message: "No active Livebook host tab" });
            wsPort.postMessage({ type: "close", code: 1006, reason: "No host", wasClean: false });
            wsPort.close();
          } catch {}
        }
      })
    );
    return;
  }

  // Zero-hop cross-tab control RPC (local VM Host Tab ONLY, never P2P guest tabs)
  if (msg.type === "livemd-rpc") {
    const rpcPort = event.ports && event.ports[0];
    if (!rpcPort) return;
    event.waitUntil(
      getHostClient().then((client) => {
        if (client) {
          const transfer = [rpcPort];
          if (msg.payload && msg.payload.buffer instanceof ArrayBuffer) {
            transfer.push(msg.payload.buffer);
          } else if (msg.payload instanceof ArrayBuffer) {
            transfer.push(msg.payload);
          }
          client.postMessage(msg, transfer);
        } else {
          try {
            rpcPort.postMessage({ ok: false, error: "No active VM host tab" });
            rpcPort.close();
          } catch {}
        }
      })
    );
  }
});

async function maybeGunzip(bytes, contentEncoding) {
  if (!contentEncoding || !contentEncoding.toLowerCase().includes("gzip") || bytes.byteLength < 2) {
    return { bytes, gunzipped: false };
  }
  const ds = new DecompressionStream("gzip");
  const stream = new Blob([bytes]).stream().pipeThrough(ds);
  const out = new Uint8Array(await new Response(stream).arrayBuffer());
  return { bytes: out, gunzipped: true };
}

function injectShimIntoHtml(htmlBytes, transport) {
  const dec = new TextDecoder();
  const enc = new TextEncoder();
  let html = dec.decode(htmlBytes);
  const tag = `<script src="${SHIM_PATH}" data-base-path="${BASE_PATH}" data-transport="${transport}"></script>`;
  if (/<head[^>]*>/i.test(html)) {
    html = html.replace(/<head[^>]*>/i, (m) => `${m}\n    ${tag}`);
  } else {
    html = `${tag}\n${html}`;
  }
  return enc.encode(html);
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

  if (url.pathname === SHIM_PATH) {
    const r = await fetch(shimSourceUrl, { cache: "no-store" });
    const body = await r.arrayBuffer();
    return new Response(body, {
      status: r.status,
      headers: {
        "Content-Type": "application/javascript; charset=utf-8",
        "Cache-Control": "no-store",
        "Cross-Origin-Embedder-Policy": "require-corp",
        "Cross-Origin-Resource-Policy": "same-origin",
      },
    });
  }

  const { client, transport } = await resolveBridgeClient(event.clientId || "", event.resultingClientId || "");
  if (!client) {
    return new Response(
      `<!doctype html><meta charset="utf-8"><title>livemd.page</title><body style="font-family:system-ui,sans-serif;padding:40px;text-align:center;"><h2>Livebook runtime is not running yet</h2><p>Open <a href="/">livemd.page</a> first to start the shared browser Linux VM.</p></body>`,
      {
        status: 503,
        headers: {
          "Content-Type": "text/html; charset=utf-8",
          "Cross-Origin-Embedder-Policy": "require-corp",
          "Cross-Origin-Resource-Policy": "same-origin",
        },
      }
    );
  }

  const strippedPath = url.pathname.slice(BASE_PATH.length) || "/";
  const reqHeaders = [];
  for (const [k, v] of request.headers.entries()) {
    reqHeaders.push([k, v]);
  }

  let bodyBuf = null;
  if (request.method !== "GET" && request.method !== "HEAD") {
    bodyBuf = await request.arrayBuffer();
  }

  const reply = await new Promise((resolve, reject) => {
    const mc = new MessageChannel();
    const timer = setTimeout(() => {
      mc.port1.close();
      reject(new Error("Livebook bridge timeout (65s)"));
    }, 65000);

    mc.port1.onmessage = (ev) => {
      clearTimeout(timer);
      mc.port1.close();
      resolve(ev.data);
    };

    const transfer = [mc.port2];
    if (bodyBuf && bodyBuf.byteLength > 0) transfer.push(bodyBuf);

    client.postMessage(
      {
        type: "livebook-http-request",
        method: request.method,
        path: strippedPath + url.search,
        headers: reqHeaders,
        body: bodyBuf,
      },
      transfer
    );
  });

  if (reply.error) {
    return new Response(`Livebook guest error: ${reply.error}`, {
      status: 502,
      headers: {
        "Content-Type": "text/plain; charset=utf-8",
        "Cross-Origin-Embedder-Policy": "require-corp",
        "Cross-Origin-Resource-Policy": "same-origin",
      },
    });
  }

  const outHeaders = new Headers();
  let contentType = "";
  let contentEncoding = "";
  for (const [k, v] of reply.headers || []) {
    const lk = k.toLowerCase();
    if (
      lk === "set-cookie" ||
      lk === "transfer-encoding" ||
      lk === "connection" ||
      lk === "keep-alive" ||
      lk === "x-frame-options"
    ) {
      continue;
    }
    if (lk === "content-type") contentType = v;
    if (lk === "content-encoding") contentEncoding = v;
    if (lk === "location" && v.startsWith("/") && !v.startsWith(BASE_PATH + "/") && v !== BASE_PATH) {
      outHeaders.append(k, BASE_PATH + v);
      continue;
    }
    outHeaders.append(k, v);
  }

  outHeaders.set("Cross-Origin-Embedder-Policy", "require-corp");
  outHeaders.set("Cross-Origin-Resource-Policy", "same-origin");

  let bodyBytes = reply.body ? new Uint8Array(reply.body) : new Uint8Array(0);
  const status = reply.status || 200;

  if (bodyBytes.byteLength >= 2 && contentEncoding.toLowerCase().includes("gzip")) {
    const { bytes: plainBytes, gunzipped } = await maybeGunzip(bodyBytes, contentEncoding);
    if (gunzipped) {
      bodyBytes = plainBytes;
      outHeaders.delete("Content-Encoding");
      outHeaders.set("Content-Length", String(bodyBytes.byteLength));
    }
  }

  const isKinoIframe = strippedPath.startsWith("/iframe/");
  if (
    !isKinoIframe &&
    status >= 200 &&
    status < 300 &&
    contentType.toLowerCase().includes("text/html")
  ) {
    bodyBytes = injectShimIntoHtml(bodyBytes, transport);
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
  if (url.pathname !== BASE_PATH && !url.pathname.startsWith(BASE_PATH + "/")) return;

  event.respondWith(
    handleLivebookFetch(event, event.request, url).catch((err) => {
      return new Response(`Livebook SW proxy error: ${err?.message || err}`, {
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
