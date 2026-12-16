// ============================================================================
// livemd.page Multi-Tab & P2P WebRTC Shared Service Worker
//
// Routing guarantees (Chrome, Safari/WebKit, Firefox):
//   - Local Single-VM Multi-Tab:
//       ONE elected Host Tab registers via `livebook-bridge-register`.
//       All normal /livebook/* traffic routes zero-hop to that Host Tab.
//   - Remote P2P Guest Tabs (`?join=<room>#key=<secret>`):
//       Each Guest Tab gets a unique `p2pSid` and loads its iframe with
//       `?__p2p=<p2pSid>`. sw.js identifies P2P requests via:
//         1. URL `?__p2p=<sid>` (stripped before forwarding to Livebook!)
//         2. `p2pFrameToTab` (by `event.clientId` / `event.resultingClientId`)
//         3. `Referer` URL `?__p2p=<sid>` (Safari-safe fallback on subresources)
//       sw.js preserves `__p2p=<sid>` across 302 Location redirects and passes
//       `data-p2p-sid="<sid>"` into ws_shim.js so WebSockets NEVER leak to a
//       local VM tab and NEVER fail with "runtime is not running yet" on Safari.
// ============================================================================

const BASE_PATH = "/livebook";
const SHIM_PATH = `${BASE_PATH}/__bridge__/ws_shim.js`;
const P2P_PARAM = "__p2p";

let hostClientId = null;
let bridgeTransport = "websocket"; // "websocket" | "longpoll"
let shimSourceUrl = "/bridge/ws_shim.js";

// Per-session P2P guest routing tables
const p2pSidToTab = new Map(); // p2pSid -> { clientId, transport }
const p2pTabToSid = new Map(); // guestTabClientId -> p2pSid
const p2pFrameToSid = new Map(); // childIframeClientId -> p2pSid
const p2pSessionToSid = new Map(); // Livebook sessionId -> p2pSid (for sandboxed Kino v6.html imports)

self.addEventListener("install", (event) => {
  event.waitUntil(self.skipWaiting());
});

self.addEventListener("activate", (event) => {
  event.waitUntil(self.clients.claim());
});

async function discoverBridgeClients() {
  const all = await self.clients.matchAll({ type: "window", includeUncontrolled: true });
  const appWindows = all.filter((c) => {
    try {
      return !new URL(c.url).pathname.startsWith(BASE_PATH);
    } catch {
      return false;
    }
  });
  await Promise.all(
    appWindows.map(
      (win) =>
        new Promise((resolve) => {
          const mc = new MessageChannel();
          const timer = setTimeout(() => {
            try { mc.port1.close(); } catch {}
            resolve();
          }, 1200);
          mc.port1.onmessage = (ev) => {
            clearTimeout(timer);
            try { mc.port1.close(); } catch {}
            const resp = ev.data;
            if (resp?.role === "host") {
              hostClientId = win.id;
              if (resp.transport) bridgeTransport = resp.transport;
            } else if (resp?.role === "p2p-guest" && resp.p2pSid) {
              const sid = String(resp.p2pSid).trim();
              p2pTabToSid.set(win.id, sid);
              p2pSidToTab.set(sid, { clientId: win.id, transport: resp.transport || "websocket" });
            }
            resolve();
          };
          try {
            win.postMessage({ type: "livebook-bridge-probe" }, [mc.port2]);
          } catch {
            clearTimeout(timer);
            try { mc.port1.close(); } catch {}
            resolve();
          }
        })
    )
  );
}

async function getHostClient(allowDiscover = true) {
  if (hostClientId) {
    const c = await self.clients.get(hostClientId);
    if (c) return c;
    hostClientId = null;
  }
  if (allowDiscover) {
    await discoverBridgeClients();
    if (hostClientId) {
      const c = await self.clients.get(hostClientId);
      if (c) return c;
      hostClientId = null;
    }
  }
  return null;
}

function extractP2pSidFromUrl(rawUrl) {
  if (!rawUrl) return "";
  try {
    const u = new URL(rawUrl, self.location.origin);
    return (u.searchParams.get(P2P_PARAM) || "").trim();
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

function unregisterP2pClient(clientId) {
  const sid = p2pTabToSid.get(clientId);
  if (!sid) return;
  p2pTabToSid.delete(clientId);
  p2pSidToTab.delete(sid);
  for (const [fid, fsid] of p2pFrameToSid.entries()) {
    if (fsid === sid) p2pFrameToSid.delete(fid);
  }
  for (const [sessId, ssid] of p2pSessionToSid.entries()) {
    if (ssid === sid) p2pSessionToSid.delete(sessId);
  }
}

async function resolveP2pBySid(sid, resultingClientId = "", allowDiscover = true) {
  let entry = p2pSidToTab.get(sid);
  if (!entry && allowDiscover) {
    await discoverBridgeClients();
    entry = p2pSidToTab.get(sid);
  }
  if (entry) {
    const client = await self.clients.get(entry.clientId);
    if (client) {
      if (resultingClientId && resultingClientId !== entry.clientId) {
        p2pFrameToSid.set(resultingClientId, sid);
      }
      return { client, transport: entry.transport || "websocket", isP2p: true, p2pSid: sid };
    }
    unregisterP2pClient(entry.clientId);
  }
  // P2P request whose host tab is gone MUST NEVER fall back to a local VM!
  return { client: null, transport: "websocket", isP2p: true, p2pSid: sid };
}

async function resolveBridgeTarget({ explicitSid = "", referrer = "", sourceClientId = "", resultingClientId = "", strippedPath = "" }) {
  // 1. Explicit ?__p2p=<sid> (from iframe URL or ws_shim.js)
  if (explicitSid) {
    return resolveP2pBySid(explicitSid, resultingClientId);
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

  // 3. Safari/WebKit fallback: inspect Referer URL for ?__p2p=<sid>
  if (!sid && referrer) {
    sid = extractP2pSidFromUrl(referrer);
  }

  // 4. Sandboxed Kino iframe (opaque origin, no Referer): match /public/sessions/<sessionId>/...
  if (!sid && strippedPath) {
    const sessId = extractSessionIdFromPath(strippedPath);
    if (sessId && p2pSessionToSid.has(sessId)) {
      sid = p2pSessionToSid.get(sessId);
    }
  }

  if (sid) {
    if (sourceClientId && !p2pTabToSid.has(sourceClientId)) {
      p2pFrameToSid.set(sourceClientId, sid);
    }
    return resolveP2pBySid(sid, resultingClientId);
  }

  // 5. Normal local VM Host Tab
  const host = await getHostClient();
  return { client: host, transport: bridgeTransport, isP2p: false, p2pSid: "" };
}

self.addEventListener("message", (event) => {
  const msg = event.data;
  if (!msg || typeof msg !== "object") return;

  if (msg.type === "livebook-bridge-register") {
    hostClientId = event.source && event.source.id ? event.source.id : hostClientId;
    if (hostClientId) unregisterP2pClient(hostClientId);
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

  if (msg.type === "livebook-p2p-register" || msg.type === "livebook-p2p-ping") {
    const id = event.source && event.source.id;
    const sid = String(msg.p2pSid || "").trim();
    if (id && sid) {
      const prevSid = p2pTabToSid.get(id);
      if (prevSid && prevSid !== sid) p2pSidToTab.delete(prevSid);
      p2pTabToSid.set(id, sid);
      p2pSidToTab.set(sid, { clientId: id, transport: msg.transport || "websocket" });
      if (msg.shimSourceUrl) shimSourceUrl = msg.shimSourceUrl;
    }
    if (event.ports && event.ports[0]) {
      event.ports[0].postMessage({ ok: Boolean(id && sid), clientId: id || null, p2pSid: sid });
    }
    return;
  }

  if (msg.type === "livebook-p2p-unregister") {
    const id = event.source && event.source.id;
    if (id) unregisterP2pClient(id);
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

  // Zero-hop WebSocket tunnel: explicit p2pSid wins first, then clientId tracking, then local VM Host
  if (msg.type === "livebook-ws-open") {
    const wsPort = event.ports && event.ports[0];
    if (!wsPort) return;
    const srcId = event.source && event.source.id ? event.source.id : "";
    const explicitSid = String(msg.p2pSid || "").trim();
    event.waitUntil(
      resolveBridgeTarget({ explicitSid, sourceClientId: srcId }).then(({ client, isP2p }) => {
        if (client) {
          client.postMessage(msg, [wsPort]);
        } else {
          const reason = isP2p ? "P2P host disconnected" : "No active Livebook host tab";
          try {
            wsPort.postMessage({ type: "error", message: reason });
            wsPort.postMessage({ type: "close", code: 1006, reason, wasClean: false });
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

function injectShimIntoHtml(htmlBytes, transport, p2pSid = "") {
  const dec = new TextDecoder();
  const enc = new TextEncoder();
  let html = dec.decode(htmlBytes);
  const sidAttr = p2pSid ? ` data-p2p-sid="${p2pSid.replace(/[^a-zA-Z0-9_-]/g, "")}"` : "";
  const tag = `<script src="${SHIM_PATH}" data-base-path="${BASE_PATH}" data-transport="${transport}"${sidAttr}></script>`;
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

  const explicitSid = (url.searchParams.get(P2P_PARAM) || "").trim();
  const rawStripped = url.pathname.slice(BASE_PATH.length) || "/";
  let { client, transport, isP2p, p2pSid } = await resolveBridgeTarget({
    explicitSid,
    referrer: request.referrer || "",
    sourceClientId: event.clientId || "",
    resultingClientId: event.resultingClientId || "",
    strippedPath: rawStripped,
  });

  // Sandboxed Kino iframes (/livebook/iframe/v6.html and /livebook/public/sessions/*) have opaque
  // origin and omit Referer. Fall back to active P2P guest bridges if no local VM host is running.
  const isSandboxedPublicAsset = rawStripped.startsWith("/iframe/") || rawStripped.startsWith("/public/");
  if (!client && !explicitSid && isSandboxedPublicAsset) {
    await discoverBridgeClients();
    client = await getHostClient(false);
    if (!client) {
      for (const [sid, entry] of p2pSidToTab.entries()) {
        const c = await self.clients.get(entry.clientId);
        if (c) {
          client = c;
          isP2p = true;
          p2pSid = sid;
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
          "Cross-Origin-Embedder-Policy": "require-corp",
          "Cross-Origin-Resource-Policy": "same-origin",
        },
      }
    );
  }

  // Strip our internal __p2p routing param before forwarding the HTTP request to Livebook
  const forwardParams = new URLSearchParams(url.search);
  forwardParams.delete(P2P_PARAM);
  const forwardSearch = forwardParams.toString();
  const strippedPath = (url.pathname.slice(BASE_PATH.length) || "/") + (forwardSearch ? `?${forwardSearch}` : "");

  const reqHeaders = [];
  for (const [k, v] of request.headers.entries()) {
    reqHeaders.push([k, v]);
  }

  let bodyBuf = null;
  if (request.method !== "GET" && request.method !== "HEAD") {
    bodyBuf = await request.arrayBuffer();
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
        mc.port1.close();
        reject(new Error("Livebook bridge timeout (65s)"));
      }, 65000);

      mc.port1.onmessage = (ev) => {
        clearTimeout(timer);
        mc.port1.close();
        resolve(ev.data);
      };

      const bodyCopy = bodyBuf && bodyBuf.byteLength > 0 ? bodyBuf.slice(0) : null;
      const transfer = [mc.port2];
      if (bodyCopy) transfer.push(bodyCopy);

      targetClient.postMessage(
        {
          type: "livebook-http-request",
          method: request.method,
          path: strippedPath,
          headers: reqHeaders,
          body: bodyCopy,
        },
        transfer
      );
    });

  let reply = await sendHttpToClient(client);

  // If a sandboxed Kino asset (/public/sessions/...) hit local VM by default and got 404
  // (e.g. after SW restart when user has BOTH a local VM and a P2P Guest tab open), try P2P Guest tabs!
  if (!isP2p && !explicitSid && rawStripped.startsWith("/public/sessions/") && reply?.status === 404) {
    await discoverBridgeClients();
    for (const [sid, entry] of p2pSidToTab.entries()) {
      const c = await self.clients.get(entry.clientId);
      if (!c) continue;
      const alt = await sendHttpToClient(c).catch(() => null);
      if (alt && !alt.error && alt.status !== 404) {
        reply = alt;
        isP2p = true;
        p2pSid = sid;
        const sessId = extractSessionIdFromPath(strippedPath);
        if (sessId) p2pSessionToSid.set(sessId, sid);
        break;
      }
    }
  }

  if (reply.error) {
    const accept = (request.headers.get("accept") || "").toLowerCase();
    const wantsHtml = request.mode === "navigate" || accept.includes("text/html");
    if (!wantsHtml) {
      return new Response(`Livebook guest error: ${reply.error}`, {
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
        const appTabs = allWins.filter((w) => {
          try { return !new URL(w.url).pathname.startsWith(BASE_PATH); } catch { return false; }
        });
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
        .replace(/"/g, "&quot;");

    const title = isP2p
      ? "Could not reach the shared Livebook session"
      : isOtherTabHost
        ? "Livebook is not responding in the Host tab"
        : "Livebook is not responding";

    const bodyText = isP2p
      ? "The host browser's Livebook server did not respond. Ask the host to check their tab, or retry in a moment."
      : isOtherTabHost
        ? "Another open livemd.page tab (in another window or tab group) is currently running the shared VM, and its Livebook server did not respond. Close that other tab or take over here to start a fresh VM."
        : "The local Livebook server inside the browser VM could not be reached. It may still be starting or restarting. If you have another livemd.page tab open in another window or tab group, closing the older tab can also help.";

    const takeoverBtn = !isP2p && isOtherTabHost
      ? `<button type="button" id="btn-takeover" style="padding:8px 14px;border-radius:8px;border:none;background:#4f46e5;color:#fff;font-size:13px;font-weight:500;cursor:pointer;">Take Over VM Here</button>`
      : "";

    const html =
      `<!doctype html><meta charset="utf-8"><title>${esc(title)}</title>` +
      `<body style="margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;font-family:-apple-system,BlinkMacSystemFont,Segoe UI,system-ui,sans-serif;background:#f8fafc;color:#0f172a;padding:24px;">` +
      `<div style="max-width:460px;width:100%;background:#ffffff;border:1px solid #e2e8f0;border-radius:12px;padding:24px;box-shadow:0 4px 16px rgba(15,23,42,0.06);">` +
      `<h2 style="margin:0 0 10px;font-size:17px;font-weight:600;">${esc(title)}</h2>` +
      `<p style="margin:0 0 18px;font-size:13.5px;line-height:1.55;color:#475569;">${esc(bodyText)}</p>` +
      `<div style="display:flex;gap:8px;flex-wrap:wrap;margin-bottom:14px;">` +
      takeoverBtn +
      `<button type="button" onclick="location.reload()" style="padding:8px 14px;border-radius:8px;border:1px solid #cbd5e1;background:#fff;color:#0f172a;font-size:13px;font-weight:500;cursor:pointer;">Retry</button>` +
      `</div>` +
      `<details style="font-size:12px;color:#64748b;"><summary style="cursor:pointer;">Technical details</summary>` +
      `<pre style="margin:8px 0 0;padding:10px;border-radius:8px;background:#f1f5f9;color:#334155;overflow:auto;white-space:pre-wrap;word-break:break-word;font-family:ui-monospace,SFMono-Regular,Menlo,monospace;">${esc(reply.error)}</pre>` +
      `</details></div>` +
      `<script>var b=document.getElementById("btn-takeover");if(b){b.onclick=function(){b.disabled=true;b.textContent="Requesting...";window.parent.postMessage({type:"livemd-takeover-request"},location.origin);};}</script>` +
      `</body>`;

    return new Response(html, {
      status: 502,
      headers: {
        "Content-Type": "text/html; charset=utf-8",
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
    if (lk === "location" && v.startsWith("/")) {
      let loc = !v.startsWith(BASE_PATH + "/") && v !== BASE_PATH ? BASE_PATH + v : v;
      if (isP2p && p2pSid) {
        const redirSess = extractSessionIdFromPath(loc.slice(BASE_PATH.length) || "/");
        if (redirSess) p2pSessionToSid.set(redirSess, p2pSid);
        loc = appendP2pParam(loc, p2pSid);
      }
      outHeaders.append(k, loc);
      continue;
    }
    outHeaders.append(k, v);
  }

  outHeaders.set("Cross-Origin-Embedder-Policy", "require-corp");
  if (isSandboxedPublicAsset) {
    // Sandboxed Kino iframes run with opaque cross-origin ("null") and import /public/sessions/* modules
    outHeaders.set("Cross-Origin-Resource-Policy", "cross-origin");
    if (!outHeaders.has("Access-Control-Allow-Origin")) {
      outHeaders.set("Access-Control-Allow-Origin", "*");
    }
  } else {
    outHeaders.set("Cross-Origin-Resource-Policy", "same-origin");
  }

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
    bodyBytes = injectShimIntoHtml(bodyBytes, transport, isP2p ? p2pSid : "");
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
