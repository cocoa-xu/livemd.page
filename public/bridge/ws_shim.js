// ============================================================================
// livemd.page Multi-Tab Livebook WebSocket / LongPoll Shim
// Injected by sw.js right after <head> in Livebook HTML pages.
// Transfers a MessagePort through navigator.serviceWorker.controller straight
// to the single elected VM Host Tab (works across iframes and multi-tab).
// ============================================================================
(() => {
  const scriptEl = document.currentScript;
  const BASE_PATH =
    (scriptEl && scriptEl.dataset && scriptEl.dataset.basePath) || "/livebook";
  const TRANSPORT =
    (scriptEl && scriptEl.dataset && scriptEl.dataset.transport) || "websocket";
  const P2P_SID =
    (scriptEl && scriptEl.dataset && scriptEl.dataset.p2pSid) || "";
  const WS_TOKEN =
    scriptEl && scriptEl.dataset && typeof scriptEl.dataset.wsToken === "string"
      ? scriptEl.dataset.wsToken.trim()
      : "";

  // Strip sensitive/routing attributes immediately BEFORE the re-entry guard
  // so duplicate or re-inserted script tags never leave tokens readable in the DOM.
  try {
    scriptEl?.removeAttribute?.("data-base-path");
    scriptEl?.removeAttribute?.("data-transport");
    scriptEl?.removeAttribute?.("data-p2p-sid");
    scriptEl?.removeAttribute?.("data-ws-token");
  } catch {}

  if (window.__LIVEMD_WS_SHIM__) return;
  window.__LIVEMD_WS_SHIM__ = true;

  // Strip one-shot internal host nav nonce from the iframe URL immediately
  try {
    const locUrl = new URL(window.location.href);
    if (locUrl.searchParams.has("__lm_nav")) {
      locUrl.searchParams.delete("__lm_nav");
      const clean = locUrl.pathname + (locUrl.searchParams.toString() ? `?${locUrl.searchParams.toString()}` : "") + locUrl.hash;
      window.history.replaceState(window.history.state, "", clean);
    }
  } catch {}

  // Guard against Mac trackpad two-finger horizontal swipe-back navigation
  // when scrolling wide tables (e.g. Kino.DataTable) inside the Livebook iframe.
  function installOverscrollGuard() {
    try {
      if (typeof document === "undefined") return;
      if (document.getElementById("livemd-overscroll-guard")) return;
      const target = document.head || document.documentElement;
      if (!target) return;
      const style = document.createElement("style");
      style.id = "livemd-overscroll-guard";
      style.textContent = "html, body { overscroll-behavior-x: none !important; }";
      target.appendChild(style);
    } catch {}
  }

  installOverscrollGuard();
  if (typeof document !== "undefined" && document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", installOverscrollGuard, { once: true });
  }

  // Preserve __p2p routing parameter across LiveView history pushState/replaceState
  // and in-iframe fetch requests so Safari/WebKit never loses P2P session routing.
  if (P2P_SID) {
    const withP2p = (rawUrl) => {
      if (!rawUrl) return rawUrl;
      try {
        const u = new URL(String(rawUrl), window.location.href);
        if (u.origin !== window.location.origin) return rawUrl;
        if (!u.pathname.startsWith(BASE_PATH + "/") && u.pathname !== BASE_PATH) return rawUrl;
        if (!u.searchParams.has("__p2p")) u.searchParams.set("__p2p", P2P_SID);
        return u.pathname + u.search + u.hash;
      } catch {
        return rawUrl;
      }
    };

    const origPush = history.pushState.bind(history);
    const origReplace = history.replaceState.bind(history);
    history.pushState = (state, unused, url) =>
      origPush(state, unused, url != null ? withP2p(url) : url);
    history.replaceState = (state, unused, url) =>
      origReplace(state, unused, url != null ? withP2p(url) : url);

    const origFetch = window.fetch.bind(window);
    window.fetch = (input, init) => {
      if (typeof input === "string") return origFetch(withP2p(input), init);
      if (input instanceof URL) return origFetch(withP2p(input.href), init);
      if (input instanceof Request) {
        const nextUrl = withP2p(input.url);
        if (nextUrl !== input.url) return origFetch(new Request(nextUrl, input), init);
      }
      return origFetch(input, init);
    };
  }

  if (TRANSPORT === "longpoll") {
    try {
      Object.defineProperty(window, "WebSocket", {
        value: undefined,
        configurable: true,
        writable: true,
      });
    } catch {
      window.WebSocket = undefined;
    }
    return;
  }

  const NativeWebSocket = window.WebSocket;
  const activeSockets = new Set();
  const CONNECTING = 0;
  const OPEN = 1;
  const CLOSING = 2;
  const CLOSED = 3;
  const WS_4403_RELOAD_KEY = "livemd_ws_4403_reload_at";
  const WS_4403_RELOAD_WINDOW_MS = 15000;
  let ws4403ReloadScheduled = false;

  function tryReloadOnStaleWsToken() {
    if (ws4403ReloadScheduled) return;
    const now = Date.now();
    let storage = null;
    try {
      storage = typeof sessionStorage !== "undefined" ? sessionStorage : window.sessionStorage;
    } catch {}
    if (!storage) return;
    try {
      const prev = Number(storage.getItem(WS_4403_RELOAD_KEY) || "0");
      if (Number.isFinite(prev) && prev > 0 && now - prev < WS_4403_RELOAD_WINDOW_MS) {
        return;
      }
      storage.setItem(WS_4403_RELOAD_KEY, String(now));
    } catch {
      return;
    }
    ws4403ReloadScheduled = true;
    try {
      if (
        !P2P_SID &&
        window.parent &&
        window.parent !== window &&
        typeof window.parent.postMessage === "function"
      ) {
        const curPath =
          (window.location?.pathname || "/livebook/") +
          (window.location?.search || "") +
          (window.location?.hash || "");
        window.parent.postMessage(
          { type: "livemd-iframe-reauth", path: curPath },
          window.location.origin
        );
        if (typeof setTimeout === "function") {
          setTimeout(() => {
            try {
              if (typeof window.location?.reload === "function") {
                window.location.reload();
              }
            } catch {}
          }, 300);
          return;
        }
      }
      if (typeof window.location?.reload === "function") {
        window.location.reload();
      }
    } catch {}
  }

  function resolveWsPath(urlInput) {
    try {
      const u = new URL(String(urlInput), window.location.href);
      if (u.host !== window.location.host) return null;
      const prefix = BASE_PATH.replace(/\/+$/, "");
      if (prefix && !u.pathname.startsWith(prefix + "/") && u.pathname !== prefix) {
        return null;
      }
      const stripped = prefix ? u.pathname.slice(prefix.length) || "/" : u.pathname;
      return stripped + u.search;
    } catch {
      return null;
    }
  }

  class SharedVmWebSocket extends EventTarget {
    static CONNECTING = CONNECTING;
    static OPEN = OPEN;
    static CLOSING = CLOSING;
    static CLOSED = CLOSED;

    CONNECTING = CONNECTING;
    OPEN = OPEN;
    CLOSING = CLOSING;
    CLOSED = CLOSED;

    constructor(url, protocols) {
      const guestPath = resolveWsPath(url);
      if (guestPath === null) {
        return new NativeWebSocket(url, protocols);
      }

      super();
      this.url = new URL(String(url), window.location.href).href;
      this.readyState = CONNECTING;
      this.bufferedAmount = 0;
      this.extensions = "";
      this.protocol = "";
      this.binaryType = "blob";

      this.onopen = null;
      this.onmessage = null;
      this.onerror = null;
      this.onclose = null;

      const protoList = Array.isArray(protocols)
        ? protocols
        : typeof protocols === "string"
          ? [protocols]
          : [];

      const mc = new MessageChannel();
      this._port = mc.port1;
      this._port.onmessage = (ev) => this._handleBridgeMessage(ev.data);
      this._port.start();
      activeSockets.add(this);

      const openMsg = {
        type: "livebook-ws-open",
        path: guestPath,
        protocols: protoList,
        origin: window.location.origin,
        ...(P2P_SID ? { p2pSid: P2P_SID } : {}),
        ...(WS_TOKEN ? { wsToken: WS_TOKEN } : {}),
      };

      // Route via parent window directly for P2P iframes (zero-hop even if SW sleeps in Safari),
      // or via Service Worker for local multi-tab Host/Peer windows.
      if (P2P_SID && window.parent !== window) {
        window.parent.postMessage(openMsg, window.location.origin, [mc.port2]);
      } else if (navigator.serviceWorker && navigator.serviceWorker.controller) {
        navigator.serviceWorker.controller.postMessage(openMsg, [mc.port2]);
      } else {
        const hostWin = window.parent !== window ? window.parent : window.opener || window;
        hostWin.postMessage(openMsg, window.location.origin, [mc.port2]);
      }
    }

    _emit(type, ev) {
      const handler = this["on" + type];
      if (typeof handler === "function") {
        try {
          handler.call(this, ev);
        } catch (err) {
          console.error(`[livemd-ws] on${type} error`, err);
        }
      }
      this.dispatchEvent(ev);
    }

    _handleBridgeMessage(msg) {
      if (!msg || typeof msg !== "object") return;
      if (msg.type === "open") {
        if (this.readyState !== CONNECTING) return;
        this.protocol = msg.protocol || "";
        this.readyState = OPEN;
        this._emit("open", new Event("open"));
      } else if (msg.type === "message") {
        if (this.readyState !== OPEN && this.readyState !== CLOSING) return;
        let payload = msg.data;
        if (msg.binary) {
          const buf =
            payload instanceof ArrayBuffer
              ? payload
              : payload.buffer.slice(payload.byteOffset, payload.byteOffset + payload.byteLength);
          payload = this.binaryType === "arraybuffer" ? buf : new Blob([buf]);
        }
        this._emit("message", new MessageEvent("message", { data: payload, origin: window.location.origin }));
      } else if (msg.type === "error") {
        this._emit("error", new Event("error"));
      } else if (msg.type === "close") {
        if (this.readyState === CLOSED) return;
        this.readyState = CLOSED;
        activeSockets.delete(this);
        try {
          this._port.close();
        } catch {}
        const closeCode = msg.code ?? 1000;
        this._emit(
          "close",
          new CloseEvent("close", {
            code: closeCode,
            reason: msg.reason ?? "",
            wasClean: Boolean(msg.wasClean),
          })
        );
        if (closeCode === 4403) {
          tryReloadOnStaleWsToken();
        }
      }
    }

    send(data) {
      if (this.readyState === CONNECTING) {
        throw new DOMException("WebSocket is still in CONNECTING state.", "InvalidStateError");
      }
      if (this.readyState !== OPEN) return;

      if (typeof data === "string") {
        this._port.postMessage({ type: "send", binary: false, data });
      } else if (data instanceof ArrayBuffer) {
        const copy = data.slice(0);
        this._port.postMessage({ type: "send", binary: true, data: copy }, [copy]);
      } else if (ArrayBuffer.isView(data)) {
        const copy = data.buffer.slice(data.byteOffset, data.byteOffset + data.byteLength);
        this._port.postMessage({ type: "send", binary: true, data: copy }, [copy]);
      } else if (data instanceof Blob) {
        data.arrayBuffer().then((buf) => {
          if (this.readyState === OPEN) {
            this._port.postMessage({ type: "send", binary: true, data: buf }, [buf]);
          }
        });
      } else {
        this._port.postMessage({ type: "send", binary: false, data: String(data) });
      }
    }

    close(code = 1000, reason = "") {
      if (this.readyState === CLOSING || this.readyState === CLOSED) return;
      this.readyState = CLOSING;
      activeSockets.delete(this);
      try {
        this._port.postMessage({ type: "close", code, reason });
      } catch {}
    }
  }

  window.addEventListener("pagehide", () => {
    for (const ws of Array.from(activeSockets)) {
      try {
        ws.close(1001, "pagehide");
      } catch {}
    }
    activeSockets.clear();
  });

  window.WebSocket = SharedVmWebSocket;
})();
