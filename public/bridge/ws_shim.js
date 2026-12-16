// ============================================================================
// livemd.page Multi-Tab Livebook WebSocket / LongPoll Shim
// Injected by sw.js right after <head> in Livebook HTML pages.
// Transfers a MessagePort through navigator.serviceWorker.controller straight
// to the single elected VM Host Tab (works across iframes AND multi-tab!).
// ============================================================================
(() => {
  if (window.__LIVEMD_WS_SHIM__) return;
  window.__LIVEMD_WS_SHIM__ = true;

  const scriptEl = document.currentScript;
  const BASE_PATH = (scriptEl && scriptEl.dataset.basePath) || "/livebook";
  const TRANSPORT = (scriptEl && scriptEl.dataset.transport) || "websocket";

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
  const CONNECTING = 0;
  const OPEN = 1;
  const CLOSING = 2;
  const CLOSED = 3;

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

      const openMsg = {
        type: "livebook-ws-open",
        path: guestPath,
        protocols: protoList,
        origin: window.location.origin,
      };

      // Route via Service Worker so ANY tab (Host, Shared Peer, or middle-clicked tab)
      // establishes a direct zero-hop MessageChannel pipe to the single VM Host Tab.
      if (navigator.serviceWorker && navigator.serviceWorker.controller) {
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
          console.error(`[livemd-ws] on${type} error:`, err);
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
        try {
          this._port.close();
        } catch {}
        this._emit(
          "close",
          new CloseEvent("close", {
            code: msg.code ?? 1000,
            reason: msg.reason ?? "",
            wasClean: Boolean(msg.wasClean),
          })
        );
      }
    }

    send(data) {
      if (this.readyState === CONNECTING) {
        throw new DOMException("Failed to execute 'send' on 'WebSocket': Still in CONNECTING state.", "InvalidStateError");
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
      try {
        this._port.postMessage({ type: "close", code, reason });
      } catch {}
    }
  }

  window.WebSocket = SharedVmWebSocket;
})();
