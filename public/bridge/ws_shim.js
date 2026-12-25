// ============================================================================
// livemd.page Multi-Tab Livebook WebSocket / LongPoll Shim
// Injected by sw.js right after <head> in Livebook HTML pages.
// Transfers a MessagePort through navigator.serviceWorker.controller straight
// to the single elected VM Host Tab (works across iframes and multi-tab).
// Enforces host-only cookies and blocks guest HTML forms targeting shell paths
// outside /livebook/* using captured native primordials in strict mode.
// ============================================================================
(() => {
  "use strict";

  // Capture native primordials before any guest code can run
  const _fnCall = Function.prototype.call;
  const _fnBind = Function.prototype.bind;
  const _uncurry = _fnBind.bind(_fnCall);
  const _call = _uncurry(_fnCall);
  const _apply = _uncurry(Function.prototype.apply);
  const _String = String;
  const _Object = Object;
  const _URL = URL;
  const _RegExp = RegExp;
  const _strIndexOf = _uncurry(String.prototype.indexOf);
  const _strSlice = _uncurry(String.prototype.slice);
  const _strTrim = _uncurry(String.prototype.trim);
  const _strToLowerCase = _uncurry(String.prototype.toLowerCase);
  const _strToUpperCase = _uncurry(String.prototype.toUpperCase);
  const _strSplit = _uncurry(String.prototype.split);
  const _strStartsWith = _uncurry(String.prototype.startsWith);
  const _arrJoin = _uncurry(Array.prototype.join);
  const _reExec = _uncurry(RegExp.prototype.exec);
  const _decodeURIComponent = decodeURIComponent;
  const _objCreate = _Object.create;
  const _objKeys = _Object.keys;
  const _objDefineProperty = _Object.defineProperty;
  const _objGetOwnPropertyDescriptor = _Object.getOwnPropertyDescriptor;
  const _objHasOwn = _uncurry(_Object.prototype.hasOwnProperty);

  const _urlProto = _URL && _URL.prototype ? _URL.prototype : null;
  const _urlProtocolGet = _urlProto
    ? _objGetOwnPropertyDescriptor(_urlProto, "protocol")?.get || null
    : null;
  const _urlOriginGet = _urlProto
    ? _objGetOwnPropertyDescriptor(_urlProto, "origin")?.get || null
    : null;
  const _urlHostGet = _urlProto
    ? _objGetOwnPropertyDescriptor(_urlProto, "host")?.get || null
    : null;
  const _urlPathnameGet = _urlProto
    ? _objGetOwnPropertyDescriptor(_urlProto, "pathname")?.get || null
    : null;
  const _urlUsernameGet = _urlProto
    ? _objGetOwnPropertyDescriptor(_urlProto, "username")?.get || null
    : null;
  const _urlPasswordGet = _urlProto
    ? _objGetOwnPropertyDescriptor(_urlProto, "password")?.get || null
    : null;
  const _urlSearchGet = _urlProto
    ? _objGetOwnPropertyDescriptor(_urlProto, "search")?.get || null
    : null;
  const _urlHashGet = _urlProto
    ? _objGetOwnPropertyDescriptor(_urlProto, "hash")?.get || null
    : null;
  const _urlHrefGet = _urlProto
    ? _objGetOwnPropertyDescriptor(_urlProto, "href")?.get || null
    : null;

  const getUrlProp = (u, getter, prop) =>
    getter ? _call(getter, u) : u[prop];

  const scriptEl = document.currentScript;
  const BASE_PATH =
    (scriptEl && scriptEl.dataset && scriptEl.dataset.basePath) || "/livebook";
  const TRANSPORT =
    (scriptEl && scriptEl.dataset && scriptEl.dataset.transport) || "websocket";
  const P2P_SID =
    (scriptEl && scriptEl.dataset && scriptEl.dataset.p2pSid) || "";
  const WS_TOKEN =
    scriptEl && scriptEl.dataset && typeof scriptEl.dataset.wsToken === "string"
      ? _strTrim(scriptEl.dataset.wsToken)
      : "";

  // Strip sensitive and routing attributes immediately BEFORE the re-entry guard
  // so duplicate or re-inserted script tags never leave tokens readable in the DOM.
  try {
    scriptEl?.removeAttribute?.("data-base-path");
    scriptEl?.removeAttribute?.("data-transport");
    scriptEl?.removeAttribute?.("data-p2p-sid");
    scriptEl?.removeAttribute?.("data-ws-token");
  } catch {}

  if (window.__LIVEMD_WS_SHIM__) return;
  window.__LIVEMD_WS_SHIM__ = true;

  const INITIAL_ORIGIN = (() => {
    try {
      return _String(window.location?.origin || "");
    } catch {
      return "";
    }
  })();

  const NORM_BASE_PATH = (() => {
    let raw = _strTrim(_String(BASE_PATH || "/livebook"));
    if (!raw || raw[0] !== "/") raw = "/" + raw;
    let end = raw.length;
    while (end > 1 && raw[end - 1] === "/") end--;
    return _strToLowerCase(_strSlice(raw, 0, end));
  })();

  // Strip one-shot internal host nav nonce from the iframe URL immediately
  try {
    const locUrl = new _URL(window.location.href);
    if (locUrl.searchParams.has("__lm_nav")) {
      locUrl.searchParams.delete("__lm_nav");
      const searchStr = locUrl.searchParams.toString();
      const clean =
        getUrlProp(locUrl, _urlPathnameGet, "pathname") +
        (searchStr ? `?${searchStr}` : "") +
        getUrlProp(locUrl, _urlHashGet, "hash");
      window.history.replaceState(window.history.state, "", clean);
    }
  } catch {}

  // Enforce host-only cookies by stripping Domain attributes from document.cookie and CookieStore
  function stripCookieDomainAttribute(rawCookie) {
    if (typeof rawCookie !== "string") return "";
    const firstSemi = _strIndexOf(rawCookie, ";");
    if (firstSemi === -1) return rawCookie;
    let out = _strSlice(rawCookie, 0, firstSemi);
    let pos = firstSemi + 1;
    const len = rawCookie.length;
    while (pos <= len) {
      let nextSemi = _strIndexOf(rawCookie, ";", pos);
      if (nextSemi === -1) nextSemi = len;
      const trimmed = _strTrim(_strSlice(rawCookie, pos, nextSemi));
      pos = nextSemi + 1;
      if (!trimmed) continue;
      const eqIdx = _strIndexOf(trimmed, "=");
      const attrName = _strToLowerCase(
        _strTrim(eqIdx === -1 ? trimmed : _strSlice(trimmed, 0, eqIdx))
      );
      if (attrName === "domain") continue;
      out += "; " + trimmed;
    }
    return out;
  }

  function stripCookieStoreOptions(opts) {
    if (opts !== null && (typeof opts === "object" || typeof opts === "function")) {
      const clean = _objCreate(null);
      const keys = _objKeys(opts);
      for (let i = 0; i < keys.length; i++) {
        const k = keys[i];
        if (_strToLowerCase(k) === "domain") continue;
        clean[k] = opts[k];
      }
      return clean;
    }
    return opts;
  }

  function sanitizeCookieStoreArgs(rawArgs) {
    const len = rawArgs.length;
    const out = _objCreate(null);
    out.length = len;
    for (let i = 0; i < len; i++) {
      out[i] = i === 0 ? stripCookieStoreOptions(rawArgs[0]) : rawArgs[i];
    }
    return out;
  }

  // Lock Document.prototype.cookie / HTMLDocument.prototype.cookie and CookieStore
  try {
    const docProto = typeof Document !== "undefined" ? Document.prototype : null;
    const htmlDocProto = typeof HTMLDocument !== "undefined" ? HTMLDocument.prototype : null;
    const docProtoDesc = docProto ? _objGetOwnPropertyDescriptor(docProto, "cookie") : null;
    const htmlDocProtoDesc =
      !docProtoDesc && htmlDocProto ? _objGetOwnPropertyDescriptor(htmlDocProto, "cookie") : null;
    const cookieTarget = docProtoDesc ? docProto : htmlDocProtoDesc ? htmlDocProto : document;
    const cookieDesc =
      docProtoDesc || htmlDocProtoDesc || _objGetOwnPropertyDescriptor(document, "cookie");
    if (
      cookieTarget &&
      cookieDesc &&
      cookieDesc.configurable &&
      typeof cookieDesc.set === "function"
    ) {
      const nativeCookieGet = cookieDesc.get;
      const nativeCookieSet = cookieDesc.set;
      _objDefineProperty(cookieTarget, "cookie", {
        configurable: false,
        enumerable: Boolean(cookieDesc.enumerable),
        get() {
          return nativeCookieGet ? _call(nativeCookieGet, this) : "";
        },
        set(val) {
          const stripped = stripCookieDomainAttribute(_String(val));
          return _call(nativeCookieSet, this, stripped);
        },
      });
    }
  } catch {}

  const csProto = typeof CookieStore !== "undefined" ? CookieStore.prototype : null;
  const wrapCookieStoreMethod = (methodName) => {
    let wrappedProto = false;
    if (csProto && typeof csProto[methodName] === "function") {
      const nativeProtoFn = csProto[methodName];
      _objDefineProperty(csProto, methodName, {
        configurable: false,
        writable: false,
        value() {
          return _apply(nativeProtoFn, this, sanitizeCookieStoreArgs(arguments));
        },
      });
      wrappedProto = true;
    }
    if (
      window.cookieStore &&
      typeof window.cookieStore[methodName] === "function" &&
      (!wrappedProto || _objHasOwn(window.cookieStore, methodName))
    ) {
      const storeInstance = window.cookieStore;
      const nativeInstanceFn = storeInstance[methodName];
      _objDefineProperty(storeInstance, methodName, {
        configurable: false,
        writable: false,
        value() {
          return _apply(nativeInstanceFn, storeInstance, sanitizeCookieStoreArgs(arguments));
        },
      });
    }
  };
  try {
    wrapCookieStoreMethod("set");
  } catch {}
  try {
    wrapCookieStoreMethod("delete");
  } catch {}

  // Primordial-hardened form-action / formaction guard blocking same-origin
  // guest HTML forms targeting shell paths outside /livebook/*
  const CTRL_CHAR_RE = new _RegExp("[\\x00-\\x1f\\x7f]");

  const isNormalizedPathInsideBase = (rawPath) => {
    const lowered = _strToLowerCase(_String(rawPath || ""));
    if (_strIndexOf(lowered, "\\") !== -1) return false;
    const rawSegs = _strSplit(lowered, "/");
    const segs = [];
    for (let i = 0; i < rawSegs.length; i++) {
      const part = rawSegs[i];
      if (!part) continue;
      const semiIdx = _strIndexOf(part, ";");
      const seg = semiIdx >= 0 ? _strSlice(part, 0, semiIdx) : part;
      if (!seg || seg === "." || seg === "..") return false;
      segs[segs.length] = seg;
    }
    const cleanPath = segs.length > 0 ? `/${_arrJoin(segs, "/")}` : "/";
    return cleanPath === NORM_BASE_PATH || _strStartsWith(cleanPath, `${NORM_BASE_PATH}/`);
  };

  const isAllowedLivebookActionPath = (pathname) => {
    const fullStr = _String(pathname || "");
    const qIdx = _strIndexOf(fullStr, "?");
    const noQuery = qIdx >= 0 ? _strSlice(fullStr, 0, qIdx) : fullStr;
    const hIdx = _strIndexOf(noQuery, "#");
    const raw = hIdx >= 0 ? _strSlice(noQuery, 0, hIdx) : noQuery;
    if (!_strStartsWith(raw, "/") || _strStartsWith(raw, "//")) return false;
    if (!isNormalizedPathInsideBase(raw)) return false;

    let current = raw;
    let converged = false;
    for (let pass = 0; pass < 4; pass++) {
      let next;
      try {
        next = _decodeURIComponent(current);
      } catch {
        return false;
      }
      if (!isNormalizedPathInsideBase(next)) return false;
      if (next === current) {
        converged = true;
        break;
      }
      current = next;
    }
    if (!converged) {
      try {
        if (_decodeURIComponent(current) !== current) return false;
      } catch {
        return false;
      }
    }
    return true;
  };

  const isBlockedFormAction = (rawAction) => {
    if (rawAction !== null && rawAction !== undefined) {
      const actionStr = _String(rawAction);
      if (_reExec(CTRL_CHAR_RE, actionStr) !== null) return true;
    }

    const trimmedAction =
      rawAction === null || rawAction === undefined ? "" : _strTrim(_String(rawAction));
    if (
      _strStartsWith(trimmedAction, "//") ||
      _strStartsWith(trimmedAction, "/\\") ||
      _strStartsWith(trimmedAction, "\\")
    ) {
      return true;
    }
    let resolved;
    try {
      const fallbackHref = _String(window.location?.href || "");
      const baseHref =
        typeof document.baseURI === "string" && document.baseURI
          ? document.baseURI
          : fallbackHref;
      resolved = trimmedAction ? new _URL(trimmedAction, baseHref) : new _URL(baseHref);
    } catch {
      return true;
    }

    const proto = _strToLowerCase(_String(getUrlProp(resolved, _urlProtocolGet, "protocol") || ""));
    if (proto !== "http:" && proto !== "https:") {
      return true;
    }

    const origin = _String(getUrlProp(resolved, _urlOriginGet, "origin") || "");
    if (INITIAL_ORIGIN && origin !== INITIAL_ORIGIN) {
      return false;
    }

    if (
      getUrlProp(resolved, _urlUsernameGet, "username") ||
      getUrlProp(resolved, _urlPasswordGet, "password")
    ) {
      return true;
    }

    const resolvedPath = _String(getUrlProp(resolved, _urlPathnameGet, "pathname") || "");
    return !isAllowedLivebookActionPath(resolvedPath);
  };

  const tagNameGetter =
    typeof Element !== "undefined"
      ? _objGetOwnPropertyDescriptor(Element.prototype, "tagName")?.get || null
      : null;
  const nativeGetAttr =
    typeof Element !== "undefined" && typeof Element.prototype.getAttribute === "function"
      ? Element.prototype.getAttribute
      : null;
  const nativeHasAttr =
    typeof Element !== "undefined" && typeof Element.prototype.hasAttribute === "function"
      ? Element.prototype.hasAttribute
      : null;
  const nativePreventDefault =
    typeof Event !== "undefined" && typeof Event.prototype.preventDefault === "function"
      ? Event.prototype.preventDefault
      : null;
  const nativeStopImmediatePropagation =
    typeof Event !== "undefined" && typeof Event.prototype.stopImmediatePropagation === "function"
      ? Event.prototype.stopImmediatePropagation
      : null;

  const getFormAttr = (el, name) => {
    if (!el) return null;
    if (nativeGetAttr && typeof Element !== "undefined" && el instanceof Element) {
      return _call(nativeGetAttr, el, name);
    }
    return typeof el.getAttribute === "function" ? _call(el.getAttribute, el, name) : null;
  };

  const hasFormAttr = (el, name) => {
    if (!el) return false;
    if (nativeHasAttr && typeof Element !== "undefined" && el instanceof Element) {
      return Boolean(_call(nativeHasAttr, el, name));
    }
    if (typeof el.hasAttribute === "function") {
      return Boolean(_call(el.hasAttribute, el, name));
    }
    return getFormAttr(el, name) !== null;
  };

  const isFormElement = (el) => {
    if (!el) return false;
    if (typeof HTMLFormElement !== "undefined") {
      return el instanceof HTMLFormElement;
    }
    const rawTag =
      tagNameGetter && typeof Element !== "undefined" && el instanceof Element
        ? _call(tagNameGetter, el)
        : el.tagName;
    return _strToUpperCase(_String(rawTag || "")) === "FORM";
  };

  const shouldBlockFormSubmission = (form, submitter = null) => {
    if (!isFormElement(form)) return false;
    const rawMethod = _strToLowerCase(
      _strTrim(
        _String(
          (submitter ? getFormAttr(submitter, "formmethod") : null) ||
            getFormAttr(form, "method") ||
            "get"
        )
      )
    );
    if (rawMethod === "dialog") return false;
    const useSubmitterAction = Boolean(submitter && hasFormAttr(submitter, "formaction"));
    const rawAction = useSubmitterAction
      ? getFormAttr(submitter, "formaction")
      : getFormAttr(form, "action");
    return isBlockedFormAction(rawAction);
  };

  const blockSubmitEvent = (ev) => {
    if (!ev) return;
    if (nativePreventDefault && typeof Event !== "undefined" && ev instanceof Event) {
      _call(nativePreventDefault, ev);
    } else if (typeof ev.preventDefault === "function") {
      _call(ev.preventDefault, ev);
    }
    if (
      nativeStopImmediatePropagation &&
      typeof Event !== "undefined" &&
      ev instanceof Event
    ) {
      _call(nativeStopImmediatePropagation, ev);
    } else if (typeof ev.stopImmediatePropagation === "function") {
      _call(ev.stopImmediatePropagation, ev);
    }
  };

  try {
    if (typeof window.addEventListener === "function") {
      window.addEventListener(
        "submit",
        (ev) => {
          if (!ev) return;
          if (shouldBlockFormSubmission(ev.target, ev.submitter || null)) {
            blockSubmitEvent(ev);
          }
        },
        true
      );
    }
  } catch {}

  try {
    if (typeof HTMLFormElement !== "undefined" && HTMLFormElement.prototype) {
      const formProto = HTMLFormElement.prototype;
      const submitDesc = _objGetOwnPropertyDescriptor(formProto, "submit");
      if (submitDesc && submitDesc.configurable && typeof submitDesc.value === "function") {
        const nativeSubmit = submitDesc.value;
        _objDefineProperty(formProto, "submit", {
          configurable: false,
          writable: false,
          value() {
            if (shouldBlockFormSubmission(this, null)) return;
            return _call(nativeSubmit, this);
          },
        });
      }
      const reqSubmitDesc = _objGetOwnPropertyDescriptor(formProto, "requestSubmit");
      if (reqSubmitDesc && reqSubmitDesc.configurable && typeof reqSubmitDesc.value === "function") {
        const nativeRequestSubmit = reqSubmitDesc.value;
        _objDefineProperty(formProto, "requestSubmit", {
          configurable: false,
          writable: false,
          value(submitter) {
            if (shouldBlockFormSubmission(this, submitter || null)) return;
            return arguments.length > 0
              ? _call(nativeRequestSubmit, this, submitter)
              : _call(nativeRequestSubmit, this);
          },
        });
      }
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
        const u = new _URL(_String(rawUrl), window.location.href);
        const uOrigin = _String(getUrlProp(u, _urlOriginGet, "origin") || "");
        if (uOrigin !== window.location.origin) return rawUrl;
        const uPath = _String(getUrlProp(u, _urlPathnameGet, "pathname") || "");
        if (!_strStartsWith(uPath, BASE_PATH + "/") && uPath !== BASE_PATH) return rawUrl;
        if (!u.searchParams.has("__p2p")) u.searchParams.set("__p2p", P2P_SID);
        return (
          uPath +
          _String(getUrlProp(u, _urlSearchGet, "search") || "") +
          _String(getUrlProp(u, _urlHashGet, "hash") || "")
        );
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
      if (input instanceof _URL) {
        return origFetch(withP2p(getUrlProp(input, _urlHrefGet, "href")), init);
      }
      if (typeof Request !== "undefined" && input instanceof Request) {
        const nextUrl = withP2p(input.url);
        if (nextUrl !== input.url) return origFetch(new Request(nextUrl, input), init);
      }
      return origFetch(input, init);
    };
  }

  if (TRANSPORT === "longpoll") {
    try {
      _objDefineProperty(window, "WebSocket", {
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
      storage.setItem(WS_4403_RELOAD_KEY, _String(now));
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
      const u = new _URL(_String(urlInput), window.location.href);
      const uHost = _String(getUrlProp(u, _urlHostGet, "host") || "");
      if (uHost !== window.location.host) return null;
      let prefixEnd = BASE_PATH.length;
      while (prefixEnd > 0 && BASE_PATH[prefixEnd - 1] === "/") prefixEnd--;
      const prefix = _strSlice(BASE_PATH, 0, prefixEnd);
      const uPath = _String(getUrlProp(u, _urlPathnameGet, "pathname") || "");
      if (prefix && !_strStartsWith(uPath, prefix + "/") && uPath !== prefix) {
        return null;
      }
      const stripped = prefix ? _strSlice(uPath, prefix.length) || "/" : uPath;
      return stripped + _String(getUrlProp(u, _urlSearchGet, "search") || "");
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
      const parsedWsUrl = new _URL(_String(url), window.location.href);
      this.url = _String(getUrlProp(parsedWsUrl, _urlHrefGet, "href") || "");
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
          _call(handler, this, ev);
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
        this._emit(
          "message",
          new MessageEvent("message", { data: payload, origin: window.location.origin })
        );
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
        this._port.postMessage({ type: "send", binary: false, data: _String(data) });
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
