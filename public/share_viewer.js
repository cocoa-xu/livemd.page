// ============================================================================
// livemd.page Standalone Cross-Origin Live Share Viewer (live.livemd.page)
// Zero Wasm, zero xterm, zero OPFS. Connects over DTLS WebRTC DataChannels
// directly to a Host browser tab's Livebook instance.
// ============================================================================
import { ensureServiceWorkerReady } from "./bridge/livebook_bridge.js";
import { createP2pGuest } from "./collab/p2p_guest.js";
import { ROOM_ID_RE, randomNonceHex } from "./collab/p2p_mux.js";

const SECRET_STORAGE_PREFIX = "livemd_share_key_";
const DISPLAY_NAME_KEY = "livemd_display_name";
const THEME_KEY = "livemd_theme";

const SUN_SVG =
  `<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="12" cy="12" r="5"/><line x1="12" y1="1" x2="12" y2="3"/><line x1="12" y1="21" x2="12" y2="23"/><line x1="4.22" y1="4.22" x2="5.64" y2="5.64"/><line x1="18.36" y1="18.36" x2="19.78" y2="19.78"/><line x1="1" y1="12" x2="3" y2="12"/><line x1="21" y1="12" x2="23" y2="12"/><line x1="4.22" y1="19.78" x2="5.64" y2="18.36"/><line x1="18.36" y1="5.64" x2="19.78" y2="4.22"/></svg>`;
const MOON_SVG =
  `<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M21 12.79A9 9 0 1 1 11.21 3 7 7 0 0 0 21 12.79z"/></svg>`;

function isLocalHost(host) {
  return (
    host === "localhost" ||
    host === "127.0.0.1" ||
    host === "::1" ||
    host === "[::1]" ||
    (host.endsWith(".local") && host.length > 6) ||
    /^10\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)$/.test(host) ||
    /^192\.168\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)$/.test(host) ||
    /^172\.(?:1[6-9]|2\d|3[01])\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)$/.test(host)
  );
}

export function parseShareLocation(loc) {
  const pathname = String(loc?.pathname || "");
  const search = String(loc?.search || "");
  const hash = String(loc?.hash || "");

  let roomId = "";
  const pathMatch = /^\/s\/([^/?#]+)\/?$/.exec(pathname);
  if (pathMatch) {
    try {
      roomId = decodeURIComponent(pathMatch[1]).trim();
    } catch {
      roomId = "";
    }
  }
  if (!roomId) {
    const searchParams = new URLSearchParams(search);
    roomId = (searchParams.get("join") || searchParams.get("room") || "").trim();
  }

  const hashParams = new URLSearchParams(hash.replace(/^#/, ""));
  const secret = (hashParams.get("key") || hashParams.get("k") || "").trim();
  return { roomId, secret };
}

export function resolveSignalingBaseUrl(
  loc = typeof window !== "undefined" ? window.location : null,
  cfg = typeof window !== "undefined" ? window.__LIVEMD_CONFIG__ : null
) {
  const hostname = String(loc?.hostname || "").toLowerCase();
  const isLocal = Boolean(hostname && isLocalHost(hostname));

  if (isLocal) {
    const searchParams = new URLSearchParams(String(loc?.search || ""));
    const collabParam = (searchParams.get("collab") || "").trim();
    if (collabParam) return collabParam;
  }

  const cfgCollab =
    (typeof cfg?.collabUrl === "string" && cfg.collabUrl.trim()) ||
    (typeof cfg?.collabSignalingUrl === "string" && cfg.collabSignalingUrl.trim()) ||
    "";
  if (cfgCollab) return cfgCollab;

  if (isLocal) {
    const proto = loc?.protocol === "https:" ? "wss:" : "ws:";
    return `${proto}//${hostname}:8092`;
  }
  if (hostname === "live-staging.livemd.page" || hostname === "staging.livemd.page") {
    return "wss://collab-staging.livemd.page";
  }
  return "wss://collab.livemd.page";
}

function pruneShareSecretStorage(currentRoomId = null) {
  if (typeof sessionStorage === "undefined") return;
  const keepKey = currentRoomId ? `${SECRET_STORAGE_PREFIX}${currentRoomId}` : null;
  try {
    const removeKeys = [];
    for (let i = 0; i < sessionStorage.length; i++) {
      const k = sessionStorage.key(i);
      if (typeof k === "string" && k.startsWith(SECRET_STORAGE_PREFIX) && k !== keepKey) {
        removeKeys.push(k);
      }
    }
    for (const k of removeKeys) sessionStorage.removeItem(k);
  } catch {}
}

function isInAppWebViewError(err) {
  if (!err) return false;
  if (err.code === "IN_APP_WEBVIEW") return true;
  return String(err.message || err).includes("IN_APP_WEBVIEW");
}

function normalizeRoute(rawRoute) {
  try {
    const raw = String(rawRoute || "/");
    const norm = raw.startsWith("/") ? raw : `/${raw}`;
    const u = new URL(norm, window.location.origin);
    u.searchParams.delete("__p2p");
    const q = u.searchParams.toString();
    return (u.pathname || "/") + (q ? `?${q}` : "") + (u.hash || "");
  } catch {
    return "/";
  }
}

async function copyText(text) {
  try {
    if (navigator.clipboard && typeof navigator.clipboard.writeText === "function") {
      await navigator.clipboard.writeText(text);
      return true;
    }
  } catch {}
  try {
    const ta = document.createElement("textarea");
    ta.value = text;
    ta.setAttribute("readonly", "");
    ta.style.position = "fixed";
    ta.style.opacity = "0";
    document.body.appendChild(ta);
    ta.select();
    const ok = document.execCommand("copy");
    document.body.removeChild(ta);
    return Boolean(ok);
  } catch {
    return false;
  }
}

function bootShareViewerPage() {
  const $ = (id) => document.getElementById(id);

  const statusDot = $("status-dot");
  const statusText = $("status-text");
  const metricMode = $("metric-mode");
  const metricRtt = $("metric-rtt");
  const btnHome = $("btn-home");
  const btnReload = $("btn-reload");
  const btnLeave = $("btn-leave");
  const btnTheme = $("btn-theme");

  const gateScreen = $("gate-screen");
  const iframeHost = $("iframe-host");
  const viewerFrame = $("viewer-frame");

  const panelJoin = $("panel-join");
  const roomIdLabel = $("room-id-label");
  const inpGuestName = $("inp-guest-name");
  const btnJoin = $("btn-join");

  const panelStatus = $("panel-status");
  const statusBox = $("status-box");
  const panelSpinner = $("panel-spinner");
  const panelDot = $("panel-dot");
  const panelTitle = $("panel-title");
  const panelDetail = $("panel-detail");
  const panelActions = $("panel-actions");
  const btnCopyLink = $("btn-copy-link");
  const btnRetry = $("btn-retry");
  const btnCancel = $("btn-cancel");
  const linkLivemd = $("link-livemd");

  // Theme initialization & toggle (light and dark LiveMD palette)
  function applyTheme(theme) {
    const clean = theme === "dark" ? "dark" : "light";
    document.documentElement.setAttribute("data-theme", clean);
    if (btnTheme) btnTheme.innerHTML = clean === "dark" ? SUN_SVG : MOON_SVG;
    try { localStorage.setItem(THEME_KEY, clean); } catch {}
  }

  let initialTheme = "light";
  try {
    const saved = localStorage.getItem(THEME_KEY);
    if (saved === "dark" || saved === "light") {
      initialTheme = saved;
    } else if (window.matchMedia && window.matchMedia("(prefers-color-scheme: dark)").matches) {
      initialTheme = "dark";
    }
  } catch {}
  applyTheme(initialTheme);

  btnTheme?.addEventListener("click", () => {
    const cur = document.documentElement.getAttribute("data-theme") === "dark" ? "dark" : "light";
    applyTheme(cur === "dark" ? "light" : "dark");
  });

  function setTopStatus(kind, label) {
    statusDot.classList.remove("ready", "busy", "error");
    statusDot.classList.add(kind);
    statusText.textContent = label;
  }

  function hideMetrics() {
    metricMode.hidden = true;
    metricRtt.hidden = true;
  }

  function setSessionChromeVisible({ connected = false, connecting = false, allowHome = false } = {}) {
    btnLeave.hidden = !connected && !connecting;
    btnHome.hidden = !(connected && allowHome);
    btnReload.hidden = !connected;
    if (!connected) hideMetrics();
  }

  function showJoinPanel() {
    gateScreen.hidden = false;
    iframeHost.hidden = true;
    panelJoin.hidden = false;
    panelStatus.hidden = true;
    setTopStatus("ready", "Ready to join");
    setSessionChromeVisible({ connected: false, connecting: false });
    inpGuestName?.focus();
  }

  function showStatusPanel({
    variant = "normal", // "normal" | "webview" | "error"
    busy = false,
    dotKind = "busy",
    title = "",
    detail = "",
    showCopyLink = false,
    showRetry = false,
    showCancel = false,
    showOpenLivemd = false,
  }) {
    gateScreen.hidden = false;
    iframeHost.hidden = true;
    panelJoin.hidden = true;
    panelStatus.hidden = false;

    statusBox.classList.remove("webview", "error");
    if (variant === "webview") statusBox.classList.add("webview");
    else if (variant === "error") statusBox.classList.add("error");

    panelSpinner.hidden = !busy;
    panelDot.hidden = busy;
    panelDot.classList.remove("ready", "busy", "error");
    panelDot.classList.add(dotKind);

    panelTitle.textContent = title;
    panelDetail.textContent = detail;

    btnCopyLink.hidden = !showCopyLink;
    btnRetry.hidden = !showRetry;
    btnCancel.hidden = !showCancel;
    linkLivemd.hidden = !showOpenLivemd;
    panelActions.hidden = !showCopyLink && !showRetry && !showCancel && !showOpenLivemd;
  }

  // Capture full invite URL including #key= BEFORE any history manipulation
  const initialFullShareUrl = window.location.href;
  const parsed = parseShareLocation(window.location);
  const roomId = parsed.roomId;
  let secret = parsed.secret;

  pruneShareSecretStorage(roomId);
  const storageKey = roomId ? `${SECRET_STORAGE_PREFIX}${roomId}` : "";
  if (secret && storageKey) {
    try { sessionStorage.setItem(storageKey, secret); } catch {}
  } else if (!secret && storageKey) {
    try { secret = sessionStorage.getItem(storageKey) || ""; } catch {}
  }

  function buildFullCopyUrl() {
    if (initialFullShareUrl.includes("#key=") || initialFullShareUrl.includes("#k=") || !secret) {
      return initialFullShareUrl;
    }
    return `${window.location.origin}${window.location.pathname}${window.location.search}#key=${encodeURIComponent(secret)}`;
  }

  btnCopyLink?.addEventListener("click", async () => {
    const ok = await copyText(buildFullCopyUrl());
    btnCopyLink.textContent = ok ? "Link copied" : "Copy failed";
    setTimeout(() => {
      if (btnCopyLink) btnCopyLink.textContent = "Copy Share Link";
    }, 2000);
  });

  function showWebViewCard() {
    const isSecure =
      window.isSecureContext === true ||
      window.location.protocol === "https:" ||
      isLocalHost(window.location.hostname);

    if (isSecure) {
      setTopStatus("error", "Open in browser");
      showStatusPanel({
        variant: "webview",
        busy: false,
        dotKind: "error",
        title: "Open in Safari or Chrome",
        detail:
          "This in-app browser disables Service Workers required for peer-to-peer Livebook sessions. Use the browser menu to open this page in Safari or Chrome, or copy the full invite link below.",
        showCopyLink: true,
        showOpenLivemd: true,
      });
    } else {
      setTopStatus("error", "HTTPS required");
      showStatusPanel({
        variant: "error",
        busy: false,
        dotKind: "error",
        title: "HTTPS required",
        detail:
          "Live Share requires HTTPS or localhost for Service Worker support. Reopen this invite link over HTTPS.",
        showCopyLink: true,
        showOpenLivemd: true,
      });
    }
  }

  if (!roomId || !ROOM_ID_RE.test(roomId)) {
    setTopStatus("error", "Invalid link");
    showStatusPanel({
      variant: "error",
      busy: false,
      dotKind: "error",
      title: "Invalid invite link",
      detail: "This Live Share URL does not contain a valid room identifier. Ask the host for a fresh invite link.",
      showOpenLivemd: true,
    });
    return;
  }

  if (!secret || secret.length < 16) {
    setTopStatus("error", "Missing key");
    showStatusPanel({
      variant: "error",
      busy: false,
      dotKind: "error",
      title: "Missing invite key",
      detail: "The secret encryption key was not found in this link. Ask the host to copy and resend the full URL.",
      showOpenLivemd: true,
    });
    return;
  }

  if (typeof navigator === "undefined" || !("serviceWorker" in navigator)) {
    showWebViewCard();
    return;
  }

  if (roomIdLabel) roomIdLabel.textContent = roomId;

  let savedName = "";
  try { savedName = localStorage.getItem(DISPLAY_NAME_KEY) || ""; } catch {}
  if (inpGuestName) {
    inpGuestName.value = savedName || `Guest-${Math.random().toString(36).slice(2, 6)}`;
  }

  const signalingBaseUrl = resolveSignalingBaseUrl(window.location);
  let activeGuest = null;
  let activeP2pSid = "";
  let guestHomeRoute = "/";
  let activeShareMode = "full";
  let retryCooldownTimer = null;

  function clearRetryCooldown() {
    if (retryCooldownTimer) {
      clearTimeout(retryCooldownTimer);
      retryCooldownTimer = null;
    }
    if (btnRetry) {
      btnRetry.disabled = false;
      btnRetry.textContent = "Try Again";
    }
  }

  function mountLivebook(route = "/") {
    const norm = normalizeRoute(route);
    let url = `/livebook${norm}`;
    if (activeP2pSid) {
      const sep = url.includes("?") ? "&" : "?";
      url += `${sep}__p2p=${encodeURIComponent(activeP2pSid)}`;
    }
    viewerFrame.src = url;
    gateScreen.hidden = true;
    iframeHost.hidden = false;
  }

  function leaveSession(reason = "You left the live sharing session.") {
    clearRetryCooldown();
    const guest = activeGuest;
    activeGuest = null;
    activeP2pSid = "";
    document.title = "livemd.page | Live Share";
    if (viewerFrame) viewerFrame.src = "about:blank";
    if (guest) {
      guest.disconnect(reason);
    }
    showJoinPanel();
  }

  async function startJoin() {
    clearRetryCooldown();
    const guestName = (inpGuestName?.value || "").trim().slice(0, 40) || "Guest";
    try { localStorage.setItem(DISPLAY_NAME_KEY, guestName); } catch {}

    if (activeGuest) {
      const old = activeGuest;
      activeGuest = null;
      old.disconnect("Reconnecting");
    }

    const wsToken = randomNonceHex(16);
    setTopStatus("busy", "Connecting");
    setSessionChromeVisible({ connected: false, connecting: true });
    showStatusPanel({
      variant: "normal",
      busy: true,
      title: "Connecting to Live Share",
      detail: "Negotiating an encrypted peer-to-peer connection with the host browser.",
      showCancel: true,
    });

    const guest = createP2pGuest({
      roomId,
      roomKeyB64: secret,
      signalingBaseUrl,
      guestName,
      swUrl: "/sw.js",
      shimSourceUrl: "/bridge/ws_shim.js",
      wsToken,
      getIframeWindow: () => viewerFrame?.contentWindow || null,
      onStatus: (msg) => {
        if (activeGuest !== guest) return;
        if (gateScreen.hidden) return;
        panelDetail.textContent = msg;
      },
      onApprovalPending: () => {
        if (activeGuest !== guest) return;
        setTopStatus("busy", "Waiting for host");
        showStatusPanel({
          variant: "normal",
          busy: true,
          title: "Waiting for host approval",
          detail: "The host needs to admit your request before Livebook loads.",
          showCancel: true,
        });
      },
      onApproved: ({ hostName, route, p2pSid, shareMode, appSlug }) => {
        if (activeGuest !== guest) return;
        activeP2pSid = p2pSid || "";
        guestHomeRoute = route || "/";
        activeShareMode = shareMode || "full";

        const allowHome = activeShareMode !== "app";
        setSessionChromeVisible({ connected: true, connecting: false, allowHome });
        if (activeShareMode === "app" && appSlug) {
          setTopStatus("ready", `${appSlug} via P2P`);
          document.title = `livemd.page | ${appSlug}`;
        } else {
          setTopStatus("ready", `Connected to ${hostName || "Host"}`);
          document.title = `livemd.page | ${hostName || "Live Share"}`;
        }
        mountLivebook(guestHomeRoute);
      },
      onMetrics: ({ mode, rttMs }) => {
        if (activeGuest !== guest) return;
        if (mode && metricMode) {
          metricMode.textContent = mode;
          metricMode.classList.remove("direct", "relay");
          metricMode.classList.add(mode === "Relay" ? "relay" : "direct");
          metricMode.hidden = false;
        }
        if (typeof rttMs === "number" && Number.isFinite(rttMs) && metricRtt) {
          metricRtt.textContent = `${rttMs} ms`;
          metricRtt.hidden = false;
        }
      },
      onDisconnected: (reason) => {
        if (activeGuest !== guest) return;
        activeGuest = null;
        activeP2pSid = "";
        if (viewerFrame) viewerFrame.src = "about:blank";
        document.title = "livemd.page | Live Share";
        setSessionChromeVisible({ connected: false, connecting: false });

        const cleanReason = String(reason || "Disconnected from host.");
        const wasDeclined = /declined/i.test(cleanReason);
        setTopStatus("error", wasDeclined ? "Declined" : "Disconnected");
        showStatusPanel({
          variant: "error",
          busy: false,
          dotKind: "error",
          title: wasDeclined ? "Join request declined" : "Session ended",
          detail: cleanReason,
          showRetry: true,
          showOpenLivemd: true,
        });

        if (wasDeclined && btnRetry) {
          btnRetry.disabled = true;
          btnRetry.textContent = "Retry in 3s";
          retryCooldownTimer = setTimeout(() => {
            retryCooldownTimer = null;
            if (btnRetry) {
              btnRetry.disabled = false;
              btnRetry.textContent = "Try Again";
            }
          }, 3000);
        }
      },
    });

    activeGuest = guest;
    try {
      await guest.connect();
    } catch (err) {
      const wasActive = activeGuest === guest;
      if (wasActive) activeGuest = null;
      try { guest.disconnect("Join failed"); } catch {}
      if (!wasActive) return;
      if (isInAppWebViewError(err)) {
        showWebViewCard();
        return;
      }
      setTopStatus("error", "Connection failed");
      setSessionChromeVisible({ connected: false, connecting: false });
      showStatusPanel({
        variant: "error",
        busy: false,
        dotKind: "error",
        title: "Could not join session",
        detail: String(err?.message || err),
        showRetry: true,
        showOpenLivemd: true,
      });
    }
  }

  btnJoin?.addEventListener("click", () => void startJoin());
  inpGuestName?.addEventListener("keydown", (ev) => {
    if (ev.key === "Enter") void startJoin();
  });
  btnRetry?.addEventListener("click", () => showJoinPanel());
  btnCancel?.addEventListener("click", () => leaveSession("Join request cancelled."));
  btnLeave?.addEventListener("click", () => leaveSession("You left the live sharing session."));

  btnHome?.addEventListener("click", () => {
    if (!activeGuest || !activeP2pSid) return;
    mountLivebook(guestHomeRoute);
  });

  btnReload?.addEventListener("click", () => {
    if (!activeGuest || !activeP2pSid) return;
    try {
      if (viewerFrame?.contentWindow) {
        viewerFrame.contentWindow.location.reload();
        return;
      }
    } catch {}
    mountLivebook(guestHomeRoute);
  });

  window.addEventListener("pagehide", () => {
    activeGuest?.disconnect("Viewer closed");
  });

  // Pre-verify Service Worker before stripping #key= from address bar
  void (async () => {
    try {
      setTopStatus("busy", "Starting bridge");
      await ensureServiceWorkerReady("/sw.js");
      // Strip #key= only AFTER Service Worker is verified ready so WKWebView users keep the key
      if (window.location.hash) {
        try {
          window.history.replaceState(null, "", window.location.pathname + window.location.search);
        } catch {}
      }
      showJoinPanel();
    } catch (err) {
      if (isInAppWebViewError(err)) {
        showWebViewCard();
        return;
      }
      setTopStatus("error", "Bridge error");
      showStatusPanel({
        variant: "error",
        busy: false,
        dotKind: "error",
        title: "Service Worker unavailable",
        detail: String(err?.message || err),
        showCopyLink: true,
        showOpenLivemd: true,
      });
    }
  })();
}

if (typeof document !== "undefined" && document.getElementById("viewer-frame")) {
  bootShareViewerPage();
}
