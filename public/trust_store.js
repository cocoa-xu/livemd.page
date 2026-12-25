// ============================================================================
// Monotonic Workspace Trust and Sandbox Isolation Store
// ============================================================================
// Once sandboxStorageLocked, sessionTaintedByUntrustedImport, or
// apiKeysLockedByUntrusted is set in a tab, it can never revert back to
// trusted within the lifetime of the page.

function normalizeOrigin(raw, fallback = "") {
  if (typeof raw !== "string" || !raw.trim()) return fallback;
  try {
    const u = new URL(raw.trim());
    if (u.protocol !== "https:" && u.protocol !== "http:") return fallback;
    return u.origin;
  } catch {
    return fallback;
  }
}

export function getOriginHostLabel(origin, fallback = "livemd.page") {
  try {
    return new URL(origin).hostname || fallback;
  } catch {
    return fallback;
  }
}

export function detectSandboxOrigin(runtimeConfig = null, win = typeof window !== "undefined" ? window : null) {
  if (runtimeConfig?.isSandboxOrigin === true) return true;
  if (win?.__LIVEMD_SANDBOX_MODE__ === true) return true;
  const host = String(win?.location?.hostname || "").trim().toLowerCase();
  if (/^sandbox(?:-staging)?\.livemd\.page$/i.test(host)) return true;
  return false;
}

export function scrubDedicatedSandboxStorage(win = typeof window !== "undefined" ? window : null) {
  if (!win) return false;
  try {
    win.localStorage?.clear?.();
  } catch {}
  try {
    win.sessionStorage?.clear?.();
  } catch {}
  return true;
}

export function createTrustStore({
  isSandboxOrigin = false,
  isDedicatedSandboxOrigin = false,
  sandboxOrigin = "",
  primaryOrigin = "https://livemd.page",
} = {}) {
  const dedicated = Boolean(isSandboxOrigin || isDedicatedSandboxOrigin);
  const normSandboxOrigin = normalizeOrigin(sandboxOrigin, "");
  const normPrimaryOrigin = normalizeOrigin(primaryOrigin, "https://livemd.page");

  const state = {
    isSandboxOrigin: dedicated,
    sandboxStorageLocked: dedicated,
    sessionTaintedByUntrustedImport: dedicated,
    apiKeysLockedByUntrusted: dedicated,
    untrustedReason: dedicated ? "Isolated sandbox origin" : "",
  };

  const listeners = new Set();

  function getState() {
    return Object.freeze({ ...state });
  }

  function emit() {
    const snap = getState();
    for (const fn of listeners) {
      try {
        fn(snap);
      } catch {}
    }
  }

  function lockSandboxStorage(reason = "") {
    if (state.sandboxStorageLocked) return getState();
    state.sandboxStorageLocked = true;
    if (reason && !state.untrustedReason) state.untrustedReason = String(reason);
    emit();
    return getState();
  }

  function taintSession(reason = "") {
    if (state.sessionTaintedByUntrustedImport) return getState();
    state.sessionTaintedByUntrustedImport = true;
    if (reason && !state.untrustedReason) state.untrustedReason = String(reason);
    emit();
    return getState();
  }

  function lockApiKeys(reason = "") {
    if (state.apiKeysLockedByUntrusted) return getState();
    state.apiKeysLockedByUntrusted = true;
    if (reason && !state.untrustedReason) state.untrustedReason = String(reason);
    emit();
    return getState();
  }

  function markUntrustedImport(reason = "Untrusted external import") {
    const changed =
      !state.sandboxStorageLocked ||
      !state.sessionTaintedByUntrustedImport ||
      !state.apiKeysLockedByUntrusted;
    state.sandboxStorageLocked = true;
    state.sessionTaintedByUntrustedImport = true;
    state.apiKeysLockedByUntrusted = true;
    if (reason && !state.untrustedReason) {
      state.untrustedReason = String(reason);
    }
    if (changed) emit();
    return getState();
  }

  function canUsePersistentStorage() {
    return !dedicated && !state.sandboxStorageLocked && !state.sessionTaintedByUntrustedImport;
  }

  function canUseApiKeys() {
    return (
      !dedicated &&
      !state.sandboxStorageLocked &&
      !state.sessionTaintedByUntrustedImport &&
      !state.apiKeysLockedByUntrusted
    );
  }

  function canMountLocalFolder() {
    return !dedicated && !state.sandboxStorageLocked && !state.sessionTaintedByUntrustedImport;
  }

  function isSandboxLocked() {
    return !canUsePersistentStorage();
  }

  function isApiKeysLocked() {
    return !canUseApiKeys();
  }

  function isLlmProxyDisabled() {
    return !canUseApiKeys();
  }

  function getApiKeysLockedErrorMessage() {
    if (dedicated) {
      const primaryHost = getOriginHostLabel(normPrimaryOrigin, "livemd.page");
      return `API keys are disabled in the isolated sandbox origin. Open your workspace on ${primaryHost} to use AI keys.`;
    }
    return "API keys are locked after opening an untrusted external notebook or repository. Reload into a clean session before entering AI API keys.";
  }

  function getSandboxUiCopy() {
    if (dedicated) {
      const primaryHost = getOriginHostLabel(normPrimaryOrigin, "livemd.page");
      const text = `Isolated sandbox origin. Persistent OPFS notebooks, AI API keys, and local folder mounts on ${primaryHost} cannot be accessed.`;
      return {
        bannerText: text,
        buttonText: "Open My Workspace",
        mountLockedTitle: "Local folder mounting is disabled in the isolated sandbox origin",
      };
    }
    const text =
      "Isolated sandbox mode. Persistent OPFS storage, AI API keys, and local folder mounting are locked in this tab after opening external content.";
    return {
      bannerText: text,
      buttonText: "Reload Clean Workspace",
      mountLockedTitle: "Reload into a clean session before mounting a local folder",
    };
  }

  function subscribe(fn) {
    if (typeof fn !== "function") return () => {};
    listeners.add(fn);
    return () => listeners.delete(fn);
  }

  return Object.freeze({
    get isSandboxOrigin() {
      return dedicated;
    },
    get sandboxStorageLocked() {
      return Boolean(dedicated || state.sandboxStorageLocked);
    },
    get sessionTaintedByUntrustedImport() {
      return Boolean(dedicated || state.sessionTaintedByUntrustedImport);
    },
    get apiKeysLockedByUntrusted() {
      return Boolean(dedicated || state.apiKeysLockedByUntrusted);
    },
    get sandboxOrigin() {
      return normSandboxOrigin;
    },
    get primaryOrigin() {
      return normPrimaryOrigin;
    },
    getState,
    lockSandboxStorage,
    taintSession,
    lockApiKeys,
    markUntrustedImport,
    canUsePersistentStorage,
    canUseApiKeys,
    canMountLocalFolder,
    isSandboxLocked,
    isApiKeysLocked,
    isLlmProxyDisabled,
    getApiKeysLockedErrorMessage,
    getSandboxUiCopy,
    subscribe,
  });
}
