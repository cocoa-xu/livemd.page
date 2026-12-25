import test from "node:test";
import assert from "node:assert/strict";

import {
  createTrustStore,
  detectSandboxOrigin,
  scrubDedicatedSandboxStorage,
  getOriginHostLabel,
} from "../public/trust_store.js";

test("trust store starts clean on primary origin and enforces strict monotonic locking", () => {
  const store = createTrustStore({
    isSandboxOrigin: false,
    sandboxOrigin: "https://sandbox.livemd.page",
    primaryOrigin: "https://livemd.page",
  });

  assert.equal(Object.isFrozen(store), true);
  assert.equal(store.isSandboxOrigin, false);
  assert.equal(store.sandboxStorageLocked, false);
  assert.equal(store.sessionTaintedByUntrustedImport, false);
  assert.equal(store.apiKeysLockedByUntrusted, false);
  assert.equal(store.sandboxOrigin, "https://sandbox.livemd.page");
  assert.equal(store.primaryOrigin, "https://livemd.page");
  assert.equal(store.canUsePersistentStorage(), true);
  assert.equal(store.canUseApiKeys(), true);
  assert.equal(store.canMountLocalFolder(), true);
  assert.equal(store.isSandboxLocked(), false);
  assert.equal(store.isApiKeysLocked(), false);
  assert.equal(store.isLlmProxyDisabled(), false);

  // Attempting to mutate frozen store properties fails
  assert.throws(() => {
    store.sandboxStorageLocked = true;
  }, TypeError);

  const events = [];
  const unsub = store.subscribe((snap) => {
    assert.equal(Object.isFrozen(snap), true);
    events.push(snap);
  });

  // Locking only API keys leaves storage unlocked, cannot revert
  store.lockApiKeys("Untrusted key lock");
  assert.equal(events.length, 1);
  assert.equal(store.apiKeysLockedByUntrusted, true);
  assert.equal(store.canUseApiKeys(), false);
  assert.equal(store.isApiKeysLocked(), true);
  assert.equal(store.isLlmProxyDisabled(), true);
  assert.equal(store.canUsePersistentStorage(), true);
  assert.equal(store.canMountLocalFolder(), true);

  // Redundant lockApiKeys does not double-fire subscribers
  store.lockApiKeys("Duplicate");
  assert.equal(events.length, 1);

  // markUntrustedImport locks storage, session taint, and API keys permanently
  const lockedState = store.markUntrustedImport("External notebook URL");
  assert.equal(events.length, 2);
  assert.equal(lockedState.sandboxStorageLocked, true);
  assert.equal(lockedState.sessionTaintedByUntrustedImport, true);
  assert.equal(lockedState.apiKeysLockedByUntrusted, true);
  assert.equal(store.canUsePersistentStorage(), false);
  assert.equal(store.canUseApiKeys(), false);
  assert.equal(store.canMountLocalFolder(), false);
  assert.equal(store.isSandboxLocked(), true);

  // Calling markUntrustedImport, lockSandboxStorage, taintSession again is idempotent
  store.markUntrustedImport("Again");
  store.lockSandboxStorage("Again");
  store.taintSession("Again");
  assert.equal(events.length, 2);

  // No reset/unlock API exists on the store
  assert.equal(typeof store.reset, "undefined");
  assert.equal(typeof store.unlock, "undefined");

  const copy = store.getSandboxUiCopy();
  assert.match(copy.bannerText, /Isolated sandbox mode/i);
  assert.match(store.getApiKeysLockedErrorMessage(), /Reload into a clean session/i);

  unsub();
});

test("dedicated sandbox origin starts permanently locked from creation", () => {
  const store = createTrustStore({
    isSandboxOrigin: true,
    sandboxOrigin: "https://sandbox.livemd.page",
    primaryOrigin: "https://livemd.page",
  });

  assert.equal(store.isSandboxOrigin, true);
  assert.equal(store.sandboxStorageLocked, true);
  assert.equal(store.sessionTaintedByUntrustedImport, true);
  assert.equal(store.apiKeysLockedByUntrusted, true);
  assert.equal(store.canUsePersistentStorage(), false);
  assert.equal(store.canUseApiKeys(), false);
  assert.equal(store.canMountLocalFolder(), false);
  assert.equal(store.isSandboxLocked(), true);
  assert.equal(store.isApiKeysLocked(), true);
  assert.equal(store.isLlmProxyDisabled(), true);

  let notified = 0;
  store.subscribe(() => {
    notified++;
  });
  store.markUntrustedImport("Already locked");
  assert.equal(notified, 0);

  const copy = store.getSandboxUiCopy();
  assert.match(copy.bannerText, /Isolated sandbox origin/i);
  assert.match(copy.bannerText, /livemd\.page/);
  assert.match(store.getApiKeysLockedErrorMessage(), /livemd\.page/);
});

test("detectSandboxOrigin, getOriginHostLabel, and scrubDedicatedSandboxStorage behave safely", () => {
  assert.equal(detectSandboxOrigin({ isSandboxOrigin: true }, {}), true);
  assert.equal(detectSandboxOrigin({}, { __LIVEMD_SANDBOX_MODE__: true }), true);
  assert.equal(detectSandboxOrigin({}, { location: { hostname: "sandbox.livemd.page" } }), true);
  assert.equal(detectSandboxOrigin({}, { location: { hostname: "sandbox-staging.livemd.page" } }), true);
  assert.equal(detectSandboxOrigin({}, { location: { hostname: "livemd.page" } }), false);
  assert.equal(detectSandboxOrigin({}, { location: { hostname: "staging.livemd.page" } }), false);
  assert.equal(detectSandboxOrigin({}, { location: { hostname: "sandbox.livemd.page.evil.test" } }), false);

  assert.equal(getOriginHostLabel("https://staging.livemd.page"), "staging.livemd.page");
  assert.equal(getOriginHostLabel("not-a-url", "fallback.test"), "fallback.test");

  let localCleared = 0;
  let sessionCleared = 0;
  const ok = scrubDedicatedSandboxStorage({
    localStorage: {
      clear() {
        localCleared++;
      },
    },
    sessionStorage: {
      clear() {
        sessionCleared++;
      },
    },
  });
  assert.equal(ok, true);
  assert.equal(localCleared, 1);
  assert.equal(sessionCleared, 1);
  assert.equal(scrubDedicatedSandboxStorage(null), false);
});
