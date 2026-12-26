import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import vm from "node:vm";
import { execFileSync } from "node:child_process";
import { fileURLToPath, pathToFileURL } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, "..");
const PUBLIC_DIR = path.join(REPO_ROOT, "public");
const APP_JS_PATH = path.join(PUBLIC_DIR, "app.js");
const INDEX_HTML_PATH = path.join(PUBLIC_DIR, "index.html");

const appSrc = fs.readFileSync(APP_JS_PATH, "utf8");
const indexHtml = fs.readFileSync(INDEX_HTML_PATH, "utf8");

function extractFunctionSource(source, fnHeader) {
  const start = source.indexOf(fnHeader);
  assert.notEqual(start, -1, `Could not find ${fnHeader} in public/app.js`);
  const parenStart = source.indexOf("(", start);
  assert.notEqual(parenStart, -1, `Could not find opening paren for ${fnHeader}`);
  let parenDepth = 0;
  let parenEnd = -1;
  let inSingle = false;
  let inDouble = false;
  let inTemplate = false;
  let escaped = false;
  for (let i = parenStart; i < source.length; i++) {
    const ch = source[i];
    if (escaped) {
      escaped = false;
      continue;
    }
    if (ch === "\\" && (inSingle || inDouble || inTemplate)) {
      escaped = true;
      continue;
    }
    if (!inDouble && !inTemplate && ch === "'") {
      inSingle = !inSingle;
      continue;
    }
    if (!inSingle && !inTemplate && ch === '"') {
      inDouble = !inDouble;
      continue;
    }
    if (!inSingle && !inDouble && ch === "`") {
      inTemplate = !inTemplate;
      continue;
    }
    if (inSingle || inDouble || inTemplate) continue;
    if (ch === "(") parenDepth++;
    else if (ch === ")") {
      parenDepth--;
      if (parenDepth === 0) {
        parenEnd = i;
        break;
      }
    }
  }
  assert.notEqual(parenEnd, -1, `Could not find closing paren for ${fnHeader}`);
  const braceStart = source.indexOf("{", parenEnd);
  assert.notEqual(braceStart, -1, `Could not find opening brace for ${fnHeader}`);
  let depth = 0;
  inSingle = false;
  inDouble = false;
  inTemplate = false;
  escaped = false;
  for (let i = braceStart; i < source.length; i++) {
    const ch = source[i];
    if (escaped) {
      escaped = false;
      continue;
    }
    if (ch === "\\" && (inSingle || inDouble || inTemplate)) {
      escaped = true;
      continue;
    }
    if (!inDouble && !inTemplate && ch === "'") {
      inSingle = !inSingle;
      continue;
    }
    if (!inSingle && !inTemplate && ch === '"') {
      inDouble = !inDouble;
      continue;
    }
    if (!inSingle && !inDouble && ch === "`") {
      inTemplate = !inTemplate;
      continue;
    }
    if (inSingle || inDouble || inTemplate) continue;
    if (ch === "{") depth++;
    else if (ch === "}") {
      depth--;
      if (depth === 0) {
        return source.slice(start, i + 1);
      }
    }
  }
  throw new Error(`Unterminated function ${fnHeader}`);
}

function stripAllowedColonLiterals(str) {
  return String(str || "")
    .replace(/\b(?:https?|wss?):\/\/[^\s'"`<>)]+/gi, "")
    .replace(/\b(?:127\.0\.0\.1|localhost|0\.0\.0\.0):\d{2,5}\b/gi, "")
    .replace(/\b(?:gitlab|github):[A-Za-z0-9._/-]+/gi, "")
    .replace(/\b(?:[0-9a-f]{2}:){5}[0-9a-f]{2}\b/gi, "")
    .replace(/\b(?:app|apps):[A-Za-z0-9._*-]+/gi, "");
}

test("public/app.js passes node --check syntax validation", () => {
  assert.doesNotThrow(() => {
    execFileSync(process.execPath, ["--check", APP_JS_PATH], { stdio: "pipe" });
  });
});

test("every DOM ID referenced by $(\"...\") in app.js exists in public/index.html", () => {
  const htmlIds = new Set();
  for (const m of indexHtml.matchAll(/\bid="([^"]+)"/g)) {
    htmlIds.add(m[1]);
  }
  const appIds = new Set();
  for (const m of appSrc.matchAll(/\$\(\s*["']([^"']+)["']\s*\)/g)) {
    appIds.add(m[1]);
  }

  assert.ok(appIds.size >= 60, `Expected at least 60 DOM ID references in app.js, found ${appIds.size}`);
  const missing = [];
  for (const id of appIds) {
    if (!htmlIds.has(id)) missing.push(id);
  }
  assert.deepEqual(missing, [], `app.js references DOM IDs missing from index.html: ${missing.join(", ")}`);
  assert.ok(!appSrc.includes('sel-transport'), "Legacy #sel-transport must not be referenced");
  assert.ok(!appSrc.includes('sel-share-app'), "Legacy #sel-share-app must not be referenced");
});

test("every imported symbol from local public/ modules in app.js actually exists", async () => {
  const staticImportRe = /^import\s+\{([\s\S]*?)\}\s+from\s+["'](\/[^"']+)["'];/gm;
  const dynamicImportRe = /\bimport\(\s*["'](\/[^"']+\.js)["']\s*\)/g;
  const staticMatches = Array.from(appSrc.matchAll(staticImportRe));
  const dynamicSpecs = Array.from(new Set(Array.from(appSrc.matchAll(dynamicImportRe), (m) => m[1])));
  assert.ok(staticMatches.length >= 8, `Expected at least 8 static module imports, found ${staticMatches.length}`);
  assert.ok(dynamicSpecs.length >= 4, `Expected at least 4 lazy dynamic module imports, found ${dynamicSpecs.length}`);
  assert.ok(
    staticMatches.length + dynamicSpecs.length >= 12,
    `Expected at least 12 total local module imports, found ${staticMatches.length + dynamicSpecs.length}`
  );

  const origLocation = globalThis.location;
  const origWindow = globalThis.window;
  const origLocalStorage = globalThis.localStorage;
  if (!globalThis.location) {
    globalThis.location = new URL("https://livemd.page/");
  }
  if (!globalThis.window) {
    globalThis.window = { __LIVEMD_CONFIG__: {} };
  }
  if (!globalThis.localStorage) {
    globalThis.localStorage = {
      getItem: () => null,
      setItem: () => {},
      removeItem: () => {},
    };
  }

  try {
    for (const m of staticMatches) {
      const names = m[1]
        .split(",")
        .map((s) => s.trim())
        .filter(Boolean)
        .map((s) => s.split(/\s+as\s+/)[0].trim());
      const spec = m[2];
      const filePath = path.join(PUBLIC_DIR, spec.replace(/^\/+/, ""));
      assert.ok(fs.existsSync(filePath), `Imported module missing on disk: ${spec}`);

      const mod = await import(pathToFileURL(filePath).href);
      for (const sym of names) {
        assert.ok(
          Object.hasOwn(mod, sym) || sym in mod,
          `Symbol "${sym}" imported from ${spec} is not exported by ${filePath}`
        );
      }
    }
    for (const spec of dynamicSpecs) {
      const filePath = path.join(PUBLIC_DIR, spec.replace(/^\/+/, ""));
      assert.ok(fs.existsSync(filePath), `Dynamically imported module missing on disk: ${spec}`);
    }
  } finally {
    if (origLocation === undefined) delete globalThis.location;
    else globalThis.location = origLocation;
    if (origWindow === undefined) delete globalThis.window;
    else globalThis.window = origWindow;
    if (origLocalStorage === undefined) delete globalThis.localStorage;
    else globalThis.localStorage = origLocalStorage;
  }
});

test("zero banned punctuation (em dash, en dash, middle dot, fullwidth colon, prose colons) in index.html and app.js UI copy", () => {
  const bannedCharsRe = /[—–·：]/g;
  assert.equal(indexHtml.match(bannedCharsRe), null, "index.html must contain zero banned punctuation");
  assert.equal(appSrc.match(bannedCharsRe), null, "app.js must contain zero banned punctuation");

  // Check visible text in index.html body for prose colons
  const body = indexHtml.slice(indexHtml.indexOf("<body>"), indexHtml.indexOf("</body>"));
  const visibleLines = body
    .replace(/<!--[\s\S]*?-->/g, "")
    .replace(/<script[\s\S]*?<\/script>/g, "")
    .replace(/<code[^>]*>[\s\S]*?<\/code>/g, "")
    .replace(/<[^>]+>/g, "\n")
    .split("\n")
    .map((l) => l.trim())
    .filter(Boolean);

  for (const line of visibleLines) {
    const cleaned = stripAllowedColonLiterals(line);
    assert.ok(!cleaned.includes(":"), `Prose colon found in index.html visible text: ${line}`);
  }

  // Check UI call sites in app.js for prose colons in string literals
  const uiCallRe =
    /(?:showToast|setTopStatus|setBootHeadline|showBusyOverlay|showTempStorageBanner)\(\s*(["'`])((?:\\.|(?!\1)[^\\])*)\1(?:\s*,\s*(["'`])((?:\\.|(?!\3)[^\\])*)\3)?/g;
  for (const m of appSrc.matchAll(uiCallRe)) {
    for (const raw of [m[2], m[4]]) {
      if (!raw) continue;
      // Ignore JS ternary/template expression internals inside ${...}
      const noExpr = raw.replace(/\$\{[^}]*\}/g, "");
      const cleaned = stripAllowedColonLiterals(noExpr);
      assert.ok(!cleaned.includes(":"), `Prose colon found in app.js UI copy: ${raw}`);
    }
  }

  // Check .textContent = "..." assignments in app.js
  const textContentRe = /\.textContent\s*=\s*(["'`])((?:\\.|(?!\1)[^\\])*)\1/g;
  for (const m of appSrc.matchAll(textContentRe)) {
    const raw = m[2];
    const noExpr = raw.replace(/\$\{[^}]*\}/g, "");
    const cleaned = stripAllowedColonLiterals(noExpr);
    assert.ok(!cleaned.includes(":"), `Prose colon found in app.js textContent: ${raw}`);
  }
});

test("normalizeGuestPath enforces allowed roots, alias normalization, and strict traversal rejection", () => {
  const normalizeSrc = extractFunctionSource(appSrc, "function normalizeGuestPath(");
  const parentSrc = extractFunctionSource(appSrc, "function parentGuestPath(");
  const joinSrc = extractFunctionSource(appSrc, "function joinGuestPath(");

  const ctx = {
    PERSONAL_DRIVE_ROOT: "/home/user",
    WORKSPACE_ROOT: "/workspace",
    LOCAL_MOUNT_ROOT: "/mnt/local",
    activeLocalMount: null,
  };
  vm.runInNewContext(`${normalizeSrc}\n${parentSrc}\n${joinSrc}`, ctx);

  // Valid normalization & aliases
  assert.equal(ctx.normalizeGuestPath(""), "/home/user");
  assert.equal(ctx.normalizeGuestPath("notes/demo.livemd"), "/home/user/notes/demo.livemd");
  assert.equal(ctx.normalizeGuestPath("/home/user/./sub//file.livemd"), "/home/user/sub/file.livemd");
  assert.equal(ctx.normalizeGuestPath("/workspace/my-files"), "/home/user");
  assert.equal(ctx.normalizeGuestPath("/workspace/my-files/a.livemd"), "/home/user/a.livemd");
  assert.equal(ctx.normalizeGuestPath("/my-files/b.livemd"), "/home/user/b.livemd");
  assert.equal(ctx.normalizeGuestPath("/workspace/proj/app.livemd"), "/workspace/proj/app.livemd");
  assert.equal(ctx.normalizeGuestPath("/mnt/local/data.csv"), "/mnt/local/data.csv");

  // Local mount alias active vs inactive
  assert.equal(ctx.normalizeGuestPath("/home/user/local/test.livemd", { localMountActive: false }), "/home/user/local/test.livemd");
  assert.equal(ctx.normalizeGuestPath("/home/user/local", { localMountActive: true }), "/mnt/local");
  assert.equal(ctx.normalizeGuestPath("/home/user/local/test.livemd", { localMountActive: true }), "/mnt/local/test.livemd");

  // Parent & join boundaries
  assert.equal(ctx.parentGuestPath("/home/user"), "/home/user");
  assert.equal(ctx.parentGuestPath("/workspace"), "/workspace");
  assert.equal(ctx.parentGuestPath("/mnt/local"), "/mnt/local");
  assert.equal(ctx.parentGuestPath("/home/user/imported/a.livemd"), "/home/user/imported");
  assert.equal(ctx.joinGuestPath("/home/user", "test.livemd"), "/home/user/test.livemd");

  // Reject traversal, control chars, backslashes, and escapes outside allowed roots
  const badPaths = [
    "/home/user/../etc/passwd",
    "/home/user/sub/../../etc/passwd",
    "../secret.livemd",
    "..",
    "/etc/passwd",
    "/root/.bashrc",
    "/tmp/evil",
    "/",
    "/home/user/foo\0bar",
    "/home/user/foo\nbar",
    "/home/user/foo\rbar",
    "/home/user\\evil",
  ];
  for (const bad of badPaths) {
    assert.throws(() => ctx.normalizeGuestPath(bad), `Expected normalizeGuestPath to reject: ${JSON.stringify(bad)}`);
  }
  assert.throws(() => ctx.joinGuestPath("/home/user", ".."));
  assert.throws(() => ctx.joinGuestPath("/home/user", "a/b"));
});

test("buildGuestPathGuardSh generates strict symlink rejection and realpath containment checks", () => {
  const guardSrc = extractFunctionSource(appSrc, "function buildGuestPathGuardSh(");
  const ctx = {
    PERSONAL_DRIVE_ROOT: "/home/user",
    WORKSPACE_ROOT: "/workspace",
    LOCAL_MOUNT_ROOT: "/mnt/local",
  };
  vm.runInNewContext(guardSrc, ctx);

  const homeGuard = ctx.buildGuestPathGuardSh("$1", "/home/user/demo.livemd");
  assert.ok(homeGuard.includes('[ -L "$1" ]'), "Must reject target symlinks");
  assert.ok(homeGuard.includes('realpath -m -- "$(dirname -- "$1")"'), "Must verify parent realpath");
  assert.ok(homeGuard.includes('realpath -m -- "$1"'), "Must verify target realpath");
  assert.ok(homeGuard.includes("/home/user|/home/user/*"), "Must scope parent strictly to /home/user");
  assert.ok(homeGuard.includes("/home/user/*)"), "Must scope target strictly inside /home/user");

  const localGuard = ctx.buildGuestPathGuardSh("$1", "/mnt/local/notes.livemd");
  assert.ok(localGuard.includes('[ -L "$1" ]'));
  assert.ok(localGuard.includes("/mnt/local|/mnt/local/*"));
  assert.ok(!localGuard.includes("/home/user"), "Local mount guard must not allow /home/user escape");

  const wsFileGuard = ctx.buildGuestPathGuardSh("$1", "/workspace/nb.livemd");
  assert.ok(wsFileGuard.includes('[ -L "$1" ]'));
  assert.ok(wsFileGuard.includes("/workspace|/workspace/*|/data/workspace|/data/workspace/*"));

  const wsRootGuard = ctx.buildGuestPathGuardSh("$1", "/workspace", { allowRootItself: true });
  assert.ok(!wsRootGuard.includes('[ -L "$1" ]'), "Workspace root itself may be symlink to /data/workspace for listDir");
  assert.ok(wsRootGuard.includes('realpath -m -- "$1"'));
});

test("generateBrowserEntropyPayload produces 64-byte entropy, 128-hex secret, and 3 positive 31-bit seed words", () => {
  const entropySrc = extractFunctionSource(appSrc, "function generateBrowserEntropyPayload(");
  const ctx = { crypto: globalThis.crypto, Uint8Array, Uint32Array, btoa, Math, String };
  vm.runInNewContext(entropySrc, ctx);

  const p1 = ctx.generateBrowserEntropyPayload();
  const p2 = ctx.generateBrowserEntropyPayload();

  assert.equal(Buffer.from(p1.entropyB64, "base64").length, 64);
  assert.match(p1.secretKeyBase, /^[a-f0-9]{128}$/);
  assert.equal(p1.seedWords.length, 3);
  for (const w of p1.seedWords) {
    assert.ok(Number.isInteger(w) && w >= 1 && w <= 0x7fffffff);
  }
  assert.notEqual(p1.secretKeyBase, p2.secretKeyBase, "Consecutive payloads must be unique");
});

test("waitForVmStopBounded resolves true on clean stop and false on timeout", async () => {
  const stopSrc = extractFunctionSource(appSrc, "async function waitForVmStopBounded(");
  const ctx = { Promise, setTimeout, clearTimeout, Math, Number };
  vm.runInNewContext(stopSrc, ctx);

  let stopped = false;
  const okFast = await ctx.waitForVmStopBounded(
    {
      stop: async () => {
        await new Promise((r) => setTimeout(r, 10));
        stopped = true;
      },
    },
    500
  );
  assert.equal(okFast, true);
  assert.equal(stopped, true);

  const okHung = await ctx.waitForVmStopBounded(
    {
      stop: () => new Promise(() => {}),
    },
    260
  );
  assert.equal(okHung, false);
});

test("app.js satisfies Sprint 1, 2, and 3 integration and security contracts", () => {
  // P0-1/P0-2 bridge & message hardening
  assert.ok(appSrc.includes("getIframeWindow: () => livebookIframe?.contentWindow || null"));
  assert.ok(appSrc.includes("ev.isTrusted !== true"));
  assert.ok(appSrc.includes("ev.source !== livebookIframe.contentWindow"));

  // P0-3 preboot entropy & secret rotation
  assert.ok(appSrc.includes("runPrePaintEntropyReseed(vm, sessionEntropy,"));
  assert.ok(appSrc.includes("LIVEBOOK_SECRET_KEY_BASE="));
  assert.ok(appSrc.includes("/opt/livemd/rel/bin/livebook rpc"));

  // P0-4 atomic file ops (no /dev/shm staging), tar hardening, external import confirmation gate
  assert.ok(!appSrc.includes("/dev/shm/"), "app.js must not stage file ops via /dev/shm");
  assert.ok(appSrc.includes("pendingFileWrites"));
  assert.ok(appSrc.includes("--no-same-owner --no-same-permissions"));
  assert.ok(appSrc.includes("confirmExternalImport"));
  assert.ok(appSrc.includes("validateExternalNotebookUrl"));

  // P0-5 3-tier preboot snapshot pipeline + pre-patched wasm + lazyOpen
  assert.ok(appSrc.includes("getCompiledKernelModule"));
  assert.ok(appSrc.includes("lazyOpen: true"));
  assert.ok(appSrc.includes('kind: "opfs"'));
  assert.ok(appSrc.includes('kind: "url"'));
  assert.ok(appSrc.includes("scheduleBackgroundOpfsCacheFromUrl"));
  assert.ok(appSrc.includes("decompressZstdOffMainThread"));

  // P1-1 OPFS handoff, bfcache, beforeunload, temp storage banner
  assert.ok(appSrc.includes("livemd-opfs-owner-claim"));
  assert.ok(appSrc.includes("livemd-opfs-handoff-request"));
  assert.ok(appSrc.includes("event.source instanceof ServiceWorker"));
  assert.ok(appSrc.includes('window.addEventListener("pageshow"'));
  assert.ok(appSrc.includes("inspectAndSyncTempStorageBanner"));

  // P1-2, P1-3, P1-4, P1-6, P1-7, P1-8, P2 integrations
  assert.ok(appSrc.includes("importRepoIntoWorkspace"));
  assert.ok(appSrc.includes("encodeNotebookFragment"));
  assert.ok(appSrc.includes("decodeNotebookFragment"));
  assert.ok(appSrc.includes("browserFs(dirHandle"));
  assert.ok(appSrc.includes("renderQrSvg("));
  assert.ok(appSrc.includes("p2pHost.rotateLink()"));
  assert.ok(appSrc.includes("p2pHost.getConnectionStats()"));
  assert.ok(appSrc.includes("IN_APP_WEBVIEW"));
  assert.ok(appSrc.includes("hostStartPostgres"));
  assert.ok(appSrc.includes("attachPkgProxy("));
  assert.ok(appSrc.includes("ensureXtermLoaded"));
  assert.ok(appSrc.includes("new ResizeObserver("));
  assert.ok(appSrc.includes("[Process exited. Press Enter to restart]"));
  assert.ok(appSrc.includes("openTermCtxMenu"));
  assert.ok(appSrc.includes("buildStoredZip("));
  assert.ok(appSrc.includes("restartLivebookManual"));
});

// ============================================================================
// Security & Runtime Regression Tests (BLOCKER-1..3, HIGH-1..2, HIGH-5,
// MEDIUM-1..2, LOW-2..3, and lazyOpen seam pinning)
// ============================================================================

test("BLOCKER-1: config.js gates URL overrides to localhost only and restricts prod ?wisp= to disable values", async () => {
  const configPath = path.join(PUBLIC_DIR, "config.js");
  const configUrlBase = pathToFileURL(configPath).href;

  const origLocation = globalThis.location;
  const origWindow = globalThis.window;

  async function loadConfigAt(href, injected = {}) {
    globalThis.location = new URL(href);
    globalThis.window = { __LIVEMD_CONFIG__: injected };
    const mod = await import(`${configUrlBase}?t=${Math.random().toString(36).slice(2)}`);
    return mod.RUNTIME_CONFIG;
  }

  try {
    // Production ignores manifest, images, pkg, git, collab, and custom wisp URL overrides
    const prodAttack = await loadConfigAt(
      "https://livemd.page/?manifest=https://evil.test/m.json&images=https://evil.test/v1&pkg=https://evil.test/pkg&git=https://evil.test/git&collab=wss://evil.test/c&wisp=wss://evil.test/w"
    );
    assert.equal(prodAttack.isLocal, false);
    assert.equal(prodAttack.manifestUrl, "https://images.livemd.page/manifest.json");
    assert.equal(prodAttack.imagesBase, "https://images.livemd.page/v1");
    assert.equal(prodAttack.imagesOrigin, "https://images.livemd.page");
    assert.equal(prodAttack.pkgMirrorBase, "https://images.livemd.page/__pkg");
    assert.equal(prodAttack.gitMirrorBase, "https://images.livemd.page/__git");
    assert.equal(prodAttack.collabSignalingUrl, "wss://collab.livemd.page");
    assert.equal(prodAttack.wispOverride, null);

    // Production allows ?wisp=0 / off / false to disable networking
    for (const disableVal of ["0", "off", "false"]) {
      const prodOff = await loadConfigAt(`https://livemd.page/?wisp=${disableVal}`);
      assert.equal(prodOff.wispOverride, "", `Expected ?wisp=${disableVal} to disable Wisp in prod`);
    }

    // Local dev allows overrides for development
    const localDev = await loadConfigAt(
      "http://localhost:8080/?manifest=http://127.0.0.1:9000/manifest.json&images=http://127.0.0.1:9000/v1&pkg=http://127.0.0.1:9000/__pkg&git=http://127.0.0.1:9000/__git&collab=ws://127.0.0.1:8092&wisp=ws://127.0.0.1:8091/"
    );
    assert.equal(localDev.isLocal, true);
    assert.equal(localDev.manifestUrl, "http://127.0.0.1:9000/manifest.json");
    assert.equal(localDev.imagesBase, "http://127.0.0.1:9000/v1");
    assert.equal(localDev.imagesOrigin, "http://127.0.0.1:9000");
    assert.equal(localDev.pkgMirrorBase, "http://127.0.0.1:9000/__pkg");
    assert.equal(localDev.gitMirrorBase, "http://127.0.0.1:9000/__git");
    assert.equal(localDev.collabSignalingUrl, "ws://127.0.0.1:8092");
    assert.equal(localDev.wispOverride, "ws://127.0.0.1:8091/");
  } finally {
    if (origLocation === undefined) delete globalThis.location;
    else globalThis.location = origLocation;
    if (origWindow === undefined) delete globalThis.window;
    else globalThis.window = origWindow;
  }
});

test("BLOCKER-1: session.js validateManifestOrigins, fetchImageManifest, and getPinnedManifest reject & evict disallowed origins", async () => {
  const session = await import(pathToFileURL(path.join(PUBLIC_DIR, "session.js")).href);
  const allowedProd = ["https://images.livemd.page"];

  const goodManifest = {
    version: "0.3.0",
    images: {
      debian: { url: "https://images.livemd.page/v1/debian.erofs", sha256: "a".repeat(64) },
      runtime: { url: "https://images.livemd.page/v1/runtime.erofs", sha256: "b".repeat(64) },
      postgres: { url: "https://images.livemd.page/v1/postgres.erofs", sha256: "c".repeat(64) },
    },
    kernels: {
      smp: {
        url: "https://images.livemd.page/kernels/smp.wasm",
        brUrl: "https://images.livemd.page/kernels/smp.wasm.br",
        gzUrl: "https://images.livemd.page/kernels/smp.wasm.gz",
      },
      up: {
        url: "https://images.livemd.page/kernels/up.wasm",
        brUrl: "https://images.livemd.page/kernels/up.wasm.br",
        gzUrl: "https://images.livemd.page/kernels/up.wasm.gz",
      },
    },
    preboot: {
      url: "https://images.livemd.page/v1/preboot.kwsnap.zst",
      rawUrl: "https://images.livemd.page/v1/preboot.kwsnap",
      brUrl: "https://images.livemd.page/v1/preboot.kwsnap.br",
    },
  };

  assert.equal(session.validateManifestOrigins(goodManifest, allowedProd).ok, true);

  // Check every manifest URL slot rejects cross-origin tampering
  const mutations = [
    (m) => { m.images.debian.url = "https://evil.example/debian.erofs"; },
    (m) => { m.images.runtime.url = "https://evil.example/runtime.erofs"; },
    (m) => { m.images.postgres.url = "https://evil.example/postgres.erofs"; },
    (m) => { m.kernels.smp.url = "https://evil.example/smp.wasm"; },
    (m) => { m.kernels.smp.brUrl = "https://evil.example/smp.wasm.br"; },
    (m) => { m.kernels.smp.gzUrl = "https://evil.example/smp.wasm.gz"; },
    (m) => { m.kernels.up.url = "https://evil.example/up.wasm"; },
    (m) => { m.kernels.up.brUrl = "https://evil.example/up.wasm.br"; },
    (m) => { m.kernels.up.gzUrl = "https://evil.example/up.wasm.gz"; },
    (m) => { m.preboot.url = "https://evil.example/preboot.kwsnap.zst"; },
    (m) => { m.preboot.rawUrl = "https://evil.example/preboot.kwsnap"; },
    (m) => { m.preboot.brUrl = "https://evil.example/preboot.kwsnap.br"; },
    (m) => { m.images.debian.url = "http://images.livemd.page/v1/debian.erofs"; },
    (m) => { m.preboot.url = "https://user:pass@images.livemd.page/v1/preboot.kwsnap.zst"; },
  ];
  for (const mutate of mutations) {
    const copy = structuredClone(goodManifest);
    mutate(copy);
    assert.equal(session.validateManifestOrigins(copy, allowedProd).ok, false);
  }

  // Loopback HTTP allowed ONLY when explicitly in allowedOrigins
  const localManifest = {
    version: "0.3.0",
    images: {
      debian: { url: "http://127.0.0.1:8080/distros/debian.erofs" },
      runtime: { url: "http://127.0.0.1:8080/distros/runtime.erofs" },
    },
  };
  assert.equal(session.validateManifestOrigins(localManifest, ["http://127.0.0.1:8080"]).ok, true);
  assert.equal(session.validateManifestOrigins(localManifest, allowedProd).ok, false);
  // Non-loopback HTTP is rejected even if mistakenly passed in allowedOrigins
  assert.equal(
    session.validateManifestOrigins(
      { images: { debian: { url: "http://evil.example/d.erofs" } } },
      ["http://evil.example"]
    ).ok,
    false
  );

  // getPinnedManifest evicts poisoned manifest when allowedOrigins does not match
  const store = new Map();
  const origLS = globalThis.localStorage;
  const origFetch = globalThis.fetch;
  globalThis.localStorage = {
    getItem: (k) => (store.has(k) ? store.get(k) : null),
    setItem: (k, v) => store.set(k, String(v)),
    removeItem: (k) => store.delete(k),
  };

  try {
    const poisoned = structuredClone(goodManifest);
    poisoned.kernels.smp.url = "https://attacker.example/evil.wasm";
    session.setPinnedManifest(poisoned);
    assert.equal(store.size, 1);
    const loaded = session.getPinnedManifest({ allowedOrigins: allowedProd });
    assert.equal(loaded, null);
    assert.equal(store.size, 0, "Poisoned pinned manifest must be evicted from localStorage");

    // fetchImageManifest rejects disallowed manifest URL without fetching and rejects poisoned response body
    let fetchCalls = 0;
    globalThis.fetch = async () => {
      fetchCalls++;
      return new Response(JSON.stringify(poisoned), { status: 200 });
    };
    const blockedByUrl = await session.fetchImageManifest("https://attacker.example/manifest.json", 2000, {
      allowedOrigins: allowedProd,
    });
    assert.equal(blockedByUrl, null);
    assert.equal(fetchCalls, 0);

    const blockedByBody = await session.fetchImageManifest("https://images.livemd.page/manifest.json", 2000, {
      allowedOrigins: allowedProd,
    });
    assert.equal(blockedByBody, null);
    assert.equal(fetchCalls, 1);

    globalThis.fetch = async () => new Response(JSON.stringify(goodManifest), { status: 200 });
    const accepted = await session.fetchImageManifest("https://images.livemd.page/manifest.json", 2000, {
      allowedOrigins: allowedProd,
    });
    assert.equal(accepted?.version, "0.3.0");
  } finally {
    if (origLS === undefined) delete globalThis.localStorage;
    else globalThis.localStorage = origLS;
    if (origFetch === undefined) delete globalThis.fetch;
    else globalThis.fetch = origFetch;
  }

  // Verify app.js wires validateManifestOrigins in startAsHost and checkForUpdatesNow
  assert.ok(appSrc.includes("validateManifestOrigins(saved.meta.manifest, allowedOrigins)"));
  assert.ok(appSrc.includes("fetchImageManifest(RUNTIME_CONFIG.manifestUrl, 4500, { allowedOrigins })"));
  assert.ok(appSrc.includes("getPinnedManifest({ allowedOrigins })"));
});

test("BLOCKER-2: bootstrapApp redirects ?join= / /s/<roomId> off main origin to shareOrigin in prod", () => {
  const bootSrc = extractFunctionSource(appSrc, "function bootstrapApp(");

  // Production ?join= must redirect immediately without calling initUI or startAsP2pGuest
  let redirectedTo = null;
  let calledInitUi = false;
  let calledGuest = false;
  let calledBoot = false;
  const prodCtx = {
    RUNTIME_CONFIG: {
      isLocal: false,
      joinRoomId: "room_abc12345",
      shareOrigin: "https://live.livemd.page",
    },
    location: {
      hash: "#key=secretKeyFragment",
      replace(url) {
        redirectedTo = url;
      },
    },
    encodeURIComponent,
    initUI() { calledInitUi = true; },
    startAsP2pGuest() { calledGuest = true; },
    requestBrowserPersistence() {},
    electTabRoleAndBoot() { calledBoot = true; },
  };
  vm.runInNewContext(`${bootSrc}\nbootstrapApp();`, prodCtx);
  assert.equal(redirectedTo, "https://live.livemd.page/s/room_abc12345#key=secretKeyFragment");
  assert.equal(calledInitUi, false);
  assert.equal(calledGuest, false);
  assert.equal(calledBoot, false);

  // Local dev ?join= still launches startAsP2pGuest locally
  let localRedirected = false;
  let localGuest = false;
  const localCtx = {
    RUNTIME_CONFIG: {
      isLocal: true,
      joinRoomId: "room_local999",
      shareOrigin: "http://localhost:8080",
    },
    location: {
      hash: "#key=local",
      replace() { localRedirected = true; },
    },
    encodeURIComponent,
    initUI() {},
    startAsP2pGuest() { localGuest = true; },
    requestBrowserPersistence() {},
    electTabRoleAndBoot() {},
  };
  vm.runInNewContext(`${bootSrc}\nbootstrapApp();`, localCtx);
  assert.equal(localRedirected, false);
  assert.equal(localGuest, true);
});

test("BLOCKER-3: reseedSessionEntropy rotates secret & cookie, deletes rpc env, and runPrePaintEntropyReseed fails closed with restart", async () => {
  const genSrc = extractFunctionSource(appSrc, "function generateBrowserEntropyPayload(");
  const reseedSrc = extractFunctionSource(appSrc, "async function reseedSessionEntropy(");
  const prePaintSrc = extractFunctionSource(appSrc, "async function runPrePaintEntropyReseed(");
  const startCmdSrc = extractFunctionSource(appSrc, "function buildLivebookStartCmd(");

  const calls = [];
  let healthChecks = 0;
  const ctx = {
    crypto: globalThis.crypto,
    Uint8Array,
    Uint32Array,
    Array,
    ArrayBuffer,
    Promise,
    setTimeout,
    clearTimeout,
    btoa,
    Math,
    Number,
    String,
    location: { origin: "https://livemd.page" },
    guestPkgRelayReady: false,
    LIVEBOOK_STOP_CMD: "STOP_LB\n",
    PROTECT_LIVEBOOK_OOM_CMD: "PROTECT_OOM\n",
    logBoot: () => {},
    waitForLivebookHealth: async () => {
      healthChecks++;
      return true;
    },
  };
  vm.runInNewContext(`${genSrc}\n${reseedSrc}\n${prePaintSrc}\n${startCmdSrc}`, ctx);

  // Verify freshCookie is generated and included in buildLivebookStartCmd
  const payload = ctx.generateBrowserEntropyPayload();
  assert.match(payload.freshCookie, /^[a-f0-9]{64}$/);
  const startCmd = ctx.buildLivebookStartCmd();
  assert.match(startCmd, /export LIVEBOOK_SECRET_KEY_BASE="[a-f0-9]{128}"/);
  assert.match(startCmd, /export LIVEBOOK_COOKIE="[a-f0-9]{64}"/);
  assert.ok(startCmd.includes("rm -f /tmp/livebook-rpc.env"));

  // Happy path: kernel mix + RPC succeed -> removes /tmp/livebook-rpc.env and returns ok: true
  const goodVm = {
    exec: async (bin, argv) => {
      calls.push({ bin, argv });
      if (bin === "sh" && argv[1].includes("/dev/urandom")) {
        return { exitCode: 0, stdout: "KERNEL_MIXED=1\n" };
      }
      if (bin === "sh" && argv[1].includes("/opt/livemd/rel/bin/livebook rpc")) {
        assert.ok(argv[1].includes(". /opt/livemd/bin/livemd-env.sh"));
        assert.ok(argv[1].includes('export RELEASE_TMP="/tmp/livebook_rel"'));
        assert.ok(argv[1].includes("if [ -f /tmp/livebook-rpc.env ]; then . /tmp/livebook-rpc.env; fi"));
        assert.ok(argv[1].includes('export RELEASE_NODE="$LIVEBOOK_NODE"'));
        assert.ok(argv[1].includes('export RELEASE_COOKIE="$LIVEBOOK_COOKIE"'));
        assert.ok(!argv[1].includes("2>/dev/null || true"), "Must not swallow RPC stderr");
        assert.ok(argv[3].includes("LivebookWeb.Endpoint.config(:secret_key_base) == secret"));
        assert.ok(argv[3].includes(":erlang.set_cookie(node(), cookie_atom)"));
        return { exitCode: 0, stdout: "BEAM_RESEEDED=1 SECRET_ROTATED=1 COOKIE_ROTATED=1\n" };
      }
      if (bin === "rm") {
        return { exitCode: 0, stdout: "" };
      }
      return { exitCode: 1, stderr: "unexpected" };
    },
  };
  const okRes = await ctx.reseedSessionEntropy(goodVm, payload);
  assert.deepEqual(
    { ...okRes },
    {
      ok: true,
      kernelMixed: true,
      beamReseeded: true,
      secretRotated: true,
      cookieRotated: true,
    }
  );
  assert.ok(
    calls.some((c) => c.bin === "rm" && c.argv.includes("/tmp/livebook-rpc.env")),
    "Must delete /tmp/livebook-rpc.env immediately after RPC succeeds"
  );

  // Fail-closed: if cookie rotation fails, ok MUST be false and /tmp/livebook-rpc.env must NOT be deleted
  const partialCalls = [];
  const partialVm = {
    exec: async (bin, argv) => {
      partialCalls.push({ bin, argv });
      if (bin === "sh" && argv[1].includes("/dev/urandom")) return { exitCode: 0, stdout: "KERNEL_MIXED=1\n" };
      if (bin === "sh" && argv[1].includes("livebook rpc")) {
        return { exitCode: 0, stdout: "BEAM_RESEEDED=1 SECRET_ROTATED=1 COOKIE_ROTATED=0\n" };
      }
      return { exitCode: 0, stdout: "" };
    },
  };
  const partialRes = await ctx.reseedSessionEntropy(partialVm, payload);
  assert.equal(partialRes.ok, false);
  assert.equal(partialRes.cookieRotated, false);
  assert.equal(partialCalls.some((c) => c.bin === "rm"), false);

  // Fail-closed pre-paint: persistent RPC failure triggers LIVEBOOK_STOP_CMD + buildLivebookStartCmd() + health wait
  let rpcAttempts = 0;
  let restartedWithFreshCmd = false;
  const failingRpcVm = {
    exec: async (bin, argv) => {
      if (bin === "sh" && argv[1].includes("/dev/urandom")) return { exitCode: 0, stdout: "KERNEL_MIXED=1\n" };
      if (bin === "sh" && argv[1].includes("livebook rpc")) {
        rpcAttempts++;
        return { exitCode: 1, stderr: "nodedown" };
      }
      if (bin === "sh" && argv[1].includes("STOP_LB") && argv[1].includes("LIVEBOOK_SECRET_KEY_BASE=") && argv[1].includes("LIVEBOOK_COOKIE=")) {
        restartedWithFreshCmd = true;
        return { exitCode: 0, stdout: "" };
      }
      return { exitCode: 0, stdout: "" };
    },
  };
  const prePaintRes = await ctx.runPrePaintEntropyReseed(failingRpcVm, payload);
  assert.equal(rpcAttempts, 2, "Must attempt initial RPC + 1 retry before restarting");
  assert.equal(restartedWithFreshCmd, true, "Must fail closed by restarting Livebook with fresh secret & cookie");
  assert.equal(healthChecks, 1, "Must await Livebook health before returning");
  assert.deepEqual({ ...prePaintRes }, { ok: true, restarted: true });
});

test("Seam fix: buildKernelOptions only sets lazyOpen when size & identity/sha256 are valid and sets prefetch: false on distroSpec", () => {
  const buildOptsSrc = extractFunctionSource(appSrc, "function buildKernelOptions(");
  const ctx = {
    configuredWispUrl: "wss://wisp.livemd.page/",
    configuredMac: "02:4c:69:76:65:01",
    configuredDriveGiB: 8,
    RUNTIME_CONFIG: { fetchRoutes: undefined },
    setBootHeadline: () => {},
    Number,
    Boolean,
  };
  vm.runInNewContext(buildOptsSrc, ctx);

  // Full manifest with bytes, identity, sha256 -> lazyOpen enabled everywhere with size & identity
  const fullManifest = {
    images: {
      debian: {
        url: "https://images.livemd.page/v1/debian.erofs",
        sha256: "a".repeat(64),
        bytes: 52428800,
      },
      runtime: {
        url: "https://images.livemd.page/v1/runtime.erofs",
        sha256: "b".repeat(64),
        bytes: 104857600,
      },
      postgres: {
        url: "https://images.livemd.page/v1/postgres.erofs",
        sha256: "c".repeat(64),
        bytes: 20971520,
      },
    },
    preboot: {
      debianIdentity: "distro erofs size=52428800",
      hasPostgresSlot: true,
    },
  };
  const fullOpts = ctx.buildKernelOptions({ manifest: fullManifest, cpus: 8, restoreSnap: { kind: "opfs" } });
  assert.equal(fullOpts.distro.lazyOpen, true);
  assert.equal(fullOpts.distro.size, 52428800);
  assert.equal(fullOpts.distro.identity, "distro erofs size=52428800");
  assert.equal(fullOpts.distro.prefetch, false);
  assert.equal(fullOpts.disks[0].lazyOpen, true);
  assert.equal(fullOpts.disks[0].size, 104857600);
  assert.equal(fullOpts.disks[3].lazyOpen, true);
  assert.equal(fullOpts.disks[3].size, 20971520);

  // Fallback/incomplete manifest without bytes or identity -> NEVER sets lazyOpen: true
  const partialManifest = {
    images: {
      debian: { url: "https://images.livemd.page/v1/debian.erofs", sha256: "a".repeat(64) },
      runtime: { url: "https://images.livemd.page/v1/runtime.erofs", bytes: 104857600 },
      postgres: { url: "https://images.livemd.page/v1/postgres.erofs", sha256: "c".repeat(64), bytes: 0 },
    },
  };
  const partialOpts = ctx.buildKernelOptions({ manifest: partialManifest, cpus: 4, restoreSnap: null });
  assert.equal(partialOpts.distro.lazyOpen, undefined);
  assert.equal(partialOpts.distro.size, undefined);
  assert.equal(partialOpts.distro.identity, undefined);
  assert.equal(partialOpts.distro.prefetch, false);
  assert.equal(partialOpts.disks[0].lazyOpen, undefined);
  assert.equal(partialOpts.disks[0].size, undefined);
  assert.equal(partialOpts.disks[3].lazyOpen, undefined);
  assert.equal(partialOpts.disks[3].size, undefined);
});

test("HIGH-1 & HIGH-2: buildGuestPathGuardSh denyLivebookData blocks .livebook & symlinks, and hostExecShell blocks unsafe cwd", async () => {
  const guardSrc = extractFunctionSource(appSrc, "function buildGuestPathGuardSh(");
  const normSrc = extractFunctionSource(appSrc, "function normalizeGuestPath(");
  const sensSrc = extractFunctionSource(appSrc, "function isSensitiveLivebookGuestPath(");
  const execSrc = extractFunctionSource(appSrc, "async function hostExecShell(");

  const ctx = {
    PERSONAL_DRIVE_ROOT: "/home/user",
    WORKSPACE_ROOT: "/workspace",
    LOCAL_MOUNT_ROOT: "/mnt/local",
    activeLocalMount: null,
    UNSAFE_SHELL_CWD_RE: /[`$;|&<>\n\r\0]/,
    LIVEBOOK_DATA_SEGMENT_RE: /(?:^|\/)\.livebook(?:\/|$)/,
    EXEC_TIMEOUT_MS: 5000,
    MAX_EXEC_OUTPUT_CHARS: 4096,
    vm: {
      exec: async () => ({ exitCode: 0, stdout: "ok", stderr: "" }),
    },
    vmReady: true,
    Promise,
    setTimeout,
    clearTimeout,
    String,
    Error,
  };
  vm.runInNewContext(`${sensSrc}\n${normSrc}\n${guardSrc}\n${execSrc}`, ctx);

  // buildGuestPathGuardSh with denyLivebookData emits both lexical and post-realpath .livebook blocks
  const lbGuard = ctx.buildGuestPathGuardSh("$1", "/home/user/link_to_lb/secrets.json", {
    denyLivebookData: true,
  });
  assert.ok(lbGuard.includes('case "$1" in .livebook|.livebook/*|*/.livebook|*/.livebook/*)'));
  assert.ok(lbGuard.includes('case "$_gp_parent" in /home/user/.livebook|/home/user/.livebook/*|*/.livebook|*/.livebook/*)'));
  assert.ok(lbGuard.includes('case "$_gp_target" in /home/user/.livebook|/home/user/.livebook/*|*/.livebook|*/.livebook/*)'));

  // hostExecShell rejects .livebook paths and all shell metacharacters / control characters in cwd
  const badCwds = [
    "/home/user/.livebook",
    "/home/user/.livebook/secrets",
    "/workspace/my-files/.livebook",
    "/my-files/.livebook/hubs",
    "/home/user/$(id)",
    "/home/user/`id`",
    "/home/user;id",
    "/home/user|cat",
    "/home/user&bg",
    "/home/user<in",
    "/home/user>out",
    "/home/user\nid",
    "/home/user\rid",
    "/home/user\0id",
  ];
  for (const badCwd of badCwds) {
    await assert.rejects(
      () => ctx.hostExecShell({ command: "echo hi", cwd: badCwd }),
      `Expected hostExecShell to reject cwd: ${JSON.stringify(badCwd)}`
    );
  }

  // Safe cwd succeeds
  const okOut = await ctx.hostExecShell({ command: "echo hi", cwd: "/home/user" });
  assert.equal(okOut.exitCode, 0);
});

test("MEDIUM-1 & MEDIUM-2: tar import hardens caps/local/symlinks/newlines/flags, eliminates .tmp.$$, and forbids guest curl fallback", async () => {
  // MEDIUM-2: zero .tmp.$$ anywhere in app.js, uses mktemp and umask 077, re-checks realpath -m after mkdir -p
  assert.equal(appSrc.includes(".tmp.$$"), false, "app.js must not use predictable .tmp.$$ temp paths");
  assert.ok(appSrc.includes('mktemp "$(dirname -- "$1")/.livemd.tmp.XXXXXX"'));

  // hostImportNotebookUrl must use redirect: "error" and never fall back to guest curl
  const importUrlSrc = extractFunctionSource(appSrc, "async function hostImportNotebookUrl(");
  assert.ok(importUrlSrc.includes('redirect: "error"'), "hostImportNotebookUrl must enforce redirect: error");
  assert.equal(importUrlSrc.includes("curl"), false, "hostImportNotebookUrl must not fall back to guest curl");
  assert.ok(importUrlSrc.includes("hostWriteFileBytes("), "hostImportNotebookUrl must write via atomic hostWriteFileBytes");

  const writeBytesSrc = extractFunctionSource(appSrc, "async function hostWriteFileBytes(");
  assert.ok(writeBytesSrc.includes("umask 077"), "hostWriteFileBytes must set umask 077");
  const mkdirIdx = writeBytesSrc.indexOf('mkdir -p -- "$(dirname -- "$1")"');
  const realpathAfterMkdir = writeBytesSrc.indexOf('realpath -m -- "$(dirname -- "$1")"', mkdirIdx);
  assert.ok(mkdirIdx > 0 && realpathAfterMkdir > mkdirIdx, "hostWriteFileBytes must re-verify parent realpath after mkdir -p");

  // MEDIUM-1: hostImportDriveTar enforces 256 MiB compressed cap, 512 MiB decompressed cap, local block, symlink traversal block, newline guard, and safe tar flags
  const tarSrc = extractFunctionSource(appSrc, "async function hostImportDriveTar(");
  assert.ok(tarSrc.includes("MAX_IMPORT_TAR_COMPRESSED_BYTES"));
  assert.ok(tarSrc.includes("MAX_IMPORT_TAR_DECOMPRESSED_BYTES"));
  assert.ok(tarSrc.includes("umask 077"));
  assert.ok(tarSrc.includes("--quoting-style=escape"));
  assert.ok(tarSrc.includes("tar -tvzf"));
  assert.ok(tarSrc.includes("local|local/*)"));
  assert.ok(tarSrc.includes('if [ -L "$_probe" ]; then'));
  assert.ok(tarSrc.includes("--unlink-first --no-overwrite-dir --no-same-owner --no-same-permissions"));

  // Runtime check: hostImportDriveTar rejects >256 MiB compressed payload immediately
  const tarCtx = {
    vm: { exec: async () => ({ exitCode: 0 }) },
    vmReady: true,
    MAX_IMPORT_TAR_COMPRESSED_BYTES: 16,
    MAX_IMPORT_TAR_DECOMPRESSED_BYTES: 32,
    Uint8Array,
    ArrayBuffer,
    Error,
  };
  vm.runInNewContext(tarSrc, tarCtx);
  await assert.rejects(
    () => tarCtx.hostImportDriveTar(new Uint8Array(17)),
    /256 MiB compressed limit/
  );
});

test("LOW-2 & LOW-3: getCompiledKernelModule verifies Wasm SHA-256 before compiling, and escapeHtml escapes single quotes", async () => {
  const escSrc = extractFunctionSource(appSrc, "function escapeHtml(");
  const escCtx = { String };
  vm.runInNewContext(escSrc, escCtx);
  assert.equal(
    escCtx.escapeHtml(`<a title="'x' & "y"">`),
    "&lt;a title=&quot;&#39;x&#39; &amp; &quot;y&quot;&quot;&gt;"
  );

  const session = await import(pathToFileURL(path.join(PUBLIC_DIR, "session.js")).href);
  const kernelSrc = extractFunctionSource(appSrc, "function getCompiledKernelModule(");
  const validWasmBytes = new Uint8Array([0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00]);
  const validSha = await session.sha256Hex(validWasmBytes);

  let compileCalls = 0;
  const kCtx = {
    configuredCpus: 8,
    compiledKernelCache: new Map(),
    sha256Hex: session.sha256Hex,
    Uint8Array,
    Promise,
    fetch: async () => new Response(validWasmBytes, { status: 200 }),
    WebAssembly: {
      compile: async (bytes) => {
        compileCalls++;
        return { compiled: true, len: bytes.byteLength };
      },
    },
  };
  vm.runInNewContext(kernelSrc, kCtx);

  // Mismatched SHA-256 -> returns null and NEVER compiles
  const badMod = await kCtx.getCompiledKernelModule({
    version: "0.3.0",
    kernels: { smp: { url: "https://images.livemd.page/k.wasm", sha256: "f".repeat(64) } },
  });
  assert.equal(badMod, null);
  assert.equal(compileCalls, 0);

  // Matching SHA-256 -> verifies hash and compiles via WebAssembly.compile
  const goodMod = await kCtx.getCompiledKernelModule({
    version: "0.3.0",
    kernels: { smp: { url: "https://images.livemd.page/k.wasm", sha256: validSha } },
  });
  assert.deepEqual(goodMod, { compiled: true, len: validWasmBytes.byteLength });
  assert.equal(compileCalls, 1);
});

test("SECURITY.md documents same-origin untrusted notebook boundary with zero banned punctuation", () => {
  const secMd = fs.readFileSync(path.join(REPO_ROOT, "SECURITY.md"), "utf8");
  assert.equal(secMd.match(/[—–·：]/g), null, "SECURITY.md must contain zero banned punctuation");
  for (const line of secMd.split("\n")) {
    const cleaned = stripAllowedColonLiterals(line).replace(/`[^`]*`/g, "");
    assert.ok(!cleaned.includes(":"), `Prose colon found in SECURITY.md (${line})`);
  }
  assert.match(secMd, /same browser origin/i);
  assert.match(secMd, /untrusted/i);
  assert.match(indexHtml, /same browser origin/i);
  assert.match(indexHtml, /untrusted notebooks/i);
});

// ============================================================================
// Audit Part 1 & Neon Re-Audit Regression Tests (LOW-1, H2-H4, M1-M2, M5-M7, L1-L7)
// ============================================================================

test("Neon LOW-1: config.js isLocalHost anchors IPv4 private ranges, rejects 10.evil.com, and accepts [::1]", async () => {
  const configPath = path.join(PUBLIC_DIR, "config.js");
  const configUrlBase = pathToFileURL(configPath).href;
  const origLocation = globalThis.location;
  const origWindow = globalThis.window;

  async function loadConfig(href) {
    globalThis.location = new URL(href);
    globalThis.window = { __LIVEMD_CONFIG__: {} };
    return import(`${configUrlBase}?low1=${Math.random().toString(36).slice(2)}`);
  }

  try {
    const mod = await loadConfig("https://livemd.page/");
    const { isLocalHost } = mod;
    assert.equal(typeof isLocalHost, "function");

    for (const okHost of [
      "localhost",
      "127.0.0.1",
      "::1",
      "[::1]",
      "devbox.local",
      "10.0.0.1",
      "10.255.255.254",
      "192.168.0.1",
      "192.168.1.42",
      "172.16.0.1",
      "172.31.255.254",
    ]) {
      assert.equal(isLocalHost(okHost), true, `Expected isLocalHost(${okHost}) === true`);
    }

    for (const badHost of [
      "",
      ".local",
      "10.evil.com",
      "10.0.0.1.evil.com",
      "10.999.0.1",
      "192.168.evil.com",
      "192.168.1.300",
      "172.16.evil.com",
      "172.15.0.1",
      "172.32.0.1",
      "livemd.page",
    ]) {
      assert.equal(isLocalHost(badHost), false, `Expected isLocalHost(${badHost}) === false`);
    }

    // End-to-end URL checks with Location
    const ipv6Mod = await loadConfig("http://[::1]:8080/?manifest=http://[::1]:9000/manifest.json");
    assert.equal(ipv6Mod.RUNTIME_CONFIG.isLocal, true);
    assert.equal(ipv6Mod.RUNTIME_CONFIG.manifestUrl, "http://[::1]:9000/manifest.json");

    const spoofMod = await loadConfig("https://10.evil.com/?manifest=https://evil.test/manifest.json");
    assert.equal(spoofMod.RUNTIME_CONFIG.isLocal, false);
    assert.equal(spoofMod.RUNTIME_CONFIG.manifestUrl, "https://images.livemd.page/manifest.json");
  } finally {
    if (origLocation === undefined) delete globalThis.location;
    else globalThis.location = origLocation;
    if (origWindow === undefined) delete globalThis.window;
    else globalThis.window = origWindow;
  }
});

test("L7 & M1: buildKernelOptions requires 512-byte alignment for lazyOpen and tracks/honors hasPostgresSlot", () => {
  const buildOptsSrc = extractFunctionSource(appSrc, "function buildKernelOptions(");
  const ctx = {
    configuredWispUrl: "wss://wisp.livemd.page/",
    configuredMac: "02:4c:69:76:65:01",
    configuredDriveGiB: 8,
    activeVmHasPostgresSlot: false,
    RUNTIME_CONFIG: { fetchRoutes: undefined },
    setBootHeadline: () => {},
    Number,
    Boolean,
  };
  vm.runInNewContext(buildOptsSrc, ctx);

  // L7: Unaligned bytes (not divisible by 512) MUST NOT set lazyOpen: true
  const unalignedManifest = {
    images: {
      debian: { url: "https://images.livemd.page/v1/debian.erofs", sha256: "a".repeat(64), bytes: 52428801 },
      runtime: { url: "https://images.livemd.page/v1/runtime.erofs", sha256: "b".repeat(64), bytes: 104857603 },
      postgres: { url: "https://images.livemd.page/v1/postgres.erofs", sha256: "c".repeat(64), bytes: 20971525 },
    },
    preboot: {
      debianIdentity: "distro erofs size=52428801",
      hasPostgresSlot: true,
    },
  };
  const unalignedOpts = ctx.buildKernelOptions({ manifest: unalignedManifest, cpus: 8, restoreSnap: null });
  assert.equal(unalignedOpts.distro.lazyOpen, undefined);
  assert.equal(unalignedOpts.disks[0].lazyOpen, undefined);
  assert.equal(unalignedOpts.disks[3].lazyOpen, undefined);
  assert.equal(ctx.activeVmHasPostgresSlot, true);

  // M1: Explicit includePostgres overrides restoreSnap / manifest.preboot.hasPostgresSlot
  const alignedManifest = {
    images: {
      debian: { url: "https://images.livemd.page/v1/debian.erofs", sha256: "a".repeat(64), bytes: 52428800 },
      runtime: { url: "https://images.livemd.page/v1/runtime.erofs", sha256: "b".repeat(64), bytes: 104857600 },
      postgres: { url: "https://images.livemd.page/v1/postgres.erofs", sha256: "c".repeat(64), bytes: 20971520 },
    },
    preboot: { hasPostgresSlot: false },
  };
  const withPg = ctx.buildKernelOptions({
    manifest: alignedManifest,
    cpus: 8,
    restoreSnap: { kind: "saved" },
    includePostgres: true,
  });
  assert.equal(withPg.disks.length, 4);
  assert.equal(ctx.activeVmHasPostgresSlot, true);

  const withoutPg = ctx.buildKernelOptions({
    manifest: { ...alignedManifest, preboot: { hasPostgresSlot: true } },
    cpus: 8,
    restoreSnap: { kind: "saved" },
    includePostgres: false,
  });
  assert.equal(withoutPg.disks.length, 3);
  assert.equal(ctx.activeVmHasPostgresSlot, false);

  // Verify suspendSession saves hasPostgresSlot and startAsHost passes includePostgres on resume
  const suspendSrc = extractFunctionSource(appSrc, "async function suspendSession(");
  assert.ok(suspendSrc.includes("hasPostgresSlot: activeVmHasPostgresSlot"));
  const startHostIdx = appSrc.indexOf("async function startAsHost(");
  const startHostEnd = appSrc.indexOf("function claimSwOpfsOwner(", startHostIdx);
  assert.ok(startHostIdx > 0 && startHostEnd > startHostIdx);
  const startHostSrc = appSrc.slice(startHostIdx, startHostEnd);
  assert.ok(startHostSrc.includes("saved.meta.hasPostgresSlot"));
  assert.ok(startHostSrc.includes("includePostgres: includeSavedPg"));
});

test("M7: opfs_snap_cache.js writeCachedSnap honors matching preverifiedSha256 and rejects mismatched/malformed values", async () => {
  const cacheMod = await import(pathToFileURL(path.join(PUBLIC_DIR, "opfs_snap_cache.js")).href);
  const files = new Map();
  class MockFileHandle {
    constructor(name) {
      this.name = name;
    }
    async createWritable() {
      const chunks = [];
      const self = this;
      return {
        async write(chunk) { chunks.push(new Uint8Array(chunk)); },
        async close() {
          const total = chunks.reduce((a, b) => a + b.byteLength, 0);
          const out = new Uint8Array(total);
          let off = 0;
          for (const c of chunks) { out.set(c, off); off += c.byteLength; }
          files.set(self.name, out);
        },
        async abort() {},
      };
    }
    async move(newName) {
      const d = files.get(this.name);
      files.delete(this.name);
      files.set(newName, d);
      this.name = newName;
    }
  }
  const cacheDir = {
    async getFileHandle(name) { return new MockFileHandle(name); },
    async removeEntry(name) { files.delete(name); },
    async *entries() { for (const k of files.keys()) yield [k, new MockFileHandle(k)]; },
  };
  const origNav = globalThis.navigator;
  const origFsfh = globalThis.FileSystemFileHandle;
  Object.defineProperty(globalThis, "navigator", {
    configurable: true,
    value: {
      storage: {
        getDirectory: async () => ({ getDirectoryHandle: async () => cacheDir }),
        estimate: async () => ({ quota: 1024 * 1024 * 1024, usage: 0 }),
      },
    },
  });
  Object.defineProperty(globalThis, "FileSystemFileHandle", {
    configurable: true,
    value: MockFileHandle,
  });

  try {
    const fakeSnap = new Uint8Array(128);
    fakeSnap.set([0x4b, 0x57, 0x53, 0x4e, 0x01, 0x00, 0x00, 0x00], 0); // "KWSN"
    const declaredSha = "a".repeat(64); // intentionally different from fakeSnap's real hash to prove pure-JS hashing was skipped

    // Mismatched or malformed preverifiedSha256 MUST fail closed
    assert.equal(
      await cacheMod.writeCachedSnap("livebook", declaredSha, fakeSnap, {
        preverifiedSha256: "b".repeat(64),
      }),
      false
    );
    assert.equal(
      await cacheMod.writeCachedSnap("livebook", declaredSha, fakeSnap, {
        preverifiedSha256: "not-hex",
      }),
      false
    );
    assert.equal(files.size, 0);

    // Matching 64-hex preverifiedSha256 skips pure-JS re-hash and commits atomically
    assert.equal(
      await cacheMod.writeCachedSnap("livebook", declaredSha, fakeSnap, {
        expectedBytes: 128,
        preverifiedSha256: declaredSha.toUpperCase(),
      }),
      true
    );
    assert.equal(files.has(`livebook-${declaredSha}.kwsnap`), true);
    assert.ok(appSrc.includes("preverifiedSha256: pb.rawSha256"));
  } finally {
    if (origNav === undefined) delete globalThis.navigator;
    else Object.defineProperty(globalThis, "navigator", { configurable: true, value: origNav });
    if (origFsfh === undefined) delete globalThis.FileSystemFileHandle;
    else Object.defineProperty(globalThis, "FileSystemFileHandle", { configurable: true, value: origFsfh });
  }
});

test("H2, H3, H4, M2, M5, M6, L1-L5: app.js runtime & failover correctness contracts", async () => {
  // H2: syncPeerHostBridgeId remounts iframe only when hostBridgeId changes while livebookReady && livebookIframe
  const syncBridgeSrc = extractFunctionSource(appSrc, "function syncPeerHostBridgeId(");
  const remounts = [];
  const h2Ctx = {
    tabRole: "peer",
    lastSeenHostBridgeId: "",
    livebookReady: true,
    livebookIframe: {},
    getCurrentLivebookRoute: () => "/sessions/abc123",
    mountLivebookRoute: (r) => remounts.push(r),
  };
  vm.runInNewContext(syncBridgeSrc, h2Ctx);
  h2Ctx.syncPeerHostBridgeId("tab_a:1");
  assert.equal(remounts.length, 0);
  h2Ctx.syncPeerHostBridgeId("tab_a:1");
  assert.equal(remounts.length, 0);
  h2Ctx.syncPeerHostBridgeId("tab_a:2");
  assert.deepEqual(remounts, ["/sessions/abc123"]);

  // H3: mountOpfsDrivesAfterPreboot & cold boot check ro=0 and Postgres scans wdc..wdg for ro=1
  const postPrebootSrc = extractFunctionSource(appSrc, "async function mountOpfsDrivesAfterPreboot(");
  assert.ok(postPrebootSrc.includes('[ "$(cat /sys/block/wdc/ro 2>/dev/null)" = "0" ]'));
  assert.ok(postPrebootSrc.includes('[ "$(cat /sys/block/wdd/ro 2>/dev/null)" = "0" ]'));
  assert.ok(!postPrebootSrc.includes("|| mount /dev/wdc /data"));
  assert.ok(!postPrebootSrc.includes("|| mount /dev/wdd /home/user"));
  assert.ok(appSrc.includes('for _d in wdc wdd wde wdf wdg; do'));
  assert.ok(appSrc.includes('[ "$(cat "/sys/block/$_d/ro" 2>/dev/null)" = "1" ]'));

  // H4: createKernelWithOpfsRetry retries up to 2 times on OPFS disk lock contention
  const lockCheckSrc = extractFunctionSource(appSrc, "function hasOpfsDiskLockContention(");
  const retrySrc = extractFunctionSource(appSrc, "async function createKernelWithOpfsRetry(");
  let createCalls = 0;
  let stopCalls = 0;
  const h4Ctx = {
    navigator: { storage: {} },
    Array,
    String,
    Promise,
    setTimeout: (fn) => setTimeout(fn, 1), // fast test timer
    logBoot: () => {},
    waitForVmStopBounded: async () => {
      stopCalls++;
      return true;
    },
    createKernel: async () => {
      createCalls++;
      if (createCalls < 3) {
        return {
          disks: [{ name: "livemd_drive", persistent: false, notice: "NoModificationAllowedError: in use" }],
          stop: async () => {},
        };
      }
      return { disks: [{ name: "livemd_drive", persistent: true, notice: "" }], stop: async () => {} };
    },
  };
  vm.runInNewContext(`${lockCheckSrc}\n${retrySrc}`, h4Ctx);
  const recoveredVm = await h4Ctx.createKernelWithOpfsRetry(() => ({}), 2);
  assert.equal(createCalls, 3);
  assert.equal(stopCalls, 2);
  assert.equal(recoveredVm.disks[0].persistent, true);

  // H4: pagehide releases host lock ONLY when ev.persisted === true
  const pagehideIdx = appSrc.indexOf('window.addEventListener("pagehide"');
  const pagehideBlock = appSrc.slice(pagehideIdx, appSrc.indexOf('window.addEventListener("pageshow"', pagehideIdx));
  const persistedIdx = pagehideBlock.indexOf("if (ev.persisted)");
  const elseIdx = pagehideBlock.indexOf("} else {", persistedIdx);
  const releaseLockIdx = pagehideBlock.indexOf("releaseHostLock()", persistedIdx);
  assert.ok(persistedIdx > 0 && releaseLockIdx > persistedIdx && releaseLockIdx < elseIdx);
  assert.ok(pagehideBlock.slice(elseIdx).includes("p2pHost?.stop()"));

  // M2: reseedSessionEntropy sets iframe_url + writes marker; runPrePaintEntropyReseed skips restart if marker exists
  const genSrc = extractFunctionSource(appSrc, "function generateBrowserEntropyPayload(");
  const reseedSrc = extractFunctionSource(appSrc, "async function reseedSessionEntropy(");
  const prePaintSrc = extractFunctionSource(appSrc, "async function runPrePaintEntropyReseed(");
  let rpcCount = 0;
  let restartCount = 0;
  let sawIframeUrl = false;
  let sawMarkerWrite = false;
  let sawTimeout15s = false;
  const m2Ctx = {
    crypto: globalThis.crypto,
    Uint8Array,
    Uint32Array,
    Array,
    Promise,
    setTimeout,
    clearTimeout,
    btoa,
    Math,
    Number,
    String,
    location: { origin: "https://livemd.page" },
    LIVEBOOK_STOP_CMD: "STOP_LB\n",
    PROTECT_LIVEBOOK_OOM_CMD: "OOM\n",
    buildLivebookStartCmd: () => "START_LB\n",
    logBoot: () => {},
    waitForLivebookHealth: async () => true,
  };
  vm.runInNewContext(`${genSrc}\n${reseedSrc}\n${prePaintSrc}`, m2Ctx);
  const markerVm = {
    exec: async (bin, argv, opts) => {
      if (bin === "sh" && argv[1].includes("/dev/urandom")) return { exitCode: 0, stdout: "KERNEL_MIXED=1\n" };
      if (bin === "sh" && argv[1].includes("livebook rpc")) {
        rpcCount++;
        if (opts?.timeout === 15000) sawTimeout15s = true;
        if (argv[3].includes('Application.put_env(:livebook, :iframe_url, iframe_url)') && argv[3].includes('"https://livemd.page/livebook/iframe/v6.html"')) {
          sawIframeUrl = true;
        }
        if (argv[3].includes('File.write("/tmp/.livemd_entropy_rotated", "1")')) {
          sawMarkerWrite = true;
        }
        // Simulate RPC failing to return stdout even though remote node wrote the marker
        return { exitCode: 1, stderr: "timeout" };
      }
      if (bin === "sh" && argv[1].includes("/tmp/.livemd_entropy_rotated")) {
        return { exitCode: 0, stdout: "ENTROPY_ROTATED=1\n" };
      }
      if (bin === "sh" && argv[1].includes("STOP_LB")) {
        restartCount++;
      }
      return { exitCode: 0, stdout: "" };
    },
  };
  const m2Res = await m2Ctx.runPrePaintEntropyReseed(markerVm, m2Ctx.generateBrowserEntropyPayload());
  assert.deepEqual({ ...m2Res }, { ok: true, restarted: false });
  assert.equal(rpcCount, 1, "Must NOT retry RPC when /tmp/.livemd_entropy_rotated already exists");
  assert.equal(restartCount, 0, "Must NOT restart Livebook when /tmp/.livemd_entropy_rotated already exists");
  assert.equal(sawIframeUrl, true);
  assert.equal(sawMarkerWrite, true);
  assert.equal(sawTimeout15s, true);

  // M5: per-operation Peer RPC timeouts
  const timeoutSrc = extractFunctionSource(appSrc, "function getHostRpcTimeoutMs(");
  const m5Ctx = { Math };
  vm.runInNewContext(timeoutSrc, m5Ctx);
  assert.equal(m5Ctx.getHostRpcTimeoutMs("importDriveTar"), 600_000);
  assert.equal(m5Ctx.getHostRpcTimeoutMs("exportDriveTar"), 600_000);
  assert.equal(m5Ctx.getHostRpcTimeoutMs("importUrl"), 90_000);
  assert.equal(m5Ctx.getHostRpcTimeoutMs("exec"), 90_000);
  assert.equal(m5Ctx.getHostRpcTimeoutMs("startPostgres"), 90_000);
  assert.equal(m5Ctx.getHostRpcTimeoutMs("switchPostgresVersion"), 180_000);
  assert.equal(m5Ctx.getHostRpcTimeoutMs("readTree"), 90_000);
  assert.equal(m5Ctx.getHostRpcTimeoutMs("writeFile", { bytes: new Uint8Array(1024) }), 45_000);
  assert.equal(m5Ctx.getHostRpcTimeoutMs("writeFile", { bytes: new Uint8Array(10 * 1048576) }), 150_000);
  assert.equal(m5Ctx.getHostRpcTimeoutMs("writeFile", { bytes: new Uint8Array(50 * 1048576) }), 300_000);
  assert.equal(m5Ctx.getHostRpcTimeoutMs("listDir"), 30_000);

  // M6: relinquishHostToPeer calls location.reload() when teardownHostVmForHandoff times out
  const relinqSrc = extractFunctionSource(appSrc, "async function relinquishHostToPeer(");
  let reloadedOnRelinq = 0;
  let transitionedToPeer = 0;
  const m6Ctx = {
    tabRole: "host",
    handoffInProgress: false,
    teardownHostVmForHandoff: async () => false,
    transitionToPeerAfterRelinquish: async () => { transitionedToPeer++; },
    location: { reload: () => { reloadedOnRelinq++; } },
  };
  vm.runInNewContext(relinqSrc, m6Ctx);
  await m6Ctx.relinquishHostToPeer();
  assert.equal(reloadedOnRelinq, 1);
  assert.equal(transitionedToPeer, 0);

  // L1, L3, L4, L5 structural contracts
  const prebootSrc = extractFunctionSource(appSrc, "async function tryPublicPrebootRestore(");
  assert.ok(prebootSrc.includes("err?.integrityError || isCorruptSnapshotRestoreError(err)"));
  assert.ok(prebootSrc.includes("if (!stoppedCleanly)"));
  const readBytesSrc = extractFunctionSource(appSrc, "async function hostReadFileBytes(");
  assert.ok(readBytesSrc.includes("await pendingFileWrites.get(abs)?.catch(() => {});"));
  const writeBytesSrc = extractFunctionSource(appSrc, "async function hostWriteFileBytes(");
  assert.ok(writeBytesSrc.includes("Promise.allSettled(["));
  const takeOverSrc = extractFunctionSource(appSrc, "async function requestTakeOverFromPeer(");
  assert.ok(takeOverSrc.includes("requestSwOpfsHandoff("));
  assert.ok(takeOverSrc.includes('callHostRpc("relinquishHost")'));
});

// ============================================================================
// Frontend Hardening, Trust Isolation, POSIX/OPFS Durability, and Perf Tests
// ============================================================================

test("validateWispUrl accepts wss and loopback ws, and blocks non-loopback ws, credentials, metadata, and trailing dots", async () => {
  const ssrf = await import(pathToFileURL(path.join(PUBLIC_DIR, "url_ssrf.js")).href);
  const wispSrc = extractFunctionSource(appSrc, "function validateWispUrl(");
  const ctx = {
    URL,
    String,
    extractRawHostname: ssrf.extractRawHostname,
    hasTrailingDotHostname: ssrf.hasTrailingDotHostname,
    checkBlockedHost: ssrf.checkBlockedHost,
    isExternalLoopbackOrLocalHost: ssrf.isExternalLoopbackOrLocalHost,
    isLoopbackHost: ssrf.isLoopbackHost,
  };
  vm.runInNewContext(wispSrc, ctx);

  assert.equal(ctx.validateWispUrl("").ok, true);
  assert.equal(ctx.validateWispUrl("", { allowEmpty: false }).ok, false);
  assert.equal(ctx.validateWispUrl("wss://wisp.livemd.page/").ok, true);
  assert.equal(ctx.validateWispUrl("ws://127.0.0.1:6001/").ok, true);
  assert.equal(ctx.validateWispUrl("ws://localhost:6001/").ok, true);
  assert.equal(ctx.validateWispUrl("ws://[::1]:6001/").ok, true);

  for (const bad of [
    "ws://wisp.livemd.page/",
    "http://wisp.livemd.page/",
    "wss://user:pass@wisp.livemd.page/",
    "wss://wisp.livemd.page/#frag",
    "wss://wisp.livemd.page./",
    "wss://169.254.169.254/",
    "wss://10.0.0.1/",
    "wss://[fd00:ec2::254]/",
    "wss://[fe80::1%25eth0]/",
    "wss://metadata.google.internal/",
    "wss://service.local/",
  ]) {
    assert.equal(ctx.validateWispUrl(bad).ok, false, `Expected validateWispUrl to reject ${bad}`);
  }
});

test("allowLocalMount false blocks /mnt/local and /home/user/local and buildGuestPathGuardSh checks intermediate symlinks", () => {
  const normSrc = extractFunctionSource(appSrc, "function normalizeGuestPath(");
  const guardSrc = extractFunctionSource(appSrc, "function buildGuestPathGuardSh(");
  const ctx = {
    PERSONAL_DRIVE_ROOT: "/home/user",
    WORKSPACE_ROOT: "/workspace",
    LOCAL_MOUNT_ROOT: "/mnt/local",
    activeLocalMount: { name: "local" },
  };
  vm.runInNewContext(`${normSrc}\n${guardSrc}`, ctx);

  assert.throws(
    () => ctx.normalizeGuestPath("/mnt/local/secret.txt", { allowLocalMount: false }),
    /mounted local folder.*restricted|not allowed/i
  );
  assert.throws(
    () => ctx.normalizeGuestPath("/home/user/local/secret.txt", { localMountActive: true, allowLocalMount: false }),
    /mounted local folder.*restricted|not allowed/i
  );
  const blockedLocalGuard = ctx.buildGuestPathGuardSh("$1", "/mnt/local/secret.txt", { allowLocalMount: false });
  assert.match(blockedLocalGuard, /Access to mounted local folder is restricted/);
  assert.match(blockedLocalGuard, /exit 1/);

  // Intermediate path segment symlink walk is emitted for nested paths
  const nestedGuard = ctx.buildGuestPathGuardSh("$1", "/home/user/a/b/c.livemd");
  assert.ok(nestedGuard.includes('while [ -n "$_gp_rel" ]; do'));
  assert.ok(nestedGuard.includes('[ -L "$_gp_cur" ]'));
});

test("buildLivebookStartCmd quotes validated origin and exports BEAM allocator and compiler flags", () => {
  const genSrc = extractFunctionSource(appSrc, "function generateBrowserEntropyPayload(");
  const startSrc = extractFunctionSource(appSrc, "function buildLivebookStartCmd(");
  const ctx = {
    crypto: globalThis.crypto,
    Uint8Array,
    Uint32Array,
    Array,
    btoa,
    Math,
    String,
    location: { origin: "https://evil.test/$(id)" },
    guestPkgRelayReady: false,
    shQuote: (v) => `'${String(v).replace(/'/g, "'\\''")}'`,
    BEAM_ERL_OPTIONS: "+fnu +MBas aobf +MHas aobf +MBlmbcs 512 +MHlmbcs 512 +MBsmbcs 128 +MHsmbcs 128",
    DEV_ERL_COMPILER_OPTIONS: "[no_ssa_opt,no_bool_opt,no_bsm_opt,no_share_opt,no_recv_opt,no_postopt,no_throw_opt]",
  };
  vm.runInNewContext(`${genSrc}\n${startSrc}`, ctx);

  // Malicious origin falls back to safe default origin and is shell-quoted
  const cmdEvil = ctx.buildLivebookStartCmd();
  assert.equal(cmdEvil.includes("$(id)"), false);
  assert.ok(cmdEvil.includes("LIVEBOOK_IFRAME_URL='https://livemd.page/livebook/iframe/v6.html'"));
  assert.ok(cmdEvil.includes("ELIXIR_ERL_OPTIONS="));
  assert.ok(cmdEvil.includes("+MBas aobf"));
  assert.ok(cmdEvil.includes("ERL_COMPILER_OPTIONS="));
  assert.ok(cmdEvil.includes("no_ssa_opt"));

  // Valid origin is preserved and shell-quoted
  ctx.location = { origin: "https://staging.livemd.page" };
  const cmdGood = ctx.buildLivebookStartCmd();
  assert.ok(cmdGood.includes("LIVEBOOK_IFRAME_URL='https://staging.livemd.page/livebook/iframe/v6.html'"));
});

test("getCompiledKernelModule uses WebAssembly.compileStreaming when application/wasm is served", async () => {
  const kernelSrc = extractFunctionSource(appSrc, "function getCompiledKernelModule(");
  const validWasmBytes = new Uint8Array([0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00]);
  let streamingCalls = 0;
  let bufferedCalls = 0;

  const kCtx = {
    configuredCpus: 8,
    compiledKernelCache: new Map(),
    sha256Hex: async () => "0".repeat(64),
    Uint8Array,
    Promise,
    fetch: async () =>
      new Response(validWasmBytes, {
        status: 200,
        headers: { "content-type": "application/wasm" },
      }),
    WebAssembly: {
      compileStreaming: async () => {
        streamingCalls++;
        return { streamed: true };
      },
      compile: async () => {
        bufferedCalls++;
        return { buffered: true };
      },
    },
  };
  vm.runInNewContext(kernelSrc, kCtx);

  const mod = await kCtx.getCompiledKernelModule({
    version: "0.4.0",
    kernels: { smp: { url: "https://images.livemd.page/k.wasm", sha256: "a".repeat(64) } },
  });
  assert.deepEqual(mod, { streamed: true });
  assert.equal(streamingCalls, 1);
  assert.equal(bufferedCalls, 0);
});

test("app.js enforces POSIX/OPFS durability, monotonic trust isolation, and performance optimizations", () => {
  // Zero decodeSnapshot main-thread 2 GiB spike; direct raw Uint8Array transfer & LZ4 kwsnap3 suspend
  assert.equal(appSrc.includes("decodeSnapshot"), false, "app.js must not call decodeSnapshot on main thread");
  assert.ok(appSrc.includes("transferRestore: true"));
  assert.ok(appSrc.includes('encodeSnapshot(snap, { format: "kwsnap3", compression: "lz4" })'));

  // Matching HTTP cache partition for background OPFS preboot cache (no double 28 MB download)
  const bgCacheSrc = extractFunctionSource(appSrc, "function scheduleBackgroundOpfsCacheFromUrl(");
  assert.ok(bgCacheSrc.includes('credentials: "same-origin"'));
  assert.equal(bgCacheSrc.includes('credentials: "omit"'), false);

  // Merged post-preboot OPFS mount + entropy + durability flags + symlink guards
  const mountSrc = extractFunctionSource(appSrc, "async function mountOpfsDrivesAfterPreboot(");
  assert.ok(mountSrc.includes("noatime,nodelalloc,commit=1"));
  assert.ok(mountSrc.includes(".livemd_seed_ok"));
  assert.ok(mountSrc.includes("/tmp/livemd_hex_home"));
  assert.ok(mountSrc.includes("/dev/urandom"));
  assert.ok(mountSrc.includes("[ -L /data ]") && mountSrc.includes("[ -L /home/user ]") && mountSrc.includes("[ -L /mnt/local ]"));
  assert.ok(appSrc.includes("chown -hR"));
  assert.equal(appSrc.includes("chown -R"), false, "app.js must never use bare chown -R without -h");

  // Monotonic trust store integration and ephemeral disks when storage is locked
  assert.ok(appSrc.includes("createTrustStore("));
  assert.ok(appSrc.includes("trustStore.markUntrustedImport("));
  assert.ok(appSrc.includes("trustStore.canUsePersistentStorage()"));
  const kernelOptsSrc = extractFunctionSource(appSrc, "function buildKernelOptions(");
  assert.ok(kernelOptsSrc.includes("trustStore.canUsePersistentStorage()"));
  assert.ok(kernelOptsSrc.includes('backend: "idb"'));

  // #key= fragment stripping in same-origin guest mode
  const guestSrc = extractFunctionSource(appSrc, "function startAsP2pGuest(");
  assert.ok(guestSrc.includes("history.replaceState"));

  // Gist API fetch uses redirect: "error"
  const resolveSrc = extractFunctionSource(appSrc, "async function resolveExternalNotebookSource(");
  assert.ok(resolveSrc.includes('redirect: "error"'));

  // OPFS quota pressure helpers wired
  assert.ok(appSrc.includes("checkOpfsQuotaPressure"));
  assert.ok(appSrc.includes("scheduleIdleQuotaSweep"));

  // UI hotpaths: rAF-batched logBoot with DocumentFragment, terminal scrollback cap and cols/rows dedup
  assert.ok(appSrc.includes("createDocumentFragment"));
  assert.ok(appSrc.includes("flushBootLog"));
  assert.ok(appSrc.includes("scrollback: 2000"));
  assert.ok(appSrc.includes("lastCols"));
  assert.ok(appSrc.includes("lastRows"));
  assert.ok(appSrc.includes("scheduleFitActiveTerminal"));

  // Lazy-loaded heavy secondary modules
  for (const modPath of [
    "/export_import.js",
    "/qr_svg.js",
    "/browser_fs.js",
    "/collab/p2p_host.js",
    "/collab/p2p_guest.js",
  ]) {
    assert.ok(appSrc.includes(`import("${modPath}")`), `Expected lazy dynamic import for ${modPath}`);
  }
});

test("outer shell removes BYOK AI Assistant and light/dark theme toggle and updates Livebook v0.19.13 copy", () => {
  assert.equal(fs.existsSync(path.join(PUBLIC_DIR, "ai_assistant.js")), false);
  assert.equal(indexHtml.includes('id="btn-ai"'), false);
  assert.equal(indexHtml.includes('id="ai-drawer"'), false);
  assert.equal(indexHtml.includes('id="btn-theme"'), false);
  assert.equal(appSrc.includes("ai_assistant.js"), false);
  assert.equal(appSrc.includes("applyTheme"), false);
  assert.equal(appSrc.includes("livemd_theme"), false);
  assert.equal(appSrc.includes("v0.19.12"), false);
  assert.ok(appSrc.includes("Livebook v0.19.13"));
  assert.ok(appSrc.includes('localStorage.removeItem("livemd_ai_keys_v1")'));
  assert.ok(appSrc.includes('sessionStorage.removeItem("livemd_ai_keys_v1")'));
});

test("multi-version PostgreSQL (17/18/19): session.js manifest parsing, origin checks, and deterministic disk order", async () => {
  const session = await import(pathToFileURL(path.join(PUBLIC_DIR, "session.js")).href);
  assert.deepEqual([...session.SUPPORTED_PG_MAJORS], [17, 18, 19]);
  assert.equal(session.DEFAULT_PG_MAJOR, 19);
  assert.equal(session.parsePgMajor("19"), 19);
  assert.equal(session.parsePgMajor(18), 18);
  assert.equal(session.parsePgMajor(17), 17);
  assert.equal(session.parsePgMajor(16), null);
  assert.equal(session.parsePgMajor("20"), null);
  assert.equal(session.normalizePgMajor("bad"), 19);

  const allowedProd = ["https://images.livemd.page"];
  const multiManifest = {
    version: "0.3.1",
    defaultPgMajor: 19,
    images: {
      debian: {
        url: "https://images.livemd.page/releases/debian/13.7/debian.erofs",
        sha256: "a".repeat(64),
        bytes: 77791232,
        identity: "distro erofs size=77791232",
      },
      runtime: {
        url: "https://images.livemd.page/releases/runtime/0.3.1/livemd-runtime.erofs",
        sha256: "b".repeat(64),
        bytes: 61677568,
      },
      postgres: {
        url: "https://images.livemd.page/releases/postgres/0.3.1/postgres-17.erofs",
        sha256: "1".repeat(64),
        bytes: 30949376,
      },
      postgres18: {
        url: "https://images.livemd.page/releases/postgres/0.3.1/postgres-18.erofs",
        sha256: "8".repeat(64),
        bytes: 31309824,
      },
      postgres19: {
        url: "https://images.livemd.page/releases/postgres/0.3.1/postgres-19.erofs",
        sha256: "9".repeat(64),
        bytes: 31584256,
      },
    },
    preboot: {
      hasPostgresSlot: true,
      postgresVersions: [17, 18, 19],
      defaultPgMajor: 19,
    },
  };

  assert.equal(session.validateManifestOrigins(multiManifest, allowedProd).ok, true);
  assert.equal(session.getManifestDefaultPgMajor(multiManifest), 19);

  // Reject cross-origin tampering on postgres18 and postgres19 URLs
  for (const field of ["postgres18", "postgres19"]) {
    const tampered = structuredClone(multiManifest);
    tampered.images[field].url = `https://evil.example/${field}.erofs`;
    assert.equal(session.validateManifestOrigins(tampered, allowedProd).ok, false);
  }

  // Preboot restore attaches all 3 PG disks in fixed deterministic order [17, 18, 19] -> wde, wdf, wdg
  const prebootSlots = session.getManifestPostgresSlots(multiManifest, { restoreSnap: { kind: "opfs" } });
  assert.deepEqual(
    prebootSlots.map((s) => [s.major, s.device, s.imageKey]),
    [
      [17, "/dev/wde", "postgres"],
      [18, "/dev/wdf", "postgres18"],
      [19, "/dev/wdg", "postgres19"],
    ]
  );

  // Legacy 5-disk preboot snapshot (hasPostgresSlot: true, no postgresVersions) only attaches PG 17
  const legacyPreboot = structuredClone(multiManifest);
  delete legacyPreboot.preboot.postgresVersions;
  const legacySlots = session.getManifestPostgresSlots(legacyPreboot, { restoreSnap: { kind: "opfs" } });
  assert.deepEqual(
    legacySlots.map((s) => s.major),
    [17]
  );

  // Non-contiguous manifest (postgres19 present without postgres18) stops before the gap
  const gapped = structuredClone(multiManifest);
  delete gapped.images.postgres18;
  assert.deepEqual(
    session.getManifestPostgresSlots(gapped, { restoreSnap: null }).map((s) => s.major),
    [17]
  );

  // buildKernelOptions attaches 3 lazyOpen read-only disks in [17, 18, 19] order and tracks activeVmPostgresMajors
  const buildOptsSrc = extractFunctionSource(appSrc, "function buildKernelOptions(");
  const ctx = {
    configuredWispUrl: "wss://wisp.livemd.page/",
    configuredMac: "02:4c:69:76:65:01",
    configuredDriveGiB: 8,
    activeVmHasPostgresSlot: false,
    activeVmPostgresMajors: [],
    getManifestPostgresSlots: session.getManifestPostgresSlots,
    RUNTIME_CONFIG: { fetchRoutes: undefined },
    setBootHeadline: () => {},
    Number,
    Boolean,
  };
  vm.runInNewContext(buildOptsSrc, ctx);

  const kOpts = ctx.buildKernelOptions({
    manifest: multiManifest,
    cpus: 8,
    restoreSnap: { kind: "opfs" },
  });
  assert.equal(kOpts.disks.length, 6); // runtime + system + drive + pg17 + pg18 + pg19
  assert.equal(kOpts.disks[3].url, multiManifest.images.postgres.url);
  assert.equal(kOpts.disks[3].lazyOpen, true);
  assert.equal(kOpts.disks[3].size, 30949376);
  assert.equal(kOpts.disks[4].url, multiManifest.images.postgres18.url);
  assert.equal(kOpts.disks[4].lazyOpen, true);
  assert.equal(kOpts.disks[4].size, 31309824);
  assert.equal(kOpts.disks[5].url, multiManifest.images.postgres19.url);
  assert.equal(kOpts.disks[5].lazyOpen, true);
  assert.equal(kOpts.disks[5].size, 31584256);
  assert.deepEqual([...ctx.activeVmPostgresMajors], [17, 18, 19]);
  assert.equal(ctx.activeVmHasPostgresSlot, true);

  // Resumed saved session with explicit includePostgresMajors: [17] honors exact slot count
  const savedOnePg = ctx.buildKernelOptions({
    manifest: multiManifest,
    cpus: 8,
    restoreSnap: { kind: "saved" },
    includePostgres: true,
    includePostgresMajors: [17],
  });
  assert.equal(savedOnePg.disks.length, 4);
  assert.deepEqual([...ctx.activeVmPostgresMajors], [17]);
});

test("multi-version PostgreSQL (17/18/19): legacy PG 17 auto-detection, version switching, pg_dump max(from,to), and rollback", async () => {
  const session = await import(pathToFileURL(path.join(PUBLIC_DIR, "session.js")).href);
  const parseSrc = extractFunctionSource(appSrc, "function parsePostgresStatusOutput(");
  const applySrc = extractFunctionSource(appSrc, "function applyPostgresStatusToState(");
  const guardSrc = extractFunctionSource(appSrc, "function buildPgSymlinkGuardSh(");
  const mountSrc = extractFunctionSource(appSrc, "function buildEnsurePgMountSh(");
  const stopSrc = extractFunctionSource(appSrc, "function buildPgStopMajorSh(");
  const stopOthersSrc = extractFunctionSource(appSrc, "function buildStopOtherPgMajorsSh(");
  const statusSrc = extractFunctionSource(appSrc, "async function hostPostgresStatus(");
  const startSrc = extractFunctionSource(appSrc, "async function hostStartPostgres(");
  const stopPgSrc = extractFunctionSource(appSrc, "async function hostStopPostgres(");
  const switchSrc = extractFunctionSource(appSrc, "async function hostSwitchPostgresVersion(");
  const shQuoteSrc = extractFunctionSource(appSrc, "function shQuote(");
  const snippetSrc = extractFunctionSource(appSrc, "function buildPostgresKinoDbSnippet(");

  const execLog = [];
  let mockStatusStdout = [
    "PG_CLUSTER_17=1:40960000",
    "PG_CLUSTER_18=0:0",
    "PG_CLUSTER_19=0:0",
    "PG_AVAIL=1",
    "PG_AVAIL_MAJORS= 17 18 19",
    "PG_RUN=0",
    "PG_ACTIVE_MAJOR=",
    "PG_VERSION=",
  ].join("\n");
  let failRestoreOnce = false;

  const ctx = {
    SUPPORTED_PG_MAJORS: session.SUPPORTED_PG_MAJORS,
    DEFAULT_PG_MAJOR: session.DEFAULT_PG_MAJOR,
    PG_MAJOR_CONFIG: session.PG_MAJOR_CONFIG,
    parsePgMajor: session.parsePgMajor,
    normalizePgMajor: session.normalizePgMajor,
    getManifestDefaultPgMajor: session.getManifestDefaultPgMajor,
    DETECT_POSTGRES_DEVS_SH: "PG17_DEV=/dev/wde; PG18_DEV=/dev/wdf; PG19_DEV=/dev/wdg\n",
    activeManifest: { defaultPgMajor: 19 },
    pgAvailable: false,
    pgRunning: false,
    pgAvailableMajors: [],
    pgSelectedMajor: 19,
    pgRunningMajor: null,
    pgServerVersion: "",
    pgClusters: { 17: { exists: false, sizeBytes: 0 }, 18: { exists: false, sizeBytes: 0 }, 19: { exists: false, sizeBytes: 0 } },
    pgUserSelectedMajor: false,
    vmReady: true,
    vm: {
      exec: async (bin, argv) => {
        const script = argv?.[1] || "";
        execLog.push({ bin, script });
        if (script.includes("PG_AVAIL_MAJORS=")) {
          return { exitCode: 0, stdout: mockStatusStdout, stderr: "" };
        }
        if (script.includes("mktemp /tmp/livemd_pg_migrate.XXXXXX")) {
          return { exitCode: 0, stdout: "DUMP_FILE=/tmp/livemd_pg_migrate.abc123\n", stderr: "" };
        }
        if (failRestoreOnce && script.includes("ON_ERROR_STOP=1")) {
          failRestoreOnce = false;
          return { exitCode: 1, stdout: "", stderr: "ERROR: syntax error during restore" };
        }
        return { exitCode: 0, stdout: "", stderr: "" };
      },
    },
    Array,
    Set,
    Math,
    Number,
    Boolean,
    String,
    RegExp,
    Error,
  };

  vm.runInNewContext(
    [
      shQuoteSrc,
      snippetSrc,
      guardSrc,
      mountSrc,
      stopSrc,
      stopOthersSrc,
      parseSrc,
      applySrc,
      statusSrc,
      startSrc,
      stopPgSrc,
      switchSrc,
    ].join("\n"),
    ctx
  );

  // 1. Legacy PG 17 user auto-detection vs brand-new PG 19 default
  const legacyParsed = ctx.parsePostgresStatusOutput(mockStatusStdout);
  assert.equal(legacyParsed.defaultMajor, 17, "Legacy PG 17 cluster should auto-select PG 17");
  assert.deepEqual([...legacyParsed.availableMajors], [17, 18, 19]);
  assert.equal(legacyParsed.clusters[17].exists, true);

  const brandNewParsed = ctx.parsePostgresStatusOutput(
    [
      "PG_CLUSTER_17=0:0",
      "PG_CLUSTER_18=0:0",
      "PG_CLUSTER_19=0:0",
      "PG_AVAIL=1",
      "PG_AVAIL_MAJORS= 17 18 19",
      "PG_RUN=0",
      "PG_ACTIVE_MAJOR=",
      "PG_VERSION=",
    ].join("\n")
  );
  assert.equal(brandNewParsed.defaultMajor, 19, "Brand-new user should default to PG 19");

  // 2. Symlink security guard blocks symlinked data dirs & untrusted /opt/postgres symlink while allowing root-owned /opt/postgres -> /opt/postgres-19
  const guardSh = ctx.buildPgSymlinkGuardSh(19);
  assert.ok(guardSh.includes('[ -L "/data/databases/postgres/19" ]'));
  assert.ok(guardSh.includes('[ -L "/data/databases/postgres/19/main" ]'));
  assert.ok(guardSh.includes("0:/opt/postgres-17|0:/opt/postgres-18|0:/opt/postgres-19"));

  // 3. Logical migration 17 -> 19 uses Math.max(17, 19) = PG 19 pg_dump, restores with ON_ERROR_STOP=1, leaves PG 17 data dir untouched
  mockStatusStdout = [
    "PG_CLUSTER_17=1:40960000",
    "PG_CLUSTER_18=0:0",
    "PG_CLUSTER_19=0:0",
    "PG_AVAIL=1",
    "PG_AVAIL_MAJORS= 17 18 19",
    "PG_RUN=1",
    "PG_ACTIVE_MAJOR=17",
    "PG_VERSION=17.12",
  ].join("\n");
  execLog.length = 0;
  const upSteps = [];
  const upRes = await ctx.hostSwitchPostgresVersion({
    fromMajor: 17,
    toMajor: 19,
    migrate: true,
    onStep: (s) => upSteps.push(s),
  });
  assert.deepEqual(upSteps, [0, 1, 2, 3]);
  assert.equal(upRes.migrated, true);
  assert.equal(upRes.fromMajor, 17);
  assert.equal(upRes.toMajor, 19);
  const dumpCall17To19 = execLog.find((c) => c.script.includes("pg_dump"));
  assert.ok(dumpCall17To19, "Expected pg_dump call during logical migration");
  assert.ok(dumpCall17To19.script.includes('DUMPER_BIN="/opt/postgres-19/bin/pg_dump"'));
  const restoreCall17To19 = execLog.find((c) => c.script.includes("ON_ERROR_STOP=1"));
  assert.ok(restoreCall17To19, "Expected psql -v ON_ERROR_STOP=1 restore call");
  assert.ok(restoreCall17To19.script.includes('DST_ROOT="/opt/postgres-19"'));
  assert.equal(
    execLog.some((c) => c.script.includes("rm -rf /data/databases/postgres/17")),
    false,
    "Migration must never delete source PG 17 data directory"
  );

  // 4. Downgrade migration 19 -> 18 still uses Math.max(19, 18) = PG 19 pg_dump
  execLog.length = 0;
  await ctx.hostSwitchPostgresVersion({ fromMajor: 19, toMajor: 18, migrate: true });
  const dumpCall19To18 = execLog.find((c) => c.script.includes("pg_dump"));
  assert.ok(dumpCall19To18.script.includes('DUMPER_BIN="/opt/postgres-19/bin/pg_dump"'));

  // 5. Direct switch (migrate: false) skips pg_dump completely
  execLog.length = 0;
  const directRes = await ctx.hostSwitchPostgresVersion({ fromMajor: 19, toMajor: 17, migrate: false });
  assert.equal(directRes.migrated, false);
  assert.equal(directRes.mode, "existing");
  assert.equal(execLog.some((c) => c.script.includes("pg_dump")), false);

  // 6. Rollback automatically restarts source PG 17 if restore into PG 19 fails
  execLog.length = 0;
  failRestoreOnce = true;
  await assert.rejects(
    () => ctx.hostSwitchPostgresVersion({ fromMajor: 17, toMajor: 19, migrate: true }),
    /restored PostgreSQL 17/
  );
  const rollbackCall = execLog.find((c) => c.script.includes('"/data/databases/postgres/17/main" || true'));
  assert.ok(rollbackCall, "Failed migration after stopping source must restart source PG 17");

  // 7. Dynamic KinoDB snippet reflects selected major version
  assert.ok(ctx.buildPostgresKinoDbSnippet(19).includes("Local PostgreSQL 19"));
  assert.ok(ctx.buildPostgresKinoDbSnippet(18).includes("Local PostgreSQL 18"));

  // 8. UI stays strictly inside #pg-block in Settings modal with ZERO new topbar buttons
  const topbarHtml = indexHtml.slice(indexHtml.indexOf("<header id=\"topbar\""), indexHtml.indexOf("</header>"));
  assert.equal(topbarHtml.includes("pg-"), false, "Topbar must contain ZERO PostgreSQL buttons");
  const pgBlockStart = indexHtml.indexOf('id="pg-block"');
  const pgBlockSlice = indexHtml.slice(pgBlockStart, indexHtml.indexOf('id="seg-cpus"', pgBlockStart));
  assert.ok(pgBlockSlice.includes("PostgreSQL (Opt-In Add-On)"));
  assert.ok(pgBlockSlice.includes('id="seg-pg-major"'));
  assert.ok(pgBlockSlice.includes('data-pg-major="19"'));
  assert.ok(pgBlockSlice.includes('data-pg-major="18"'));
  assert.ok(pgBlockSlice.includes('data-pg-major="17"'));
  assert.ok(pgBlockSlice.includes('id="btn-pg-toggle"'));
  assert.ok(pgBlockSlice.includes('id="btn-pg-snippet"'));
});
