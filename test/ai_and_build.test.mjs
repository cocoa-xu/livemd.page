import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

import {
  ENV_CONFIGS,
  isExcludedUnkernelPath,
  generateRuntimeConfigJs,
  buildEnvBundles,
} from "../scripts/build_dist.mjs";

import {
  STRIP_SECTIONS,
  stripCustomSections,
  parseWasmSections,
  sha256Hex,
} from "../scripts/build_standalone_wasm.mjs";

const testDir = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(testDir, "..");

// ============================================================================
// 1. Dist Builder (isExcludedUnkernelPath & Split Staging/Prod/Live Bundles)
// ============================================================================

test("isExcludedUnkernelPath strips dead unkernel files and keeps browser runtime files", () => {
  const excluded = [
    "cli.mjs",
    "node.mjs",
    "_chunks/node.mjs",
    "_chunks/cli-imports.mjs",
    "web.d.mts",
    "node.d.mts",
    "_chunks/index.d.mts",
    "kwvk-naga.wasm",
    "virgl.wasm",
    "virgl.mjs",
    ".DS_Store",
    "_chunks/.DS_Store",
    "web.mjs.map",
  ];
  for (const rel of excluded) {
    assert.equal(isExcludedUnkernelPath(rel), true, `Expected excluded (${rel})`);
  }

  const kept = [
    "web.mjs",
    "_chunks/shared.mjs",
    "_chunks/core.mjs",
    "_chunks/client.mjs",
    "_chunks/rolldown-runtime.mjs",
    "unkernel.wasm",
  ];
  for (const rel of kept) {
    assert.equal(isExcludedUnkernelPath(rel), false, `Expected kept (${rel})`);
  }
});

test("buildEnvBundles builds isolated prod, staging, and zero-Wasm live viewer bundles", () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "livemd-dist-test-"));
  try {
    const pub = path.join(tmp, "public");
    const unk = path.join(pub, "unkernel", "dist");
    fs.mkdirSync(path.join(unk, "_chunks"), { recursive: true });
    fs.mkdirSync(path.join(pub, "bridge"), { recursive: true });
    fs.mkdirSync(path.join(pub, "collab"), { recursive: true });

    // Fixture public files
    fs.writeFileSync(path.join(pub, "index.html"), "<html><head></head><body>https://livemd.page/</body></html>");
    fs.writeFileSync(path.join(pub, "share.html"), "<html><head></head><body>https://live.livemd.page/</body></html>");
    fs.writeFileSync(path.join(pub, "share_viewer.js"), "// share viewer");
    fs.writeFileSync(path.join(pub, "sw.js"), "// sw");
    fs.writeFileSync(path.join(pub, "config.js"), "// config");
    fs.writeFileSync(path.join(pub, "favicon.svg"), "<svg></svg>");
    fs.writeFileSync(path.join(pub, "terms.html"), "<html>terms</html>");
    fs.writeFileSync(path.join(pub, "bridge", "livebook_bridge.js"), "// bridge");
    fs.writeFileSync(path.join(pub, "bridge", "ws_shim.js"), "// ws");
    fs.writeFileSync(path.join(pub, "collab", "p2p_guest.js"), "// guest");
    fs.writeFileSync(path.join(pub, "collab", "p2p_mux.js"), "// mux");

    // Fixture unkernel files (kept + dead)
    fs.writeFileSync(path.join(unk, "web.mjs"), "// web");
    fs.writeFileSync(path.join(unk, "unkernel.wasm"), "wasm");
    fs.writeFileSync(path.join(unk, "_chunks", "shared.mjs"), "// shared");
    fs.writeFileSync(path.join(unk, "cli.mjs"), "// dead");
    fs.writeFileSync(path.join(unk, "node.mjs"), "// dead");
    fs.writeFileSync(path.join(unk, "_chunks", "node.mjs"), "// dead");
    fs.writeFileSync(path.join(unk, "web.d.mts"), "// dead");
    fs.writeFileSync(path.join(unk, "kwvk-naga.wasm"), "dead");
    fs.writeFileSync(path.join(unk, "virgl.wasm"), "dead");
    fs.writeFileSync(path.join(unk, "virgl.mjs"), "dead");

    const prod = buildEnvBundles("prod", { repoRoot: tmp, publicDir: pub });
    const staging = buildEnvBundles("staging", { repoRoot: tmp, publicDir: pub });

    // Site bundle checks
    assert.equal(fs.existsSync(path.join(prod.siteOutDir, "unkernel", "dist", "web.mjs")), true);
    assert.equal(fs.existsSync(path.join(prod.siteOutDir, "unkernel", "dist", "unkernel.wasm")), true);
    assert.equal(fs.existsSync(path.join(prod.siteOutDir, "unkernel", "dist", "cli.mjs")), false);
    assert.equal(fs.existsSync(path.join(prod.siteOutDir, "unkernel", "dist", "kwvk-naga.wasm")), false);
    assert.equal(fs.existsSync(path.join(prod.siteOutDir, "unkernel", "dist", "virgl.wasm")), false);
    assert.equal(fs.existsSync(path.join(prod.siteOutDir, "share.html")), false);

    // Runtime config & robots/headers checks
    const prodRc = fs.readFileSync(path.join(prod.siteOutDir, "runtime_config.js"), "utf8");
    assert.match(prodRc, /"env": "prod"/);
    assert.match(prodRc, /https:\/\/images\.livemd\.page\/manifest\.json/);
    assert.match(prodRc, /wss:\/\/wisp\.livemd\.page\//);
    assert.match(prodRc, /wss:\/\/collab\.livemd\.page/);
    assert.match(prodRc, /https:\/\/live\.livemd\.page/);

    const stagingRc = fs.readFileSync(path.join(staging.siteOutDir, "runtime_config.js"), "utf8");
    assert.match(stagingRc, /"env": "staging"/);
    assert.match(stagingRc, /https:\/\/images-staging\.livemd\.page\/manifest\.json/);
    assert.match(stagingRc, /wss:\/\/wisp-staging\.livemd\.page\//);
    assert.match(stagingRc, /wss:\/\/collab-staging\.livemd\.page/);
    assert.match(stagingRc, /https:\/\/live-staging\.livemd\.page/);
    assert.match(stagingRc, /https:\/\/staging\.livemd\.page/);

    assert.match(fs.readFileSync(path.join(prod.siteOutDir, "robots.txt"), "utf8"), /Allow: \//);
    assert.match(fs.readFileSync(path.join(staging.siteOutDir, "robots.txt"), "utf8"), /Disallow: \//);
    assert.match(
      fs.readFileSync(path.join(staging.siteOutDir, "_headers"), "utf8"),
      /X-Robots-Tag: noindex, nofollow/
    );
    assert.equal(
      fs.readFileSync(path.join(prod.siteOutDir, "_headers"), "utf8").includes("X-Robots-Tag"),
      false
    );

    // Zero-Wasm live viewer checks
    assert.equal(fs.existsSync(path.join(prod.liveOutDir, "share.html")), true);
    assert.equal(fs.existsSync(path.join(prod.liveOutDir, "share_viewer.js")), true);
    assert.equal(fs.existsSync(path.join(prod.liveOutDir, "unkernel")), false);
    const liveHeaders = fs.readFileSync(path.join(prod.liveOutDir, "_headers"), "utf8");
    assert.match(liveHeaders, /X-Robots-Tag: noindex, nofollow/);
    assert.equal(liveHeaders.includes("Cross-Origin-Embedder-Policy"), false);
    assert.match(fs.readFileSync(path.join(prod.liveOutDir, "robots.txt"), "utf8"), /Disallow: \//);

    // Runtime config helper export sanity
    assert.match(generateRuntimeConfigJs(ENV_CONFIGS.prod), /window\.__LIVEMD_CONFIG__/);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

// ============================================================================
// 2. Standalone Wasm Section Stripper & Declarative Wrangler Configs
// ============================================================================

function makeCustomSection(name, payloadBytes) {
  const nameBytes = new TextEncoder().encode(name);
  const bodyLen = 1 + nameBytes.length + payloadBytes.length;
  return new Uint8Array([0x00, bodyLen, nameBytes.length, ...nameBytes, ...payloadBytes]);
}

test("stripCustomSections strips initrd/name/smp patch while preserving required sections", () => {
  const header = new Uint8Array([0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00]);
  const s1 = makeCustomSection("unkernel.initrd", [1, 2, 3]);
  const s2 = makeCustomSection("name", [4, 5]);
  const s3 = makeCustomSection("unkernel.cmdline", [6, 7]);
  const wasm = new Uint8Array(header.length + s1.length + s2.length + s3.length);
  let off = 0;
  for (const p of [header, s1, s2, s3]) {
    wasm.set(p, off);
    off += p.length;
  }

  const { bytes, stripped } = stripCustomSections(wasm, STRIP_SECTIONS);
  assert.equal(stripped.length, 2);
  const remaining = parseWasmSections(bytes);
  assert.deepEqual(
    remaining.map((s) => s.name),
    ["unkernel.cmdline"]
  );
  assert.equal(sha256Hex(bytes).length, 64);
});

function parseJsonc(filePath) {
  const raw = fs.readFileSync(filePath, "utf8");
  const stripped = raw.replace(/^\s*\/\/.*$/gm, "");
  return JSON.parse(stripped);
}

test("wrangler configs are valid JSONC with zero account_id and expected routing", () => {
  const prod = parseJsonc(path.join(repoRoot, "wrangler.jsonc"));
  const staging = parseJsonc(path.join(repoRoot, "wrangler.staging.jsonc"));
  const liveProd = parseJsonc(path.join(repoRoot, "wrangler.live-prod.jsonc"));
  const liveStaging = parseJsonc(path.join(repoRoot, "wrangler.live-staging.jsonc"));

  for (const cfg of [prod, staging, liveProd, liveStaging]) {
    assert.equal(cfg.account_id, undefined);
  }

  assert.equal(prod.name, "livemd-page");
  assert.equal(prod.main, "site-worker.js");
  assert.equal(prod.routes[0].pattern, "livemd.page");
  assert.equal(prod.vars.ALLOW_INDEXING, "1");
  assert.equal(prod.assets.directory, "./.dist-prod");

  assert.equal(staging.name, "livemd-page-staging");
  assert.equal(staging.main, "site-worker.js");
  assert.equal(staging.routes[0].pattern, "staging.livemd.page");
  assert.equal(staging.assets.directory, "./.dist-staging");

  assert.equal(liveProd.name, "livemd-page-live");
  assert.equal(liveProd.main, "share-worker.js");
  assert.equal(liveProd.routes[0].pattern, "live.livemd.page");
  assert.equal(liveProd.assets.directory, "./.dist-live-prod");
  assert.equal(liveProd.assets.html_handling, "none");

  assert.equal(liveStaging.name, "livemd-page-live-staging");
  assert.equal(liveStaging.main, "share-worker.js");
  assert.equal(liveStaging.routes[0].pattern, "live-staging.livemd.page");
  assert.equal(liveStaging.assets.directory, "./.dist-live-staging");
  assert.equal(liveStaging.assets.html_handling, "none");
});

// ============================================================================
// 3. Removal Regression Guards (BYOK AI Assistant & Outer Shell Theme Toggle)
// ============================================================================

test("BYOK AI Assistant is completely removed while legacy key cleanup and pkg_proxy remain intact", () => {
  assert.equal(
    fs.existsSync(path.join(repoRoot, "public", "ai_assistant.js")),
    false,
    "public/ai_assistant.js must not exist"
  );

  const indexHtml = fs.readFileSync(path.join(repoRoot, "public", "index.html"), "utf8");
  const appCss = fs.readFileSync(path.join(repoRoot, "public", "app.css"), "utf8");
  const appJs = fs.readFileSync(path.join(repoRoot, "public", "app.js"), "utf8");
  const swJs = fs.readFileSync(path.join(repoRoot, "public", "sw.js"), "utf8");
  const shareHtml = fs.readFileSync(path.join(repoRoot, "public", "share.html"), "utf8");
  const shareViewerJs = fs.readFileSync(path.join(repoRoot, "public", "share_viewer.js"), "utf8");

  for (const forbidden of ['id="btn-ai"', 'id="ai-drawer"', 'id="ai-mount"', 'id="btn-ai-close"', 'id="btn-theme"']) {
    assert.equal(indexHtml.includes(forbidden), false, `index.html must not contain ${forbidden}`);
  }
  assert.equal(appCss.includes(".ai-drawer"), false);
  assert.equal(appCss.includes(".ai-mount"), false);
  assert.equal(appCss.includes('[data-theme="dark"]'), false);

  assert.equal(appJs.includes("ai_assistant.js"), false);
  assert.equal(appJs.includes("createAiAssistant"), false);
  assert.equal(appJs.includes("applyTheme"), false);
  assert.equal(appJs.includes("btn-theme"), false);
  assert.equal(appJs.includes("livemd_theme"), false);
  assert.equal(swJs.includes("/ai_assistant.js"), false);

  // Share viewer outer shell stays cleanly matched to Livebook light UI
  assert.equal(shareHtml.includes('id="btn-theme"'), false);
  assert.equal(shareHtml.includes('[data-theme="dark"]'), false);
  assert.equal(shareViewerJs.includes("applyTheme"), false);
  assert.equal(shareViewerJs.includes("livemd_theme"), false);

  // Defensive startup scrub for returning 0.3.0 users remains intact
  assert.ok(appJs.includes('localStorage.removeItem("livemd_ai_keys_v1")'));
  assert.ok(appJs.includes('sessionStorage.removeItem("livemd_ai_keys_v1")'));

  // Package mirror proxy and PostgreSQL 17 remain intact
  assert.ok(appJs.includes("attachPkgProxy("));
  assert.ok(appJs.includes("hostStartPostgres"));
});
