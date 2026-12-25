#!/usr/bin/env node
// ============================================================================
// Build self-contained Cloudflare Workers Assets staging and prod bundles
//   --env prod     -> .dist-prod (livemd.page) + .dist-live-prod (live.livemd.page)
//   --env staging  -> .dist-staging (staging.livemd.page) + .dist-live-staging (live-staging.livemd.page)
//   --all          -> builds both prod and staging
// ============================================================================
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const scriptsDir = path.dirname(fileURLToPath(import.meta.url));
const defaultRepoRoot = path.resolve(scriptsDir, "..");

export const ENV_CONFIGS = Object.freeze({
  prod: Object.freeze({
    env: "prod",
    siteOutName: ".dist-prod",
    liveOutName: ".dist-live-prod",
    imagesOrigin: "https://images.livemd.page",
    imagesBase: "https://images.livemd.page/v1",
    manifestUrl: "https://images.livemd.page/manifest.json",
    wispUrl: "wss://wisp.livemd.page/",
    collabUrl: "wss://collab.livemd.page",
    shareOrigin: "https://live.livemd.page",
    siteOrigin: "https://livemd.page",
    sandboxOrigin: "https://sandbox.livemd.page",
    primaryOrigin: "https://livemd.page",
    allowIndexing: true,
  }),
  staging: Object.freeze({
    env: "staging",
    siteOutName: ".dist-staging",
    liveOutName: ".dist-live-staging",
    imagesOrigin: "https://images-staging.livemd.page",
    imagesBase: "https://images-staging.livemd.page/v1",
    manifestUrl: "https://images-staging.livemd.page/manifest.json",
    wispUrl: "wss://wisp-staging.livemd.page/",
    collabUrl: "wss://collab-staging.livemd.page",
    shareOrigin: "https://live-staging.livemd.page",
    siteOrigin: "https://staging.livemd.page",
    sandboxOrigin: "https://sandbox-staging.livemd.page",
    primaryOrigin: "https://staging.livemd.page",
    allowIndexing: false,
  }),
});

export const PROD_ROBOTS_TXT = "User-agent: *\nAllow: /\nDisallow: /livebook/\n";
export const DISALLOW_ROBOTS_TXT = "User-agent: *\nDisallow: /\n";
export const WHITELISTED_EXTERNAL_SPECIFIERS = new Set(["/unkernel/dist/web.mjs"]);

const EXCLUDED_PUBLIC_TOP_LEVEL = new Set([
  "share.html",
  "share_viewer.js",
  "distros",
  "unkernel",
]);

const EXCLUDED_UNKERNEL_EXACT_PATHS = new Set([
  "cli.mjs",
  "node.mjs",
  "_chunks/node.mjs",
  "_chunks/cli-imports.mjs",
  "kwvk-naga.wasm",
  "virgl.wasm",
  "virgl.mjs",
]);

export const LIVE_BUNDLE_REQUIRED_FILES = Object.freeze([
  "share.html",
  "share_viewer.js",
  "sw.js",
  "bridge/livebook_bridge.js",
  "bridge/ws_shim.js",
  "collab/p2p_guest.js",
  "collab/p2p_mux.js",
  "config.js",
  "favicon.svg",
  "terms.html",
]);

export const LIVE_BUNDLE_OPTIONAL_FILES = Object.freeze([
  "og-image.png",
]);

// Strip JS comments and template literal bodies (preserving newlines) so
// embedded code or HTML strings never look like static import statements.
function stripCommentsAndTemplates(source) {
  let out = "";
  const n = source.length;
  let i = 0;
  while (i < n) {
    const ch = source[i];
    const next = i + 1 < n ? source[i + 1] : "";
    if (ch === "/" && next === "/") {
      i += 2;
      while (i < n && source[i] !== "\n") i++;
      continue;
    }
    if (ch === "/" && next === "*") {
      i += 2;
      while (i < n && !(source[i] === "*" && source[i + 1] === "/")) {
        if (source[i] === "\n") out += "\n";
        i++;
      }
      i += 2;
      out += " ";
      continue;
    }
    if (ch === "'" || ch === '"') {
      const quote = ch;
      out += ch;
      i++;
      while (i < n) {
        const c = source[i];
        out += c;
        i++;
        if (c === "\\" && i < n) {
          out += source[i];
          i++;
          continue;
        }
        if (c === quote) break;
      }
      continue;
    }
    if (ch === "`") {
      out += '""';
      i++;
      let exprDepth = 0;
      while (i < n) {
        const c = source[i];
        if (c === "\\" && i + 1 < n) {
          if (source[i + 1] === "\n") out += "\n";
          i += 2;
          continue;
        }
        if (exprDepth === 0 && c === "$" && source[i + 1] === "{") {
          exprDepth = 1;
          i += 2;
          continue;
        }
        if (exprDepth > 0) {
          if (c === "{") exprDepth++;
          else if (c === "}") exprDepth--;
          else if (c === "\n") out += "\n";
          i++;
          continue;
        }
        if (c === "`") {
          i++;
          break;
        }
        if (c === "\n") out += "\n";
        i++;
      }
      continue;
    }
    out += ch;
    i++;
  }
  return out;
}

const STATIC_IMPORT_RE =
  /(?:^|[;\n])\s*import(?!\s*\()\s+(?:(?:type\s+)?[A-Za-z0-9_$,\s*{}]+\s+from\s+)?(["'])([^"'\n]+)\1/g;
const STATIC_EXPORT_FROM_RE =
  /(?:^|[;\n])\s*export\s+(?:\*(?:\s+as\s+[A-Za-z_$][\w$]*)?|\{[\s\S]*?\})\s+from\s+(["'])([^"'\n]+)\1/g;

function toPosix(relPath) {
  return String(relPath || "").split(path.sep).join("/");
}

export function parseStaticImports(source) {
  const cleaned = stripCommentsAndTemplates(String(source || ""));
  const specs = [];
  const seen = new Set();
  for (const re of [STATIC_IMPORT_RE, STATIC_EXPORT_FROM_RE]) {
    re.lastIndex = 0;
    let m;
    while ((m = re.exec(cleaned)) !== null) {
      const spec = m[2];
      if (!seen.has(spec)) {
        seen.add(spec);
        specs.push(spec);
      }
    }
  }
  return specs;
}

function resolvePublicSpec(publicDir, fromRel, spec) {
  if (spec.startsWith("/")) {
    const targetRel = spec.replace(/^\/+/, "");
    return { targetRel, absPath: path.join(publicDir, targetRel), isRootAbsolute: true };
  }
  if (spec.startsWith("./") || spec.startsWith("../")) {
    const absPath = path.resolve(path.dirname(path.join(publicDir, fromRel)), spec);
    const targetRel = toPosix(path.relative(publicDir, absPath));
    return { targetRel, absPath, isRootAbsolute: false };
  }
  return { targetRel: null, absPath: null, isRootAbsolute: false };
}

export function computeImportClosure(
  publicDir,
  entryRel,
  {
    allowRootAbsolute = true,
    skipSpecifiers = WHITELISTED_EXTERNAL_SPECIFIERS,
  } = {}
) {
  const visited = new Set();
  const ordered = [];
  const errors = [];

  function visit(rel) {
    if (visited.has(rel)) return;
    const abs = path.join(publicDir, rel);
    if (!fs.existsSync(abs)) {
      errors.push(`Missing module in import closure (${rel})`);
      return;
    }
    visited.add(rel);
    ordered.push(rel);
    if (rel.startsWith("vendor/")) return;

    const src = fs.readFileSync(abs, "utf8");
    for (const spec of parseStaticImports(src)) {
      if (skipSpecifiers && skipSpecifiers.has(spec)) continue;
      if (spec.startsWith("/unkernel/")) continue;
      const resolved = resolvePublicSpec(publicDir, rel, spec);
      if (!resolved.targetRel) continue;
      if (resolved.isRootAbsolute && !allowRootAbsolute) {
        errors.push(`Root-absolute specifier not allowed in closure (${rel} -> ${spec})`);
        continue;
      }
      if (resolved.targetRel.startsWith("..")) {
        errors.push(`Import escapes public directory (${rel} -> ${spec})`);
        continue;
      }
      visit(resolved.targetRel);
    }
  }

  visit(toPosix(entryRel));
  return { files: ordered, errors };
}

export function injectModulePreloads(html, moduleRelPaths) {
  const toInject = [];
  for (const rel of moduleRelPaths || []) {
    const href = `/${toPosix(rel).replace(/^\/+/, "")}`;
    if (html.includes(`href="${href}"`) || html.includes(`href='${href}'`)) continue;
    toInject.push(`  <link rel="modulepreload" href="${href}" />`);
  }
  if (toInject.length === 0) return html;
  const block = `${toInject.join("\n")}\n`;
  if (/<\/head>/i.test(html)) {
    return html.replace(/<\/head>/i, `${block}</head>`);
  }
  return `${block}${html}`;
}

export function isJunkEntry(name) {
  const base = path.posix.basename(String(name || "").replace(/\\/g, "/"));
  return (
    base === ".git" ||
    base === ".DS_Store" ||
    base.endsWith(".map") ||
    base.endsWith(".d.ts") ||
    base.endsWith(".d.mts") ||
    base.endsWith(".tsbuildinfo")
  );
}

/**
 * Return true when a relative path inside `unkernel/dist/` should be excluded
 * from browser Cloudflare Workers Assets bundles.
 *
 * Strips ~3 MB of Node/CLI, TypeScript declaration, source map, and GPU/Vulkan
 * files unused by headless browser Linux Livebook.
 */
export function isExcludedUnkernelPath(relPath) {
  const norm = String(relPath || "")
    .replace(/\\/g, "/")
    .replace(/^\.\/+/, "")
    .replace(/^\/+/, "");
  if (!norm) return true;
  if (EXCLUDED_UNKERNEL_EXACT_PATHS.has(norm)) return true;
  const parts = norm.split("/");
  for (const part of parts) {
    if (isJunkEntry(part)) return true;
  }
  return false;
}

export function generateRuntimeConfigJs(envCfg, { liveViewer = false } = {}) {
  const payload = liveViewer
    ? {
        env: envCfg.env,
        collabUrl: envCfg.collabUrl,
        shareOrigin: envCfg.shareOrigin,
        siteOrigin: envCfg.siteOrigin,
      }
    : {
        env: envCfg.env,
        imagesOrigin: envCfg.imagesOrigin,
        imagesBase: envCfg.imagesBase,
        manifestUrl: envCfg.manifestUrl,
        wispUrl: envCfg.wispUrl,
        collabUrl: envCfg.collabUrl,
        shareOrigin: envCfg.shareOrigin,
        siteOrigin: envCfg.siteOrigin,
        sandboxOrigin: envCfg.sandboxOrigin,
        primaryOrigin: envCfg.primaryOrigin,
      };
  return `window.__LIVEMD_CONFIG__ = ${JSON.stringify(payload, null, 2)};\n`;
}

export function generateSiteHeaders(envCfg) {
  const robotsLine = envCfg.allowIndexing ? "" : "  X-Robots-Tag: noindex, nofollow\n";
  return `/*
  Strict-Transport-Security: max-age=31536000; includeSubDomains; preload
  Cross-Origin-Opener-Policy: same-origin
  Cross-Origin-Embedder-Policy: require-corp
  Cross-Origin-Resource-Policy: same-origin
  X-Content-Type-Options: nosniff
  X-Frame-Options: SAMEORIGIN
  Content-Security-Policy: frame-ancestors 'self'; object-src 'none'; base-uri 'self'
  Referrer-Policy: strict-origin-when-cross-origin
${robotsLine}
/
  Cache-Control: no-cache

/index.html
  Cache-Control: no-cache

/terms
  Cache-Control: no-cache

/terms/
  Cache-Control: no-cache

/terms.html
  Cache-Control: no-cache

/privacy
  Cache-Control: no-cache

/privacy/
  Cache-Control: no-cache

/abuse
  Cache-Control: no-cache

/abuse/
  Cache-Control: no-cache

/sw.js
  Cache-Control: no-cache, no-store, must-revalidate

/runtime_config.js
  Cache-Control: no-cache

/version.json
  Cache-Control: no-cache, no-store, must-revalidate

/og-image.png
  ! Cross-Origin-Resource-Policy
  Cross-Origin-Resource-Policy: cross-origin
  Cache-Control: public, max-age=86400
`;
}

export function generateLiveViewerHeaders() {
  return `/*
  Strict-Transport-Security: max-age=31536000; includeSubDomains; preload
  X-Robots-Tag: noindex, nofollow
  X-Content-Type-Options: nosniff
  X-Frame-Options: SAMEORIGIN
  Content-Security-Policy: frame-ancestors 'self'; object-src 'none'; base-uri 'self'
  Referrer-Policy: strict-origin-when-cross-origin
  Cross-Origin-Resource-Policy: same-origin

/
  Cache-Control: no-cache

/share.html
  Cache-Control: no-cache

/terms
  Cache-Control: no-cache

/terms/
  Cache-Control: no-cache

/terms.html
  Cache-Control: no-cache

/privacy
  Cache-Control: no-cache

/privacy/
  Cache-Control: no-cache

/abuse
  Cache-Control: no-cache

/abuse/
  Cache-Control: no-cache

/sw.js
  Cache-Control: no-cache, no-store, must-revalidate

/runtime_config.js
  Cache-Control: no-cache

/og-image.png
  ! Cross-Origin-Resource-Policy
  Cross-Origin-Resource-Policy: cross-origin
  Cache-Control: public, max-age=86400
`;
}

function ensureRuntimeConfigScript(html) {
  if (/runtime_config\.js/.test(html)) {
    return html;
  }
  if (/<\/head>/i.test(html)) {
    return html.replace(/<\/head>/i, '  <script src="/runtime_config.js"></script>\n</head>');
  }
  return `<script src="/runtime_config.js"></script>\n${html}`;
}

function prepareSiteHtml(rawHtml, envCfg, appPreloadFiles = []) {
  let html = rawHtml;
  if (envCfg.env === "staging") {
    html = html.replaceAll("https://livemd.page/", `${envCfg.siteOrigin}/`);
    html = html.replaceAll("https://images.livemd.page", envCfg.imagesOrigin);
  }
  html = injectModulePreloads(html, appPreloadFiles);
  return ensureRuntimeConfigScript(html);
}

function prepareShareHtml(rawHtml, envCfg) {
  let html = rawHtml;
  if (envCfg.env === "staging") {
    html = html.replaceAll("https://live.livemd.page/", `${envCfg.shareOrigin}/`);
    html = html.replaceAll("https://livemd.page/", `${envCfg.siteOrigin}/`);
  }
  return ensureRuntimeConfigScript(html);
}

function copyFilteredDir(srcDir, dstDir, { excludeTopLevel = new Set(), filterRelPath = null, relPrefix = "" } = {}) {
  fs.mkdirSync(dstDir, { recursive: true });
  for (const entry of fs.readdirSync(srcDir, { withFileTypes: true })) {
    const relPath = relPrefix ? `${relPrefix}/${entry.name}` : entry.name;
    if (
      isJunkEntry(entry.name) ||
      (!relPrefix && excludeTopLevel.has(entry.name)) ||
      (filterRelPath && filterRelPath(relPath))
    ) {
      continue;
    }
    const srcPath = path.join(srcDir, entry.name);
    const dstPath = path.join(dstDir, entry.name);
    if (entry.isDirectory()) {
      copyFilteredDir(srcPath, dstPath, { filterRelPath, relPrefix: relPath });
    } else if (entry.isFile()) {
      fs.copyFileSync(srcPath, dstPath);
    }
  }
}

function walkStats(dir) {
  let files = 0;
  let bytes = 0;
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const p = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      const sub = walkStats(p);
      files += sub.files;
      bytes += sub.bytes;
    } else if (entry.isFile()) {
      files += 1;
      bytes += fs.statSync(p).size;
    }
  }
  return { files, bytes };
}

function formatBytes(n) {
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KiB`;
  return `${(n / (1024 * 1024)).toFixed(2)} MiB`;
}

function resolveUnkernelDistDir(repoRoot, publicDir, explicitDir = null) {
  const candidates = [
    explicitDir,
    process.env.UNKERNEL_DIST_DIR,
    process.env.UNKERNEL_DIR ? path.join(process.env.UNKERNEL_DIR, "dist") : null,
    path.join(publicDir, "unkernel", "dist"),
    path.join(repoRoot, "node_modules", "unkernel", "dist"),
  ].filter(Boolean);
  for (const dir of candidates) {
    if (fs.existsSync(dir)) return dir;
  }
  throw new Error(
    `Missing unkernel/dist directory (checked ${candidates.join(", ")})`
  );
}

export function buildEnvBundles(
  envName,
  {
    repoRoot = defaultRepoRoot,
    publicDir = path.join(repoRoot, "public"),
    unkernelDistDir = null,
    allowMissingLiveFiles = false,
  } = {}
) {
  if (!Object.hasOwn(ENV_CONFIGS, envName)) {
    throw new Error(`Unsupported env "${envName}". Expected "prod" or "staging".`);
  }
  const envCfg = ENV_CONFIGS[envName];
  if (!fs.existsSync(publicDir)) {
    throw new Error(`Missing public directory (${publicDir})`);
  }
  const resolvedUnkernelDist = resolveUnkernelDistDir(repoRoot, publicDir, unkernelDistDir);

  const siteOutDir = path.join(repoRoot, envCfg.siteOutName);
  const liveOutDir = path.join(repoRoot, envCfg.liveOutName);

  let appPreloadFiles = [];
  if (fs.existsSync(path.join(publicDir, "app.js"))) {
    const appClosure = computeImportClosure(publicDir, "app.js", { allowRootAbsolute: true });
    if (appClosure.errors.length > 0) {
      throw new Error(`app.js import closure failed (${appClosure.errors.join("; ")})`);
    }
    appPreloadFiles = appClosure.files;
  }

  // ---- 1. Build main site bundle (.dist-prod / .dist-staging) ----
  fs.rmSync(siteOutDir, { recursive: true, force: true });
  fs.mkdirSync(siteOutDir, { recursive: true });

  copyFilteredDir(publicDir, siteOutDir, {
    excludeTopLevel: EXCLUDED_PUBLIC_TOP_LEVEL,
  });

  const indexSrc = path.join(publicDir, "index.html");
  if (!fs.existsSync(indexSrc)) {
    throw new Error(`Missing required site entrypoint (${indexSrc})`);
  }
  const siteIndexHtml = prepareSiteHtml(
    fs.readFileSync(indexSrc, "utf8"),
    envCfg,
    appPreloadFiles
  );
  fs.writeFileSync(path.join(siteOutDir, "index.html"), siteIndexHtml);

  // Copy stripped unkernel/dist (~3 MB dead Node/CLI/GPU/map/d.mts files removed)
  const siteUnkernelDst = path.join(siteOutDir, "unkernel", "dist");
  copyFilteredDir(resolvedUnkernelDist, siteUnkernelDst, {
    filterRelPath: isExcludedUnkernelPath,
  });

  // Ensure fzstd.mjs is present in vendor/ even on fresh checkouts without prepare_pages
  const vendorFzstdDst = path.join(siteOutDir, "vendor", "fzstd.mjs");
  if (!fs.existsSync(vendorFzstdDst)) {
    const fzstdSrc = path.join(repoRoot, "node_modules", "fzstd", "esm", "index.mjs");
    if (fs.existsSync(fzstdSrc)) {
      fs.mkdirSync(path.dirname(vendorFzstdDst), { recursive: true });
      fs.copyFileSync(fzstdSrc, vendorFzstdDst);
    }
  }

  fs.writeFileSync(
    path.join(siteOutDir, "runtime_config.js"),
    generateRuntimeConfigJs(envCfg, { liveViewer: false })
  );
  fs.writeFileSync(
    path.join(siteOutDir, "robots.txt"),
    envCfg.allowIndexing ? PROD_ROBOTS_TXT : DISALLOW_ROBOTS_TXT
  );
  fs.writeFileSync(path.join(siteOutDir, "_headers"), generateSiteHeaders(envCfg));

  // ---- 2. Build zero-Wasm live viewer bundle (.dist-live-prod / .dist-live-staging) ----
  fs.rmSync(liveOutDir, { recursive: true, force: true });
  fs.mkdirSync(liveOutDir, { recursive: true });

  let liveBundleFiles = [...LIVE_BUNDLE_REQUIRED_FILES];
  if (fs.existsSync(path.join(publicDir, "share_viewer.js"))) {
    const shareClosure = computeImportClosure(publicDir, "share_viewer.js", {
      allowRootAbsolute: true,
    });
    if (shareClosure.errors.length === 0) {
      liveBundleFiles = Array.from(
        new Set([
          ...liveBundleFiles,
          ...shareClosure.files.filter((rel) => !rel.startsWith("unkernel/")),
        ])
      );
    }
  }

  const missingLiveFiles = [];
  for (const relFile of liveBundleFiles) {
    const src = path.join(publicDir, relFile);
    if (!fs.existsSync(src)) {
      missingLiveFiles.push(relFile);
      continue;
    }
    const dst = path.join(liveOutDir, relFile);
    fs.mkdirSync(path.dirname(dst), { recursive: true });
    if (relFile === "share.html") {
      const prepared = prepareShareHtml(fs.readFileSync(src, "utf8"), envCfg);
      fs.writeFileSync(dst, prepared);
    } else {
      fs.copyFileSync(src, dst);
    }
  }

  if (missingLiveFiles.length > 0 && !allowMissingLiveFiles) {
    throw new Error(
      `Missing required live viewer files in public/ (${missingLiveFiles.join(", ")})`
    );
  }

  for (const relFile of LIVE_BUNDLE_OPTIONAL_FILES) {
    const src = path.join(publicDir, relFile);
    if (fs.existsSync(src)) {
      const dst = path.join(liveOutDir, relFile);
      fs.mkdirSync(path.dirname(dst), { recursive: true });
      fs.copyFileSync(src, dst);
    }
  }

  fs.writeFileSync(
    path.join(liveOutDir, "runtime_config.js"),
    generateRuntimeConfigJs(envCfg, { liveViewer: true })
  );
  fs.writeFileSync(path.join(liveOutDir, "robots.txt"), DISALLOW_ROBOTS_TXT);
  fs.writeFileSync(path.join(liveOutDir, "_headers"), generateLiveViewerHeaders());

  return {
    env: envName,
    siteOutDir,
    liveOutDir,
    appPreloadFiles,
    liveBundleFiles,
    siteStats: walkStats(siteOutDir),
    liveStats: walkStats(liveOutDir),
    missingLiveFiles,
  };
}

export function parseCliArgs(argv) {
  const envs = [];
  let buildAll = false;
  let allowMissingLiveFiles = false;

  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === "--all") {
      buildAll = true;
    } else if (arg === "--allow-missing-live") {
      allowMissingLiveFiles = true;
    } else if (arg === "--env") {
      const next = argv[++i];
      if (!next) throw new Error("Missing value after --env (expected prod or staging)");
      envs.push(next.trim().toLowerCase());
    } else if (arg.startsWith("--env=")) {
      envs.push(arg.slice("--env=".length).trim().toLowerCase());
    } else if (arg === "-h" || arg === "--help") {
      return { help: true, envs: [], allowMissingLiveFiles };
    } else {
      throw new Error(`Unknown CLI argument "${arg}"`);
    }
  }

  if (buildAll || envs.length === 0) {
    return { help: false, envs: ["prod", "staging"], allowMissingLiveFiles };
  }

  const deduped = [];
  for (const env of envs) {
    if (!Object.hasOwn(ENV_CONFIGS, env)) {
      throw new Error(`Unsupported --env "${env}". Expected "prod" or "staging".`);
    }
    if (!deduped.includes(env)) deduped.push(env);
  }
  return { help: false, envs: deduped, allowMissingLiveFiles };
}

export function buildDist(argv = process.argv.slice(2), options = {}) {
  const parsed = parseCliArgs(argv);
  if (parsed.help) {
    console.log("Usage node scripts/build_dist.mjs [--env prod | --env staging | --all]");
    return [];
  }
  const results = [];
  for (const envName of parsed.envs) {
    const res = buildEnvBundles(envName, {
      ...options,
      allowMissingLiveFiles: options.allowMissingLiveFiles ?? parsed.allowMissingLiveFiles,
    });
    results.push(res);
    console.log(
      `[build_dist] ${ENV_CONFIGS[envName].siteOutName} -> ${res.siteStats.files} files (${formatBytes(res.siteStats.bytes)}) at ${res.siteOutDir}`
    );
    console.log(
      `[build_dist] ${ENV_CONFIGS[envName].liveOutName} -> ${res.liveStats.files} files (${formatBytes(res.liveStats.bytes)}) at ${res.liveOutDir}`
    );
  }
  return results;
}

const isMainEntry =
  typeof process !== "undefined" &&
  process.argv[1] &&
  path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);

if (isMainEntry) {
  try {
    buildDist(process.argv.slice(2));
  } catch (err) {
    console.error("[build_dist] FAILED", err?.message || err);
    process.exit(1);
  }
}
