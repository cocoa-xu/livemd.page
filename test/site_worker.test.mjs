import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

import siteWorker, { isAbuseBlocked as isSiteAbuseBlocked } from "../site-worker.js";
import shareWorker, { isAbuseBlocked as isShareAbuseBlocked } from "../share-worker.js";
import {
  buildEnvBundles,
  generateLiveViewerHeaders,
  generateSiteHeaders,
  parseStaticImports,
  computeImportClosure,
  injectModulePreloads,
} from "../scripts/build_dist.mjs";
import vm from "node:vm";
import { pathToFileURL } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(__dirname, "..");

function createMockAssets(files) {
  const fetchedUrls = [];
  return {
    fetchedUrls,
    async fetch(req) {
      const url = new URL(req.url);
      fetchedUrls.push(url.pathname);
      const entry = files[url.pathname];
      if (!entry) return new Response("Not Found", { status: 404 });
      return new Response(entry.body, {
        status: entry.status ?? 200,
        headers: {
          "Content-Type": entry.contentType,
          ...(entry.headers || {}),
        },
      });
    },
  };
}

function createSiteEnv(extra = {}) {
  return {
    ...extra,
    ASSETS: createMockAssets({
      "/": {
        body: "<!doctype html><title>livemd.page</title>",
        contentType: "text/html; charset=utf-8",
      },
      "/index.html": {
        body: "<!doctype html><title>livemd.page</title>",
        contentType: "text/html; charset=utf-8",
      },
      "/terms.html": {
        body: "<!doctype html><title>livemd.page Terms</title>",
        contentType: "text/html; charset=utf-8",
      },
      "/app.js": {
        body: "console.log('livemd');",
        contentType: "application/javascript; charset=utf-8",
      },
      "/og-image.png": {
        body: "PNGDATA",
        contentType: "image/png",
        headers: {
          "Cross-Origin-Resource-Policy": "cross-origin",
          "Cache-Control": "public, max-age=86400",
        },
      },
    }),
  };
}

function createShareEnv(extra = {}) {
  return {
    ...extra,
    ASSETS: createMockAssets({
      "/share.html": {
        body: "<!doctype html><title>livemd.page Live Share</title>",
        contentType: "text/html; charset=utf-8",
      },
      "/terms.html": {
        body: "<!doctype html><title>livemd.page Terms</title>",
        contentType: "text/html; charset=utf-8",
      },
      "/sw.js": {
        body: "// sw",
        contentType: "application/javascript; charset=utf-8",
      },
      "/og-image.png": {
        body: "PNGDATA",
        contentType: "image/png",
      },
    }),
  };
}

test("site-worker.js redirects plain HTTP to HTTPS (301) with HSTS and skips localhost", async () => {
  const env = createSiteEnv({ ALLOW_INDEXING: "1" });

  const httpRes = await siteWorker.fetch(
    new Request("http://livemd.page/?notebook=demo"),
    env
  );
  assert.equal(httpRes.status, 301);
  assert.equal(httpRes.headers.get("Location"), "https://livemd.page/?notebook=demo");
  assert.match(httpRes.headers.get("Strict-Transport-Security") || "", /max-age=31536000/);

  const localRes = await siteWorker.fetch(new Request("http://localhost:8787/"), env);
  assert.equal(localRes.status, 200);
});

test("site-worker.js enforces security headers, staging noindex vs prod ALLOW_INDEXING=1, and /og-image.png CORP", async () => {
  const stagingEnv = createSiteEnv();
  const stagingHome = await siteWorker.fetch(
    new Request("https://staging.livemd.page/"),
    stagingEnv
  );
  assert.equal(stagingHome.status, 200);
  assert.equal(stagingHome.headers.get("X-Robots-Tag"), "noindex, nofollow");
  assert.equal(
    stagingHome.headers.get("Strict-Transport-Security"),
    "max-age=31536000; includeSubDomains; preload"
  );
  assert.equal(stagingHome.headers.get("X-Frame-Options"), "SAMEORIGIN");
  assert.equal(stagingHome.headers.get("X-Content-Type-Options"), "nosniff");
  assert.equal(
    stagingHome.headers.get("Content-Security-Policy"),
    "frame-ancestors 'self'; object-src 'none'; base-uri 'self'"
  );
  assert.equal(stagingHome.headers.get("Cross-Origin-Opener-Policy"), "same-origin");
  assert.equal(stagingHome.headers.get("Cross-Origin-Embedder-Policy"), "require-corp");
  assert.equal(stagingHome.headers.get("Cross-Origin-Resource-Policy"), "same-origin");

  const prodEnv = createSiteEnv({ ALLOW_INDEXING: "1" });
  const prodHome = await siteWorker.fetch(new Request("https://livemd.page/"), prodEnv);
  assert.equal(prodHome.status, 200);
  assert.equal(prodHome.headers.get("X-Robots-Tag"), null);
  assert.equal(prodHome.headers.get("X-Frame-Options"), "SAMEORIGIN");

  const ogRes = await siteWorker.fetch(
    new Request("https://livemd.page/og-image.png"),
    prodEnv
  );
  assert.equal(ogRes.status, 200);
  assert.equal(ogRes.headers.get("Cross-Origin-Resource-Policy"), "cross-origin");
  assert.equal(ogRes.headers.get("X-Content-Type-Options"), "nosniff");
});

test("site-worker.js guards /livebook and /livebook/* with 503 no-store HTML guard page", async () => {
  const prodEnv = createSiteEnv({ ALLOW_INDEXING: "1" });

  for (const url of [
    "https://livemd.page/livebook",
    "https://livemd.page/livebook/",
    "https://livemd.page/livebook/sessions/abc12345",
  ]) {
    const res = await siteWorker.fetch(new Request(url), prodEnv);
    assert.equal(res.status, 503, `Expected 503 for ${url}`);
    assert.equal(res.headers.get("Cache-Control"), "no-store");
    assert.equal(res.headers.get("X-Robots-Tag"), "noindex, nofollow");
    assert.equal(res.headers.get("Content-Type"), "text/html; charset=utf-8");
    assert.equal(res.headers.get("X-Frame-Options"), "SAMEORIGIN");
    const html = await res.text();
    assert.match(html, /Service Worker/i);
    assert.match(html, /href="\/"/);
  }
  assert.equal(prodEnv.ASSETS.fetchedUrls.length, 0);

  const headRes = await siteWorker.fetch(
    new Request("https://livemd.page/livebook/", { method: "HEAD" }),
    prodEnv
  );
  assert.equal(headRes.status, 503);
  assert.equal(await headRes.text(), "");
});

test("site-worker.js serves /terms, /terms/, and /terms.html under both asset layouts", async () => {
  const htmlOnlyEnv = createSiteEnv();
  for (const p of ["/terms", "/terms/", "/terms.html"]) {
    const res = await siteWorker.fetch(
      new Request(`https://staging.livemd.page${p}`),
      htmlOnlyEnv
    );
    assert.equal(res.status, 200);
    assert.equal(res.headers.get("X-Robots-Tag"), "noindex, nofollow");
    assert.equal(res.headers.get("Cache-Control"), "no-cache");
    assert.equal(res.headers.get("Cross-Origin-Opener-Policy"), "same-origin");
    assert.match(await res.text(), /livemd\.page Terms/);
  }

  const autoSlashEnv = {
    ALLOW_INDEXING: "1",
    ASSETS: createMockAssets({
      "/terms": {
        body: "<!doctype html><title>livemd.page Terms</title>",
        contentType: "text/html; charset=utf-8",
      },
    }),
  };
  const autoRes = await siteWorker.fetch(
    new Request("https://livemd.page/terms"),
    autoSlashEnv
  );
  assert.equal(autoRes.status, 200);
  assert.equal(autoRes.headers.get("X-Robots-Tag"), null);
  assert.deepEqual(autoSlashEnv.ASSETS.fetchedUrls, ["/terms"]);

  const postRes = await siteWorker.fetch(
    new Request("https://livemd.page/terms", { method: "POST" }),
    autoSlashEnv
  );
  assert.equal(postRes.status, 405);
  assert.equal(postRes.headers.get("Allow"), "GET, HEAD");
});

test("share-worker.js serves /, /index.html, /share, /share.html, and /s/<roomId> with 200 OK no-store and no COOP/COEP", async () => {
  const env = createShareEnv({ ALLOW_INDEXING: "1" });

  for (const p of [
    "/",
    "/index.html",
    "/share",
    "/share.html",
    "/s/room_abc123456789",
    "/s/room_abc123456789/",
  ]) {
    const res = await shareWorker.fetch(new Request(`https://live.livemd.page${p}`), env);
    assert.equal(res.status, 200, `Expected 200 for ${p}`);
    assert.equal(res.headers.get("Location"), null);
    assert.equal(res.headers.get("Cache-Control"), "no-store");
    assert.equal(res.headers.get("X-Robots-Tag"), "noindex, nofollow");
    assert.equal(res.headers.get("X-Frame-Options"), "SAMEORIGIN");
    assert.equal(res.headers.get("X-Content-Type-Options"), "nosniff");
    assert.equal(
      res.headers.get("Content-Security-Policy"),
      "frame-ancestors 'self'; object-src 'none'; base-uri 'self'"
    );
    assert.match(res.headers.get("Strict-Transport-Security") || "", /max-age=31536000/);
    assert.equal(res.headers.get("Cross-Origin-Opener-Policy"), null);
    assert.equal(res.headers.get("Cross-Origin-Embedder-Policy"), null);
    assert.equal(res.headers.get("Cross-Origin-Resource-Policy"), "same-origin");
    assert.match(await res.text(), /livemd\.page Live Share/);
  }
});

test("share-worker.js handles HTTP->HTTPS 301, /livebook/* 503 guard, /terms, /og-image.png, 404, and 405", async () => {
  const env = createShareEnv();

  const httpRes = await shareWorker.fetch(
    new Request("http://live.livemd.page/s/room_abc123456789"),
    env
  );
  assert.equal(httpRes.status, 301);
  assert.equal(httpRes.headers.get("Location"), "https://live.livemd.page/s/room_abc123456789");
  assert.match(httpRes.headers.get("Strict-Transport-Security") || "", /max-age=31536000/);

  const guardRes = await shareWorker.fetch(
    new Request("https://live.livemd.page/livebook/sessions/abc12345"),
    env
  );
  assert.equal(guardRes.status, 503);
  assert.equal(guardRes.headers.get("Cache-Control"), "no-store");
  assert.equal(guardRes.headers.get("X-Robots-Tag"), "noindex, nofollow");
  assert.equal(guardRes.headers.get("Content-Type"), "text/html; charset=utf-8");

  const termsRes = await shareWorker.fetch(new Request("https://live.livemd.page/terms"), env);
  assert.equal(termsRes.status, 200);
  assert.equal(termsRes.headers.get("Cache-Control"), "no-cache");
  assert.equal(termsRes.headers.get("X-Robots-Tag"), "noindex, nofollow");
  assert.match(await termsRes.text(), /livemd\.page Terms/);

  const ogRes = await shareWorker.fetch(
    new Request("https://live.livemd.page/og-image.png"),
    env
  );
  assert.equal(ogRes.status, 200);
  assert.equal(ogRes.headers.get("Cross-Origin-Resource-Policy"), "cross-origin");

  const swRes = await shareWorker.fetch(new Request("https://live.livemd.page/sw.js"), env);
  assert.equal(swRes.status, 200);
  assert.equal(swRes.headers.get("Cross-Origin-Resource-Policy"), "same-origin");

  const shortRoom = await shareWorker.fetch(
    new Request("https://live.livemd.page/s/short"),
    env
  );
  assert.equal(shortRoom.status, 404);
  assert.equal(shortRoom.headers.get("X-Robots-Tag"), "noindex, nofollow");
  assert.equal(shortRoom.headers.get("Cross-Origin-Resource-Policy"), "same-origin");

  const postRes = await shareWorker.fetch(
    new Request("https://live.livemd.page/s/room_abc123456789", { method: "POST" }),
    env
  );
  assert.equal(postRes.status, 405);
  assert.equal(postRes.headers.get("Allow"), "GET, HEAD");
  assert.equal(postRes.headers.get("Cross-Origin-Resource-Policy"), "same-origin");
});

test("site-worker.js redirects /s/<roomId> off main site to live share origin (302) and wrangler configs include /terms/ and /s/*", async () => {
  const prodEnv = createSiteEnv({ ALLOW_INDEXING: "1" });
  for (const p of ["/s/room_abc123456789", "/s/room_abc123456789/"]) {
    const res = await siteWorker.fetch(new Request(`https://livemd.page${p}`), prodEnv);
    assert.equal(res.status, 302, `Expected 302 for ${p}`);
    assert.equal(res.headers.get("Location"), "https://live.livemd.page/s/room_abc123456789");
    assert.equal(res.headers.get("Cache-Control"), "no-store");
    assert.equal(res.headers.get("X-Robots-Tag"), "noindex, nofollow");
    assert.equal(res.headers.get("Cross-Origin-Resource-Policy"), "same-origin");
  }
  assert.equal(prodEnv.ASSETS.fetchedUrls.length, 0);

  const stagingEnv = createSiteEnv();
  const stagingRes = await siteWorker.fetch(
    new Request("https://staging.livemd.page/s/room_abc123456789"),
    stagingEnv
  );
  assert.equal(stagingRes.status, 302);
  assert.equal(
    stagingRes.headers.get("Location"),
    "https://live-staging.livemd.page/s/room_abc123456789"
  );

  const customEnv = createSiteEnv({ SHARE_ORIGIN: "https://custom-live.example.com/" });
  const customRes = await siteWorker.fetch(
    new Request("https://livemd.page/s/room_1234567890"),
    customEnv
  );
  assert.equal(customRes.status, 302);
  assert.equal(
    customRes.headers.get("Location"),
    "https://custom-live.example.com/s/room_1234567890"
  );

  // Room IDs shorter than 12 chars MUST NOT match unified SHARE_PATH_RE ({12,64})
  for (const shortRoom of ["/s/room1234", "/s/12345678901"]) {
    const shortRes = await siteWorker.fetch(
      new Request(`https://livemd.page${shortRoom}`),
      prodEnv
    );
    assert.equal(shortRes.status, 404, `Expected 404 for short room path ${shortRoom}`);
  }

  const postShare = await siteWorker.fetch(
    new Request("https://livemd.page/s/room_abc123456789", { method: "POST" }),
    prodEnv
  );
  assert.equal(postShare.status, 405);
  assert.equal(postShare.headers.get("Allow"), "GET, HEAD");

  // Wrangler configs must route policy, runtime_config, security.txt, robots.txt, and /s/* through site-worker.js first
  const parseJsonc = (file) =>
    JSON.parse(fs.readFileSync(path.join(repoRoot, file), "utf8").replace(/^\s*\/\/.*$/gm, ""));
  for (const cfgFile of ["wrangler.jsonc", "wrangler.staging.jsonc"]) {
    const cfg = parseJsonc(cfgFile);
    for (const requiredRoute of [
      "/runtime_config.js",
      "/terms/",
      "/privacy",
      "/privacy/",
      "/abuse",
      "/abuse/",
      "/robots.txt",
      "/.well-known/security.txt",
      "/s/*",
    ]) {
      assert.ok(
        cfg.assets.run_worker_first.includes(requiredRoute),
        `${cfgFile} missing ${requiredRoute}`
      );
    }
    assert.ok(cfg.vars.SANDBOX_HOSTS, `${cfgFile} missing SANDBOX_HOSTS`);
    assert.ok(cfg.vars.SANDBOX_ORIGIN, `${cfgFile} missing SANDBOX_ORIGIN`);
    assert.ok(cfg.vars.PRIMARY_ORIGIN, `${cfgFile} missing PRIMARY_ORIGIN`);
    assert.equal(
      cfg.routes.some((r) => String(r.pattern || "").startsWith("sandbox")),
      false,
      `${cfgFile} must keep sandbox route commented out until DNS is configured`
    );
  }
  for (const liveCfgFile of ["wrangler.live-prod.jsonc", "wrangler.live-staging.jsonc"]) {
    const liveCfg = parseJsonc(liveCfgFile);
    assert.equal(liveCfg.assets.run_worker_first, true, `${liveCfgFile} must set run_worker_first true`);
  }
});

test("build_dist.mjs sets CORP same-origin on live viewer _headers and rewrites staging images manifest preload", () => {
  const liveHeaders = generateLiveViewerHeaders();
  assert.match(liveHeaders, /Cross-Origin-Resource-Policy:\s*same-origin/);
  assert.match(
    liveHeaders,
    /\/og-image\.png\s+!\s*Cross-Origin-Resource-Policy\s+Cross-Origin-Resource-Policy:\s*cross-origin/
  );

  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "livemd-build-sec-"));
  try {
    const pub = path.join(tmp, "public");
    const unk = path.join(pub, "unkernel", "dist");
    fs.mkdirSync(unk, { recursive: true });
    fs.mkdirSync(path.join(pub, "bridge"), { recursive: true });
    fs.mkdirSync(path.join(pub, "collab"), { recursive: true });

    fs.writeFileSync(
      path.join(pub, "index.html"),
      '<html><head><link rel="preload" href="https://images.livemd.page/manifest.json" as="fetch" crossorigin /></head><body>https://livemd.page/</body></html>'
    );
    fs.writeFileSync(path.join(pub, "share.html"), "<html><head></head><body>ok</body></html>");
    fs.writeFileSync(path.join(pub, "share_viewer.js"), "// share");
    fs.writeFileSync(path.join(pub, "sw.js"), "// sw");
    fs.writeFileSync(path.join(pub, "config.js"), "// cfg");
    fs.writeFileSync(path.join(pub, "favicon.svg"), "<svg></svg>");
    fs.writeFileSync(path.join(pub, "terms.html"), "<html>terms</html>");
    fs.writeFileSync(path.join(pub, "bridge", "livebook_bridge.js"), "// bridge");
    fs.writeFileSync(path.join(pub, "bridge", "ws_shim.js"), "// shim");
    fs.writeFileSync(path.join(pub, "collab", "p2p_guest.js"), "// guest");
    fs.writeFileSync(path.join(pub, "collab", "p2p_mux.js"), "// mux");
    fs.writeFileSync(path.join(unk, "web.mjs"), "// web");

    const staging = buildEnvBundles("staging", { repoRoot: tmp, publicDir: pub });
    const stagingHtml = fs.readFileSync(path.join(staging.siteOutDir, "index.html"), "utf8");
    assert.match(stagingHtml, /https:\/\/images-staging\.livemd\.page\/manifest\.json/);
    assert.equal(stagingHtml.includes("https://images.livemd.page"), false);

    const prod = buildEnvBundles("prod", { repoRoot: tmp, publicDir: pub });
    const prodHtml = fs.readFileSync(path.join(prod.siteOutDir, "index.html"), "utf8");
    assert.match(prodHtml, /https:\/\/images\.livemd\.page\/manifest\.json/);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test("public/_headers includes HSTS, XFO, CSP, /og-image.png cross-origin CORP, policy no-cache, and no-store on /sw.js & /version.json", () => {
  const content = fs.readFileSync(path.join(repoRoot, "public", "_headers"), "utf8");
  assert.match(content, /Strict-Transport-Security:\s*max-age=31536000; includeSubDomains; preload/);
  assert.match(content, /X-Frame-Options:\s*SAMEORIGIN/);
  assert.match(
    content,
    /Content-Security-Policy:\s*frame-ancestors 'self'; object-src 'none'; base-uri 'self'/
  );
  assert.match(
    content,
    /\/og-image\.png\s+!\s*Cross-Origin-Resource-Policy\s+Cross-Origin-Resource-Policy:\s*cross-origin\s+Cache-Control:\s*public, max-age=86400/
  );
  assert.match(content, /\/sw\.js\s+Cache-Control:\s*no-cache, no-store, must-revalidate/);
  assert.match(content, /\/version\.json\s+Cache-Control:\s*no-cache, no-store, must-revalidate/);
  for (const route of ["/runtime_config.js", "/terms", "/terms/", "/terms.html", "/privacy", "/privacy/", "/abuse", "/abuse/"]) {
    assert.ok(content.includes(`${route}\n  Cache-Control: no-cache`), `public/_headers missing ${route}`);
  }
  const prodHeaders = generateSiteHeaders({ allowIndexing: true });
  const liveHeaders = generateLiveViewerHeaders();
  for (const route of ["/privacy", "/privacy/", "/abuse", "/abuse/", "/runtime_config.js"]) {
    assert.ok(prodHeaders.includes(`${route}\n  Cache-Control: no-cache`), `site _headers missing ${route}`);
    assert.ok(liveHeaders.includes(`${route}\n  Cache-Control: no-cache`), `live _headers missing ${route}`);
  }
});

test("site-worker.js and share-worker.js fail closed on trailing-dot FQDN hostnames with 404/405 and full security headers", async () => {
  const assertFullSecurityHeaders = (res, label, { expectCoopCoep = false } = {}) => {
    assert.equal(res.headers.get("X-Robots-Tag"), "noindex, nofollow", label);
    assert.match(res.headers.get("Strict-Transport-Security") || "", /max-age=31536000/, label);
    assert.equal(res.headers.get("X-Content-Type-Options"), "nosniff", label);
    assert.equal(res.headers.get("X-Frame-Options"), "SAMEORIGIN", label);
    assert.match(res.headers.get("Content-Security-Policy") || "", /frame-ancestors 'self'/, label);
    assert.equal(res.headers.get("Referrer-Policy"), "strict-origin-when-cross-origin", label);
    assert.equal(res.headers.get("Cross-Origin-Resource-Policy"), "same-origin", label);
    assert.equal(res.headers.get("Cache-Control"), "no-store", label);
    if (expectCoopCoep) {
      assert.equal(res.headers.get("Cross-Origin-Opener-Policy"), "same-origin", label);
      assert.equal(res.headers.get("Cross-Origin-Embedder-Policy"), "require-corp", label);
    }
  };

  const siteEnv = createSiteEnv({ ALLOW_INDEXING: "1" });
  for (const badUrl of [
    "https://livemd.page./",
    "https://livemd.page./app.js",
    "https://sandbox.livemd.page./",
    "http://livemd.page./",
  ]) {
    const getRes = await siteWorker.fetch(new Request(badUrl, { method: "GET" }), siteEnv);
    assert.equal(getRes.status, 404, `site GET ${badUrl}`);
    assertFullSecurityHeaders(getRes, `site GET ${badUrl}`, { expectCoopCoep: true });

    const headRes = await siteWorker.fetch(new Request(badUrl, { method: "HEAD" }), siteEnv);
    assert.equal(headRes.status, 404, `site HEAD ${badUrl}`);
    assertFullSecurityHeaders(headRes, `site HEAD ${badUrl}`, { expectCoopCoep: true });

    const postRes = await siteWorker.fetch(new Request(badUrl, { method: "POST" }), siteEnv);
    assert.equal(postRes.status, 405, `site POST ${badUrl}`);
    assert.equal(postRes.headers.get("Allow"), "GET, HEAD");
    assertFullSecurityHeaders(postRes, `site POST ${badUrl}`, { expectCoopCoep: true });
  }
  assert.equal(siteEnv.ASSETS.fetchedUrls.length, 0);

  const shareEnv = createShareEnv();
  for (const badUrl of [
    "https://live.livemd.page./",
    "https://live.livemd.page./s/room_abc123456789",
    "https://live-staging.livemd.page./share_viewer.js",
    "http://live.livemd.page./",
  ]) {
    const getRes = await shareWorker.fetch(new Request(badUrl, { method: "GET" }), shareEnv);
    assert.equal(getRes.status, 404, `share GET ${badUrl}`);
    assertFullSecurityHeaders(getRes, `share GET ${badUrl}`);

    const postRes = await shareWorker.fetch(new Request(badUrl, { method: "POST" }), shareEnv);
    assert.equal(postRes.status, 405, `share POST ${badUrl}`);
    assert.equal(postRes.headers.get("Allow"), "GET, HEAD");
    assertFullSecurityHeaders(postRes, `share POST ${badUrl}`);
  }
  assert.equal(shareEnv.ASSETS.fetchedUrls.length, 0);
});

test("site-worker.js and share-worker.js enforce HTTP 451 abuse blocklist via KV and BLOCKED_ROOM_IDS CSV with fail-open on KV error", async () => {
  const KV_BLOCKED = "room_kv_blocked_1234";
  const ENV_BLOCKED = "room_env_blocked_567";
  const ALLOWED_ROOM = "room_allowed_1234567";

  const kvCalls = [];
  const mockKv = {
    async get(key, opts) {
      kvCalls.push({ key, opts });
      return key === `room:${KV_BLOCKED}` ? JSON.stringify({ reason: "abuse" }) : null;
    },
  };

  const siteEnv = createSiteEnv({
    ALLOW_INDEXING: "1",
    ABUSE_BLOCKLIST: mockKv,
    BLOCKED_ROOM_IDS: ` ${ENV_BLOCKED} , other_room_123456 `,
  });

  for (const blockedUrl of [
    `https://livemd.page/s/${KV_BLOCKED}`,
    `https://livemd.page/s/${KV_BLOCKED}/`,
    `https://livemd.page/s/${ENV_BLOCKED}`,
    `https://livemd.page/?join=${KV_BLOCKED}`,
    `https://livemd.page/index.html?join=${ENV_BLOCKED}`,
  ]) {
    const res = await siteWorker.fetch(new Request(blockedUrl), siteEnv);
    assert.equal(res.status, 451, `Expected 451 on site ${blockedUrl}`);
    assert.equal(res.headers.get("Content-Type"), "text/html; charset=utf-8");
    assert.equal(res.headers.get("Cache-Control"), "no-store");
    assert.equal(res.headers.get("X-Robots-Tag"), "noindex, nofollow");
    const html = await res.text();
    assert.ok(html.includes("Acceptable Use Policy violation"));
    assert.ok(html.includes("abuse@livemd.page"));
  }
  assert.equal(siteEnv.ASSETS.fetchedUrls.length, 0);

  const siteHead451 = await siteWorker.fetch(
    new Request(`https://livemd.page/s/${KV_BLOCKED}`, { method: "HEAD" }),
    siteEnv
  );
  assert.equal(siteHead451.status, 451);
  assert.equal(await siteHead451.text(), "");

  const siteAllowed = await siteWorker.fetch(
    new Request(`https://livemd.page/s/${ALLOWED_ROOM}`),
    siteEnv
  );
  assert.equal(siteAllowed.status, 302);

  const shareEnv = createShareEnv({
    ABUSE_BLOCKLIST: mockKv,
    BLOCKED_ROOM_IDS: ENV_BLOCKED,
  });
  for (const blockedUrl of [
    `https://live.livemd.page/s/${KV_BLOCKED}`,
    `https://live.livemd.page/s/${KV_BLOCKED}/`,
    `https://live.livemd.page/s/${ENV_BLOCKED}`,
    `https://live.livemd.page/?join=${KV_BLOCKED}`,
    `https://live.livemd.page/share?join=${ENV_BLOCKED}`,
    `https://live.livemd.page/share.html?join=${KV_BLOCKED}`,
    `https://live.livemd.page/?room=${ENV_BLOCKED}`,
  ]) {
    const res = await shareWorker.fetch(new Request(blockedUrl), shareEnv);
    assert.equal(res.status, 451, `Expected 451 on share ${blockedUrl}`);
    assert.equal(res.headers.get("Content-Type"), "text/html; charset=utf-8");
    assert.equal(res.headers.get("Cache-Control"), "no-store");
    assert.equal(res.headers.get("X-Robots-Tag"), "noindex, nofollow");
    assert.ok((await res.text()).includes("abuse@livemd.page"));
  }
  assert.equal(shareEnv.ASSETS.fetchedUrls.length, 0);
  assert.ok(
    kvCalls.some((c) => c.key === `room:${KV_BLOCKED}` && c.opts?.cacheTtl === 60),
    "KV lookup must pass cacheTtl 60"
  );

  const shareAllowed = await shareWorker.fetch(
    new Request(`https://live.livemd.page/s/${ALLOWED_ROOM}`),
    shareEnv
  );
  assert.equal(shareAllowed.status, 200);

  // Transient KV outage fails open cleanly
  const failingKvEnv = createShareEnv({
    ABUSE_BLOCKLIST: {
      async get() {
        throw new Error("KV timeout");
      },
    },
  });
  const siteFailOpen = await isSiteAbuseBlocked(failingKvEnv, "room", ALLOWED_ROOM);
  assert.equal(siteFailOpen.blocked, false);
  assert.equal(siteFailOpen.error, true);
  const shareFailOpen = await isShareAbuseBlocked(failingKvEnv, "room", ALLOWED_ROOM);
  assert.equal(shareFailOpen.blocked, false);
  assert.equal(shareFailOpen.error, true);
  const resFailOpen = await shareWorker.fetch(
    new Request(`https://live.livemd.page/s/${ALLOWED_ROOM}`),
    failingKvEnv
  );
  assert.equal(resFailOpen.status, 200);
});

test("site-worker.js and share-worker.js serve RFC 9116 security.txt, dynamic robots.txt, /privacy & /abuse, and avoid fallback fetch on 304", async () => {
  const prodEnv = createSiteEnv({ ALLOW_INDEXING: "1" });
  const stagingEnv = createSiteEnv();

  // 1. security.txt on site-worker.js
  const prodSec = await siteWorker.fetch(
    new Request("https://livemd.page/.well-known/security.txt"),
    prodEnv
  );
  assert.equal(prodSec.status, 200);
  assert.equal(prodSec.headers.get("Content-Type"), "text/plain; charset=utf-8");
  assert.equal(prodSec.headers.get("Cache-Control"), "public, max-age=3600");
  assert.equal(prodSec.headers.get("X-Robots-Tag"), null);
  const secBody = await prodSec.text();
  assert.ok(secBody.includes("Contact: mailto:security@livemd.page\n"));
  assert.ok(secBody.includes("Contact: https://github.com/cocoa-xu/livemd.page/security/advisories/new\n"));
  assert.ok(secBody.includes("Canonical: https://livemd.page/.well-known/security.txt\n"));
  assert.ok(secBody.includes("Policy: https://livemd.page/terms\n"));

  const stgSec = await siteWorker.fetch(
    new Request("https://staging.livemd.page/.well-known/security.txt"),
    stagingEnv
  );
  assert.equal(stgSec.status, 200);
  assert.equal(stgSec.headers.get("X-Robots-Tag"), "noindex, nofollow");

  const postSec = await siteWorker.fetch(
    new Request("https://livemd.page/.well-known/security.txt", { method: "POST" }),
    prodEnv
  );
  assert.equal(postSec.status, 405);

  // 2. robots.txt dynamic per host
  const prodRobots = await siteWorker.fetch(new Request("https://livemd.page/robots.txt"), prodEnv);
  assert.equal(prodRobots.status, 200);
  assert.equal(prodRobots.headers.get("X-Robots-Tag"), null);
  assert.equal(await prodRobots.text(), "User-agent: *\nAllow: /\nDisallow: /livebook/\n");

  const stgRobots = await siteWorker.fetch(
    new Request("https://staging.livemd.page/robots.txt"),
    stagingEnv
  );
  assert.equal(stgRobots.status, 200);
  assert.equal(stgRobots.headers.get("X-Robots-Tag"), "noindex, nofollow");
  assert.equal(await stgRobots.text(), "User-agent: *\nDisallow: /\n");

  // 3. Direct 200 OK /privacy, /privacy/, /abuse, /abuse/
  for (const p of ["/privacy", "/privacy/", "/abuse", "/abuse/"]) {
    const rProd = await siteWorker.fetch(new Request(`https://livemd.page${p}`), prodEnv);
    assert.equal(rProd.status, 200, `site prod ${p}`);
    assert.equal(rProd.headers.get("X-Robots-Tag"), null);
    assert.equal(rProd.headers.get("Cache-Control"), "no-cache");
    assert.match(await rProd.text(), /livemd\.page Terms/);

    const rStg = await siteWorker.fetch(new Request(`https://staging.livemd.page${p}`), stagingEnv);
    assert.equal(rStg.status, 200, `site staging ${p}`);
    assert.equal(rStg.headers.get("X-Robots-Tag"), "noindex, nofollow");
  }

  // 4. share-worker.js security.txt 301, robots.txt 200, and /privacy & /abuse 200
  const shareEnv = createShareEnv();
  const shareSec = await shareWorker.fetch(
    new Request("https://live.livemd.page/.well-known/security.txt"),
    shareEnv
  );
  assert.equal(shareSec.status, 301);
  assert.equal(shareSec.headers.get("Location"), "https://livemd.page/.well-known/security.txt");
  assert.equal(shareSec.headers.get("X-Robots-Tag"), "noindex, nofollow");

  const shareRobots = await shareWorker.fetch(
    new Request("https://live.livemd.page/robots.txt"),
    shareEnv
  );
  assert.equal(shareRobots.status, 200);
  assert.equal(shareRobots.headers.get("X-Robots-Tag"), "noindex, nofollow");
  assert.equal(await shareRobots.text(), "User-agent: *\nDisallow: /\n");

  for (const p of ["/privacy", "/privacy/", "/abuse", "/abuse/"]) {
    const rShare = await shareWorker.fetch(new Request(`https://live.livemd.page${p}`), shareEnv);
    assert.equal(rShare.status, 200, `share ${p}`);
    assert.equal(rShare.headers.get("X-Robots-Tag"), "noindex, nofollow");
    assert.equal(rShare.headers.get("Cache-Control"), "no-cache");
    assert.match(await rShare.text(), /livemd\.page Terms/);
  }

  // 5. 304 Not Modified MUST NOT trigger a second fallback fetch
  const site304Assets = createMockAssets({
    "/terms": { body: null, status: 304, contentType: "text/html; charset=utf-8" },
  });
  const site304Res = await siteWorker.fetch(new Request("https://livemd.page/terms"), {
    ALLOW_INDEXING: "1",
    ASSETS: site304Assets,
  });
  assert.equal(site304Res.status, 304);
  assert.deepEqual(site304Assets.fetchedUrls, ["/terms"]);

  const share304Assets = createMockAssets({
    "/share.html": { body: null, status: 304, contentType: "text/html; charset=utf-8" },
  });
  const share304Res = await shareWorker.fetch(
    new Request("https://live.livemd.page/s/room_abc123456789"),
    { ASSETS: share304Assets }
  );
  assert.equal(share304Res.status, 304);
  assert.deepEqual(share304Assets.fetchedUrls, ["/share.html"]);
});

test("site-worker.js enforces sandbox origin noindex, robots.txt disallow, /runtime_config.js flags, and millisecond-0 inline storage scrub", async () => {
  const makeSandboxAssets = () =>
    createMockAssets({
      "/": {
        body: '<!doctype html><html><head><title>livemd.page</title><script src="/runtime_config.js"></script></head><body>ok</body></html>',
        contentType: "text/html; charset=utf-8",
      },
      "/terms": {
        body: "<!doctype html><html><head><title>Terms</title></head><body>terms</body></html>",
        contentType: "text/html; charset=utf-8",
      },
      "/runtime_config.js": {
        body: 'window.__LIVEMD_CONFIG__ = {\n  "env": "prod",\n  "manifestUrl": "https://images.livemd.page/manifest.json",\n  "sandboxOrigin": "https://sandbox.livemd.page",\n  "primaryOrigin": "https://livemd.page"\n};\n',
        contentType: "application/javascript; charset=utf-8",
      },
    });

  const prodEnv = {
    ALLOW_INDEXING: "1",
    SANDBOX_HOSTS: "sandbox.livemd.page",
    SANDBOX_ORIGIN: "https://sandbox.livemd.page",
    PRIMARY_ORIGIN: "https://livemd.page",
    ASSETS: makeSandboxAssets(),
  };

  // Sandbox home gets noindex + millisecond-0 inline storage scrub before /runtime_config.js
  const sbHome = await siteWorker.fetch(new Request("https://sandbox.livemd.page/"), prodEnv);
  assert.equal(sbHome.status, 200);
  assert.equal(sbHome.headers.get("X-Robots-Tag"), "noindex, nofollow");
  assert.equal(sbHome.headers.get("Cross-Origin-Opener-Policy"), "same-origin");
  assert.equal(sbHome.headers.get("Cross-Origin-Embedder-Policy"), "require-corp");
  const sbHtml = await sbHome.text();
  const scrubMatch = /<script>([\s\S]*?)<\/script>/.exec(sbHtml);
  assert.ok(scrubMatch, "Expected millisecond-0 inline storage scrub script on sandbox HTML");
  assert.ok(
    sbHtml.indexOf(scrubMatch[0]) < sbHtml.indexOf('<script src="/runtime_config.js">'),
    "Storage scrub script must execute before /runtime_config.js"
  );

  // Execute the injected scrub script in a VM realm and verify localStorage + sessionStorage clearing
  const localMap = new Map([["livemd_display_name", "Host"], ["livemd_cpus", "8"]]);
  const sessionMap = new Map([
    ["livemd_session_secret", "session-secret"],
    ["livemd_sw_claim_reload_ts", "1700000000000"],
  ]);
  const makeStore = (m) => ({
    getItem: (k) => (m.has(k) ? m.get(k) : null),
    setItem: (k, v) => m.set(k, String(v)),
    clear: () => m.clear(),
  });
  const scrubCtx = vm.createContext({
    window: {},
    localStorage: makeStore(localMap),
    sessionStorage: makeStore(sessionMap),
  });
  vm.runInContext(scrubMatch[1], scrubCtx);
  assert.equal(scrubCtx.window.__LIVEMD_SANDBOX_MODE__, true);
  assert.equal(localMap.size, 0, "Sandbox scrub must clear localStorage");
  assert.equal(sessionMap.has("livemd_session_secret"), false, "Sandbox scrub must clear sessionStorage secrets");
  assert.equal(
    sessionMap.get("livemd_sw_claim_reload_ts"),
    "1700000000000",
    "Sandbox scrub should preserve SW reload loop guard key"
  );

  // Sandbox /robots.txt is Disallow / even with ALLOW_INDEXING=1
  const sbRobots = await siteWorker.fetch(
    new Request("https://sandbox.livemd.page/robots.txt"),
    prodEnv
  );
  assert.equal(sbRobots.status, 200);
  assert.equal(sbRobots.headers.get("X-Robots-Tag"), "noindex, nofollow");
  assert.equal(await sbRobots.text(), "User-agent: *\nDisallow: /\n");

  // Sandbox /runtime_config.js injects isSandboxOrigin, primaryOrigin, sandboxOrigin, and __LIVEMD_SANDBOX_MODE__
  const sbCfgRes = await siteWorker.fetch(
    new Request("https://sandbox.livemd.page/runtime_config.js"),
    prodEnv
  );
  assert.equal(sbCfgRes.status, 200);
  assert.equal(sbCfgRes.headers.get("Cache-Control"), "no-cache");
  assert.equal(sbCfgRes.headers.get("X-Robots-Tag"), "noindex, nofollow");
  const cfgBox = { window: {} };
  vm.runInNewContext(await sbCfgRes.text(), cfgBox);
  assert.equal(cfgBox.window.__LIVEMD_SANDBOX_MODE__, true);
  assert.equal(cfgBox.window.__LIVEMD_CONFIG__.isSandboxOrigin, true);
  assert.equal(cfgBox.window.__LIVEMD_CONFIG__.sandboxOrigin, "https://sandbox.livemd.page");
  assert.equal(cfgBox.window.__LIVEMD_CONFIG__.primaryOrigin, "https://livemd.page");
  assert.equal(cfgBox.window.__LIVEMD_CONFIG__.manifestUrl, "https://images.livemd.page/manifest.json");

  const sbCfgPost = await siteWorker.fetch(
    new Request("https://sandbox.livemd.page/runtime_config.js", { method: "POST" }),
    prodEnv
  );
  assert.equal(sbCfgPost.status, 405);

  // Primary livemd.page stays indexable without scrub script or isSandboxOrigin
  const primHome = await siteWorker.fetch(new Request("https://livemd.page/"), prodEnv);
  assert.equal(primHome.headers.get("X-Robots-Tag"), null);
  assert.equal((await primHome.text()).includes("__LIVEMD_SANDBOX_MODE__"), false);

  // Staging sandbox default fallback when SANDBOX_HOSTS is omitted
  const stgEnv = { ASSETS: makeSandboxAssets() };
  const stgSbCfg = await siteWorker.fetch(
    new Request("https://sandbox-staging.livemd.page/runtime_config.js"),
    stgEnv
  );
  const stgBox = { window: {} };
  vm.runInNewContext(await stgSbCfg.text(), stgBox);
  assert.equal(stgBox.window.__LIVEMD_CONFIG__.isSandboxOrigin, true);
  assert.equal(stgBox.window.__LIVEMD_CONFIG__.primaryOrigin, "https://staging.livemd.page");
  assert.equal(stgBox.window.__LIVEMD_CONFIG__.sandboxOrigin, "https://sandbox-staging.livemd.page");
});

test("public/config.js exports isSandboxOrigin, sandboxOrigin, primaryOrigin and enforces 12-64 char room IDs", async () => {
  const configUrlBase = pathToFileURL(path.join(repoRoot, "public", "config.js")).href;
  const origLocation = globalThis.location;
  const origWindow = globalThis.window;

  async function loadConfig(href, winProps = {}) {
    globalThis.location = new URL(href);
    globalThis.window = { __LIVEMD_CONFIG__: {}, ...winProps };
    const mod = await import(`${configUrlBase}?sb=${Math.random().toString(36).slice(2)}`);
    return mod.RUNTIME_CONFIG;
  }

  try {
    const prodCfg = await loadConfig("https://livemd.page/");
    assert.equal(prodCfg.isSandboxOrigin, false);
    assert.equal(prodCfg.sandboxOrigin, "https://sandbox.livemd.page");
    assert.equal(prodCfg.primaryOrigin, "https://livemd.page");

    const sbHostCfg = await loadConfig("https://sandbox.livemd.page/");
    assert.equal(sbHostCfg.isSandboxOrigin, true);
    assert.equal(sbHostCfg.sandboxOrigin, "https://sandbox.livemd.page");
    assert.equal(sbHostCfg.primaryOrigin, "https://livemd.page");

    const sbFlagCfg = await loadConfig("https://livemd.page/", { __LIVEMD_SANDBOX_MODE__: true });
    assert.equal(sbFlagCfg.isSandboxOrigin, true);

    const injectedCfg = await loadConfig("https://staging.livemd.page/", {
      __LIVEMD_CONFIG__: {
        isSandboxOrigin: true,
        sandboxOrigin: "https://sandbox-staging.livemd.page",
        primaryOrigin: "https://staging.livemd.page",
      },
    });
    assert.equal(injectedCfg.isSandboxOrigin, true);
    assert.equal(injectedCfg.sandboxOrigin, "https://sandbox-staging.livemd.page");
    assert.equal(injectedCfg.primaryOrigin, "https://staging.livemd.page");

    // Room ID length unification ({12,64}) on /s/ and ?join=
    const shortPathCfg = await loadConfig("https://livemd.page/s/short12345");
    assert.equal(shortPathCfg.joinRoomId, "");
    const shortJoinCfg = await loadConfig("https://livemd.page/?join=short12345");
    assert.equal(shortJoinCfg.joinRoomId, "");
    const validPathCfg = await loadConfig("https://livemd.page/s/room_abc123456789");
    assert.equal(validPathCfg.joinRoomId, "room_abc123456789");
    const validJoinCfg = await loadConfig("https://livemd.page/?join=room_abc123456789");
    assert.equal(validJoinCfg.joinRoomId, "room_abc123456789");
  } finally {
    if (origLocation === undefined) delete globalThis.location;
    else globalThis.location = origLocation;
    if (origWindow === undefined) delete globalThis.window;
    else globalThis.window = origWindow;
  }
});

test("build_dist.mjs walks static ESM import closure of app.js for modulepreload and skips lazy dynamic import()", () => {
  const sampleSrc = [
    '// import { fake } from "./commented.js";',
    '/* export * from "./block.js"; */',
    'const s = `import x from "./template.js";`;',
    'import { a } from "/config.js";',
    'export { b } from "./session.js";',
    'const lazy = async () => await import("./vendor/fzstd.mjs");',
    'import("./also_lazy.js");',
  ].join("\n");
  assert.deepEqual(parseStaticImports(sampleSrc), ["/config.js", "./session.js"]);

  // Walk the real repository public/app.js closure
  const realPub = path.join(repoRoot, "public");
  const closure = computeImportClosure(realPub, "app.js", { allowRootAbsolute: true });
  assert.deepEqual(closure.errors, []);
  assert.ok(closure.files.includes("app.js"));
  assert.ok(closure.files.includes("config.js"));
  assert.ok(closure.files.includes("session.js"));
  assert.ok(closure.files.includes("bridge/livebook_bridge.js"));
  assert.equal(
    closure.files.includes("vendor/fzstd.mjs"),
    false,
    "Dynamic import() vendor/fzstd.mjs must NOT be modulepreloaded"
  );

  // Deduplication in injectModulePreloads
  const injected = injectModulePreloads(
    '<head><link rel="modulepreload" href="/app.js" /></head>',
    ["app.js", "config.js", "bridge/livebook_bridge.js"]
  );
  assert.equal((injected.match(/href="\/app\.js"/g) || []).length, 1);
  assert.ok(injected.includes('<link rel="modulepreload" href="/config.js" />'));
  assert.ok(injected.includes('<link rel="modulepreload" href="/bridge/livebook_bridge.js" />'));

  // End-to-end build against real public/ into a temporary repoRoot
  const tmpOut = fs.mkdtempSync(path.join(os.tmpdir(), "livemd-real-preload-"));
  try {
    const unkDist = path.join(realPub, "unkernel", "dist");
    const resolvedUnk = fs.existsSync(unkDist)
      ? unkDist
      : path.join(repoRoot, "node_modules", "unkernel", "dist");
    const built = buildEnvBundles("prod", {
      repoRoot: tmpOut,
      publicDir: realPub,
      unkernelDistDir: resolvedUnk,
    });
    const builtHtml = fs.readFileSync(path.join(built.siteOutDir, "index.html"), "utf8");
    assert.ok(builtHtml.includes('<link rel="modulepreload" href="/app.js" />'));
    assert.ok(builtHtml.includes('<link rel="modulepreload" href="/config.js" />'));
    assert.ok(builtHtml.includes('<link rel="modulepreload" href="/session.js" />'));
    assert.equal(builtHtml.includes('href="/vendor/fzstd.mjs"'), false);

    const builtRc = fs.readFileSync(path.join(built.siteOutDir, "runtime_config.js"), "utf8");
    assert.ok(builtRc.includes('"sandboxOrigin": "https://sandbox.livemd.page"'));
    assert.ok(builtRc.includes('"primaryOrigin": "https://livemd.page"'));
  } finally {
    fs.rmSync(tmpOut, { recursive: true, force: true });
  }
});

test("SECURITY.md documents disclosure contacts, abuse policy, and sandbox isolation with zero banned punctuation", () => {
  const secMd = fs.readFileSync(path.join(repoRoot, "SECURITY.md"), "utf8");
  for (const required of [
    "security@livemd.page",
    "abuse@livemd.page",
    "https://github.com/cocoa-xu/livemd.page/security/advisories/new",
    "https://livemd.page/.well-known/security.txt",
    "https://livemd.page/abuse",
    "sandbox.livemd.page",
    "HTTP 451",
  ]) {
    assert.ok(secMd.includes(required), `SECURITY.md missing ${required}`);
  }
  assert.equal(
    /[\u2014\u2013\u00b7\uff1a]/.test(secMd),
    false,
    "SECURITY.md must not contain banned punctuation"
  );
});
