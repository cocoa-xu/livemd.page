import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

import siteWorker from "../site-worker.js";
import shareWorker from "../share-worker.js";
import { buildEnvBundles, generateLiveViewerHeaders } from "../scripts/build_dist.mjs";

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
    new Request("https://livemd.page/s/room1234"),
    customEnv
  );
  assert.equal(customRes.status, 302);
  assert.equal(customRes.headers.get("Location"), "https://custom-live.example.com/s/room1234");

  const postShare = await siteWorker.fetch(
    new Request("https://livemd.page/s/room_abc123456789", { method: "POST" }),
    prodEnv
  );
  assert.equal(postShare.status, 405);
  assert.equal(postShare.headers.get("Allow"), "GET, HEAD");

  // Wrangler configs must route /terms/ and /s/* through site-worker.js first
  const parseJsonc = (file) =>
    JSON.parse(fs.readFileSync(path.join(repoRoot, file), "utf8").replace(/^\s*\/\/.*$/gm, ""));
  for (const cfgFile of ["wrangler.jsonc", "wrangler.staging.jsonc"]) {
    const cfg = parseJsonc(cfgFile);
    assert.ok(cfg.assets.run_worker_first.includes("/terms/"), `${cfgFile} missing /terms/`);
    assert.ok(cfg.assets.run_worker_first.includes("/s/*"), `${cfgFile} missing /s/*`);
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

test("public/_headers includes HSTS, XFO, CSP, /og-image.png cross-origin CORP, and no-store on /sw.js & /version.json", () => {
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
});
