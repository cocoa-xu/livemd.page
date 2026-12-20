import http from "node:http";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const rootDir = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const pubDir = path.join(rootDir, "public");
const distrosDir = process.env.DISTROS_DIR || path.join(pubDir, "distros");
const port = Number(process.env.PORT || 8090);
const host = process.env.HOST || "0.0.0.0";

const MIME = {
  ".html": "text/html; charset=utf-8",
  ".js": "application/javascript; charset=utf-8",
  ".mjs": "application/javascript; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".json": "application/json; charset=utf-8",
  ".svg": "image/svg+xml",
  ".png": "image/png",
  ".wasm": "application/wasm",
  ".erofs": "application/octet-stream",
  ".kwsnap": "application/octet-stream",
  ".zst": "application/octet-stream",
  ".br": "application/octet-stream",
  ".gz": "application/octet-stream",
  ".livemd": "text/markdown; charset=utf-8",
  ".txt": "text/plain; charset=utf-8",
};

const MAX_DEV_GIT_BYTES = 32 * 1024 * 1024;
const ALLOWED_GIT_REDIRECT_HOSTS = new Set([
  "codeload.github.com",
  "github.com",
  "gitlab.com",
]);

async function handleDevGitProxy(req, res, pathname) {
  if (req.method !== "GET" && req.method !== "HEAD") {
    res.writeHead(405, { Allow: "GET, HEAD" });
    res.end("Method Not Allowed");
    return;
  }
  const ghMatch = /^\/__git\/github\/([A-Za-z0-9._-]+)\/([A-Za-z0-9._-]+)\/(HEAD|[A-Za-z0-9._/%+-]+)$/.exec(pathname);
  const glMatch = /^\/__git\/gitlab\/([A-Za-z0-9._/-]+)\/-\/archive\/([A-Za-z0-9._/%+-]+)\.tar\.gz$/.exec(pathname);
  let targetUrl = "";
  const upstreamHeaders = { "User-Agent": "livemd.page-dev/0.3" };
  if (ghMatch) {
    const [, owner, repo, rawRef] = ghMatch;
    const ref = rawRef === "HEAD" ? "HEAD" : decodeURIComponent(rawRef);
    if (ref.includes("..") || ref.includes("\\")) {
      res.writeHead(400);
      res.end("Invalid ref");
      return;
    }
    targetUrl = `https://codeload.github.com/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}/tar.gz/${encodeURIComponent(ref)}`;
  } else if (glMatch) {
    const [, proj, rawRef] = glMatch;
    const ref = decodeURIComponent(rawRef);
    if (proj.includes("..") || ref.includes("..")) {
      res.writeHead(400);
      res.end("Invalid path");
      return;
    }
    targetUrl = `https://gitlab.com/api/v4/projects/${encodeURIComponent(proj)}/repository/archive.tar.gz?sha=${encodeURIComponent(ref)}`;
    upstreamHeaders.Accept = "*/*";
    upstreamHeaders["Accept-Language"] = "en";
  } else {
    res.writeHead(404);
    res.end("Not Found");
    return;
  }

  try {
    let cur = targetUrl;
    let upstream = null;
    for (let hop = 0; hop < 3; hop++) {
      upstream = await fetch(cur, { method: req.method, headers: upstreamHeaders, redirect: "manual" });
      if (upstream.status >= 300 && upstream.status < 400 && upstream.headers.get("location")) {
        const nextUrl = new URL(upstream.headers.get("location"), cur);
        if (nextUrl.protocol !== "https:" || !ALLOWED_GIT_REDIRECT_HOSTS.has(nextUrl.hostname)) {
          res.writeHead(502);
          res.end("Disallowed redirect");
          return;
        }
        cur = nextUrl.href;
        continue;
      }
      break;
    }
    if (!upstream || !upstream.ok) {
      res.writeHead(upstream ? upstream.status : 502);
      res.end("Upstream error");
      return;
    }
    const cl = Number(upstream.headers.get("content-length") || 0);
    if (cl > MAX_DEV_GIT_BYTES) {
      res.writeHead(413);
      res.end("Archive too large");
      return;
    }
    res.writeHead(200, {
      "Content-Type": "application/gzip",
      "Cross-Origin-Resource-Policy": "cross-origin",
      "Cache-Control": "no-cache",
    });
    if (req.method === "HEAD" || !upstream.body) {
      res.end();
      return;
    }
    let seen = 0;
    for await (const chunk of upstream.body) {
      seen += chunk.byteLength;
      if (seen > MAX_DEV_GIT_BYTES) {
        res.destroy();
        return;
      }
      res.write(chunk);
    }
    res.end();
  } catch (err) {
    res.writeHead(502);
    res.end(String(err?.message || err));
  }
}

const server = http.createServer((req, res) => {
  const url = new URL(req.url || "/", `http://${req.headers.host || "localhost"}`);
  let pathname;
  try {
    pathname = decodeURIComponent(url.pathname);
  } catch {
    res.writeHead(400, { "Content-Type": "text/plain; charset=utf-8" });
    res.end("Bad Request");
    return;
  }

  if (pathname.startsWith("/__git/")) {
    handleDevGitProxy(req, res, pathname);
    return;
  }

  if (pathname === "/livebook" || pathname.startsWith("/livebook/")) {
    res.writeHead(503, {
      "Content-Type": "text/html; charset=utf-8",
      "Cache-Control": "no-store",
      "Cross-Origin-Opener-Policy": "same-origin",
      "Cross-Origin-Embedder-Policy": "require-corp",
      "Cross-Origin-Resource-Policy": "same-origin",
    });
    res.end(
      '<!doctype html><meta charset="utf-8"><title>livemd.page</title><body style="font-family:system-ui,sans-serif;padding:40px;text-align:center;"><h2>Livebook bridge is not active yet</h2><p>Open <a href="/">livemd.page</a> first to activate the Service Worker bridge.</p></body>'
    );
    return;
  }

  const isShareRoute = /^\/s\/[A-Za-z0-9_-]{8,64}\/?$/.test(pathname) || pathname === "/share";
  if (isShareRoute) pathname = "/share.html";
  else if (pathname === "/terms" || pathname === "/terms/") pathname = "/terms.html";
  else if (pathname === "/") pathname = "/index.html";

  let filePath;
  let contentEncoding = "";
  if (pathname.startsWith("/distros/")) {
    const rel = pathname.slice("/distros/".length);
    filePath = path.resolve(distrosDir, rel);
    if (!filePath.startsWith(path.resolve(distrosDir) + path.sep) && filePath !== path.resolve(distrosDir)) {
      res.writeHead(403);
      res.end("Forbidden");
      return;
    }
    // Virtual .kwsnap content negotiation for local dev testing
    if (!fs.existsSync(filePath) && pathname.endsWith(".kwsnap")) {
      const ae = String(req.headers["accept-encoding"] || "").toLowerCase();
      if (ae.includes("zstd") && fs.existsSync(filePath + ".zst")) {
        filePath = filePath + ".zst";
        contentEncoding = "zstd";
      } else if (ae.includes("br") && fs.existsSync(filePath + ".br")) {
        filePath = filePath + ".br";
        contentEncoding = "br";
      }
    }
  } else {
    filePath = path.resolve(pubDir, pathname.replace(/^\/+/, ""));
    if (!filePath.startsWith(path.resolve(pubDir) + path.sep) && filePath !== path.resolve(pubDir)) {
      res.writeHead(403);
      res.end("Forbidden");
      return;
    }
  }

  if (!fs.existsSync(filePath) || fs.statSync(filePath).isDirectory()) {
    res.writeHead(404, { "Content-Type": "text/plain; charset=utf-8" });
    res.end("Not Found");
    return;
  }

  const stat = fs.statSync(filePath);
  const etag = `W/"${stat.size}-${Math.floor(stat.mtimeMs)}"`;
  const ext = path.extname(pathname).toLowerCase();
  const isOg = pathname === "/og-image.png";
  const isDistro = pathname.startsWith("/distros/");
  const baseHeaders = {
    "Content-Type": MIME[ext] || "application/octet-stream",
    "Accept-Ranges": "bytes",
    ETag: etag,
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "SAMEORIGIN",
    "Referrer-Policy": "strict-origin-when-cross-origin",
    "Content-Security-Policy": "frame-ancestors 'self'; object-src 'none'; base-uri 'self'",
    "Cross-Origin-Resource-Policy": isOg || isDistro ? "cross-origin" : "same-origin",
    "Cache-Control": ext === ".erofs" || ext === ".wasm" ? "public, max-age=3600, no-transform" : "no-cache",
  };
  if (!isShareRoute && pathname !== "/share.html") {
    baseHeaders["Cross-Origin-Opener-Policy"] = "same-origin";
    baseHeaders["Cross-Origin-Embedder-Policy"] = "require-corp";
  }
  if (contentEncoding) {
    baseHeaders["Content-Encoding"] = contentEncoding;
    baseHeaders.Vary = "Accept-Encoding";
  }

  if (req.headers["if-none-match"] === etag) {
    res.writeHead(304, baseHeaders);
    res.end();
    return;
  }

  const range = req.headers.range;
  if (range && !contentEncoding) {
    const m = /^bytes=(\d*)-(\d*)$/.exec(range);
    if (!m || stat.size <= 0) {
      res.writeHead(416, { ...baseHeaders, "Content-Range": `bytes */${stat.size}` });
      res.end();
      return;
    }
    let start = m[1] ? Number(m[1]) : 0;
    let end = m[2] ? Number(m[2]) : stat.size - 1;
    if (!m[1] && m[2]) {
      const suffix = Number(m[2]);
      if (suffix <= 0) {
        res.writeHead(416, { ...baseHeaders, "Content-Range": `bytes */${stat.size}` });
        res.end();
        return;
      }
      start = Math.max(0, stat.size - suffix);
      end = stat.size - 1;
    }
    end = Math.min(end, stat.size - 1);
    if (start > end || start >= stat.size) {
      res.writeHead(416, { ...baseHeaders, "Content-Range": `bytes */${stat.size}` });
      res.end();
      return;
    }
    res.writeHead(206, {
      ...baseHeaders,
      "Content-Range": `bytes ${start}-${end}/${stat.size}`,
      "Content-Length": end - start + 1,
    });
    if (req.method === "HEAD") {
      res.end();
      return;
    }
    fs.createReadStream(filePath, { start, end }).pipe(res);
    return;
  }

  res.writeHead(200, { ...baseHeaders, "Content-Length": stat.size });
  if (req.method === "HEAD") {
    res.end();
    return;
  }
  fs.createReadStream(filePath).pipe(res);
});

server.listen(port, host, () => {
  console.log(`[livemd.page dev] listening on http://${host}:${port} (distros: ${distrosDir})`);
});
