// ============================================================================
// livemd.page Live Share Viewer Worker (live.livemd.page & live-staging.livemd.page)
//
// Serves clean share URLs like:
//   https://live.livemd.page/s/<roomId>#key=<secret>
//   https://live.livemd.page/share.html?join=<roomId>#key=<secret>
//   https://live.livemd.page/
// with HTTP 200 OK directly from env.ASSETS so URL paths and #key= fragments
// remain intact. Does not set COOP/COEP because the share viewer runs no Wasm VM.
// ============================================================================

const CLEAN_SHARE_PATH_RE = /^\/s\/([A-Za-z0-9_-]{12,64})\/?$/;

const HSTS_HEADER = "max-age=31536000; includeSubDomains; preload";

const BASE_SECURITY_HEADERS = {
  "X-Robots-Tag": "noindex, nofollow",
  "Strict-Transport-Security": HSTS_HEADER,
  "X-Content-Type-Options": "nosniff",
  "X-Frame-Options": "SAMEORIGIN",
  "Content-Security-Policy": "frame-ancestors 'self'; object-src 'none'; base-uri 'self'",
  "Referrer-Policy": "strict-origin-when-cross-origin",
  "Cross-Origin-Resource-Policy": "same-origin",
};

const LIVEBOOK_GUARD_HTML =
  '<!doctype html><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">' +
  "<title>livemd.page Live Share</title>" +
  '<body style="margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;font-family:-apple-system,BlinkMacSystemFont,Segoe UI,system-ui,sans-serif;background:#f8fafc;color:#0f172a;padding:24px;">' +
  '<div style="max-width:440px;width:100%;background:#ffffff;border:1px solid #e2e8f0;border-radius:12px;padding:24px;text-align:center;box-shadow:0 4px 16px rgba(15,23,42,0.06);">' +
  '<h2 style="margin:0 0 10px;font-size:17px;font-weight:600;">Live Share bridge is not active yet</h2>' +
  '<p style="margin:0 0 18px;font-size:14px;line-height:1.55;color:#475569;">Waiting for the browser Service Worker to connect to the shared Livebook session.</p>' +
  '<a href="/" style="display:inline-block;padding:9px 16px;border-radius:8px;background:#4f46e5;color:#ffffff;text-decoration:none;font-size:14px;font-weight:500;">Return to Live Share</a>' +
  "</div></body>";

function maybeHttpsRedirect(url) {
  if (
    url.protocol === "http:" &&
    url.hostname !== "localhost" &&
    url.hostname !== "127.0.0.1" &&
    url.hostname !== "[::1]"
  ) {
    const httpsUrl = new URL(url.toString());
    httpsUrl.protocol = "https:";
    return new Response(null, {
      status: 301,
      headers: {
        Location: httpsUrl.toString(),
        "Cache-Control": "public, max-age=3600",
        "Strict-Transport-Security": HSTS_HEADER,
      },
    });
  }
  return null;
}

function applySecurityHeaders(headers, { cacheControl = "" } = {}) {
  for (const [k, v] of Object.entries(BASE_SECURITY_HEADERS)) {
    headers.set(k, v);
  }
  if (cacheControl) {
    headers.set("Cache-Control", cacheControl);
  }
}

async function serveHtmlAsset(
  request,
  env,
  origin,
  primaryPath,
  fallbackPath,
  unavailableMessage,
  cacheControl
) {
  let assetRes = await env.ASSETS.fetch(
    new Request(new URL(primaryPath, origin), {
      method: request.method,
      headers: request.headers,
    })
  );
  if (
    fallbackPath &&
    (assetRes.status === 404 || (assetRes.status >= 300 && assetRes.status < 400))
  ) {
    assetRes = await env.ASSETS.fetch(
      new Request(new URL(fallbackPath, origin), {
        method: request.method,
        headers: request.headers,
      })
    );
  }

  if (!assetRes.ok && assetRes.status !== 304) {
    return new Response(unavailableMessage, {
      status: assetRes.status,
      headers: {
        ...BASE_SECURITY_HEADERS,
        "Content-Type": "text/plain; charset=utf-8",
        "Cache-Control": "no-store",
      },
    });
  }

  const headers = new Headers(assetRes.headers);
  if (!headers.has("Content-Type")) {
    headers.set("Content-Type", "text/html; charset=utf-8");
  }
  applySecurityHeaders(headers, { cacheControl });

  return new Response(
    request.method === "HEAD" || assetRes.status === 304 ? null : assetRes.body,
    {
      status: assetRes.status,
      headers,
    }
  );
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const redirect = maybeHttpsRedirect(url);
    if (redirect) {
      return redirect;
    }

    if (request.method !== "GET" && request.method !== "HEAD") {
      return new Response("Method Not Allowed", {
        status: 405,
        headers: {
          ...BASE_SECURITY_HEADERS,
          Allow: "GET, HEAD",
          "Content-Type": "text/plain; charset=utf-8",
        },
      });
    }

    const { pathname } = url;

    if (pathname === "/livebook" || pathname.startsWith("/livebook/")) {
      return new Response(request.method === "HEAD" ? null : LIVEBOOK_GUARD_HTML, {
        status: 503,
        headers: {
          ...BASE_SECURITY_HEADERS,
          "Content-Type": "text/html; charset=utf-8",
          "Cache-Control": "no-store",
        },
      });
    }

    if (pathname === "/terms" || pathname === "/terms/" || pathname === "/terms.html") {
      return serveHtmlAsset(
        request,
        env,
        url.origin,
        "/terms.html",
        "/terms",
        "Terms page unavailable",
        "no-cache"
      );
    }

    if (
      pathname === "/" ||
      pathname === "/index.html" ||
      pathname === "/share" ||
      pathname === "/share.html" ||
      CLEAN_SHARE_PATH_RE.test(pathname)
    ) {
      return serveHtmlAsset(
        request,
        env,
        url.origin,
        "/share.html",
        "/share",
        "Share viewer unavailable",
        "no-store"
      );
    }

    const assetRes = await env.ASSETS.fetch(request);
    if (assetRes.status === 404) {
      return new Response("Not Found", {
        status: 404,
        headers: {
          ...BASE_SECURITY_HEADERS,
          "Content-Type": "text/plain; charset=utf-8",
          "Cache-Control": "no-store",
        },
      });
    }

    const headers = new Headers(assetRes.headers);
    applySecurityHeaders(headers);
    if (pathname === "/og-image.png") {
      headers.set("Cross-Origin-Resource-Policy", "cross-origin");
    }

    return new Response(
      request.method === "HEAD" || assetRes.status === 304 ? null : assetRes.body,
      {
        status: assetRes.status,
        headers,
      }
    );
  },
};
