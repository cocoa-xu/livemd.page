// ============================================================================
// livemd.page Site Worker (livemd.page & staging.livemd.page)
//
// Enforces HTTPS redirects, strict security headers, indexing controls, /terms
// routing, and a 503 no-store guard for unbridged /livebook/* requests before
// the browser Service Worker takes control.
// ============================================================================

const SHARE_PATH_RE = /^\/s\/([A-Za-z0-9_-]{8,64})\/?$/;
const HSTS_HEADER = "max-age=31536000; includeSubDomains; preload";
const CSP_HEADER = "frame-ancestors 'self'; object-src 'none'; base-uri 'self'";

const BASE_SECURITY_HEADERS = {
  "Strict-Transport-Security": HSTS_HEADER,
  "X-Content-Type-Options": "nosniff",
  "X-Frame-Options": "SAMEORIGIN",
  "Content-Security-Policy": CSP_HEADER,
  "Referrer-Policy": "strict-origin-when-cross-origin",
  "Cross-Origin-Opener-Policy": "same-origin",
  "Cross-Origin-Embedder-Policy": "require-corp",
  "Cross-Origin-Resource-Policy": "same-origin",
};

const GUARD_HEADERS = {
  "Content-Type": "text/html; charset=utf-8",
  "Cache-Control": "no-store",
  "X-Robots-Tag": "noindex, nofollow",
  ...BASE_SECURITY_HEADERS,
};

const LIVEBOOK_GUARD_HTML =
  '<!doctype html><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">' +
  "<title>livemd.page</title>" +
  '<body style="margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;font-family:-apple-system,BlinkMacSystemFont,Segoe UI,system-ui,sans-serif;background:#f8fafc;color:#0f172a;padding:24px;">' +
  '<div style="max-width:440px;width:100%;background:#ffffff;border:1px solid #e2e8f0;border-radius:12px;padding:24px;text-align:center;box-shadow:0 4px 16px rgba(15,23,42,0.06);">' +
  '<h2 style="margin:0 0 10px;font-size:17px;font-weight:600;">Livebook Service Worker bridge is not active yet</h2>' +
  '<p style="margin:0 0 18px;font-size:14px;line-height:1.55;color:#475569;">Open the main workspace first so your browser can start the local Livebook bridge.</p>' +
  '<a href="/" style="display:inline-block;padding:9px 16px;border-radius:8px;background:#4f46e5;color:#ffffff;text-decoration:none;font-size:14px;font-weight:500;">Open livemd.page</a>' +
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

function getSiteSecurityHeaders(env) {
  if (env?.ALLOW_INDEXING === "1") {
    return BASE_SECURITY_HEADERS;
  }
  return {
    "X-Robots-Tag": "noindex, nofollow",
    ...BASE_SECURITY_HEADERS,
  };
}

function resolveShareOrigin(env) {
  const configured =
    typeof env?.SHARE_ORIGIN === "string" ? env.SHARE_ORIGIN.trim().replace(/\/+$/, "") : "";
  if (configured) {
    try {
      const parsed = new URL(configured);
      if (parsed.protocol === "https:" || parsed.protocol === "http:") {
        return parsed.origin;
      }
    } catch {}
  }
  return env?.ALLOW_INDEXING === "1"
    ? "https://live.livemd.page"
    : "https://live-staging.livemd.page";
}

async function serveTermsHtml(request, env, origin) {
  const secHeaders = getSiteSecurityHeaders(env);
  if (request.method !== "GET" && request.method !== "HEAD") {
    return new Response("Method Not Allowed", {
      status: 405,
      headers: {
        ...secHeaders,
        Allow: "GET, HEAD",
        "Content-Type": "text/plain; charset=utf-8",
      },
    });
  }

  let assetRes = await env.ASSETS.fetch(
    new Request(new URL("/terms", origin), {
      method: request.method,
      headers: request.headers,
    })
  );
  if (assetRes.status === 404 || (assetRes.status >= 300 && assetRes.status < 400)) {
    assetRes = await env.ASSETS.fetch(
      new Request(new URL("/terms.html", origin), {
        method: request.method,
        headers: request.headers,
      })
    );
  }

  if (!assetRes.ok && assetRes.status !== 304) {
    return new Response("Terms page unavailable", {
      status: assetRes.status,
      headers: {
        ...secHeaders,
        "Content-Type": "text/plain; charset=utf-8",
        "Cache-Control": "no-store",
      },
    });
  }

  const headers = new Headers(assetRes.headers);
  if (!headers.has("Content-Type")) {
    headers.set("Content-Type", "text/html; charset=utf-8");
  }
  for (const [k, v] of Object.entries(secHeaders)) {
    headers.set(k, v);
  }
  if (env?.ALLOW_INDEXING === "1") {
    headers.delete("X-Robots-Tag");
  }
  headers.set("Cache-Control", "no-cache");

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

    const { pathname } = url;
    if (pathname === "/livebook" || pathname.startsWith("/livebook/")) {
      return new Response(request.method === "HEAD" ? null : LIVEBOOK_GUARD_HTML, {
        status: 503,
        headers: GUARD_HEADERS,
      });
    }

    if (pathname === "/terms" || pathname === "/terms/" || pathname === "/terms.html") {
      return serveTermsHtml(request, env, url.origin);
    }

    const shareMatch = SHARE_PATH_RE.exec(pathname);
    if (shareMatch) {
      if (request.method !== "GET" && request.method !== "HEAD") {
        return new Response("Method Not Allowed", {
          status: 405,
          headers: {
            "X-Robots-Tag": "noindex, nofollow",
            ...BASE_SECURITY_HEADERS,
            Allow: "GET, HEAD",
            "Content-Type": "text/plain; charset=utf-8",
          },
        });
      }
      const roomId = shareMatch[1];
      const shareOrigin = resolveShareOrigin(env);
      return new Response(null, {
        status: 302,
        headers: {
          Location: `${shareOrigin}/s/${roomId}`,
          "Cache-Control": "no-store",
          "X-Robots-Tag": "noindex, nofollow",
          ...BASE_SECURITY_HEADERS,
        },
      });
    }

    const allowIndexing = env?.ALLOW_INDEXING === "1";
    const res = await env.ASSETS.fetch(request);
    const headers = new Headers(res.headers);

    if (!allowIndexing && !headers.has("X-Robots-Tag")) {
      headers.set("X-Robots-Tag", "noindex, nofollow");
    }
    for (const [k, v] of Object.entries(BASE_SECURITY_HEADERS)) {
      if (k === "Cross-Origin-Resource-Policy" && pathname === "/og-image.png") {
        continue;
      }
      if (!headers.has(k)) {
        headers.set(k, v);
      }
    }
    if (pathname === "/og-image.png") {
      headers.set("Cross-Origin-Resource-Policy", "cross-origin");
    }

    return new Response(
      request.method === "HEAD" || res.status === 304 ? null : res.body,
      {
        status: res.status,
        statusText: res.statusText,
        headers,
      }
    );
  },
};
