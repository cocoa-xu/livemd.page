// ============================================================================
// livemd.page Live Share Viewer Worker (live.livemd.page & live-staging.livemd.page)
//
// Serves clean share URLs (/s/<roomId>, /share.html?join=<roomId>, /) with
// HTTP 200 OK directly from env.ASSETS so URL paths and #key= fragments stay
// intact. Enforces trailing-dot fail-closed guards, HTTP 451 abuse blocklists,
// RFC 9116 security.txt redirects, per-host robots.txt, and policy routes.
// Does not set COOP/COEP because the share viewer runs no Wasm VM.
// ============================================================================

export const CLEAN_SHARE_PATH_RE = /^\/s\/([A-Za-z0-9_-]{12,64})\/?$/;
export const ROOM_ID_RE = /^[A-Za-z0-9_-]{12,64}$/;

const PRIMARY_SITE_ORIGIN = "https://livemd.page";
const SECURITY_TXT_LOCATION = `${PRIMARY_SITE_ORIGIN}/.well-known/security.txt`;
const SHARE_ROBOTS_TXT_BODY = "User-agent: *\nDisallow: /\n";

const HSTS_HEADER = "max-age=31536000; includeSubDomains; preload";

const BASE_SECURITY_HEADERS = Object.freeze({
  "X-Robots-Tag": "noindex, nofollow",
  "Strict-Transport-Security": HSTS_HEADER,
  "X-Content-Type-Options": "nosniff",
  "X-Frame-Options": "SAMEORIGIN",
  "Content-Security-Policy": "frame-ancestors 'self'; object-src 'none'; base-uri 'self'",
  "Referrer-Policy": "strict-origin-when-cross-origin",
  "Cross-Origin-Resource-Policy": "same-origin",
});

const LIVEBOOK_GUARD_HTML =
  '<!doctype html><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">' +
  "<title>livemd.page Live Share</title>" +
  '<body style="margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;font-family:-apple-system,BlinkMacSystemFont,Segoe UI,system-ui,sans-serif;background:#f8fafc;color:#0f172a;padding:24px;">' +
  '<div style="max-width:440px;width:100%;background:#ffffff;border:1px solid #e2e8f0;border-radius:12px;padding:24px;text-align:center;box-shadow:0 4px 16px rgba(15,23,42,0.06);">' +
  '<h2 style="margin:0 0 10px;font-size:17px;font-weight:600;">Live Share bridge is not active yet</h2>' +
  '<p style="margin:0 0 18px;font-size:14px;line-height:1.55;color:#475569;">Waiting for the browser Service Worker to connect to the shared Livebook session.</p>' +
  '<a href="/" style="display:inline-block;padding:9px 16px;border-radius:8px;background:#4f46e5;color:#ffffff;text-decoration:none;font-size:14px;font-weight:500;">Return to Live Share</a>' +
  "</div></body>";

const SUSPENDED_451_HTML =
  '<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">' +
  "<title>livemd.page | Session Suspended</title></head>" +
  '<body style="margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;font-family:-apple-system,BlinkMacSystemFont,Segoe UI,system-ui,sans-serif;background:#f8fafc;color:#0f172a;padding:24px;">' +
  '<main style="max-width:480px;width:100%;background:#ffffff;border:1px solid #e2e8f0;border-radius:14px;padding:28px;box-shadow:0 4px 16px rgba(15,23,42,0.06);">' +
  '<span style="display:inline-block;padding:3px 10px;border-radius:999px;font-size:12px;font-weight:600;color:#b91c1c;background:#fef2f2;border:1px solid #fecaca;margin-bottom:14px;">HTTP 451</span>' +
  '<h1 style="margin:0 0 10px;font-size:20px;font-weight:600;line-height:1.3;">Session Suspended</h1>' +
  '<p style="margin:0 0 14px;font-size:14px;line-height:1.6;color:#475569;">This shared session has been suspended for an Acceptable Use Policy violation.</p>' +
  '<p style="margin:0 0 18px;font-size:14px;line-height:1.6;color:#475569;">Review our <a href="https://livemd.page/abuse" style="color:#4f46e5;text-decoration:none;">Acceptable Use and Takedown Policy</a> or contact <a href="mailto:abuse@livemd.page" style="color:#4f46e5;text-decoration:none;">abuse@livemd.page</a> regarding this suspension.</p>' +
  '<footer style="padding-top:14px;border-top:1px solid #e2e8f0;display:flex;justify-content:space-between;align-items:center;font-size:12px;color:#64748b;">' +
  "<span>livemd.page</span>" +
  '<a href="https://livemd.page/terms" style="color:#4f46e5;text-decoration:none;">Policy and Appeals</a>' +
  "</footer></main></body></html>";

function parseBlockedCsv(raw) {
  if (typeof raw !== "string" || !raw.trim()) return null;
  const set = new Set();
  for (const part of raw.split(",")) {
    const trimmed = part.trim();
    if (trimmed) set.add(trimmed);
  }
  return set.size > 0 ? set : null;
}

export async function isAbuseBlocked(env, kind, id) {
  if (kind !== "room" || typeof id !== "string" || !ROOM_ID_RE.test(id)) {
    return { blocked: false };
  }
  const envSet = parseBlockedCsv(env?.BLOCKED_ROOM_IDS);
  if (envSet && envSet.has(id)) {
    return { blocked: true, source: "env", key: `room:${id}` };
  }
  const kv = env?.ABUSE_BLOCKLIST;
  if (!kv || typeof kv.get !== "function") {
    return { blocked: false };
  }
  const key = `room:${id}`;
  try {
    const val = await kv.get(key, { cacheTtl: 60 });
    if (val !== null && val !== undefined) {
      return { blocked: true, source: "kv", key };
    }
  } catch {
    console.error("[share-worker] abuse blocklist KV lookup failed");
    return { blocked: false, error: true };
  }
  return { blocked: false };
}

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

function notFoundResponse() {
  return new Response("Not Found", {
    status: 404,
    headers: {
      ...BASE_SECURITY_HEADERS,
      "Content-Type": "text/plain; charset=utf-8",
      "Cache-Control": "no-store",
    },
  });
}

function methodNotAllowedResponse() {
  return new Response("Method Not Allowed", {
    status: 405,
    headers: {
      ...BASE_SECURITY_HEADERS,
      Allow: "GET, HEAD",
      "Content-Type": "text/plain; charset=utf-8",
      "Cache-Control": "no-store",
    },
  });
}

function suspended451Response(request) {
  return new Response(request.method === "HEAD" ? null : SUSPENDED_451_HTML, {
    status: 451,
    statusText: "Unavailable For Legal Reasons",
    headers: {
      ...BASE_SECURITY_HEADERS,
      "Content-Type": "text/html; charset=utf-8",
      "Cache-Control": "no-store",
    },
  });
}

function serveShareRobotsTxt(request) {
  return new Response(request.method === "HEAD" ? null : SHARE_ROBOTS_TXT_BODY, {
    status: 200,
    headers: {
      ...BASE_SECURITY_HEADERS,
      "Content-Type": "text/plain; charset=utf-8",
      "Cache-Control": "public, max-age=3600",
    },
  });
}

function isPolicyHtmlPath(pathname) {
  return (
    pathname === "/terms" ||
    pathname === "/terms/" ||
    pathname === "/terms.html" ||
    pathname === "/privacy" ||
    pathname === "/privacy/" ||
    pathname === "/abuse" ||
    pathname === "/abuse/"
  );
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
    (assetRes.status === 404 ||
      (assetRes.status >= 300 && assetRes.status < 400 && assetRes.status !== 304))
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
    const host = url.hostname.toLowerCase();
    if (!host || host.endsWith(".")) {
      return request.method !== "GET" && request.method !== "HEAD"
        ? methodNotAllowedResponse()
        : notFoundResponse();
    }

    const redirect = maybeHttpsRedirect(url);
    if (redirect) {
      return redirect;
    }

    if (request.method !== "GET" && request.method !== "HEAD") {
      return methodNotAllowedResponse();
    }

    const { pathname } = url;

    if (pathname === "/.well-known/security.txt") {
      return new Response(null, {
        status: 301,
        headers: {
          ...BASE_SECURITY_HEADERS,
          Location: SECURITY_TXT_LOCATION,
          "Cache-Control": "public, max-age=3600",
        },
      });
    }

    if (pathname === "/robots.txt") {
      return serveShareRobotsTxt(request);
    }

    if (isPolicyHtmlPath(pathname)) {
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

    const abuseRoomTargets = [];
    const shareMatch = CLEAN_SHARE_PATH_RE.exec(pathname);
    if (shareMatch) {
      abuseRoomTargets.push(shareMatch[1]);
    } else if (
      pathname === "/" ||
      pathname === "/index.html" ||
      pathname === "/share" ||
      pathname === "/share.html"
    ) {
      for (const paramName of ["join", "room"]) {
        const val = (url.searchParams.get(paramName) || "").trim();
        if (ROOM_ID_RE.test(val) && !abuseRoomTargets.includes(val)) {
          abuseRoomTargets.push(val);
        }
      }
    }
    for (const roomId of abuseRoomTargets) {
      const blockStatus = await isAbuseBlocked(env, "room", roomId);
      if (blockStatus.blocked) {
        return suspended451Response(request);
      }
    }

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
      return notFoundResponse();
    }

    const headers = new Headers(assetRes.headers);
    applySecurityHeaders(headers, {
      cacheControl: pathname === "/runtime_config.js" ? "no-cache" : "",
    });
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
