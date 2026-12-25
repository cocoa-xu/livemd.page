// ============================================================================
// livemd.page Site Worker (livemd.page, staging.livemd.page, sandbox origins)
//
// Enforces trailing-dot fail-closed guards, HTTPS redirects, strict security
// headers, HTTP 451 abuse blocklist enforcement, RFC 9116 security.txt,
// dynamic per-host robots.txt, policy routes (/terms, /privacy, /abuse),
// dedicated sandbox origin flags + millisecond-0 storage scrubbing, and a 503
// no-store guard for unbridged /livebook/* requests before SW control.
// ============================================================================

export const SHARE_PATH_RE = /^\/s\/([A-Za-z0-9_-]{12,64})\/?$/;
export const ROOM_ID_RE = /^[A-Za-z0-9_-]{12,64}$/;

const DEFAULT_SANDBOX_HOSTS = new Set([
  "sandbox.livemd.page",
  "sandbox-staging.livemd.page",
]);

const HSTS_HEADER = "max-age=31536000; includeSubDomains; preload";
const CSP_HEADER = "frame-ancestors 'self'; object-src 'none'; base-uri 'self'";

const BASE_SECURITY_HEADERS = Object.freeze({
  "Strict-Transport-Security": HSTS_HEADER,
  "X-Content-Type-Options": "nosniff",
  "X-Frame-Options": "SAMEORIGIN",
  "Content-Security-Policy": CSP_HEADER,
  "Referrer-Policy": "strict-origin-when-cross-origin",
  "Cross-Origin-Opener-Policy": "same-origin",
  "Cross-Origin-Embedder-Policy": "require-corp",
  "Cross-Origin-Resource-Policy": "same-origin",
});

const NOINDEX_SECURITY_HEADERS = Object.freeze({
  "X-Robots-Tag": "noindex, nofollow",
  ...BASE_SECURITY_HEADERS,
});

const GUARD_HEADERS = Object.freeze({
  "Content-Type": "text/html; charset=utf-8",
  "Cache-Control": "no-store",
  ...NOINDEX_SECURITY_HEADERS,
});

const SECURITY_TXT_BODY = [
  "Contact: mailto:security@livemd.page",
  "Contact: https://github.com/cocoa-xu/livemd.page/security/advisories/new",
  "Expires: 2027-12-25T00:00:00Z",
  "Preferred-Languages: en, zh",
  "Canonical: https://livemd.page/.well-known/security.txt",
  "Policy: https://livemd.page/terms",
  "",
].join("\n");

const PROD_ROBOTS_TXT_BODY = "User-agent: *\nAllow: /\nDisallow: /livebook/\n";
const DISALLOW_ROBOTS_TXT_BODY = "User-agent: *\nDisallow: /\n";

const SANDBOX_SCRUB_SCRIPT =
  '<script>(function(){window.__LIVEMD_SANDBOX_MODE__=true;try{localStorage.clear();}catch(e){}try{var k="livemd_sw_claim_reload_ts",v=sessionStorage.getItem(k);sessionStorage.clear();if(v!==null)sessionStorage.setItem(k,v);}catch(e){}})();</script>';

const HTML_WS = "[ \\t\\n\\f\\r]";
const SAFE_OPEN_TAG_ATTRS = `(?:${HTML_WS}+[^\\x00-\\x20"'<>/=]+(?:=(?:"[^"<>]*"|'[^'<>]*'|[^\\x00-\\x20"'<>=\\x60/]+))?)*${HTML_WS}*`;
const HTML_PREAMBLE_RE = new RegExp(
  `^[\\uFEFF${HTML_WS.slice(1, -1)}]*(?:<!doctype(?:${HTML_WS}[^<>]*)?>${HTML_WS}*)?(?:<html${SAFE_OPEN_TAG_ATTRS}>${HTML_WS}*)?(<head${SAFE_OPEN_TAG_ATTRS}>)?`,
  "i"
);

const LIVEBOOK_GUARD_HTML =
  '<!doctype html><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">' +
  "<title>livemd.page</title>" +
  '<body style="margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;font-family:-apple-system,BlinkMacSystemFont,Segoe UI,system-ui,sans-serif;background:#f8fafc;color:#0f172a;padding:24px;">' +
  '<div style="max-width:440px;width:100%;background:#ffffff;border:1px solid #e2e8f0;border-radius:12px;padding:24px;text-align:center;box-shadow:0 4px 16px rgba(15,23,42,0.06);">' +
  '<h2 style="margin:0 0 10px;font-size:17px;font-weight:600;">Livebook Service Worker bridge is not active yet</h2>' +
  '<p style="margin:0 0 18px;font-size:14px;line-height:1.55;color:#475569;">Open the main workspace first so your browser can start the local Livebook bridge.</p>' +
  '<a href="/" style="display:inline-block;padding:9px 16px;border-radius:8px;background:#4f46e5;color:#ffffff;text-decoration:none;font-size:14px;font-weight:500;">Open livemd.page</a>' +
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
    console.error("[site-worker] abuse blocklist KV lookup failed");
    return { blocked: false, error: true };
  }
  return { blocked: false };
}

function parseSandboxHosts(env) {
  const raw = typeof env?.SANDBOX_HOSTS === "string" ? env.SANDBOX_HOSTS : "";
  const list = raw
    .split(",")
    .map((entry) => entry.trim().toLowerCase())
    .filter((entry) => Boolean(entry) && !entry.endsWith("."));
  return list.length > 0 ? new Set(list) : DEFAULT_SANDBOX_HOSTS;
}

function isSandboxHost(url, env) {
  const host = String(url?.hostname || "").trim().toLowerCase();
  if (!host || host.endsWith(".")) return false;
  return parseSandboxHosts(env).has(host);
}

function normalizeHttpsOrigin(raw) {
  if (typeof raw !== "string" || !raw.trim()) return "";
  try {
    const parsed = new URL(raw.trim());
    return parsed.protocol === "https:" ? parsed.origin : "";
  } catch {
    return "";
  }
}

function resolveSandboxConfigOrigins(url, env) {
  const host = String(url?.hostname || "").trim().toLowerCase();
  const defaultPrimary =
    host === "sandbox-staging.livemd.page"
      ? "https://staging.livemd.page"
      : "https://livemd.page";
  const primaryOrigin = normalizeHttpsOrigin(env?.PRIMARY_ORIGIN) || defaultPrimary;
  const sandboxOrigin = normalizeHttpsOrigin(env?.SANDBOX_ORIGIN) || url.origin;
  return { primaryOrigin, sandboxOrigin };
}

function injectSandboxScrubScript(html) {
  const match = HTML_PREAMBLE_RE.exec(html);
  const preamble = match ? match[0] : "";
  const matchedHead = Boolean(match && match[1]);
  const rest = html.slice(preamble.length);
  return matchedHead
    ? `${preamble}\n  ${SANDBOX_SCRUB_SCRIPT}${rest}`
    : `${preamble}${SANDBOX_SCRUB_SCRIPT}\n${rest}`;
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

function getSiteSecurityHeaders(env, { sandboxHost = false } = {}) {
  if (!sandboxHost && env?.ALLOW_INDEXING === "1") {
    return BASE_SECURITY_HEADERS;
  }
  return NOINDEX_SECURITY_HEADERS;
}

function notFoundResponse(secHeaders) {
  return new Response("Not Found", {
    status: 404,
    headers: {
      ...secHeaders,
      "Content-Type": "text/plain; charset=utf-8",
      "Cache-Control": "no-store",
    },
  });
}

function methodNotAllowedResponse(secHeaders) {
  return new Response("Method Not Allowed", {
    status: 405,
    headers: {
      ...secHeaders,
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
      ...NOINDEX_SECURITY_HEADERS,
      "Content-Type": "text/html; charset=utf-8",
      "Cache-Control": "no-store",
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

function serveStaticPlainText(request, env, body, { sandboxHost = false } = {}) {
  const secHeaders = getSiteSecurityHeaders(env, { sandboxHost });
  if (request.method !== "GET" && request.method !== "HEAD") {
    return methodNotAllowedResponse(secHeaders);
  }
  return new Response(request.method === "HEAD" ? null : body, {
    status: 200,
    headers: {
      ...secHeaders,
      "Content-Type": "text/plain; charset=utf-8",
      "Cache-Control": "public, max-age=3600",
    },
  });
}

async function serveSandboxRuntimeConfig(request, env, url) {
  const secHeaders = getSiteSecurityHeaders(env, { sandboxHost: true });
  if (request.method !== "GET" && request.method !== "HEAD") {
    return methodNotAllowedResponse(secHeaders);
  }
  const assetRes = await env.ASSETS.fetch(
    new Request(new URL("/runtime_config.js", url.origin), { method: "GET" })
  );
  if (!assetRes.ok) {
    return new Response("Runtime config unavailable", {
      status: assetRes.status,
      headers: {
        ...secHeaders,
        "Content-Type": "text/plain; charset=utf-8",
        "Cache-Control": "no-store",
      },
    });
  }

  const baseJs = await assetRes.text();
  const { primaryOrigin, sandboxOrigin } = resolveSandboxConfigOrigins(url, env);
  const sandboxPatch = JSON.stringify({
    isSandboxOrigin: true,
    primaryOrigin,
    sandboxOrigin,
  });
  const combinedJs =
    `${baseJs.replace(/\s*$/, "")}\n` +
    "window.__LIVEMD_SANDBOX_MODE__ = true;\n" +
    `window.__LIVEMD_CONFIG__ = Object.assign({}, window.__LIVEMD_CONFIG__ || {}, ${sandboxPatch});\n`;

  return new Response(request.method === "HEAD" ? null : combinedJs, {
    status: 200,
    headers: {
      ...secHeaders,
      "Content-Type": "application/javascript; charset=utf-8",
      "Cache-Control": "no-cache",
    },
  });
}

async function serveTermsHtml(request, env, origin, { sandboxHost = false } = {}) {
  const secHeaders = getSiteSecurityHeaders(env, { sandboxHost });
  if (request.method !== "GET" && request.method !== "HEAD") {
    return methodNotAllowedResponse(secHeaders);
  }

  let assetRes = await env.ASSETS.fetch(
    new Request(new URL("/terms", origin), {
      method: request.method,
      headers: request.headers,
    })
  );
  if (
    assetRes.status === 404 ||
    (assetRes.status >= 300 && assetRes.status < 400 && assetRes.status !== 304)
  ) {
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
  if (!sandboxHost && env?.ALLOW_INDEXING === "1") {
    headers.delete("X-Robots-Tag");
  }
  headers.set("Cache-Control", "no-cache");

  if (
    sandboxHost &&
    request.method !== "HEAD" &&
    assetRes.status === 200 &&
    !headers.has("Content-Encoding")
  ) {
    const patchedHtml = injectSandboxScrubScript(await assetRes.text());
    headers.delete("Content-Length");
    return new Response(patchedHtml, {
      status: assetRes.status,
      headers,
    });
  }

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
        ? methodNotAllowedResponse(NOINDEX_SECURITY_HEADERS)
        : notFoundResponse(NOINDEX_SECURITY_HEADERS);
    }

    const redirect = maybeHttpsRedirect(url);
    if (redirect) {
      return redirect;
    }

    const { pathname } = url;
    const sandboxHost = isSandboxHost(url, env);

    if (pathname === "/livebook" || pathname.startsWith("/livebook/")) {
      return new Response(request.method === "HEAD" ? null : LIVEBOOK_GUARD_HTML, {
        status: 503,
        headers: GUARD_HEADERS,
      });
    }

    if (pathname === "/.well-known/security.txt") {
      return serveStaticPlainText(request, env, SECURITY_TXT_BODY, { sandboxHost });
    }

    if (pathname === "/robots.txt") {
      const allowIndexing = !sandboxHost && env?.ALLOW_INDEXING === "1";
      return serveStaticPlainText(
        request,
        env,
        allowIndexing ? PROD_ROBOTS_TXT_BODY : DISALLOW_ROBOTS_TXT_BODY,
        { sandboxHost }
      );
    }

    if (sandboxHost && pathname === "/runtime_config.js") {
      return serveSandboxRuntimeConfig(request, env, url);
    }

    if (isPolicyHtmlPath(pathname)) {
      return serveTermsHtml(request, env, url.origin, { sandboxHost });
    }

    const shareMatch = SHARE_PATH_RE.exec(pathname);
    if (shareMatch) {
      if (request.method !== "GET" && request.method !== "HEAD") {
        return methodNotAllowedResponse(NOINDEX_SECURITY_HEADERS);
      }
      const roomId = shareMatch[1];
      const blockStatus = await isAbuseBlocked(env, "room", roomId);
      if (blockStatus.blocked) {
        return suspended451Response(request);
      }
      const shareOrigin = resolveShareOrigin(env);
      return new Response(null, {
        status: 302,
        headers: {
          Location: `${shareOrigin}/s/${roomId}`,
          "Cache-Control": "no-store",
          ...NOINDEX_SECURITY_HEADERS,
        },
      });
    }

    if (pathname === "/" || pathname === "/index.html") {
      const joinCandidates = [];
      for (const paramName of ["join", "room"]) {
        const val = (url.searchParams.get(paramName) || "").trim();
        if (ROOM_ID_RE.test(val) && !joinCandidates.includes(val)) {
          joinCandidates.push(val);
        }
      }
      for (const roomId of joinCandidates) {
        const blockStatus = await isAbuseBlocked(env, "room", roomId);
        if (blockStatus.blocked) {
          return suspended451Response(request);
        }
      }
    }

    const allowIndexing = !sandboxHost && env?.ALLOW_INDEXING === "1";
    const res = await env.ASSETS.fetch(request);
    const headers = new Headers(res.headers);

    if (!allowIndexing) {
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

    if (
      sandboxHost &&
      request.method !== "HEAD" &&
      res.status === 200 &&
      (headers.get("Content-Type") || "").toLowerCase().includes("text/html") &&
      !headers.has("Content-Encoding")
    ) {
      const patchedHtml = injectSandboxScrubScript(await res.text());
      headers.delete("Content-Length");
      return new Response(patchedHtml, {
        status: res.status,
        statusText: res.statusText,
        headers,
      });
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
