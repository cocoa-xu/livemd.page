// ============================================================================
// Strictly-Isolated, Read-Only Package Mirror Proxy over unkernel vsock (port 4098)
//
// Security model:
//   - Zero credentials: NEVER reads or sends any cookies, API keys, or
//     Authorization headers.
//   - Read-only: ONLY allows GET and HEAD (all other methods return 405).
//   - Strictly allowlists ONLY 3 prefixes: /hex/, /debian/, /debian-security/.
//   - Fail-closed path validation: rejects traversal (raw and multi-encoded),
//     backslashes, double slashes, query strings, fragments, @, control chars,
//     and paths > 512 chars.
//   - Fetches ONLY `${mirrorBase}${path}` with credentials: "omit",
//     redirect: "error", 45s abort timeout, and 64 MiB hard response size cap.
//   - Supports HTTP/1.1 keep-alive / pipelining and Connection: close so both
//     Debian apt-get and Erlang :httpc / Hex (Mix.install) work reliably.
// ============================================================================

const nativeFetch =
  typeof globalThis.fetch === "function" ? globalThis.fetch.bind(globalThis) : null;

export const PKG_PROXY_PORT = 4098;
export const PKG_PROXY_MAX_PATH_LEN = 512;
export const PKG_PROXY_MAX_RESPONSE_BYTES = 64 * 1024 * 1024; // 64 MiB
export const PKG_PROXY_TIMEOUT_MS = 45000;
export const PKG_PROXY_IDLE_TIMEOUT_MS = 60000;

const MAX_HEADER_BYTES = 32 * 1024;
const PKG_REL_PATH_RE = /^[A-Za-z0-9._~/+%-]+$/;
const HTTP_HEADER_NAME_RE = /^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$/;

const ALLOWED_PREFIXES = Object.freeze([
  Object.freeze({ repo: "hex", prefix: "/hex/" }),
  Object.freeze({ repo: "debian", prefix: "/debian/" }),
  Object.freeze({ repo: "debian-security", prefix: "/debian-security/" }),
]);

const SAFE_REQUEST_HEADERS = Object.freeze([
  ["if-none-match", "If-None-Match"],
  ["if-modified-since", "If-Modified-Since"],
  ["range", "Range"],
]);

const SAFE_RESPONSE_HEADERS = Object.freeze([
  ["content-type", "Content-Type"],
  ["etag", "ETag"],
  ["last-modified", "Last-Modified"],
  ["content-range", "Content-Range"],
  ["accept-ranges", "Accept-Ranges"],
  ["x-hex-freshness", "X-Hex-Freshness"],
]);

const STATUS_TEXT = Object.freeze({
  200: "OK",
  204: "No Content",
  205: "Reset Content",
  206: "Partial Content",
  304: "Not Modified",
  400: "Bad Request",
  403: "Forbidden",
  404: "Not Found",
  405: "Method Not Allowed",
  413: "Payload Too Large",
  416: "Range Not Satisfiable",
  431: "Request Header Fields Too Large",
  500: "Internal Server Error",
  502: "Bad Gateway",
  503: "Service Unavailable",
  504: "Gateway Timeout",
});

const utf8Enc = new TextEncoder();
const CRLF2 = new Uint8Array([13, 10, 13, 10]);

function latin1Enc(str) {
  const out = new Uint8Array(str.length);
  for (let i = 0; i < str.length; i++) {
    out[i] = str.charCodeAt(i) & 0xff;
  }
  return out;
}

function latin1Dec(bytes) {
  let out = "";
  const chunkSize = 8192;
  for (let i = 0; i < bytes.length; i += chunkSize) {
    out += String.fromCharCode(...bytes.subarray(i, i + chunkSize));
  }
  return out;
}

const ZERO_CHUNK = latin1Enc("0\r\n\r\n");

function concatBytes(a, b) {
  const out = new Uint8Array(a.byteLength + b.byteLength);
  out.set(a, 0);
  out.set(b, a.byteLength);
  return out;
}

function indexOfBytes(haystack, needle, startOffset = 0, haystackLen = haystack.length) {
  const start = Math.max(0, startOffset);
  const limit = haystackLen - needle.length;
  outer: for (let i = start; i <= limit; i++) {
    for (let j = 0; j < needle.length; j++) {
      if (haystack[i + j] !== needle[j]) continue outer;
    }
    return i;
  }
  return -1;
}

function sanitizeHeaderValue(v) {
  return String(v).replace(/[\r\n\0]+/g, " ");
}

function encodeChunk(bytes) {
  const head = latin1Enc(`${bytes.byteLength.toString(16)}\r\n`);
  const frame = new Uint8Array(head.byteLength + bytes.byteLength + 2);
  frame.set(head, 0);
  frame.set(bytes, head.byteLength);
  frame[head.byteLength + bytes.byteLength] = 13;
  frame[head.byteLength + bytes.byteLength + 1] = 10;
  return frame;
}

class StreamBuffer {
  constructor(reader) {
    this.reader = reader;
    this.buf = new Uint8Array(0);
    this.eof = false;
  }

  _compactBuf() {
    if (this.buf.byteLength === 0) {
      this.buf = new Uint8Array(0);
    } else if (
      this.buf.buffer.byteLength > 65536 &&
      this.buf.byteLength < this.buf.buffer.byteLength / 4
    ) {
      this.buf = this.buf.slice();
    }
  }

  async readUntil(markerBytes, maxBytes = MAX_HEADER_BYTES, timeoutMs = 0) {
    if (this.buf.byteLength > 0) {
      const idx = indexOfBytes(this.buf, markerBytes, 0, this.buf.byteLength);
      if (idx !== -1) {
        if (idx > maxBytes) {
          const err = new Error("HTTP header too large");
          err.code = "HEADER_TOO_LARGE";
          throw err;
        }
        const chunk = this.buf.slice(0, idx);
        this.buf = this.buf.subarray(idx + markerBytes.length);
        this._compactBuf();
        return chunk;
      }
      if (this.buf.byteLength > maxBytes) {
        const err = new Error("HTTP header too large");
        err.code = "HEADER_TOO_LARGE";
        throw err;
      }
    }
    if (this.eof) {
      if (this.buf.byteLength === 0) return null;
      const err = new Error("Unexpected EOF while reading HTTP header");
      err.code = "UNEXPECTED_EOF";
      throw err;
    }

    let cap = Math.max(256, this.buf.byteLength * 2);
    let arr = new Uint8Array(cap);
    let len = this.buf.byteLength;
    if (len > 0) arr.set(this.buf, 0);
    this.buf = new Uint8Array(0);
    let scanOffset = Math.max(0, len - (markerBytes.length - 1));
    const deadline = timeoutMs > 0 ? Date.now() + timeoutMs : 0;

    const readNext = async () => {
      if (!deadline) return this.reader.read();
      const remaining = deadline - Date.now();
      if (remaining <= 0) {
        const err = new Error("Keep-alive idle header timeout");
        err.code = "IDLE_TIMEOUT";
        throw err;
      }
      const readPromise = this.reader.read();
      let timerId = null;
      const timeoutPromise = new Promise((_, reject) => {
        timerId = setTimeout(() => {
          const err = new Error("Keep-alive idle header timeout");
          err.code = "IDLE_TIMEOUT";
          reject(err);
        }, remaining);
        timerId.unref?.();
      });
      try {
        return await Promise.race([readPromise, timeoutPromise]);
      } catch (err) {
        readPromise.catch(() => {});
        throw err;
      } finally {
        if (timerId !== null) clearTimeout(timerId);
      }
    };

    while (true) {
      const { value, done } = await readNext();
      if (done) {
        this.eof = true;
        if (len === 0) return null;
        const err = new Error("Unexpected EOF while reading HTTP header");
        err.code = "UNEXPECTED_EOF";
        throw err;
      }
      if (!value || !value.byteLength) continue;

      const needed = len + value.byteLength;
      if (needed > cap) {
        while (cap < needed) cap *= 2;
        const next = new Uint8Array(cap);
        if (len > 0) next.set(arr.subarray(0, len), 0);
        arr = next;
      }
      arr.set(value, len);
      len = needed;

      const searchLimit = Math.min(len, maxBytes + markerBytes.length);
      const idx = indexOfBytes(arr, markerBytes, scanOffset, searchLimit);
      if (idx !== -1) {
        if (idx > maxBytes) {
          const err = new Error("HTTP header too large");
          err.code = "HEADER_TOO_LARGE";
          throw err;
        }
        const chunk = arr.slice(0, idx);
        const remStart = idx + markerBytes.length;
        this.buf = remStart < len ? arr.slice(remStart, len) : new Uint8Array(0);
        return chunk;
      }
      if (len > maxBytes) {
        const err = new Error("HTTP header too large");
        err.code = "HEADER_TOO_LARGE";
        throw err;
      }
      scanOffset = Math.max(0, len - (markerBytes.length - 1));
    }
  }
}

function hasUnsafeDecodedPath(decoded) {
  if (
    /[\u0000-\u001f\u007f]/.test(decoded) ||
    /\s/.test(decoded) ||
    decoded.includes("\\") ||
    decoded.includes("..") ||
    decoded.includes("//") ||
    decoded.includes("?") ||
    decoded.includes("#") ||
    decoded.includes("@")
  ) {
    return true;
  }
  const segs = decoded.split("/");
  return segs.some((s) => s === "" || s === "." || s === "..");
}

/**
 * Strictly validate a guest package mirror request path.
 *
 * Allows ONLY:
 *   - /hex/<relPath>
 *   - /debian/<relPath>
 *   - /debian-security/<relPath>
 *
 * Rejects traversal (raw and multi-encoded), backslashes, double slashes,
 * query strings, fragments, @, raw colons, control chars, whitespace,
 * unknown prefixes, empty relative paths, and paths > 512 chars.
 *
 * @param {string} rawPath
 * @returns {{ ok: true, repo: string, prefix: string, relPath: string, normalizedPath: string } | { ok: false, status: number, error: string }}
 */
export function validatePkgPath(rawPath) {
  if (typeof rawPath !== "string" || rawPath.length === 0) {
    return { ok: false, status: 400, error: "Path must be a non-empty string" };
  }
  if (rawPath.length > PKG_PROXY_MAX_PATH_LEN) {
    return { ok: false, status: 400, error: "Path exceeds maximum length (512)" };
  }
  if (!rawPath.startsWith("/")) {
    return { ok: false, status: 400, error: "Origin-form path required" };
  }
  if (
    /[\u0000-\u001f\u007f]/.test(rawPath) ||
    /\s/.test(rawPath) ||
    rawPath.includes("?") ||
    rawPath.includes("#") ||
    rawPath.includes("\\") ||
    rawPath.includes("//") ||
    rawPath.includes("..") ||
    rawPath.includes("@") ||
    rawPath.includes(":")
  ) {
    return { ok: false, status: 400, error: "Forbidden character or sequence in path" };
  }

  let matched = null;
  for (const entry of ALLOWED_PREFIXES) {
    if (rawPath.startsWith(entry.prefix)) {
      matched = entry;
      break;
    }
  }
  if (!matched) {
    return { ok: false, status: 403, error: "Forbidden (path prefix not allowlisted)" };
  }

  const relPath = rawPath.slice(matched.prefix.length);
  if (!relPath || relPath.startsWith("/") || relPath.endsWith("/")) {
    return { ok: false, status: 400, error: "Invalid package path" };
  }
  if (!PKG_REL_PATH_RE.test(relPath)) {
    return { ok: false, status: 400, error: "Disallowed characters in package path" };
  }
  if (/%(?![0-9A-Fa-f]{2})/.test(relPath)) {
    return { ok: false, status: 400, error: "Malformed percent-encoding" };
  }
  if (relPath.split("/").some((s) => s === "" || s === "." || s === "..")) {
    return { ok: false, status: 400, error: "Forbidden path segment" };
  }

  let cur = relPath;
  let converged = false;
  for (let pass = 0; pass < 4; pass++) {
    let next;
    try {
      next = decodeURIComponent(cur);
    } catch {
      return { ok: false, status: 400, error: "Malformed percent-encoding" };
    }
    if (hasUnsafeDecodedPath(next)) {
      return { ok: false, status: 400, error: "Forbidden encoded path sequence" };
    }
    if (next === cur) {
      converged = true;
      break;
    }
    cur = next;
  }
  if (!converged) {
    return { ok: false, status: 400, error: "Non-converging percent-encoding" };
  }

  return {
    ok: true,
    repo: matched.repo,
    prefix: matched.prefix,
    relPath,
    normalizedPath: `${matched.prefix}${relPath}`,
  };
}

function isLoopbackHostname(hostname) {
  const h = String(hostname || "").toLowerCase();
  return h === "127.0.0.1" || h === "localhost" || h === "::1" || h === "[::1]";
}

function normalizeMirrorBase(mirrorBase) {
  if (typeof mirrorBase !== "string") {
    throw new Error("attachPkgProxy: mirrorBase must be a non-empty string");
  }
  const trimmed = mirrorBase.trim().replace(/\/+$/, "");
  if (!trimmed) {
    throw new Error("attachPkgProxy: mirrorBase must be a non-empty string");
  }
  if (
    /[\u0000-\u001f\u007f]/.test(trimmed) ||
    /\s/.test(trimmed) ||
    trimmed.includes("\\") ||
    trimmed.includes("?") ||
    trimmed.includes("#")
  ) {
    throw new Error("attachPkgProxy: invalid mirrorBase");
  }

  if (trimmed.startsWith("/")) {
    if (trimmed.startsWith("//") || trimmed.includes("..")) {
      throw new Error("attachPkgProxy: invalid relative mirrorBase");
    }
    const selfOrigin =
      typeof globalThis.location?.origin === "string" &&
      globalThis.location.origin !== "null"
        ? globalThis.location.origin
        : null;
    return {
      rawBase: trimmed,
      expectedOrigin: selfOrigin,
      expectedBasePath: trimmed,
    };
  }

  let parsed;
  try {
    parsed = new URL(trimmed);
  } catch {
    throw new Error("attachPkgProxy: mirrorBase is not a valid URL");
  }
  if (parsed.username || parsed.password || parsed.search || parsed.hash) {
    throw new Error("attachPkgProxy: mirrorBase must not contain credentials, query, or hash");
  }
  const isHttps = parsed.protocol === "https:";
  const isLocalHttp = parsed.protocol === "http:" && isLoopbackHostname(parsed.hostname);
  if (!isHttps && !isLocalHttp) {
    throw new Error("attachPkgProxy: mirrorBase must use https:// (or loopback http://)");
  }
  const basePath = parsed.pathname.replace(/\/+$/, "");
  return {
    rawBase: `${parsed.origin}${basePath}`,
    expectedOrigin: parsed.origin,
    expectedBasePath: basePath,
  };
}

function parseRequestHead(rawHead) {
  const lines = latin1Dec(rawHead).split("\r\n");
  if (!lines.length || !lines[0]) return { error: "Empty request line" };
  if (lines[0].includes("\r") || lines[0].includes("\n")) {
    return { error: "Bare CR or LF in HTTP request line" };
  }

  const m = /^([A-Z!#$%&'*+\-.^_`|~]+) (\S+) HTTP\/(\d+)\.(\d+)$/.exec(lines[0]);
  if (!m) return { error: "Malformed HTTP request line" };

  const method = m[1].toUpperCase();
  const rawTarget = m[2];
  const httpMajor = Number(m[3]);
  const httpMinor = Number(m[4]);

  const headerMap = new Map();
  for (let i = 1; i < lines.length; i++) {
    const line = lines[i];
    if (line.includes("\r") || line.includes("\n")) {
      return { error: "Bare CR or LF in HTTP header line" };
    }
    if (!line) return { error: "Empty line inside HTTP headers" };
    const colon = line.indexOf(":");
    if (colon <= 0) return { error: "Malformed HTTP header line" };
    const rawName = line.slice(0, colon);
    if (!HTTP_HEADER_NAME_RE.test(rawName)) {
      return { error: "Invalid HTTP header name" };
    }
    const val = line.slice(colon + 1).trim();
    const lk = rawName.toLowerCase();
    const list = headerMap.get(lk);
    if (list) list.push(val);
    else headerMap.set(lk, [val]);
  }

  const isHttp11OrNewer = httpMajor > 1 || (httpMajor === 1 && httpMinor >= 1);
  if (isHttp11OrNewer) {
    const hostValues = headerMap.get("host") || [];
    if (hostValues.length !== 1) {
      return { error: "HTTP/1.1 requires exactly one Host header" };
    }
    const hostVal = hostValues[0];
    if (!hostVal || /[\u0000-\u0020\u007f/?#@\\]/.test(hostVal)) {
      return { error: "Invalid Host header" };
    }
  }

  const connValues = headerMap.get("connection") || [];
  const connTokens = new Set();
  for (const v of connValues) {
    for (const tok of v.split(",")) {
      const t = tok.trim().toLowerCase();
      if (t) connTokens.add(t);
    }
  }

  const keepAlive = isHttp11OrNewer ? !connTokens.has("close") : connTokens.has("keep-alive");

  const teValues = headerMap.get("transfer-encoding") || [];
  const clValues = headerMap.get("content-length") || [];

  let hasBody = teValues.length > 0;
  for (const rawCl of clValues) {
    const trimmed = rawCl.trim();
    if (!/^\d+$/.test(trimmed)) return { error: "Invalid Content-Length" };
    if (Number(trimmed) > 0) hasBody = true;
  }

  return {
    method,
    rawTarget,
    httpMajor,
    httpMinor,
    isHttp11OrNewer,
    headerMap,
    keepAlive,
    hasBody,
  };
}

async function writeTextResponse(
  writer,
  status,
  message,
  { keepAlive = false, headOnly = false, extraHeaders = "" } = {}
) {
  const body = utf8Enc.encode(message);
  const reason = STATUS_TEXT[status] || "Error";
  const head =
    `HTTP/1.1 ${status} ${reason}\r\n` +
    `Content-Type: text/plain; charset=utf-8\r\n` +
    `Content-Length: ${body.byteLength}\r\n` +
    `Cache-Control: no-store\r\n` +
    extraHeaders +
    `Connection: ${keepAlive ? "keep-alive" : "close"}\r\n\r\n`;
  const headBytes = latin1Enc(head);
  if (headOnly) {
    await writer.write(headBytes);
  } else {
    await writer.write(concatBytes(headBytes, body));
  }
}

/**
 * Attach the read-only package mirror vsock listener on guest port 4098.
 *
 * @param {object} vm - unkernel VM instance exposing `vm.vsock.listen(port, cb)`
 * @param {object} options
 * @param {string} [options.mirrorBase] - e.g. "https://images.livemd.page/__pkg" or "/__pkg"
 * @param {string} [options.imagesOrigin] - alternative to mirrorBase, derives `${imagesOrigin}/__pkg`
 * @param {number} [options.port=4098]
 * @param {((evt: object) => void) | null} [options.onLog=null]
 * @param {typeof fetch | null} [options.fetchImpl=null]
 * @returns {(() => void) & { close: () => void, detach: () => void, port: number, listener: any }}
 */
export function attachPkgProxy(
  vm,
  {
    mirrorBase = null,
    imagesOrigin = null,
    port = PKG_PROXY_PORT,
    onLog = null,
    fetchImpl = null,
    idleTimeoutMs = PKG_PROXY_IDLE_TIMEOUT_MS,
  } = {}
) {
  const listenFn =
    typeof vm?.vsock?.listen === "function"
      ? vm.vsock.listen.bind(vm.vsock)
      : typeof vm?.listen === "function"
        ? vm.listen.bind(vm)
        : null;
  if (!listenFn) {
    throw new Error("attachPkgProxy: vm.vsock.listen is not available");
  }

  const doFetch = typeof fetchImpl === "function" ? fetchImpl : nativeFetch;
  if (typeof doFetch !== "function") {
    throw new Error("attachPkgProxy: fetch is not available");
  }

  const resolvedMirrorBase =
    typeof mirrorBase === "string" && mirrorBase.trim()
      ? mirrorBase
      : typeof imagesOrigin === "string" && imagesOrigin.trim()
        ? `${imagesOrigin.trim().replace(/\/+$/, "")}/__pkg`
        : "";
  const mirror = normalizeMirrorBase(resolvedMirrorBase);
  const activeConns = new Set();
  const activeControllers = new Set();
  let closed = false;

  function emitLog(entry) {
    if (typeof onLog !== "function") return;
    try {
      onLog(entry);
    } catch {}
  }

  async function handleConn(conn) {
    activeConns.add(conn);
    const reader = conn.readable.getReader();
    const writer = conn.writable.getWriter();
    const sb = new StreamBuffer(reader);

    let connClosed = false;
    let currentAc = null;
    conn.closed
      ?.then(() => {
        connClosed = true;
        if (currentAc) currentAc.abort();
      })
      .catch(() => {});

    try {
      for (;;) {
        if (closed || connClosed) break;

        let rawHead;
        try {
          rawHead = await sb.readUntil(CRLF2, MAX_HEADER_BYTES, idleTimeoutMs);
        } catch (err) {
          if (err?.code === "HEADER_TOO_LARGE") {
            await writeTextResponse(writer, 431, "Request Header Fields Too Large").catch(() => {});
          }
          break;
        }
        if (rawHead === null) break;

        const parsed = parseRequestHead(rawHead);
        if (parsed.error) {
          await writeTextResponse(writer, 400, parsed.error).catch(() => {});
          break;
        }

        const { method, rawTarget, isHttp11OrNewer, headerMap, keepAlive, hasBody } = parsed;
        const headOnly = method === "HEAD";

        // Strictly GET and HEAD ONLY (read-only package mirror)
        if (method !== "GET" && method !== "HEAD") {
          await writeTextResponse(writer, 405, "Method Not Allowed", {
            keepAlive: false,
            headOnly: false,
            extraHeaders: "Allow: GET, HEAD\r\n",
          }).catch(() => {});
          emitLog({ method, path: rawTarget, status: 405, error: "Method Not Allowed" });
          break;
        }

        // Reject request bodies on GET/HEAD (prevents smuggling / desync)
        if (hasBody) {
          await writeTextResponse(writer, 400, "Request body is not allowed for GET/HEAD", {
            keepAlive: false,
            headOnly,
          }).catch(() => {});
          break;
        }

        // Strict path validation (only /hex/*, /debian/*, /debian-security/*)
        const validated = validatePkgPath(rawTarget);
        if (!validated.ok) {
          await writeTextResponse(writer, validated.status, validated.error, {
            keepAlive: false,
            headOnly,
          }).catch(() => {});
          emitLog({ method, path: rawTarget, status: validated.status, error: validated.error });
          break;
        }

        const fetchUrl = `${mirror.rawBase}${validated.normalizedPath}`;
        if (mirror.expectedOrigin) {
          let resolvedUrl;
          try {
            resolvedUrl = new URL(fetchUrl, mirror.expectedOrigin);
          } catch {
            await writeTextResponse(writer, 403, "Forbidden (invalid mirror URL)", {
              keepAlive: false,
              headOnly,
            }).catch(() => {});
            break;
          }
          const requiredPrefix = `${mirror.expectedBasePath}${validated.prefix}`;
          if (
            resolvedUrl.origin !== mirror.expectedOrigin ||
            !resolvedUrl.pathname.startsWith(requiredPrefix) ||
            resolvedUrl.search !== "" ||
            resolvedUrl.hash !== ""
          ) {
            await writeTextResponse(writer, 403, "Forbidden (mirror origin escape rejected)", {
              keepAlive: false,
              headOnly,
            }).catch(() => {});
            break;
          }
        }

        // Forward ONLY safe conditional & range headers
        const outHeaders = new Headers();
        for (const [srcLower, dstName] of SAFE_REQUEST_HEADERS) {
          const vals = headerMap.get(srcLower);
          if (vals && vals.length > 0) {
            const joined = sanitizeHeaderValue(vals.join(", "));
            if (joined) {
              try {
                outHeaders.set(dstName, joined);
              } catch {}
            }
          }
        }

        const ac = new AbortController();
        currentAc = ac;
        activeControllers.add(ac);
        let timedOut = false;
        const timer = setTimeout(() => {
          timedOut = true;
          ac.abort();
        }, PKG_PROXY_TIMEOUT_MS);

        if (closed || connClosed) {
          clearTimeout(timer);
          activeControllers.delete(ac);
          currentAc = null;
          ac.abort();
          break;
        }

        const startedAt = Date.now();
        let res;
        try {
          res = await doFetch(fetchUrl, {
            method,
            headers: outHeaders,
            credentials: "omit",
            redirect: "error",
            signal: ac.signal,
          });
        } catch (err) {
          clearTimeout(timer);
          activeControllers.delete(ac);
          currentAc = null;
          if (closed || connClosed || (ac.signal.aborted && !timedOut)) break;
          const status = timedOut ? 504 : 502;
          const msg = timedOut
            ? "Gateway Timeout"
            : `Bad Gateway (${err?.message || "mirror fetch failed"})`;
          await writeTextResponse(writer, status, msg, { keepAlive: false, headOnly }).catch(
            () => {}
          );
          emitLog({
            method,
            path: validated.normalizedPath,
            status,
            durationMs: Date.now() - startedAt,
            error: msg,
          });
          break;
        }

        const noBody =
          headOnly ||
          res.status === 204 ||
          res.status === 205 ||
          res.status === 304 ||
          (res.status >= 100 && res.status < 200);

        const rawCe = res.headers.get("content-encoding");
        const rawCl = res.headers.get("content-length");
        let knownLen = null;
        if (!rawCe && rawCl !== null && /^\d+$/.test(rawCl.trim())) {
          const parsedLen = Number(rawCl.trim());
          if (Number.isSafeInteger(parsedLen) && parsedLen >= 0) {
            knownLen = parsedLen;
          }
        }
        if (!noBody && !res.body && knownLen === null) {
          knownLen = 0;
        }

        if (knownLen !== null && knownLen > PKG_PROXY_MAX_RESPONSE_BYTES) {
          clearTimeout(timer);
          activeControllers.delete(ac);
          currentAc = null;
          try {
            await res.body?.cancel?.();
          } catch {}
          await writeTextResponse(writer, 502, "Upstream response exceeds 64 MiB limit", {
            keepAlive: false,
            headOnly,
          }).catch(() => {});
          emitLog({
            method,
            path: validated.normalizedPath,
            status: 502,
            durationMs: Date.now() - startedAt,
            error: "Response too large",
          });
          break;
        }

        const useChunked = !noBody && knownLen === null && isHttp11OrNewer;
        const useCloseDelimited = !noBody && knownLen === null && !isHttp11OrNewer;
        const respKeepAlive = keepAlive && !useCloseDelimited;

        const reason = sanitizeHeaderValue(res.statusText || STATUS_TEXT[res.status] || "OK");
        let respHead = `HTTP/1.1 ${res.status} ${reason}\r\n`;
        for (const [srcLower, dstName] of SAFE_RESPONSE_HEADERS) {
          const val = res.headers.get(srcLower);
          if (val !== null) {
            respHead += `${dstName}: ${sanitizeHeaderValue(val)}\r\n`;
          }
        }
        if (knownLen !== null && (headOnly || !noBody)) {
          respHead += `Content-Length: ${knownLen}\r\n`;
        } else if (useChunked) {
          respHead += "Transfer-Encoding: chunked\r\n";
        }
        respHead += `Connection: ${respKeepAlive ? "keep-alive" : "close"}\r\n\r\n`;

        let streamOk = true;
        let bytesWritten = 0;
        let bodyReader = null;
        try {
          await writer.write(latin1Enc(respHead));

          if (noBody) {
            try {
              await res.body?.cancel?.();
            } catch {}
          } else if (res.body) {
            bodyReader = res.body.getReader();
            while (true) {
              const { value, done } = await bodyReader.read();
              if (done) break;
              if (!value || !value.byteLength) continue;
              bytesWritten += value.byteLength;
              if (
                bytesWritten > PKG_PROXY_MAX_RESPONSE_BYTES ||
                (knownLen !== null && bytesWritten > knownLen)
              ) {
                streamOk = false;
                ac.abort();
                break;
              }
              if (useChunked) {
                await writer.write(encodeChunk(value));
              } else {
                await writer.write(value);
              }
            }
            if (streamOk) {
              if (knownLen !== null && bytesWritten !== knownLen) {
                streamOk = false;
              } else if (useChunked) {
                await writer.write(ZERO_CHUNK);
              }
            }
          } else if (useChunked) {
            await writer.write(ZERO_CHUNK);
          } else if (knownLen !== null && knownLen !== 0) {
            streamOk = false;
          }
        } catch {
          streamOk = false;
          ac.abort();
          try {
            await bodyReader?.cancel?.();
          } catch {}
        } finally {
          clearTimeout(timer);
          if (!streamOk && bodyReader) {
            try {
              await bodyReader.cancel();
            } catch {}
          }
          try {
            bodyReader?.releaseLock?.();
          } catch {}
          activeControllers.delete(ac);
          currentAc = null;
        }

        emitLog({
          method,
          path: validated.normalizedPath,
          status: res.status,
          bytes: bytesWritten,
          durationMs: Date.now() - startedAt,
          ok: streamOk,
        });

        if (!streamOk) {
          try {
            conn.reset?.();
          } catch {}
          break;
        }
        if (!respKeepAlive) break;
      }
    } catch {
      // Connection EOF / reset — cleaned up in finally
    } finally {
      if (currentAc) {
        currentAc.abort();
        activeControllers.delete(currentAc);
        currentAc = null;
      }
      try {
        await reader.cancel();
      } catch {}
      try {
        reader.releaseLock();
      } catch {}
      try {
        writer.releaseLock();
      } catch {}
      try {
        conn.close?.();
      } catch {}
      activeConns.delete(conn);
    }
  }

  const listener = listenFn(port, (conn) => {
    if (closed) {
      try {
        conn.reset?.();
      } catch {}
      try {
        conn.close?.();
      } catch {}
      return;
    }
    handleConn(conn).catch(() => {});
  });

  function detach() {
    if (closed) return;
    closed = true;
    try {
      listener?.close?.();
    } catch {}
    for (const ac of activeControllers) {
      try {
        ac.abort();
      } catch {}
    }
    activeControllers.clear();
    for (const conn of activeConns) {
      try {
        conn.close?.();
      } catch {}
    }
    activeConns.clear();
  }

  detach.close = detach;
  detach.detach = detach;
  detach.port = port;
  detach.listener = listener;
  return detach;
}
