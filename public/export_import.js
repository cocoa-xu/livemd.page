// ============================================================================
// LiveMD Import / Export Utilities
//   - Zero-dependency Stored (method 0) ZIP archive builder with valid CRC-32
//   - Shareable zero-server #notebook= / #repro= base64url-gzip URL fragments
//   - Strict HTTPS-only External Notebook URL validator and GitHub/Gist normalizer
//   - Public GitHub / GitLab Repository Spec Parser, Archive Proxy URL Builder,
//     Fetcher and Safe Streaming tar.gz Extractor (USTAR / PAX / GNU LongName)
// ============================================================================

import {
  checkBlockedHost,
  extractRawHostname,
  hasPathTraversal,
  hasTrailingDotHostname,
  isExternalLoopbackOrLocalHost,
  isLoopbackHost,
  isSameOriginTarget,
} from "./url_ssrf.js";

const utf8Enc = new TextEncoder();
const utf8Dec = new TextDecoder();

// ============================================================================
// 1. Minimal Zero-Dependency ZIP Archive Builder (STORE method 0 + CRC-32)
// ============================================================================

const CRC_TABLE = (() => {
  const t = new Uint32Array(256);
  for (let i = 0; i < 256; i++) {
    let c = i;
    for (let j = 0; j < 8; j++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    t[i] = c >>> 0;
  }
  return t;
})();

export function crc32(bytes) {
  const data =
    bytes instanceof Uint8Array
      ? bytes
      : bytes instanceof ArrayBuffer
        ? new Uint8Array(bytes)
        : ArrayBuffer.isView(bytes)
          ? new Uint8Array(bytes.buffer, bytes.byteOffset, bytes.byteLength)
          : utf8Enc.encode(String(bytes ?? ""));
  let c = 0xffffffff;
  for (let i = 0; i < data.length; i++) c = CRC_TABLE[(c ^ data[i]) & 0xff] ^ (c >>> 8);
  return (c ^ 0xffffffff) >>> 0;
}

function sanitizeZipEntryName(rawName) {
  if (typeof rawName !== "string") {
    throw new Error("Invalid ZIP entry path");
  }
  if (rawName.includes("\0") || /[\u0000-\u001f\u007f]/.test(rawName)) {
    throw new Error("Invalid ZIP entry path: control character or NUL byte not allowed");
  }
  if (rawName.includes("\\")) {
    throw new Error(`Invalid ZIP entry path: backslash not allowed (${rawName})`);
  }
  const stripped = rawName.replace(/^\/+/, "");
  if (!stripped) {
    throw new Error("Invalid ZIP entry path: empty path");
  }
  const cleanSegments = [];
  for (const seg of stripped.split("/")) {
    if (!seg || seg === ".") continue;
    if (seg === "..") {
      throw new Error(`Invalid ZIP entry path: traversal segment not allowed (${rawName})`);
    }
    cleanSegments.push(seg);
  }
  if (cleanSegments.length === 0) {
    throw new Error("Invalid ZIP entry path: empty path");
  }
  return cleanSegments.join("/");
}

function currentDosDateTime(date = new Date()) {
  const year = Math.max(1980, Math.min(2107, date.getFullYear()));
  const dosDate = ((year - 1980) << 9) | ((date.getMonth() + 1) << 5) | date.getDate();
  const dosTime = (date.getHours() << 11) | (date.getMinutes() << 5) | (date.getSeconds() >> 1);
  return { dosTime: dosTime & 0xffff, dosDate: dosDate & 0xffff };
}

function toUint8Array(content) {
  if (content instanceof Uint8Array) return content;
  if (content instanceof ArrayBuffer) return new Uint8Array(content);
  if (ArrayBuffer.isView(content)) {
    return new Uint8Array(content.buffer, content.byteOffset, content.byteLength);
  }
  return utf8Enc.encode(String(content ?? ""));
}

/**
 * Build a Stored (method 0) ZIP archive as a contiguous Uint8Array with valid
 * CRC-32 checksums, UTF-8 filename flags, Local File Headers (PK\x03\x04),
 * Central Directory Headers (PK\x01\x02), and EOCD (PK\x05\x06).
 *
 * @param {Array<{ name?: string, relPath?: string, path?: string, content?: string | Uint8Array | ArrayBuffer, bytes?: Uint8Array | ArrayBuffer }>} files
 * @returns {Uint8Array}
 */
export function buildStoredZip(files) {
  if (!Array.isArray(files)) {
    throw new Error("buildStoredZip requires an array of file entries");
  }
  if (files.length > 0xffff) {
    throw new Error("ZIP archive exceeds maximum of 65535 entries");
  }

  const localChunks = [];
  const centralChunks = [];
  const { dosTime, dosDate } = currentDosDateTime();
  let offset = 0;

  for (const f of files) {
    const rawName = f?.name ?? f?.relPath ?? f?.path;
    const safeName = sanitizeZipEntryName(rawName);
    const nameBytes = utf8Enc.encode(safeName);
    if (nameBytes.length > 0xffff) {
      throw new Error("Invalid ZIP entry path: filename exceeds 65535 bytes");
    }
    const rawContent = f?.content !== undefined ? f.content : f?.bytes;
    const data = toUint8Array(rawContent);
    if (offset + 30 + nameBytes.length + data.length > 0xffffffff) {
      throw new Error("ZIP archive exceeds 4 GiB standard ZIP32 limit");
    }
    const crc = crc32(data);

    const lh = new Uint8Array(30 + nameBytes.length);
    const lv = new DataView(lh.buffer);
    lv.setUint32(0, 0x04034b50, true); // PK\x03\x04
    lv.setUint16(4, 20, true); // version needed: 2.0
    lv.setUint16(6, 0x0800, true); // general purpose bit 11: UTF-8
    lv.setUint16(8, 0, true); // compression method: 0 (STORE)
    lv.setUint16(10, dosTime, true);
    lv.setUint16(12, dosDate, true);
    lv.setUint32(14, crc, true);
    lv.setUint32(18, data.length, true);
    lv.setUint32(22, data.length, true);
    lv.setUint16(26, nameBytes.length, true);
    lv.setUint16(28, 0, true);
    lh.set(nameBytes, 30);

    const ch = new Uint8Array(46 + nameBytes.length);
    const cv = new DataView(ch.buffer);
    cv.setUint32(0, 0x02014b50, true); // PK\x01\x02
    cv.setUint16(4, 20, true); // version made by: 2.0
    cv.setUint16(6, 20, true); // version needed: 2.0
    cv.setUint16(8, 0x0800, true); // general purpose bit 11: UTF-8
    cv.setUint16(10, 0, true); // compression method: 0 (STORE)
    cv.setUint16(12, dosTime, true);
    cv.setUint16(14, dosDate, true);
    cv.setUint32(16, crc, true);
    cv.setUint32(20, data.length, true);
    cv.setUint32(24, data.length, true);
    cv.setUint16(28, nameBytes.length, true);
    cv.setUint16(30, 0, true);
    cv.setUint16(32, 0, true);
    cv.setUint16(34, 0, true);
    cv.setUint16(36, 0, true);
    cv.setUint32(38, 0, true);
    cv.setUint32(42, offset, true);
    ch.set(nameBytes, 46);

    localChunks.push(lh, data);
    centralChunks.push(ch);
    offset += lh.length + data.length;
  }

  let centralSize = 0;
  for (const c of centralChunks) centralSize += c.length;

  const eocd = new Uint8Array(22);
  const ev = new DataView(eocd.buffer);
  ev.setUint32(0, 0x06054b50, true); // PK\x05\x06
  ev.setUint16(4, 0, true);
  ev.setUint16(6, 0, true);
  ev.setUint16(8, files.length, true);
  ev.setUint16(10, files.length, true);
  ev.setUint32(12, centralSize, true);
  ev.setUint32(16, offset, true);
  ev.setUint16(20, 0, true);

  const totalLen = offset + centralSize + eocd.length;
  const out = new Uint8Array(totalLen);
  let pos = 0;
  for (const chunk of localChunks) {
    out.set(chunk, pos);
    pos += chunk.length;
  }
  for (const chunk of centralChunks) {
    out.set(chunk, pos);
    pos += chunk.length;
  }
  out.set(eocd, pos);
  return out;
}

export function createZipBlob(files) {
  return new Blob([buildStoredZip(files)], { type: "application/zip" });
}

export function triggerDownload(blob, filename) {
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 5000);
}

// ============================================================================
// 2. Zero-Server Shareable #notebook= / #repro= Base64url-Gzip URL Fragments
// ============================================================================

export const MAX_NOTEBOOK_FRAGMENT_BYTES = 2 * 1024 * 1024; // 2 MiB decompressed cap

function bytesToBase64Url(bytes) {
  let bin = "";
  const CHUNK = 8192;
  for (let i = 0; i < bytes.length; i += CHUNK) {
    const end = Math.min(i + CHUNK, bytes.length);
    for (let j = i; j < end; j++) {
      bin += String.fromCharCode(bytes[j]);
    }
  }
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function base64UrlToBytes(b64u) {
  if (typeof b64u !== "string" || b64u.length === 0 || !/^[A-Za-z0-9_-]+$/.test(b64u)) {
    throw new Error("Invalid base64url notebook fragment token");
  }
  const b64 = b64u.replace(/-/g, "+").replace(/_/g, "/") + "===".slice((b64u.length + 3) % 4);
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

function sanitizeNotebookFilename(rawName, fallback = "notebook.livemd") {
  const trimmed = String(rawName ?? "").trim();
  if (!trimmed) return fallback;
  const base = trimmed.split(/[\\/]/).pop() || "";
  const cleaned = base
    .replace(/[\u0000-\u001f\u007f]/g, "")
    .replace(/\.\.+/g, ".")
    .trim();
  if (!cleaned || cleaned === "." || cleaned === "..") return fallback;
  return cleaned.slice(0, 128);
}

async function gzipBytes(rawBytes) {
  const cs = new CompressionStream("gzip");
  const writer = cs.writable.getWriter();
  let writeErr = null;
  const writePromise = (async () => {
    try {
      await writer.write(rawBytes);
      await writer.close();
    } catch (e) {
      writeErr = e;
    } finally {
      try { writer.releaseLock(); } catch {}
    }
  })();
  const compressedBuf = await new Response(cs.readable).arrayBuffer();
  await writePromise;
  if (writeErr) throw writeErr;
  return new Uint8Array(compressedBuf);
}

function extractNotebookFragmentToken(hashStr) {
  if (typeof hashStr !== "string") return null;
  let str = hashStr.trim();
  if (!str) return null;

  const hashIdx = str.indexOf("#");
  if (hashIdx !== -1) {
    str = str.slice(hashIdx + 1);
  }
  if (!str) return null;

  for (const part of str.split("&")) {
    const eq = part.indexOf("=");
    if (eq <= 0) continue;
    const key = part.slice(0, eq).trim().toLowerCase();
    if (key === "notebook" || key === "repro") {
      const val = part.slice(eq + 1).trim();
      if (val) return { kind: key, token: val };
    }
  }
  return null;
}

export function hasNotebookFragment(hashStr) {
  return extractNotebookFragmentToken(hashStr) !== null;
}

/**
 * Encode a single .livemd notebook into a zero-server URL fragment
 *   #notebook=<base64url-gzip>  (or #repro=<base64url-gzip> when opts.prefix === "repro")
 */
export async function encodeNotebookFragment(
  text,
  filename = "notebook.livemd",
  { prefix = "notebook", maxBytes = MAX_NOTEBOOK_FRAGMENT_BYTES } = {}
) {
  if (typeof text !== "string") {
    throw new Error("Notebook content must be a string");
  }
  const kind = prefix === "repro" ? "repro" : "notebook";
  const limit = Number.isFinite(maxBytes) && maxBytes > 0 ? maxBytes : MAX_NOTEBOOK_FRAGMENT_BYTES;
  const safeName = sanitizeNotebookFilename(filename, "notebook.livemd");
  const payload = JSON.stringify({ v: 1, filename: safeName, content: text });
  const raw = utf8Enc.encode(payload);
  if (raw.byteLength > limit) {
    throw new Error(
      `Notebook payload exceeds ${Math.round(limit / (1024 * 1024))} MiB limit`
    );
  }
  const compressed = await gzipBytes(raw);
  return `#${kind}=${bytesToBase64Url(compressed)}`;
}

/**
 * Decode a `#notebook=<base64url-gzip>` or `#repro=<base64url-gzip>` fragment
 * with a strict 2 MiB decompressed streaming safety cap.
 *
 * Returns `{ kind, filename, text, content }`.
 */
export async function decodeNotebookFragment(
  hashStr,
  { maxBytes = MAX_NOTEBOOK_FRAGMENT_BYTES } = {}
) {
  const parsed = extractNotebookFragmentToken(hashStr);
  if (!parsed) {
    throw new Error("Missing #notebook= or #repro= fragment");
  }
  const limit = Number.isFinite(maxBytes) && maxBytes > 0 ? maxBytes : MAX_NOTEBOOK_FRAGMENT_BYTES;
  const maxTokenChars = Math.ceil(((limit + 4096) * 4) / 3) + 8;
  if (parsed.token.length > maxTokenChars) {
    throw new Error(
      `Notebook fragment exceeds maximum size (${Math.round(limit / 1024)} KiB limit)`
    );
  }

  const compressed = base64UrlToBytes(parsed.token);
  const rawBytes = await gunzipWithCap(compressed, limit, limit + 4096);
  const decodedText = utf8Dec.decode(rawBytes);

  let obj = null;
  try {
    obj = JSON.parse(decodedText);
  } catch {
    obj = null;
  }

  if (obj && typeof obj === "object" && !Array.isArray(obj)) {
    if (typeof obj.content === "string" || typeof obj.text === "string") {
      const content = typeof obj.content === "string" ? obj.content : obj.text;
      const filename = sanitizeNotebookFilename(obj.filename || obj.name || "notebook.livemd");
      return { kind: parsed.kind, filename, text: content, content };
    }
    const entries = Object.entries(obj).filter(([, v]) => typeof v === "string");
    if (entries.length > 0) {
      const pick =
        entries.find(([k]) => /\.livemd$/i.test(k)) ||
        entries.find(([k]) => /\.md$/i.test(k)) ||
        entries[0];
      const filename = sanitizeNotebookFilename(pick[0], "notebook.livemd");
      return {
        kind: parsed.kind,
        filename,
        text: pick[1],
        content: pick[1],
        files: Object.fromEntries(entries),
      };
    }
  }

  return {
    kind: parsed.kind,
    filename: "notebook.livemd",
    text: decodedText,
    content: decodedText,
  };
}

// ============================================================================
// 3. Strict HTTPS-Only External Notebook URL Validator and Normalizer
// ============================================================================

function safeDecodePathSegment(seg) {
  try {
    return decodeURIComponent(seg);
  } catch {
    return seg;
  }
}

function ensureLivemdFileName(rawSeg, fallback = "notebook.livemd") {
  const clean = sanitizeNotebookFilename(safeDecodePathSegment(rawSeg), fallback);
  if (!clean) return fallback;
  return clean.toLowerCase().endsWith(".livemd") ? clean : `${clean}.livemd`;
}

/**
 * Validate an external notebook URL strictly (HTTPS-only by default; optional
 * dev-only loopback HTTP when `allowLocalHttp` is true), enforcing canonical
 * SSRF protection against private, loopback, metadata, IPv6, local,
 * trailing-dot, and same-origin targets, and normalizing GitHub blob/raw,
 * GitHub Gist, and GitLab blob links cleanly.
 *
 * @param {string} rawUrl
 * @param {{ allowLocalHttp?: boolean, selfOrigin?: string | null }} [opts]
 * @returns {{ fetchUrl: string, fileName: string, displayHost: string }}
 */
export function validateExternalNotebookUrl(
  rawUrl,
  { allowLocalHttp = false, selfOrigin = undefined } = {}
) {
  if (typeof rawUrl !== "string") {
    throw new Error("Notebook URL must be a string");
  }
  const trimmed = rawUrl.trim();
  if (!trimmed) {
    throw new Error("Notebook URL is empty");
  }
  if (trimmed.length > 2048) {
    throw new Error("Notebook URL exceeds maximum length");
  }
  if (/[\u0000-\u001f\u007f\s]/.test(trimmed)) {
    throw new Error("Notebook URL contains disallowed whitespace or control characters");
  }
  if (trimmed.includes("\\")) {
    throw new Error("Backslashes are not allowed in notebook URL");
  }

  const schemeEnd = trimmed.indexOf("://");
  if (schemeEnd !== -1) {
    const afterAuthority = trimmed.slice(schemeEnd + 3);
    const pathStart = afterAuthority.indexOf("/");
    if (pathStart !== -1) {
      const rawPathOnly = afterAuthority.slice(pathStart).split(/[?#]/)[0];
      if (hasPathTraversal(rawPathOnly)) {
        throw new Error("Path traversal or non-converging encoding is not allowed in notebook URL");
      }
    }
  }

  let u;
  try {
    u = new URL(trimmed);
  } catch {
    throw new Error("Invalid notebook URL format");
  }

  const authorityMatch = /^[a-zA-Z][a-zA-Z0-9+.-]*:\/\/([^/?#]*)/.exec(trimmed);
  if (u.username || u.password || (authorityMatch && authorityMatch[1].includes("@"))) {
    throw new Error("Credentials in notebook URLs are not allowed");
  }

  const rawHostname = extractRawHostname(trimmed);
  if (hasTrailingDotHostname(rawHostname) || hasTrailingDotHostname(u.hostname)) {
    throw new Error("Trailing-dot hostnames are not allowed in notebook URL");
  }
  if (rawHostname.includes("%") || u.hostname.includes("%")) {
    throw new Error("IPv6 zone identifiers are not allowed in notebook URL");
  }

  const isHttps = u.protocol === "https:";
  const isLoopback = isLoopbackHost(u.hostname) && isLoopbackHost(rawHostname);
  const isAllowedDevLocalHttp = Boolean(allowLocalHttp) && u.protocol === "http:" && isLoopback;
  if (!isHttps && !isAllowedDevLocalHttp) {
    throw new Error("Only https:// notebook URLs are allowed");
  }

  const resolvedSelfOrigin =
    selfOrigin !== undefined
      ? selfOrigin
      : typeof location !== "undefined" && location?.origin && location.origin !== "null"
        ? location.origin
        : null;
  if (resolvedSelfOrigin && isSameOriginTarget(u, resolvedSelfOrigin)) {
    throw new Error("Same-origin notebook URLs are blocked");
  }

  if (!isAllowedDevLocalHttp) {
    const blockedErr = checkBlockedHost(u.hostname);
    if (blockedErr) {
      throw new Error(blockedErr);
    }
    if (
      isExternalLoopbackOrLocalHost(u.hostname) ||
      isExternalLoopbackOrLocalHost(rawHostname)
    ) {
      throw new Error("Blocked loopback, private, metadata, or local notebook URL host");
    }
  }

  const host = u.hostname.toLowerCase();
  const pathParts = u.pathname.split("/").filter(Boolean);
  for (const seg of pathParts) {
    let cur = seg;
    for (let pass = 0; pass < 4; pass++) {
      const next = safeDecodePathSegment(cur);
      if (
        next === "." ||
        next === ".." ||
        next.includes("..") ||
        next.includes("\\") ||
        next.includes("/") ||
        /[\u0000-\u001f\u007f]/.test(next)
      ) {
        throw new Error("Path traversal is not allowed in notebook URL");
      }
      if (next === cur) break;
      cur = next;
    }
  }

  // Normalize github.com/<owner>/<repo>/(blob|raw)/<ref>/<path...> -> raw.githubusercontent.com/...
  if (host === "github.com" || host === "www.github.com") {
    if (pathParts.length >= 5 && (pathParts[2] === "blob" || pathParts[2] === "raw")) {
      const [owner, repo, _mode, ...rest] = pathParts;
      const fetchUrl = `https://raw.githubusercontent.com/${owner}/${repo}/${rest.join("/")}`;
      const rawFile = safeDecodePathSegment(rest[rest.length - 1] || "notebook.livemd");
      const fileName = sanitizeNotebookFilename(rawFile, "notebook.livemd");
      return { fetchUrl, fileName, displayHost: "raw.githubusercontent.com" };
    }
  }

  // Normalize gist.github.com links -> raw gist URLs
  if (host === "gist.github.com") {
    if (pathParts.length >= 2 && /^[a-f0-9]+$/i.test(pathParts[1])) {
      const [user, gistId, ...rest] = pathParts;
      if (rest.length === 0) {
        return {
          fetchUrl: `https://gist.githubusercontent.com/${user}/${gistId}/raw`,
          fileName: `${gistId}.livemd`,
          displayHost: "gist.githubusercontent.com",
        };
      }
      if (rest[0] === "raw") {
        const tail = rest[rest.length - 1];
        const hasFile = rest.length >= 3 && tail && !/^[a-f0-9]{20,}$/i.test(tail);
        const fileName = hasFile
          ? sanitizeNotebookFilename(safeDecodePathSegment(tail), `${gistId}.livemd`)
          : `${gistId}.livemd`;
        return {
          fetchUrl: `https://gist.githubusercontent.com/${user}/${gistId}/${rest.join("/")}`,
          fileName,
          displayHost: "gist.githubusercontent.com",
        };
      }
    } else if (pathParts.length === 1 && /^[a-f0-9]+$/i.test(pathParts[0])) {
      const gistId = pathParts[0];
      return {
        fetchUrl: `https://gist.github.com/${gistId}/raw`,
        fileName: `${gistId}.livemd`,
        displayHost: "gist.github.com",
      };
    }
  }

  // Normalize gist.githubusercontent.com raw links cleanly
  if (host === "gist.githubusercontent.com") {
    const fetchUrl = `${u.origin}${u.pathname}${u.search}`;
    const last = pathParts[pathParts.length - 1] || "";
    const gistId = pathParts.length >= 2 && /^[a-f0-9]+$/i.test(pathParts[1]) ? pathParts[1] : "";
    const isFileSeg = last && last !== "raw" && !/^[a-f0-9]{20,}$/i.test(last);
    const fileName = isFileSeg
      ? sanitizeNotebookFilename(safeDecodePathSegment(last), "gist.livemd")
      : `${gistId || "gist"}.livemd`;
    return { fetchUrl, fileName, displayHost: "gist.githubusercontent.com" };
  }

  // Normalize gitlab.com/<group...>/<proj>/-/blob/<ref>/<path...> -> /-/raw/...
  if (host === "gitlab.com") {
    const dashIdx = pathParts.indexOf("-");
    if (dashIdx >= 2 && pathParts[dashIdx + 1] === "blob" && pathParts.length >= dashIdx + 4) {
      const rewritten = [...pathParts];
      rewritten[dashIdx + 1] = "raw";
      const fetchUrl = `https://gitlab.com/${rewritten.join("/")}`;
      const rawFile = safeDecodePathSegment(rewritten[rewritten.length - 1] || "notebook.livemd");
      const fileName = sanitizeNotebookFilename(rawFile, "notebook.livemd");
      return { fetchUrl, fileName, displayHost: "gitlab.com" };
    }
  }

  const fetchUrl = `${u.origin}${u.pathname}${u.search}`;
  const lastSeg = pathParts[pathParts.length - 1] || "";
  const fileName = lastSeg ? ensureLivemdFileName(lastSeg) : "notebook.livemd";
  return {
    fetchUrl,
    fileName,
    displayHost: u.host,
  };
}

// ============================================================================
// 4. Public GitHub / GitLab Repository Spec Parser, Archive Proxy URL &
//    Safe Streaming tar.gz Extractor (USTAR / PAX / GNU LongName)
// ============================================================================

export const MAX_GIT_ARCHIVE_BYTES = 32 * 1024 * 1024; // 32 MiB compressed archive cap
export const MAX_TAR_DECOMPRESSED_BYTES = 48 * 1024 * 1024; // 48 MiB uncompressed stream cap
export const MAX_TAR_SINGLE_FILE_BYTES = 8 * 1024 * 1024; // 8 MiB single file cap
export const MAX_TAR_FILES = 2000;

const REPO_OWNER_RE = /^[A-Za-z0-9][A-Za-z0-9_-]{0,99}$/;
const REPO_SEG_RE = /^[A-Za-z0-9._-]{1,100}$/;
const REPO_REF_SEG_RE = /^[A-Za-z0-9._-]{1,128}$/;
const REPO_SUBDIR_SEG_RE = /^[A-Za-z0-9._-]{1,128}$/;

const TAR_IGNORED_DIRS = new Set([
  ".git",
  "_build",
  "deps",
  "node_modules",
  ".elixir_ls",
  ".expert",
  ".opfs_deps",
  ".opfs_build",
  "mnt",
]);

function validateRepoOwnerSegment(owner, label = "repository owner") {
  if (typeof owner !== "string" || !REPO_OWNER_RE.test(owner) || owner.includes("..")) {
    throw new Error(`Invalid ${label} (${String(owner || "")})`);
  }
  return owner;
}

function validateRepoNameSegment(rawRepo, label = "repository name") {
  if (typeof rawRepo !== "string" || !rawRepo) {
    throw new Error(`Invalid ${label}`);
  }
  const stripped = rawRepo.endsWith(".git") ? rawRepo.slice(0, -4) : rawRepo;
  if (
    !stripped ||
    !REPO_SEG_RE.test(stripped) ||
    stripped === "." ||
    stripped === ".." ||
    stripped.includes("..") ||
    stripped.startsWith("-")
  ) {
    throw new Error(`Invalid ${label} (${rawRepo})`);
  }
  return stripped;
}

function validateGitLabProjectSegments(segments) {
  if (!Array.isArray(segments) || segments.length < 2 || segments.length > 10) {
    throw new Error("GitLab repository path must include namespace and project name");
  }
  const out = [];
  for (let i = 0; i < segments.length; i += 1) {
    let seg = segments[i];
    if (i === segments.length - 1 && seg.endsWith(".git")) {
      seg = seg.slice(0, -4);
    }
    if (
      !seg ||
      !REPO_SEG_RE.test(seg) ||
      seg === "." ||
      seg === ".." ||
      seg.includes("..") ||
      seg.startsWith(".") ||
      seg.startsWith("-")
    ) {
      throw new Error(`Invalid GitLab project path segment (${segments[i]})`);
    }
    out.push(seg);
  }
  return out;
}

function validateRepoRefString(rawRef) {
  const ref = String(rawRef ?? "").trim();
  if (!ref || ref.length > 200) {
    throw new Error("Invalid git ref");
  }
  if (
    /[\u0000-\u001f\u007f]/.test(ref) ||
    /\s/.test(ref) ||
    ref.startsWith("/") ||
    ref.endsWith("/") ||
    ref.startsWith("-") ||
    ref.includes("//") ||
    ref.includes("..") ||
    ref.includes("\\") ||
    ref.includes("?") ||
    ref.includes("#") ||
    ref.includes("@") ||
    ref.includes("%") ||
    ref.includes(":")
  ) {
    throw new Error(`Invalid git ref (${ref})`);
  }
  const segs = ref.split("/");
  if (segs.length === 0 || segs.length > 10) {
    throw new Error(`Invalid git ref (${ref})`);
  }
  for (const seg of segs) {
    if (!seg || seg === "." || seg === ".." || !REPO_REF_SEG_RE.test(seg) || seg.includes("..")) {
      throw new Error(`Invalid git ref segment (${seg})`);
    }
  }
  return ref;
}

function validateRepoSubdirString(rawSubdir) {
  const trimmed = String(rawSubdir ?? "").trim();
  if (!trimmed) return null;
  if (trimmed.length > 256) {
    throw new Error("Subdirectory path exceeds maximum length");
  }
  if (
    /[\u0000-\u001f\u007f]/.test(trimmed) ||
    /\s/.test(trimmed) ||
    trimmed.startsWith("/") ||
    trimmed.includes("\\") ||
    trimmed.includes("..") ||
    trimmed.includes("//") ||
    trimmed.includes("?") ||
    trimmed.includes("#") ||
    trimmed.includes("@") ||
    trimmed.includes("%") ||
    /^[A-Za-z]:/.test(trimmed)
  ) {
    throw new Error(`Invalid subdirectory path (${trimmed})`);
  }
  const noTrailing = trimmed.replace(/\/+$/, "");
  if (!noTrailing) return null;
  const segs = noTrailing.split("/");
  if (segs.length > 20) {
    throw new Error("Subdirectory path is too deeply nested");
  }
  for (const seg of segs) {
    if (
      !seg ||
      seg === "." ||
      seg === ".." ||
      !REPO_SUBDIR_SEG_RE.test(seg) ||
      seg.includes("..") ||
      TAR_IGNORED_DIRS.has(seg) ||
      seg === ".DS_Store"
    ) {
      throw new Error(`Invalid subdirectory segment (${seg})`);
    }
  }
  return segs.join("/");
}

function buildRepoProjectSlug(provider, projectPath, subdir) {
  const prefix = provider === "gitlab" ? "gl" : "gh";
  const rawParts = [prefix, ...projectPath.split("/")];
  if (subdir) {
    rawParts.push(...subdir.split("/"));
  }
  let slug = rawParts
    .join("_")
    .toLowerCase()
    .replace(/[^a-z0-9_-]+/g, "_")
    .replace(/_+/g, "_")
    .replace(/^[^a-z]+/, "")
    .replace(/[_-]+$/, "");

  if (!slug) slug = `${prefix}_repo`;
  if (slug.length > 41) {
    const hashInput = utf8Enc.encode(`${provider}/${projectPath}/${subdir || ""}`);
    const hashHex = crc32(hashInput).toString(16).padStart(8, "0");
    const head = slug.slice(0, 32).replace(/[_-]+$/, "") || prefix;
    slug = `${head}_${hashHex}`;
  }
  if (!/^[a-z][a-z0-9_-]{0,40}$/.test(slug)) {
    const hashInput = utf8Enc.encode(`${provider}/${projectPath}/${subdir || ""}`);
    const hashHex = crc32(hashInput).toString(16).padStart(8, "0");
    slug = `${prefix}_${hashHex}`;
  }
  return slug;
}

function splitAtRefSuffix(raw) {
  const atIdx = raw.indexOf("@");
  if (atIdx === -1) return { base: raw, ref: null };
  if (raw.indexOf("@", atIdx + 1) !== -1) {
    throw new Error("Invalid repository specification (multiple @ symbols)");
  }
  const base = raw.slice(0, atIdx);
  const rawRef = raw.slice(atIdx + 1);
  if (!base || !rawRef) {
    throw new Error("Invalid repository specification (empty repository or ref around @)");
  }
  return { base, ref: validateRepoRefString(rawRef) };
}

export function isLikelyRepoImportInput(rawInput) {
  const trimmed = String(rawInput ?? "").trim();
  if (!trimmed) return false;
  if (/^(?:gitlab|github):/i.test(trimmed)) return true;
  if (/^https?:\/\//i.test(trimmed)) {
    try {
      const u = new URL(trimmed);
      const host = u.hostname.toLowerCase();
      if (host !== "github.com" && host !== "gitlab.com") return false;
      if (/(?:\/blob\/|\/raw\/|\/-\/blob\/|\/-\/raw\/).*\.(?:livemd|exs|md)$/i.test(u.pathname)) {
        return false;
      }
      return true;
    } catch {
      return false;
    }
  }
  if (trimmed.includes("://")) return false;
  return true;
}

/**
 * Parse a GitHub or GitLab repository specification into a normalized object.
 * Supports
 *   - `owner/repo`
 *   - `owner/repo@ref`
 *   - `github:owner/repo[@ref]`
 *   - `https://github.com/owner/repo[/tree/branch[/subdir]]`
 *   - `gitlab:group/[sub/]proj[@ref]`
 *   - `https://gitlab.com/group/[sub/]proj[/-/tree/branch[/subdir]]`
 *   - Optional explicit `opts.ref` and `opts.subdir` overrides
 */
export function parseRepoSpec(rawInput, opts = {}) {
  if (typeof rawInput !== "string") {
    throw new Error("Repository specification must be a string");
  }
  const trimmed = rawInput.trim();
  if (!trimmed) {
    throw new Error("Repository specification is empty");
  }
  if (trimmed.length > 512) {
    throw new Error("Repository specification exceeds maximum length");
  }
  if (
    /[\u0000-\u001f\u007f]/.test(trimmed) ||
    /\s/.test(trimmed) ||
    trimmed.includes("\\") ||
    trimmed.includes("..") ||
    trimmed.includes("%")
  ) {
    throw new Error("Repository specification contains disallowed characters or path traversal");
  }

  let provider = "github";
  let owner = "";
  let repo = "";
  let projectPath = "";
  let parsedRef = null;
  let parsedSubdir = null;

  if (/^http:\/\//i.test(trimmed)) {
    throw new Error("Only https:// repository URLs are supported");
  }

  if (/^https:\/\//i.test(trimmed)) {
    let parsedUrl;
    try {
      parsedUrl = new URL(trimmed);
    } catch {
      throw new Error("Invalid repository URL");
    }
    if (parsedUrl.protocol !== "https:") {
      throw new Error("Only https:// repository URLs are supported");
    }
    if (parsedUrl.username || parsedUrl.password) {
      throw new Error("Repository URL credentials are not allowed");
    }
    if (parsedUrl.port) {
      throw new Error("Custom ports are not allowed in repository URLs");
    }
    if (parsedUrl.search || parsedUrl.hash) {
      throw new Error("Query strings and fragments are not allowed inside the repository URL");
    }
    const host = parsedUrl.hostname.toLowerCase();
    if (host !== "github.com" && host !== "gitlab.com") {
      throw new Error("Only github.com and gitlab.com repositories are supported");
    }
    if (parsedUrl.pathname.includes("@") || parsedUrl.pathname.includes("//")) {
      throw new Error("Invalid repository URL path");
    }

    const cleanPath = parsedUrl.pathname.replace(/^\/+/, "").replace(/\/+$/, "");
    if (!cleanPath) {
      throw new Error("Repository URL is missing owner and repository name");
    }
    const segs = cleanPath.split("/");

    if (host === "github.com") {
      provider = "github";
      if (segs.length < 2) {
        throw new Error("GitHub URL must include owner and repository name");
      }
      owner = validateRepoOwnerSegment(segs[0], "GitHub owner");
      repo = validateRepoNameSegment(segs[1], "GitHub repository");
      projectPath = `${owner}/${repo}`;
      if (segs.length === 2) {
        // default branch
      } else if (segs[2] === "tree" && segs.length >= 4) {
        parsedRef = validateRepoRefString(segs[3]);
        if (segs.length > 4) {
          parsedSubdir = validateRepoSubdirString(segs.slice(4).join("/"));
        }
      } else {
        throw new Error("Unsupported GitHub URL path (use /owner/repo or /owner/repo/tree/branch)");
      }
    } else {
      provider = "gitlab";
      const dashIdx = segs.indexOf("-");
      if (dashIdx === -1) {
        const projSegs = validateGitLabProjectSegments(segs);
        owner = projSegs[0];
        repo = projSegs[projSegs.length - 1];
        projectPath = projSegs.join("/");
      } else {
        const projSegs = validateGitLabProjectSegments(segs.slice(0, dashIdx));
        owner = projSegs[0];
        repo = projSegs[projSegs.length - 1];
        projectPath = projSegs.join("/");
        if (segs[dashIdx + 1] !== "tree" || segs.length < dashIdx + 3) {
          throw new Error("Unsupported GitLab URL path (use /group/repo or /group/repo/-/tree/branch)");
        }
        parsedRef = validateRepoRefString(segs[dashIdx + 2]);
        if (segs.length > dashIdx + 3) {
          parsedSubdir = validateRepoSubdirString(segs.slice(dashIdx + 3).join("/"));
        }
      }
    }
  } else if (/^gitlab:/i.test(trimmed)) {
    provider = "gitlab";
    if (trimmed.includes("?") || trimmed.includes("#")) {
      throw new Error("Query strings and fragments are not allowed in repository specs");
    }
    const body = trimmed.slice("gitlab:".length).replace(/\/+$/, "");
    if (!body || body.startsWith("/") || body.includes("//") || body.includes(":")) {
      throw new Error("Invalid GitLab repository specification");
    }
    const dashTokenIdx = body.indexOf("/-/");
    if (dashTokenIdx !== -1) {
      if (body.includes("@")) {
        throw new Error("Do not combine @ref with /-/tree/ in a GitLab specification");
      }
      const projPart = body.slice(0, dashTokenIdx);
      const tailSegs = body.slice(dashTokenIdx + 3).split("/");
      const projSegs = validateGitLabProjectSegments(projPart.split("/"));
      owner = projSegs[0];
      repo = projSegs[projSegs.length - 1];
      projectPath = projSegs.join("/");
      if (tailSegs[0] !== "tree" || tailSegs.length < 2) {
        throw new Error("Unsupported GitLab path (expected /-/tree/<ref>)");
      }
      parsedRef = validateRepoRefString(tailSegs[1]);
      if (tailSegs.length > 2) {
        parsedSubdir = validateRepoSubdirString(tailSegs.slice(2).join("/"));
      }
    } else {
      const { base, ref } = splitAtRefSuffix(body);
      const projSegs = validateGitLabProjectSegments(base.split("/"));
      owner = projSegs[0];
      repo = projSegs[projSegs.length - 1];
      projectPath = projSegs.join("/");
      parsedRef = ref;
    }
  } else {
    if (trimmed.includes("://") || (trimmed.includes(":") && !/^github:/i.test(trimmed))) {
      throw new Error("Only github.com and gitlab.com repositories are supported");
    }
    if (trimmed.includes("?") || trimmed.includes("#")) {
      throw new Error("Query strings and fragments are not allowed in repository specs");
    }
    const body = /^github:/i.test(trimmed)
      ? trimmed.slice("github:".length).replace(/\/+$/, "")
      : trimmed.replace(/\/+$/, "");
    if (!body || body.startsWith("/") || body.includes("//") || body.includes(":")) {
      throw new Error("Invalid GitHub repository specification");
    }
    provider = "github";
    const { base, ref: atRef } = splitAtRefSuffix(body);
    const segs = base.split("/");
    if (segs.length < 2) {
      throw new Error("Repository must be in owner/repo format");
    }
    owner = validateRepoOwnerSegment(segs[0], "GitHub owner");
    repo = validateRepoNameSegment(segs[1], "GitHub repository");
    projectPath = `${owner}/${repo}`;
    if (segs.length === 2) {
      parsedRef = atRef;
    } else if (segs[2] === "tree" && segs.length >= 4) {
      if (atRef) {
        throw new Error("Do not combine @ref with /tree/ in a repository specification");
      }
      parsedRef = validateRepoRefString(segs[3]);
      if (segs.length > 4) {
        parsedSubdir = validateRepoSubdirString(segs.slice(4).join("/"));
      }
    } else {
      throw new Error("Unsupported repository path (use owner/repo, owner/repo@ref, or owner/repo/tree/ref/subdir)");
    }
  }

  let finalRef = parsedRef;
  if (opts && opts.ref !== undefined && opts.ref !== null && String(opts.ref).trim() !== "") {
    finalRef = validateRepoRefString(String(opts.ref));
  }
  let finalSubdir = parsedSubdir;
  if (opts && opts.subdir !== undefined && opts.subdir !== null && String(opts.subdir).trim() !== "") {
    finalSubdir = validateRepoSubdirString(String(opts.subdir));
  }

  const labelBase = provider === "gitlab" ? `gitlab.com/${projectPath}` : projectPath;
  const displayLabel = `${labelBase}${finalRef ? `@${finalRef}` : ""}${finalSubdir ? ` (${finalSubdir})` : ""}`;

  let canonicalUrl;
  if (provider === "github") {
    if (finalRef && finalSubdir) {
      canonicalUrl = `https://github.com/${owner}/${repo}/tree/${finalRef}/${finalSubdir}`;
    } else if (finalRef) {
      canonicalUrl = `https://github.com/${owner}/${repo}/tree/${finalRef}`;
    } else if (finalSubdir) {
      canonicalUrl = `https://github.com/${owner}/${repo}/tree/HEAD/${finalSubdir}`;
    } else {
      canonicalUrl = `https://github.com/${owner}/${repo}`;
    }
  } else {
    if (finalRef && finalSubdir) {
      canonicalUrl = `https://gitlab.com/${projectPath}/-/tree/${finalRef}/${finalSubdir}`;
    } else if (finalRef) {
      canonicalUrl = `https://gitlab.com/${projectPath}/-/tree/${finalRef}`;
    } else if (finalSubdir) {
      canonicalUrl = `https://gitlab.com/${projectPath}/-/tree/HEAD/${finalSubdir}`;
    } else {
      canonicalUrl = `https://gitlab.com/${projectPath}`;
    }
  }

  const projectSlug = buildRepoProjectSlug(provider, projectPath, finalSubdir);

  return {
    provider,
    owner,
    repo,
    projectPath,
    ref: finalRef,
    subdir: finalSubdir,
    displayLabel,
    canonicalUrl,
    projectSlug,
  };
}

export const parseRepoImportSpec = parseRepoSpec;

/**
 * Build `${imagesOrigin}/__git/github/...` or `${imagesOrigin}/__git/gitlab/...`
 * proxy archive download URL from a parsed repo spec.
 */
export function buildGitArchiveProxyUrl(spec, imagesOrigin = "") {
  if (!spec || typeof spec !== "object") {
    throw new Error("Invalid repository spec");
  }
  const rawOrigin = String(imagesOrigin ?? "").trim().replace(/\/+$/, "");
  let base;
  if (!rawOrigin) {
    base = "/__git";
  } else if (rawOrigin.endsWith("/__git")) {
    base = rawOrigin;
  } else {
    base = `${rawOrigin}/__git`;
  }

  const ref = spec.ref ? validateRepoRefString(spec.ref) : null;

  if (spec.provider === "github") {
    const owner = validateRepoOwnerSegment(spec.owner, "GitHub owner");
    const repo = validateRepoNameSegment(spec.repo, "GitHub repository");
    return ref
      ? `${base}/github/${owner}/${repo}/tar.gz/${ref}`
      : `${base}/github/${owner}/${repo}/tar.gz`;
  }

  if (spec.provider === "gitlab") {
    const projSegs = validateGitLabProjectSegments(String(spec.projectPath || "").split("/"));
    const pathPart = projSegs.join("/");
    return ref
      ? `${base}/gitlab/${pathPart}/archive.tar.gz?sha=${encodeURIComponent(ref)}`
      : `${base}/gitlab/${pathPart}/archive.tar.gz`;
  }

  throw new Error("Unsupported git repository provider");
}

export const buildGitArchiveUrl = buildGitArchiveProxyUrl;

export async function fetchGitArchive(
  archiveUrl,
  { maxBytes = MAX_GIT_ARCHIVE_BYTES, signal = null, fetchImpl = fetch } = {}
) {
  const limit = Number.isFinite(maxBytes) && maxBytes > 0 ? maxBytes : MAX_GIT_ARCHIVE_BYTES;
  const init = {
    credentials: "omit",
    redirect: "error",
    ...(signal ? { signal } : {}),
  };
  const res = await fetchImpl(archiveUrl, init);
  if (res.type === "opaque" || res.type === "opaqueredirect") {
    throw new Error("Blocked opaque archive response");
  }
  if (!res.ok) {
    try { await res.body?.cancel?.(); } catch {}
    if (res.status === 404) {
      throw new Error("Repository or ref not found (HTTP 404)");
    }
    throw new Error(`Archive download failed (HTTP ${res.status})`);
  }

  const rawCl = res.headers?.get?.("content-length");
  if (rawCl && /^\d+$/.test(rawCl.trim())) {
    const cl = Number(rawCl.trim());
    if (Number.isSafeInteger(cl) && cl > limit) {
      try { await res.body?.cancel?.(); } catch {}
      throw new Error(`Repository archive exceeds ${Math.round(limit / (1024 * 1024))} MiB limit`);
    }
  }

  if (res.body && typeof res.body.getReader === "function") {
    const reader = res.body.getReader();
    const chunks = [];
    let total = 0;
    try {
      while (true) {
        const { value, done } = await reader.read();
        if (done) break;
        if (value && value.byteLength > 0) {
          total += value.byteLength;
          if (total > limit) {
            try { await reader.cancel(); } catch {}
            throw new Error(`Repository archive exceeds ${Math.round(limit / (1024 * 1024))} MiB limit`);
          }
          chunks.push(value instanceof Uint8Array ? value : new Uint8Array(value));
        }
      }
    } finally {
      try { reader.releaseLock(); } catch {}
    }
    const out = new Uint8Array(total);
    let off = 0;
    for (const c of chunks) {
      out.set(c, off);
      off += c.byteLength;
    }
    return out;
  }

  const all = new Uint8Array(await res.arrayBuffer());
  if (all.byteLength > limit) {
    throw new Error(`Repository archive exceeds ${Math.round(limit / (1024 * 1024))} MiB limit`);
  }
  return all;
}

// ---- Safe Streaming Gzip Decompressor + POSIX USTAR / PAX / GNU LongName Tar Extractor ----

async function gunzipWithCap(gzipBytesOrStream, maxDecompressedBytes, maxCompressedBytes) {
  const isStream =
    gzipBytesOrStream &&
    typeof gzipBytesOrStream === "object" &&
    typeof gzipBytesOrStream.getReader === "function";

  let inputBytes = null;
  if (!isStream) {
    inputBytes =
      gzipBytesOrStream instanceof Uint8Array
        ? gzipBytesOrStream
        : gzipBytesOrStream instanceof ArrayBuffer
          ? new Uint8Array(gzipBytesOrStream)
          : ArrayBuffer.isView(gzipBytesOrStream)
            ? new Uint8Array(
                gzipBytesOrStream.buffer,
                gzipBytesOrStream.byteOffset,
                gzipBytesOrStream.byteLength
              )
            : null;
    if (!inputBytes) {
      throw new Error("Invalid gzip archive input");
    }
    if (inputBytes.byteLength > maxCompressedBytes) {
      const mb = Math.max(1, Math.round(maxCompressedBytes / (1024 * 1024)));
      throw new Error(`Archive exceeds ${mb} MiB compressed size limit`);
    }
    if (inputBytes.byteLength < 10 || inputBytes[0] !== 0x1f || inputBytes[1] !== 0x8b) {
      throw new Error("Invalid gzip archive");
    }
  }

  const ds = new DecompressionStream("gzip");
  const writer = ds.writable.getWriter();
  const reader = ds.readable.getReader();

  const WRITE_CHUNK = 4096;
  let aborted = false;
  let writeErr = null;

  const writePromise = (async () => {
    if (!isStream) {
      try {
        for (let off = 0; off < inputBytes.byteLength; off += WRITE_CHUNK) {
          if (aborted) return;
          const end = Math.min(off + WRITE_CHUNK, inputBytes.byteLength);
          await writer.write(inputBytes.subarray(off, end));
        }
        if (!aborted) {
          await writer.close();
        }
      } catch (e) {
        if (!aborted) writeErr = e;
      } finally {
        try { writer.releaseLock(); } catch {}
      }
      return;
    }

    const inReader = gzipBytesOrStream.getReader();
    let compressedTotal = 0;
    const magicBuf = new Uint8Array(2);
    let magicLen = 0;
    try {
      while (true) {
        if (aborted) {
          try { await inReader.cancel(); } catch {}
          return;
        }
        const { value, done } = await inReader.read();
        if (done) break;
        if (!value || value.byteLength === 0) continue;
        const chunk =
          value instanceof Uint8Array
            ? value
            : ArrayBuffer.isView(value)
              ? new Uint8Array(value.buffer, value.byteOffset, value.byteLength)
              : new Uint8Array(value);

        if (magicLen < 2) {
          const take = Math.min(2 - magicLen, chunk.byteLength);
          magicBuf.set(chunk.subarray(0, take), magicLen);
          magicLen += take;
          if (magicLen === 2 && (magicBuf[0] !== 0x1f || magicBuf[1] !== 0x8b)) {
            const err = new Error("Invalid gzip archive");
            aborted = true;
            writeErr = err;
            try { await inReader.cancel(err); } catch {}
            try { await writer.abort(err); } catch {}
            return;
          }
        }

        compressedTotal += chunk.byteLength;
        if (compressedTotal > maxCompressedBytes) {
          const mb = Math.max(1, Math.round(maxCompressedBytes / (1024 * 1024)));
          const err = new Error(`Archive exceeds ${mb} MiB compressed size limit`);
          aborted = true;
          writeErr = err;
          try { await inReader.cancel(err); } catch {}
          try { await writer.abort(err); } catch {}
          return;
        }

        for (let off = 0; off < chunk.byteLength; off += WRITE_CHUNK) {
          if (aborted) {
            try { await inReader.cancel(); } catch {}
            return;
          }
          const end = Math.min(off + WRITE_CHUNK, chunk.byteLength);
          await writer.write(chunk.subarray(off, end));
        }
      }

      if (!aborted) {
        if (compressedTotal < 10 || magicLen < 2 || magicBuf[0] !== 0x1f || magicBuf[1] !== 0x8b) {
          const err = new Error("Invalid gzip archive");
          aborted = true;
          writeErr = err;
          try { await writer.abort(err); } catch {}
          return;
        }
        await writer.close();
      }
    } catch (e) {
      if (!aborted) {
        writeErr = e;
        try { await writer.abort(e); } catch {}
      }
    } finally {
      try { inReader.releaseLock(); } catch {}
      try { writer.releaseLock(); } catch {}
    }
  })();

  const chunks = [];
  let total = 0;
  let readErr = null;
  try {
    while (true) {
      const { value, done } = await reader.read();
      if (done) break;
      if (value && value.byteLength > 0) {
        total += value.byteLength;
        if (total > maxDecompressedBytes) {
          aborted = true;
          const mb = Math.max(1, Math.round(maxDecompressedBytes / (1024 * 1024)));
          const capErr = new Error(`Archive exceeds ${mb} MiB decompressed size limit`);
          try { await reader.cancel(capErr); } catch {}
          try { await writer.abort(capErr); } catch {}
          throw capErr;
        }
        chunks.push(value instanceof Uint8Array ? value : new Uint8Array(value));
      }
    }
  } catch (e) {
    aborted = true;
    readErr = e;
    try { await writer.abort(e); } catch {}
  } finally {
    try { reader.releaseLock(); } catch {}
    await writePromise;
  }

  if (writeErr) {
    throw writeErr;
  }
  if (readErr) {
    throw readErr;
  }

  const out = new Uint8Array(total);
  let off = 0;
  for (const c of chunks) {
    out.set(c, off);
    off += c.byteLength;
  }
  return out;
}

function isAllZeroBlock(buf, offset) {
  const end = offset + 512;
  for (let i = offset; i < end; i += 1) {
    if (buf[i] !== 0) return false;
  }
  return true;
}

function readTarString(buf, start, length) {
  let end = start;
  const max = start + length;
  while (end < max && buf[end] !== 0) end += 1;
  return utf8Dec.decode(buf.subarray(start, end));
}

function parseTarOctalOrBase256(buf, start, length) {
  const first = buf[start];
  if ((first & 0x80) !== 0) {
    const negative = (first & 0x40) !== 0;
    if (negative) {
      throw new Error("Invalid negative tar entry size");
    }
    let val = first & 0x3f;
    for (let i = start + 1; i < start + length; i += 1) {
      val = val * 256 + buf[i];
      if (!Number.isSafeInteger(val)) {
        throw new Error("Tar entry size overflow");
      }
    }
    return val;
  }
  const str = readTarString(buf, start, length).trim();
  if (!str) return 0;
  if (!/^[0-7]+$/.test(str)) {
    throw new Error(`Invalid tar octal field (${str})`);
  }
  const parsed = parseInt(str, 8);
  if (!Number.isSafeInteger(parsed) || parsed < 0) {
    throw new Error("Invalid tar numeric value");
  }
  return parsed;
}

function verifyTarHeaderChecksum(buf, offset) {
  const stored = parseTarOctalOrBase256(buf, offset + 148, 8);
  let unsignedSum = 0;
  let signedSum = 0;
  for (let i = 0; i < 512; i += 1) {
    const b = i >= 148 && i < 156 ? 0x20 : buf[offset + i];
    unsignedSum += b;
    signedSum += b < 128 ? b : b - 256;
  }
  if (stored !== unsignedSum && stored !== signedSum) {
    throw new Error("Corrupt tar archive header checksum");
  }
}

function parsePaxRecords(bytes) {
  const out = {};
  let pos = 0;
  while (pos < bytes.byteLength) {
    let sp = pos;
    while (sp < bytes.byteLength && bytes[sp] !== 0x20) sp += 1;
    if (sp === pos || sp >= bytes.byteLength) break;
    const lenStr = utf8Dec.decode(bytes.subarray(pos, sp));
    if (!/^\d+$/.test(lenStr)) break;
    const recLen = Number(lenStr);
    if (!Number.isSafeInteger(recLen) || recLen <= sp - pos + 1 || pos + recLen > bytes.byteLength) {
      break;
    }
    let recEnd = pos + recLen;
    if (recEnd > sp + 1 && bytes[recEnd - 1] === 0x0a) {
      recEnd -= 1;
    }
    const kv = utf8Dec.decode(bytes.subarray(sp + 1, recEnd));
    const eq = kv.indexOf("=");
    if (eq > 0) {
      out[kv.slice(0, eq)] = kv.slice(eq + 1);
    }
    pos += recLen;
  }
  return out;
}

function validateRawTarEntryPath(rawPath) {
  if (typeof rawPath !== "string" || rawPath.length === 0) {
    throw new Error("Archive contains an empty file path");
  }
  if (rawPath.length > 512) {
    throw new Error("Archive contains a path exceeding 512 characters");
  }
  if (/[\u0000-\u001f\u007f]/.test(rawPath)) {
    throw new Error("Archive contains NUL or control characters in file path");
  }
  if (rawPath.includes("\\")) {
    throw new Error(`Archive contains forbidden backslash in path (${rawPath})`);
  }
  if (rawPath.startsWith("/")) {
    throw new Error(`Archive contains forbidden absolute path (${rawPath})`);
  }
  if (/^[A-Za-z]:/.test(rawPath)) {
    throw new Error(`Archive contains forbidden drive-prefixed path (${rawPath})`);
  }
  let cleaned = rawPath;
  while (cleaned.startsWith("./")) {
    cleaned = cleaned.slice(2);
  }
  if (!cleaned || cleaned.endsWith("/")) {
    throw new Error(`Archive contains invalid file path (${rawPath})`);
  }
  const segs = cleaned.split("/");
  for (const seg of segs) {
    if (!seg || seg === "." || seg === "..") {
      throw new Error(`Archive contains forbidden path traversal (${rawPath})`);
    }
  }
  return segs;
}

function isIgnoredArchiveRelPath(segs) {
  if (!segs || segs.length === 0) return true;
  for (const seg of segs) {
    if (TAR_IGNORED_DIRS.has(seg) || seg === ".DS_Store") {
      return true;
    }
  }
  return false;
}

function tryDecodeUtf8Strict(bytes, maxLen = 512 * 1024) {
  if (!bytes || bytes.byteLength > maxLen) return null;
  for (let i = 0; i < bytes.byteLength; i += 1) {
    if (bytes[i] === 0) return null;
  }
  try {
    return new TextDecoder("utf-8", { fatal: true }).decode(bytes);
  } catch {
    return null;
  }
}

function pickSuggestedNotebookOrFile(files, notebooks) {
  if (notebooks.length > 0) {
    const rootPreferred = notebooks.find((p) =>
      /^(?:welcome|index|start|intro|readme)[^/]*\.livemd$/i.test(p)
    );
    if (rootPreferred) return rootPreferred;
    const rootNb = notebooks.find((p) => !p.includes("/"));
    if (rootNb) return rootNb;
    const nestedPreferred = notebooks.find((p) =>
      /(?:^|\/)(?:welcome|index|start|intro|readme)[^/]*\.livemd$/i.test(p)
    );
    return nestedPreferred || notebooks[0];
  }
  if (!files || files.length === 0) return null;
  const paths = files.map((f) => f.relPath).sort();
  const readme = paths.find((p) => /^readme(?:\.md|\.txt)?$/i.test(p));
  if (readme) return readme;
  for (const f of files) {
    if (tryDecodeUtf8Strict(f.bytes, 256 * 1024) !== null) {
      return f.relPath;
    }
  }
  return files[0].relPath;
}

/**
 * Safely extract a gzipped tar archive (Uint8Array, ArrayBuffer, or ReadableStream)
 * using streaming DecompressionStream("gzip") and a POSIX USTAR / PAX / GNU LongName
 * tar parser.
 *
 * - Rejects symlinks, hardlinks, device nodes, FIFOs (never extracted; counted in skippedCount)
 * - Rejects absolute paths, `..` traversal, backslashes, drive prefixes, and NUL/control bytes
 * - Skips `.git/`, `_build/`, `deps/`, `node_modules/`, `.DS_Store`
 * - Enforces compressed byte cap, decompressed byte cap, per-file byte cap, and file count cap
 * - Discovers all `.livemd` notebooks inside the extracted files
 *
 * @param {Uint8Array | ArrayBuffer | ReadableStream} gzipBytesOrStream
 * @param {{ subdir?: string | null, maxBytes?: number, maxTotalBytes?: number, maxDecompressedBytes?: number, maxCompressedBytes?: number, maxFileBytes?: number, maxFiles?: number }} [opts]
 * @returns {Promise<{ files: Array<{ relPath: string, bytes: Uint8Array }>, skippedCount: number, notebooks: string[], totalBytes: number, suggestedOpenFile: string | null }>}
 */
export async function extractTarGzArchive(gzipBytesOrStream, opts = {}) {
  const maxDecompressedBytes =
    Number.isFinite(opts.maxBytes) && opts.maxBytes > 0
      ? opts.maxBytes
      : Number.isFinite(opts.maxTotalBytes) && opts.maxTotalBytes > 0
        ? opts.maxTotalBytes
        : Number.isFinite(opts.maxDecompressedBytes) && opts.maxDecompressedBytes > 0
          ? opts.maxDecompressedBytes
          : MAX_TAR_DECOMPRESSED_BYTES;
  const maxCompressedBytes =
    Number.isFinite(opts.maxCompressedBytes) && opts.maxCompressedBytes > 0
      ? opts.maxCompressedBytes
      : MAX_GIT_ARCHIVE_BYTES;
  const maxFileBytes =
    Number.isFinite(opts.maxFileBytes) && opts.maxFileBytes > 0
      ? opts.maxFileBytes
      : MAX_TAR_SINGLE_FILE_BYTES;
  const maxFiles =
    Number.isFinite(opts.maxFiles) && opts.maxFiles > 0
      ? opts.maxFiles
      : MAX_TAR_FILES;
  const cleanSubdir = opts.subdir ? validateRepoSubdirString(opts.subdir) : null;

  const tarBytes = await gunzipWithCap(
    gzipBytesOrStream,
    maxDecompressedBytes,
    maxCompressedBytes
  );
  if (tarBytes.byteLength < 512) {
    throw new Error("Truncated or empty tar archive");
  }

  const rawRegularEntries = [];
  let skippedCount = 0;
  let paxGlobal = null;
  let paxNext = null;
  let gnuLongName = null;

  let offset = 0;
  while (offset + 512 <= tarBytes.byteLength) {
    if (isAllZeroBlock(tarBytes, offset)) {
      break;
    }
    verifyTarHeaderChecksum(tarBytes, offset);

    const nameField = readTarString(tarBytes, offset, 100);
    const headerSize = parseTarOctalOrBase256(tarBytes, offset + 124, 12);
    const typeByte = tarBytes[offset + 156];
    const typeflag = typeByte === 0 ? "\0" : String.fromCharCode(typeByte);
    const magic = readTarString(tarBytes, offset + 257, 6);
    const prefixField =
      magic === "ustar" || magic === "ustar "
        ? readTarString(tarBytes, offset + 345, 155)
        : "";

    let entrySize = headerSize;
    if (typeflag !== "x" && typeflag !== "g" && typeflag !== "L" && typeflag !== "K") {
      const paxSizeStr = paxNext?.size ?? paxGlobal?.size;
      if (paxSizeStr !== undefined) {
        if (!/^\d+$/.test(paxSizeStr)) {
          throw new Error("Invalid PAX size record");
        }
        const parsedPaxSize = Number(paxSizeStr);
        if (!Number.isSafeInteger(parsedPaxSize) || parsedPaxSize < 0) {
          throw new Error("Invalid PAX size value");
        }
        entrySize = parsedPaxSize;
      }
    }

    const dataStart = offset + 512;
    const dataEnd = dataStart + entrySize;
    if (dataEnd > tarBytes.byteLength) {
      throw new Error("Truncated tar archive entry");
    }
    const paddedBlocks = Math.ceil(entrySize / 512) * 512;
    const nextOffset = dataStart + paddedBlocks;

    if (typeflag === "g") {
      paxGlobal = { ...(paxGlobal || {}), ...parsePaxRecords(tarBytes.subarray(dataStart, dataEnd)) };
      offset = nextOffset;
      continue;
    }
    if (typeflag === "x") {
      paxNext = { ...(paxNext || {}), ...parsePaxRecords(tarBytes.subarray(dataStart, dataEnd)) };
      offset = nextOffset;
      continue;
    }
    if (typeflag === "L") {
      const rawLong = utf8Dec.decode(tarBytes.subarray(dataStart, dataEnd)).replace(/\0+$/, "");
      gnuLongName = rawLong;
      offset = nextOffset;
      continue;
    }
    if (typeflag === "K") {
      // GNU LongLink target, not needed because symlinks/hardlinks are never extracted
      offset = nextOffset;
      continue;
    }

    const ustarPath = prefixField ? `${prefixField}/${nameField}` : nameField;
    const effectivePath =
      paxNext && typeof paxNext.path === "string"
        ? paxNext.path
        : gnuLongName !== null
          ? gnuLongName
          : ustarPath;
    paxNext = null;
    gnuLongName = null;

    const isRegularFile = typeflag === "0" || typeflag === "\0" || typeflag === "";
    if (!isRegularFile) {
      // Reject non-regular entries from extraction (directories "5", symlinks "2",
      // hardlinks "1", character/block devices "3"/"4", FIFOs "6")
      skippedCount += 1;
      offset = nextOffset;
      continue;
    }

    const segs = validateRawTarEntryPath(effectivePath);
    const fileBytes = tarBytes.slice(dataStart, dataEnd);
    rawRegularEntries.push({ segs, bytes: fileBytes });
    offset = nextOffset;
  }

  // Strip common single top-level archive folder (e.g. "repo-main/")
  let stripTopDir = false;
  if (rawRegularEntries.length > 0) {
    const firstTop = rawRegularEntries[0].segs[0];
    if (rawRegularEntries.every((e) => e.segs.length >= 2 && e.segs[0] === firstTop)) {
      stripTopDir = true;
    }
  }

  const subdirSegs = cleanSubdir ? cleanSubdir.split("/") : null;
  const dedupMap = new Map();
  let matchedSubdirFiles = 0;

  for (const entry of rawRegularEntries) {
    let segs = stripTopDir ? entry.segs.slice(1) : entry.segs;

    if (subdirSegs) {
      if (segs.length <= subdirSegs.length) {
        skippedCount += 1;
        continue;
      }
      let match = true;
      for (let i = 0; i < subdirSegs.length; i += 1) {
        if (segs[i] !== subdirSegs[i]) {
          match = false;
          break;
        }
      }
      if (!match) {
        skippedCount += 1;
        continue;
      }
      segs = segs.slice(subdirSegs.length);
      matchedSubdirFiles += 1;
    }

    const relPath = segs.join("/");
    if (isIgnoredArchiveRelPath(segs)) {
      skippedCount += 1;
      continue;
    }
    if (entry.bytes.byteLength > maxFileBytes) {
      const mb = Math.max(1, Math.round(maxFileBytes / (1024 * 1024)));
      throw new Error(`Archive file "${relPath}" exceeds ${mb} MiB per-file limit`);
    }
    if (!dedupMap.has(relPath) && dedupMap.size + 1 > maxFiles) {
      throw new Error(`Archive exceeds maximum of ${maxFiles} files`);
    }
    dedupMap.set(relPath, { relPath, bytes: entry.bytes });
  }

  if (cleanSubdir && matchedSubdirFiles === 0) {
    throw new Error(`Subdirectory "${cleanSubdir}" was not found or contains no files in archive`);
  }

  const files = Array.from(dedupMap.values());
  if (files.length === 0) {
    throw new Error("Archive contains no importable files");
  }

  let totalBytes = 0;
  const notebooks = [];
  for (const f of files) {
    totalBytes += f.bytes.byteLength;
    if (/\.livemd$/i.test(f.relPath)) {
      notebooks.push(f.relPath);
    }
  }
  notebooks.sort();
  const suggestedOpenFile = pickSuggestedNotebookOrFile(files, notebooks);

  return {
    files,
    skippedCount,
    notebooks,
    totalBytes,
    suggestedOpenFile,
  };
}
