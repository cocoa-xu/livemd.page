// ============================================================================
// Canonical SSRF, IPv4/IPv6, Hostname, and Path Traversal Validators
// ============================================================================
// Shared across AI provider endpoints, AF_VSOCK 4099 LLM bridge, external
// HTTPS notebook URL imports, and Wisp gateway validation.

export const BLOCKED_METADATA_HOSTS = Object.freeze([
  "metadata.google.internal",
  "metadata.goog",
  "instance-data",
  "metadata.azure.internal",
]);

export const BLOCKED_SECRET_QUERY_PARAMS = new Set([
  "key",
  "api_key",
  "apikey",
  "x-goog-api-key",
  "token",
  "access_token",
]);

function resolveFallback(handler, current) {
  return typeof handler === "function" ? handler(current) : handler;
}

/**
 * Multi-pass percent-decoding convergence check (fail-closed on malformed or
 * non-converged percent encodings).
 */
export function decodePathConvergent(
  rawPath,
  predicate,
  {
    maxPasses = 4,
    onMalformed = true,
    onUnconverged = true,
    extraConvergenceProbe = true,
  } = {}
) {
  const initialHit = predicate(rawPath);
  if (initialHit) return initialHit;

  let current = rawPath;
  let converged = false;
  for (let pass = 0; pass < maxPasses; pass++) {
    let next;
    try {
      next = decodeURIComponent(current);
    } catch {
      return resolveFallback(onMalformed, current);
    }
    const hit = predicate(next);
    if (hit) return hit;
    if (next === current) {
      converged = true;
      break;
    }
    current = next;
  }

  if (!converged) {
    if (!extraConvergenceProbe) {
      return resolveFallback(onUnconverged, current);
    }
    let probe;
    try {
      probe = decodeURIComponent(current);
    } catch {
      return resolveFallback(onMalformed, current);
    }
    if (probe !== current) {
      return resolveFallback(onUnconverged, current);
    }
  }

  return false;
}

export function hasPathTraversal(rawPath) {
  if (!rawPath || typeof rawPath !== "string" || !rawPath.startsWith("/")) return true;
  const hasBad = (s) =>
    s.includes("\\") ||
    s.includes("\0") ||
    s.includes("..") ||
    s.split("/").some((seg) => seg === "." || seg === "..");
  return Boolean(
    decodePathConvergent(rawPath, hasBad, {
      onMalformed: true,
      onUnconverged: true,
      extraConvergenceProbe: false,
    })
  );
}

export function isLoopbackHost(hostname) {
  if (typeof hostname !== "string") return false;
  const h = hostname.toLowerCase();
  if (!h || h.endsWith(".")) return false;
  return h === "127.0.0.1" || h === "localhost" || h === "[::1]" || h === "::1";
}

export function extractRawHostname(rawUrl) {
  const m = /^[a-zA-Z][a-zA-Z0-9+.-]*:\/\/([^/?#]*)/.exec(String(rawUrl || ""));
  if (!m) return "";
  let authority = m[1];
  const atIdx = authority.lastIndexOf("@");
  if (atIdx !== -1) authority = authority.slice(atIdx + 1);
  if (authority.startsWith("[")) {
    const closeIdx = authority.indexOf("]");
    return closeIdx !== -1 ? authority.slice(0, closeIdx + 1) : authority;
  }
  const colonIdx = authority.indexOf(":");
  return colonIdx !== -1 ? authority.slice(0, colonIdx) : authority;
}

export function normalizeHostname(hostname) {
  return String(hostname || "").trim().toLowerCase().replace(/\.+$/, "");
}

export function hasTrailingDotHostname(hostname) {
  const raw = String(hostname || "").trim();
  return raw.length > 0 && raw.endsWith(".");
}

export function effectivePort(parsedUrl) {
  if (!parsedUrl) return "";
  if (parsedUrl.port) return parsedUrl.port;
  if (parsedUrl.protocol === "https:" || parsedUrl.protocol === "wss:") return "443";
  if (parsedUrl.protocol === "http:" || parsedUrl.protocol === "ws:") return "80";
  return "";
}

export function parseIpv4Octets(hostname) {
  const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(String(hostname || ""));
  if (!m) return null;
  const octets = [Number(m[1]), Number(m[2]), Number(m[3]), Number(m[4])];
  if (octets.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return null;
  return octets;
}

export function parseIpv6Groups(hostname, { allowZone = false } = {}) {
  let raw = String(hostname || "").trim().toLowerCase();
  if (raw.startsWith("[") && raw.endsWith("]")) raw = raw.slice(1, -1);
  if (!raw || !raw.includes(":")) return null;
  if (raw.includes("%")) {
    if (!allowZone) return null;
    raw = raw.slice(0, raw.indexOf("%"));
    if (!raw || !raw.includes(":")) return null;
  }

  let tailGroups = [];
  const lastColon = raw.lastIndexOf(":");
  const tail = raw.slice(lastColon + 1);
  if (tail.includes(".")) {
    const octets = parseIpv4Octets(tail);
    if (!octets) return null;
    tailGroups = [(octets[0] << 8) | octets[1], (octets[2] << 8) | octets[3]];
    raw = raw.slice(0, lastColon);
    if (raw.endsWith(":")) raw += ":";
  }

  const targetCount = 8 - tailGroups.length;
  const halves = raw.split("::");
  if (halves.length > 2) return null;

  const parsePart = (part) => {
    if (!part) return [];
    const out = [];
    for (const seg of part.split(":")) {
      if (!/^[0-9a-f]{1,4}$/.test(seg)) return null;
      out.push(parseInt(seg, 16));
    }
    return out;
  };

  let groups;
  if (halves.length === 2) {
    const left = parsePart(halves[0]);
    const right = parsePart(halves[1]);
    if (!left || !right) return null;
    const missing = targetCount - left.length - right.length;
    if (missing < 1) return null;
    groups = [...left, ...new Array(missing).fill(0), ...right, ...tailGroups];
  } else {
    const all = parsePart(halves[0]);
    if (!all || all.length !== targetCount) return null;
    groups = [...all, ...tailGroups];
  }
  return groups.length === 8 ? groups : null;
}

function isIpv6Loopback(ipv6) {
  return (
    ipv6[0] === 0 &&
    ipv6[1] === 0 &&
    ipv6[2] === 0 &&
    ipv6[3] === 0 &&
    ipv6[4] === 0 &&
    ipv6[5] === 0 &&
    ipv6[6] === 0 &&
    ipv6[7] === 1
  );
}

export function extractEmbeddedIpv4(ipv6) {
  const zero0to3 = ipv6[0] === 0 && ipv6[1] === 0 && ipv6[2] === 0 && ipv6[3] === 0;
  const isIpv4Mapped = zero0to3 && ipv6[4] === 0 && ipv6[5] === 0xffff;
  const isIpv4Compatible = !isIpv6Loopback(ipv6) && zero0to3 && ipv6[4] === 0 && ipv6[5] === 0;
  const isIpv4Translated = zero0to3 && ipv6[4] === 0xffff && ipv6[5] === 0;
  const isNat64WellKnown =
    ipv6[0] === 0x0064 &&
    ipv6[1] === 0xff9b &&
    ipv6[2] === 0 &&
    ipv6[3] === 0 &&
    ipv6[4] === 0 &&
    ipv6[5] === 0;

  if (isIpv4Mapped || isIpv4Compatible || isIpv4Translated || isNat64WellKnown) {
    return [(ipv6[6] >> 8) & 0xff, ipv6[6] & 0xff, (ipv6[7] >> 8) & 0xff, ipv6[7] & 0xff];
  }
  return null;
}

export function extract6to4Ipv4(ipv6) {
  if (ipv6[0] !== 0x2002) return null;
  return [(ipv6[1] >> 8) & 0xff, ipv6[1] & 0xff, (ipv6[2] >> 8) & 0xff, ipv6[2] & 0xff];
}

export function extractTeredoIpv4(ipv6) {
  if (ipv6[0] !== 0x2001 || ipv6[1] !== 0x0000) return null;
  const hi = ipv6[6] ^ 0xffff;
  const lo = ipv6[7] ^ 0xffff;
  return [(hi >> 8) & 0xff, hi & 0xff, (lo >> 8) & 0xff, lo & 0xff];
}

export function isIpv6Orchid(ipv6) {
  return ipv6[0] === 0x2001 && ((ipv6[1] & 0xfff0) === 0x0010 || (ipv6[1] & 0xfff0) === 0x0020);
}

export function isPrivateOrReservedIpv4(a, b, c, d) {
  if (
    !Number.isInteger(a) ||
    !Number.isInteger(b) ||
    !Number.isInteger(c) ||
    !Number.isInteger(d) ||
    a < 0 ||
    a > 255 ||
    b < 0 ||
    b > 255 ||
    c < 0 ||
    c > 255 ||
    d < 0 ||
    d > 255
  ) {
    return true;
  }
  if (a === 0 || a === 10 || a === 127) return true;
  if (a === 100 && b >= 64 && b <= 127) return true;
  if (a === 169 && b === 254) return true;
  if (a === 172 && b >= 16 && b <= 31) return true;
  if (a === 192 && b === 168) return true;
  if (a === 198 && (b === 18 || b === 19)) return true;
  if (a >= 224) return true;
  return false;
}

/**
 * Checks whether a hostname targets cloud metadata, link-local, unspecified,
 * NAT64 local-use, Teredo, ORCHID, zone-ID IPv6, malformed IPv6, or reserved
 * embedded-IPv4 destinations. Returns an error message string when blocked,
 * or null when permitted for LLM/Wisp endpoint checks.
 */
export function checkBlockedHost(hostname) {
  const lower = String(hostname || "").trim().toLowerCase();
  if (!lower) return "Endpoint URL hostname is empty.";
  if (lower.includes("%")) {
    return "Endpoint URL must not contain an IPv6 zone identifier.";
  }

  const normalized = normalizeHostname(lower);
  if (!normalized) return "Endpoint URL hostname is empty.";

  for (const blocked of BLOCKED_METADATA_HOSTS) {
    if (normalized === blocked || normalized.endsWith(`.${blocked}`)) {
      return `Endpoint URL must not target cloud metadata host (${blocked}).`;
    }
  }

  if (hasTrailingDotHostname(lower)) {
    return "Endpoint URL hostname must not end with a trailing dot.";
  }

  const ipv4 = parseIpv4Octets(normalized);
  if (ipv4) {
    const [a, b] = ipv4;
    if (a === 0) return "Endpoint URL must not target an unspecified address (0.0.0.0/8).";
    if (a === 169 && b === 254) {
      return "Endpoint URL must not target a link-local or cloud metadata address (169.254.0.0/16).";
    }
    return null;
  }

  if (lower.includes(":") || lower.startsWith("[") || lower.endsWith("]")) {
    const ipv6 = parseIpv6Groups(lower, { allowZone: false });
    if (!ipv6) {
      return "Endpoint URL contains an invalid or unsupported IPv6 address.";
    }
    if (ipv6.every((g) => g === 0)) {
      return "Endpoint URL must not target the unspecified IPv6 address ([::]).";
    }
    if ((ipv6[0] & 0xffc0) === 0xfe80) {
      return "Endpoint URL must not target a link-local IPv6 address ([fe80::]/10).";
    }
    if ((ipv6[0] & 0xffc0) === 0xfec0) {
      return "Endpoint URL must not target a site-local IPv6 address ([fec0::]/10).";
    }
    if (
      ipv6[0] === 0xfd00 &&
      ipv6[1] === 0x0ec2 &&
      ipv6[2] === 0 &&
      ipv6[3] === 0 &&
      ipv6[4] === 0 &&
      ipv6[5] === 0 &&
      ipv6[6] === 0 &&
      ipv6[7] === 0x0254
    ) {
      return "Endpoint URL must not target the cloud IPv6 metadata address ([fd00:ec2::254]).";
    }
    if (ipv6[0] === 0x0064 && ipv6[1] === 0xff9b && ipv6[2] === 0x0001) {
      return "Endpoint URL must not target a local-use NAT64 address ([64:ff9b:1::]/48).";
    }
    if (isIpv6Orchid(ipv6)) {
      return "Endpoint URL must not target an ORCHID reserved IPv6 address.";
    }
    if (extractTeredoIpv4(ipv6)) {
      return "Endpoint URL must not target a Teredo tunneled IPv6 address.";
    }
    const embedded = extractEmbeddedIpv4(ipv6) || extract6to4Ipv4(ipv6);
    if (embedded) {
      const [a, b] = embedded;
      if (a === 0) return "Endpoint URL must not target an IPv6-embedded unspecified address.";
      if (a === 127) return "Endpoint URL must not target an IPv6-embedded loopback address.";
      if (a === 169 && b === 254) {
        return "Endpoint URL must not target an IPv6-embedded link-local or metadata address.";
      }
    }
  }
  return null;
}

export function isLoopbackAlias(hostname) {
  if (typeof hostname !== "string") return false;
  const lower = hostname.trim().toLowerCase();
  if (!lower || lower.includes("%")) return false;
  const normalized = normalizeHostname(lower);
  if (normalized === "localhost" || normalized.endsWith(".localhost")) return true;
  const ipv4 = parseIpv4Octets(normalized);
  if (ipv4 && ipv4[0] === 127) return true;
  if (lower.includes(":")) {
    const ipv6 = parseIpv6Groups(lower, { allowZone: false });
    if (ipv6) {
      if (isIpv6Loopback(ipv6)) return true;
      const embedded = extractEmbeddedIpv4(ipv6) || extract6to4Ipv4(ipv6);
      if (embedded && embedded[0] === 127) return true;
    }
  }
  return false;
}

/**
 * Returns true when a hostname targets any loopback, private RFC1918, CGNAT,
 * 0/8, link-local, cloud metadata, ULA, NAT64 (64:ff9b::/96 and
 * 64:ff9b:1::/48), 6to4, Teredo, ORCHID, embedded-IPv4, zone-ID, malformed
 * IPv6, trailing-dot, .local, or .internal host. Fail-closed for external
 * HTTPS import URLs.
 */
export function isExternalLoopbackOrLocalHost(hostname) {
  const lower = String(hostname || "").trim().toLowerCase();
  if (!lower) return true;
  if (lower.includes("%")) return true;
  if (hasTrailingDotHostname(lower)) return true;

  const norm = normalizeHostname(lower);
  if (!norm) return true;
  if (
    norm === "localhost" ||
    norm.endsWith(".localhost") ||
    norm === "local" ||
    norm.endsWith(".local") ||
    norm === "internal" ||
    norm.endsWith(".internal") ||
    norm === "::1" ||
    lower === "[::1]"
  ) {
    return true;
  }
  for (const blocked of BLOCKED_METADATA_HOSTS) {
    if (norm === blocked || norm.endsWith(`.${blocked}`)) return true;
  }

  const ipv4 = parseIpv4Octets(norm);
  if (ipv4) {
    return isPrivateOrReservedIpv4(ipv4[0], ipv4[1], ipv4[2], ipv4[3]);
  }

  if (lower.includes(":") || lower.startsWith("[") || lower.endsWith("]")) {
    const h = parseIpv6Groups(lower, { allowZone: false });
    if (!h) return true;
    const allZero0to5 =
      h[0] === 0 && h[1] === 0 && h[2] === 0 && h[3] === 0 && h[4] === 0 && h[5] === 0;
    if (allZero0to5 && h[6] === 0 && (h[7] === 0 || h[7] === 1)) return true;
    // ULA fc00::/7 (includes AWS metadata fd00:ec2::254)
    if ((h[0] & 0xfe00) === 0xfc00) return true;
    // Link-local fe80::/10 and deprecated site-local fec0::/10
    if ((h[0] & 0xffc0) === 0xfe80 || (h[0] & 0xffc0) === 0xfec0) return true;
    // Multicast ff00::/8
    if ((h[0] & 0xff00) === 0xff00) return true;
    // NAT64 well-known 64:ff9b::/96 and local-use 64:ff9b:1::/48
    if (h[0] === 0x0064 && h[1] === 0xff9b && (h[2] === 0x0001 || (h[2] === 0 && h[3] === 0 && h[4] === 0 && h[5] === 0))) {
      return true;
    }
    // 6to4 (2002::/16), Teredo (2001:0000::/32), ORCHID (2001:10::/28, 2001:20::/28)
    if (h[0] === 0x2002) return true;
    if (h[0] === 0x2001 && h[1] === 0x0000) return true;
    if (isIpv6Orchid(h)) return true;
    // Embedded IPv4 addresses (IPv4-mapped, IPv4-compatible, IPv4-translated)
    const embedded = extractEmbeddedIpv4(h);
    if (embedded && isPrivateOrReservedIpv4(embedded[0], embedded[1], embedded[2], embedded[3])) {
      return true;
    }
  }
  return false;
}

/**
 * Checks whether a parsed URL targets the current app origin (exact origin,
 * trailing-dot normalized host + effective port, or loopback alias + port).
 */
export function isSameOriginTarget(parsedUrl, selfOrigin) {
  if (!parsedUrl || !selfOrigin || selfOrigin === "null") return false;
  if (parsedUrl.origin === selfOrigin) return true;
  try {
    const selfParsed = new URL(selfOrigin);
    if (
      parsedUrl.protocol === selfParsed.protocol &&
      effectivePort(parsedUrl) === effectivePort(selfParsed)
    ) {
      if (normalizeHostname(parsedUrl.hostname) === normalizeHostname(selfParsed.hostname)) {
        return true;
      }
      if (isLoopbackAlias(parsedUrl.hostname) && isLoopbackAlias(selfParsed.hostname)) {
        return true;
      }
    }
  } catch {
    return false;
  }
  return false;
}
