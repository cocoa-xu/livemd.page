// ============================================================================
// BYOK AI Notebook Assistant + Optional AF_VSOCK 4099 LLM Bridge
// Tailored for Livebook (.livemd, Elixir 1.20, Kino, Nx/Axon/Bumblebee, Pythonx 3.13)
//
// Security notes
//   - API keys are strictly RAM-only in closure memory and are NEVER written
//     to localStorage, sessionStorage, /home/user OPFS, .livemd files, or
//     guest WebAssembly memory. Legacy persisted key entries are actively purged.
//   - Built-in provider base URLs are pinned to official endpoints and cannot
//     be mutated via setConfig or persisted settings.
//   - API keys and the optional AF_VSOCK 4099 LLM Bridge are hard-disabled
//     whenever trustStore denies API keys or P2P live sharing is active.
//   - Direct browser fetch() to provider endpoints with credentials omitted,
//     redirect error, and bounded response size caps.
//   - Canonical SSRF validation via url_ssrf.js and strict HexDocs allowlist
//     (https://hexdocs.pm/<pkg>/llms.txt, sitemap.xml, README.md, *.md).
//   - Clean DOM construction only (zero HTML injection sinks).
// ============================================================================

import {
  BLOCKED_SECRET_QUERY_PARAMS,
  checkBlockedHost,
  extractRawHostname,
  hasPathTraversal,
  hasTrailingDotHostname,
  isLoopbackHost,
  isSameOriginTarget,
} from "./url_ssrf.js";

export { isLoopbackHost, hasPathTraversal };

const utf8Enc = new TextEncoder();
const utf8Dec = new TextDecoder();

export const LLM_REQUEST_TIMEOUT_MS = 300000;
export const LLM_BRIDGE_PORT = 4099;
export const DEFAULT_BRIDGE_MAX_BODY_BYTES = 16 * 1024 * 1024;
export const MAX_PROVIDER_RESPONSE_BYTES = 16 * 1024 * 1024;
const MAX_TOOL_RESULT_CHARS = 24000;
const MAX_HEXDOCS_BYTES = 256 * 1024;
const MAX_AGENTS_MD_CHARS = 16384;
const MAX_TRAILER_LINES = 64;
const MAX_TRAILER_BYTES = 16384;
const MAX_STEP_LIMIT_MESSAGE = "Stopped after reaching the maximum tool step limit.";

const SETTINGS_STORAGE_KEY = "livemd_ai_settings_v1";
const KEYS_STORAGE_KEY = "livemd_ai_keys_v1";

export const API_FORMATS = Object.freeze({
  openai_responses: Object.freeze({
    id: "openai_responses",
    label: "OpenAI Responses",
    pathHint: "/v1/responses",
  }),
  openai_chat: Object.freeze({
    id: "openai_chat",
    label: "OpenAI-Compatible Chat",
    pathHint: "/v1/chat/completions",
  }),
  anthropic_messages: Object.freeze({
    id: "anthropic_messages",
    label: "Anthropic Messages",
    pathHint: "/v1/messages",
  }),
  gemini: Object.freeze({
    id: "gemini",
    label: "Google Gemini",
    pathHint: "/v1beta/models",
  }),
});

export const DEFAULT_PROVIDERS = Object.freeze({
  openai: Object.freeze({
    id: "openai",
    label: "OpenAI",
    apiFormat: "openai_responses",
    baseUrl: "https://api.openai.com/v1",
    defaultModel: "gpt-6.3-astra",
    models: Object.freeze([
      "gpt-6.3-astra",
      "gpt-6.2-sol",
      "gpt-6.1-terra",
      "gpt-5.4",
      "gpt-4.1",
    ]),
  }),
  anthropic: Object.freeze({
    id: "anthropic",
    label: "Anthropic",
    apiFormat: "anthropic_messages",
    baseUrl: "https://api.anthropic.com/v1",
    defaultModel: "claude-sonnet-5-5",
    models: Object.freeze([
      "claude-sonnet-5-5",
      "claude-opus-5-5",
      "claude-haiku-5-5",
      "claude-sonnet-4-6",
    ]),
  }),
  gemini: Object.freeze({
    id: "gemini",
    label: "Gemini",
    apiFormat: "gemini",
    baseUrl: "https://generativelanguage.googleapis.com/v1beta",
    defaultModel: "gemini-4-neon",
    models: Object.freeze([
      "gemini-4-neon",
      "gemini-4-carbon",
      "gemini-4-hydrogen",
      "gemini-2.5-pro",
    ]),
  }),
  openrouter: Object.freeze({
    id: "openrouter",
    label: "OpenRouter",
    apiFormat: "openai_chat",
    baseUrl: "https://openrouter.ai/api/v1",
    defaultModel: "anthropic/claude-sonnet-5.5",
    models: Object.freeze([
      "anthropic/claude-sonnet-5.5",
      "openai/gpt-6.3-astra",
      "google/gemini-4-neon",
    ]),
  }),
  custom: Object.freeze({
    id: "custom",
    label: "Custom Endpoint",
    apiFormat: "openai_chat",
    baseUrl: "",
    defaultModel: "gpt-6.3-astra",
    models: Object.freeze([]),
  }),
});

export const DEFAULT_FORMAT_BY_PROVIDER = Object.freeze({
  openai: "openai_responses",
  anthropic: "anthropic_messages",
  gemini: "gemini",
  openrouter: "openai_chat",
  custom: "openai_chat",
});

const VERSION_SEGMENT_RE = /\/v\d+(?:alpha\d*|beta\d*)?(?:\/|$)/i;

const DEFAULT_BRIDGE_ALLOWED_METHODS = Object.freeze(["GET", "POST", "HEAD"]);

const STRIP_REQUEST_HEADERS = new Set([
  "authorization",
  "proxy-authorization",
  "x-api-key",
  "x-goog-api-key",
  "accept-encoding",
  "host",
  "connection",
  "keep-alive",
  "proxy-connection",
  "transfer-encoding",
  "content-length",
  "te",
  "trailer",
  "upgrade",
  "expect",
  "cookie",
  "origin",
  "referer",
]);

const STRIP_RESPONSE_HEADERS = new Set([
  "content-encoding",
  "content-length",
  "transfer-encoding",
  "connection",
  "keep-alive",
  "proxy-connection",
  "te",
  "trailer",
  "upgrade",
  "set-cookie",
  "authorization",
  "proxy-authorization",
  "x-api-key",
  "x-goog-api-key",
  "www-authenticate",
]);

// ============================================================================
// URL, Host, Traversal, and HexDocs Security Validation
// ============================================================================

export function validateEndpointUrl(rawUrl, options = {}) {
  if (typeof rawUrl !== "string") {
    return { ok: false, error: "Endpoint URL must be a string." };
  }
  const trimmed = rawUrl.trim();
  if (!trimmed) {
    return { ok: false, error: "Endpoint URL is required." };
  }
  if (/[\u0000-\u001f\u007f]/.test(trimmed)) {
    return { ok: false, error: "Endpoint URL contains invalid control characters." };
  }
  if (trimmed.includes("\\")) {
    return { ok: false, error: "Endpoint URL must not contain backslashes." };
  }

  let parsed;
  try {
    parsed = new URL(trimmed);
  } catch {
    return { ok: false, error: "Endpoint URL is not a valid URL." };
  }

  const authorityMatch = /^[a-zA-Z][a-zA-Z0-9+.-]*:\/\/([^/?#]*)/.exec(trimmed);
  if (parsed.username || parsed.password || (authorityMatch && authorityMatch[1].includes("@"))) {
    return { ok: false, error: "Endpoint URL must not contain embedded credentials." };
  }

  if (parsed.hash) {
    return { ok: false, error: "Endpoint URL must not contain a URL fragment." };
  }

  if (parsed.protocol !== "https:" && parsed.protocol !== "http:") {
    return {
      ok: false,
      error: "Unsupported URL scheme. Use https:// or loopback http:// for local endpoints.",
    };
  }

  const rawHostname = extractRawHostname(trimmed);
  if (rawHostname.includes("%") || parsed.hostname.includes("%")) {
    return { ok: false, error: "Endpoint URL must not contain an IPv6 zone identifier." };
  }
  if (hasTrailingDotHostname(rawHostname) || hasTrailingDotHostname(parsed.hostname)) {
    return { ok: false, error: "Endpoint URL hostname must not end with a trailing dot." };
  }

  const blockedHostError = checkBlockedHost(parsed.hostname) || checkBlockedHost(rawHostname);
  if (blockedHostError) {
    return { ok: false, error: blockedHostError };
  }

  const loopback = isLoopbackHost(parsed.hostname) && isLoopbackHost(rawHostname);
  if (parsed.protocol === "http:" && !loopback) {
    return {
      ok: false,
      error: "Insecure http:// endpoints are only allowed for localhost, 127.0.0.1, or [::1].",
    };
  }

  if (parsed.search) {
    const params = new URLSearchParams(parsed.search);
    for (const k of params.keys()) {
      if (BLOCKED_SECRET_QUERY_PARAMS.has(k.toLowerCase())) {
        return {
          ok: false,
          error: "Endpoint URL must not contain API key or token query parameters.",
        };
      }
    }
  }

  const schemeEnd = trimmed.indexOf("://");
  if (schemeEnd !== -1) {
    const afterAuthority = trimmed.slice(schemeEnd + 3);
    const pathStart = afterAuthority.indexOf("/");
    if (pathStart !== -1) {
      const rawPathPart = afterAuthority.slice(pathStart).split(/[?#]/)[0];
      if (hasPathTraversal(rawPathPart)) {
        return { ok: false, error: "Endpoint URL must not contain path traversal segments." };
      }
    }
  }

  const selfOrigin =
    options?.selfOrigin !== undefined && options?.selfOrigin !== null
      ? options.selfOrigin
      : typeof location !== "undefined" && location?.origin && location.origin !== "null"
        ? location.origin
        : null;

  if (selfOrigin && selfOrigin !== "null" && isSameOriginTarget(parsed, selfOrigin)) {
    return { ok: false, error: "Endpoint URL cannot match the host origin." };
  }

  const normPathname = parsed.pathname.replace(/\/+$/, "");
  const normalizedUrl = `${parsed.origin}${normPathname}${parsed.search}`;

  return {
    ok: true,
    url: normalizedUrl,
    origin: parsed.origin,
    pathname: normPathname,
    search: parsed.search,
    isLoopback: loopback,
    parsed,
  };
}

function stripSseAltQuery(search) {
  if (!search) return "";
  const raw = search.startsWith("?") ? search.slice(1) : search;
  const params = new URLSearchParams(raw);
  const kept = new URLSearchParams();
  let changed = false;
  for (const [k, v] of params.entries()) {
    if (k.toLowerCase() === "alt" && v.toLowerCase() === "sse") {
      changed = true;
      continue;
    }
    kept.append(k, v);
  }
  if (!changed) return search;
  const qs = kept.toString();
  return qs ? `?${qs}` : "";
}

export function resolveEndpointUrl(rawBaseUrl, apiFormat, model = "", options = {}) {
  const check = validateEndpointUrl(rawBaseUrl, options);
  if (!check.ok) {
    throw new Error(check.error);
  }

  const fmt = typeof apiFormat === "string" ? apiFormat.trim() : "";
  if (!Object.hasOwn(API_FORMATS, fmt)) {
    throw new Error(`Unsupported apiFormat "${apiFormat}".`);
  }

  const p = check.pathname;
  const hasVer = VERSION_SEGMENT_RE.test(p);
  let finalPath;
  let finalSearch = check.search;

  if (fmt === "openai_responses") {
    if (p.endsWith("/responses")) {
      finalPath = p;
    } else if (hasVer) {
      finalPath = `${p}/responses`;
    } else {
      finalPath = `${p}/v1/responses`;
    }
  } else if (fmt === "openai_chat") {
    if (p.endsWith("/chat/completions")) {
      finalPath = p;
    } else if (hasVer) {
      finalPath = `${p}/chat/completions`;
    } else {
      finalPath = `${p}/v1/chat/completions`;
    }
  } else if (fmt === "anthropic_messages") {
    if (p.endsWith("/messages")) {
      finalPath = p;
    } else if (hasVer) {
      finalPath = `${p}/messages`;
    } else {
      finalPath = `${p}/v1/messages`;
    }
  } else if (fmt === "gemini") {
    finalSearch = stripSseAltQuery(finalSearch);
    if (/:streamGenerateContent$/i.test(p)) {
      finalPath = p.replace(/:streamGenerateContent$/i, ":generateContent");
    } else if (/:generateContent$/i.test(p)) {
      finalPath = p;
    } else {
      const cleanModel = String(model || "").trim().replace(/^models\//, "");
      if (!cleanModel) {
        throw new Error("Gemini format requires a non-empty model name.");
      }
      if (cleanModel.includes("..") || cleanModel.includes("/") || cleanModel.includes("\\")) {
        throw new Error(`Invalid Gemini model name "${model}".`);
      }
      const encodedModel = encodeURIComponent(cleanModel);
      if (p.endsWith("/models")) {
        finalPath = `${p}/${encodedModel}:generateContent`;
      } else if (hasVer) {
        finalPath = `${p}/models/${encodedModel}:generateContent`;
      } else {
        finalPath = `${p}/v1beta/models/${encodedModel}:generateContent`;
      }
    }
  }

  const finalUrl = `${check.origin}${finalPath}${finalSearch}`;
  const verified = new URL(finalUrl);
  if (verified.origin !== check.origin) {
    throw new Error("Resolved endpoint URL escaped origin.");
  }
  return finalUrl;
}

const HEX_PKG_RE = /^[a-z0-9_]{1,64}$/;
const HEXDOCS_SAFE_SEG_RE = /^[a-zA-Z0-9][a-zA-Z0-9._-]{0,127}$/;

/**
 * Strictly validate a HexDocs documentation URL against SSRF and path traversal.
 * Allows ONLY https://hexdocs.pm/<pkg>/llms.txt, sitemap.xml, README.md, or safe *.md doc pages.
 */
export function validateHexDocsUrl(rawUrl) {
  if (typeof rawUrl !== "string") {
    return { ok: false, error: "HexDocs URL must be a string." };
  }
  const trimmed = rawUrl.trim();
  if (!trimmed) {
    return { ok: false, error: "HexDocs URL is required." };
  }
  if (/[\u0000-\u0020\u007f\\]/.test(trimmed)) {
    return { ok: false, error: "HexDocs URL contains invalid characters." };
  }

  let parsed;
  try {
    parsed = new URL(trimmed);
  } catch {
    return { ok: false, error: "HexDocs URL is not a valid URL." };
  }

  const authorityMatch = /^[a-zA-Z][a-zA-Z0-9+.-]*:\/\/([^/?#]*)/.exec(trimmed);
  if (parsed.username || parsed.password || (authorityMatch && authorityMatch[1].includes("@"))) {
    return { ok: false, error: "HexDocs URL must not contain credentials." };
  }
  if (parsed.protocol !== "https:") {
    return { ok: false, error: "HexDocs URL must use https://." };
  }
  if (parsed.origin !== "https://hexdocs.pm" || parsed.hostname !== "hexdocs.pm" || parsed.port) {
    return { ok: false, error: "Only https://hexdocs.pm URLs are allowed." };
  }
  if (parsed.search || parsed.hash) {
    return { ok: false, error: "HexDocs URL must not include query strings or fragments." };
  }

  const schemeEnd = trimmed.indexOf("://");
  const afterAuthority = trimmed.slice(schemeEnd + 3);
  const pathStart = afterAuthority.indexOf("/");
  if (pathStart === -1) {
    return { ok: false, error: "HexDocs URL must include a package and document path." };
  }
  const rawPath = afterAuthority.slice(pathStart);
  if (rawPath.includes("//") || hasPathTraversal(rawPath)) {
    return { ok: false, error: "HexDocs URL path traversal is forbidden." };
  }
  if (/%2f|%5c|%2e/i.test(rawPath)) {
    return { ok: false, error: "Encoded path separators or traversal are forbidden." };
  }

  const segments = parsed.pathname.split("/").filter(Boolean);
  if (segments.length < 2 || segments.length > 6) {
    return { ok: false, error: "HexDocs URL must match https://hexdocs.pm/<pkg>/<doc>." };
  }

  const pkg = segments[0];
  if (!HEX_PKG_RE.test(pkg)) {
    return { ok: false, error: "Invalid Hex package name in HexDocs URL." };
  }

  const docSegments = segments.slice(1);
  for (const seg of docSegments) {
    if (!HEXDOCS_SAFE_SEG_RE.test(seg) || seg.includes("..")) {
      return { ok: false, error: "Invalid document segment in HexDocs URL." };
    }
  }

  const fileName = docSegments[docSegments.length - 1];
  const lowerFile = fileName.toLowerCase();
  const isAllowedDoc =
    lowerFile === "llms.txt" ||
    lowerFile === "sitemap.xml" ||
    lowerFile === "readme.md" ||
    lowerFile.endsWith(".md");

  if (!isAllowedDoc) {
    return {
      ok: false,
      error: "Only llms.txt, sitemap.xml, README.md, and Markdown (.md) HexDocs files are allowed.",
    };
  }

  const filePath = docSegments.join("/");
  return {
    ok: true,
    url: `https://hexdocs.pm/${pkg}/${filePath}`,
    pkg,
    filePath,
  };
}

export function buildHexDocsUrl(pkgName, page = "llms.txt") {
  const pkg = String(pkgName || "").trim().toLowerCase();
  const rawPage = String(page || "llms.txt").trim().replace(/^\/+/, "");
  const suffix =
    !rawPage || rawPage === "llms.txt" || rawPage === "sitemap.xml" || rawPage.toLowerCase().endsWith(".md")
      ? rawPage || "llms.txt"
      : `${rawPage}.md`;
  return `https://hexdocs.pm/${pkg}/${suffix}`;
}

// ============================================================================
// Secret Redaction & Provider Wire Builders / Parsers
// ============================================================================

export function redactSecrets(text, apiKey = "") {
  let out = String(text ?? "");
  if (typeof apiKey === "string" && apiKey.length >= 4) {
    out = out.split(apiKey).join("[REDACTED]");
    try {
      const encoded = encodeURIComponent(apiKey);
      if (encoded && encoded !== apiKey) {
        out = out.split(encoded).join("[REDACTED]");
      }
    } catch {
      // Ignore URI encoding edge cases
    }
  }
  out = out
    .replace(/(authorization\s*[:=]\s*)(?:bearer\s+)?[^\s,;'"`]+/gi, "$1[REDACTED]")
    .replace(/\b(Bearer\s+)[A-Za-z0-9._~+/=-]{8,}/gi, "$1[REDACTED]")
    .replace(/((?:x-api-key|x-goog-api-key|api[_-]?key)\s*[:=]\s*)[^\s&;,'"`]+/gi, "$1[REDACTED]")
    .replace(/([?&]key=)[^&#\s]+/gi, "$1[REDACTED]")
    .replace(
      /\b(?:sk-[A-Za-z0-9_-]{8,}|AIza[0-9A-Za-z_-]{8,}|gsk_[A-Za-z0-9_-]{8,}|xai-[A-Za-z0-9_-]{8,})\b/g,
      "[REDACTED]"
    );
  return out;
}

function parseToolArgs(rawArgs) {
  if (rawArgs && typeof rawArgs === "object" && !Array.isArray(rawArgs)) {
    return rawArgs;
  }
  if (typeof rawArgs === "string" && rawArgs.trim()) {
    try {
      const parsed = JSON.parse(rawArgs);
      if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) return parsed;
    } catch {
      // Fall through to empty object
    }
  }
  return {};
}

function sanitizeGeminiSchema(schema) {
  if (!schema || typeof schema !== "object") return undefined;
  const out = {};

  if (Array.isArray(schema.type)) {
    const nonNull = schema.type.find((t) => t !== "null");
    if (nonNull) out.type = nonNull;
    if (schema.type.includes("null")) out.nullable = true;
  } else if (typeof schema.type === "string") {
    out.type = schema.type;
  }

  if (typeof schema.description === "string" && schema.description) {
    out.description = schema.description;
  }
  if (Array.isArray(schema.enum) && schema.enum.length > 0) {
    out.enum = schema.enum.map((v) => String(v));
  }
  if (schema.items && typeof schema.items === "object") {
    const cleanItems = sanitizeGeminiSchema(schema.items);
    if (cleanItems) out.items = cleanItems;
  }

  if (schema.properties && typeof schema.properties === "object") {
    const cleanProps = {};
    for (const [k, v] of Object.entries(schema.properties)) {
      const cleanVal = sanitizeGeminiSchema(v);
      if (cleanVal) cleanProps[k] = cleanVal;
    }
    const propKeys = Object.keys(cleanProps);
    if (propKeys.length > 0) {
      out.properties = cleanProps;
      if (Array.isArray(schema.required)) {
        const validReq = schema.required.filter((r) => Object.hasOwn(cleanProps, r));
        if (validReq.length > 0) out.required = validReq;
      }
    }
  }

  if (out.type === "object" && !out.properties) {
    return undefined;
  }
  return Object.keys(out).length > 0 ? out : undefined;
}

function extractTextContent(content) {
  if (typeof content === "string") return content;
  if (Array.isArray(content)) {
    return content
      .map((part) => (typeof part === "string" ? part : typeof part?.text === "string" ? part.text : ""))
      .filter(Boolean)
      .join("\n");
  }
  return "";
}

function formatMessagesForOpenAiResponses(messages) {
  const input = [];
  for (const msg of Array.isArray(messages) ? messages : []) {
    if (!msg || typeof msg !== "object") continue;
    if (msg.type === "function_call" || msg.type === "function_call_output" || msg.type === "reasoning") {
      input.push(msg);
      continue;
    }
    if (msg.role === "user") {
      const text = extractTextContent(msg.content);
      input.push({ role: "user", content: [{ type: "input_text", text }] });
    } else if (msg.role === "assistant") {
      const text = extractTextContent(msg.content);
      if (text) {
        input.push({ role: "assistant", content: [{ type: "output_text", text }] });
      }
      if (Array.isArray(msg.toolCalls)) {
        for (const tc of msg.toolCalls) {
          input.push({
            type: "function_call",
            call_id: tc.id,
            name: tc.name,
            arguments: typeof tc.arguments === "string" ? tc.arguments : JSON.stringify(tc.arguments ?? {}),
          });
        }
      }
    } else if (msg.role === "tool") {
      input.push({
        type: "function_call_output",
        call_id: msg.toolCallId || msg.call_id,
        output: String(msg.content ?? ""),
      });
    }
  }
  return input;
}

function formatMessagesForAnthropic(messages) {
  const out = [];
  for (const msg of Array.isArray(messages) ? messages : []) {
    if (!msg || typeof msg !== "object") continue;
    if (msg.role === "user") {
      if (Array.isArray(msg.content)) {
        out.push({ role: "user", content: msg.content });
      } else {
        out.push({ role: "user", content: [{ type: "text", text: String(msg.content ?? "") }] });
      }
    } else if (msg.role === "assistant") {
      if (Array.isArray(msg.rawBlocks)) {
        out.push({ role: "assistant", content: msg.rawBlocks });
      } else {
        const blocks = [];
        const text = extractTextContent(msg.content);
        if (text) blocks.push({ type: "text", text });
        if (Array.isArray(msg.toolCalls)) {
          for (const tc of msg.toolCalls) {
            blocks.push({
              type: "tool_use",
              id: tc.id,
              name: tc.name,
              input: parseToolArgs(tc.arguments),
            });
          }
        }
        if (blocks.length > 0) out.push({ role: "assistant", content: blocks });
      }
    } else if (msg.role === "tool") {
      const block = {
        type: "tool_result",
        tool_use_id: msg.toolCallId,
        content: String(msg.content ?? ""),
        ...(msg.isError ? { is_error: true } : {}),
      };
      const prev = out[out.length - 1];
      if (prev && prev.role === "user" && Array.isArray(prev.content) && prev.content[0]?.type === "tool_result") {
        prev.content.push(block);
      } else {
        out.push({ role: "user", content: [block] });
      }
    }
  }
  return out;
}

function formatMessagesForGemini(messages) {
  const contents = [];
  for (const msg of Array.isArray(messages) ? messages : []) {
    if (!msg || typeof msg !== "object") continue;
    if (msg.role === "user") {
      contents.push({ role: "user", parts: [{ text: extractTextContent(msg.content) }] });
    } else if (msg.role === "assistant" || msg.role === "model") {
      if (Array.isArray(msg.rawParts)) {
        contents.push({ role: "model", parts: msg.rawParts });
      } else {
        const parts = [];
        const text = extractTextContent(msg.content);
        if (text) parts.push({ text });
        if (Array.isArray(msg.toolCalls)) {
          for (const tc of msg.toolCalls) {
            const fc = { name: tc.name, args: parseToolArgs(tc.arguments) };
            if (tc.id) fc.id = tc.id;
            parts.push({ functionCall: fc });
          }
        }
        if (parts.length > 0) contents.push({ role: "model", parts });
      }
    } else if (msg.role === "tool") {
      const fr = {
        name: msg.name || "tool",
        response: msg.isError ? { error: String(msg.content ?? "") } : { result: String(msg.content ?? "") },
      };
      if (msg.toolCallId) fr.id = msg.toolCallId;
      const part = { functionResponse: fr };
      const prev = contents[contents.length - 1];
      if (prev && prev.role === "user" && Array.isArray(prev.parts) && prev.parts[0]?.functionResponse) {
        prev.parts.push(part);
      } else {
        contents.push({ role: "user", parts: [part] });
      }
    }
  }
  return contents;
}

function formatMessagesForOpenAiChat(systemPrompt, messages) {
  const out = [];
  if (systemPrompt) {
    out.push({ role: "system", content: systemPrompt });
  }
  for (const msg of Array.isArray(messages) ? messages : []) {
    if (!msg || typeof msg !== "object") continue;
    if (msg.role === "user") {
      out.push({ role: "user", content: extractTextContent(msg.content) });
    } else if (msg.role === "assistant") {
      const entry = {
        role: "assistant",
        content: extractTextContent(msg.content) || null,
      };
      if (Array.isArray(msg.toolCalls) && msg.toolCalls.length > 0) {
        entry.tool_calls = msg.toolCalls.map((tc) => ({
          id: tc.id,
          type: "function",
          function: {
            name: tc.name,
            arguments: typeof tc.arguments === "string" ? tc.arguments : JSON.stringify(tc.arguments ?? {}),
          },
        }));
      }
      out.push(entry);
    } else if (msg.role === "tool") {
      out.push({
        role: "tool",
        tool_call_id: msg.toolCallId,
        content: String(msg.content ?? ""),
      });
    }
  }
  return out;
}

/**
 * Pure request builder for OpenAI Responses (default for OpenAI), Anthropic Messages,
 * Google Gemini, OpenRouter, and custom OpenAI-compatible endpoints.
 */
export function buildProviderRequest({
  provider = "openai",
  apiFormat = null,
  baseUrl = null,
  apiKey = "",
  model = "",
  systemPrompt = "",
  messages = [],
  tools = [],
  reasoningEffort = "default",
  selfOrigin,
} = {}) {
  const normalizedProvider = String(provider || "openai").trim().toLowerCase();
  const providerPreset = Object.hasOwn(DEFAULT_PROVIDERS, normalizedProvider)
    ? DEFAULT_PROVIDERS[normalizedProvider]
    : DEFAULT_PROVIDERS.custom;

  const resolvedFormat =
    (typeof apiFormat === "string" && apiFormat.trim()) ||
    providerPreset.apiFormat ||
    "openai_chat";

  if (!Object.hasOwn(API_FORMATS, resolvedFormat)) {
    throw new Error(`Unsupported apiFormat "${resolvedFormat}".`);
  }

  const rawBaseUrl =
    (typeof baseUrl === "string" && baseUrl.trim()) || providerPreset.baseUrl || "";
  if (!rawBaseUrl) {
    throw new Error("Enter a custom endpoint Base URL first.");
  }

  const urlOpts = selfOrigin !== undefined ? { selfOrigin } : {};
  const validated = validateEndpointUrl(rawBaseUrl, urlOpts);
  if (!validated.ok) {
    throw new Error(validated.error);
  }

  const trimmedKey = typeof apiKey === "string" ? apiKey.trim() : "";
  if (!trimmedKey && !validated.isLoopback) {
    throw new Error("Enter an API key first (loopback endpoints may omit a key).");
  }
  if (trimmedKey && /[\u0000-\u001f\u007f]/.test(trimmedKey)) {
    throw new Error("API key contains invalid control characters.");
  }

  const trimmedModel =
    (typeof model === "string" && model.trim()) || providerPreset.defaultModel || "";
  if (!trimmedModel) {
    throw new Error("Select or enter a model ID first.");
  }

  const url = resolveEndpointUrl(validated.url, resolvedFormat, trimmedModel, urlOpts);
  const safeTools = Array.isArray(tools) ? tools : [];
  const effort =
    typeof reasoningEffort === "string" && reasoningEffort.trim() && reasoningEffort !== "default"
      ? reasoningEffort.trim().toLowerCase()
      : null;

  if (resolvedFormat === "openai_responses") {
    const headers = { "Content-Type": "application/json" };
    if (trimmedKey) headers.Authorization = `Bearer ${trimmedKey}`;
    const body = {
      model: trimmedModel,
      instructions: systemPrompt || "",
      input: formatMessagesForOpenAiResponses(messages),
    };
    if (effort) body.reasoning = { effort };
    if (safeTools.length > 0) {
      body.tools = safeTools.map((t) => ({
        type: "function",
        name: t.name,
        description: t.description || "",
        parameters: t.inputSchema || { type: "object", properties: {} },
        strict: false,
      }));
    }
    return {
      url,
      method: "POST",
      headers,
      body,
      apiFormat: resolvedFormat,
      provider: normalizedProvider,
      model: trimmedModel,
      isLoopback: validated.isLoopback,
    };
  }

  if (resolvedFormat === "anthropic_messages") {
    const headers = {
      "Content-Type": "application/json",
      "anthropic-version": "2023-06-01",
      "anthropic-dangerous-direct-browser-access": "true",
    };
    if (trimmedKey) headers["x-api-key"] = trimmedKey;
    const body = {
      model: trimmedModel,
      max_tokens: effort ? 16384 : 8192,
      system: systemPrompt || "",
      messages: formatMessagesForAnthropic(messages),
    };
    if (effort) {
      body.thinking = { type: "adaptive" };
      body.output_config = { effort };
    }
    if (safeTools.length > 0) {
      body.tools = safeTools.map((t) => ({
        name: t.name,
        description: t.description || "",
        input_schema: t.inputSchema || { type: "object", properties: {} },
      }));
    }
    return {
      url,
      method: "POST",
      headers,
      body,
      apiFormat: resolvedFormat,
      provider: normalizedProvider,
      model: trimmedModel,
      isLoopback: validated.isLoopback,
    };
  }

  if (resolvedFormat === "gemini") {
    const headers = { "Content-Type": "application/json" };
    if (trimmedKey) headers["x-goog-api-key"] = trimmedKey;
    const body = {
      systemInstruction: {
        parts: [{ text: systemPrompt || "" }],
      },
      contents: formatMessagesForGemini(messages),
    };
    if (effort) {
      body.generationConfig = {
        thinkingConfig: { thinkingLevel: effort.toUpperCase() },
      };
    }
    if (safeTools.length > 0) {
      body.tools = [
        {
          functionDeclarations: safeTools.map((t) => {
            const decl = { name: t.name, description: t.description || "" };
            const params = sanitizeGeminiSchema(t.inputSchema);
            if (params) decl.parameters = params;
            return decl;
          }),
        },
      ];
    }
    return {
      url,
      method: "POST",
      headers,
      body,
      apiFormat: resolvedFormat,
      provider: normalizedProvider,
      model: trimmedModel,
      isLoopback: validated.isLoopback,
    };
  }

  // openai_chat (OpenRouter, Custom OpenAI-compatible, or explicit OpenAI Chat)
  const headers = { "Content-Type": "application/json" };
  if (trimmedKey) headers.Authorization = `Bearer ${trimmedKey}`;
  const body = {
    model: trimmedModel,
    messages: formatMessagesForOpenAiChat(systemPrompt, messages),
  };
  if (effort) {
    if (normalizedProvider === "openrouter" || /openrouter\.ai/i.test(validated.origin)) {
      body.reasoning = { effort };
    } else {
      body.reasoning_effort = effort;
    }
  }
  if (safeTools.length > 0) {
    body.tools = safeTools.map((t) => ({
      type: "function",
      function: {
        name: t.name,
        description: t.description || "",
        parameters: t.inputSchema || { type: "object", properties: {} },
      },
    }));
  }
  return {
    url,
    method: "POST",
    headers,
    body,
    apiFormat: resolvedFormat,
    provider: normalizedProvider,
    model: trimmedModel,
    isLoopback: validated.isLoopback,
  };
}

/**
 * Pure response parser normalizing OpenAI Responses, Anthropic Messages,
 * Google Gemini, and OpenAI Chat responses into `{ text, toolCalls, stopReason }`.
 */
export function parseProviderResponse(apiFormat, data) {
  if (!data || typeof data !== "object") {
    throw new Error("Empty response from AI provider.");
  }

  if (apiFormat === "openai_responses") {
    const outputItems = Array.isArray(data.output) ? data.output : [];
    const textChunks = [];
    const toolCalls = [];
    const rawItems = [];
    let callIdx = 0;

    for (const item of outputItems) {
      if (!item || typeof item !== "object") continue;
      if (item.type === "reasoning") {
        rawItems.push(item);
      } else if (item.type === "message") {
        if (Array.isArray(item.content)) {
          for (const part of item.content) {
            if (typeof part?.text === "string" && part.text) {
              textChunks.push(part.text);
            }
          }
        } else if (typeof item.content === "string" && item.content) {
          textChunks.push(item.content);
        }
        rawItems.push(item);
      } else if (item.type === "function_call") {
        const id = item.call_id || item.id || `call_${++callIdx}`;
        toolCalls.push({
          id,
          name: item.name,
          arguments: parseToolArgs(item.arguments),
        });
        rawItems.push(item);
      }
    }

    if (textChunks.length === 0 && typeof data.output_text === "string" && data.output_text) {
      textChunks.push(data.output_text);
    }

    return {
      text: textChunks.join("\n"),
      toolCalls,
      stopReason: data.status || "completed",
      rawOutput: rawItems,
    };
  }

  if (apiFormat === "anthropic_messages") {
    const blocks = Array.isArray(data.content) ? data.content : [];
    const text = blocks
      .filter((b) => b?.type === "text" && typeof b.text === "string")
      .map((b) => b.text)
      .join("\n");
    const toolCalls = blocks
      .filter((b) => b?.type === "tool_use")
      .map((b, idx) => ({
        id: b.id || `toolu_${idx + 1}`,
        name: b.name,
        arguments: parseToolArgs(b.input),
      }));
    return {
      text,
      toolCalls,
      stopReason: data.stop_reason || "end_turn",
      rawOutput: blocks,
    };
  }

  if (apiFormat === "gemini") {
    const candidate = data.candidates?.[0];
    const modelContent = candidate?.content;
    if (!modelContent) {
      if (data.promptFeedback?.blockReason) {
        throw new Error(`Gemini blocked prompt (${data.promptFeedback.blockReason}).`);
      }
      throw new Error("Empty response from Gemini API.");
    }
    const parts = Array.isArray(modelContent.parts) ? modelContent.parts : [];
    const text = parts
      .filter((p) => typeof p?.text === "string" && !p.thought)
      .map((p) => p.text)
      .join("\n");
    const toolCalls = parts
      .filter((p) => p && p.functionCall)
      .map((p, idx) => ({
        id: p.functionCall.id || `gemini_call_${idx + 1}`,
        name: p.functionCall.name,
        arguments: parseToolArgs(p.functionCall.args),
      }));
    return {
      text,
      toolCalls,
      stopReason: candidate.finishReason || "STOP",
      rawOutput: parts,
    };
  }

  // openai_chat
  const choice = data.choices?.[0];
  const msg = choice?.message;
  if (!msg) {
    throw new Error("Empty response from OpenAI-compatible API.");
  }
  const text = extractTextContent(msg.content);
  const rawCalls = Array.isArray(msg.tool_calls) ? msg.tool_calls : [];
  const toolCalls = rawCalls.map((tc, idx) => ({
    id: tc.id || `chat_call_${idx + 1}`,
    name: tc?.function?.name || "",
    arguments: parseToolArgs(tc?.function?.arguments),
  }));
  return {
    text,
    toolCalls,
    stopReason: choice.finish_reason || "stop",
    rawOutput: msg,
  };
}

// ============================================================================
// LiveMD System Prompt, Built-In Tools, and Agent Turn Loop
// ============================================================================

export const LIVEMD_SYSTEM_PROMPT = [
  "You are an expert Livebook (.livemd), Elixir 1.20, Erlang/OTP 29, Kino, Nx, Axon, Bumblebee, and Pythonx (Python 3.13) notebook assistant running locally inside livemd.page.",
  "You have direct access to workspace tools (list_dir, read_file, write_file, create_notebook, run_shell) and official HexDocs lookup (fetch_hexdocs_llms_txt).",
  "When creating or editing .livemd notebooks, write valid Livebook Markdown with clean Mix.install cells, Kino visualizations, and clear explanations.",
  "Personal notebooks live under /home/user (backed by local browser OPFS). Never attempt to read, modify, or expose /home/user/.livebook secrets or API keys.",
  "Keep code minimal, idiomatic, and directly runnable inside the browser Linux Livebook runtime.",
].join("\n");

export const LIVEMD_AGENT_TOOLS = Object.freeze([
  {
    name: "list_dir",
    description: "List files and folders inside /home/user or /workspace.",
    inputSchema: {
      type: "object",
      properties: {
        dir: { type: "string", description: "Directory path such as /home/user or /workspace." },
      },
    },
  },
  {
    name: "read_file",
    description: "Read a UTF-8 text file or .livemd notebook from /home/user or /workspace.",
    inputSchema: {
      type: "object",
      properties: {
        path: { type: "string", description: "Absolute guest file path." },
      },
      required: ["path"],
    },
  },
  {
    name: "write_file",
    description: "Write UTF-8 text content to a file inside /home/user or /workspace.",
    inputSchema: {
      type: "object",
      properties: {
        path: { type: "string", description: "Absolute guest file path." },
        content: { type: "string", description: "Full UTF-8 file contents." },
      },
      required: ["path", "content"],
    },
  },
  {
    name: "create_notebook",
    description: "Create a new Livebook (.livemd) notebook in /home/user and optionally open it in Livebook.",
    inputSchema: {
      type: "object",
      properties: {
        path: { type: "string", description: "Notebook filename or path under /home/user (auto-appends .livemd)." },
        content: { type: "string", description: "Full Livebook .livemd Markdown content." },
        open: { type: "boolean", description: "Open the notebook in Livebook immediately (default true)." },
      },
      required: ["path", "content"],
    },
  },
  {
    name: "run_shell",
    description: "Run a shell command inside the local Linux VM (requires shell permission enabled).",
    inputSchema: {
      type: "object",
      properties: {
        command: { type: "string", description: "Shell command to execute inside bash or sh." },
        cwd: { type: "string", description: "Optional working directory (default /home/user)." },
      },
      required: ["command"],
    },
  },
  {
    name: "fetch_hexdocs_llms_txt",
    description: "Fetch official ExDoc llms.txt, sitemap.xml, README.md, or Markdown docs from https://hexdocs.pm/<pkg>/...",
    inputSchema: {
      type: "object",
      properties: {
        package: { type: "string", description: "Hex package name such as kino, nx, axon, bumblebee, pythonx, or livebook." },
        page: { type: "string", description: "Optional doc filename such as llms.txt, sitemap.xml, README.md, or Kino.Input.md." },
        url: { type: "string", description: "Optional direct https://hexdocs.pm/<pkg>/... URL." },
      },
    },
  },
]);

const UNSAFE_SHELL_CWD_RE = /[`$;|&<>\n\r\0]/;
const LIVEBOOK_DATA_SEGMENT_RE = /(?:^|\/)\.livebook(?:\/|$)/;

export function normalizeGuestPath(rawPath, defaultRoot = "/home/user") {
  const input = String(rawPath || "").trim();
  if (!input) return defaultRoot;
  const prefixed = input.startsWith("/") ? input : `${defaultRoot}/${input}`;
  const parts = prefixed.split("/");
  const stack = [];
  for (const seg of parts) {
    if (!seg || seg === ".") continue;
    if (seg === "..") {
      stack.pop();
      continue;
    }
    stack.push(seg);
  }
  let clean = "/" + stack.join("/");
  if (clean === "/workspace/my-files" || clean === "/my-files") {
    clean = "/home/user";
  } else if (clean.startsWith("/workspace/my-files/")) {
    clean = "/home/user" + clean.slice("/workspace/my-files".length);
  } else if (clean.startsWith("/my-files/")) {
    clean = "/home/user" + clean.slice("/my-files".length);
  }
  return clean;
}

export function isSensitiveLivebookPath(guestPath) {
  const raw = String(guestPath || "").trim();
  if (LIVEBOOK_DATA_SEGMENT_RE.test(raw)) return true;
  const norm = normalizeGuestPath(raw, "/home/user");
  return (
    norm === "/home/user/.livebook" ||
    norm.startsWith("/home/user/.livebook/") ||
    LIVEBOOK_DATA_SEGMENT_RE.test(norm)
  );
}

export function isLocalMountGuestPath(guestPath) {
  const raw = String(guestPath || "").trim();
  const norm = normalizeGuestPath(raw, "/home/user");
  return (
    norm === "/mnt/local" ||
    norm.startsWith("/mnt/local/") ||
    norm === "/home/user/local" ||
    norm.startsWith("/home/user/local/") ||
    raw === "/mnt/local" ||
    raw.startsWith("/mnt/local/") ||
    raw === "/home/user/local" ||
    raw.startsWith("/home/user/local/")
  );
}

export function validateShellCwd(rawCwd) {
  const raw = rawCwd === undefined || rawCwd === null || rawCwd === "" ? "/home/user" : String(rawCwd);
  if (UNSAFE_SHELL_CWD_RE.test(raw)) {
    throw new Error("Shell working directory contains forbidden characters.");
  }
  if (isSensitiveLivebookPath(raw)) {
    throw new Error("Shell working directory inside /home/user/.livebook is restricted.");
  }
  if (isLocalMountGuestPath(raw)) {
    throw new Error("Shell working directory inside /mnt/local is restricted.");
  }
  const cwd = normalizeGuestPath(raw, "/home/user");
  if (UNSAFE_SHELL_CWD_RE.test(cwd)) {
    throw new Error("Shell working directory contains forbidden characters.");
  }
  if (isSensitiveLivebookPath(cwd)) {
    throw new Error("Shell working directory inside /home/user/.livebook is restricted.");
  }
  if (isLocalMountGuestPath(cwd)) {
    throw new Error("Shell working directory inside /mnt/local is restricted.");
  }
  return cwd;
}

function decodeGuestBytes(raw) {
  if (typeof raw === "string") return raw;
  if (raw instanceof Uint8Array) return utf8Dec.decode(raw);
  if (raw instanceof ArrayBuffer) return utf8Dec.decode(new Uint8Array(raw));
  if (raw && typeof raw === "object" && typeof raw.text === "string") return raw.text;
  if (raw && typeof raw === "object" && raw.bytes) return decodeGuestBytes(raw.bytes);
  return String(raw ?? "");
}

function createAbortError(message = "Assistant request stopped.") {
  const err = new Error(message);
  err.name = "AbortError";
  return err;
}

function throwIfAborted(signal) {
  if (signal?.aborted) {
    const reason = signal.reason;
    if (reason instanceof Error) throw reason;
    throw createAbortError(typeof reason === "string" && reason ? reason : "Assistant request stopped.");
  }
}

function truncateForLlm(text, maxChars = MAX_TOOL_RESULT_CHARS) {
  const str = String(text ?? "");
  if (str.length <= maxChars) return str;
  const omitted = str.length - maxChars;
  return `${str.slice(0, maxChars)}\n... (truncated ${omitted} characters to fit context)`;
}

export async function loadAgentsContext(callHostRpc) {
  if (typeof callHostRpc !== "function") return "";
  try {
    const raw = await callHostRpc("readFile", {
      path: "/home/user/AGENTS.md",
      denyLivebookData: true,
      allowLocalMount: false,
    });
    const text = decodeGuestBytes(raw).trim();
    if (!text) return "";
    return text.length > MAX_AGENTS_MD_CHARS
      ? `${text.slice(0, MAX_AGENTS_MD_CHARS)}\n...(truncated)`
      : text;
  } catch {
    return "";
  }
}

export async function fetchHexDocsAllowed(
  { url = "", package: pkg = "", page = "" } = {},
  { fetchImpl = globalThis.fetch.bind(globalThis), signal = null } = {}
) {
  const candidateUrl =
    typeof url === "string" && url.trim() ? url.trim() : buildHexDocsUrl(pkg, page || "llms.txt");
  const initialCheck = validateHexDocsUrl(candidateUrl);
  if (!initialCheck.ok) {
    throw new Error(initialCheck.error);
  }

  const MAX_HEXDOCS_REDIRECTS = 3;
  let currentCheck = initialCheck;
  let res = null;

  for (let hop = 0; hop <= MAX_HEXDOCS_REDIRECTS; hop++) {
    res = await fetchImpl(currentCheck.url, {
      method: "GET",
      credentials: "omit",
      redirect: "manual",
      signal: signal || undefined,
    });

    if (res.type === "opaque" || res.type === "opaqueredirect") {
      try { await res.body?.cancel?.(); } catch {}
      throw new Error("Blocked opaque HexDocs response.");
    }

    const isRedirect =
      res.status === 301 ||
      res.status === 302 ||
      res.status === 303 ||
      res.status === 307 ||
      res.status === 308;

    if (isRedirect) {
      try { await res.body?.cancel?.(); } catch {}
      if (hop >= MAX_HEXDOCS_REDIRECTS) {
        throw new Error("Too many HexDocs redirects.");
      }
      const locationHdr = res.headers?.get?.("location");
      if (!locationHdr || !locationHdr.trim()) {
        throw new Error("HexDocs redirect missing Location header.");
      }
      let nextHref;
      try {
        nextHref = new URL(locationHdr.trim(), currentCheck.url).href;
      } catch {
        throw new Error("Invalid HexDocs redirect target.");
      }
      const nextCheck = validateHexDocsUrl(nextHref);
      if (!nextCheck.ok) {
        throw new Error(`Blocked HexDocs redirect (${nextCheck.error})`);
      }
      currentCheck = nextCheck;
      continue;
    }

    break;
  }

  if (res.url) {
    const finalCheck = validateHexDocsUrl(res.url);
    if (!finalCheck.ok) {
      try { await res.body?.cancel?.(); } catch {}
      throw new Error(`Blocked HexDocs final URL (${finalCheck.error})`);
    }
    currentCheck = finalCheck;
  }
  if (!res.ok) {
    try { await res.body?.cancel?.(); } catch {}
    throw new Error(`HexDocs returned HTTP ${res.status} for ${currentCheck.url}.`);
  }

  let text = "";
  let truncated = false;
  if (res.body && typeof res.body.getReader === "function") {
    const reader = res.body.getReader();
    const chunks = [];
    let total = 0;
    try {
      while (true) {
        const { value, done } = await reader.read();
        if (done) break;
        if (value && value.byteLength > 0) {
          if (total + value.byteLength > MAX_HEXDOCS_BYTES) {
            const rem = MAX_HEXDOCS_BYTES - total;
            if (rem > 0) {
              chunks.push(value.subarray(0, rem));
              total += rem;
            }
            truncated = true;
            try { await reader.cancel(); } catch {}
            break;
          }
          chunks.push(value);
          total += value.byteLength;
        }
      }
    } finally {
      try { reader.releaseLock(); } catch {}
    }
    const merged = new Uint8Array(total);
    let off = 0;
    for (const c of chunks) {
      merged.set(c, off);
      off += c.byteLength;
    }
    text = utf8Dec.decode(merged);
  } else {
    const full = await res.text();
    if (full.length > MAX_HEXDOCS_BYTES) {
      text = full.slice(0, MAX_HEXDOCS_BYTES);
      truncated = true;
    } else {
      text = full;
    }
  }

  return {
    ok: true,
    url: currentCheck.url,
    package: currentCheck.pkg,
    filePath: currentCheck.filePath,
    truncated,
    content: text,
  };
}

async function fetchProviderJson({
  request,
  apiKey = "",
  signal = null,
  timeoutMs = LLM_REQUEST_TIMEOUT_MS,
  maxResponseBytes = MAX_PROVIDER_RESPONSE_BYTES,
  fetchImpl = globalThis.fetch.bind(globalThis),
}) {
  throwIfAborted(signal);
  const controller = new AbortController();
  let timedOut = false;

  const onExternalAbort = () => {
    try {
      controller.abort(signal.reason || createAbortError("Assistant request stopped."));
    } catch {
      controller.abort();
    }
  };
  if (signal) {
    signal.addEventListener("abort", onExternalAbort, { once: true });
  }

  const timer = setTimeout(() => {
    timedOut = true;
    try {
      controller.abort(
        createAbortError(`Provider request timed out after ${Math.round(timeoutMs / 1000)} seconds.`)
      );
    } catch {
      controller.abort();
    }
  }, timeoutMs);

  try {
    const res = await fetchImpl(request.url, {
      method: request.method,
      headers: request.headers,
      credentials: "omit",
      redirect: "error",
      body: JSON.stringify(request.body),
      signal: controller.signal,
    });
    const readOut = await readBoundedResponseText(res, maxResponseBytes);
    if (!readOut.ok) {
      throw new Error(`Provider response exceeded the ${maxResponseBytes} byte limit.`);
    }
    const rawText = readOut.text;
    let data = null;
    try {
      data = rawText ? JSON.parse(rawText) : null;
    } catch {
      const safe = redactSecrets(rawText, apiKey).slice(0, 300);
      if (!res.ok) {
        throw new Error(`Provider HTTP ${res.status} (${safe}).`);
      }
      throw new Error(`Provider returned invalid JSON (HTTP ${res.status}).`);
    }
    if (!res.ok) {
      const msg =
        data?.error?.message ||
        (typeof data?.error === "string" ? data.error : null) ||
        data?.message ||
        `Provider HTTP ${res.status}`;
      throw new Error(redactSecrets(msg, apiKey));
    }
    return data;
  } catch (err) {
    if (timedOut) {
      throw new Error(`Provider request timed out after ${Math.round(timeoutMs / 1000)} seconds.`);
    }
    if (signal?.aborted) {
      throw createAbortError("Assistant request stopped.");
    }
    throw err;
  } finally {
    clearTimeout(timer);
    if (signal) {
      signal.removeEventListener("abort", onExternalAbort);
    }
  }
}

export async function runAgentTurn({
  provider = "openai",
  apiFormat = null,
  baseUrl = null,
  apiKey = "",
  model = "",
  reasoningEffort = "default",
  userPrompt = "",
  history = [],
  systemPrompt = LIVEMD_SYSTEM_PROMPT,
  callHostRpc = null,
  onOpenNotebook = null,
  getVm = null,
  readOnlyMode = false,
  allowShell = false,
  confirmShell = true,
  confirmCommand = null,
  maxSteps = Infinity,
  timeoutMs = LLM_REQUEST_TIMEOUT_MS,
  signal = null,
  fetchImpl = globalThis.fetch.bind(globalThis),
  onEvent = () => {},
} = {}) {
  throwIfAborted(signal);
  const stepLimit =
    typeof maxSteps === "number" && Number.isFinite(maxSteps) && maxSteps > 0
      ? Math.floor(maxSteps)
      : Infinity;

  const agentsMd = await loadAgentsContext(callHostRpc);
  const effectiveSystemPrompt = agentsMd
    ? `${systemPrompt}\n\n[Workspace /home/user/AGENTS.md]\n${agentsMd}`
    : systemPrompt;

  const conversation = [
    ...(Array.isArray(history) ? history.map((m) => ({ ...m })) : []),
    { role: "user", content: String(userPrompt || "") },
  ];

  const availableTools = LIVEMD_AGENT_TOOLS.filter((tool) => {
    if (readOnlyMode && (tool.name === "write_file" || tool.name === "create_notebook" || tool.name === "run_shell")) {
      return false;
    }
    if (!allowShell && tool.name === "run_shell") {
      return false;
    }
    return true;
  });

  let toolSeq = 0;

  async function executeTool(name, args) {
    throwIfAborted(signal);
    const id = `tc_${++toolSeq}`;
    const safeArgs = args && typeof args === "object" && !Array.isArray(args) ? args : {};
    onEvent({ type: "tool_call", id, name, args: safeArgs });

    try {
      let result;
      if (name === "list_dir") {
        if (typeof callHostRpc !== "function") throw new Error("Workspace RPC is not connected.");
        const rawDir = safeArgs.dir || "/home/user";
        if (isSensitiveLivebookPath(rawDir)) {
          throw new Error("Access to /home/user/.livebook is restricted.");
        }
        if (isLocalMountGuestPath(rawDir)) {
          throw new Error("Access to /mnt/local is restricted for AI tools.");
        }
        const dir = normalizeGuestPath(rawDir, "/home/user");
        if (isSensitiveLivebookPath(dir)) {
          throw new Error("Access to /home/user/.livebook is restricted.");
        }
        if (isLocalMountGuestPath(dir)) {
          throw new Error("Access to /mnt/local is restricted for AI tools.");
        }
        const entries = await callHostRpc("listDir", {
          dir,
          denyLivebookData: true,
          allowLocalMount: false,
        });
        const filtered = Array.isArray(entries)
          ? entries.filter((e) => e?.name !== ".livebook" && e?.name !== "local")
          : entries;
        result = { dir, entries: filtered };
      } else if (name === "read_file") {
        if (typeof callHostRpc !== "function") throw new Error("Workspace RPC is not connected.");
        if (isSensitiveLivebookPath(safeArgs.path)) {
          throw new Error("Reading /home/user/.livebook secrets is restricted.");
        }
        if (isLocalMountGuestPath(safeArgs.path)) {
          throw new Error("Reading files under /mnt/local is restricted for AI tools.");
        }
        const target = normalizeGuestPath(safeArgs.path, "/home/user");
        if (isSensitiveLivebookPath(target)) {
          throw new Error("Reading /home/user/.livebook secrets is restricted.");
        }
        if (isLocalMountGuestPath(target)) {
          throw new Error("Reading files under /mnt/local is restricted for AI tools.");
        }
        const raw = await callHostRpc("readFile", {
          path: target,
          denyLivebookData: true,
          allowLocalMount: false,
        });
        result = { path: target, content: decodeGuestBytes(raw) };
      } else if (name === "write_file") {
        if (readOnlyMode) throw new Error("Workspace is in read-only mode.");
        if (typeof callHostRpc !== "function") throw new Error("Workspace RPC is not connected.");
        if (typeof safeArgs.content !== "string") {
          throw new Error("write_file requires a string content argument.");
        }
        if (isSensitiveLivebookPath(safeArgs.path)) {
          throw new Error("Writing inside /home/user/.livebook is restricted.");
        }
        if (isLocalMountGuestPath(safeArgs.path)) {
          throw new Error("Writing inside /mnt/local is restricted for AI tools.");
        }
        const target = normalizeGuestPath(safeArgs.path, "/home/user");
        if (isSensitiveLivebookPath(target)) {
          throw new Error("Writing inside /home/user/.livebook is restricted.");
        }
        if (isLocalMountGuestPath(target)) {
          throw new Error("Writing inside /mnt/local is restricted for AI tools.");
        }
        const bytes = utf8Enc.encode(safeArgs.content);
        await callHostRpc("writeFile", {
          path: target,
          bytes,
          denyLivebookData: true,
          allowLocalMount: false,
        });
        result = { ok: true, path: target, bytes: bytes.byteLength };
      } else if (name === "create_notebook") {
        if (readOnlyMode) throw new Error("Workspace is in read-only mode.");
        if (typeof callHostRpc !== "function") throw new Error("Workspace RPC is not connected.");
        if (typeof safeArgs.content !== "string") {
          throw new Error("create_notebook requires a string content argument.");
        }
        const rawPath = safeArgs.path || "/home/user/notebook.livemd";
        if (isSensitiveLivebookPath(rawPath)) {
          throw new Error("Cannot create notebooks inside /home/user/.livebook.");
        }
        if (isLocalMountGuestPath(rawPath)) {
          throw new Error("Cannot create notebooks inside /mnt/local.");
        }
        let target = normalizeGuestPath(rawPath, "/home/user");
        if (!target.toLowerCase().endsWith(".livemd")) {
          target = `${target}.livemd`;
        }
        if (isSensitiveLivebookPath(target)) {
          throw new Error("Cannot create notebooks inside /home/user/.livebook.");
        }
        if (isLocalMountGuestPath(target)) {
          throw new Error("Cannot create notebooks inside /mnt/local.");
        }
        const bytes = utf8Enc.encode(safeArgs.content);
        await callHostRpc("writeFile", {
          path: target,
          bytes,
          denyLivebookData: true,
          allowLocalMount: false,
        });
        let opened = false;
        if (safeArgs.open !== false && typeof onOpenNotebook === "function") {
          await onOpenNotebook(target);
          opened = true;
        }
        onEvent({ type: "notebook_created", path: target, opened });
        result = { ok: true, path: target, bytes: bytes.byteLength, opened };
      } else if (name === "run_shell") {
        if (readOnlyMode || !allowShell) {
          throw new Error("Shell tool is disabled in AI Assistant settings.");
        }
        if (typeof callHostRpc !== "function") {
          throw new Error("Workspace RPC is not connected for shell execution.");
        }
        const cmd = typeof safeArgs.command === "string" ? safeArgs.command.trim() : "";
        if (!cmd) throw new Error("run_shell requires a non-empty command.");
        const cwd = validateShellCwd(safeArgs.cwd);
        if (confirmShell) {
          if (typeof confirmCommand !== "function") {
            throw new Error("Shell command confirmation is required before running commands.");
          }
          const approved = await confirmCommand(cmd, cwd);
          if (!approved) {
            throw new Error("Shell command was denied by the user.");
          }
        }
        result = await callHostRpc("exec", { command: cmd, cwd });
      } else if (name === "fetch_hexdocs_llms_txt") {
        result = await fetchHexDocsAllowed(
          { url: safeArgs.url, package: safeArgs.package, page: safeArgs.page },
          { fetchImpl, signal }
        );
      } else {
        throw new Error(`Unknown tool "${name}".`);
      }

      throwIfAborted(signal);
      const serialized = typeof result === "string" ? result : JSON.stringify(result, null, 2);
      onEvent({
        type: "tool_result",
        id,
        name,
        ok: true,
        result: serialized.slice(0, 8000),
      });
      return { ok: true, text: truncateForLlm(serialized) };
    } catch (err) {
      if (signal?.aborted || err?.name === "AbortError") throw err;
      const errMsg = redactSecrets(err?.message || String(err), apiKey);
      onEvent({
        type: "tool_result",
        id,
        name,
        ok: false,
        error: errMsg,
      });
      return { ok: false, text: `Error (${errMsg})` };
    }
  }

  let lastText = "";
  for (let step = 0; step < stepLimit; step++) {
    throwIfAborted(signal);
    const req = buildProviderRequest({
      provider,
      apiFormat,
      baseUrl,
      apiKey,
      model,
      systemPrompt: effectiveSystemPrompt,
      messages: conversation,
      tools: availableTools,
      reasoningEffort,
    });

    onEvent({
      type: "status",
      phase: "thinking",
      step: step + 1,
      model: req.model,
      provider: req.provider,
      apiFormat: req.apiFormat,
      text: `Thinking (${req.model}, step ${step + 1})`,
    });

    const data = await fetchProviderJson({
      request: req,
      apiKey,
      signal,
      timeoutMs,
      fetchImpl,
    });
    throwIfAborted(signal);

    const parsed = parseProviderResponse(req.apiFormat, data);
    if (parsed.text) {
      lastText = parsed.text;
      onEvent({ type: "assistant", text: parsed.text });
    }

    const assistantEntry = {
      role: "assistant",
      content: parsed.text,
      toolCalls: parsed.toolCalls,
    };
    if (req.apiFormat === "anthropic_messages") {
      assistantEntry.rawBlocks = parsed.rawOutput;
    } else if (req.apiFormat === "gemini") {
      assistantEntry.rawParts = parsed.rawOutput;
    }
    conversation.push(assistantEntry);

    if (!parsed.toolCalls.length) {
      return { text: parsed.text, messages: conversation };
    }

    for (const tc of parsed.toolCalls) {
      throwIfAborted(signal);
      const out = await executeTool(tc.name, tc.arguments);
      conversation.push({
        role: "tool",
        toolCallId: tc.id,
        name: tc.name,
        content: out.text,
        isError: !out.ok,
      });
    }
  }

  onEvent({ type: "assistant", text: MAX_STEP_LIMIT_MESSAGE });
  return { text: lastText || MAX_STEP_LIMIT_MESSAGE, messages: conversation, hitStepLimit: true };
}

// ============================================================================
// Optional AF_VSOCK :4099 Zero-Trust LLM Bridge
// ============================================================================

const BRIDGE_PROVIDER_ROUTES = Object.freeze([
  { provider: "openai", prefix: "/openai/", baseUrl: "https://api.openai.com", defaultFormat: "openai_responses" },
  { provider: "anthropic", prefix: "/anthropic/", baseUrl: "https://api.anthropic.com", defaultFormat: "anthropic_messages" },
  { provider: "gemini", prefix: "/gemini/", baseUrl: "https://generativelanguage.googleapis.com", defaultFormat: "gemini" },
  { provider: "openrouter", prefix: "/openrouter/", baseUrl: "https://openrouter.ai/api", defaultFormat: "openai_chat" },
  { provider: "custom", prefix: "/custom/", baseUrl: "", defaultFormat: "openai_chat" },
]);

function joinBridgeUpstreamPath(basePathnameNoTrail, restPath) {
  const baseSegs = basePathnameNoTrail
    ? basePathnameNoTrail.slice(1).split("/").filter(Boolean)
    : [];
  const hasTrailingSlash = restPath.length > 0 && restPath.endsWith("/");
  const restSegs = restPath ? restPath.split("/").filter(Boolean) : [];

  let overlap = 0;
  const maxOverlap = Math.min(baseSegs.length, restSegs.length);
  for (let k = maxOverlap; k >= 1; k--) {
    let match = true;
    for (let i = 0; i < k; i++) {
      if (baseSegs[baseSegs.length - k + i] !== restSegs[i]) {
        match = false;
        break;
      }
    }
    if (match) {
      overlap = k;
      break;
    }
  }

  const combined = [...baseSegs, ...restSegs.slice(overlap)];
  if (combined.length === 0) return "/";
  return "/" + combined.join("/") + (hasTrailingSlash && restSegs.length > overlap ? "/" : "");
}

function stripKeyQueryParam(rawQuery) {
  if (!rawQuery) return "";
  const params = new URLSearchParams(rawQuery);
  for (const k of Array.from(params.keys())) {
    if (BLOCKED_SECRET_QUERY_PARAMS.has(k.toLowerCase())) {
      params.delete(k);
    }
  }
  return params.toString();
}

function mergeQueryStrings(baseSearch, requestQuery) {
  if (!baseSearch) return requestQuery ? `?${requestQuery}` : "";
  const merged = new URLSearchParams(baseSearch.startsWith("?") ? baseSearch.slice(1) : baseSearch);
  if (requestQuery) {
    const reqParams = new URLSearchParams(requestQuery);
    for (const [k, v] of reqParams.entries()) {
      if (!merged.has(k)) merged.append(k, v);
    }
  }
  const s = merged.toString();
  return s ? `?${s}` : "";
}

function injectBridgeAuthHeaders(headers, apiFormat, apiKey) {
  if (apiFormat === "anthropic_messages") {
    if (apiKey) headers.set("x-api-key", apiKey);
    if (!headers.has("anthropic-version")) {
      headers.set("anthropic-version", "2023-06-01");
    }
    headers.set("anthropic-dangerous-direct-browser-access", "true");
  } else if (apiFormat === "gemini") {
    if (apiKey) headers.set("x-goog-api-key", apiKey);
  } else {
    if (apiKey) headers.set("authorization", `Bearer ${apiKey}`);
  }
}

function normalizeBodyBytes(body) {
  if (body === null || body === undefined) return null;
  if (body instanceof Uint8Array) return body;
  if (body instanceof ArrayBuffer) return new Uint8Array(body);
  if (ArrayBuffer.isView(body)) {
    return new Uint8Array(body.buffer, body.byteOffset, body.byteLength);
  }
  if (typeof body === "string") return utf8Enc.encode(body);
  return utf8Enc.encode(JSON.stringify(body));
}

function collectConnectionTokens(headerEntries) {
  const tokens = new Set();
  for (const [name, value] of headerEntries) {
    if (String(name || "").toLowerCase() !== "connection") continue;
    for (const part of String(value ?? "").split(",")) {
      const tok = part.trim().toLowerCase();
      if (tok) tokens.add(tok);
    }
  }
  return tokens;
}

function sanitizeResponseHeaders(resHeaders, apiKey) {
  const safe = {};
  if (!resHeaders) return safe;
  const entries =
    typeof resHeaders.entries === "function"
      ? Array.from(resHeaders.entries())
      : Object.entries(resHeaders);
  const connTokens = collectConnectionTokens(entries);
  for (const [name, value] of entries) {
    const lk = String(name || "").toLowerCase();
    if (!lk || STRIP_RESPONSE_HEADERS.has(lk) || connTokens.has(lk)) continue;
    safe[lk] = redactSecrets(String(value ?? "").replace(/[\r\n\0]+/g, " "), apiKey);
  }
  return safe;
}

function buildJsonBridgeResponse(status, payload) {
  return {
    status,
    headers: {
      "content-type": "application/json; charset=utf-8",
      "cache-control": "no-store",
    },
    body: JSON.stringify(payload),
  };
}

async function readBoundedResponseText(res, maxBytes) {
  const rawCl = res.headers?.get?.("content-length");
  if (rawCl && /^\d+$/.test(rawCl.trim())) {
    const cl = Number(rawCl.trim());
    if (Number.isSafeInteger(cl) && cl > maxBytes) {
      try { await res.body?.cancel?.(); } catch {}
      return { ok: false, overflow: true };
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
          if (total > maxBytes) {
            try { await reader.cancel(); } catch {}
            return { ok: false, overflow: true };
          }
          chunks.push(value instanceof Uint8Array ? value : new Uint8Array(value));
        }
      }
    } finally {
      try { reader.releaseLock(); } catch {}
    }
    const merged = new Uint8Array(total);
    let off = 0;
    for (const c of chunks) {
      merged.set(c, off);
      off += c.byteLength;
    }
    return { ok: true, text: utf8Dec.decode(merged) };
  }
  const text = await res.text();
  if (utf8Enc.encode(text).byteLength > maxBytes) {
    return { ok: false, overflow: true };
  }
  return { ok: true, text };
}

/**
 * Pure, testable HTTP request handler for the optional AF_VSOCK :4099 AI Bridge.
 *
 * Security controls
 *   - Blocks all requests with 403 when disabled in host settings.
 *   - Enforces HTTP method allowlist (GET, POST, HEAD) and max body byte size.
 *   - Rejects path traversal and unallowlisted routes.
 *   - Strips guest auth headers, injects host API key only on the main thread,
 *     and strips/redacts host secrets from responses and error messages.
 */
export function createLlmBridgeHandler({
  getConfig,
  isBlocked = null,
  fetchImpl = globalThis.fetch.bind(globalThis),
  maxBodyBytes = DEFAULT_BRIDGE_MAX_BODY_BYTES,
  allowedMethods = DEFAULT_BRIDGE_ALLOWED_METHODS,
  selfOrigin = undefined,
} = {}) {
  const methodAllowSet = new Set(
    (Array.isArray(allowedMethods) ? allowedMethods : DEFAULT_BRIDGE_ALLOWED_METHODS).map((m) =>
      String(m || "").toUpperCase()
    )
  );

  async function resolveConfig(providerHint = null) {
    if (typeof getConfig !== "function") return null;
    try {
      const cfg = await getConfig(providerHint);
      return cfg && typeof cfg === "object" ? cfg : null;
    } catch {
      return null;
    }
  }

  return async function handleBridgeRequest({
    method = "POST",
    path: rawTarget = "/v1/responses",
    headers = {},
    body = null,
    signal = null,
  } = {}) {
    if (typeof isBlocked === "function") {
      const blockedReason = isBlocked();
      if (blockedReason) {
        return buildJsonBridgeResponse(403, {
          error:
            typeof blockedReason === "string" && blockedReason
              ? blockedReason
              : "AI Bridge is blocked in the current session.",
        });
      }
    }

    const upperMethod = String(method || "").toUpperCase();
    const rootCfg = await resolveConfig(null);
    const enabled = Boolean(rootCfg && (rootCfg.bridgeEnabled === true || rootCfg.enabled === true));
    if (!enabled) {
      return buildJsonBridgeResponse(403, {
        error:
          typeof rootCfg?.blockedReason === "string" && rootCfg.blockedReason
            ? rootCfg.blockedReason
            : "AI Bridge is disabled. Enable it in AI Assistant settings.",
      });
    }

    if (!methodAllowSet.has(upperMethod)) {
      return buildJsonBridgeResponse(405, {
        error: `HTTP method ${upperMethod || "UNKNOWN"} is not allowed on AI Bridge.`,
      });
    }

    const target = String(rawTarget || "");
    if (!target.startsWith("/")) {
      return buildJsonBridgeResponse(403, { error: "Origin-form request path is required." });
    }

    const qIdx = target.indexOf("?");
    const rawPath = qIdx === -1 ? target : target.slice(0, qIdx);
    const rawQuery = qIdx === -1 ? "" : target.slice(qIdx + 1);

    if (hasPathTraversal(rawPath)) {
      return buildJsonBridgeResponse(403, { error: "Path traversal is forbidden." });
    }

    const bodyBytes = normalizeBodyBytes(body);
    if (bodyBytes && bodyBytes.byteLength > maxBodyBytes) {
      return buildJsonBridgeResponse(413, {
        error: `Request payload exceeds the ${maxBodyBytes} byte limit.`,
      });
    }

    if (rawPath === "/health" || rawPath === "/ping") {
      return buildJsonBridgeResponse(200, {
        ok: true,
        enabled: true,
        activeProvider: rootCfg.provider || "openai",
        providers: Object.keys(DEFAULT_PROVIDERS),
      });
    }

    // Match either /v1/... (active provider shortcut) or /<provider>/...
    let targetProvider = null;
    let restPath = "";
    let routeMeta = null;

    if (rawPath === "/v1" || rawPath.startsWith("/v1/")) {
      targetProvider = String(rootCfg.provider || "openai").trim().toLowerCase();
      routeMeta =
        BRIDGE_PROVIDER_ROUTES.find((r) => r.provider === targetProvider) ||
        BRIDGE_PROVIDER_ROUTES[0];
      restPath = rawPath.slice(1);
    } else {
      routeMeta = BRIDGE_PROVIDER_ROUTES.find((r) => rawPath.startsWith(r.prefix)) || null;
      if (!routeMeta) {
        return buildJsonBridgeResponse(403, { error: "Route is not allowlisted on AI Bridge." });
      }
      targetProvider = routeMeta.provider;
      restPath = rawPath.slice(routeMeta.prefix.length).replace(/^\/+/, "");
    }

    const providerCfg = (await resolveConfig(targetProvider)) || rootCfg;
    const providerEnabled =
      providerCfg.bridgeEnabled !== false && providerCfg.enabled !== false && enabled;
    if (!providerEnabled) {
      return buildJsonBridgeResponse(403, {
        error:
          typeof providerCfg?.blockedReason === "string" && providerCfg.blockedReason
            ? providerCfg.blockedReason
            : "AI Bridge is disabled. Enable it in AI Assistant settings.",
      });
    }

    const preset = DEFAULT_PROVIDERS[targetProvider] || DEFAULT_PROVIDERS.custom;
    // Pin built-in providers to their official upstream endpoint
    const rawBaseUrl =
      targetProvider === "custom"
        ? (typeof providerCfg.baseUrl === "string" && providerCfg.baseUrl.trim()) || ""
        : preset.baseUrl || routeMeta.baseUrl;
    if (!rawBaseUrl) {
      return buildJsonBridgeResponse(403, {
        error: "No upstream endpoint URL is configured for this provider.",
      });
    }

    const urlCheck = validateEndpointUrl(rawBaseUrl, { selfOrigin });
    if (!urlCheck.ok) {
      return buildJsonBridgeResponse(403, { error: urlCheck.error });
    }

    const apiKey = typeof providerCfg.apiKey === "string" ? providerCfg.apiKey.trim() : "";
    if (!apiKey && !urlCheck.isLoopback) {
      return buildJsonBridgeResponse(401, {
        error: "Missing host API key for the requested AI provider.",
      });
    }
    if (apiKey && /[\u0000-\u001f\u007f]/.test(apiKey)) {
      return buildJsonBridgeResponse(401, { error: "Invalid API key characters." });
    }

    const effectiveApiFormat =
      typeof providerCfg.apiFormat === "string" && Object.hasOwn(API_FORMATS, providerCfg.apiFormat)
        ? providerCfg.apiFormat
        : preset.apiFormat || routeMeta.defaultFormat;

    const cleanQuery = effectiveApiFormat === "gemini" ? stripKeyQueryParam(rawQuery) : rawQuery;
    const joinedPath = joinBridgeUpstreamPath(urlCheck.pathname, restPath);
    const mergedSearch = mergeQueryStrings(urlCheck.search, cleanQuery);

    let upstreamUrl;
    try {
      upstreamUrl = new URL(`${joinedPath}${mergedSearch}`, urlCheck.origin);
    } catch {
      return buildJsonBridgeResponse(403, { error: "Invalid upstream URL." });
    }

    const targetBasePath = urlCheck.pathname;
    const targetProtocol = urlCheck.parsed.protocol;
    const requiredBasePrefix = targetBasePath === "" ? "/" : `${targetBasePath}/`;
    const pathContained =
      targetBasePath === ""
        ? upstreamUrl.pathname.startsWith("/")
        : upstreamUrl.pathname === targetBasePath ||
          upstreamUrl.pathname.startsWith(requiredBasePrefix);
    const protocolAllowed =
      upstreamUrl.protocol === targetProtocol &&
      (upstreamUrl.protocol === "https:" || (upstreamUrl.protocol === "http:" && urlCheck.isLoopback));

    if (!protocolAllowed || upstreamUrl.origin !== urlCheck.origin || !pathContained) {
      return buildJsonBridgeResponse(403, { error: "Upstream origin escape rejected." });
    }

    const outHeaders = new Headers();
    const inHeaderEntries =
      headers instanceof Headers
        ? Array.from(headers.entries())
        : Array.isArray(headers)
          ? headers
          : Object.entries(headers || {});
    const connTokens = collectConnectionTokens(inHeaderEntries);

    for (const [k, v] of inHeaderEntries) {
      const lk = String(k || "").toLowerCase();
      if (!lk || STRIP_REQUEST_HEADERS.has(lk) || connTokens.has(lk)) continue;
      try {
        outHeaders.append(k, String(v));
      } catch {
        // Ignore disallowed Fetch header
      }
    }

    injectBridgeAuthHeaders(outHeaders, effectiveApiFormat, apiKey);

    const fetchInit = {
      method: upperMethod,
      headers: outHeaders,
      credentials: "omit",
      redirect: "error",
      signal: signal || undefined,
    };
    if (upperMethod !== "GET" && upperMethod !== "HEAD" && bodyBytes !== null) {
      fetchInit.body = bodyBytes;
    }

    let upstreamRes;
    try {
      upstreamRes = await fetchImpl(upstreamUrl.href, fetchInit);
    } catch (err) {
      const safeMsg = redactSecrets(err?.message || "Upstream network failure", apiKey);
      return buildJsonBridgeResponse(502, { error: `Upstream request failed (${safeMsg}).` });
    }

    const safeHeaders = sanitizeResponseHeaders(upstreamRes.headers, apiKey);
    const noBody =
      upperMethod === "HEAD" ||
      upstreamRes.status === 204 ||
      upstreamRes.status === 205 ||
      upstreamRes.status === 304;

    if (noBody) {
      try { await upstreamRes.body?.cancel(); } catch {}
      return {
        status: upstreamRes.status,
        headers: safeHeaders,
        body: "",
      };
    }

    let readOut;
    try {
      readOut = await readBoundedResponseText(upstreamRes, maxBodyBytes);
    } catch (err) {
      const safeMsg = redactSecrets(err?.message || "Upstream response read failure", apiKey);
      return buildJsonBridgeResponse(502, { error: `Upstream response failed (${safeMsg}).` });
    }
    if (!readOut.ok) {
      return buildJsonBridgeResponse(502, {
        error: `Upstream response exceeded the ${maxBodyBytes} byte limit.`,
      });
    }
    const sanitizedBody = redactSecrets(readOut.text, apiKey);

    return {
      status: upstreamRes.status,
      headers: safeHeaders,
      body: sanitizedBody,
    };
  };
}

// ---------- Minimal HTTP/1.1 AF_VSOCK :4099 Server ----------

const CRLF = new Uint8Array([13, 10]);
const CRLF2 = new Uint8Array([13, 10, 13, 10]);
const MAX_VSOCK_HEADER_BYTES = 64 * 1024;
const HTTP_HEADER_NAME_RE = /^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$/;

const STATUS_TEXT = {
  200: "OK",
  201: "Created",
  204: "No Content",
  400: "Bad Request",
  401: "Unauthorized",
  403: "Forbidden",
  404: "Not Found",
  405: "Method Not Allowed",
  413: "Payload Too Large",
  429: "Too Many Requests",
  431: "Request Header Fields Too Large",
  500: "Internal Server Error",
  502: "Bad Gateway",
  503: "Service Unavailable",
};

function latin1Enc(str) {
  const out = new Uint8Array(str.length);
  for (let i = 0; i < str.length; i++) {
    out[i] = str.charCodeAt(i) & 0xff;
  }
  return out;
}

function latin1Dec(bytes) {
  let out = "";
  for (let i = 0; i < bytes.length; i += 8192) {
    out += String.fromCharCode(...bytes.subarray(i, i + 8192));
  }
  return out;
}

function indexOfBytes(haystack, needle, start = 0) {
  const limit = haystack.length - needle.length;
  outer: for (let i = Math.max(0, start); i <= limit; i++) {
    for (let j = 0; j < needle.length; j++) {
      if (haystack[i + j] !== needle[j]) continue outer;
    }
    return i;
  }
  return -1;
}

function concatBytes(a, b) {
  if (!a.length) return b;
  if (!b.length) return a;
  const out = new Uint8Array(a.length + b.length);
  out.set(a, 0);
  out.set(b, a.length);
  return out;
}

class VsockStreamBuffer {
  constructor(reader) {
    this.reader = reader;
    this.buf = new Uint8Array(0);
    this.eof = false;
  }

  async readUntil(marker, maxBytes, { eofErrorOnPartial = false } = {}) {
    while (true) {
      const idx = indexOfBytes(this.buf, marker);
      if (idx !== -1) {
        if (idx > maxBytes) throw Object.assign(new Error("Header too large"), { code: "HEADER_TOO_LARGE" });
        const chunk = this.buf.slice(0, idx);
        this.buf = this.buf.slice(idx + marker.length);
        return chunk;
      }
      if (this.buf.length > maxBytes) {
        throw Object.assign(new Error("Header too large"), { code: "HEADER_TOO_LARGE" });
      }
      if (this.eof) {
        if (eofErrorOnPartial && this.buf.length > 0) {
          throw Object.assign(new Error("Unexpected EOF"), { code: "UNEXPECTED_EOF" });
        }
        return null;
      }
      const { value, done } = await this.reader.read();
      if (done) {
        this.eof = true;
        if (eofErrorOnPartial && this.buf.length > 0) {
          throw Object.assign(new Error("Unexpected EOF"), { code: "UNEXPECTED_EOF" });
        }
        return null;
      }
      if (value && value.byteLength > 0) {
        this.buf = concatBytes(this.buf, value);
      }
    }
  }

  async readExact(n) {
    if (n <= 0) return new Uint8Array(0);
    while (this.buf.length < n) {
      if (this.eof) throw Object.assign(new Error("Unexpected EOF"), { code: "UNEXPECTED_EOF" });
      const { value, done } = await this.reader.read();
      if (done) {
        this.eof = true;
        throw Object.assign(new Error("Unexpected EOF"), { code: "UNEXPECTED_EOF" });
      }
      if (value && value.byteLength > 0) {
        this.buf = concatBytes(this.buf, value);
      }
    }
    const out = this.buf.slice(0, n);
    this.buf = this.buf.slice(n);
    return out;
  }
}

export function parseHttpHead(rawHead) {
  const bytes = rawHead instanceof Uint8Array ? rawHead : latin1Enc(String(rawHead || ""));
  const text = latin1Dec(bytes);
  const withoutCrlf = text.replace(/\r\n/g, "");
  if (withoutCrlf.includes("\r") || withoutCrlf.includes("\n")) {
    return { error: "Bare CR or LF in HTTP request head." };
  }
  const lines = text.split("\r\n");
  if (!lines.length || !lines[0]) return { error: "Empty request line." };
  const reqLine = /^([A-Z]+) ([^\s\r\n]+) HTTP\/1\.([01])$/.exec(lines[0]);
  if (!reqLine) return { error: "Malformed HTTP request line." };

  const method = reqLine[1];
  const rawTarget = reqLine[2];
  const httpMinor = Number(reqLine[3]);
  const headers = [];
  const headerMap = new Map();
  let contentLength = null;
  let expectsContinue = false;

  for (let i = 1; i < lines.length; i++) {
    const line = lines[i];
    if (!line) return { error: "Empty line inside HTTP headers." };
    const colon = line.indexOf(":");
    if (colon <= 0) return { error: "Malformed HTTP header." };
    const name = line.slice(0, colon);
    if (!HTTP_HEADER_NAME_RE.test(name)) return { error: "Invalid HTTP header name." };
    const val = line.slice(colon + 1).trim();
    const lk = name.toLowerCase();
    headers.push([name, val]);
    const list = headerMap.get(lk);
    if (list) list.push(val);
    else headerMap.set(lk, [val]);
    if (lk === "expect" && val.toLowerCase().includes("100-continue")) {
      expectsContinue = true;
    }
  }

  if (httpMinor >= 1) {
    const hostValues = headerMap.get("host") || [];
    if (hostValues.length !== 1) {
      return { error: "HTTP/1.1 requires exactly one Host header." };
    }
    const hostVal = hostValues[0];
    if (!hostVal || /[\u0000-\u0020\u007f/?#@\\]/.test(hostVal)) {
      return { error: "Invalid Host header." };
    }
  }

  const connTokens = new Set();
  for (const v of headerMap.get("connection") || []) {
    for (const tok of v.split(",")) {
      const t = tok.trim().toLowerCase();
      if (t) connTokens.add(t);
    }
  }
  const keepAlive = httpMinor >= 1 ? !connTokens.has("close") : connTokens.has("keep-alive");

  const teValues = headerMap.get("transfer-encoding") || [];
  const clValues = headerMap.get("content-length") || [];
  if (teValues.length > 0 && clValues.length > 0) {
    return { error: "Conflicting Transfer-Encoding and Content-Length headers." };
  }

  let isChunked = false;
  if (teValues.length > 0) {
    const teTokens = [];
    for (const v of teValues) {
      for (const tok of v.split(",")) {
        const t = tok.trim().toLowerCase();
        if (t) teTokens.push(t);
      }
    }
    if (teTokens.length !== 1 || teTokens[0] !== "chunked") {
      return { error: "Unsupported Transfer-Encoding (only chunked is allowed)." };
    }
    isChunked = true;
  }

  if (!isChunked && clValues.length > 0) {
    for (const rawCl of clValues) {
      const trimmed = rawCl.trim();
      if (!/^\d+$/.test(trimmed)) return { error: "Invalid Content-Length." };
      const parsed = Number(trimmed);
      if (!Number.isSafeInteger(parsed)) return { error: "Content-Length overflow." };
      if (contentLength !== null && contentLength !== parsed) {
        return { error: "Conflicting Content-Length headers." };
      }
      contentLength = parsed;
    }
  }

  return {
    method,
    rawTarget,
    headers,
    connTokens,
    contentLength,
    isChunked,
    keepAlive,
    expectsContinue,
  };
}

export async function readVsockChunkedBody(sb, maxBodyBytes = DEFAULT_BRIDGE_MAX_BODY_BYTES) {
  let chunks = new Uint8Array(0);
  while (true) {
    const lineBytes = await sb.readUntil(CRLF, 4096);
    if (lineBytes === null) {
      throw Object.assign(new Error("Unexpected EOF"), { code: "UNEXPECTED_EOF" });
    }
    const sizeHex = latin1Dec(lineBytes).split(";")[0].trim();
    if (!/^[0-9a-fA-F]+$/.test(sizeHex)) {
      throw Object.assign(new Error("Malformed chunk size"), { code: "BAD_REQUEST" });
    }
    const size = parseInt(sizeHex, 16);
    if (!Number.isSafeInteger(size) || size < 0) {
      throw Object.assign(new Error("Invalid chunk size"), { code: "BAD_REQUEST" });
    }
    if (size === 0) {
      let trailerLines = 0;
      let trailerBytes = 0;
      while (true) {
        const trailer = await sb.readUntil(CRLF, 4096);
        if (trailer === null) {
          throw Object.assign(new Error("Unexpected EOF in chunked trailers"), {
            code: "UNEXPECTED_EOF",
          });
        }
        if (trailer.length === 0) break;
        trailerLines += 1;
        trailerBytes += trailer.byteLength + 2;
        if (trailerLines > MAX_TRAILER_LINES || trailerBytes > MAX_TRAILER_BYTES) {
          throw Object.assign(new Error("Chunked trailer headers exceed limit"), {
            code: "BAD_REQUEST",
          });
        }
      }
      break;
    }
    if (chunks.byteLength + size > maxBodyBytes) {
      throw Object.assign(new Error("Request payload too large"), { code: "PAYLOAD_TOO_LARGE" });
    }
    const part = await sb.readExact(size);
    const term = await sb.readExact(2);
    if (term[0] !== 13 || term[1] !== 10) {
      throw Object.assign(new Error("Malformed chunk terminator"), { code: "BAD_REQUEST" });
    }
    chunks = concatBytes(chunks, part);
  }
  return chunks;
}

/**
 * Start the optional host-side AF_VSOCK :4099 LLM Bridge on a running unkernel VM.
 * Elixir or Pythonx cells can send requests to http://127.0.0.1:4099/v1/... when
 * the user explicitly enables the bridge in AI settings.
 */
export function startLlmVsockBridge(
  vm,
  getConfig,
  {
    port = LLM_BRIDGE_PORT,
    maxBodyBytes = DEFAULT_BRIDGE_MAX_BODY_BYTES,
    isBlocked = null,
    fetchImpl,
    selfOrigin,
  } = {}
) {
  if (!vm?.vsock?.listen) {
    throw new Error("vm.vsock.listen is not available.");
  }

  const handleRequest = createLlmBridgeHandler({
    getConfig,
    isBlocked,
    maxBodyBytes,
    selfOrigin:
      selfOrigin !== undefined
        ? selfOrigin
        : typeof location !== "undefined"
          ? location.origin
          : undefined,
    ...(fetchImpl ? { fetchImpl } : {}),
  });

  const activeConns = new Set();
  const activeControllers = new Set();
  let closed = false;

  async function writeResponse(writer, resp, keepAlive, headOnly) {
    const status = resp.status || 200;
    const reason = STATUS_TEXT[status] || "OK";
    const bodyBytes = headOnly ? new Uint8Array(0) : utf8Enc.encode(String(resp.body ?? ""));
    let head = `HTTP/1.1 ${status} ${reason}\r\n`;
    for (const [k, v] of Object.entries(resp.headers || {})) {
      head += `${k}: ${String(v).replace(/[\r\n\0]+/g, " ")}\r\n`;
    }
    head += `Content-Length: ${bodyBytes.byteLength}\r\n`;
    head += `Connection: ${keepAlive ? "keep-alive" : "close"}\r\n\r\n`;
    const headBytes = latin1Enc(head);
    await writer.write(bodyBytes.byteLength ? concatBytes(headBytes, bodyBytes) : headBytes);
  }

  async function handleConn(conn) {
    activeConns.add(conn);
    const reader = conn.readable.getReader();
    const writer = conn.writable.getWriter();
    const sb = new VsockStreamBuffer(reader);
    let currentAc = null;
    let connClosed = false;

    conn.closed
      ?.then(() => {
        connClosed = true;
        if (currentAc) currentAc.abort();
      })
      .catch(() => {});

    try {
      while (!closed && !connClosed) {
        let rawHead;
        try {
          rawHead = await sb.readUntil(CRLF2, MAX_VSOCK_HEADER_BYTES, { eofErrorOnPartial: true });
        } catch (err) {
          if (err?.code === "HEADER_TOO_LARGE") {
            await writeResponse(
              writer,
              buildJsonBridgeResponse(431, { error: "Request headers too large." }),
              false,
              false
            ).catch(() => {});
          }
          break;
        }
        if (rawHead === null) break;

        const parsed = parseHttpHead(rawHead);
        if (parsed.error) {
          await writeResponse(
            writer,
            buildJsonBridgeResponse(400, { error: parsed.error }),
            false,
            false
          ).catch(() => {});
          break;
        }

        if (parsed.contentLength !== null && parsed.contentLength > maxBodyBytes) {
          await writeResponse(
            writer,
            buildJsonBridgeResponse(413, { error: "Request payload too large." }),
            false,
            parsed.method === "HEAD"
          ).catch(() => {});
          break;
        }

        if (parsed.expectsContinue) {
          await writer.write(latin1Enc("HTTP/1.1 100 Continue\r\n\r\n"));
        }

        let reqBody = null;
        if (parsed.isChunked) {
          try {
            reqBody = await readVsockChunkedBody(sb, maxBodyBytes);
          } catch (err) {
            const st = err?.code === "PAYLOAD_TOO_LARGE" ? 413 : 400;
            await writeResponse(
              writer,
              buildJsonBridgeResponse(st, { error: err?.message || "Invalid chunked body." }),
              false,
              parsed.method === "HEAD"
            ).catch(() => {});
            break;
          }
        } else if (parsed.contentLength !== null && parsed.contentLength > 0) {
          reqBody = await sb.readExact(parsed.contentLength);
        }

        const ac = new AbortController();
        currentAc = ac;
        activeControllers.add(ac);
        let resp;
        try {
          resp = await handleRequest({
            method: parsed.method,
            path: parsed.rawTarget,
            headers: parsed.headers,
            body: reqBody,
            signal: ac.signal,
          });
        } finally {
          activeControllers.delete(ac);
          currentAc = null;
        }

        if (closed || connClosed) break;
        await writeResponse(writer, resp, parsed.keepAlive, parsed.method === "HEAD");
        if (!parsed.keepAlive) break;
      }
    } catch {
      // Connection closed or reset
    } finally {
      if (currentAc) {
        currentAc.abort();
        activeControllers.delete(currentAc);
      }
      try { reader.releaseLock(); } catch {}
      try { writer.releaseLock(); } catch {}
      try { conn.close(); } catch {}
      activeConns.delete(conn);
    }
  }

  const listener = vm.vsock.listen(port, (conn) => {
    if (closed) {
      try { conn.reset(); } catch {}
      return;
    }
    handleConn(conn).catch(() => {});
  });

  return {
    port,
    listener,
    close() {
      if (closed) return;
      closed = true;
      try { listener.close(); } catch {}
      for (const ac of activeControllers) {
        try { ac.abort(); } catch {}
      }
      activeControllers.clear();
      for (const conn of activeConns) {
        try { conn.close(); } catch {}
      }
      activeConns.clear();
    },
  };
}

// ============================================================================
// Non-Secret Host Settings Persistence (API Keys are Strictly RAM-Only)
// ============================================================================

function getBrowserStorage(kind) {
  const host = typeof window !== "undefined" ? window : globalThis;
  if (!host) return null;
  try {
    const store = kind === "local" ? host.localStorage : host.sessionStorage;
    if (!store || typeof store.getItem !== "function" || typeof store.removeItem !== "function") {
      return null;
    }
    return store;
  } catch {
    return null;
  }
}

function safeStorageGet(storage, key) {
  try {
    return storage ? storage.getItem(key) : null;
  } catch {
    return null;
  }
}

function safeStorageSet(storage, key, val) {
  try {
    if (storage) storage.setItem(key, val);
  } catch {
    // Ignore private-mode storage quota failures
  }
}

function safeStorageRemove(storage, key) {
  try {
    if (storage) storage.removeItem(key);
  } catch {
    // Ignore storage removal errors
  }
}

function purgeLegacyStoredKeys() {
  safeStorageRemove(getBrowserStorage("session"), KEYS_STORAGE_KEY);
  safeStorageRemove(getBrowserStorage("local"), KEYS_STORAGE_KEY);
}

function loadPersistedSettings(allowStorage = true) {
  const defaults = {
    provider: "openai",
    apiFormat: DEFAULT_PROVIDERS.openai.apiFormat,
    baseUrl: DEFAULT_PROVIDERS.openai.baseUrl,
    model: DEFAULT_PROVIDERS.openai.defaultModel,
    reasoningEffort: "default",
    storageMode: "memory",
    readOnlyMode: false,
    allowShell: false,
    confirmShell: true,
    bridgeEnabled: false,
  };
  if (!allowStorage) return defaults;
  const ls = getBrowserStorage("local");
  if (!ls) return defaults;
  const raw = safeStorageGet(ls, SETTINGS_STORAGE_KEY);
  if (!raw) return defaults;
  try {
    const parsed = JSON.parse(raw);
    if (!parsed || typeof parsed !== "object") return defaults;
    const provider = Object.hasOwn(DEFAULT_PROVIDERS, parsed.provider) ? parsed.provider : "openai";
    const preset = DEFAULT_PROVIDERS[provider];
    const apiFormat = Object.hasOwn(API_FORMATS, parsed.apiFormat) ? parsed.apiFormat : preset.apiFormat;
    let baseUrl = preset.baseUrl;
    if (provider === "custom" && typeof parsed.baseUrl === "string" && parsed.baseUrl.trim()) {
      const check = validateEndpointUrl(parsed.baseUrl.trim());
      baseUrl = check.ok ? check.url : "";
    }
    const model =
      typeof parsed.model === "string" && parsed.model.trim()
        ? parsed.model.trim().slice(0, 128)
        : preset.defaultModel;
    return {
      provider,
      apiFormat,
      baseUrl,
      model,
      reasoningEffort: typeof parsed.reasoningEffort === "string" ? parsed.reasoningEffort : "default",
      storageMode: "memory",
      readOnlyMode: Boolean(parsed.readOnlyMode),
      allowShell: Boolean(parsed.allowShell),
      confirmShell: parsed.confirmShell !== false,
      bridgeEnabled: Boolean(parsed.bridgeEnabled),
    };
  } catch {
    return defaults;
  }
}

function savePersistedSettings(cfg, allowStorage = true) {
  if (!allowStorage) return;
  const ls = getBrowserStorage("local");
  if (!ls) return;
  let safeBaseUrl = DEFAULT_PROVIDERS[cfg.provider]?.baseUrl || "";
  if (cfg.provider === "custom") {
    const trimmed = typeof cfg.baseUrl === "string" ? cfg.baseUrl.trim() : "";
    if (trimmed) {
      const check = validateEndpointUrl(trimmed);
      safeBaseUrl = check.ok ? check.url : "";
    } else {
      safeBaseUrl = "";
    }
  }
  const safe = {
    provider: cfg.provider,
    apiFormat: cfg.apiFormat,
    baseUrl: safeBaseUrl,
    model: cfg.model,
    reasoningEffort: cfg.reasoningEffort || "default",
    readOnlyMode: Boolean(cfg.readOnlyMode),
    allowShell: Boolean(cfg.allowShell),
    confirmShell: cfg.confirmShell !== false,
    bridgeEnabled: Boolean(cfg.bridgeEnabled),
  };
  safeStorageSet(ls, SETTINGS_STORAGE_KEY, JSON.stringify(safe));
}

// ============================================================================
// UI Factory (`createAiAssistant`)
// ============================================================================

function injectAssistantStyles() {
  if (typeof document === "undefined") return;
  if (document.getElementById("livemd-ai-styles")) return;
  const style = document.createElement("style");
  style.id = "livemd-ai-styles";
  style.textContent = `
    .lm-ai-root {
      display: flex;
      flex-direction: column;
      height: 100%;
      min-height: 0;
      font-family: var(--font-sans, -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif);
      color: var(--text, #0f172a);
      background: var(--surface, #ffffff);
      font-size: 13px;
    }
    .lm-ai-settings {
      padding: 10px 12px;
      border-bottom: 1px solid var(--border, rgba(15, 23, 42, 0.12));
      display: flex;
      flex-direction: column;
      gap: 8px;
      background: var(--surface-subtle, #f8fafc);
    }
    .lm-ai-row {
      display: flex;
      gap: 6px;
      align-items: center;
      flex-wrap: wrap;
    }
    .lm-ai-field {
      flex: 1 1 120px;
      min-width: 0;
      display: flex;
      flex-direction: column;
      gap: 3px;
    }
    .lm-ai-label {
      font-size: 11px;
      font-weight: 600;
      color: var(--muted, #64748b);
    }
    .lm-ai-input, .lm-ai-select, .lm-ai-textarea {
      width: 100%;
      border: 1px solid var(--border, rgba(15, 23, 42, 0.16));
      border-radius: 6px;
      background: var(--surface, #ffffff);
      color: var(--text, #0f172a);
      padding: 5px 8px;
      font-size: 12px;
      font-family: inherit;
    }
    .lm-ai-textarea {
      resize: vertical;
      min-height: 62px;
      max-height: 160px;
    }
    .lm-ai-checks {
      display: flex;
      flex-direction: column;
      gap: 4px;
      font-size: 11.5px;
      color: var(--text-soft, #334155);
    }
    .lm-ai-check {
      display: inline-flex;
      align-items: center;
      gap: 6px;
      cursor: pointer;
    }
    .lm-ai-hint {
      font-size: 11px;
      color: var(--muted, #64748b);
      line-height: 1.4;
    }
    .lm-ai-chat {
      flex: 1 1 auto;
      min-height: 0;
      overflow-y: auto;
      padding: 12px;
      display: flex;
      flex-direction: column;
      gap: 10px;
    }
    .lm-ai-msg {
      padding: 8px 10px;
      border-radius: 8px;
      border: 1px solid var(--border, rgba(15, 23, 42, 0.12));
      white-space: pre-wrap;
      word-break: break-word;
      line-height: 1.5;
    }
    .lm-ai-msg.user {
      background: var(--accent-soft, rgba(79, 70, 229, 0.1));
      border-color: var(--accent-border, rgba(79, 70, 229, 0.35));
      align-self: flex-end;
      max-width: 92%;
    }
    .lm-ai-msg.assistant {
      background: var(--surface-subtle, #f1f5f9);
      align-self: stretch;
    }
    .lm-ai-msg.tool {
      font-family: var(--font-mono, ui-monospace, monospace);
      font-size: 11px;
      background: var(--code-bg, #f1f5f9);
      color: var(--text-soft, #334155);
    }
    .lm-ai-msg.error {
      border-color: var(--red, #dc2626);
      color: var(--red, #dc2626);
    }
    .lm-ai-confirm {
      padding: 8px 10px;
      border-radius: 8px;
      border: 1px solid var(--amber, #d97706);
      background: rgba(217, 119, 6, 0.08);
      display: flex;
      flex-direction: column;
      gap: 6px;
    }
    .lm-ai-compose {
      padding: 10px 12px;
      border-top: 1px solid var(--border, rgba(15, 23, 42, 0.12));
      display: flex;
      flex-direction: column;
      gap: 8px;
    }
    .lm-ai-actions {
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 6px;
    }
    .lm-ai-btn {
      height: 28px;
      padding: 0 10px;
      border-radius: 6px;
      border: 1px solid var(--border, rgba(15, 23, 42, 0.16));
      background: var(--surface, #ffffff);
      color: var(--text, #0f172a);
      font-size: 12px;
      font-weight: 500;
      cursor: pointer;
    }
    .lm-ai-btn.primary {
      background: var(--accent, #4f46e5);
      border-color: var(--accent, #4f46e5);
      color: #ffffff;
    }
    .lm-ai-btn.danger {
      color: var(--red, #dc2626);
      border-color: rgba(220, 38, 38, 0.35);
    }
    .lm-ai-btn:disabled {
      opacity: 0.5;
      cursor: not-allowed;
    }
  `;
  document.head.appendChild(style);
}

/**
 * Create and mount the BYOK AI Notebook Assistant controller and UI.
 */
export function createAiAssistant({
  containerEl = null,
  callHostRpc = null,
  onOpenNotebook = null,
  getTheme = null,
  getVm = null,
  showToast = null,
  trustStore = null,
  isSharingActive = null,
} = {}) {
  // Actively remove any legacy persisted API keys from web storage
  purgeLegacyStoredKeys();

  const canPersistSettings = () => !trustStore || !trustStore.isSandboxOrigin;
  const canUseKeys = () => !trustStore || Boolean(trustStore.canUseApiKeys());
  const sharingActive = () => typeof isSharingActive === "function" && Boolean(isSharingActive());

  const config = loadPersistedSettings(canPersistSettings());
  // Strictly RAM-only API keys stored in a private closure Map
  const apiKeys = new Map();
  let history = [];
  let activeAbortController = null;
  let activeBridge = null;
  let activeBridgeVm = null;
  let destroyed = false;
  let unsubTrust = null;

  const notify = (msg) => {
    if (typeof showToast === "function") showToast(msg);
  };

  function getBridgeBlockedReason() {
    if (!canUseKeys()) {
      return (
        trustStore?.getApiKeysLockedErrorMessage?.() ||
        "AI Bridge is locked in isolated sandbox mode."
      );
    }
    if (sharingActive()) {
      return "AI Bridge is automatically disabled while P2P live sharing is active.";
    }
    return "";
  }

  function getBridgeProviderConfig(providerId = null) {
    const pid =
      typeof providerId === "string" && Object.hasOwn(DEFAULT_PROVIDERS, providerId)
        ? providerId
        : config.provider;
    const preset = DEFAULT_PROVIDERS[pid] || DEFAULT_PROVIDERS.openai;
    const blockedReason = getBridgeBlockedReason();
    if (blockedReason) {
      return {
        bridgeEnabled: false,
        blockedReason,
        provider: pid,
        apiFormat: pid === config.provider ? config.apiFormat : preset.apiFormat,
        baseUrl: "",
        apiKey: "",
      };
    }
    return {
      bridgeEnabled: Boolean(config.bridgeEnabled),
      provider: pid,
      apiFormat: pid === config.provider ? config.apiFormat : preset.apiFormat,
      baseUrl: pid === "custom" ? config.baseUrl : preset.baseUrl,
      apiKey: apiKeys.get(pid) || "",
    };
  }

  function closeActiveBridge() {
    if (activeBridge) {
      activeBridge.close();
      activeBridge = null;
      activeBridgeVm = null;
    }
  }

  function syncVmBridge() {
    if (destroyed) return null;
    const vm = typeof getVm === "function" ? getVm() : null;
    const blockedReason = getBridgeBlockedReason();
    if (blockedReason || !config.bridgeEnabled || !vm?.vsock?.listen) {
      closeActiveBridge();
      syncSecurityUi();
      return null;
    }
    if (activeBridge && activeBridgeVm === vm) {
      syncSecurityUi();
      return activeBridge;
    }
    closeActiveBridge();
    try {
      activeBridge = startLlmVsockBridge(vm, (pid) => getBridgeProviderConfig(pid), {
        isBlocked: () => getBridgeBlockedReason() || false,
      });
      activeBridgeVm = vm;
      syncSecurityUi();
      return activeBridge;
    } catch {
      activeBridge = null;
      activeBridgeVm = null;
      syncSecurityUi();
      return null;
    }
  }

  let chatEl = null;
  let statusEl = null;
  let promptEl = null;
  let sendBtn = null;
  let stopBtn = null;
  let bridgeHintEl = null;
  let keyInputEl = null;
  let keyStatusEl = null;
  let clearKeyBtnEl = null;
  let bridgeCbEl = null;
  let lockNoticeEl = null;
  let urlInputEl = null;

  function syncKeyUi() {
    const keysAllowed = canUseKeys();
    const hasKey = keysAllowed && Boolean(apiKeys.get(config.provider));
    if (keyStatusEl) {
      if (!keysAllowed) {
        keyStatusEl.textContent = "Locked in sandbox";
      } else {
        keyStatusEl.textContent = hasKey ? "Configured in memory" : "Not configured";
      }
    }
    if (keyInputEl) {
      keyInputEl.disabled = !keysAllowed;
      keyInputEl.placeholder = !keysAllowed
        ? "API keys disabled in isolated sandbox mode"
        : hasKey
          ? "Configured in memory (paste to replace)"
          : "RAM-only, cleared on reload, never written to storage";
    }
    if (clearKeyBtnEl) {
      clearKeyBtnEl.disabled = !keysAllowed || !hasKey;
    }
    if (urlInputEl) {
      const isCustom = config.provider === "custom";
      urlInputEl.readOnly = !isCustom;
      urlInputEl.disabled = !isCustom;
    }
  }

  function syncSecurityUi() {
    syncKeyUi();
    const keysAllowed = canUseKeys();
    const sharingNow = sharingActive();
    if (bridgeCbEl) {
      bridgeCbEl.disabled = !keysAllowed || sharingNow;
      if (!keysAllowed) bridgeCbEl.checked = false;
    }
    if (bridgeHintEl) {
      if (!keysAllowed) {
        bridgeHintEl.hidden = false;
        bridgeHintEl.textContent =
          trustStore?.getApiKeysLockedErrorMessage?.() ||
          "AI Bridge is locked in isolated sandbox mode.";
      } else if (sharingNow) {
        bridgeHintEl.hidden = false;
        bridgeHintEl.textContent =
          "AI Bridge on http://127.0.0.1:4099/v1 is automatically disabled while P2P live sharing is active.";
      } else {
        bridgeHintEl.hidden = !config.bridgeEnabled;
        bridgeHintEl.textContent =
          "Cells in Elixir or Pythonx can call http://127.0.0.1:4099/v1 without reading your raw API key from disk or VM memory.";
      }
    }
    if (lockNoticeEl) {
      if (!keysAllowed) {
        lockNoticeEl.hidden = false;
        lockNoticeEl.textContent =
          trustStore?.getApiKeysLockedErrorMessage?.() ||
          "API keys are locked in isolated sandbox mode.";
      } else {
        lockNoticeEl.hidden = true;
        lockNoticeEl.textContent = "";
      }
    }
    if (sendBtn && !activeAbortController) {
      sendBtn.disabled = !keysAllowed;
    }
  }

  if (trustStore && typeof trustStore.subscribe === "function") {
    unsubTrust = trustStore.subscribe(() => {
      if (!canUseKeys()) {
        apiKeys.clear();
        if (keyInputEl) keyInputEl.value = "";
        config.bridgeEnabled = false;
        closeActiveBridge();
      }
      syncSecurityUi();
    });
  }

  function appendChatNode(className, text) {
    if (!chatEl || typeof document === "undefined") return null;
    const div = document.createElement("div");
    div.className = `lm-ai-msg ${className}`;
    div.textContent = text;
    chatEl.appendChild(div);
    chatEl.scrollTop = chatEl.scrollHeight;
    return div;
  }

  function promptShellApproval(command, cwd) {
    if (!chatEl || typeof document === "undefined") {
      return Promise.resolve(false);
    }
    return new Promise((resolve) => {
      const box = document.createElement("div");
      box.className = "lm-ai-confirm";
      const label = document.createElement("div");
      label.textContent = `Approve shell command in ${cwd}?`;
      const pre = document.createElement("code");
      pre.textContent = command;
      const btns = document.createElement("div");
      btns.className = "lm-ai-row";
      const okBtn = document.createElement("button");
      okBtn.type = "button";
      okBtn.className = "lm-ai-btn primary";
      okBtn.textContent = "Run Command";
      const denyBtn = document.createElement("button");
      denyBtn.type = "button";
      denyBtn.className = "lm-ai-btn danger";
      denyBtn.textContent = "Deny";

      const finish = (decision) => {
        okBtn.disabled = true;
        denyBtn.disabled = true;
        box.remove();
        resolve(decision);
      };
      okBtn.addEventListener("click", () => finish(true));
      denyBtn.addEventListener("click", () => finish(false));
      btns.append(okBtn, denyBtn);
      box.append(label, pre, btns);
      chatEl.appendChild(box);
      chatEl.scrollTop = chatEl.scrollHeight;
    });
  }

  function setBusy(busy, statusText = "") {
    if (sendBtn) sendBtn.disabled = busy || !canUseKeys();
    if (stopBtn) stopBtn.disabled = !busy;
    if (statusEl) statusEl.textContent = statusText || (busy ? "Running..." : "Ready");
  }

  async function sendPrompt(userPrompt, extraOptions = {}) {
    const text = String(userPrompt || "").trim();
    if (!text) return null;
    if (!canUseKeys()) {
      const lockedMsg =
        trustStore?.getApiKeysLockedErrorMessage?.() ||
        "API keys are locked in isolated sandbox mode.";
      appendChatNode("error", lockedMsg);
      notify(lockedMsg);
      throw new Error(lockedMsg);
    }
    if (activeAbortController) {
      activeAbortController.abort();
    }
    const ac = new AbortController();
    activeAbortController = ac;
    appendChatNode("user", text);
    setBusy(true, "Starting...");

    try {
      const out = await runAgentTurn({
        provider: config.provider,
        apiFormat: config.apiFormat,
        baseUrl:
          config.provider === "custom"
            ? config.baseUrl
            : DEFAULT_PROVIDERS[config.provider]?.baseUrl || config.baseUrl,
        apiKey: apiKeys.get(config.provider) || "",
        model: config.model,
        reasoningEffort: config.reasoningEffort,
        userPrompt: text,
        history,
        callHostRpc,
        onOpenNotebook,
        getVm,
        readOnlyMode: config.readOnlyMode,
        allowShell: config.allowShell,
        confirmShell: config.confirmShell,
        confirmCommand: extraOptions.confirmCommand || promptShellApproval,
        maxSteps: extraOptions.maxSteps ?? Infinity,
        signal: ac.signal,
        fetchImpl: extraOptions.fetchImpl,
        onEvent(ev) {
          if (ev.type === "status") {
            setBusy(true, ev.text);
          } else if (ev.type === "tool_call") {
            appendChatNode("tool", `Tool ${ev.name} (${JSON.stringify(ev.args)})`);
          } else if (ev.type === "tool_result") {
            const summary = ev.ok ? `Completed ${ev.name}` : `Failed ${ev.name} (${ev.error})`;
            appendChatNode("tool", summary);
          } else if (ev.type === "notebook_created" && chatEl && typeof document !== "undefined") {
            const card = document.createElement("div");
            card.className = "lm-ai-msg tool";
            card.textContent = `Saved notebook ${ev.path} `;
            if (typeof onOpenNotebook === "function") {
              const btn = document.createElement("button");
              btn.type = "button";
              btn.className = "lm-ai-btn";
              btn.textContent = "Open in Livebook";
              btn.addEventListener("click", () => onOpenNotebook(ev.path));
              card.appendChild(btn);
            }
            chatEl.appendChild(card);
          } else if (ev.type === "assistant" && ev.text) {
            appendChatNode("assistant", ev.text);
          }
          if (typeof extraOptions.onEvent === "function") extraOptions.onEvent(ev);
        },
      });
      history = out.messages;
      setBusy(false, "Ready");
      return out;
    } catch (err) {
      if (err?.name === "AbortError") {
        appendChatNode("tool", "Stopped by user.");
        setBusy(false, "Stopped");
        return null;
      }
      const msg = redactSecrets(err?.message || String(err), apiKeys.get(config.provider) || "");
      appendChatNode("error", msg);
      setBusy(false, "Error");
      notify(msg);
      throw err;
    } finally {
      if (activeAbortController === ac) {
        activeAbortController = null;
      }
    }
  }

  function stop() {
    if (activeAbortController) {
      activeAbortController.abort(createAbortError("Stopped by user."));
      activeAbortController = null;
    }
  }

  function clearHistory() {
    history = [];
    if (chatEl) chatEl.replaceChildren();
  }

  function getConfig() {
    return {
      ...config,
      storageMode: "memory",
      apiKeysLocked: !canUseKeys(),
      bridgeBlocked: Boolean(getBridgeBlockedReason()),
      hasApiKey: canUseKeys() && Boolean(apiKeys.get(config.provider)),
    };
  }

  function setConfig(patch = {}) {
    if (patch.provider && Object.hasOwn(DEFAULT_PROVIDERS, patch.provider)) {
      config.provider = patch.provider;
      const preset = DEFAULT_PROVIDERS[patch.provider];
      if (!patch.apiFormat) config.apiFormat = preset.apiFormat;
      config.baseUrl = preset.baseUrl;
      if (!patch.model) config.model = preset.defaultModel;
    }
    if (patch.apiFormat && Object.hasOwn(API_FORMATS, patch.apiFormat)) {
      config.apiFormat = patch.apiFormat;
    }
    // Pin built-in provider base URLs and validate custom endpoint base URLs
    if (config.provider !== "custom") {
      config.baseUrl = DEFAULT_PROVIDERS[config.provider]?.baseUrl || "";
    } else if (typeof patch.baseUrl === "string") {
      const trimmedUrl = patch.baseUrl.trim();
      if (!trimmedUrl) {
        config.baseUrl = "";
      } else {
        const check = validateEndpointUrl(trimmedUrl);
        if (check.ok) {
          config.baseUrl = check.url;
        } else {
          notify(check.error);
        }
      }
    }
    if (typeof patch.model === "string" && patch.model.trim()) {
      config.model = patch.model.trim().slice(0, 128);
    }
    if (typeof patch.reasoningEffort === "string") {
      config.reasoningEffort = patch.reasoningEffort;
    }
    if (typeof patch.apiKey === "string") {
      if (!canUseKeys()) {
        apiKeys.clear();
        notify(
          trustStore?.getApiKeysLockedErrorMessage?.() ||
            "API keys are locked in isolated sandbox mode."
        );
      } else {
        const k = patch.apiKey.trim();
        if (k) apiKeys.set(config.provider, k);
        else apiKeys.delete(config.provider);
      }
    }
    if (typeof patch.readOnlyMode === "boolean") config.readOnlyMode = patch.readOnlyMode;
    if (typeof patch.allowShell === "boolean") config.allowShell = patch.allowShell;
    if (typeof patch.confirmShell === "boolean") config.confirmShell = patch.confirmShell;
    if (typeof patch.bridgeEnabled === "boolean") {
      config.bridgeEnabled = canUseKeys() ? patch.bridgeEnabled : false;
      syncVmBridge();
    }
    savePersistedSettings(config, canPersistSettings());
    syncSecurityUi();
    return getConfig();
  }

  function makeFieldLabel(text) {
    const field = document.createElement("label");
    field.className = "lm-ai-field";
    const span = document.createElement("span");
    span.className = "lm-ai-label";
    span.textContent = text;
    field.appendChild(span);
    return field;
  }

  function mountUi() {
    if (!containerEl || typeof document === "undefined") return;
    injectAssistantStyles();
    containerEl.replaceChildren();

    const root = document.createElement("div");
    root.className = "lm-ai-root";
    if (typeof getTheme === "function") {
      const theme = getTheme();
      if (theme) root.setAttribute("data-theme", theme);
    }

    const settingsEl = document.createElement("div");
    settingsEl.className = "lm-ai-settings";

    // Row 1 Provider and Wire Format
    const row1 = document.createElement("div");
    row1.className = "lm-ai-row";

    const provField = makeFieldLabel("Provider");
    const provSel = document.createElement("select");
    provSel.className = "lm-ai-select";
    for (const p of Object.values(DEFAULT_PROVIDERS)) {
      const opt = document.createElement("option");
      opt.value = p.id;
      opt.textContent = p.label;
      provSel.appendChild(opt);
    }
    provSel.value = config.provider;
    provField.appendChild(provSel);

    const fmtField = makeFieldLabel("Wire Format");
    const fmtSel = document.createElement("select");
    fmtSel.className = "lm-ai-select";
    for (const f of Object.values(API_FORMATS)) {
      const opt = document.createElement("option");
      opt.value = f.id;
      opt.textContent = f.label;
      fmtSel.appendChild(opt);
    }
    fmtSel.value = config.apiFormat;
    fmtField.appendChild(fmtSel);
    row1.append(provField, fmtField);

    // Row 2 Model and Custom Base URL
    const row2 = document.createElement("div");
    row2.className = "lm-ai-row";

    const modelField = makeFieldLabel("Model");
    const modelInput = document.createElement("input");
    modelInput.type = "text";
    modelInput.className = "lm-ai-input";
    modelInput.value = config.model;
    modelInput.placeholder = "Model ID";
    modelField.appendChild(modelInput);

    const urlField = makeFieldLabel("Endpoint Base URL");
    const urlInput = document.createElement("input");
    urlInput.type = "url";
    urlInput.className = "lm-ai-input";
    urlInput.value = config.baseUrl;
    urlInput.placeholder = "https://api.openai.com/v1";
    urlField.appendChild(urlInput);
    urlInputEl = urlInput;
    row2.append(modelField, urlField);

    // Row 3 RAM-only API Key and Clear Key
    const row3 = document.createElement("div");
    row3.className = "lm-ai-row";

    const keyField = makeFieldLabel("API Key (RAM Only)");
    const keyInput = document.createElement("input");
    keyInput.type = "password";
    keyInput.className = "lm-ai-input";
    keyInput.autocomplete = "off";
    keyInput.value = "";
    keyField.appendChild(keyInput);
    keyInputEl = keyInput;

    const clearKeyBtn = document.createElement("button");
    clearKeyBtn.type = "button";
    clearKeyBtn.className = "lm-ai-btn";
    clearKeyBtn.textContent = "Clear Key";
    clearKeyBtn.style.alignSelf = "flex-end";
    clearKeyBtnEl = clearKeyBtn;
    row3.append(keyField, clearKeyBtn);

    keyStatusEl = document.createElement("div");
    keyStatusEl.className = "lm-ai-hint";

    lockNoticeEl = document.createElement("div");
    lockNoticeEl.className = "lm-ai-msg error";
    lockNoticeEl.hidden = true;

    // Toggles
    const checksEl = document.createElement("div");
    checksEl.className = "lm-ai-checks";

    const makeToggle = (labelText, checked, onChange) => {
      const lbl = document.createElement("label");
      lbl.className = "lm-ai-check";
      const cb = document.createElement("input");
      cb.type = "checkbox";
      cb.checked = checked;
      cb.addEventListener("change", () => onChange(cb.checked));
      const span = document.createElement("span");
      span.textContent = labelText;
      lbl.append(cb, span);
      return { lbl, cb };
    };

    const readOnlyToggle = makeToggle(
      "Read-only workspace mode (disable file edits and shell)",
      config.readOnlyMode,
      (on) => setConfig({ readOnlyMode: on })
    );

    const shellToggle = makeToggle(
      "Allow shell tool with command confirmation",
      config.allowShell,
      (on) => setConfig({ allowShell: on, confirmShell: true })
    );

    const bridgeToggle = makeToggle(
      "Allow Notebook Cells to Use AI Bridge (http://127.0.0.1:4099/v1)",
      config.bridgeEnabled && canUseKeys(),
      (on) => {
        if (on && getBridgeBlockedReason()) {
          bridgeToggle.cb.checked = false;
          notify(getBridgeBlockedReason());
          return;
        }
        setConfig({ bridgeEnabled: on });
        notify(
          on
            ? "AI Bridge enabled on http://127.0.0.1:4099/v1 (RAM-only keys stay in host browser)."
            : "AI Bridge disabled."
        );
      }
    );
    bridgeCbEl = bridgeToggle.cb;

    bridgeHintEl = document.createElement("div");
    bridgeHintEl.className = "lm-ai-hint";
    bridgeHintEl.hidden = !config.bridgeEnabled;
    bridgeHintEl.textContent =
      "Cells in Elixir or Pythonx can call http://127.0.0.1:4099/v1 without reading your raw API key from disk or VM memory.";

    const trustNoticeEl = document.createElement("div");
    trustNoticeEl.className = "lm-ai-hint";
    trustNoticeEl.textContent =
      "API keys stay in RAM only, are cleared on reload, and are never written to browser storage, /home/user OPFS, or .livemd files. Because notebooks run in the same browser origin as host-stored AI keys, only evaluate untrusted notebooks in isolated sandbox mode or a clean session without saved API keys.";

    checksEl.append(
      readOnlyToggle.lbl,
      shellToggle.lbl,
      bridgeToggle.lbl,
      bridgeHintEl,
      trustNoticeEl
    );

    provSel.addEventListener("change", () => {
      const next = provSel.value;
      const preset = DEFAULT_PROVIDERS[next] || DEFAULT_PROVIDERS.custom;
      setConfig({
        provider: next,
        apiFormat: preset.apiFormat,
        baseUrl: preset.baseUrl,
        model: preset.defaultModel,
      });
      fmtSel.value = config.apiFormat;
      modelInput.value = config.model;
      urlInput.value = config.baseUrl;
      keyInput.value = "";
      syncKeyUi();
    });

    fmtSel.addEventListener("change", () => setConfig({ apiFormat: fmtSel.value }));
    modelInput.addEventListener("change", () => setConfig({ model: modelInput.value }));
    urlInput.addEventListener("change", () => {
      setConfig({ baseUrl: urlInput.value });
      urlInput.value = config.baseUrl;
    });
    keyInput.addEventListener("change", () => {
      const val = keyInput.value.trim();
      if (val) {
        setConfig({ apiKey: val });
      }
    });
    keyInput.addEventListener("blur", () => {
      const val = keyInput.value.trim();
      if (val) {
        setConfig({ apiKey: val });
      }
      keyInput.value = "";
      syncKeyUi();
    });
    clearKeyBtn.addEventListener("click", () => {
      keyInput.value = "";
      setConfig({ apiKey: "" });
      notify("Cleared API key for current provider.");
    });

    settingsEl.append(row1, row2, row3, keyStatusEl, lockNoticeEl, checksEl);

    // Chat transcript
    chatEl = document.createElement("div");
    chatEl.className = "lm-ai-chat";

    // Composer
    const composeEl = document.createElement("div");
    composeEl.className = "lm-ai-compose";

    promptEl = document.createElement("textarea");
    promptEl.className = "lm-ai-textarea";
    promptEl.placeholder = "Ask about your .livemd notebook, Kino widgets, Nx, or Pythonx...";
    promptEl.addEventListener("keydown", (ev) => {
      if ((ev.metaKey || ev.ctrlKey) && ev.key === "Enter") {
        ev.preventDefault();
        const val = promptEl.value;
        promptEl.value = "";
        sendPrompt(val).catch(() => {});
      }
    });

    const actionsEl = document.createElement("div");
    actionsEl.className = "lm-ai-actions";

    statusEl = document.createElement("span");
    statusEl.className = "lm-ai-hint";
    statusEl.textContent = "Ready";

    const rightBtns = document.createElement("div");
    rightBtns.className = "lm-ai-row";

    const clearChatBtn = document.createElement("button");
    clearChatBtn.type = "button";
    clearChatBtn.className = "lm-ai-btn";
    clearChatBtn.textContent = "Clear";
    clearChatBtn.addEventListener("click", () => clearHistory());

    stopBtn = document.createElement("button");
    stopBtn.type = "button";
    stopBtn.className = "lm-ai-btn danger";
    stopBtn.textContent = "Stop";
    stopBtn.disabled = true;
    stopBtn.addEventListener("click", () => stop());

    sendBtn = document.createElement("button");
    sendBtn.type = "button";
    sendBtn.className = "lm-ai-btn primary";
    sendBtn.textContent = "Send";
    sendBtn.addEventListener("click", () => {
      const val = promptEl.value;
      promptEl.value = "";
      sendPrompt(val).catch(() => {});
    });

    rightBtns.append(clearChatBtn, stopBtn, sendBtn);
    actionsEl.append(statusEl, rightBtns);
    composeEl.append(promptEl, actionsEl);

    root.append(settingsEl, chatEl, composeEl);
    containerEl.appendChild(root);
    syncSecurityUi();
  }

  mountUi();
  syncVmBridge();

  function clearAllKeys() {
    apiKeys.clear();
    if (keyInputEl) keyInputEl.value = "";
    syncKeyUi();
    syncVmBridge();
  }

  function getBridgeConfig(providerId = null) {
    const cfg = getBridgeProviderConfig(providerId);
    return {
      enabled: Boolean(cfg.bridgeEnabled),
      bridgeEnabled: Boolean(cfg.bridgeEnabled),
      blockedReason: cfg.blockedReason || "",
      provider: cfg.provider,
      apiFormat: cfg.apiFormat,
      baseUrl: cfg.baseUrl,
      hasApiKey: Boolean(cfg.apiKey),
    };
  }

  return {
    sendPrompt,
    stop,
    clearHistory,
    clearAllKeys,
    getConfig,
    getBridgeConfig,
    setConfig,
    syncVmBridge,
    destroy() {
      destroyed = true;
      stop();
      if (unsubTrust) {
        try { unsubTrust(); } catch {}
        unsubTrust = null;
      }
      apiKeys.clear();
      closeActiveBridge();
      if (containerEl) {
        containerEl.replaceChildren();
      }
    },
  };
}
