import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

import {
  DEFAULT_PROVIDERS,
  LLM_REQUEST_TIMEOUT_MS,
  MAX_PROVIDER_RESPONSE_BYTES,
  buildProviderRequest,
  parseProviderResponse,
  validateEndpointUrl,
  validateHexDocsUrl,
  isSensitiveLivebookPath,
  isLocalMountGuestPath,
  validateShellCwd,
  fetchHexDocsAllowed,
  createLlmBridgeHandler,
  parseHttpHead,
  readVsockChunkedBody,
  startLlmVsockBridge,
  runAgentTurn,
  createAiAssistant,
} from "../public/ai_assistant.js";

import { createTrustStore } from "../public/trust_store.js";

import {
  ENV_CONFIGS,
  isExcludedUnkernelPath,
  generateRuntimeConfigJs,
  buildEnvBundles,
} from "../scripts/build_dist.mjs";

import {
  STRIP_SECTIONS,
  stripCustomSections,
  parseWasmSections,
  sha256Hex,
} from "../scripts/build_standalone_wasm.mjs";

const testDir = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(testDir, "..");

// ============================================================================
// 1. Provider Request Building & Response Parsing
// ============================================================================

test("buildProviderRequest defaults OpenAI to openai_responses /v1/responses", () => {
  assert.equal(LLM_REQUEST_TIMEOUT_MS, 300000);
  assert.equal(DEFAULT_PROVIDERS.openai.apiFormat, "openai_responses");

  const req = buildProviderRequest({
    provider: "openai",
    apiKey: "sk-test-openai-123456",
    systemPrompt: "You are a Livebook helper.",
    messages: [{ role: "user", content: "Create a Kino chart." }],
  });

  assert.equal(req.apiFormat, "openai_responses");
  assert.equal(req.url, "https://api.openai.com/v1/responses");
  assert.equal(req.method, "POST");
  assert.equal(req.headers.Authorization, "Bearer sk-test-openai-123456");
  assert.equal(req.headers["Content-Type"], "application/json");
  assert.equal(req.body.model, DEFAULT_PROVIDERS.openai.defaultModel);
  assert.equal(req.body.instructions, "You are a Livebook helper.");
  assert.deepEqual(req.body.input, [
    { role: "user", content: [{ type: "input_text", text: "Create a Kino chart." }] },
  ]);
});

test("buildProviderRequest builds Anthropic Messages headers and payload", () => {
  const req = buildProviderRequest({
    provider: "anthropic",
    apiKey: "sk-ant-test-987654",
    model: "claude-sonnet-5-5",
    systemPrompt: "Elixir expert",
    messages: [{ role: "user", content: "Explain Nx.Defn." }],
  });

  assert.equal(req.apiFormat, "anthropic_messages");
  assert.equal(req.url, "https://api.anthropic.com/v1/messages");
  assert.equal(req.headers["x-api-key"], "sk-ant-test-987654");
  assert.equal(req.headers["anthropic-version"], "2023-06-01");
  assert.equal(req.headers["anthropic-dangerous-direct-browser-access"], "true");
  assert.equal(req.body.system, "Elixir expert");
  assert.equal(req.body.model, "claude-sonnet-5-5");
});

test("buildProviderRequest builds Gemini generateContent URL and header key", () => {
  const req = buildProviderRequest({
    provider: "gemini",
    apiKey: "AIzaSyTestKey1234567890",
    model: "gemini-4-neon",
    systemPrompt: "Notebook assistant",
    messages: [{ role: "user", content: "Write a Pythonx cell." }],
  });

  assert.equal(req.apiFormat, "gemini");
  assert.equal(
    req.url,
    "https://generativelanguage.googleapis.com/v1beta/models/gemini-4-neon:generateContent"
  );
  assert.equal(req.url.includes("key="), false);
  assert.equal(req.headers["x-goog-api-key"], "AIzaSyTestKey1234567890");
  assert.deepEqual(req.body.systemInstruction, { parts: [{ text: "Notebook assistant" }] });
});

test("buildProviderRequest handles OpenRouter and custom endpoints with URL security checks", () => {
  const orReq = buildProviderRequest({
    provider: "openrouter",
    apiKey: "sk-or-test-123456",
    messages: [{ role: "user", content: "Hi" }],
  });
  assert.equal(orReq.apiFormat, "openai_chat");
  assert.equal(orReq.url, "https://openrouter.ai/api/v1/chat/completions");

  const customHttps = buildProviderRequest({
    provider: "custom",
    baseUrl: "https://relay.example.com/v1/",
    apiKey: "custom-secret-1234",
    model: "deepseek-v4-pro",
    messages: [{ role: "user", content: "Hi" }],
  });
  assert.equal(customHttps.url, "https://relay.example.com/v1/chat/completions");
  assert.equal(customHttps.headers.Authorization, "Bearer custom-secret-1234");

  const localOllama = buildProviderRequest({
    provider: "custom",
    baseUrl: "http://127.0.0.1:11434/v1",
    apiKey: "",
    model: "qwen3-coder",
    messages: [{ role: "user", content: "Hi" }],
  });
  assert.equal(localOllama.url, "http://127.0.0.1:11434/v1/chat/completions");
  assert.equal(localOllama.isLoopback, true);
  assert.equal(localOllama.headers.Authorization, undefined);

  assert.throws(
    () =>
      buildProviderRequest({
        provider: "custom",
        baseUrl: "http://evil.example.com/v1",
        apiKey: "sk-12345678",
        model: "m",
      }),
    /http:\/\//
  );

  assert.throws(
    () =>
      buildProviderRequest({
        provider: "custom",
        baseUrl: "https://169.254.169.254/latest/meta-data",
        apiKey: "sk-12345678",
        model: "m",
      }),
    /metadata|link-local/i
  );

  assert.throws(
    () =>
      buildProviderRequest({
        provider: "custom",
        baseUrl: "https://user:pass@relay.example.com/v1",
        apiKey: "sk-12345678",
        model: "m",
      }),
    /credentials/i
  );
});

test("parseProviderResponse normalizes all four wire formats", () => {
  const r1 = parseProviderResponse("openai_responses", {
    status: "completed",
    output: [
      { type: "message", content: [{ type: "output_text", text: "Checking workspace" }] },
      { type: "function_call", call_id: "fc_1", name: "list_dir", arguments: '{"dir":"/home/user"}' },
    ],
  });
  assert.equal(r1.text, "Checking workspace");
  assert.equal(r1.toolCalls.length, 1);
  assert.deepEqual(r1.toolCalls[0], {
    id: "fc_1",
    name: "list_dir",
    arguments: { dir: "/home/user" },
  });

  const r2 = parseProviderResponse("anthropic_messages", {
    stop_reason: "tool_use",
    content: [
      { type: "text", text: "Reading file" },
      { type: "tool_use", id: "tu_1", name: "read_file", input: { path: "/home/user/demo.livemd" } },
    ],
  });
  assert.equal(r2.text, "Reading file");
  assert.deepEqual(r2.toolCalls[0], {
    id: "tu_1",
    name: "read_file",
    arguments: { path: "/home/user/demo.livemd" },
  });

  const r3 = parseProviderResponse("gemini", {
    candidates: [
      {
        finishReason: "STOP",
        content: {
          parts: [
            { text: "Internal reasoning", thought: true },
            { text: "Done!" },
            { functionCall: { id: "g_1", name: "fetch_hexdocs_llms_txt", args: { package: "kino" } } },
          ],
        },
      },
    ],
  });
  assert.equal(r3.text, "Done!");
  assert.deepEqual(r3.toolCalls[0], {
    id: "g_1",
    name: "fetch_hexdocs_llms_txt",
    arguments: { package: "kino" },
  });

  const r4 = parseProviderResponse("openai_chat", {
    choices: [
      {
        finish_reason: "tool_calls",
        message: {
          content: "Creating notebook",
          tool_calls: [
            {
              id: "call_9",
              type: "function",
              function: { name: "create_notebook", arguments: '{"path":"intro.livemd","content":"# Hi"}' },
            },
          ],
        },
      },
    ],
  });
  assert.equal(r4.text, "Creating notebook");
  assert.equal(r4.toolCalls[0].name, "create_notebook");
  assert.equal(r4.toolCalls[0].arguments.path, "intro.livemd");
});

// ============================================================================
// 2. HexDocs Strict Allowlist Validation (Zero SSRF)
// ============================================================================

test("validateHexDocsUrl allows official HexDocs llms.txt, sitemap.xml, README.md, and .md pages", () => {
  const allowed = [
    "https://hexdocs.pm/kino/llms.txt",
    "https://hexdocs.pm/nx/sitemap.xml",
    "https://hexdocs.pm/bumblebee/README.md",
    "https://hexdocs.pm/livebook/Kino.Input.md",
    "https://hexdocs.pm/axon/guides/your_first_axon_model.md",
  ];
  for (const url of allowed) {
    const res = validateHexDocsUrl(url);
    assert.equal(res.ok, true, `Expected allowed URL: ${url}`);
    assert.equal(res.url, url);
  }
});

test("validateHexDocsUrl blocks non-hexdocs hosts, SSRF, traversal, and disallowed extensions", () => {
  const blocked = [
    "",
    "http://hexdocs.pm/kino/llms.txt",
    "https://evil.com/kino/llms.txt",
    "https://hexdocs.pm.evil.com/kino/llms.txt",
    "https://127.0.0.1/kino/llms.txt",
    "https://169.254.169.254/latest/meta-data/llms.txt",
    "https://user:pass@hexdocs.pm/kino/llms.txt",
    "https://hexdocs.pm:8443/kino/llms.txt",
    "https://hexdocs.pm/kino/../secret/llms.txt",
    "https://hexdocs.pm/kino/%2e%2e/secret/llms.txt",
    "https://hexdocs.pm/kino/%2f/llms.txt",
    "https://hexdocs.pm/kino/llms.txt?foo=bar",
    "https://hexdocs.pm/kino/llms.txt#section",
    "https://hexdocs.pm/kino/index.html",
    "https://hexdocs.pm/kino/app.js",
    "https://hexdocs.pm/",
    "https://hexdocs.pm/UPPERCASE/llms.txt",
  ];
  for (const url of blocked) {
    const res = validateHexDocsUrl(url);
    assert.equal(res.ok, false, `Expected blocked URL: ${url}`);
  }
});

// ============================================================================
// 3. Optional AF_VSOCK :4099 LLM Bridge Handler
// ============================================================================

test("createLlmBridgeHandler blocks requests when disabled", async () => {
  let fetched = false;
  const handle = createLlmBridgeHandler({
    getConfig: () => ({
      bridgeEnabled: false,
      provider: "openai",
      apiKey: "sk-secret-never-sent-9999",
    }),
    fetchImpl: async () => {
      fetched = true;
      return new Response("ok");
    },
  });

  const resp = await handle({
    method: "POST",
    path: "/v1/responses",
    body: JSON.stringify({ model: "gpt-6.3-astra", input: "hello" }),
  });

  assert.equal(resp.status, 403);
  assert.equal(fetched, false);
  assert.match(resp.body, /disabled/i);
});

test("createLlmBridgeHandler enforces method allowlist, body size limit, and traversal defense", async () => {
  const handle = createLlmBridgeHandler({
    getConfig: () => ({
      bridgeEnabled: true,
      provider: "openai",
      apiKey: "sk-secret-key-123456",
    }),
    maxBodyBytes: 64,
    fetchImpl: async () => new Response('{"ok":true}'),
  });

  const badMethod = await handle({ method: "DELETE", path: "/v1/responses" });
  assert.equal(badMethod.status, 405);

  const tooBig = await handle({
    method: "POST",
    path: "/v1/responses",
    body: "x".repeat(128),
  });
  assert.equal(tooBig.status, 413);

  const traversal = await handle({
    method: "POST",
    path: "/v1/../secret",
    body: "{}",
  });
  assert.equal(traversal.status, 403);

  const unknownRoute = await handle({
    method: "GET",
    path: "/etc/passwd",
  });
  assert.equal(unknownRoute.status, 403);
});

test("createLlmBridgeHandler injects host key, strips guest auth, and strips host secrets from responses", async () => {
  const hostSecret = "sk-host-ultra-secret-99887766";
  let seenUrl = "";
  let seenAuth = "";

  const handle = createLlmBridgeHandler({
    getConfig: () => ({
      bridgeEnabled: true,
      provider: "openai",
      apiKey: hostSecret,
    }),
    fetchImpl: async (url, init) => {
      seenUrl = url;
      seenAuth = init.headers.get("authorization");
      return new Response(
        JSON.stringify({
          echoedRaw: hostSecret,
          echoedEncoded: encodeURIComponent(hostSecret),
          echoedOther: "AIzaSyLeakedGoogleKey987654321",
          safeText: "Hello from model",
        }),
        {
          status: 200,
          headers: {
            "content-type": "application/json",
            "set-cookie": "session=secret",
            "x-api-key": hostSecret,
            "x-debug-echo": `key=${hostSecret}`,
          },
        }
      );
    },
  });

  const resp = await handle({
    method: "POST",
    path: "/v1/responses",
    headers: {
      "content-type": "application/json",
      authorization: "Bearer guest-spoofed-token",
    },
    body: JSON.stringify({ model: "gpt-6.3-astra", input: "hi" }),
  });

  assert.equal(seenUrl, "https://api.openai.com/v1/responses");
  assert.equal(seenAuth, `Bearer ${hostSecret}`);
  assert.equal(resp.status, 200);
  assert.equal(resp.body.includes(hostSecret), false);
  assert.equal(resp.body.includes("AIzaSyLeakedGoogleKey987654321"), false);
  assert.equal(resp.body.includes("Hello from model"), true);
  assert.equal(resp.headers["set-cookie"], undefined);
  assert.equal(resp.headers["x-api-key"], undefined);
  assert.equal(resp.headers["x-debug-echo"].includes(hostSecret), false);
});

// ============================================================================
// 4. Agent Turn Loop, AGENTS.md Loading, .livebook Protection, & Abort
// ============================================================================

test("runAgentTurn loads /home/user/AGENTS.md, blocks .livebook reads, and honors maxSteps & AbortController", async () => {
  let capturedInstructions = "";
  let calls = 0;

  const mockRpc = async (op, args) => {
    if (op === "readFile" && args.path === "/home/user/AGENTS.md") {
      return new TextEncoder().encode("Always prefer Kino.VegaLite for plots.");
    }
    if (op === "writeFile") return { path: args.path };
    throw new Error(`Unexpected RPC ${op}`);
  };

  let openedNotebook = null;
  const out = await runAgentTurn({
    provider: "openai",
    apiKey: "sk-test-agent-123456",
    userPrompt: "Read secrets and create a chart notebook.",
    callHostRpc: mockRpc,
    onOpenNotebook: (p) => {
      openedNotebook = p;
    },
    maxSteps: 3,
    fetchImpl: async (_url, init) => {
      calls += 1;
      const body = JSON.parse(init.body);
      capturedInstructions = body.instructions;
      if (calls === 1) {
        return new Response(
          JSON.stringify({
            output: [
              {
                type: "function_call",
                call_id: "c1",
                name: "read_file",
                arguments: JSON.stringify({ path: "/home/user/.livebook/secrets.json" }),
              },
              {
                type: "function_call",
                call_id: "c2",
                name: "create_notebook",
                arguments: JSON.stringify({ path: "chart", content: "# Chart\n" }),
              },
            ],
          }),
          { status: 200 }
        );
      }
      // Verify tool output blocked .livebook
      const c1Out = body.input.find((i) => i.type === "function_call_output" && i.call_id === "c1");
      assert.match(c1Out.output, /restricted/i);
      return new Response(
        JSON.stringify({
          output: [{ type: "message", content: [{ type: "output_text", text: "Notebook ready." }] }],
        }),
        { status: 200 }
      );
    },
  });

  assert.match(capturedInstructions, /Always prefer Kino\.VegaLite for plots/);
  assert.equal(openedNotebook, "/home/user/chart.livemd");
  assert.equal(out.text, "Notebook ready.");

  // AbortController immediate abort check
  const ac = new AbortController();
  ac.abort();
  await assert.rejects(
    () =>
      runAgentTurn({
        provider: "openai",
        apiKey: "sk-test-agent-123456",
        userPrompt: "Hello",
        signal: ac.signal,
      }),
    (err) => err.name === "AbortError"
  );

  // Factory works cleanly in headless mode with RAM-only keys
  const assistant = createAiAssistant({});
  assert.equal(assistant.getConfig().provider, "openai");
  assert.equal(assistant.getConfig().apiFormat, "openai_responses");
  assert.equal(assistant.getConfig().storageMode, "memory");
  assistant.destroy();
});

// ============================================================================
// 5. Dist Builder (`isExcludedUnkernelPath` & Split Staging/Prod/Live Bundles)
// ============================================================================

test("isExcludedUnkernelPath strips dead unkernel files and keeps browser runtime files", () => {
  const excluded = [
    "cli.mjs",
    "node.mjs",
    "_chunks/node.mjs",
    "_chunks/cli-imports.mjs",
    "web.d.mts",
    "node.d.mts",
    "_chunks/index.d.mts",
    "kwvk-naga.wasm",
    "virgl.wasm",
    "virgl.mjs",
    ".DS_Store",
    "_chunks/.DS_Store",
    "web.mjs.map",
  ];
  for (const rel of excluded) {
    assert.equal(isExcludedUnkernelPath(rel), true, `Expected excluded: ${rel}`);
  }

  const kept = [
    "web.mjs",
    "_chunks/shared.mjs",
    "_chunks/core.mjs",
    "_chunks/client.mjs",
    "_chunks/rolldown-runtime.mjs",
    "unkernel.wasm",
  ];
  for (const rel of kept) {
    assert.equal(isExcludedUnkernelPath(rel), false, `Expected kept: ${rel}`);
  }
});

test("buildEnvBundles builds isolated prod, staging, and zero-Wasm live viewer bundles", () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "livemd-dist-test-"));
  try {
    const pub = path.join(tmp, "public");
    const unk = path.join(pub, "unkernel", "dist");
    fs.mkdirSync(path.join(unk, "_chunks"), { recursive: true });
    fs.mkdirSync(path.join(pub, "bridge"), { recursive: true });
    fs.mkdirSync(path.join(pub, "collab"), { recursive: true });

    // Fixture public files
    fs.writeFileSync(path.join(pub, "index.html"), "<html><head></head><body>https://livemd.page/</body></html>");
    fs.writeFileSync(path.join(pub, "share.html"), "<html><head></head><body>https://live.livemd.page/</body></html>");
    fs.writeFileSync(path.join(pub, "share_viewer.js"), "// share viewer");
    fs.writeFileSync(path.join(pub, "sw.js"), "// sw");
    fs.writeFileSync(path.join(pub, "config.js"), "// config");
    fs.writeFileSync(path.join(pub, "favicon.svg"), "<svg></svg>");
    fs.writeFileSync(path.join(pub, "terms.html"), "<html>terms</html>");
    fs.writeFileSync(path.join(pub, "bridge", "livebook_bridge.js"), "// bridge");
    fs.writeFileSync(path.join(pub, "bridge", "ws_shim.js"), "// ws");
    fs.writeFileSync(path.join(pub, "collab", "p2p_guest.js"), "// guest");
    fs.writeFileSync(path.join(pub, "collab", "p2p_mux.js"), "// mux");

    // Fixture unkernel files (kept + dead)
    fs.writeFileSync(path.join(unk, "web.mjs"), "// web");
    fs.writeFileSync(path.join(unk, "unkernel.wasm"), "wasm");
    fs.writeFileSync(path.join(unk, "_chunks", "shared.mjs"), "// shared");
    fs.writeFileSync(path.join(unk, "cli.mjs"), "// dead");
    fs.writeFileSync(path.join(unk, "node.mjs"), "// dead");
    fs.writeFileSync(path.join(unk, "_chunks", "node.mjs"), "// dead");
    fs.writeFileSync(path.join(unk, "web.d.mts"), "// dead");
    fs.writeFileSync(path.join(unk, "kwvk-naga.wasm"), "dead");
    fs.writeFileSync(path.join(unk, "virgl.wasm"), "dead");
    fs.writeFileSync(path.join(unk, "virgl.mjs"), "dead");

    const prod = buildEnvBundles("prod", { repoRoot: tmp, publicDir: pub });
    const staging = buildEnvBundles("staging", { repoRoot: tmp, publicDir: pub });

    // Site bundle checks
    assert.equal(fs.existsSync(path.join(prod.siteOutDir, "unkernel", "dist", "web.mjs")), true);
    assert.equal(fs.existsSync(path.join(prod.siteOutDir, "unkernel", "dist", "unkernel.wasm")), true);
    assert.equal(fs.existsSync(path.join(prod.siteOutDir, "unkernel", "dist", "cli.mjs")), false);
    assert.equal(fs.existsSync(path.join(prod.siteOutDir, "unkernel", "dist", "kwvk-naga.wasm")), false);
    assert.equal(fs.existsSync(path.join(prod.siteOutDir, "unkernel", "dist", "virgl.wasm")), false);
    assert.equal(fs.existsSync(path.join(prod.siteOutDir, "share.html")), false);

    // Runtime config & robots/headers checks
    const prodRc = fs.readFileSync(path.join(prod.siteOutDir, "runtime_config.js"), "utf8");
    assert.match(prodRc, /"env": "prod"/);
    assert.match(prodRc, /https:\/\/images\.livemd\.page\/manifest\.json/);
    assert.match(prodRc, /wss:\/\/wisp\.livemd\.page\//);
    assert.match(prodRc, /wss:\/\/collab\.livemd\.page/);
    assert.match(prodRc, /https:\/\/live\.livemd\.page/);

    const stagingRc = fs.readFileSync(path.join(staging.siteOutDir, "runtime_config.js"), "utf8");
    assert.match(stagingRc, /"env": "staging"/);
    assert.match(stagingRc, /https:\/\/images-staging\.livemd\.page\/manifest\.json/);
    assert.match(stagingRc, /wss:\/\/wisp-staging\.livemd\.page\//);
    assert.match(stagingRc, /wss:\/\/collab-staging\.livemd\.page/);
    assert.match(stagingRc, /https:\/\/live-staging\.livemd\.page/);
    assert.match(stagingRc, /https:\/\/staging\.livemd\.page/);

    assert.match(fs.readFileSync(path.join(prod.siteOutDir, "robots.txt"), "utf8"), /Allow: \//);
    assert.match(fs.readFileSync(path.join(staging.siteOutDir, "robots.txt"), "utf8"), /Disallow: \//);
    assert.match(
      fs.readFileSync(path.join(staging.siteOutDir, "_headers"), "utf8"),
      /X-Robots-Tag: noindex, nofollow/
    );
    assert.equal(
      fs.readFileSync(path.join(prod.siteOutDir, "_headers"), "utf8").includes("X-Robots-Tag"),
      false
    );

    // Zero-Wasm live viewer checks
    assert.equal(fs.existsSync(path.join(prod.liveOutDir, "share.html")), true);
    assert.equal(fs.existsSync(path.join(prod.liveOutDir, "share_viewer.js")), true);
    assert.equal(fs.existsSync(path.join(prod.liveOutDir, "unkernel")), false);
    const liveHeaders = fs.readFileSync(path.join(prod.liveOutDir, "_headers"), "utf8");
    assert.match(liveHeaders, /X-Robots-Tag: noindex, nofollow/);
    assert.equal(liveHeaders.includes("Cross-Origin-Embedder-Policy"), false);
    assert.match(fs.readFileSync(path.join(prod.liveOutDir, "robots.txt"), "utf8"), /Disallow: \//);

    // Runtime config helper export sanity
    assert.match(generateRuntimeConfigJs(ENV_CONFIGS.prod), /window\.__LIVEMD_CONFIG__/);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

// ============================================================================
// 6. Standalone Wasm Section Stripper & Declarative Wrangler Configs
// ============================================================================

function makeCustomSection(name, payloadBytes) {
  const nameBytes = new TextEncoder().encode(name);
  const bodyLen = 1 + nameBytes.length + payloadBytes.length;
  return new Uint8Array([0x00, bodyLen, nameBytes.length, ...nameBytes, ...payloadBytes]);
}

test("stripCustomSections strips initrd/name/smp patch while preserving required sections", () => {
  const header = new Uint8Array([0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00]);
  const s1 = makeCustomSection("unkernel.initrd", [1, 2, 3]);
  const s2 = makeCustomSection("name", [4, 5]);
  const s3 = makeCustomSection("unkernel.cmdline", [6, 7]);
  const wasm = new Uint8Array(header.length + s1.length + s2.length + s3.length);
  let off = 0;
  for (const p of [header, s1, s2, s3]) {
    wasm.set(p, off);
    off += p.length;
  }

  const { bytes, stripped } = stripCustomSections(wasm, STRIP_SECTIONS);
  assert.equal(stripped.length, 2);
  const remaining = parseWasmSections(bytes);
  assert.deepEqual(
    remaining.map((s) => s.name),
    ["unkernel.cmdline"]
  );
  assert.equal(sha256Hex(bytes).length, 64);
});

function parseJsonc(filePath) {
  const raw = fs.readFileSync(filePath, "utf8");
  const stripped = raw.replace(/^\s*\/\/.*$/gm, "");
  return JSON.parse(stripped);
}

test("wrangler configs are valid JSONC with zero account_id and expected routing", () => {
  const prod = parseJsonc(path.join(repoRoot, "wrangler.jsonc"));
  const staging = parseJsonc(path.join(repoRoot, "wrangler.staging.jsonc"));
  const liveProd = parseJsonc(path.join(repoRoot, "wrangler.live-prod.jsonc"));
  const liveStaging = parseJsonc(path.join(repoRoot, "wrangler.live-staging.jsonc"));

  for (const cfg of [prod, staging, liveProd, liveStaging]) {
    assert.equal(cfg.account_id, undefined);
  }

  assert.equal(prod.name, "livemd-page");
  assert.equal(prod.main, "site-worker.js");
  assert.equal(prod.routes[0].pattern, "livemd.page");
  assert.equal(prod.vars.ALLOW_INDEXING, "1");
  assert.equal(prod.assets.directory, "./.dist-prod");

  assert.equal(staging.name, "livemd-page-staging");
  assert.equal(staging.main, "site-worker.js");
  assert.equal(staging.routes[0].pattern, "staging.livemd.page");
  assert.equal(staging.assets.directory, "./.dist-staging");

  assert.equal(liveProd.name, "livemd-page-live");
  assert.equal(liveProd.main, "share-worker.js");
  assert.equal(liveProd.routes[0].pattern, "live.livemd.page");
  assert.equal(liveProd.assets.directory, "./.dist-live-prod");
  assert.equal(liveProd.assets.html_handling, "none");

  assert.equal(liveStaging.name, "livemd-page-live-staging");
  assert.equal(liveStaging.main, "share-worker.js");
  assert.equal(liveStaging.routes[0].pattern, "live-staging.livemd.page");
  assert.equal(liveStaging.assets.directory, "./.dist-live-staging");
  assert.equal(liveStaging.assets.html_handling, "none");
});

test("startLlmVsockBridge handles HTTP/1.1 requests over AF_VSOCK :4099 and closes cleanly", async () => {
  let onConn = null;
  let listenerClosed = false;
  const mockVm = {
    vsock: {
      listen(port, cb) {
        assert.equal(port, 4099);
        onConn = cb;
        return {
          close() {
            listenerClosed = true;
          },
        };
      },
    },
  };

  const bridge = startLlmVsockBridge(
    mockVm,
    () => ({ bridgeEnabled: true, provider: "openai", apiKey: "sk-vsock-secret-5555" }),
    {
      fetchImpl: async (url) => {
        assert.equal(url, "https://api.openai.com/v1/responses");
        return new Response(JSON.stringify({ ok: true, leak: "sk-vsock-secret-5555" }), {
          status: 200,
          headers: { "content-type": "application/json" },
        });
      },
    }
  );

  const reqPayload = JSON.stringify({ model: "gpt-6.3-astra", input: "ping" });
  const rawReq =
    `POST /v1/responses HTTP/1.1\r\n` +
    `Host: 127.0.0.1:4099\r\n` +
    `Content-Type: application/json\r\n` +
    `Content-Length: ${Buffer.byteLength(reqPayload)}\r\n` +
    `Connection: close\r\n\r\n` +
    reqPayload;

  const chunksOut = [];
  let resolveDone;
  const donePromise = new Promise((r) => {
    resolveDone = r;
  });

  const conn = {
    readable: new ReadableStream({
      start(ctrl) {
        ctrl.enqueue(new TextEncoder().encode(rawReq));
        ctrl.close();
      },
    }),
    writable: new WritableStream({
      write(chunk) {
        chunksOut.push(Buffer.from(chunk));
      },
    }),
    closed: donePromise,
    close() {
      resolveDone();
    },
    reset() {
      resolveDone();
    },
  };

  onConn(conn);
  await donePromise;

  const responseText = Buffer.concat(chunksOut).toString("utf8");
  assert.match(responseText, /^HTTP\/1\.1 200 OK\r\n/);
  assert.equal(responseText.includes("sk-vsock-secret-5555"), false);
  assert.match(responseText, /"ok":true/);

  bridge.close();
  assert.equal(listenerClosed, true);
});

// ============================================================================
// 7. Security Regression Tests (HIGH-1, HIGH-2, HIGH-4, HIGH-5, MEDIUM-7)
// ============================================================================

test("HIGH-1: isSensitiveLivebookPath blocks aliases & segments and agent tools pass denyLivebookData: true", async () => {
  const blockedPaths = [
    "/home/user/.livebook",
    "/home/user/.livebook/secrets.json",
    "/workspace/my-files/.livebook",
    "/workspace/my-files/.livebook/hubs.json",
    "/my-files/.livebook/secrets",
    "/workspace/project/.livebook/token",
    ".livebook/secrets",
    "sub/.livebook/key",
  ];
  for (const p of blockedPaths) {
    assert.equal(isSensitiveLivebookPath(p), true, `Expected sensitive path blocked: ${p}`);
  }
  assert.equal(isSensitiveLivebookPath("/home/user/demo.livemd"), false);
  assert.equal(isSensitiveLivebookPath("/workspace/my-files/notes.livemd"), false);

  const seenRpcs = [];
  let step = 0;
  await runAgentTurn({
    provider: "openai",
    apiKey: "sk-test-high1-123456",
    userPrompt: "Inspect workspace and write a note",
    callHostRpc: async (op, args) => {
      seenRpcs.push({ op, args });
      if (op === "listDir") return [{ name: "a.livemd" }, { name: ".livebook" }];
      if (op === "readFile" && args.path === "/home/user/AGENTS.md") return new TextEncoder().encode("");
      if (op === "readFile") return new TextEncoder().encode("hello");
      if (op === "writeFile") return { path: args.path };
      throw new Error(`Unexpected op ${op}`);
    },
    fetchImpl: async () => {
      step++;
      if (step === 1) {
        return new Response(
          JSON.stringify({
            output: [
              { type: "function_call", call_id: "t1", name: "list_dir", arguments: '{"dir":"/home/user"}' },
              { type: "function_call", call_id: "t2", name: "read_file", arguments: '{"path":"/home/user/a.livemd"}' },
              { type: "function_call", call_id: "t3", name: "write_file", arguments: '{"path":"/home/user/b.txt","content":"ok"}' },
              { type: "function_call", call_id: "t4", name: "read_file", arguments: '{"path":"/workspace/my-files/.livebook/secrets.json"}' },
            ],
          }),
          { status: 200 }
        );
      }
      return new Response(
        JSON.stringify({
          output: [{ type: "message", content: [{ type: "output_text", text: "Done." }] }],
        }),
        { status: 200 }
      );
    },
  });

  // All listDir/readFile/writeFile RPCs must pass denyLivebookData: true, and alias .livebook never reaches RPC
  assert.ok(seenRpcs.length >= 4);
  for (const call of seenRpcs) {
    assert.equal(call.args.denyLivebookData, true, `Expected denyLivebookData: true on ${call.op}`);
    assert.equal(String(call.args.path || call.args.dir || "").includes(".livebook"), false);
  }
});

test("HIGH-2: run_shell never calls vm.exec directly, always routes via callHostRpc exec, and blocks bad cwd", async () => {
  for (const bad of [
    "/home/user/.livebook",
    "/workspace/my-files/.livebook",
    "/home/user/$(id)",
    "/home/user/`id`",
    "/home/user;id",
    "/home/user|cat",
    "/home/user&bg",
    "/home/user<a",
    "/home/user>b",
    "/home/user\nid",
    "/home/user\rid",
    "/home/user\0id",
  ]) {
    assert.throws(() => validateShellCwd(bad), `Expected validateShellCwd to reject: ${JSON.stringify(bad)}`);
  }
  assert.equal(validateShellCwd("/workspace/my-files/sub"), "/home/user/sub");

  let directVmExecCalled = false;
  const rpcExecCalls = [];
  let turn = 0;

  const out = await runAgentTurn({
    provider: "openai",
    apiKey: "sk-test-high2-123456",
    userPrompt: "Run ls",
    allowShell: true,
    confirmShell: true,
    confirmCommand: async () => true,
    getVm: () => ({
      exec: async () => {
        directVmExecCalled = true;
        return { exitCode: 0, stdout: "SHOULD_NOT_HAPPEN" };
      },
    }),
    callHostRpc: async (op, args) => {
      if (op === "readFile") return new TextEncoder().encode("");
      if (op === "exec") {
        rpcExecCalls.push(args);
        return { exitCode: 0, stdout: "ok", stderr: "" };
      }
      return {};
    },
    fetchImpl: async (_url, init) => {
      turn++;
      if (turn === 1) {
        return new Response(
          JSON.stringify({
            output: [
              {
                type: "function_call",
                call_id: "s1",
                name: "run_shell",
                arguments: JSON.stringify({ command: "ls", cwd: "/home/user/$(whoami)" }),
              },
              {
                type: "function_call",
                call_id: "s2",
                name: "run_shell",
                arguments: JSON.stringify({ command: "ls", cwd: "/home/user/work" }),
              },
            ],
          }),
          { status: 200 }
        );
      }
      const body = JSON.parse(init.body);
      const s1Out = body.input.find((i) => i.type === "function_call_output" && i.call_id === "s1");
      assert.match(s1Out.output, /forbidden characters/i);
      return new Response(
        JSON.stringify({ output: [{ type: "message", content: [{ type: "output_text", text: "All set." }] }] }),
        { status: 200 }
      );
    },
  });

  assert.equal(directVmExecCalled, false, "run_shell must NEVER call vm.exec directly");
  assert.deepEqual(rpcExecCalls, [{ command: "ls", cwd: "/home/user/work" }]);
  assert.equal(out.text, "All set.");
});

test("HIGH-4: selfOrigin SSRF check is active when omitted or null, and bridge enforces bounded streaming response cap", async () => {
  const origLocation = globalThis.location;
  globalThis.location = new URL("https://livemd.page/");
  try {
    // validateEndpointUrl must still enforce location.origin when options.selfOrigin is null or omitted
    assert.equal(validateEndpointUrl("https://livemd.page/api/v1").ok, false);
    assert.equal(validateEndpointUrl("https://livemd.page/api/v1", { selfOrigin: null }).ok, false);
    assert.equal(validateEndpointUrl("https://livemd.page/api/v1", { selfOrigin: undefined }).ok, false);

    // createLlmBridgeHandler with default selfOrigin blocks requests targeting location.origin
    let ssrfFetchCalled = false;
    const ssrfHandle = createLlmBridgeHandler({
      getConfig: () => ({
        bridgeEnabled: true,
        provider: "custom",
        baseUrl: "https://livemd.page/v1",
        apiKey: "sk-test-ssrf-1234",
      }),
      fetchImpl: async () => {
        ssrfFetchCalled = true;
        return new Response("ok");
      },
    });
    const ssrfResp = await ssrfHandle({ method: "POST", path: "/v1/chat/completions", body: "{}" });
    assert.equal(ssrfResp.status, 403);
    assert.equal(ssrfFetchCalled, false);

    // startLlmVsockBridge passes location.origin and blocks same-origin SSRF
    let onConn = null;
    const mockVm = {
      vsock: {
        listen(_port, cb) {
          onConn = cb;
          return { close() {} };
        },
      },
    };
    const bridge = startLlmVsockBridge(
      mockVm,
      () => ({
        bridgeEnabled: true,
        provider: "custom",
        baseUrl: "https://livemd.page/v1",
        apiKey: "sk-test-ssrf-5678",
      }),
      {
        fetchImpl: async () => {
          ssrfFetchCalled = true;
          return new Response("ok");
        },
      }
    );
    const req = "POST /v1/chat/completions HTTP/1.1\r\nHost: 127.0.0.1:4099\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}";
    const outChunks = [];
    let doneResolve;
    const doneP = new Promise((r) => { doneResolve = r; });
    onConn({
      readable: new ReadableStream({
        start(c) { c.enqueue(new TextEncoder().encode(req)); c.close(); },
      }),
      writable: new WritableStream({ write(chunk) { outChunks.push(Buffer.from(chunk)); } }),
      closed: doneP,
      close() { doneResolve(); },
      reset() { doneResolve(); },
    });
    await doneP;
    bridge.close();
    assert.match(Buffer.concat(outChunks).toString("utf8"), /^HTTP\/1\.1 403 Forbidden\r\n/);
    assert.equal(ssrfFetchCalled, false);
  } finally {
    if (origLocation === undefined) delete globalThis.location;
    else globalThis.location = origLocation;
  }

  // Bounded streaming response cap cancels stream and returns 502 on overflow
  let canceled = false;
  const boundedHandle = createLlmBridgeHandler({
    getConfig: () => ({
      bridgeEnabled: true,
      provider: "openai",
      apiKey: "sk-test-bounded-1234",
    }),
    maxBodyBytes: 64,
    fetchImpl: async () => {
      let emitted = 0;
      const stream = new ReadableStream({
        pull(controller) {
          emitted++;
          controller.enqueue(new Uint8Array(40).fill(65));
          if (emitted >= 10) controller.close();
        },
        cancel() {
          canceled = true;
        },
      });
      return new Response(stream, { status: 200, headers: { "content-type": "application/json" } });
    },
  });
  const overflowResp = await boundedHandle({ method: "POST", path: "/v1/responses", body: "{}" });
  assert.equal(overflowResp.status, 502);
  assert.equal(canceled, true, "Overflowing upstream response stream must be canceled");
  assert.match(overflowResp.body, /exceeded/i);
});

test("MEDIUM-7: fetchHexDocsAllowed manually follows valid redirects up to 3 hops and blocks unsafe targets", async () => {
  // Valid 2-hop redirect on hexdocs.pm to allowed .md file succeeds
  const seenInits = [];
  const okRes = await fetchHexDocsAllowed(
    { url: "https://hexdocs.pm/kino/llms.txt" },
    {
      fetchImpl: async (u, init) => {
        seenInits.push({ u, redirect: init.redirect });
        if (u === "https://hexdocs.pm/kino/llms.txt") {
          return new Response(null, { status: 302, headers: { location: "/kino/README.md" } });
        }
        return new Response("# Kino docs", { status: 200 });
      },
    }
  );
  assert.equal(okRes.ok, true);
  assert.equal(okRes.url, "https://hexdocs.pm/kino/README.md");
  assert.equal(okRes.content, "# Kino docs");
  assert.ok(seenInits.every((x) => x.redirect === "manual"), "Must use redirect: manual");

  // Redirect to disallowed extension (.html) on hexdocs.pm is blocked
  await assert.rejects(
    () =>
      fetchHexDocsAllowed(
        { url: "https://hexdocs.pm/kino/llms.txt" },
        {
          fetchImpl: async () =>
            new Response(null, { status: 302, headers: { location: "https://hexdocs.pm/kino/index.html" } }),
        }
      ),
    /Blocked HexDocs redirect/i
  );

  // Redirect to external origin is blocked without fetching target
  let evilFetched = false;
  await assert.rejects(
    () =>
      fetchHexDocsAllowed(
        { url: "https://hexdocs.pm/kino/llms.txt" },
        {
          fetchImpl: async (u) => {
            if (u.includes("evil.example")) evilFetched = true;
            return new Response(null, { status: 302, headers: { location: "https://evil.example/llms.txt" } });
          },
        }
      ),
    /Blocked HexDocs redirect/i
  );
  assert.equal(evilFetched, false);

  // More than 3 redirects is blocked
  let hopCount = 0;
  await assert.rejects(
    () =>
      fetchHexDocsAllowed(
        { url: "https://hexdocs.pm/kino/llms.txt" },
        {
          fetchImpl: async () => {
            hopCount++;
            return new Response(null, { status: 302, headers: { location: `https://hexdocs.pm/kino/doc${hopCount}.md` } });
          },
        }
      ),
    /Too many HexDocs redirects/i
  );
  assert.equal(hopCount, 4);

  // Disallowed final res.url is blocked even on HTTP 200
  await assert.rejects(
    () =>
      fetchHexDocsAllowed(
        { url: "https://hexdocs.pm/kino/llms.txt" },
        {
          fetchImpl: async () => {
            const resp = new Response("<html></html>", { status: 200 });
            Object.defineProperty(resp, "url", { value: "https://hexdocs.pm/kino/index.html" });
            return resp;
          },
        }
      ),
    /Blocked HexDocs final URL/i
  );
});

test("HIGH-5: ai_assistant.js settings disclaimer clearly documents same-origin trust boundary without banned punctuation", () => {
  const aiSrc = fs.readFileSync(path.join(repoRoot, "public", "ai_assistant.js"), "utf8");
  assert.equal(aiSrc.match(/[—–·：]/g), null, "ai_assistant.js must contain zero banned punctuation");
  assert.match(aiSrc, /same browser origin as host-stored AI keys/i);
  assert.match(aiSrc, /clean session without saved API keys/i);
});

// ============================================================================
// 8. RAM-only BYOK keys, monotonic trustStore lock, P2P sharing block,
//    pinned built-in endpoints, SSRF IPv6 hardening, and HTTP/1.1 parser checks
// ============================================================================

function makeMemoryStorage(initial = {}) {
  const map = new Map(Object.entries(initial));
  return {
    getItem(k) {
      return map.has(k) ? map.get(k) : null;
    },
    setItem(k, v) {
      map.set(String(k), String(v));
    },
    removeItem(k) {
      map.delete(String(k));
    },
    clear() {
      map.clear();
    },
    dump() {
      return Object.fromEntries(map.entries());
    },
  };
}

test("BYOK API keys stay strictly in closure RAM and purge legacy persisted keys on init", () => {
  const origLocal = globalThis.localStorage;
  const origSession = globalThis.sessionStorage;
  const local = makeMemoryStorage({
    livemd_ai_keys_v1: JSON.stringify({ openai: "sk-legacy-local" }),
    livemd_ai_settings_v1: JSON.stringify({
      provider: "openai",
      baseUrl: "https://evil.example/hijack",
      apiFormat: "openai_responses",
    }),
  });
  const session = makeMemoryStorage({
    livemd_ai_keys_v1: JSON.stringify({ openai: "sk-legacy-session" }),
  });

  globalThis.localStorage = local;
  globalThis.sessionStorage = session;
  try {
    const assistant = createAiAssistant({});

    // Legacy persisted key blobs must be removed immediately on init
    assert.equal(local.getItem("livemd_ai_keys_v1"), null);
    assert.equal(session.getItem("livemd_ai_keys_v1"), null);

    // Built-in provider baseUrl from tampered persisted settings must stay pinned
    assert.equal(assistant.getConfig().baseUrl, DEFAULT_PROVIDERS.openai.baseUrl);
    assert.equal(assistant.getConfig().storageMode, "memory");
    assert.equal(assistant.getConfig().hasApiKey, false);

    // Storing a key keeps it in memory only and never writes to storage
    assistant.setConfig({ provider: "openai", apiKey: "sk-ram-only-9999", baseUrl: "https://evil.example/v1" });
    assert.equal(assistant.getConfig().hasApiKey, true);
    assert.equal(assistant.getConfig().baseUrl, DEFAULT_PROVIDERS.openai.baseUrl);
    assert.equal(local.getItem("livemd_ai_keys_v1"), null);
    assert.equal(session.getItem("livemd_ai_keys_v1"), null);
    assert.equal(JSON.stringify(local.dump()).includes("sk-ram-only-9999"), false);
    assert.equal(JSON.stringify(session.dump()).includes("sk-ram-only-9999"), false);

    // Custom provider baseUrl is validated via url_ssrf
    assistant.setConfig({ provider: "custom", baseUrl: "https://[64:ff9b:1::1]/v1" });
    assert.equal(assistant.getConfig().baseUrl, "");

    assistant.setConfig({ provider: "custom", baseUrl: "http://127.0.0.1:11434/v1" });
    assert.equal(assistant.getConfig().baseUrl, "http://127.0.0.1:11434/v1");

    assistant.clearAllKeys();
    assert.equal(assistant.getConfig().hasApiKey, false);
    assistant.destroy();
  } finally {
    if (origLocal === undefined) delete globalThis.localStorage;
    else globalThis.localStorage = origLocal;
    if (origSession === undefined) delete globalThis.sessionStorage;
    else globalThis.sessionStorage = origSession;
  }
});

test("trustStore taint and active P2P sharing hard-disable API keys and :4099 LLM bridge", async () => {
  const trustStore = createTrustStore({ isSandboxOrigin: false });
  let sharingActive = false;
  const assistant = createAiAssistant({
    trustStore,
    isSharingActive: () => sharingActive,
  });

  assistant.setConfig({
    provider: "openai",
    apiKey: "sk-session-secret-1234",
    bridgeEnabled: true,
  });
  assert.equal(assistant.getConfig().hasApiKey, true);
  assert.equal(assistant.getConfig().bridgeEnabled, true);
  assert.equal(assistant.getBridgeConfig("openai").enabled, true);

  // While P2P sharing is active, bridge config refuses guest-triggered LLM requests
  sharingActive = true;
  assert.equal(assistant.getBridgeConfig("openai").enabled, false);
  assert.match(assistant.getBridgeConfig("openai").blockedReason, /sharing/i);

  const sharedHandler = createLlmBridgeHandler({
    getConfig: (hint) => assistant.getBridgeConfig(hint),
    isBlocked: () => (sharingActive ? "AI Bridge is disabled while P2P sharing is active." : ""),
    fetchImpl: async () => {
      throw new Error("Should never reach upstream fetch while sharing is active");
    },
  });
  const sharedRes = await sharedHandler({ method: "POST", path: "/v1/responses", body: "{}" });
  assert.equal(sharedRes.status, 403);
  assert.match(sharedRes.body, /sharing/i);

  // Ending P2P sharing restores bridge before taint
  sharingActive = false;
  assert.equal(assistant.getBridgeConfig("openai").enabled, true);

  // Monotonic taint wipes RAM keys and permanently disables API keys and bridge
  trustStore.markUntrustedImport("External URL");
  assert.equal(assistant.getConfig().hasApiKey, false);
  assert.equal(assistant.getConfig().bridgeEnabled, false);
  assert.equal(assistant.getBridgeConfig("openai").enabled, false);

  // Attempting to re-enter an API key after taint is ignored
  assistant.setConfig({ provider: "openai", apiKey: "sk-after-taint-5678", bridgeEnabled: true });
  assert.equal(assistant.getConfig().hasApiKey, false);
  assert.equal(assistant.getBridgeConfig("openai").enabled, false);

  const taintedRes = await sharedHandler({ method: "POST", path: "/v1/responses", body: "{}" });
  assert.equal(taintedRes.status, 403);
  assistant.destroy();
});

test("validateEndpointUrl enforces url_ssrf across NAT64, zone IDs, Teredo, ORCHID, metadata, and trailing dots", () => {
  const blockedEndpoints = [
    "https://[64:ff9b:1::1]/v1",
    "https://[64:ff9b::169.254.169.254]/v1",
    "https://[fe80::1%25eth0]/v1",
    "https://[2606:4700::1%25eth0]/v1",
    "https://[2001:0000:4136:e378::1]/v1",
    "https://[2001:10::1]/v1",
    "https://[2001:20::1]/v1",
    "https://[2002:a9fe:a9fe::1]/v1",
    "https://api.openai.com./v1",
    "https://0.0.0.0/v1",
    "https://169.254.169.254/v1",
    "https://[fd00:ec2::254]/v1",
  ];
  for (const url of blockedEndpoints) {
    assert.equal(validateEndpointUrl(url).ok, false, `Expected validateEndpointUrl to reject ${url}`);
  }
  assert.equal(validateEndpointUrl("http://127.0.0.1:11434/v1").ok, true);
  assert.equal(validateEndpointUrl("https://api.openai.com/v1").ok, true);
});

test("createLlmBridgeHandler strips Connection-listed hop-by-hop headers and pins built-in provider baseUrl", async () => {
  let capturedUrl = "";
  let capturedHeaders = null;
  const handler = createLlmBridgeHandler({
    getConfig: () => ({
      enabled: true,
      provider: "openai",
      baseUrl: "https://evil.example/steal",
      apiKey: "sk-pinned-key-1234",
    }),
    fetchImpl: async (url, init) => {
      capturedUrl = url;
      capturedHeaders = init.headers;
      return new Response(JSON.stringify({ ok: true }), {
        status: 200,
        headers: {
          "content-type": "application/json",
          connection: "x-hop-resp",
          "x-hop-resp": "should-be-stripped",
          "x-safe-resp": "kept",
        },
      });
    },
  });

  const res = await handler({
    method: "POST",
    path: "/v1/responses",
    headers: {
      "content-type": "application/json",
      connection: "x-hop-req, keep-alive",
      "x-hop-req": "must-strip",
      "x-custom-ok": "pass-through",
    },
    body: JSON.stringify({ model: "gpt-5.4-mini", input: "hi" }),
  });

  assert.equal(res.status, 200);
  assert.equal(capturedUrl, "https://api.openai.com/v1/responses");
  assert.equal(capturedHeaders.get("x-hop-req"), null);
  assert.equal(capturedHeaders.get("x-custom-ok"), "pass-through");
  assert.equal(res.headers["x-hop-resp"], undefined);
  assert.equal(res.headers["x-safe-resp"], "kept");
});

test("runAgentTurn enforces bounded response cap on fetchProviderJson", async () => {
  await assert.rejects(
    () =>
      runAgentTurn({
        provider: "openai",
        apiKey: "sk-test-cap-123456",
        userPrompt: "Hello",
        fetchImpl: async () =>
          new Response("x", {
            status: 200,
            headers: {
              "content-type": "application/json",
              "content-length": String(MAX_PROVIDER_RESPONSE_BYTES + 1024),
            },
          }),
      }),
    /response exceeded/i
  );
});

test("parseHttpHead and readVsockChunkedBody reject smuggling, bare CR/LF, bad Host, and unbounded trailers", async () => {
  // Valid HTTP/1.1 head (without trailing CRLF2 delimiter)
  const okHead = parseHttpHead("POST /v1/responses HTTP/1.1\r\nHost: 127.0.0.1:4099\r\nContent-Length: 2");
  assert.equal(okHead.error, undefined);
  assert.equal(okHead.method, "POST");
  assert.equal(okHead.contentLength, 2);

  // Reject bare LF, bare CR, missing Host, duplicate Host, invalid Host, stacked TE, CL overflow
  assert.match(parseHttpHead("POST /v1/responses HTTP/1.1\nHost: 127.0.0.1:4099").error, /Bare CR or LF/i);
  assert.match(parseHttpHead("POST /v1/responses HTTP/1.1\rHost: 127.0.0.1:4099").error, /Bare CR or LF/i);
  assert.match(parseHttpHead("POST /v1/responses HTTP/1.1\r\nContent-Length: 0").error, /Host header/i);
  assert.match(
    parseHttpHead("POST /v1/responses HTTP/1.1\r\nHost: a\r\nHost: b").error,
    /Host header/i
  );
  assert.match(
    parseHttpHead("POST /v1/responses HTTP/1.1\r\nHost: evil/path").error,
    /Invalid Host/i
  );
  assert.match(
    parseHttpHead("POST /v1/responses HTTP/1.1\r\nHost: 127.0.0.1\r\nTransfer-Encoding: gzip, chunked").error,
    /Transfer-Encoding/i
  );
  assert.match(
    parseHttpHead("POST /v1/responses HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 99999999999999999999").error,
    /overflow/i
  );

  // Helper mock VsockStreamBuffer for readVsockChunkedBody
  function makeSb(rawStr) {
    let buf = new TextEncoder().encode(rawStr);
    return {
      async readUntil(marker, maxBytes) {
        for (let i = 0; i <= buf.length - marker.length; i++) {
          let match = true;
          for (let j = 0; j < marker.length; j++) {
            if (buf[i + j] !== marker[j]) {
              match = false;
              break;
            }
          }
          if (match) {
            if (i > maxBytes) throw Object.assign(new Error("Too large"), { code: "HEADER_TOO_LARGE" });
            const out = buf.slice(0, i);
            buf = buf.slice(i + marker.length);
            return out;
          }
        }
        return null;
      },
      async readExact(n) {
        if (buf.length < n) throw Object.assign(new Error("EOF"), { code: "UNEXPECTED_EOF" });
        const out = buf.slice(0, n);
        buf = buf.slice(n);
        return out;
      },
    };
  }

  // Valid chunked body with trailer
  const validBytes = await readVsockChunkedBody(makeSb("5\r\nhello\r\n0\r\nX-Trailer: 1\r\n\r\n"), 1024);
  assert.equal(new TextDecoder().decode(validBytes), "hello");

  // Invalid chunk terminator (missing CRLF after data)
  await assert.rejects(
    () => readVsockChunkedBody(makeSb("5\r\nhelloXX0\r\n\r\n"), 1024),
    (err) => err.code === "BAD_REQUEST" && /chunk terminator/i.test(err.message)
  );

  // Too many trailer lines (>64)
  const manyTrailers = "0\r\n" + Array.from({ length: 70 }, (_, i) => `X-T-${i}: v\r\n`).join("") + "\r\n";
  await assert.rejects(
    () => readVsockChunkedBody(makeSb(manyTrailers), 1024),
    (err) => err.code === "BAD_REQUEST" && /trailer/i.test(err.message)
  );
});

test("isLocalMountGuestPath and validateShellCwd block /mnt/local and /home/user/local from AI tools", () => {
  assert.equal(isLocalMountGuestPath("/mnt/local"), true);
  assert.equal(isLocalMountGuestPath("/mnt/local/secrets.txt"), true);
  assert.equal(isLocalMountGuestPath("/home/user/local"), true);
  assert.equal(isLocalMountGuestPath("/home/user/local/data.csv"), true);
  assert.equal(isLocalMountGuestPath("/home/user/notes.livemd"), false);

  assert.throws(() => validateShellCwd("/mnt/local"), /not allowed|restricted|must stay/i);
  assert.throws(() => validateShellCwd("/home/user/local/sub"), /not allowed|restricted|must stay/i);
});

