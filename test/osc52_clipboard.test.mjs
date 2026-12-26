import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import vm from "node:vm";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, "..");
const APP_JS_PATH = path.join(REPO_ROOT, "public", "app.js");
const appSrc = fs.readFileSync(APP_JS_PATH, "utf8");

function extractOsc52Block(source) {
  const start = source.indexOf("const OSC52_MAX_B64_LEN");
  assert.notEqual(start, -1, "Missing OSC52 constants in public/app.js");
  const end = source.indexOf("async function createTerminalTab(", start);
  assert.ok(end > start, "Missing createTerminalTab boundary after handleOsc52Clipboard");
  return source.slice(start, end);
}

test("Exp 5 livemd.page sets clipboard iframe allow attribute and registers write-only OSC 52 without extra bloat", () => {
  assert.ok(
    appSrc.includes('livebookIframe.allow = "clipboard-read; clipboard-write"'),
    "Livebook iframe must allow clipboard-read and clipboard-write"
  );
  assert.ok(
    appSrc.includes("term.parser?.registerOscHandler") && appSrc.includes("registerOscHandler(52,"),
    "createTerminalTab must register OSC 52 handler"
  );
  // Ensure zero AI/MCP/CDP bloat was introduced into livemd.page
  assert.equal(appSrc.includes("mcp_tools"), false);
  assert.equal(appSrc.includes("cdp_screenshot"), false);
  assert.equal(appSrc.includes("vm_search_files"), false);
  assert.equal(appSrc.includes("mix_task"), false);
});

test("Exp 5 livemd.page OSC 52 handler writes UTF-8 when focused, blocks ? read queries, caps at 64 KiB, and drops unfocused writes", () => {
  const blockSrc = extractOsc52Block(appSrc);
  const writes = [];
  let readAttempts = 0;
  let focused = true;
  let visState = "visible";
  let atobCalls = 0;

  const sandbox = {
    Uint8Array,
    TextDecoder,
    Promise,
    atob: (s) => {
      atobCalls += 1;
      return globalThis.atob(s);
    },
    document: {
      get visibilityState() {
        return visState;
      },
      hasFocus: () => focused,
    },
    navigator: {
      clipboard: {
        writeText: async (txt) => {
          writes.push(txt);
        },
        readText: async () => {
          readAttempts += 1;
          return "SECRET_CLIPBOARD";
        },
      },
    },
  };
  vm.runInNewContext(blockSrc, sandbox);
  assert.equal(typeof sandbox.handleOsc52Clipboard, "function");

  const sample = "hello livemd.page 🎉 こんにちは";
  const b64 = Buffer.from(sample, "utf8").toString("base64");

  // 1. Valid writes for c, p, and empty selection targets when focused & active
  assert.equal(sandbox.handleOsc52Clipboard(`c;${b64}`, () => true), true);
  assert.equal(sandbox.handleOsc52Clipboard(`p;${b64}`, () => true), true);
  assert.equal(sandbox.handleOsc52Clipboard(`;${b64}`, () => true), true);
  assert.deepEqual(writes, [sample, sample, sample]);

  // 2. Hard security invariant: "?" read queries strictly blocked
  writes.length = 0;
  for (const q of ["c;?", "p;?", ";?", "cp;?"]) {
    assert.equal(sandbox.handleOsc52Clipboard(q, () => true), true);
  }
  assert.equal(readAttempts, 0, "OSC 52 must NEVER read clipboard");
  assert.equal(writes.length, 0);

  // 3. Invalid selections and malformed payloads rejected
  for (const bad of [`s;${b64}`, `0;${b64}`, "c;", "missing_sep", "c;@@@"]) {
    assert.equal(sandbox.handleOsc52Clipboard(bad, () => true), true);
  }
  assert.equal(writes.length, 0);

  // 4. Exact 64 KiB allowed; 65537 bytes rejected after decode; >87384 base64 rejected BEFORE atob
  const ok64k = Buffer.from("B".repeat(65536), "utf8").toString("base64");
  assert.equal(sandbox.handleOsc52Clipboard(`c;${ok64k}`, () => true), true);
  assert.equal(writes.length, 1);
  assert.equal(writes[0].length, 65536);

  writes.length = 0;
  const over64kByOne = Buffer.from("B".repeat(65537), "utf8").toString("base64");
  assert.equal(sandbox.handleOsc52Clipboard(`c;${over64kByOne}`, () => true), true);
  assert.equal(writes.length, 0);

  const prevAtob = atobCalls;
  const huge = Buffer.from("B".repeat(70000), "utf8").toString("base64");
  assert.equal(sandbox.handleOsc52Clipboard(`c;${huge}`, () => true), true);
  assert.equal(atobCalls, prevAtob, "Oversized base64 payload must be rejected before calling atob");
  assert.equal(writes.length, 0);

  // 5. Unfocused tab, hidden tab, or inactive terminal drops writes
  focused = false;
  assert.equal(sandbox.handleOsc52Clipboard(`c;${b64}`, () => true), true);
  assert.equal(writes.length, 0);

  focused = true;
  visState = "hidden";
  assert.equal(sandbox.handleOsc52Clipboard(`c;${b64}`, () => true), true);
  assert.equal(writes.length, 0);

  visState = "visible";
  assert.equal(sandbox.handleOsc52Clipboard(`c;${b64}`, () => false), true);
  assert.equal(writes.length, 0);
});
