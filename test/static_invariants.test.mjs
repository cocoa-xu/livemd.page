import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, "..");

function walkJs(dir, out = []) {
  if (!fs.existsSync(dir)) return out;
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      if (
        entry.name === "vendor" ||
        entry.name === "unkernel" ||
        entry.name === "node_modules" ||
        entry.name === "dist"
      ) {
        continue;
      }
      walkJs(full, out);
    } else if (entry.isFile() && /\.(?:m?js)$/.test(entry.name)) {
      out.push(full);
    }
  }
  return out.sort();
}

test("all public browser modules and edge workers have zero DOM/eval XSS sinks and zero node builtin imports", () => {
  const publicFiles = walkJs(path.join(ROOT, "public"));
  const workerFiles = ["site-worker.js", "share-worker.js"]
    .map((f) => path.join(ROOT, f))
    .filter((f) => fs.existsSync(f));
  const files = [...publicFiles, ...workerFiles];

  assert.ok(files.length >= 15, `Expected at least 15 JS files, found ${files.length}`);

  const forbiddenDomSinks = [
    /\binnerHTML\b/,
    /\bouterHTML\b/,
    /\binsertAdjacentHTML\b/,
    /\bdocument\.write\b/,
    /\bnew\s+Function\b/,
    /(?<![A-Za-z0-9_.$])eval\s*\(/,
  ];
  const nodeBuiltinImport = /\bfrom\s+["']node:/;

  for (const file of files) {
    const rel = path.relative(ROOT, file);
    const src = fs.readFileSync(file, "utf8");
    for (const re of forbiddenDomSinks) {
      assert.equal(re.test(src), false, `Forbidden DOM or eval sink (${re}) found in ${rel}`);
    }
    if (rel.startsWith("public/") || rel.startsWith(`public${path.sep}`)) {
      assert.equal(nodeBuiltinImport.test(src), false, `Node builtin import found in browser module ${rel}`);
    }
  }
});

test("core frontend modules and edge workers contain zero banned unicode punctuation", () => {
  const checkedFiles = [
    "public/url_ssrf.js",
    "public/trust_store.js",
    "public/ai_assistant.js",
    "public/export_import.js",
    "public/app.js",
    "public/config.js",
    "public/opfs_snap_cache.js",
    "public/session.js",
    "public/share_viewer.js",
    "public/sw.js",
    "public/index.html",
    "public/share.html",
    "site-worker.js",
    "share-worker.js",
  ];
  const bannedPunct = /[\u2013\u2014\u00b7\uff1a]/;

  for (const rel of checkedFiles) {
    const full = path.join(ROOT, rel);
    if (!fs.existsSync(full)) continue;
    const src = fs.readFileSync(full, "utf8");
    assert.equal(bannedPunct.test(src), false, `Banned unicode punctuation found in ${rel}`);
  }
});
