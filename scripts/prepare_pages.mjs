import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const rootDir = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const siblingUnkernel = path.resolve(rootDir, "../unkernel/dist");
const nmUnkernel = path.join(rootDir, "node_modules", "unkernel", "dist");
const srcDir = process.env.UNKERNEL_DIST_DIR
  ? path.resolve(process.env.UNKERNEL_DIST_DIR)
  : process.env.UNKERNEL_DIR
  ? path.resolve(process.env.UNKERNEL_DIR, "dist")
  : fs.existsSync(path.join(siblingUnkernel, "web.mjs"))
  ? siblingUnkernel
  : nmUnkernel;
const dstDir = path.join(rootDir, "public", "unkernel", "dist");

const EXCLUDED_UNKERNEL_FILES = new Set([
  "cli.mjs",
  "node.mjs",
  "_chunks/node.mjs",
  "kwvk-naga.wasm",
  "virgl.wasm",
  "virgl.mjs",
  "unkernel-up.wasm",
  "unkernel-smp.wasm",
]);

function shouldCopyUnkernelEntry(srcPath) {
  const rel = path.relative(srcDir, srcPath).split(path.sep).join("/");
  if (!rel) return true;
  if (EXCLUDED_UNKERNEL_FILES.has(rel)) return false;
  if (rel.endsWith(".d.mts") || rel.endsWith(".d.ts") || rel.endsWith(".map") || rel.endsWith(".DS_Store")) {
    return false;
  }
  return true;
}

if (!fs.existsSync(srcDir)) {
  console.error(`Missing ${srcDir}. Run "npm install" or set UNKERNEL_DIR first.`);
  process.exit(1);
}

fs.rmSync(dstDir, { recursive: true, force: true });
fs.mkdirSync(dstDir, { recursive: true });
fs.cpSync(srcDir, dstDir, {
  recursive: true,
  filter: (src) => shouldCopyUnkernelEntry(src),
});

let fileCount = 0;
let totalBytes = 0;
function walkCount(dir) {
  for (const ent of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, ent.name);
    if (ent.isDirectory()) walkCount(full);
    else {
      fileCount++;
      totalBytes += fs.statSync(full).size;
    }
  }
}
walkCount(dstDir);
console.log(
  `[prepare_pages] copied ${srcDir} -> public/unkernel/dist (${fileCount} files, ${(totalBytes / 1048576).toFixed(2)} MB, dead CLI/Node/GPU assets stripped)`
);

const fzstdSrc = path.join(rootDir, "node_modules", "fzstd", "esm", "index.mjs");
const fzstdDst = path.join(rootDir, "public", "vendor", "fzstd.mjs");
if (!fs.existsSync(fzstdSrc)) {
  console.error(`Missing ${fzstdSrc}. Run "npm install" first.`);
  process.exit(1);
}
fs.mkdirSync(path.dirname(fzstdDst), { recursive: true });
fs.copyFileSync(fzstdSrc, fzstdDst);
console.log(`[prepare_pages] copied fzstd -> public/vendor/fzstd.mjs`);
