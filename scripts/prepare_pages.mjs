import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const rootDir = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const srcDir = path.join(rootDir, "node_modules", "unkernel", "dist");
const dstDir = path.join(rootDir, "public", "unkernel", "dist");

if (!fs.existsSync(srcDir)) {
  console.error(`Missing ${srcDir}. Run "npm install" first.`);
  process.exit(1);
}

fs.rmSync(dstDir, { recursive: true, force: true });
fs.mkdirSync(dstDir, { recursive: true });
fs.cpSync(srcDir, dstDir, { recursive: true });

const files = fs.readdirSync(dstDir);
console.log(`[prepare_pages] copied unkernel/dist (${files.length} entries) -> public/unkernel/dist`);

const fzstdSrc = path.join(rootDir, "node_modules", "fzstd", "esm", "index.mjs");
const fzstdDst = path.join(rootDir, "public", "vendor", "fzstd.mjs");
if (!fs.existsSync(fzstdSrc)) {
  console.error(`Missing ${fzstdSrc}. Run "npm install" first.`);
  process.exit(1);
}
fs.mkdirSync(path.dirname(fzstdDst), { recursive: true });
fs.copyFileSync(fzstdSrc, fzstdDst);
console.log(`[prepare_pages] copied fzstd -> public/vendor/fzstd.mjs`);
