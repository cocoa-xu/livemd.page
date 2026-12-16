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
