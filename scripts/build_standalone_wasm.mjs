#!/usr/bin/env node
// ============================================================================
// Build Standalone Pre-Patched, Initrd-Stripped Unkernel Wasm Binaries
//
// Produces
//   dist/unkernel-smp.wasm (+ .br, .gz) pre-patched SMP kernel (4c/8c)
//   dist/unkernel-up.wasm  (+ .br, .gz) standalone UP kernel (1c / no-SAB)
//   dist/unkernel-wasm-metadata.json    SHA-256 checksums and artifact sizes
//
// Strips custom sections not needed for snapshot restore
//   - unkernel.initrd (~1.54 MiB)
//   - name (~335 KiB debug symbols)
//   - unkernel.kernel.smp.kwpatch (~2.16 MiB SMP binary delta)
// Preserves required custom sections
//   - target_features (memory64 / atomics detection)
//   - unkernel.datadisk (bundled ext4 template for OPFS /data disk)
//   - unkernel.cmdline (default kernel command line)
// ============================================================================

import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import zlib from "node:zlib";
import { performance } from "node:perf_hooks";
import { fileURLToPath, pathToFileURL } from "node:url";

const rootDir = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");

export const STRIP_SECTIONS = new Set([
  "unkernel.initrd",
  "name",
  "unkernel.kernel.smp.kwpatch",
]);

const textDecoder = new TextDecoder();

export function sha256Hex(bytes) {
  return crypto.createHash("sha256").update(bytes).digest("hex");
}

export function verifyWasmHeader(bytes, label = "wasm") {
  if (
    bytes.byteLength < 8 ||
    bytes[0] !== 0x00 ||
    bytes[1] !== 0x61 ||
    bytes[2] !== 0x73 ||
    bytes[3] !== 0x6d ||
    bytes[4] !== 0x01 ||
    bytes[5] !== 0x00 ||
    bytes[6] !== 0x00 ||
    bytes[7] !== 0x00
  ) {
    throw new Error(`${label} invalid WebAssembly magic/version header`);
  }
}

function readLebU32(bytes, offset, end) {
  let value = 0;
  let shift = 0;
  let p = offset;
  while (p < end) {
    const b = bytes[p++];
    if (shift === 28 && (b & 0xf0) !== 0) {
      throw new Error("Invalid LEB128 u32 overflow in Wasm binary");
    }
    value |= (b & 0x7f) << shift;
    if ((b & 0x80) === 0) {
      return [value >>> 0, p];
    }
    shift += 7;
    if (shift >= 35) throw new Error("Invalid LEB128 integer in Wasm binary");
  }
  throw new Error("Truncated LEB128 integer in Wasm binary");
}

export function parseWasmSections(bytes) {
  verifyWasmHeader(bytes, "input");
  const sections = [];
  let p = 8;
  while (p < bytes.byteLength) {
    const start = p;
    const id = bytes[p++];
    const [size, payloadStart] = readLebU32(bytes, p, bytes.byteLength);
    const end = payloadStart + size;
    if (end > bytes.byteLength) {
      throw new Error(`Truncated Wasm section id=${id} at offset ${start}`);
    }
    let name = null;
    if (id === 0) {
      const [nameLen, nameStart] = readLebU32(bytes, payloadStart, end);
      if (nameStart + nameLen > end) {
        throw new Error(`Truncated custom section name at offset ${start}`);
      }
      name = textDecoder.decode(bytes.subarray(nameStart, nameStart + nameLen));
    }
    sections.push({ id, start, payloadStart, end, name });
    p = end;
  }
  return sections;
}

export function stripCustomSections(bytes, stripSet = STRIP_SECTIONS) {
  const sections = parseWasmSections(bytes);
  const kept = [bytes.subarray(0, 8)];
  const stripped = [];

  for (const sec of sections) {
    if (sec.id === 0 && sec.name !== null && stripSet.has(sec.name)) {
      stripped.push({ name: sec.name, bytes: sec.end - sec.start });
      continue;
    }
    kept.push(bytes.subarray(sec.start, sec.end));
  }

  let totalLen = 0;
  for (const part of kept) totalLen += part.byteLength;
  const out = new Uint8Array(totalLen);
  let off = 0;
  for (const part of kept) {
    out.set(part, off);
    off += part.byteLength;
  }
  return { bytes: out, stripped };
}

export function hasTargetFeature(mod, featureName) {
  const secs = WebAssembly.Module.customSections(mod, "target_features");
  if (!secs.length) return false;
  const b = new Uint8Array(secs[0]);
  let [count, p] = readLebU32(b, 0, b.byteLength);
  for (let i = 0; i < count && p < b.byteLength; i++) {
    const prefix = String.fromCharCode(b[p++]);
    let len;
    [len, p] = readLebU32(b, p, b.byteLength);
    if (p + len > b.byteLength) {
      throw new Error("Truncated target_features entry in Wasm binary");
    }
    const name = textDecoder.decode(b.subarray(p, p + len));
    p += len;
    if (name === featureName) return prefix !== "-";
  }
  return false;
}

function writeFileAtomic(targetPath, data) {
  const tmpPath = `${targetPath}.tmp.${process.pid}`;
  try {
    fs.writeFileSync(tmpPath, data);
    fs.renameSync(tmpPath, targetPath);
  } catch (err) {
    try { fs.unlinkSync(tmpPath); } catch {}
    throw err;
  }
}

async function validateAndWrite(outDir, label, wasmBytes, expectAtomics) {
  verifyWasmHeader(wasmBytes, label);
  if (!WebAssembly.validate(wasmBytes)) {
    throw new Error(`${label} WebAssembly.validate() returned false`);
  }
  const mod = await WebAssembly.compile(wasmBytes);

  for (const forbidden of STRIP_SECTIONS) {
    if (WebAssembly.Module.customSections(mod, forbidden).length !== 0) {
      throw new Error(`${label} expected custom section "${forbidden}" to be stripped`);
    }
  }
  if (WebAssembly.Module.customSections(mod, "unkernel.datadisk").length !== 1) {
    throw new Error(`${label} missing required custom section "unkernel.datadisk"`);
  }
  if (WebAssembly.Module.customSections(mod, "unkernel.cmdline").length !== 1) {
    throw new Error(`${label} missing required custom section "unkernel.cmdline"`);
  }
  if (WebAssembly.Module.customSections(mod, "target_features").length !== 1) {
    throw new Error(`${label} missing required custom section "target_features"`);
  }
  const atomics = hasTargetFeature(mod, "atomics");
  if (atomics !== expectAtomics) {
    throw new Error(`${label} expected atomics=${expectAtomics}, got ${atomics}`);
  }

  const outPath = path.join(outDir, label);
  const brPath = `${outPath}.br`;
  const gzPath = `${outPath}.gz`;

  writeFileAtomic(outPath, wasmBytes);

  const tBr = performance.now();
  const brBytes = zlib.brotliCompressSync(wasmBytes, {
    params: {
      [zlib.constants.BROTLI_PARAM_QUALITY]: 9,
      [zlib.constants.BROTLI_PARAM_MODE]: zlib.constants.BROTLI_MODE_GENERIC,
      [zlib.constants.BROTLI_PARAM_SIZE_HINT]: wasmBytes.byteLength,
    },
  });
  const brMs = Math.round(performance.now() - tBr);
  writeFileAtomic(brPath, brBytes);

  const tGz = performance.now();
  const gzBytes = zlib.gzipSync(wasmBytes, { level: 9 });
  const gzMs = Math.round(performance.now() - tGz);
  writeFileAtomic(gzPath, gzBytes);

  return {
    label,
    outPath,
    rawBytes: wasmBytes.byteLength,
    rawSha256: sha256Hex(wasmBytes),
    brBytes: brBytes.byteLength,
    brSha256: sha256Hex(brBytes),
    gzBytes: gzBytes.byteLength,
    gzSha256: sha256Hex(gzBytes),
    brMs,
    gzMs,
    atomics,
    memory64: hasTargetFeature(mod, "memory64"),
  };
}

function fmtMiB(bytes) {
  return `${(bytes / 1048576).toFixed(2)} MiB (${bytes.toLocaleString()} B)`;
}

function resolveDefaultSrcPath() {
  if (process.env.UNKERNEL_WASM_SRC) return path.resolve(process.env.UNKERNEL_WASM_SRC);
  const candidates = [
    process.env.UNKERNEL_DIST_DIR ? path.join(process.env.UNKERNEL_DIST_DIR, "unkernel.wasm") : null,
    process.env.UNKERNEL_DIR ? path.join(process.env.UNKERNEL_DIR, "dist", "unkernel.wasm") : null,
    path.join(rootDir, "node_modules", "unkernel", "dist", "unkernel.wasm"),
    path.join(rootDir, "public", "unkernel", "dist", "unkernel.wasm"),
  ].filter(Boolean);
  for (const p of candidates) {
    if (fs.existsSync(p)) return p;
  }
  return path.join(rootDir, "node_modules", "unkernel", "dist", "unkernel.wasm");
}

function resolveCoreModulePath(srcPath, explicitCore = null) {
  const candidates = [
    explicitCore ? path.resolve(explicitCore) : null,
    path.join(path.dirname(srcPath), "_chunks", "core.mjs"),
    path.join(rootDir, "node_modules", "unkernel", "dist", "_chunks", "core.mjs"),
    path.join(rootDir, "public", "unkernel", "dist", "_chunks", "core.mjs"),
  ].filter(Boolean);
  for (const p of candidates) {
    if (fs.existsSync(p)) return p;
  }
  throw new Error(`Missing unkernel _chunks/core.mjs (checked ${candidates.join(", ")})`);
}

export function parseCliArgs(argv) {
  let src = null;
  let outDir = process.env.OUT_DIR ? path.resolve(process.env.OUT_DIR) : path.join(rootDir, "dist");
  let core = null;
  let smpOnly = false;

  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === "--src") {
      src = path.resolve(argv[++i] || "");
    } else if (arg.startsWith("--src=")) {
      src = path.resolve(arg.slice("--src=".length));
    } else if (arg === "--out") {
      outDir = path.resolve(argv[++i] || "");
    } else if (arg.startsWith("--out=")) {
      outDir = path.resolve(arg.slice("--out=".length));
    } else if (arg === "--core") {
      core = path.resolve(argv[++i] || "");
    } else if (arg.startsWith("--core=")) {
      core = path.resolve(arg.slice("--core=".length));
    } else if (arg === "--smp-only") {
      smpOnly = true;
    } else if (arg === "-h" || arg === "--help") {
      return { help: true };
    } else {
      throw new Error(`Unknown CLI argument "${arg}"`);
    }
  }
  return { help: false, src, outDir, core, smpOnly };
}

export async function buildStandaloneWasm({
  src = null,
  outDir = path.join(rootDir, "dist"),
  core = null,
  smpOnly = false,
} = {}) {
  const t0 = performance.now();
  const bundleWasmPath = src ? path.resolve(src) : resolveDefaultSrcPath();
  if (!fs.existsSync(bundleWasmPath)) {
    throw new Error(`Missing bundled kernel Wasm at ${bundleWasmPath}`);
  }
  const coreModulePath = resolveCoreModulePath(bundleWasmPath, core);
  fs.mkdirSync(outDir, { recursive: true });

  const { smpKernelFromBundle } = await import(pathToFileURL(coreModulePath).href);
  if (typeof smpKernelFromBundle !== "function") {
    throw new Error(`smpKernelFromBundle not exported by ${coreModulePath}`);
  }

  const bundleBuf = fs.readFileSync(bundleWasmPath);
  const bundleBytes = new Uint8Array(bundleBuf.buffer, bundleBuf.byteOffset, bundleBuf.byteLength);
  const sourceSha256 = sha256Hex(bundleBytes);
  console.log(
    `[build_standalone_wasm] Source bundle ${fmtMiB(bundleBytes.byteLength)} (sha256 ${sourceSha256.slice(0, 16)}...)`
  );

  // 1. Pre-patched SMP kernel (4c/8c)
  const tPatch = performance.now();
  const smpRaw = await smpKernelFromBundle(bundleBytes);
  if (!smpRaw) {
    throw new Error("smpKernelFromBundle() returned undefined (no SMP patch found in bundle)");
  }
  const patchMs = Math.round(performance.now() - tPatch);
  const { bytes: smpStripped, stripped: smpRemoved } = stripCustomSections(smpRaw, STRIP_SECTIONS);
  console.log(
    `[build_standalone_wasm] SMP patched in ${patchMs} ms; stripped ${smpRemoved
      .map((s) => `${s.name}=${(s.bytes / 1024).toFixed(1)}KiB`)
      .join(", ")}`
  );

  const artifacts = [];
  const smpInfo = await validateAndWrite(outDir, "unkernel-smp.wasm", smpStripped, true);
  artifacts.push(smpInfo);

  // 2. Standalone UP kernel (1c / no-SAB)
  if (!smpOnly) {
    const { bytes: upStripped, stripped: upRemoved } = stripCustomSections(bundleBytes, STRIP_SECTIONS);
    console.log(
      `[build_standalone_wasm] UP stripped ${upRemoved
        .map((s) => `${s.name}=${(s.bytes / 1024).toFixed(1)}KiB`)
        .join(", ")}`
    );
    const upInfo = await validateAndWrite(outDir, "unkernel-up.wasm", upStripped, false);
    artifacts.push(upInfo);
  }

  const metadata = {
    generatedAt: new Date().toISOString(),
    sourcePath: path.basename(bundleWasmPath),
    sourceBytes: bundleBytes.byteLength,
    sourceSha256,
    strippedSections: Array.from(STRIP_SECTIONS),
    artifacts: Object.fromEntries(
      artifacts.map((info) => [
        info.label,
        {
          raw: { file: info.label, bytes: info.rawBytes, sha256: info.rawSha256 },
          br: { file: `${info.label}.br`, bytes: info.brBytes, sha256: info.brSha256 },
          gz: { file: `${info.label}.gz`, bytes: info.gzBytes, sha256: info.gzSha256 },
          atomics: info.atomics,
          memory64: info.memory64,
        },
      ])
    ),
  };

  const metadataPath = path.join(outDir, "unkernel-wasm-metadata.json");
  writeFileAtomic(metadataPath, JSON.stringify(metadata, null, 2) + "\n");

  for (const info of artifacts) {
    console.log(
      `  -> ${info.label} raw=${fmtMiB(info.rawBytes)} sha256=${info.rawSha256.slice(0, 16)} | br=${fmtMiB(info.brBytes)} (${info.brMs}ms) | gz=${fmtMiB(info.gzBytes)} (${info.gzMs}ms) | atomics=${info.atomics}, memory64=${info.memory64}`
    );
  }
  console.log(`[build_standalone_wasm] Metadata written to ${metadataPath}`);
  console.log(`[build_standalone_wasm] Done in ${Math.round(performance.now() - t0)} ms`);

  return { metadataPath, metadata, artifacts };
}

const isMainEntry =
  typeof process !== "undefined" &&
  process.argv[1] &&
  path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);

if (isMainEntry) {
  try {
    const parsed = parseCliArgs(process.argv.slice(2));
    if (parsed.help) {
      console.log("Usage node scripts/build_standalone_wasm.mjs [--src <path>] [--out <dir>] [--core <path>] [--smp-only]");
      process.exit(0);
    }
    await buildStandaloneWasm(parsed);
  } catch (err) {
    console.error("[build_standalone_wasm] FAILED", err?.message || err);
    process.exit(1);
  }
}
