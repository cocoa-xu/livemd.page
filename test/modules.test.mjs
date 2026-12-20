import test from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { spawnSync } from "node:child_process";
import zlib from "node:zlib";

import {
  OPFS_SNAP_CACHE_DIR,
  createSha256,
  hasKwsnMagic,
  hasZstdMagic,
  isCorruptSnapshotRestoreError,
  getCachedSnapPath,
  writeCachedSnap,
  writeCachedSnapStream,
  removeCachedSnap,
} from "../public/opfs_snap_cache.js";

import { browserFs } from "../public/browser_fs.js";

import {
  PKG_PROXY_PORT,
  PKG_PROXY_MAX_RESPONSE_BYTES,
  validatePkgPath,
  attachPkgProxy,
} from "../public/pkg_proxy.js";

import {
  MAX_NOTEBOOK_FRAGMENT_BYTES,
  crc32,
  buildStoredZip,
  encodeNotebookFragment,
  decodeNotebookFragment,
  hasNotebookFragment,
  validateExternalNotebookUrl,
  parseRepoSpec,
  buildGitArchiveProxyUrl,
  extractTarGzArchive,
} from "../public/export_import.js";

import * as session from "../public/session.js";

const enc = new TextEncoder();
const dec = new TextDecoder();

// ============================================================================
// Tar / Gzip Test Fixture Builder (POSIX USTAR + PAX + GNU LongName)
// ============================================================================

function writeOctal(buf, offset, length, value) {
  const s = value.toString(8).padStart(length - 1, "0");
  for (let i = 0; i < length - 1; i++) {
    buf[offset + i] = s.charCodeAt(i);
  }
  buf[offset + length - 1] = 0;
}

function makeTarHeader({
  name = "",
  size = 0,
  typeflag = "0",
  linkname = "",
  prefix = "",
  corruptChecksum = false,
}) {
  const hdr = new Uint8Array(512);
  const nameBytes = enc.encode(name);
  hdr.set(nameBytes.subarray(0, 100), 0);
  writeOctal(hdr, 100, 8, typeflag === "5" ? 0o755 : 0o644);
  writeOctal(hdr, 108, 8, 0);
  writeOctal(hdr, 116, 8, 0);
  writeOctal(hdr, 124, 12, size);
  writeOctal(hdr, 136, 12, Math.floor(Date.now() / 1000));
  hdr.fill(0x20, 148, 156);
  hdr[156] = typeflag.charCodeAt(0);
  if (linkname) {
    const linkBytes = enc.encode(linkname);
    hdr.set(linkBytes.subarray(0, 100), 157);
  }
  hdr.set(enc.encode("ustar\0"), 257);
  hdr.set(enc.encode("00"), 263);
  if (prefix) {
    const prefBytes = enc.encode(prefix);
    hdr.set(prefBytes.subarray(0, 155), 345);
  }

  let sum = 0;
  for (let i = 0; i < 512; i++) sum += hdr[i];
  if (corruptChecksum) sum += 7;
  const chk = sum.toString(8).padStart(6, "0");
  for (let i = 0; i < 6; i++) hdr[148 + i] = chk.charCodeAt(i);
  hdr[154] = 0;
  hdr[155] = 0x20;
  return hdr;
}

function encodePaxRecord(key, value) {
  const tail = ` ${key}=${value}\n`;
  const tailBytes = enc.encode(tail);
  let len = tailBytes.byteLength + 1;
  while (true) {
    const candidate = `${len}${tail}`;
    const candidateBytes = enc.encode(candidate);
    if (candidateBytes.byteLength === len) return candidateBytes;
    len = candidateBytes.byteLength;
  }
}

function pad512(bytes) {
  const rem = bytes.byteLength % 512;
  if (rem === 0) return bytes;
  const padded = new Uint8Array(bytes.byteLength + (512 - rem));
  padded.set(bytes, 0);
  return padded;
}

function buildTarBytes(entries) {
  const chunks = [];
  for (const e of entries) {
    if (e.paxGlobal) {
      const paxParts = Object.entries(e.paxGlobal).map(([k, v]) => encodePaxRecord(k, v));
      const totalLen = paxParts.reduce((s, p) => s + p.byteLength, 0);
      const paxBuf = new Uint8Array(totalLen);
      let off = 0;
      for (const p of paxParts) {
        paxBuf.set(p, off);
        off += p.byteLength;
      }
      chunks.push(makeTarHeader({ name: "pax_global_header", size: paxBuf.byteLength, typeflag: "g" }));
      chunks.push(pad512(paxBuf));
      continue;
    }

    if (e.paxPath !== undefined) {
      const paxBuf = encodePaxRecord("path", e.paxPath);
      chunks.push(makeTarHeader({ name: "PaxHeader/file", size: paxBuf.byteLength, typeflag: "x" }));
      chunks.push(pad512(paxBuf));
    }

    if (e.gnuLongName !== undefined) {
      const longBuf = enc.encode(`${e.gnuLongName}\0`);
      chunks.push(makeTarHeader({ name: "././@LongLink", size: longBuf.byteLength, typeflag: "L" }));
      chunks.push(pad512(longBuf));
    }

    const data =
      e.content instanceof Uint8Array
        ? e.content
        : e.content !== undefined
          ? enc.encode(String(e.content))
          : new Uint8Array(0);

    chunks.push(
      makeTarHeader({
        name: e.name || "",
        size: data.byteLength,
        typeflag: e.typeflag ?? "0",
        linkname: e.linkname || "",
        prefix: e.prefix || "",
        corruptChecksum: Boolean(e.corruptChecksum),
      })
    );
    if (data.byteLength > 0) {
      chunks.push(pad512(data));
    }
  }
  chunks.push(new Uint8Array(1024)); // two 512-byte zero EOF blocks
  const total = chunks.reduce((s, c) => s + c.byteLength, 0);
  const out = new Uint8Array(total);
  let off = 0;
  for (const c of chunks) {
    out.set(c, off);
    off += c.byteLength;
  }
  return out;
}

function buildTarGz(entries) {
  return new Uint8Array(zlib.gzipSync(buildTarBytes(entries)));
}

function bytesToReadableStream(bytes, chunkSize = 128) {
  return new ReadableStream({
    start(controller) {
      for (let off = 0; off < bytes.byteLength; off += chunkSize) {
        controller.enqueue(bytes.slice(off, Math.min(off + chunkSize, bytes.byteLength)));
      }
      controller.close();
    },
  });
}

function nodeSha256(bytes) {
  return crypto.createHash("sha256").update(bytes).digest("hex");
}

// ============================================================================
// 1. parseRepoSpec & buildGitArchiveProxyUrl
// ============================================================================

test("parseRepoSpec parses GitHub and GitLab shorthand, URLs, refs, subdirs, and overrides", () => {
  const ghShort = parseRepoSpec("livebook-dev/livebook");
  assert.equal(ghShort.provider, "github");
  assert.equal(ghShort.owner, "livebook-dev");
  assert.equal(ghShort.repo, "livebook");
  assert.equal(ghShort.projectPath, "livebook-dev/livebook");
  assert.equal(ghShort.ref, null);
  assert.equal(ghShort.subdir, null);

  const ghAtRef = parseRepoSpec("elixir-nx/axon@v0.6.1");
  assert.equal(ghAtRef.provider, "github");
  assert.equal(ghAtRef.owner, "elixir-nx");
  assert.equal(ghAtRef.repo, "axon");
  assert.equal(ghAtRef.ref, "v0.6.1");

  const ghUrl = parseRepoSpec("https://github.com/elixir-nx/bumblebee.git");
  assert.equal(ghUrl.provider, "github");
  assert.equal(ghUrl.owner, "elixir-nx");
  assert.equal(ghUrl.repo, "bumblebee");

  const ghTree = parseRepoSpec("https://github.com/elixir-nx/axon/tree/main/notebooks/vision");
  assert.equal(ghTree.provider, "github");
  assert.equal(ghTree.ref, "main");
  assert.equal(ghTree.subdir, "notebooks/vision");

  const glShort = parseRepoSpec("gitlab:my-org/my-notebooks@release/2026");
  assert.equal(glShort.provider, "gitlab");
  assert.equal(glShort.owner, "my-org");
  assert.equal(glShort.repo, "my-notebooks");
  assert.equal(glShort.projectPath, "my-org/my-notebooks");
  assert.equal(glShort.ref, "release/2026");

  const glSubgroup = parseRepoSpec(
    "https://gitlab.com/group/sub/proj/-/tree/dev/examples/livebook"
  );
  assert.equal(glSubgroup.provider, "gitlab");
  assert.equal(glSubgroup.owner, "group");
  assert.equal(glSubgroup.repo, "proj");
  assert.equal(glSubgroup.projectPath, "group/sub/proj");
  assert.equal(glSubgroup.ref, "dev");
  assert.equal(glSubgroup.subdir, "examples/livebook");

  const overridden = parseRepoSpec("livebook-dev/livebook", {
    ref: "main",
    subdir: "lib/livebook/notebooks",
  });
  assert.equal(overridden.ref, "main");
  assert.equal(overridden.subdir, "lib/livebook/notebooks");
});

test("parseRepoSpec rejects traversal, control chars, non-HTTPS, and unsupported hosts", () => {
  const badSpecs = [
    "",
    "   ",
    "owner/../evil",
    "owner/repo@../main",
    "owner/repo\x00evil",
    "owner/repo\nfoo",
    "owner/repo\\sub",
    "http://github.com/owner/repo",
    "https://bitbucket.org/owner/repo",
    "https://evil.example/owner/repo",
    "https://user:pass@github.com/owner/repo",
    "https://github.com:8443/owner/repo",
    "https://github.com/owner/repo?foo=bar",
    "https://github.com/owner/repo#frag",
    "https://github.com/owner/repo/blob/main/a.livemd",
    "gitlab:single-only",
  ];
  for (const bad of badSpecs) {
    assert.throws(() => parseRepoSpec(bad), `Expected parseRepoSpec to reject: ${JSON.stringify(bad)}`);
  }
  assert.throws(() => parseRepoSpec("owner/repo", { ref: "../evil" }));
  assert.throws(() => parseRepoSpec("owner/repo", { subdir: "../../etc" }));
  assert.throws(() => parseRepoSpec("owner/repo", { subdir: "/abs/dir" }));
  assert.throws(() => parseRepoSpec("owner/repo", { subdir: ".git/hooks" }));
});

test("buildGitArchiveProxyUrl builds GitHub and GitLab proxy URLs cleanly", () => {
  const gh = parseRepoSpec("livebook-dev/livebook@v0.14.0");
  assert.equal(
    buildGitArchiveProxyUrl(gh, "https://images.livemd.page"),
    "https://images.livemd.page/__git/github/livebook-dev/livebook/tar.gz/v0.14.0"
  );
  assert.equal(
    buildGitArchiveProxyUrl(parseRepoSpec("livebook-dev/livebook"), "https://images.livemd.page/"),
    "https://images.livemd.page/__git/github/livebook-dev/livebook/tar.gz"
  );
  assert.equal(
    buildGitArchiveProxyUrl(gh, "https://images.livemd.page/__git"),
    "https://images.livemd.page/__git/github/livebook-dev/livebook/tar.gz/v0.14.0"
  );

  const gl = parseRepoSpec("https://gitlab.com/group/sub/proj/-/tree/release/v1");
  assert.equal(
    buildGitArchiveProxyUrl(gl, "https://images.livemd.page"),
    "https://images.livemd.page/__git/gitlab/group/sub/proj/archive.tar.gz?sha=release"
  );
  const glAt = parseRepoSpec("gitlab:group/sub/proj@release/v1");
  assert.equal(
    buildGitArchiveProxyUrl(glAt, "https://images.livemd.page"),
    "https://images.livemd.page/__git/gitlab/group/sub/proj/archive.tar.gz?sha=release%2Fv1"
  );
  assert.equal(
    buildGitArchiveProxyUrl(parseRepoSpec("gitlab:group/proj"), ""),
    "/__git/gitlab/group/proj/archive.tar.gz"
  );
});

// ============================================================================
// 2. extractTarGzArchive
// ============================================================================

test("extractTarGzArchive extracts USTAR/PAX/GNU LongName tarballs, discovers .livemd notebooks, filters subdirs, and rejects symlinks/hardlinks/devices/.git", async () => {
  const paxLongPath =
    "notebooks-main/guides/very_long_directory_name_exceeding_one_hundred_bytes_for_pax_validation_in_livemd/deep_guide.livemd";
  assert.ok(paxLongPath.length > 100);
  const gnuLongPath =
    "notebooks-main/tutorials/another_very_long_directory_name_for_gnu_longname_validation_over_100_bytes/intro_gnu.livemd";
  assert.ok(gnuLongPath.length > 100);

  const tarGz = buildTarGz([
    { paxGlobal: { comment: "deadbeef" } },
    { name: "notebooks-main/", typeflag: "5" },
    { name: "notebooks-main/welcome.livemd", content: "# Welcome\n" },
    { name: "notebooks-main/README.md", content: "# Repo\n" },
    { name: "notebooks-main/truncated", paxPath: paxLongPath, content: "# PAX Notebook\n" },
    { name: "notebooks-main/gnu_trunc", gnuLongName: gnuLongPath, content: "# GNU Notebook\n" },
    // Non-regular entries and ignored dirs that MUST NOT be extracted
    { name: "notebooks-main/evil_symlink", typeflag: "2", linkname: "/etc/passwd" },
    { name: "notebooks-main/evil_hardlink", typeflag: "1", linkname: "notebooks-main/welcome.livemd" },
    { name: "notebooks-main/char_dev", typeflag: "3" },
    { name: "notebooks-main/block_dev", typeflag: "4" },
    { name: "notebooks-main/fifo_pipe", typeflag: "6" },
    { name: "notebooks-main/.git/config", content: "[core]\n" },
    { name: "notebooks-main/_build/dev/a.beam", content: "beam" },
    { name: "notebooks-main/deps/kino/mix.exs", content: "dep" },
    { name: "notebooks-main/.DS_Store", content: "junk" },
  ]);

  // Test both Uint8Array and streaming ReadableStream input
  for (const input of [tarGz, bytesToReadableStream(tarGz, 64)]) {
    const res = await extractTarGzArchive(input);
    assert.equal(res.files.length, 4);
    assert.equal(res.skippedCount, 10); // 1 dir + 1 symlink + 1 hardlink + 2 devices + 1 fifo + 4 junk
    assert.deepEqual(res.notebooks, [
      "guides/very_long_directory_name_exceeding_one_hundred_bytes_for_pax_validation_in_livemd/deep_guide.livemd",
      "tutorials/another_very_long_directory_name_for_gnu_longname_validation_over_100_bytes/intro_gnu.livemd",
      "welcome.livemd",
    ]);
    assert.equal(res.suggestedOpenFile, "welcome.livemd");
    const rels = res.files.map((f) => f.relPath);
    assert.equal(
      rels.some((p) => p.includes("evil_") || p.includes("char_dev") || p.includes("block_dev") || p.includes(".git")),
      false
    );
  }

  // Subdir filtering
  const subTarGz = buildTarGz([
    { name: "repo-main/docs/a.livemd", content: "# Doc A\n" },
    { name: "repo-main/examples/ml/train.livemd", content: "# Train\n" },
    { name: "repo-main/examples/ml/data.csv", content: "x,y\n1,2\n" },
    { name: "repo-main/examples/other/ignore.livemd", content: "# Other\n" },
  ]);
  const subRes = await extractTarGzArchive(subTarGz, { subdir: "examples/ml" });
  assert.deepEqual(subRes.files.map((f) => f.relPath).sort(), ["data.csv", "train.livemd"]);
  assert.deepEqual(subRes.notebooks, ["train.livemd"]);
  await assert.rejects(() => extractTarGzArchive(subTarGz, { subdir: "examples/missing" }), /not found/i);
});

test("extractTarGzArchive rejects symlink-only archives, traversal, absolute paths, NUL bytes, and size/count bombs", async () => {
  // Archive containing ONLY symlinks/hardlinks has no importable files and rejects
  const linkOnly = buildTarGz([
    { name: "r/sym", typeflag: "2", linkname: "/etc/passwd" },
    { name: "r/hard", typeflag: "1", linkname: "r/a" },
  ]);
  await assert.rejects(() => extractTarGzArchive(linkOnly), /no importable files/i);

  // Traversal, absolute path, backslash, drive prefix, and PAX NUL byte
  for (const evil of [
    { name: "r/../../etc/passwd", content: "x" },
    { name: "../escape.livemd", content: "x" },
    { name: "/etc/shadow", content: "x" },
    { name: "r\\evil.livemd", content: "x" },
    { name: "C:evil.livemd", content: "x" },
    { name: "r/safe", paxPath: "r/nul\x00byte.livemd", content: "x" },
  ]) {
    const evilGz = buildTarGz([evil]);
    await assert.rejects(() => extractTarGzArchive(evilGz), `Expected rejection for ${JSON.stringify(evil)}`);
  }

  // Corrupt tar header checksum
  const badSumGz = buildTarGz([{ name: "r/a.livemd", content: "# hi", corruptChecksum: true }]);
  await assert.rejects(() => extractTarGzArchive(badSumGz), /checksum/i);

  // Decompressed gzip bomb cap (2 MiB zeros compresses to ~2 KiB -> aborts under 128 KiB cap)
  const bombPlain = new Uint8Array(2 * 1024 * 1024);
  bombPlain.fill(0x41);
  const bombGz = new Uint8Array(zlib.gzipSync(bombPlain));
  assert.ok(bombGz.byteLength < 10000);
  await assert.rejects(
    () => extractTarGzArchive(bombGz, { maxBytes: 128 * 1024 }),
    /decompressed size limit/i
  );
  await assert.rejects(
    () => extractTarGzArchive(bytesToReadableStream(bombGz, 256), { maxBytes: 128 * 1024 }),
    /decompressed size limit/i
  );

  // Compressed byte cap (both Uint8Array and ReadableStream)
  const normalGz = buildTarGz([{ name: "r/a.livemd", content: "x".repeat(4096) }]);
  await assert.rejects(
    () => extractTarGzArchive(normalGz, { maxCompressedBytes: 32 }),
    /compressed size limit/i
  );
  await assert.rejects(
    () => extractTarGzArchive(bytesToReadableStream(normalGz, 16), { maxCompressedBytes: 32 }),
    /compressed size limit/i
  );

  // File count cap & per-file cap
  const manyFilesGz = buildTarGz([
    { name: "r/1.livemd", content: "1" },
    { name: "r/2.livemd", content: "2" },
    { name: "r/3.livemd", content: "3" },
  ]);
  await assert.rejects(() => extractTarGzArchive(manyFilesGz, { maxFiles: 2 }), /maximum of 2 files/i);

  const bigSingleGz = buildTarGz([{ name: "r/big.bin", content: new Uint8Array(4096) }]);
  await assert.rejects(() => extractTarGzArchive(bigSingleGz, { maxFileBytes: 1024 }), /per-file limit/i);
});

// ============================================================================
// 3. encodeNotebookFragment / decodeNotebookFragment (#notebook= & #repro=)
// ============================================================================

test("encodeNotebookFragment and decodeNotebookFragment round-trip #notebook= and #repro= and enforce 2 MiB cap", async () => {
  const sampleMd = `# LiveMD Demo\n\n\`\`\`elixir\nIO.puts("héllo 🚀")\n\`\`\`\n`;

  const nbHash = await encodeNotebookFragment(sampleMd, "demo.livemd");
  assert.ok(nbHash.startsWith("#notebook="));
  assert.equal(hasNotebookFragment(nbHash), true);
  assert.equal(hasNotebookFragment("#other=123"), false);

  const decodedNb = await decodeNotebookFragment(nbHash);
  assert.equal(decodedNb.kind, "notebook");
  assert.equal(decodedNb.filename, "demo.livemd");
  assert.equal(decodedNb.text, sampleMd);
  assert.equal(decodedNb.content, sampleMd);

  // #repro= support (via prefix option AND full URL)
  const reproHash = await encodeNotebookFragment(sampleMd, "bug_repro.livemd", { prefix: "repro" });
  assert.ok(reproHash.startsWith("#repro="));
  const decodedRepro = await decodeNotebookFragment(`https://livemd.page/${reproHash}`);
  assert.equal(decodedRepro.kind, "repro");
  assert.equal(decodedRepro.filename, "bug_repro.livemd");
  assert.equal(decodedRepro.text, sampleMd);

  // Raw gzipped markdown (not JSON) in #notebook=
  const rawGzip = new Uint8Array(zlib.gzipSync(enc.encode("# Raw Markdown\n")));
  const rawB64u = Buffer.from(rawGzip).toString("base64url");
  const decodedRaw = await decodeNotebookFragment(`#notebook=${rawB64u}`);
  assert.equal(decodedRaw.kind, "notebook");
  assert.equal(decodedRaw.filename, "notebook.livemd");
  assert.equal(decodedRaw.text, "# Raw Markdown\n");

  // Default cap is 2 MiB
  assert.equal(MAX_NOTEBOOK_FRAGMENT_BYTES, 2 * 1024 * 1024);

  // Reject encoding payloads > 2 MiB
  const oversizedText = "A".repeat(2 * 1024 * 1024 + 1024);
  await assert.rejects(() => encodeNotebookFragment(oversizedText, "huge.livemd"), /exceeds 2 MiB/i);

  // Reject gzip bomb exceeding 2 MiB decompressed cap
  const bombBytes = new Uint8Array(2 * 1024 * 1024 + 65536);
  bombBytes.fill(0x42);
  const bombToken = Buffer.from(zlib.gzipSync(bombBytes)).toString("base64url");
  assert.ok(bombToken.length < 20000); // tiny compressed token, > 2 MiB decompressed!
  await assert.rejects(
    () => decodeNotebookFragment(`#notebook=${bombToken}`),
    /decompressed size limit/i
  );

  // Reject missing / invalid tokens
  await assert.rejects(() => decodeNotebookFragment("#key=abc"), /Missing/i);
  await assert.rejects(() => decodeNotebookFragment("#notebook=!!!bad!!!"), /Invalid base64url/i);
});

// ============================================================================
// 4. buildStoredZip (PK\x03\x04 / PK\x01\x02 / PK\x05\x06 + CRC-32)
// ============================================================================

test("buildStoredZip emits valid STORE ZIP headers, central directory, EOCD, and verified CRC-32", () => {
  const binData = new Uint8Array([0, 1, 2, 3, 254, 255, 42]);
  const inputs = [
    { name: "welcome.livemd", content: "# Hello LiveMD\n" },
    { relPath: "nested/data.bin", bytes: binData },
  ];
  const zip = buildStoredZip(inputs);
  assert.ok(zip instanceof Uint8Array);
  const view = new DataView(zip.buffer, zip.byteOffset, zip.byteLength);

  // Locate and validate EOCD (PK\x05\x06) at the end (no comment -> last 22 bytes)
  const eocdOff = zip.byteLength - 22;
  assert.equal(view.getUint32(eocdOff, true), 0x06054b50, "EOCD signature must be PK\\x05\\x06");
  const entryCount = view.getUint16(eocdOff + 8, true);
  const totalCount = view.getUint16(eocdOff + 10, true);
  const cdSize = view.getUint32(eocdOff + 12, true);
  const cdOffset = view.getUint32(eocdOff + 16, true);
  assert.equal(entryCount, 2);
  assert.equal(totalCount, 2);
  assert.equal(cdOffset + cdSize, eocdOff);

  // Parse all Local File Headers (PK\x03\x04) & verify payload + CRC-32 against Node zlib.crc32
  const expectedFiles = [
    { name: "welcome.livemd", bytes: enc.encode("# Hello LiveMD\n") },
    { name: "nested/data.bin", bytes: binData },
  ];
  let localPos = 0;
  let cdPos = cdOffset;
  for (const exp of expectedFiles) {
    assert.equal(view.getUint32(localPos, true), 0x04034b50, "Local header must be PK\\x03\\x04");
    assert.equal(view.getUint16(localPos + 6, true) & 0x0800, 0x0800, "UTF-8 bit 11 must be set");
    assert.equal(view.getUint16(localPos + 8, true), 0, "Method must be 0 (STORE)");
    const lhCrc = view.getUint32(localPos + 14, true);
    const lhCompSize = view.getUint32(localPos + 18, true);
    const lhUncompSize = view.getUint32(localPos + 22, true);
    const lhNameLen = view.getUint16(localPos + 26, true);
    const lhExtraLen = view.getUint16(localPos + 28, true);
    const lhName = dec.decode(zip.subarray(localPos + 30, localPos + 30 + lhNameLen));
    const dataStart = localPos + 30 + lhNameLen + lhExtraLen;
    const dataBytes = zip.subarray(dataStart, dataStart + lhCompSize);

    const expectedCrc = zlib.crc32(exp.bytes) >>> 0;
    assert.equal(crc32(exp.bytes), expectedCrc);
    assert.equal(lhName, exp.name);
    assert.equal(lhCrc, expectedCrc);
    assert.equal(lhCompSize, exp.bytes.byteLength);
    assert.equal(lhUncompSize, exp.bytes.byteLength);
    assert.deepEqual(dataBytes, exp.bytes);

    // Matching Central Directory Header (PK\x01\x02)
    assert.equal(view.getUint32(cdPos, true), 0x02014b50, "CD header must be PK\\x01\\x02");
    assert.equal(view.getUint16(cdPos + 10, true), 0);
    assert.equal(view.getUint32(cdPos + 16, true), expectedCrc);
    assert.equal(view.getUint32(cdPos + 20, true), exp.bytes.byteLength);
    assert.equal(view.getUint32(cdPos + 24, true), exp.bytes.byteLength);
    const cdNameLen = view.getUint16(cdPos + 28, true);
    assert.equal(view.getUint32(cdPos + 42, true), localPos);
    const cdName = dec.decode(zip.subarray(cdPos + 46, cdPos + 46 + cdNameLen));
    assert.equal(cdName, exp.name);

    localPos = dataStart + lhCompSize;
    cdPos += 46 + cdNameLen;
  }
  assert.equal(localPos, cdOffset);
  assert.equal(cdPos, eocdOff);

  // Verify real unzip -t integrity check if unzip binary is installed
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "livemd-zip-test-"));
  try {
    const zipPath = path.join(tmpDir, "archive.zip");
    fs.writeFileSync(zipPath, zip);
    const unzipRes = spawnSync("unzip", ["-t", zipPath], { encoding: "utf8" });
    if (!unzipRes.error) {
      assert.equal(unzipRes.status, 0, `unzip -t failed: ${unzipRes.stdout} ${unzipRes.stderr}`);
      assert.match(unzipRes.stdout, /No errors detected/i);
    }
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }

  // Reject unsafe entry paths
  assert.throws(() => buildStoredZip([{ name: "../escape.txt", content: "x" }]), /traversal/i);
  assert.throws(() => buildStoredZip([{ name: "a\\b.txt", content: "x" }]), /backslash/i);
  assert.throws(() => buildStoredZip([{ name: "a\x00b.txt", content: "x" }]), /NUL|control/i);
});

// ============================================================================
// 5. validateExternalNotebookUrl
// ============================================================================

test("validateExternalNotebookUrl enforces HTTPS-only, rejects dangerous schemes, and normalizes GitHub/Gist URLs", () => {
  // Reject non-HTTPS schemes and HTTP by default
  for (const bad of [
    "",
    "javascript:alert(1)",
    "file:///etc/passwd",
    "data:text/plain;base64,SGVsbG8=",
    "ftp://example.com/demo.livemd",
    "http://evil.com/demo.livemd",
    "http://localhost:8080/demo.livemd",
    "http://127.0.0.1:4000/demo.livemd",
    "https://user:secret@example.com/demo.livemd",
    "https://github.com/owner/repo/blob/main/../../etc/passwd",
    "https://github.com/owner/repo/blob/main/%2e%2e/%2e%2e/etc/passwd",
    "https://github.com/owner/repo/blob/main/%252e%252e/etc/passwd",
    "https://github.com/owner/repo/blob/main/%252525252e%252525252e/etc/passwd",
  ]) {
    assert.throws(
      () => validateExternalNotebookUrl(bad),
      `Expected validateExternalNotebookUrl to reject: ${bad}`
    );
  }

  // Dev loopback HTTP opt-in ONLY allows loopback, still rejects http://evil.com
  const localDev = validateExternalNotebookUrl("http://127.0.0.1:8080/notes/test.livemd", {
    allowLocalHttp: true,
  });
  assert.equal(localDev.fetchUrl, "http://127.0.0.1:8080/notes/test.livemd");
  assert.equal(localDev.fileName, "test.livemd");
  assert.equal(localDev.displayHost, "127.0.0.1:8080");
  assert.throws(
    () => validateExternalNotebookUrl("http://evil.com/test.livemd", { allowLocalHttp: true }),
    /https/i
  );

  // GitHub blob -> raw.githubusercontent.com
  const ghBlob = validateExternalNotebookUrl(
    "https://github.com/livebook-dev/livebook/blob/main/lib/livebook/notebooks/intro_to_livebook.livemd"
  );
  assert.equal(
    ghBlob.fetchUrl,
    "https://raw.githubusercontent.com/livebook-dev/livebook/main/lib/livebook/notebooks/intro_to_livebook.livemd"
  );
  assert.equal(ghBlob.fileName, "intro_to_livebook.livemd");
  assert.equal(ghBlob.displayHost, "raw.githubusercontent.com");

  // GitHub Gist -> gist.githubusercontent.com/.../raw
  const gist = validateExternalNotebookUrl("https://gist.github.com/josevalim/abc123def456");
  assert.equal(gist.fetchUrl, "https://gist.githubusercontent.com/josevalim/abc123def456/raw");
  assert.equal(gist.fileName, "abc123def456.livemd");
  assert.equal(gist.displayHost, "gist.githubusercontent.com");

  // GitLab blob -> raw
  const glBlob = validateExternalNotebookUrl(
    "https://gitlab.com/group/proj/-/blob/main/notebooks/chart.livemd"
  );
  assert.equal(glBlob.fetchUrl, "https://gitlab.com/group/proj/-/raw/main/notebooks/chart.livemd");
  assert.equal(glBlob.fileName, "chart.livemd");
  assert.equal(glBlob.displayHost, "gitlab.com");

  // Direct HTTPS URL
  const direct = validateExternalNotebookUrl("https://example.org/files/notebook.livemd#section");
  assert.equal(direct.fetchUrl, "https://example.org/files/notebook.livemd");
  assert.equal(direct.fileName, "notebook.livemd");
  assert.equal(direct.displayHost, "example.org");
});

// ============================================================================
// 6. opfs_snap_cache.js (isCorruptSnapshotRestoreError, SHA-256, OPFS cache)
// ============================================================================

test("opfs_snap_cache exports isolated cache dir, accurate incremental SHA-256, magic probes, and isCorruptSnapshotRestoreError", () => {
  assert.equal(OPFS_SNAP_CACHE_DIR, "livemd-snap-cache");
  assert.notEqual(OPFS_SNAP_CACHE_DIR, "livemd_system");
  assert.notEqual(OPFS_SNAP_CACHE_DIR, "livemd_drive");

  // Pure-JS incremental SHA-256 matches Node crypto across arbitrary chunk boundaries
  const payload = crypto.randomBytes(5000);
  const hasher = createSha256();
  hasher.update(payload.subarray(0, 17));
  hasher.update(payload.subarray(17, 131));
  hasher.update(payload.subarray(131));
  assert.equal(hasher.digestHex(), nodeSha256(payload));

  // Magic probes
  assert.equal(hasKwsnMagic(new Uint8Array([0x4b, 0x57, 0x53, 0x4e, 0, 0, 0, 0])), true);
  assert.equal(hasKwsnMagic(new Uint8Array([0x4b, 0x57, 0x53, 0x4e])), false); // needs >= 8 bytes
  assert.equal(hasKwsnMagic(new Uint8Array([0x00, 0x57, 0x53, 0x4e, 0, 0, 0, 0])), false);
  assert.equal(hasZstdMagic(new Uint8Array([0x28, 0xb5, 0x2f, 0xfd])), true);
  assert.equal(hasZstdMagic(new Uint8Array([0x1f, 0x8b, 0x08, 0x00])), false);

  // Corruption errors -> true
  for (const err of [
    new Error("not an unkernel snapshot"),
    new Error("bad magic header"),
    new Error("Snapshot SHA-256 mismatch"),
    new Error("sha256 verification failed"),
    new Error("unexpected end of snapshot stream"),
    new Error("Unexpected EOF while reading snapshot"),
    new Error("trailing data in snapshot"),
    new Error("snapshot truncated"),
    new Error("invalid header version"),
    new Error("corrupt memory page"),
    new Error("malformed snapshot payload"),
    new Error("invalid snapshot format"),
  ]) {
    assert.equal(isCorruptSnapshotRestoreError(err), true, `Expected true for: ${err.message}`);
  }

  // Non-corruption transient/resource errors -> false
  const abortErr = new Error("Aborted");
  abortErr.name = "AbortError";
  const lockErr = new Error("Locked");
  lockErr.name = "NoModificationAllowedError";
  const quotaErr = new Error("Quota");
  quotaErr.name = "QuotaExceededError";
  for (const err of [
    null,
    undefined,
    abortErr,
    lockErr,
    quotaErr,
    new RangeError("Invalid typed array length"),
    new Error("WebAssembly.Memory(): could not allocate memory"),
    new Error("out of memory"),
    new Error("createSyncAccessHandle failed"),
    new Error("Snapshot restore aborted by user"),
    new Error("network connection reset"),
  ]) {
    assert.equal(
      isCorruptSnapshotRestoreError(err),
      false,
      `Expected false for: ${err?.name || ""} ${err?.message || err}`
    );
  }
});

test("opfs_snap_cache writes atomically via .tmp + move(), verifies SHA-256, and evicts strictly by preset prefix", async () => {
  // Build in-memory OPFS mock
  const files = new Map();
  class MockFileHandle {
    constructor(name) {
      this.name = name;
    }
    async getFile() {
      const data = files.get(this.name);
      if (!data) throw Object.assign(new Error("Not found"), { name: "NotFoundError" });
      return {
        size: data.byteLength,
        slice: (s, e) => ({ arrayBuffer: async () => data.slice(s, e).buffer }),
      };
    }
    async createWritable() {
      const chunks = [];
      const self = this;
      return {
        async write(chunk) {
          chunks.push(new Uint8Array(chunk));
        },
        async close() {
          const total = chunks.reduce((a, b) => a + b.byteLength, 0);
          const out = new Uint8Array(total);
          let off = 0;
          for (const c of chunks) {
            out.set(c, off);
            off += c.byteLength;
          }
          files.set(self.name, out);
        },
        async abort() {},
      };
    }
    async move(newName) {
      const data = files.get(this.name);
      files.delete(this.name);
      files.set(newName, data);
      this.name = newName;
    }
  }

  const cacheDir = {
    async getFileHandle(name, { create = false } = {}) {
      if (!create && !files.has(name)) {
        throw Object.assign(new Error("Not found"), { name: "NotFoundError" });
      }
      return new MockFileHandle(name);
    },
    async removeEntry(name) {
      files.delete(name);
    },
    async *entries() {
      for (const name of Array.from(files.keys())) {
        yield [name, new MockFileHandle(name)];
      }
    },
  };
  const rootDir = {
    async getDirectoryHandle(name) {
      assert.equal(name, OPFS_SNAP_CACHE_DIR);
      return cacheDir;
    },
  };

  const origNav = globalThis.navigator;
  const origFsfh = globalThis.FileSystemFileHandle;
  Object.defineProperty(globalThis, "navigator", {
    configurable: true,
    value: {
      storage: {
        getDirectory: async () => rootDir,
        estimate: async () => ({ quota: 1024 * 1024 * 1024, usage: 0 }),
      },
    },
  });
  globalThis.FileSystemFileHandle = MockFileHandle;

  try {
    const makeSnap = (tag) => {
      const b = new Uint8Array(128);
      b.set([0x4b, 0x57, 0x53, 0x4e, 0, 1, 0, tag], 0);
      return b;
    };
    const snapOld = makeSnap(1);
    const shaOld = nodeSha256(snapOld);
    const snapNew = makeSnap(2);
    const shaNew = nodeSha256(snapNew);
    const snapSibling = makeSnap(3);
    const shaSibling = nodeSha256(snapSibling);

    assert.equal(await writeCachedSnap("8c-8g", shaOld, snapOld), true);
    assert.equal(await writeCachedSnap("8c-8g-py", shaSibling, snapSibling), true);
    // Writing mismatched SHA must refuse
    assert.equal(await writeCachedSnap("8c-8g", "0".repeat(64), snapNew), false);

    // Streaming write of new 8c-8g evicts old 8c-8g ONLY, preserving 8c-8g-py!
    assert.equal(
      await writeCachedSnapStream("8c-8g", shaNew, bytesToReadableStream(snapNew, 13), {
        expectedBytes: snapNew.byteLength,
      }),
      true
    );
    assert.equal(files.has(`8c-8g-${shaOld}.kwsnap`), false, "Stale 8c-8g entry should be evicted");
    assert.equal(files.has(`8c-8g-${shaNew}.kwsnap`), true, "New 8c-8g entry should be committed");
    assert.equal(
      files.has(`8c-8g-py-${shaSibling}.kwsnap`),
      true,
      "Sibling preset 8c-8g-py must NOT be evicted by 8c-8g"
    );

    const hit = await getCachedSnapPath("8c-8g", shaNew, snapNew.byteLength);
    assert.deepEqual(hit, {
      path: `${OPFS_SNAP_CACHE_DIR}/8c-8g-${shaNew}.kwsnap`,
      size: snapNew.byteLength,
    });
    assert.equal(await removeCachedSnap("8c-8g", shaNew), true);
    assert.equal(await getCachedSnapPath("8c-8g", shaNew), null);
  } finally {
    if (origNav === undefined) delete globalThis.navigator;
    else Object.defineProperty(globalThis, "navigator", { configurable: true, value: origNav });
    if (origFsfh === undefined) delete globalThis.FileSystemFileHandle;
    else globalThis.FileSystemFileHandle = origFsfh;
  }
});

// ============================================================================
// 7. session.js (preserved exports, SHA-256 preboot verification, zstd worker fallback)
// ============================================================================

test("session.js preserves all existing exports and provides sha256Hex, resolveNativePrebootUrl, and decompressZstdOffMainThread", async () => {
  const expectedExports = [
    "saveVmSession",
    "loadVmSession",
    "clearVmSession",
    "generateLocalMac",
    "getOrCreateNetMac",
    "randomizeNetMac",
    "resetNetMacToDefault",
    "fetchPrebootSnapshotBytes",
    "evictPrebootCache",
    "saveUiState",
    "loadUiState",
    "setFreshBootOnce",
    "consumeFreshBootOnce",
    "getPinnedManifest",
    "setPinnedManifest",
    "buildFallbackManifest",
    "fetchImageManifest",
    "fetchAppVersion",
    "formatRelativeAge",
    "PREBOOT_DEFAULT_MAC",
    "sha256Hex",
    "decompressZstdOffMainThread",
    "resolveNativePrebootUrl",
  ];
  for (const name of expectedExports) {
    assert.ok(name in session, `session.js missing export: ${name}`);
  }

  // sha256Hex matches Node crypto
  const sample = enc.encode("livemd-session-sha256-test");
  assert.equal(await session.sha256Hex(sample), nodeSha256(sample));

  // resolveNativePrebootUrl
  assert.equal(
    session.resolveNativePrebootUrl({
      url: "https://images.livemd.page/v1/preboot.kwsnap.zst",
      rawUrl: "https://images.livemd.page/v1/preboot.raw.kwsnap",
    }),
    "https://images.livemd.page/v1/preboot.raw.kwsnap"
  );
  assert.equal(
    session.resolveNativePrebootUrl({
      url: "https://images.livemd.page/v1/preboot.kwsnap.zst?v=1",
    }),
    "https://images.livemd.page/v1/preboot.kwsnap?v=1"
  );
  assert.equal(
    session.resolveNativePrebootUrl({
      url: "/distros/preboot.kwsnap3.zst",
    }),
    "/distros/preboot.kwsnap3"
  );
  assert.equal(
    session.resolveNativePrebootUrl({
      url: "https://images.livemd.page/v1/preboot.bin",
    }),
    null
  );
  assert.equal(
    session.resolveNativePrebootUrl({
      url: "https://images.livemd.page/v1/preboot.kwsnap.zst",
      rawUrl: "https://evil.example/hijack.kwsnap",
    }),
    null
  );

  // decompressZstdOffMainThread gracefully falls back to /vendor/fzstd.mjs when Worker is absent or fails
  const rawPayload = enc.encode("KWSN\x00\x00\x00\x01" + "Livebook snapshot test data ".repeat(40));
  const zstPayload = new Uint8Array(zlib.zstdCompressSync(rawPayload));
  const zstSha = nodeSha256(zstPayload);
  const rawSha = nodeSha256(rawPayload);

  const resFallback = await session.decompressZstdOffMainThread(zstPayload, {
    expectedCompressedSha256: zstSha,
    expectedRawSha256: rawSha,
  });
  assert.deepEqual(resFallback.bytes, rawPayload);
  assert.equal(resFallback.compressedSha256, zstSha);
  assert.equal(resFallback.rawSha256, rawSha);
  assert.equal(resFallback.sha256, rawSha);

  // Rejects compressed SHA-256 mismatch
  await assert.rejects(
    () =>
      session.decompressZstdOffMainThread(zstPayload, {
        expectedCompressedSha256: "f".repeat(64),
      }),
    /Compressed snapshot SHA-256 mismatch/i
  );

  // Rejects raw SHA-256 mismatch
  await assert.rejects(
    () =>
      session.decompressZstdOffMainThread(zstPayload, {
        expectedCompressedSha256: zstSha,
        expectedRawSha256: "0".repeat(64),
      }),
    /Decompressed snapshot SHA-256 mismatch/i
  );

  // Gracefully falls back when Worker constructor throws
  const origWorker = globalThis.Worker;
  globalThis.Worker = class BrokenWorker {
    constructor() {
      throw new Error("Simulated Worker CSP block");
    }
  };
  try {
    const resAfterBrokenWorker = await session.decompressZstdOffMainThread(zstPayload, {
      expectedCompressedSha256: zstSha,
      expectedRawSha256: rawSha,
    });
    assert.deepEqual(resAfterBrokenWorker.bytes, rawPayload);
  } finally {
    if (origWorker === undefined) delete globalThis.Worker;
    else globalThis.Worker = origWorker;
  }

  // Mock healthy Worker verifies ready handshake, transfer, and off-main-thread SHA-256
  let workerTerminated = false;
  let workerSawTransfer = false;
  globalThis.Worker = class MockZstdWorker {
    constructor(url, opts) {
      assert.equal(url, "/zstd_worker.js");
      assert.equal(opts?.type, "module");
      queueMicrotask(() => this.onmessage?.({ data: { type: "ready" } }));
    }
    postMessage(msg, transfer) {
      workerSawTransfer = Array.isArray(transfer) && transfer.length === 1 && transfer[0] === msg.buffer;
      const inBytes = new Uint8Array(msg.buffer, msg.byteOffset, msg.byteLength);
      const compSha = nodeSha256(inBytes);
      if (msg.expectedCompressedSha256 && compSha !== msg.expectedCompressedSha256) {
        queueMicrotask(() =>
          this.onmessage?.({
            data: {
              id: msg.id,
              ok: false,
              integrityError: true,
              error: "Compressed snapshot SHA-256 mismatch (mock worker)",
              buffer: msg.buffer,
              byteOffset: msg.byteOffset,
              byteLength: msg.byteLength,
            },
          })
        );
        return;
      }
      const out = new Uint8Array(zlib.zstdDecompressSync(inBytes));
      const outSha = nodeSha256(out);
      const outBuf = out.slice().buffer;
      queueMicrotask(() =>
        this.onmessage?.({
          data: { ok: true, id: msg.id, buffer: outBuf, sha256: outSha, rawSha256: outSha, compressedSha256: compSha },
        })
      );
    }
    terminate() {
      workerTerminated = true;
    }
  };
  try {
    const workerRes = await session.decompressZstdOffMainThread(zstPayload.slice(), {
      expectedCompressedSha256: zstSha,
      expectedRawSha256: rawSha,
    });
    assert.equal(workerSawTransfer, true, "Worker must receive zero-copy transferred ArrayBuffer");
    assert.equal(workerTerminated, true, "Worker must be terminated after completion");
    assert.deepEqual(workerRes.bytes, rawPayload);
    assert.equal(workerRes.compressedSha256, zstSha);
    assert.equal(workerRes.rawSha256, rawSha);

    // Worker integrity mismatch must throw immediately without silently falling back
    await assert.rejects(
      () =>
        session.decompressZstdOffMainThread(zstPayload.slice(), {
          expectedCompressedSha256: "e".repeat(64),
        }),
      /Compressed snapshot SHA-256 mismatch/i
    );
  } finally {
    if (origWorker === undefined) delete globalThis.Worker;
    else globalThis.Worker = origWorker;
  }
});

test("fetchPrebootSnapshotBytes enforces mandatory SHA-256 on both Cache API hits and fresh network fetches", async () => {
  const validBytes = enc.encode("valid-preboot-snapshot-bytes-123456");
  const validSha = nodeSha256(validBytes);
  const corruptBytes = enc.encode("TAMPERED-preboot-snapshot-bytes-999");
  const snapUrl = "https://images.livemd.page/v1/preboot.kwsnap.zst";

  // Reject missing or malformed SHA-256 immediately
  await assert.rejects(
    () => session.fetchPrebootSnapshotBytes({ url: snapUrl }),
    /SHA-256/i
  );
  await assert.rejects(
    () => session.fetchPrebootSnapshotBytes({ url: snapUrl, sha256: "not-a-sha" }),
    /SHA-256/i
  );

  const cacheStore = new Map();
  const mockCache = {
    async match(u) {
      return cacheStore.get(u) || undefined;
    },
    async put(u, resp) {
      const buf = new Uint8Array(await resp.arrayBuffer());
      cacheStore.set(u, new Response(buf, { status: 200 }));
    },
    async delete(u) {
      const key = typeof u === "string" ? u : u.url;
      return cacheStore.delete(key);
    },
    async keys() {
      return Array.from(cacheStore.keys()).map((u) => ({ url: u }));
    },
  };

  const origCaches = globalThis.caches;
  const origFetch = globalThis.fetch;
  globalThis.caches = { open: async () => mockCache };

  try {
    // 1. Fresh network fetch with TAMPERED bytes -> rejects AND never caches
    let fetchCalls = 0;
    globalThis.fetch = async () => {
      fetchCalls += 1;
      return new Response(corruptBytes, { status: 200 });
    };
    await assert.rejects(
      () =>
        session.fetchPrebootSnapshotBytes({
          url: snapUrl,
          sha256: validSha,
          bytes: validBytes.byteLength,
        }),
      /SHA-256 mismatch/i
    );
    assert.equal(fetchCalls, 1);
    assert.equal(cacheStore.has(snapUrl), false, "Corrupt network fetch must NOT be cached");

    // 2. Fresh network fetch with VALID bytes -> succeeds & populates Cache API
    globalThis.fetch = async () => {
      fetchCalls += 1;
      return new Response(validBytes, { status: 200 });
    };
    const netRes = await session.fetchPrebootSnapshotBytes({
      url: snapUrl,
      sha256: validSha,
      bytes: validBytes.byteLength,
    });
    assert.equal(netRes.cached, false);
    assert.equal(netRes.sha256, validSha);
    assert.deepEqual(netRes.bytes, validBytes);
    assert.equal(cacheStore.has(snapUrl), true);

    // 3. Valid Cache API hit -> verifies SHA-256 and returns without touching network
    const callsBeforeHit = fetchCalls;
    const hitRes = await session.fetchPrebootSnapshotBytes({
      url: snapUrl,
      sha256: validSha,
      bytes: validBytes.byteLength,
    });
    assert.equal(hitRes.cached, true);
    assert.equal(fetchCalls, callsBeforeHit, "Valid cache hit must skip network");
    assert.deepEqual(hitRes.bytes, validBytes);

    // 4. Corrupt Cache API hit -> evicts corrupt entry and re-fetches with cache: "no-store"
    cacheStore.set(snapUrl, new Response(corruptBytes, { status: 200 }));
    let lastInit = null;
    globalThis.fetch = async (_u, init) => {
      lastInit = init;
      fetchCalls += 1;
      return new Response(corruptBytes, { status: 200 });
    };
    await assert.rejects(
      () =>
        session.fetchPrebootSnapshotBytes({
          url: snapUrl,
          sha256: validSha,
          bytes: validBytes.byteLength,
        }),
      /SHA-256 mismatch/i
    );
    assert.equal(lastInit?.cache, "no-store", "Stale/corrupt cache hit must force no-store re-fetch");
    assert.equal(cacheStore.has(snapUrl), false, "Corrupt cache entry must be evicted");
  } finally {
    if (origCaches === undefined) delete globalThis.caches;
    else globalThis.caches = origCaches;
    globalThis.fetch = origFetch;
  }
});

// ============================================================================
// 8. browser_fs.js & pkg_proxy.js smoke tests
// ============================================================================

test("browserFs supports readOnly enforcement, atomic createWritable() flush, and blocks traversal", async () => {
  const backing = new Map([["hello.livemd", enc.encode("# Hi\n")]]);
  let writeCommits = 0;

  const makeFileHandle = (name) => ({
    kind: "file",
    name,
    async getFile() {
      const data = backing.get(name);
      return {
        size: data.byteLength,
        lastModified: 1700000000000,
        slice: (s, e) => ({ arrayBuffer: async () => data.slice(s, e).buffer }),
        arrayBuffer: async () => data.slice().buffer,
      };
    },
    async createWritable() {
      let pending = new Uint8Array(0);
      return {
        async write(data) {
          pending = new Uint8Array(data);
        },
        async close() {
          backing.set(name, pending);
          writeCommits += 1;
        },
        async abort() {},
      };
    },
  });

  const rootHandle = {
    kind: "directory",
    async getFileHandle(name, { create = false } = {}) {
      if (!backing.has(name)) {
        if (!create) throw Object.assign(new Error("NotFound"), { name: "NotFoundError" });
        backing.set(name, new Uint8Array(0));
      }
      return makeFileHandle(name);
    },
    async getDirectoryHandle() {
      throw Object.assign(new Error("NotFound"), { name: "NotFoundError" });
    },
    async removeEntry(name) {
      backing.delete(name);
    },
    async *entries() {
      for (const name of backing.keys()) yield [name, makeFileHandle(name)];
    },
  };

  // Read-only mode rejects write open with EROFS and traversal with EACCES
  const ro = browserFs(rootHandle, { readOnly: true });
  await assert.rejects(() => ro.open("/hello.livemd", { write: true }), /EROFS/);
  await assert.rejects(() => ro.getattr("/../etc/passwd"), /EACCES/);

  // Writable mode buffers writes and commits atomically on close()
  const rw = browserFs(rootHandle, { readOnly: false });
  const fh = await rw.create("/new.livemd");
  fh.write(0, enc.encode("# Line 1\n"));
  fh.write(9, enc.encode("# Line 2\n"));
  assert.equal(writeCommits, 0, "Writes must buffer until fsync/close");
  await fh.close();
  assert.equal(writeCommits, 1, "close() must atomically commit once via createWritable()");
  assert.equal(dec.decode(backing.get("new.livemd")), "# Line 1\n# Line 2\n");
});

test("pkg_proxy validates strict allowlist paths and enforces read-only zero-credential proxying on port 4098", async () => {
  assert.equal(PKG_PROXY_PORT, 4098);
  assert.equal(PKG_PROXY_MAX_RESPONSE_BYTES, 64 * 1024 * 1024);

  assert.equal(validatePkgPath("/hex/tarballs/kino-0.14.0.tar").ok, true);
  assert.equal(validatePkgPath("/debian/dists/trixie/InRelease").ok, true);
  assert.equal(validatePkgPath("/debian-security/dists/trixie-security/InRelease").ok, true);

  for (const bad of [
    "/etc/passwd",
    "/hex/../secret",
    "/hex/%2e%2e/secret",
    "/hex/%252e%252e/secret",
    "/hex/pkg?token=1",
    "/hex/pkg#frag",
    "/hex/foo\\bar",
    "/hex//double",
    "/hex/",
    "/unknown/pkg.tar",
  ]) {
    assert.equal(validatePkgPath(bad).ok, false, `Expected validatePkgPath to reject: ${bad}`);
  }

  // Live vsock round-trip via mock listener verifying credentials: "omit", redirect: "error", 405 on POST
  let onConn = null;
  const mockVm = {
    vsock: {
      listen(port, cb) {
        assert.equal(port, 4098);
        onConn = cb;
        return { close() {} };
      },
    },
  };
  const fetched = [];
  const detach = attachPkgProxy(mockVm, {
    imagesOrigin: "https://images.livemd.page",
    fetchImpl: async (url, init) => {
      fetched.push({ url, init });
      return new Response("hex-tar-bytes", {
        status: 200,
        headers: { "Content-Type": "application/octet-stream", "Content-Length": "13" },
      });
    },
  });

  async function sendRawHttp(reqStr) {
    const outChunks = [];
    const conn = {
      readable: bytesToReadableStream(enc.encode(reqStr), 32),
      writable: new WritableStream({
        write(chunk) {
          outChunks.push(new Uint8Array(chunk));
        },
      }),
      close() {},
      reset() {},
    };
    onConn(conn);
    await new Promise((r) => setTimeout(r, 30));
    const total = outChunks.reduce((a, b) => a + b.byteLength, 0);
    const merged = new Uint8Array(total);
    let off = 0;
    for (const c of outChunks) {
      merged.set(c, off);
      off += c.byteLength;
    }
    return dec.decode(merged);
  }

  try {
    const okResp = await sendRawHttp(
      "GET /hex/tarballs/jason-1.4.4.tar HTTP/1.1\r\nHost: pkg.local\r\nAuthorization: Bearer secret\r\nCookie: sid=evil\r\nConnection: close\r\n\r\n"
    );
    assert.ok(okResp.startsWith("HTTP/1.1 200"));
    assert.ok(okResp.endsWith("hex-tar-bytes"));
    assert.equal(fetched.length, 1);
    assert.equal(fetched[0].url, "https://images.livemd.page/__pkg/hex/tarballs/jason-1.4.4.tar");
    assert.equal(fetched[0].init.credentials, "omit");
    assert.equal(fetched[0].init.redirect, "error");
    assert.equal(fetched[0].init.headers.get("authorization"), null);
    assert.equal(fetched[0].init.headers.get("cookie"), null);

    const postResp = await sendRawHttp(
      "POST /hex/tarballs/jason-1.4.4.tar HTTP/1.1\r\nHost: pkg.local\r\nConnection: close\r\n\r\n"
    );
    assert.ok(postResp.startsWith("HTTP/1.1 405"));
    assert.equal(fetched.length, 1, "POST must never hit upstream fetch");
  } finally {
    detach();
  }
});
