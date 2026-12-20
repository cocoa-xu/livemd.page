// ============================================================================
// Pure-JS Zero-Dependency QR Code Model 2 SVG Generator (ISO/IEC 18004)
// ============================================================================
// Byte mode, Error Correction Levels M (default) & L, Versions 1..10 (up to
// 213 UTF-8 bytes at EC-M, or 271 UTF-8 bytes at EC-L).
// Builds crisp <svg> strictly via document.createElementNS (no HTML string sinks).

const SVG_NS = "http://www.w3.org/2000/svg";
const utf8Enc = new TextEncoder();

// ISO/IEC 18004 Table 1 & Table 9 (Versions 1..10)
// totalCodewords: total data + EC codewords in the symbol
// ec: { M: [numBlocks, ecPerBlock], L: [numBlocks, ecPerBlock] }
// align: alignment pattern center coordinates (Annex E)
const VERSION_SPECS = Object.freeze([
  null, // 1-indexed
  { v: 1, totalCodewords: 26, align: [], ec: { M: [1, 10], L: [1, 7] } },
  { v: 2, totalCodewords: 44, align: [6, 18], ec: { M: [1, 16], L: [1, 10] } },
  { v: 3, totalCodewords: 70, align: [6, 22], ec: { M: [1, 26], L: [1, 15] } },
  { v: 4, totalCodewords: 100, align: [6, 26], ec: { M: [2, 18], L: [1, 20] } },
  { v: 5, totalCodewords: 134, align: [6, 30], ec: { M: [2, 24], L: [1, 26] } },
  { v: 6, totalCodewords: 172, align: [6, 34], ec: { M: [4, 16], L: [2, 18] } },
  { v: 7, totalCodewords: 196, align: [6, 22, 38], ec: { M: [4, 18], L: [2, 20] } },
  { v: 8, totalCodewords: 242, align: [6, 24, 42], ec: { M: [4, 22], L: [2, 24] } },
  { v: 9, totalCodewords: 292, align: [6, 26, 46], ec: { M: [5, 22], L: [2, 30] } },
  { v: 10, totalCodewords: 346, align: [6, 28, 50], ec: { M: [5, 26], L: [4, 18] } },
]);

// ISO/IEC 18004 Format Information EC level indicators (2 bits)
const EC_FORMAT_BITS = Object.freeze({
  L: 0b01,
  M: 0b00,
});

// ----------------------------------------------------------------------------
// Galois Field GF(2^8) with primitive polynomial x^8 + x^4 + x^3 + x^2 + 1 (0x11d)
// ----------------------------------------------------------------------------

const GF_EXP = new Uint8Array(512);
const GF_LOG = new Uint8Array(256);
{
  let x = 1;
  for (let i = 0; i < 255; i++) {
    GF_EXP[i] = x;
    GF_LOG[x] = i;
    x <<= 1;
    if (x & 0x100) x ^= 0x11d;
  }
  for (let i = 255; i < 512; i++) {
    GF_EXP[i] = GF_EXP[i - 255];
  }
}

function gfMul(a, b) {
  if (a === 0 || b === 0) return 0;
  return GF_EXP[GF_LOG[a] + GF_LOG[b]];
}

const rsGenCache = new Map();

function getRsGenerator(ecLen) {
  let gen = rsGenCache.get(ecLen);
  if (gen) return gen;
  gen = new Uint8Array([1]);
  for (let i = 0; i < ecLen; i++) {
    const root = GF_EXP[i];
    const next = new Uint8Array(gen.length + 1);
    for (let j = 0; j < gen.length; j++) {
      next[j] ^= gen[j];
      next[j + 1] ^= gfMul(gen[j], root);
    }
    gen = next;
  }
  rsGenCache.set(ecLen, gen);
  return gen;
}

function computeRsRemainder(dataBytes, ecLen) {
  const gen = getRsGenerator(ecLen);
  const rem = new Uint8Array(ecLen);
  for (let i = 0; i < dataBytes.length; i++) {
    const factor = dataBytes[i] ^ rem[0];
    for (let j = 0; j < ecLen - 1; j++) {
      rem[j] = rem[j + 1];
    }
    rem[ecLen - 1] = 0;
    if (factor !== 0) {
      for (let j = 0; j < ecLen; j++) {
        rem[j] ^= gfMul(gen[j + 1], factor);
      }
    }
  }
  return rem;
}

// ----------------------------------------------------------------------------
// Data Bitstream & Multi-Block Interleaving
// ----------------------------------------------------------------------------

function getVersionCapacityBytes(version, ecLevel) {
  const spec = VERSION_SPECS[version];
  const [numBlocks, ecPerBlock] = spec.ec[ecLevel];
  const totalDataCodewords = spec.totalCodewords - numBlocks * ecPerBlock;
  const headerBits = 4 + (version <= 9 ? 8 : 16);
  return Math.floor((totalDataCodewords * 8 - headerBits) / 8);
}

function selectVersionAndEc(byteLen, requestedEc = null) {
  const levels =
    requestedEc === "L"
      ? ["L"]
      : requestedEc === "M"
        ? ["M"]
        : ["M", "L"];

  for (const level of levels) {
    for (let v = 1; v <= 10; v++) {
      if (byteLen <= getVersionCapacityBytes(v, level)) {
        return { version: v, ecLevel: level };
      }
    }
  }
  throw new RangeError(`QR payload too long (${byteLen} UTF-8 bytes; max 271 bytes)`);
}

function buildDataCodewords(payloadBytes, version, ecLevel) {
  const spec = VERSION_SPECS[version];
  const [numBlocks, ecPerBlock] = spec.ec[ecLevel];
  const totalDataCodewords = spec.totalCodewords - numBlocks * ecPerBlock;
  const totalDataBits = totalDataCodewords * 8;

  const bits = [];
  const pushBits = (val, bitCount) => {
    for (let i = bitCount - 1; i >= 0; i--) {
      bits.push((val >>> i) & 1);
    }
  };

  // Byte mode indicator (0100)
  pushBits(0b0100, 4);
  // Character count indicator (8 bits for v1..9, 16 bits for v10+)
  pushBits(payloadBytes.length, version <= 9 ? 8 : 16);
  // Payload bytes
  for (let i = 0; i < payloadBytes.length; i++) {
    pushBits(payloadBytes[i], 8);
  }

  // Terminator (up to 4 zero bits)
  const termBits = Math.min(4, totalDataBits - bits.length);
  for (let i = 0; i < termBits; i++) bits.push(0);

  // Pad to byte boundary
  while (bits.length % 8 !== 0) bits.push(0);

  const out = new Uint8Array(totalDataCodewords);
  const byteCount = bits.length / 8;
  for (let i = 0; i < byteCount; i++) {
    let b = 0;
    for (let j = 0; j < 8; j++) {
      b = (b << 1) | bits[i * 8 + j];
    }
    out[i] = b;
  }

  // Pad alternating 0xEC, 0x11 codewords
  let padToggle = 0;
  for (let i = byteCount; i < totalDataCodewords; i++) {
    out[i] = padToggle === 0 ? 0xec : 0x11;
    padToggle ^= 1;
  }
  return out;
}

function buildInterleavedCodewords(dataCodewords, version, ecLevel) {
  const spec = VERSION_SPECS[version];
  const [numBlocks, ecPerBlock] = spec.ec[ecLevel];
  const totalCodewords = spec.totalCodewords;

  const numLongBlocks = totalCodewords % numBlocks;
  const numShortBlocks = numBlocks - numLongBlocks;
  const shortBlockTotal = Math.floor(totalCodewords / numBlocks);
  const shortBlockData = shortBlockTotal - ecPerBlock;

  const blocks = [];
  let offset = 0;
  for (let b = 0; b < numBlocks; b++) {
    const dataLen = shortBlockData + (b >= numShortBlocks ? 1 : 0);
    const dataSlice = dataCodewords.subarray(offset, offset + dataLen);
    offset += dataLen;
    const ec = computeRsRemainder(dataSlice, ecPerBlock);
    blocks.push({ data: dataSlice, ec });
  }

  const out = new Uint8Array(totalCodewords);
  let outIdx = 0;

  // Interleave data codewords across all blocks
  const maxDataLen = shortBlockData + (numLongBlocks > 0 ? 1 : 0);
  for (let i = 0; i < maxDataLen; i++) {
    for (let b = 0; b < numBlocks; b++) {
      if (i < blocks[b].data.length) {
        out[outIdx++] = blocks[b].data[i];
      }
    }
  }

  // Interleave Reed-Solomon ECC codewords across all blocks
  for (let i = 0; i < ecPerBlock; i++) {
    for (let b = 0; b < numBlocks; b++) {
      out[outIdx++] = blocks[b].ec[i];
    }
  }

  return out;
}

// ----------------------------------------------------------------------------
// Matrix Construction, Function Patterns, BCH Format/Version & Masking
// ----------------------------------------------------------------------------

function computeFormatBits(ecLevel, maskPattern) {
  const data = (EC_FORMAT_BITS[ecLevel] << 3) | (maskPattern & 0x07);
  let rem = data;
  for (let i = 0; i < 10; i++) {
    rem = (rem << 1) ^ ((rem >>> 9) * 0x537);
  }
  return ((data << 10) | rem) ^ 0x5412;
}

function computeVersionBits(version) {
  let rem = version;
  for (let i = 0; i < 12; i++) {
    rem = (rem << 1) ^ ((rem >>> 11) * 0x1f25);
  }
  return (version << 12) | rem;
}

function drawFunctionPatterns(modules, isFunction, size, version) {
  const setFn = (r, c, dark) => {
    const idx = r * size + c;
    modules[idx] = dark ? 1 : 0;
    isFunction[idx] = 1;
  };

  // 1. Timing patterns (row 6 and col 6)
  for (let i = 0; i < size; i++) {
    setFn(6, i, i % 2 === 0);
    setFn(i, 6, i % 2 === 0);
  }

  // 2. Three 7x7 Finder patterns + 1-module light separators
  const drawFinder = (top, left) => {
    for (let dy = -1; dy <= 7; dy++) {
      for (let dx = -1; dx <= 7; dx++) {
        const r = top + dy;
        const c = left + dx;
        if (r < 0 || r >= size || c < 0 || c >= size) continue;
        const dist = Math.max(Math.abs(dy - 3), Math.abs(dx - 3));
        setFn(r, c, dist !== 2 && dist !== 4);
      }
    }
  };
  drawFinder(0, 0);
  drawFinder(0, size - 7);
  drawFinder(size - 7, 0);

  // 3. Alignment patterns (5x5) for Version >= 2
  const alignPos = VERSION_SPECS[version].align;
  if (alignPos.length > 0) {
    const last = alignPos.length - 1;
    for (let i = 0; i <= last; i++) {
      for (let j = 0; j <= last; j++) {
        if ((i === 0 && j === 0) || (i === 0 && j === last) || (i === last && j === 0)) {
          continue;
        }
        const cy = alignPos[i];
        const cx = alignPos[j];
        for (let dy = -2; dy <= 2; dy++) {
          for (let dx = -2; dx <= 2; dx++) {
            const dist = Math.max(Math.abs(dy), Math.abs(dx));
            setFn(cy + dy, cx + dx, dist !== 1);
          }
        }
      }
    }
  }

  // 4. Reserve Format Info areas (written after mask selection) + Dark Module
  for (let i = 0; i <= 5; i++) setFn(i, 8, false);
  setFn(7, 8, false);
  setFn(8, 8, false);
  setFn(8, 7, false);
  for (let i = 0; i <= 5; i++) setFn(8, i, false);
  for (let i = 0; i < 8; i++) setFn(8, size - 1 - i, false);
  for (let i = 0; i < 7; i++) setFn(size - 1 - i, 8, false);
  setFn(size - 8, 8, true); // Mandatory dark module at (4v + 9, 8)

  // 5. Version Information blocks (Versions >= 7)
  if (version >= 7) {
    const vBits = computeVersionBits(version);
    for (let i = 0; i < 18; i++) {
      const bit = ((vBits >>> i) & 1) !== 0;
      const a = Math.floor(i / 3);
      const b = size - 11 + (i % 3);
      setFn(a, b, bit); // Top-right 6x3
      setFn(b, a, bit); // Bottom-left 3x6
    }
  }
}

function drawFormatBits(modules, size, ecLevel, maskPattern) {
  const bits = computeFormatBits(ecLevel, maskPattern);
  const setBit = (r, c, bitIdx) => {
    modules[r * size + c] = (bits >>> bitIdx) & 1;
  };

  // Copy 1: around top-left finder
  for (let i = 0; i <= 5; i++) setBit(i, 8, i);
  setBit(7, 8, 6);
  setBit(8, 8, 7);
  setBit(8, 7, 8);
  for (let i = 9; i < 15; i++) setBit(8, 14 - i, i);

  // Copy 2: top-right horizontal & bottom-left vertical
  for (let i = 0; i < 8; i++) setBit(8, size - 1 - i, i);
  for (let i = 8; i < 15; i++) setBit(size - 15 + i, 8, i);
  modules[(size - 8) * size + 8] = 1; // Dark module
}

function placeDataCodewords(modules, isFunction, size, codewords) {
  let bitIdx = 0;
  const totalBits = codewords.length * 8;
  let upward = true;

  for (let right = size - 1; right >= 1; right -= 2) {
    if (right === 6) right = 5; // Skip vertical timing pattern column
    for (let step = 0; step < size; step++) {
      const r = upward ? size - 1 - step : step;
      for (let dx = 0; dx < 2; dx++) {
        const c = right - dx;
        const idx = r * size + c;
        if (isFunction[idx]) continue;
        let dark = 0;
        if (bitIdx < totalBits) {
          dark = (codewords[bitIdx >>> 3] >>> (7 - (bitIdx & 7))) & 1;
          bitIdx++;
        }
        modules[idx] = dark;
      }
    }
    upward = !upward;
  }
}

function maskBit(maskPattern, r, c) {
  switch (maskPattern) {
    case 0: return (r + c) % 2 === 0;
    case 1: return r % 2 === 0;
    case 2: return c % 3 === 0;
    case 3: return (r + c) % 3 === 0;
    case 4: return (Math.floor(r / 2) + Math.floor(c / 3)) % 2 === 0;
    case 5: return ((r * c) % 2) + ((r * c) % 3) === 0;
    case 6: return (((r * c) % 2) + ((r * c) % 3)) % 2 === 0;
    case 7: return (((r + c) % 2) + ((r * c) % 3)) % 2 === 0;
    default: return false;
  }
}

function applyMask(baseModules, isFunction, size, maskPattern) {
  const out = new Uint8Array(baseModules);
  for (let r = 0; r < size; r++) {
    const rowOff = r * size;
    for (let c = 0; c < size; c++) {
      const idx = rowOff + c;
      if (!isFunction[idx] && maskBit(maskPattern, r, c)) {
        out[idx] ^= 1;
      }
    }
  }
  return out;
}

function evaluatePenalty(modules, size) {
  let penalty = 0;

  // Rule 1: Adjacent modules in row/column of same color (run >= 5 -> 3 + run - 5)
  for (let r = 0; r < size; r++) {
    const rowOff = r * size;
    let runColor = modules[rowOff];
    let runLen = 1;
    for (let c = 1; c < size; c++) {
      const v = modules[rowOff + c];
      if (v === runColor) {
        runLen++;
      } else {
        if (runLen >= 5) penalty += 3 + (runLen - 5);
        runColor = v;
        runLen = 1;
      }
    }
    if (runLen >= 5) penalty += 3 + (runLen - 5);
  }
  for (let c = 0; c < size; c++) {
    let runColor = modules[c];
    let runLen = 1;
    for (let r = 1; r < size; r++) {
      const v = modules[r * size + c];
      if (v === runColor) {
        runLen++;
      } else {
        if (runLen >= 5) penalty += 3 + (runLen - 5);
        runColor = v;
        runLen = 1;
      }
    }
    if (runLen >= 5) penalty += 3 + (runLen - 5);
  }

  // Rule 2: 2x2 blocks of same color (+3 each)
  for (let r = 0; r < size - 1; r++) {
    const r0 = r * size;
    const r1 = r0 + size;
    for (let c = 0; c < size - 1; c++) {
      const v = modules[r0 + c];
      if (v === modules[r0 + c + 1] && v === modules[r1 + c] && v === modules[r1 + c + 1]) {
        penalty += 3;
      }
    }
  }

  // Rule 3: Finder-like 1:1:3:1:1 with 4 light modules on either side (+40 each)
  const isFinderLike = (a0, a1, a2, a3, a4, a5, a6, a7, a8, a9, a10) =>
    (a0 === 1 && a1 === 0 && a2 === 1 && a3 === 1 && a4 === 1 && a5 === 0 && a6 === 1 &&
      a7 === 0 && a8 === 0 && a9 === 0 && a10 === 0) ||
    (a0 === 0 && a1 === 0 && a2 === 0 && a3 === 0 && a4 === 1 && a5 === 0 && a6 === 1 &&
      a7 === 1 && a8 === 1 && a9 === 0 && a10 === 1);

  for (let r = 0; r < size; r++) {
    const rowOff = r * size;
    for (let c = 0; c <= size - 11; c++) {
      const p = rowOff + c;
      if (
        isFinderLike(
          modules[p],
          modules[p + 1],
          modules[p + 2],
          modules[p + 3],
          modules[p + 4],
          modules[p + 5],
          modules[p + 6],
          modules[p + 7],
          modules[p + 8],
          modules[p + 9],
          modules[p + 10]
        )
      ) {
        penalty += 40;
      }
    }
  }
  for (let c = 0; c < size; c++) {
    for (let r = 0; r <= size - 11; r++) {
      const p = r * size + c;
      if (
        isFinderLike(
          modules[p],
          modules[p + size],
          modules[p + 2 * size],
          modules[p + 3 * size],
          modules[p + 4 * size],
          modules[p + 5 * size],
          modules[p + 6 * size],
          modules[p + 7 * size],
          modules[p + 8 * size],
          modules[p + 9 * size],
          modules[p + 10 * size]
        )
      ) {
        penalty += 40;
      }
    }
  }

  // Rule 4: Dark/light balance (+10 * floor(|%dark - 50| / 5))
  let darkCount = 0;
  const total = size * size;
  for (let i = 0; i < total; i++) {
    darkCount += modules[i];
  }
  const k = Math.floor(Math.abs(darkCount * 20 - total * 10) / total);
  penalty += k * 10;

  return penalty;
}

// ----------------------------------------------------------------------------
// Public API: encodeQrMatrix, buildQrSvgPathData, renderQrSvg, renderQrSvgString
// ----------------------------------------------------------------------------

export function encodeQrMatrix(text, { ecLevel = null } = {}) {
  if (typeof text !== "string") {
    throw new TypeError("QR text must be a string");
  }
  const payloadBytes = utf8Enc.encode(text);
  const { version, ecLevel: chosenEc } = selectVersionAndEc(payloadBytes.length, ecLevel);
  const size = 17 + version * 4;

  const dataCodewords = buildDataCodewords(payloadBytes, version, chosenEc);
  const interleaved = buildInterleavedCodewords(dataCodewords, version, chosenEc);

  const baseModules = new Uint8Array(size * size);
  const isFunction = new Uint8Array(size * size);
  drawFunctionPatterns(baseModules, isFunction, size, version);
  placeDataCodewords(baseModules, isFunction, size, interleaved);

  let bestMask = 0;
  let bestScore = Infinity;
  let bestModules = null;

  for (let mask = 0; mask < 8; mask++) {
    const candidate = applyMask(baseModules, isFunction, size, mask);
    drawFormatBits(candidate, size, chosenEc, mask);
    const score = evaluatePenalty(candidate, size);
    if (score < bestScore) {
      bestScore = score;
      bestMask = mask;
      bestModules = candidate;
    }
  }

  const modules = new Array(size);
  for (let r = 0; r < size; r++) {
    const row = new Array(size);
    const rowOff = r * size;
    for (let c = 0; c < size; c++) {
      row[c] = bestModules[rowOff + c] === 1;
    }
    modules[r] = row;
  }

  return {
    version,
    ecLevel: chosenEc,
    mask: bestMask,
    size,
    modules,
  };
}

export function buildQrSvgPathData(matrix, quietZone = 4) {
  const { size, modules } = matrix;
  const parts = [];
  for (let r = 0; r < size; r++) {
    const row = modules[r];
    let c = 0;
    while (c < size) {
      if (!row[c]) {
        c++;
        continue;
      }
      const start = c;
      while (c < size && row[c]) c++;
      const runLen = c - start;
      parts.push(`M${start + quietZone} ${r + quietZone}h${runLen}v1h-${runLen}z`);
    }
  }
  return parts.join("");
}

function sanitizeSvgColor(color, fallback) {
  const s = String(color || "").trim();
  return /^#[0-9a-fA-F]{3,8}$|^[a-zA-Z]{3,20}$/.test(s) ? s : fallback;
}

export function renderQrSvgString(
  text,
  {
    size = 168,
    fg = "#0f172a",
    bg = "#ffffff",
    quietZone = 4,
    ecLevel = null,
  } = {}
) {
  const qr = encodeQrMatrix(text, { ecLevel });
  const qz = Number.isInteger(quietZone) && quietZone >= 0 ? quietZone : 4;
  const total = qr.size + qz * 2;
  const px = Number.isFinite(size) && size > 0 ? Math.round(size) : 168;
  const safeFg = sanitizeSvgColor(fg, "#0f172a");
  const safeBg = sanitizeSvgColor(bg, "#ffffff");
  const pathData = buildQrSvgPathData(qr, qz);

  return (
    `<svg xmlns="${SVG_NS}" width="${px}" height="${px}" viewBox="0 0 ${total} ${total}" ` +
    `role="img" aria-label="Live Share QR code" shape-rendering="crispEdges">` +
    `<rect x="0" y="0" width="${total}" height="${total}" fill="${safeBg}"/>` +
    `<path d="${pathData}" fill="${safeFg}"/>` +
    `</svg>`
  );
}

export function renderQrSvg(
  text,
  {
    size = 168,
    fg = "#0f172a",
    bg = "#ffffff",
    quietZone = 4,
    ecLevel = null,
    doc = typeof document !== "undefined" ? document : null,
  } = {}
) {
  if (!doc || typeof doc.createElementNS !== "function") {
    throw new Error("renderQrSvg requires a DOM Document with createElementNS");
  }
  const qr = encodeQrMatrix(text, { ecLevel });
  const qz = Number.isInteger(quietZone) && quietZone >= 0 ? quietZone : 4;
  const total = qr.size + qz * 2;
  const px = Number.isFinite(size) && size > 0 ? Math.round(size) : 168;

  const svg = doc.createElementNS(SVG_NS, "svg");
  svg.setAttribute("xmlns", SVG_NS);
  svg.setAttribute("width", String(px));
  svg.setAttribute("height", String(px));
  svg.setAttribute("viewBox", `0 0 ${total} ${total}`);
  svg.setAttribute("role", "img");
  svg.setAttribute("aria-label", "Live Share QR code");
  svg.setAttribute("shape-rendering", "crispEdges");

  const rect = doc.createElementNS(SVG_NS, "rect");
  rect.setAttribute("x", "0");
  rect.setAttribute("y", "0");
  rect.setAttribute("width", String(total));
  rect.setAttribute("height", String(total));
  rect.setAttribute("fill", String(bg));

  const path = doc.createElementNS(SVG_NS, "path");
  path.setAttribute("d", buildQrSvgPathData(qr, qz));
  path.setAttribute("fill", String(fg));

  svg.appendChild(rect);
  svg.appendChild(path);
  return svg;
}
