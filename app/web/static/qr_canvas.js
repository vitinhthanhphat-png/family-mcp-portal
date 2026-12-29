// SPDX-License-Identifier: AGPL-3.0-or-later
// Clean-room ISO/IEC 18004 QR Code encoder (Byte mode, V1-V12, EC M/L) drawn via Canvas 2D fillRect().
'use strict';

// GF(256) lookup tables with primitive polynomial x^8 + x^4 + x^3 + x^2 + 1 (0x11D).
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

// ISO/IEC 18004 Table 1, Table 9 & Annex E alignment coordinates (index = version 1..12).
// Entry: [totalCW, mEcPerBlock, mBlocks, lEcPerBlock, lBlocks, alignCoords]
const VERSION_SPECS = [
  null,
  [26, 10, 1, 7, 1, []],
  [44, 16, 1, 10, 1, [6, 18]],
  [70, 26, 1, 15, 1, [6, 22]],
  [100, 18, 2, 20, 1, [6, 26]],
  [134, 24, 2, 26, 1, [6, 30]],
  [172, 16, 4, 18, 2, [6, 34]],
  [196, 18, 4, 20, 2, [6, 22, 38]],
  [242, 22, 4, 24, 2, [6, 24, 42]],
  [292, 22, 5, 30, 2, [6, 26, 46]],
  [346, 26, 5, 18, 4, [6, 28, 50]],
  [404, 30, 5, 20, 4, [6, 30, 54]],
  [466, 22, 8, 24, 4, [6, 32, 58]],
];

const EC_FORMAT_BITS = { M: 0, L: 1 };

const MASK_FNS = [
  (r, c) => ((r + c) & 1) === 0,
  (r) => (r & 1) === 0,
  (_r, c) => (c % 3) === 0,
  (r, c) => ((r + c) % 3) === 0,
  (r, c) => ((Math.floor(r / 2) + Math.floor(c / 3)) & 1) === 0,
  (r, c) => ((r * c) % 2) + ((r * c) % 3) === 0,
  (r, c) => ((((r * c) % 2) + ((r * c) % 3)) & 1) === 0,
  (r, c) => ((((r + c) % 2) + ((r * c) % 3)) & 1) === 0,
];

function gfMul(a, b) {
  return (a === 0 || b === 0) ? 0 : GF_EXP[GF_LOG[a] + GF_LOG[b]];
}

function rsGeneratorPoly(degree) {
  let poly = new Uint8Array([1]);
  for (let i = 0; i < degree; i++) {
    const next = new Uint8Array(poly.length + 1);
    const root = GF_EXP[i];
    for (let j = 0; j < poly.length; j++) {
      next[j] ^= poly[j];
      next[j + 1] ^= gfMul(poly[j], root);
    }
    poly = next;
  }
  return poly;
}

function rsRemainder(data, ecCount) {
  const gen = rsGeneratorPoly(ecCount);
  const rem = new Uint8Array(ecCount);
  for (let i = 0; i < data.length; i++) {
    const factor = data[i] ^ rem[0];
    for (let j = 0; j < ecCount - 1; j++) {
      rem[j] = rem[j + 1];
    }
    rem[ecCount - 1] = 0;
    if (factor !== 0) {
      for (let j = 0; j < ecCount; j++) {
        rem[j] ^= gfMul(gen[j + 1], factor);
      }
    }
  }
  return rem;
}

function chooseVersion(byteLen) {
  // Prefer EC Level M (15% recovery) for V1..V10, then fallback to EC Level L up to V12.
  const candidates = [];
  for (let v = 1; v <= 10; v++) candidates.push([v, 'M']);
  for (let v = 10; v <= 12; v++) candidates.push([v, 'L']);

  for (const [version, level] of candidates) {
    const spec = VERSION_SPECS[version];
    const totalCW = spec[0];
    const ecPerBlock = level === 'M' ? spec[1] : spec[3];
    const numBlocks = level === 'M' ? spec[2] : spec[4];
    const totalDataCW = totalCW - ecPerBlock * numBlocks;
    const ccBits = version <= 9 ? 8 : 16;
    const neededBits = 4 + ccBits + byteLen * 8;
    if (neededBits <= totalDataCW * 8) {
      return {
        version,
        level,
        totalCW,
        ecPerBlock,
        numBlocks,
        totalDataCW,
        ccBits,
        alignCoords: spec[5],
      };
    }
  }
  throw new RangeError('QR payload exceeds maximum capacity (367 bytes)');
}

function buildDataCodewords(bytes, cfg) {
  const bits = [];
  const pushBits = (val, len) => {
    for (let i = len - 1; i >= 0; i--) {
      bits.push((val >>> i) & 1);
    }
  };

  // Mode indicator: Byte mode (0100)
  pushBits(0b0100, 4);
  pushBits(bytes.length, cfg.ccBits);
  for (let i = 0; i < bytes.length; i++) {
    pushBits(bytes[i], 8);
  }

  const maxBits = cfg.totalDataCW * 8;
  const termLen = Math.min(4, maxBits - bits.length);
  for (let i = 0; i < termLen; i++) bits.push(0);
  while ((bits.length & 7) !== 0) bits.push(0);

  const codewords = new Uint8Array(cfg.totalDataCW);
  const dataByteLen = bits.length >>> 3;
  for (let i = 0; i < dataByteLen; i++) {
    let b = 0;
    for (let j = 0; j < 8; j++) {
      b = (b << 1) | bits[i * 8 + j];
    }
    codewords[i] = b;
  }

  let padToggle = 0;
  for (let i = dataByteLen; i < cfg.totalDataCW; i++) {
    codewords[i] = padToggle === 0 ? 0xec : 0x11;
    padToggle ^= 1;
  }
  return codewords;
}

function interleaveBlocks(dataCW, cfg) {
  const { totalCW, totalDataCW, ecPerBlock, numBlocks } = cfg;
  const shortLen = Math.floor(totalDataCW / numBlocks);
  const numLong = totalDataCW % numBlocks;
  const numShort = numBlocks - numLong;

  const dataBlocks = [];
  const ecBlocks = [];
  let offset = 0;
  for (let b = 0; b < numBlocks; b++) {
    const len = b < numShort ? shortLen : shortLen + 1;
    const slice = dataCW.subarray(offset, offset + len);
    offset += len;
    dataBlocks.push(slice);
    ecBlocks.push(rsRemainder(slice, ecPerBlock));
  }

  const out = new Uint8Array(totalCW);
  let idx = 0;
  for (let i = 0; i < shortLen; i++) {
    for (let b = 0; b < numBlocks; b++) {
      out[idx++] = dataBlocks[b][i];
    }
  }
  if (numLong > 0) {
    for (let b = numShort; b < numBlocks; b++) {
      out[idx++] = dataBlocks[b][shortLen];
    }
  }
  for (let i = 0; i < ecPerBlock; i++) {
    for (let b = 0; b < numBlocks; b++) {
      out[idx++] = ecBlocks[b][i];
    }
  }
  return out;
}

function computeFormatBits(ecLevelBits, maskPattern) {
  const data5 = (ecLevelBits << 3) | maskPattern;
  let rem = data5 << 10;
  for (let i = 4; i >= 0; i--) {
    if ((rem >>> (i + 10)) & 1) {
      rem ^= 0x537 << i;
    }
  }
  return ((data5 << 10) | rem) ^ 0x5412;
}

function computeVersionBits(version) {
  let rem = version << 12;
  for (let i = 5; i >= 0; i--) {
    if ((rem >>> (i + 12)) & 1) {
      rem ^= 0x1f25 << i;
    }
  }
  return (version << 12) | rem;
}

function writeFormatInfo(modules, size, ecLevelBits, maskPattern) {
  const fmt = computeFormatBits(ecLevelBits, maskPattern);
  const bit = (pos) => (fmt >>> pos) & 1;

  // Copy 1: around top-left finder
  for (let c = 0; c <= 5; c++) modules[8 * size + c] = bit(14 - c);
  modules[8 * size + 7] = bit(8);
  modules[8 * size + 8] = bit(7);
  modules[7 * size + 8] = bit(6);
  for (let r = 0; r <= 5; r++) modules[r * size + 8] = bit(r);

  // Copy 2: bottom-left vertical & top-right horizontal
  for (let i = 0; i < 7; i++) modules[(size - 1 - i) * size + 8] = bit(14 - i);
  for (let i = 0; i < 8; i++) modules[8 * size + (size - 8 + i)] = bit(7 - i);
}

function buildBaseMatrix(cfg, allCodewords) {
  const size = 17 + 4 * cfg.version;
  const modules = new Uint8Array(size * size);
  const isFunc = new Uint8Array(size * size);

  const setFunc = (r, c, dark) => {
    const p = r * size + c;
    modules[p] = dark ? 1 : 0;
    isFunc[p] = 1;
  };

  // 1. Finder patterns + 1-module white separators
  const drawFinder = (r0, c0) => {
    for (let dr = -1; dr <= 7; dr++) {
      const r = r0 + dr;
      if (r < 0 || r >= size) continue;
      for (let dc = -1; dc <= 7; dc++) {
        const c = c0 + dc;
        if (c < 0 || c >= size) continue;
        const inBox = dr >= 0 && dr <= 6 && dc >= 0 && dc <= 6;
        const dark = inBox && (
          dr === 0 || dr === 6 || dc === 0 || dc === 6 ||
          (dr >= 2 && dr <= 4 && dc >= 2 && dc <= 4)
        );
        setFunc(r, c, dark);
      }
    }
  };
  drawFinder(0, 0);
  drawFinder(0, size - 7);
  drawFinder(size - 7, 0);

  // 2. Timing patterns
  for (let i = 8; i < size - 8; i++) {
    setFunc(6, i, (i & 1) === 0);
    setFunc(i, 6, (i & 1) === 0);
  }

  // 3. Alignment patterns (V2+)
  const coords = cfg.alignCoords;
  if (coords.length > 0) {
    const last = coords[coords.length - 1];
    for (const cy of coords) {
      for (const cx of coords) {
        if ((cy === 6 && cx === 6) || (cy === 6 && cx === last) || (cy === last && cx === 6)) {
          continue;
        }
        for (let dr = -2; dr <= 2; dr++) {
          for (let dc = -2; dc <= 2; dc++) {
            const d = Math.max(Math.abs(dr), Math.abs(dc));
            setFunc(cy + dr, cx + dc, d !== 1);
          }
        }
      }
    }
  }

  // 4. Reserve format information modules + fixed dark module
  for (let i = 0; i <= 8; i++) {
    if (i !== 6) {
      setFunc(8, i, false);
      setFunc(i, 8, false);
    }
  }
  for (let i = size - 8; i < size; i++) {
    setFunc(8, i, false);
    setFunc(i, 8, false);
  }
  setFunc(size - 8, 8, true);

  // 5. Version information (V7+)
  if (cfg.version >= 7) {
    const vBits = computeVersionBits(cfg.version);
    for (let i = 0; i < 18; i++) {
      const dark = ((vBits >>> i) & 1) === 1;
      const a = Math.floor(i / 3);
      const b = size - 11 + (i % 3);
      setFunc(b, a, dark);
      setFunc(a, b, dark);
    }
  }

  // 6. Place data + EC bits in standard zig-zag order
  const totalBits = allCodewords.length * 8;
  let bitIdx = 0;
  let upward = true;
  for (let right = size - 1; right >= 1; right -= 2) {
    if (right === 6) right = 5;
    for (let step = 0; step < size; step++) {
      const r = upward ? (size - 1 - step) : step;
      for (let dx = 0; dx < 2; dx++) {
        const c = right - dx;
        const p = r * size + c;
        if (isFunc[p]) continue;
        let bit = 0;
        if (bitIdx < totalBits) {
          bit = (allCodewords[bitIdx >>> 3] >>> (7 - (bitIdx & 7))) & 1;
          bitIdx++;
        }
        modules[p] = bit;
      }
    }
    upward = !upward;
  }

  return { size, modules, isFunc };
}

function calcPenalty(modules, size) {
  let penalty = 0;

  // Rule 1: runs of 5+ same-colored modules in rows & columns
  for (let r = 0; r < size; r++) {
    let runColor = modules[r * size];
    let runLen = 1;
    for (let c = 1; c < size; c++) {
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

  // Rule 2: 2x2 blocks of identical modules
  for (let r = 0; r < size - 1; r++) {
    for (let c = 0; c < size - 1; c++) {
      const p = r * size + c;
      const v = modules[p];
      if (v === modules[p + 1] && v === modules[p + size] && v === modules[p + size + 1]) {
        penalty += 3;
      }
    }
  }

  // Rule 3: finder-like 1:1:3:1:1 patterns flanked by 4 light modules
  const isFinderLike = (getVal, start) => {
    const b0 = getVal(start);
    const b1 = getVal(start + 1);
    const b2 = getVal(start + 2);
    const b3 = getVal(start + 3);
    const b4 = getVal(start + 4);
    const b5 = getVal(start + 5);
    const b6 = getVal(start + 6);
    const b7 = getVal(start + 7);
    const b8 = getVal(start + 8);
    const b9 = getVal(start + 9);
    const b10 = getVal(start + 10);
    return (
      (b0 === 1 && b1 === 0 && b2 === 1 && b3 === 1 && b4 === 1 && b5 === 0 && b6 === 1 && b7 === 0 && b8 === 0 && b9 === 0 && b10 === 0) ||
      (b0 === 0 && b1 === 0 && b2 === 0 && b3 === 0 && b4 === 1 && b5 === 0 && b6 === 1 && b7 === 1 && b8 === 1 && b9 === 0 && b10 === 1)
    );
  };
  for (let r = 0; r < size; r++) {
    const rowOff = r * size;
    const getRow = (i) => modules[rowOff + i];
    for (let c = 0; c <= size - 11; c++) {
      if (isFinderLike(getRow, c)) penalty += 40;
    }
  }
  for (let c = 0; c < size; c++) {
    const getCol = (i) => modules[i * size + c];
    for (let r = 0; r <= size - 11; r++) {
      if (isFinderLike(getCol, r)) penalty += 40;
    }
  }

  // Rule 4: proportion of dark modules relative to 50%
  let dark = 0;
  const total = size * size;
  for (let i = 0; i < total; i++) dark += modules[i];
  const k = Math.floor(Math.abs(dark * 20 - total * 10) / total);
  penalty += k * 10;

  return penalty;
}

export function encodeQr(text) {
  const bytes = new TextEncoder().encode(String(text ?? ''));
  const cfg = chooseVersion(bytes.length);
  const dataCW = buildDataCodewords(bytes, cfg);
  const interleaved = interleaveBlocks(dataCW, cfg);
  const { size, modules: baseModules, isFunc } = buildBaseMatrix(cfg, interleaved);
  const ecBits = EC_FORMAT_BITS[cfg.level];

  let bestPenalty = Infinity;
  let bestModules = null;
  let bestMask = 0;

  for (let mask = 0; mask < 8; mask++) {
    const candidate = new Uint8Array(baseModules);
    const maskFn = MASK_FNS[mask];
    for (let r = 0; r < size; r++) {
      for (let c = 0; c < size; c++) {
        const p = r * size + c;
        if (!isFunc[p] && maskFn(r, c)) {
          candidate[p] ^= 1;
        }
      }
    }
    writeFormatInfo(candidate, size, ecBits, mask);
    const pen = calcPenalty(candidate, size);
    if (pen < bestPenalty) {
      bestPenalty = pen;
      bestModules = candidate;
      bestMask = mask;
    }
  }

  return {
    version: cfg.version,
    level: cfg.level,
    mask: bestMask,
    size,
    modules: bestModules,
  };
}

export function clearQrCanvas(canvas) {
  if (!canvas || typeof canvas.getContext !== 'function') return;
  const ctx = canvas.getContext('2d');
  if (!ctx) return;
  ctx.clearRect(0, 0, canvas.width || 0, canvas.height || 0);
}

export function renderQrToCanvas(canvas, text, quietZone = 4) {
  if (!canvas || typeof canvas.getContext !== 'function') return null;
  const qz = Math.max(2, Number(quietZone) || 4);
  const qr = encodeQr(text);
  const totalModules = qr.size + qz * 2;

  // Preserve original intended canvas dimension across repeated renders.
  let baseSize = Number(canvas.dataset ? canvas.dataset.qrBaseSize : 0);
  if (!baseSize || !Number.isFinite(baseSize)) {
    baseSize = Math.max(120, Number(canvas.width) || 200);
    if (canvas.dataset) canvas.dataset.qrBaseSize = String(baseSize);
  }

  const cell = Math.max(2, Math.round(baseSize / totalModules));
  const pxSize = totalModules * cell;
  canvas.width = pxSize;
  canvas.height = pxSize;

  const ctx = canvas.getContext('2d');
  if (!ctx) return null;

  ctx.fillStyle = '#ffffff';
  ctx.fillRect(0, 0, pxSize, pxSize);
  ctx.fillStyle = '#000000';

  for (let r = 0; r < qr.size; r++) {
    const y = (r + qz) * cell;
    const rowOff = r * qr.size;
    for (let c = 0; c < qr.size; c++) {
      if (qr.modules[rowOff + c]) {
        ctx.fillRect((c + qz) * cell, y, cell, cell);
      }
    }
  }

  return qr;
}
