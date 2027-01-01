// Pure offline QR Code encoder (ISO/IEC 18004), byte mode, versions 1..40, ECC L/M/Q/H.
// Zero third-party dependencies, zero network access.

const ECC_LEVELS = ['L', 'M', 'Q', 'H'];
const ECC_FORMAT_BITS = { L: 1, M: 0, Q: 3, H: 2 };

// Error correction codewords per block, indexed [level][version - 1].
const ECC_CODEWORDS_PER_BLOCK = {
  L: [7,10,15,20,26,18,20,24,30,18,20,24,26,30,22,24,28,30,28,28,28,28,30,30,26,28,30,30,30,30,30,30,30,30,30,30,30,30,30,30],
  M: [10,16,26,18,24,16,18,22,22,26,30,22,22,24,24,28,28,26,26,26,26,28,28,28,28,28,28,28,28,28,28,28,28,28,28,28,28,28,28,28],
  Q: [13,22,18,26,18,24,18,22,20,24,28,26,24,20,30,24,28,28,26,30,28,30,30,30,30,28,30,30,30,30,30,30,30,30,30,30,30,30,30,30],
  H: [17,28,22,16,22,28,26,26,24,28,24,28,22,24,24,30,28,28,26,28,30,24,30,30,30,30,30,30,30,30,30,30,30,30,30,30,30,30,30,30],
};

// Number of Reed-Solomon blocks per version and ECC level.
const NUM_BLOCKS = {
  L: [1,1,1,1,1,2,2,2,2,4,4,4,4,4,6,6,6,6,7,8,8,9,9,10,12,12,12,13,14,15,16,17,18,19,19,20,21,22,24,25],
  M: [1,1,1,2,2,4,4,4,5,5,5,8,9,9,10,10,11,13,14,16,17,17,18,20,21,23,25,26,28,29,31,33,35,37,38,40,43,45,47,49],
  Q: [1,1,2,2,4,4,6,6,8,8,8,10,12,16,12,17,16,18,21,20,23,23,25,27,29,34,34,35,38,40,43,45,48,51,53,56,59,62,65,68],
  H: [1,1,2,4,4,4,5,6,8,8,11,11,16,16,18,16,19,21,25,25,25,34,30,32,35,37,40,42,45,48,51,54,57,60,63,66,70,74,77,81],
};

// Alignment pattern center coordinates for versions 1..40 (version 1 has none).
const ALIGNMENT_POSITIONS = [
  [], [6,18], [6,22], [6,26], [6,30], [6,34], [6,22,38], [6,24,42], [6,26,46], [6,28,50],
  [6,30,54], [6,32,58], [6,34,62], [6,26,46,66], [6,26,48,70], [6,26,50,74], [6,30,54,78],
  [6,30,56,82], [6,30,58,86], [6,34,62,90], [6,28,50,72,94], [6,26,50,74,98],
  [6,30,54,78,102], [6,28,54,80,106], [6,32,58,84,110], [6,30,58,86,114], [6,34,62,90,118],
  [6,26,50,74,98,122], [6,30,54,78,102,126], [6,26,52,78,104,130], [6,30,56,82,108,134],
  [6,34,60,86,112,138], [6,30,58,86,114,142], [6,34,62,90,118,146], [6,30,54,78,102,126,150],
  [6,24,50,76,102,128,154], [6,28,54,80,106,132,158], [6,32,58,84,110,136,162],
  [6,26,54,82,110,138,166], [6,30,58,86,114,142,170],
];

const REMAINDER_BITS = [0,7,7,7,7,7,0,0,0,0,0,0,0,3,3,3,3,4,4,4,4,4,4,4,4,4,4,7,7,7,7,7,7,7,7,7,7,7,7];

// GF(256) with primitive polynomial x^8 + x^4 + x^3 + x^2 + 1 (0x11D).
const GF_EXP = new Uint8Array(512);
const GF_LOG = new Uint8Array(256);
{
  let value = 1;
  for (let i = 0; i < 255; i++) {
    GF_EXP[i] = value;
    GF_LOG[value] = i;
    value <<= 1;
    if (value & 0x100) value ^= 0x11d;
  }
  for (let i = 255; i < 512; i++) GF_EXP[i] = GF_EXP[i - 255];
}

function gfMultiply(a, b) {
  return a === 0 || b === 0 ? 0 : GF_EXP[GF_LOG[a] + GF_LOG[b]];
}

function rsGenerator(degree) {
  let poly = new Uint8Array([1]);
  for (let i = 0; i < degree; i++) {
    const next = new Uint8Array(poly.length + 1);
    for (let j = 0; j < poly.length; j++) {
      next[j] ^= poly[j];
      next[j + 1] ^= gfMultiply(poly[j], GF_EXP[i]);
    }
    poly = next;
  }
  return poly;
}

function rsRemainder(data, degree) {
  const gen = rsGenerator(degree);
  const result = new Uint8Array(degree);
  for (const byte of data) {
    const factor = byte ^ result[0];
    result.copyWithin(0, 1);
    result[degree - 1] = 0;
    for (let i = 0; i < degree; i++) {
      result[i] ^= gfMultiply(gen[i + 1], factor);
    }
  }
  return result;
}

function rawModuleCount(version) {
  let result = (16 * version + 128) * version + 64;
  if (version >= 2) {
    const numAlign = Math.floor(version / 7) + 2;
    result -= (25 * numAlign - 10) * numAlign - 55;
    if (version >= 7) result -= 36;
  }
  return result;
}

function totalCodewords(version) {
  return Math.floor(rawModuleCount(version) / 8);
}

function dataCodewordCount(version, ecc) {
  return totalCodewords(version) - ECC_CODEWORDS_PER_BLOCK[ecc][version - 1] * NUM_BLOCKS[ecc][version - 1];
}

function byteCapacity(version, ecc) {
  const lengthBits = version < 10 ? 8 : 16;
  return Math.floor((dataCodewordCount(version, ecc) * 8 - 4 - lengthBits) / 8);
}

function bchDigit(value) {
  let digit = 0;
  while (value !== 0) {
    digit++;
    value >>>= 1;
  }
  return digit;
}

function formatBits(ecc, mask) {
  const data = (ECC_FORMAT_BITS[ecc] << 3) | mask;
  let rem = data << 10;
  const generator = 0x537;
  while (bchDigit(rem) >= bchDigit(generator)) {
    rem ^= generator << (bchDigit(rem) - bchDigit(generator));
  }
  return ((data << 10) | rem) ^ 0x5412;
}

function versionBits(version) {
  let rem = version << 12;
  const generator = 0x1f25;
  while (bchDigit(rem) >= bchDigit(generator)) {
    rem ^= generator << (bchDigit(rem) - bchDigit(generator));
  }
  return (version << 12) | rem;
}

function dataCodewords(bytes, version, ecc) {
  const capacity = dataCodewordCount(version, ecc);
  const bits = [];
  const pushBits = (value, count) => {
    for (let i = count - 1; i >= 0; i--) bits.push((value >>> i) & 1);
  };
  pushBits(0b0100, 4);
  pushBits(bytes.length, version < 10 ? 8 : 16);
  for (const byte of bytes) pushBits(byte, 8);
  const dataBits = capacity * 8;
  const terminator = Math.min(4, dataBits - bits.length);
  for (let i = 0; i < terminator; i++) bits.push(0);
  while (bits.length % 8 !== 0) bits.push(0);
  const out = [];
  for (let i = 0; i < bits.length; i += 8) {
    let byte = 0;
    for (let j = 0; j < 8; j++) byte = (byte << 1) | bits[i + j];
    out.push(byte);
  }
  for (let pad = 0xec; out.length < capacity; pad ^= 0xec ^ 0x11) out.push(pad);
  return out;
}

function interleave(data, version, ecc) {
  const numBlocks = NUM_BLOCKS[ecc][version - 1];
  const eccLen = ECC_CODEWORDS_PER_BLOCK[ecc][version - 1];
  const total = totalCodewords(version);
  const numShortBlocks = numBlocks - (total % numBlocks);
  const shortBlockLen = Math.floor(total / numBlocks);
  const shortDataLen = shortBlockLen - eccLen;

  const blocks = [];
  let offset = 0;
  for (let i = 0; i < numBlocks; i++) {
    const len = shortDataLen + (i >= numShortBlocks ? 1 : 0);
    const block = data.slice(offset, offset + len);
    offset += len;
    blocks.push({ data: block, ecc: rsRemainder(block, eccLen) });
  }

  const result = [];
  const maxData = shortDataLen + 1;
  for (let i = 0; i < maxData; i++) {
    for (const block of blocks) {
      if (i < block.data.length) result.push(block.data[i]);
    }
  }
  for (let i = 0; i < eccLen; i++) {
    for (const block of blocks) result.push(block.ecc[i]);
  }
  return result;
}

function buildMatrix(version, ecc, codewords) {
  const size = version * 4 + 17;
  const modules = new Uint8Array(size * size);
  const isFunction = new Uint8Array(size * size);
  const set = (x, y, dark) => {
    if (x < 0 || y < 0 || x >= size || y >= size) return;
    modules[y * size + x] = dark ? 1 : 0;
    isFunction[y * size + x] = 1;
  };
  const get = (x, y) => modules[y * size + x] ?? 0;

  // Finder patterns with separators and format-information reservation.
  const drawFinder = (cx, cy) => {
    for (let dy = -4; dy <= 4; dy++) {
      for (let dx = -4; dx <= 4; dx++) {
        const x = cx + dx;
        const y = cy + dy;
        if (x < 0 || y < 0 || x >= size || y >= size) continue;
        const dist = Math.max(Math.abs(dx), Math.abs(dy));
        set(x, y, dist !== 2 && dist !== 4);
      }
    }
  };
  drawFinder(3, 3);
  drawFinder(size - 4, 3);
  drawFinder(3, size - 4);

  // Alignment patterns (before timing patterns so they never overwrite timing modules).
  const positions = ALIGNMENT_POSITIONS[version - 1];
  for (const cy of positions) {
    for (const cx of positions) {
      if (isFunction[cy * size + cx]) continue;
      for (let dy = -2; dy <= 2; dy++) {
        for (let dx = -2; dx <= 2; dx++) {
          set(cx + dx, cy + dy, Math.max(Math.abs(dx), Math.abs(dy)) !== 1);
        }
      }
    }
  }

  // Timing patterns.
  for (let i = 0; i < size; i++) {
    if (!isFunction[6 * size + i]) set(i, 6, i % 2 === 0);
    if (!isFunction[i * size + 6]) set(6, i, i % 2 === 0);
  }

  // Reserve format information areas.
  for (let i = 0; i < 9; i++) {
    if (i !== 6) {
      set(8, i, false);
      set(i, 8, false);
    }
  }
  for (let i = 0; i < 8; i++) {
    set(size - 1 - i, 8, false);
    set(8, size - 1 - i, false);
  }
  set(8, size - 8, true); // Fixed dark module

  // Version information.
  if (version >= 7) {
    const bits = versionBits(version);
    for (let i = 0; i < 18; i++) {
      const bit = ((bits >>> i) & 1) === 1;
      const a = size - 11 + (i % 3);
      const b = Math.floor(i / 3);
      set(a, b, bit);
      set(b, a, bit);
    }
  }

  // Place data modules in zigzag order, skipping function modules.
  let bitIndex = 0;
  const totalBits = codewords.length * 8;
  for (let right = size - 1; right >= 1; right -= 2) {
    if (right === 6) right = 5;
    for (let vert = 0; vert < size; vert++) {
      for (let j = 0; j < 2; j++) {
        const x = right - j;
        const upward = ((right + 1) & 2) === 0;
        const y = upward ? size - 1 - vert : vert;
        if (isFunction[y * size + x]) continue;
        let dark = false;
        if (bitIndex < totalBits) {
          dark = ((codewords[bitIndex >>> 3] >>> (7 - (bitIndex & 7))) & 1) === 1;
        }
        bitIndex++;
        modules[y * size + x] = dark ? 1 : 0;
      }
    }
  }
  return { modules, isFunction, size, get, set };
}

function maskBit(mask, x, y) {
  switch (mask) {
    case 0: return (x + y) % 2 === 0;
    case 1: return y % 2 === 0;
    case 2: return x % 3 === 0;
    case 3: return (x + y) % 3 === 0;
    case 4: return (Math.floor(x / 3) + Math.floor(y / 2)) % 2 === 0;
    case 5: return ((x * y) % 2) + ((x * y) % 3) === 0;
    case 6: return (((x * y) % 2) + ((x * y) % 3)) % 2 === 0;
    default: return (((x + y) % 2) + ((x * y) % 3)) % 2 === 0;
  }
}

function applyMask(matrix, mask) {
  const { size, modules, isFunction } = matrix;
  const out = new Uint8Array(modules);
  for (let y = 0; y < size; y++) {
    for (let x = 0; x < size; x++) {
      const index = y * size + x;
      if (!isFunction[index] && maskBit(mask, x, y)) out[index] ^= 1;
    }
  }
  return out;
}

function writeFormatInfo(modules, size, ecc, mask) {
  const bits = formatBits(ecc, mask);
  const bit = (i) => ((bits >>> i) & 1) === 1 ? 1 : 0;
  // First copy around the top-left finder.
  for (let i = 0; i <= 5; i++) modules[i * size + 8] = bit(i);
  modules[7 * size + 8] = bit(6);
  modules[8 * size + 8] = bit(7);
  modules[8 * size + 7] = bit(8);
  for (let i = 9; i < 15; i++) modules[8 * size + (14 - i)] = bit(i);
  // Second copy split between bottom-left and top-right.
  for (let i = 0; i < 8; i++) modules[8 * size + (size - 1 - i)] = bit(i);
  for (let i = 8; i < 15; i++) modules[(size - 15 + i) * size + 8] = bit(i);
  modules[(size - 8) * size + 8] = 1;
}

function penaltyScore(modules, size) {
  let score = 0;

  // N1: adjacent modules in row/column with the same color.
  for (let y = 0; y < size; y++) {
    let runColor = -1;
    let runLength = 0;
    for (let x = 0; x < size; x++) {
      const color = modules[y * size + x];
      if (color === runColor) {
        runLength++;
      } else {
        if (runLength >= 5) score += 3 + (runLength - 5);
        runColor = color;
        runLength = 1;
      }
    }
    if (runLength >= 5) score += 3 + (runLength - 5);
  }
  for (let x = 0; x < size; x++) {
    let runColor = -1;
    let runLength = 0;
    for (let y = 0; y < size; y++) {
      const color = modules[y * size + x];
      if (color === runColor) {
        runLength++;
      } else {
        if (runLength >= 5) score += 3 + (runLength - 5);
        runColor = color;
        runLength = 1;
      }
    }
    if (runLength >= 5) score += 3 + (runLength - 5);
  }

  // N2: 2x2 blocks of the same color.
  for (let y = 0; y < size - 1; y++) {
    for (let x = 0; x < size - 1; x++) {
      const color = modules[y * size + x];
      if (color === modules[y * size + x + 1] &&
          color === modules[(y + 1) * size + x] &&
          color === modules[(y + 1) * size + x + 1]) {
        score += 3;
      }
    }
  }

  // N3: finder-like 1:1:3:1:1 pattern with four light modules on either side.
  const patternA = [1, 0, 1, 1, 1, 0, 1, 0, 0, 0, 0];
  const patternB = [0, 0, 0, 0, 1, 0, 1, 1, 1, 0, 1];
  const matches = (get, start, pattern) => {
    for (let i = 0; i < 11; i++) if (get(start + i) !== pattern[i]) return false;
    return true;
  };
  for (let y = 0; y < size; y++) {
    for (let x = 0; x <= size - 11; x++) {
      const get = (i) => modules[y * size + i];
      if (matches(get, x, patternA) || matches(get, x, patternB)) score += 40;
    }
  }
  for (let x = 0; x < size; x++) {
    for (let y = 0; y <= size - 11; y++) {
      const get = (i) => modules[i * size + x];
      if (matches(get, y, patternA) || matches(get, y, patternB)) score += 40;
    }
  }

  // N4: proportion of dark modules away from 50%.
  let dark = 0;
  for (const value of modules) dark += value;
  const percent = (dark * 100) / (size * size);
  score += Math.floor(Math.abs(percent - 50) / 5) * 10;
  return score;
}

function encodeToMatrix(text, ecc) {
  const bytes = new TextEncoder().encode(String(text));
  let version = 0;
  for (let v = 1; v <= 40; v++) {
    if (bytes.length <= byteCapacity(v, ecc)) {
      version = v;
      break;
    }
  }
  if (!version) {
    throw new Error(`QR data is too long for error correction level ${ecc}`);
  }
  const codewords = interleave(dataCodewords(bytes, version, ecc), version, ecc);
  const matrix = buildMatrix(version, ecc, codewords);

  let best = null;
  let bestScore = Infinity;
  for (let mask = 0; mask < 8; mask++) {
    const masked = applyMask(matrix, mask);
    writeFormatInfo(masked, matrix.size, ecc, mask);
    const score = penaltyScore(masked, matrix.size);
    if (score < bestScore) {
      bestScore = score;
      best = { mask, modules: masked };
    }
  }
  return { version, size: matrix.size, modules: best.modules, mask: best.mask };
}

export function encodeQr(text, { ecc = 'M' } = {}) {
  const level = String(ecc ?? '').toUpperCase();
  if (!ECC_LEVELS.includes(level)) {
    throw new Error(`Unsupported QR error correction level: ${ecc}`);
  }
  const { version, size, modules } = encodeToMatrix(text, level);
  return { version, size, modules };
}

function escapeXml(value) {
  return String(value)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&apos;');
}

function pathData(modules, size) {
  const parts = [];
  for (let y = 0; y < size; y++) {
    let x = 0;
    while (x < size) {
      if (!modules[y * size + x]) {
        x++;
        continue;
      }
      const start = x;
      while (x < size && modules[y * size + x]) x++;
      parts.push(`M${start} ${y}h${x - start}v1h${start - x}z`);
    }
  }
  return parts.join('');
}

export function renderQrSvg(text, { ecc = 'M', margin = 4, moduleSize = 4, title = '' } = {}) {
  if (!Number.isInteger(margin) || margin < 0) {
    throw new RangeError('QR margin must be a non-negative integer.');
  }
  if (!Number.isInteger(moduleSize) || moduleSize <= 0) {
    throw new RangeError('QR moduleSize must be a positive integer.');
  }
  const qr = encodeQr(text, { ecc });
  const total = (qr.size + margin * 2) * moduleSize;
  const titleText = String(title ?? '');
  const label = titleText.trim() || 'QR code';
  const titleTag = titleText ? `<title>${escapeXml(titleText)}</title>` : '';
  const darkPath = pathData(qr.modules, qr.size);
  return `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ${total} ${total}" width="${total}" height="${total}" role="img" aria-label="${escapeXml(label)}" shape-rendering="crispEdges">${titleTag}<rect width="100%" height="100%" fill="#ffffff"/><path transform="translate(${margin * moduleSize} ${margin * moduleSize}) scale(${moduleSize})" d="${darkPath}" fill="#000000"/></svg>`;
}
