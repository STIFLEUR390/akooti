/**
 * Local zero-dependency ISO/IEC 18004 QR Code matrix generator (Byte mode, EC Level M).
 *
 * Used to render `otpauth://totp/...` QR codes locally in SVG without any external
 * service or DOM canvas dependency. Supports Versions 1–15 (up to 412 UTF-8 bytes).
 */

interface VersionSpec {
  version: number;
  size: number;
  ecPerBlock: number;
  g1Blocks: number;
  g1Data: number;
  g2Blocks: number;
  g2Data: number;
  alignment: readonly number[];
}

const VERSIONS: readonly VersionSpec[] = [
  {
    version: 1,
    size: 21,
    ecPerBlock: 10,
    g1Blocks: 1,
    g1Data: 16,
    g2Blocks: 0,
    g2Data: 0,
    alignment: [],
  },
  {
    version: 2,
    size: 25,
    ecPerBlock: 16,
    g1Blocks: 1,
    g1Data: 28,
    g2Blocks: 0,
    g2Data: 0,
    alignment: [6, 18],
  },
  {
    version: 3,
    size: 29,
    ecPerBlock: 26,
    g1Blocks: 1,
    g1Data: 44,
    g2Blocks: 0,
    g2Data: 0,
    alignment: [6, 22],
  },
  {
    version: 4,
    size: 33,
    ecPerBlock: 18,
    g1Blocks: 2,
    g1Data: 32,
    g2Blocks: 0,
    g2Data: 0,
    alignment: [6, 26],
  },
  {
    version: 5,
    size: 37,
    ecPerBlock: 24,
    g1Blocks: 2,
    g1Data: 43,
    g2Blocks: 0,
    g2Data: 0,
    alignment: [6, 30],
  },
  {
    version: 6,
    size: 41,
    ecPerBlock: 16,
    g1Blocks: 4,
    g1Data: 27,
    g2Blocks: 0,
    g2Data: 0,
    alignment: [6, 34],
  },
  {
    version: 7,
    size: 45,
    ecPerBlock: 18,
    g1Blocks: 4,
    g1Data: 31,
    g2Blocks: 0,
    g2Data: 0,
    alignment: [6, 22, 38],
  },
  {
    version: 8,
    size: 49,
    ecPerBlock: 22,
    g1Blocks: 2,
    g1Data: 38,
    g2Blocks: 2,
    g2Data: 39,
    alignment: [6, 24, 42],
  },
  {
    version: 9,
    size: 53,
    ecPerBlock: 22,
    g1Blocks: 3,
    g1Data: 36,
    g2Blocks: 2,
    g2Data: 37,
    alignment: [6, 26, 46],
  },
  {
    version: 10,
    size: 57,
    ecPerBlock: 26,
    g1Blocks: 4,
    g1Data: 43,
    g2Blocks: 1,
    g2Data: 44,
    alignment: [6, 28, 50],
  },
  {
    version: 11,
    size: 61,
    ecPerBlock: 30,
    g1Blocks: 1,
    g1Data: 50,
    g2Blocks: 4,
    g2Data: 51,
    alignment: [6, 30, 54],
  },
  {
    version: 12,
    size: 65,
    ecPerBlock: 22,
    g1Blocks: 6,
    g1Data: 36,
    g2Blocks: 2,
    g2Data: 37,
    alignment: [6, 32, 58],
  },
  {
    version: 13,
    size: 69,
    ecPerBlock: 22,
    g1Blocks: 8,
    g1Data: 37,
    g2Blocks: 1,
    g2Data: 38,
    alignment: [6, 34, 62],
  },
  {
    version: 14,
    size: 73,
    ecPerBlock: 24,
    g1Blocks: 4,
    g1Data: 40,
    g2Blocks: 5,
    g2Data: 41,
    alignment: [6, 26, 46, 66],
  },
  {
    version: 15,
    size: 77,
    ecPerBlock: 24,
    g1Blocks: 5,
    g1Data: 41,
    g2Blocks: 5,
    g2Data: 42,
    alignment: [6, 26, 48, 70],
  },
];

const GF_EXP = new Uint8Array(512);
const GF_LOG = new Uint8Array(256);
(() => {
  let x = 1;
  for (let i = 0; i < 255; i += 1) {
    GF_EXP[i] = x;
    GF_LOG[x] = i;
    x <<= 1;
    if (x & 0x100) {
      x ^= 0x11d;
    }
  }
  for (let i = 255; i < 512; i += 1) {
    GF_EXP[i] = GF_EXP[i - 255]!;
  }
})();

function gfMul(a: number, b: number): number {
  if (a === 0 || b === 0) {
    return 0;
  }
  return GF_EXP[(GF_LOG[a]! + GF_LOG[b]!) % 255]!;
}

function rsGenerator(degree: number): Uint8Array {
  let poly = new Uint8Array([1]);
  for (let i = 0; i < degree; i += 1) {
    const factor = GF_EXP[i]!;
    const next = new Uint8Array(poly.length + 1);
    for (let j = 0; j < poly.length; j += 1) {
      next[j] = (next[j] ?? 0) ^ poly[j]!;
      next[j + 1] = (next[j + 1] ?? 0) ^ gfMul(poly[j]!, factor);
    }
    poly = next;
  }
  return poly;
}

function rsRemainder(data: Uint8Array, ecCount: number): Uint8Array {
  const gen = rsGenerator(ecCount);
  const work = new Uint8Array(data.length + ecCount);
  work.set(data);
  for (let i = 0; i < data.length; i += 1) {
    const lead = work[i]!;
    if (lead !== 0) {
      for (let j = 0; j < gen.length; j += 1) {
        work[i + j] = work[i + j]! ^ gfMul(gen[j]!, lead);
      }
    }
  }
  return work.slice(data.length);
}

function pickVersion(byteLength: number): VersionSpec {
  for (const spec of VERSIONS) {
    const totalDataBytes = spec.g1Blocks * spec.g1Data + spec.g2Blocks * spec.g2Data;
    const countBits = spec.version <= 9 ? 8 : 16;
    const overheadBits = 4 + countBits;
    const maxBytes = Math.floor((totalDataBytes * 8 - overheadBits) / 8);
    if (byteLength <= maxBytes) {
      return spec;
    }
  }
  throw new Error("QR payload exceeds maximum length");
}

function encodeCodewords(bytes: Uint8Array, spec: VersionSpec): Uint8Array {
  const totalData = spec.g1Blocks * spec.g1Data + spec.g2Blocks * spec.g2Data;
  const bits: number[] = [];
  const pushBits = (value: number, width: number) => {
    for (let shift = width - 1; shift >= 0; shift -= 1) {
      bits.push((value >>> shift) & 1);
    }
  };
  // Mode 0100 = Byte
  pushBits(0b0100, 4);
  pushBits(bytes.length, spec.version <= 9 ? 8 : 16);
  for (const b of bytes) {
    pushBits(b, 8);
  }
  const capacityBits = totalData * 8;
  const terminator = Math.min(4, capacityBits - bits.length);
  for (let i = 0; i < terminator; i += 1) {
    bits.push(0);
  }
  while (bits.length % 8 !== 0) {
    bits.push(0);
  }
  const dataBytes = new Uint8Array(totalData);
  let pos = 0;
  for (let i = 0; i < bits.length; i += 8) {
    let val = 0;
    for (let j = 0; j < 8; j += 1) {
      val = (val << 1) | (bits[i + j] ?? 0);
    }
    dataBytes[pos++] = val;
  }
  const padBytes = [0xec, 0x11];
  let padIdx = 0;
  while (pos < totalData) {
    dataBytes[pos++] = padBytes[padIdx % 2]!;
    padIdx += 1;
  }

  const dataBlocks: Uint8Array[] = [];
  const ecBlocks: Uint8Array[] = [];
  let offset = 0;
  for (let b = 0; b < spec.g1Blocks; b += 1) {
    const block = dataBytes.slice(offset, offset + spec.g1Data);
    offset += spec.g1Data;
    dataBlocks.push(block);
    ecBlocks.push(rsRemainder(block, spec.ecPerBlock));
  }
  for (let b = 0; b < spec.g2Blocks; b += 1) {
    const block = dataBytes.slice(offset, offset + spec.g2Data);
    offset += spec.g2Data;
    dataBlocks.push(block);
    ecBlocks.push(rsRemainder(block, spec.ecPerBlock));
  }

  const maxDataLen = Math.max(spec.g1Data, spec.g2Data);
  const out: number[] = [];
  for (let i = 0; i < maxDataLen; i += 1) {
    for (const block of dataBlocks) {
      if (i < block.length) {
        out.push(block[i]!);
      }
    }
  }
  for (let i = 0; i < spec.ecPerBlock; i += 1) {
    for (const block of ecBlocks) {
      if (i < block.length) {
        out.push(block[i]!);
      }
    }
  }
  return Uint8Array.from(out);
}

function buildFunctionGrid(spec: VersionSpec): { modules: Uint8Array; isFunc: Uint8Array } {
  const n = spec.size;
  const modules = new Uint8Array(n * n);
  const isFunc = new Uint8Array(n * n);
  const setFunc = (r: number, c: number, dark: boolean) => {
    if (r >= 0 && r < n && c >= 0 && c < n) {
      modules[r * n + c] = dark ? 1 : 0;
      isFunc[r * n + c] = 1;
    }
  };

  const drawFinder = (r0: number, c0: number) => {
    for (let dr = -1; dr <= 7; dr += 1) {
      for (let dc = -1; dc <= 7; dc += 1) {
        const dist = Math.max(Math.abs(dr - 3), Math.abs(dc - 3));
        const dark = dist !== 2 && dist !== 4;
        setFunc(r0 + dr, c0 + dc, dark);
      }
    }
  };

  drawFinder(0, 0);
  drawFinder(0, n - 7);
  drawFinder(n - 7, 0);

  for (let i = 8; i < n - 8; i += 1) {
    setFunc(6, i, i % 2 === 0);
    setFunc(i, 6, i % 2 === 0);
  }

  for (const r of spec.alignment) {
    for (const c of spec.alignment) {
      if ((r === 6 && c === 6) || (r === 6 && c === n - 7) || (r === n - 7 && c === 6)) {
        continue;
      }
      for (let dr = -2; dr <= 2; dr += 1) {
        for (let dc = -2; dc <= 2; dc += 1) {
          const dist = Math.max(Math.abs(dr), Math.abs(dc));
          setFunc(r + dr, c + dc, dist !== 1);
        }
      }
    }
  }

  // Reserve format info cells & dark module.
  for (let i = 0; i <= 8; i += 1) {
    if (i !== 6) {
      setFunc(8, i, false);
      setFunc(i, 8, false);
    }
  }
  for (let i = 0; i < 8; i += 1) {
    setFunc(8, n - 1 - i, false);
    if (i < 7) {
      setFunc(n - 1 - i, 8, false);
    }
  }
  setFunc(n - 8, 8, true);

  // Version information for versions >= 7
  if (spec.version >= 7) {
    let rem = spec.version;
    for (let i = 0; i < 12; i += 1) {
      rem = (rem << 1) ^ (((rem >>> 11) & 1) * 0x1f25);
    }
    const bits = (spec.version << 12) | rem;
    for (let i = 0; i < 18; i += 1) {
      const dark = ((bits >>> i) & 1) === 1;
      const a = Math.floor(i / 3);
      const b = n - 11 + (i % 3);
      setFunc(a, b, dark);
      setFunc(b, a, dark);
    }
  }

  return { modules, isFunc };
}

function drawFormat(modules: Uint8Array, n: number, mask: number): void {
  // EC Level M = 00
  const data = mask & 0x7;
  let rem = data;
  for (let i = 0; i < 10; i += 1) {
    rem = (rem << 1) ^ (((rem >>> 9) & 1) * 0x537);
  }
  const bits = ((data << 10) | rem) ^ 0x5412;

  for (let i = 0; i <= 5; i += 1) {
    modules[8 * n + i] = (bits >>> i) & 1;
  }
  modules[8 * n + 7] = (bits >>> 6) & 1;
  modules[8 * n + 8] = (bits >>> 7) & 1;
  modules[7 * n + 8] = (bits >>> 8) & 1;
  for (let i = 9; i < 15; i += 1) {
    modules[(14 - i) * n + 8] = (bits >>> i) & 1;
  }

  for (let i = 0; i < 8; i += 1) {
    modules[8 * n + (n - 1 - i)] = (bits >>> i) & 1;
  }
  for (let i = 8; i < 15; i += 1) {
    modules[(n - 15 + i) * n + 8] = (bits >>> i) & 1;
  }
}

function maskBit(mask: number, r: number, c: number): boolean {
  switch (mask) {
    case 0:
      return (r + c) % 2 === 0;
    case 1:
      return r % 2 === 0;
    case 2:
      return c % 3 === 0;
    case 3:
      return (r + c) % 3 === 0;
    case 4:
      return (Math.floor(r / 2) + Math.floor(c / 3)) % 2 === 0;
    case 5:
      return ((r * c) % 2) + ((r * c) % 3) === 0;
    case 6:
      return (((r * c) % 2) + ((r * c) % 3)) % 2 === 0;
    default:
      return (((r + c) % 2) + ((r * c) % 3)) % 2 === 0;
  }
}

function penaltyScore(modules: Uint8Array, n: number): number {
  let score = 0;
  for (let r = 0; r < n; r += 1) {
    let runColor = -1;
    let runLen = 0;
    for (let c = 0; c < n; c += 1) {
      const bit = modules[r * n + c]!;
      if (bit === runColor) {
        runLen += 1;
      } else {
        if (runLen >= 5) {
          score += 3 + (runLen - 5);
        }
        runColor = bit;
        runLen = 1;
      }
    }
    if (runLen >= 5) {
      score += 3 + (runLen - 5);
    }
  }
  for (let c = 0; c < n; c += 1) {
    let runColor = -1;
    let runLen = 0;
    for (let r = 0; r < n; r += 1) {
      const bit = modules[r * n + c]!;
      if (bit === runColor) {
        runLen += 1;
      } else {
        if (runLen >= 5) {
          score += 3 + (runLen - 5);
        }
        runColor = bit;
        runLen = 1;
      }
    }
    if (runLen >= 5) {
      score += 3 + (runLen - 5);
    }
  }
  for (let r = 0; r < n - 1; r += 1) {
    for (let c = 0; c < n - 1; c += 1) {
      const bit = modules[r * n + c]!;
      if (
        bit === modules[r * n + c + 1]! &&
        bit === modules[(r + 1) * n + c]! &&
        bit === modules[(r + 1) * n + c + 1]!
      ) {
        score += 3;
      }
    }
  }
  return score;
}

/** Generates a square boolean matrix (`true` = dark module) for `text`. */
export function generateQrMatrix(text: string): boolean[][] {
  const bytes = new TextEncoder().encode(text);
  const spec = pickVersion(bytes.length);
  const codewords = encodeCodewords(bytes, spec);
  const { modules: base, isFunc } = buildFunctionGrid(spec);
  const n = spec.size;

  // Place codeword bits in zigzag columns right-to-left (skipping column 6).
  let bitIdx = 0;
  let upward = true;
  for (let right = n - 1; right >= 1; right -= 2) {
    if (right === 6) {
      right = 5;
    }
    for (let step = 0; step < n; step += 1) {
      const r = upward ? n - 1 - step : step;
      for (let dx = 0; dx < 2; dx += 1) {
        const c = right - dx;
        if (isFunc[r * n + c] === 0) {
          let bit = 0;
          if (bitIdx < codewords.length * 8) {
            bit = (codewords[bitIdx >>> 3]! >>> (7 - (bitIdx & 7))) & 1;
            bitIdx += 1;
          }
          base[r * n + c] = bit;
        }
      }
    }
    upward = !upward;
  }

  let bestMask = 0;
  let bestScore = Number.POSITIVE_INFINITY;
  let bestGrid = base;
  for (let mask = 0; mask < 8; mask += 1) {
    const candidate = base.slice();
    for (let r = 0; r < n; r += 1) {
      for (let c = 0; c < n; c += 1) {
        if (isFunc[r * n + c] === 0 && maskBit(mask, r, c)) {
          candidate[r * n + c] = candidate[r * n + c]! ^ 1;
        }
      }
    }
    drawFormat(candidate, n, mask);
    const score = penaltyScore(candidate, n);
    if (score < bestScore) {
      bestScore = score;
      bestMask = mask;
      bestGrid = candidate;
    }
  }
  drawFormat(bestGrid, n, bestMask);

  const matrix: boolean[][] = [];
  for (let r = 0; r < n; r += 1) {
    const row: boolean[] = [];
    for (let c = 0; c < n; c += 1) {
      row.push(bestGrid[r * n + c] === 1);
    }
    matrix.push(row);
  }
  return matrix;
}
