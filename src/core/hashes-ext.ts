/**
 * 扩展哈希算法。
 *
 * 为什么需要这些：仅凭摘要长度往往只能给出「一家人」的候选，
 * 例如 64 位 hex 可能是 SHA-256、SHA-3-256、Keccak-256、BLAKE2s、SM3 或 SHA-512/256。
 * 只看长度永远分不开，但在本地真的把每种算法算一遍再和输入比对，
 * 就能给出确定结论——这是本地工具相对「问 AI」的关键区别：
 * AI 只能猜，这里能验证。
 *
 * 实现约定：
 *   - 纯 TypeScript，不依赖 Node 内置模块，浏览器可直接运行；
 *   - 所有常量由程序生成或来自公开标准，不用手抄表；
 *   - 正确性由 tests/hashes-ext.test.ts 用已知测试向量交叉验证。
 */

import { utf8Encode, bytesToHex } from './bytes.ts';

const MASK64 = (1n << 64n) - 1n;

function rotl32(x: number, n: number): number {
  return ((x << n) | (x >>> (32 - n))) >>> 0;
}

function rotl64b(x: bigint, n: bigint): bigint {
  const r = Number(n);
  if (r === 0) return x & MASK64;
  return ((x << n) | (x >> (64n - n))) & MASK64;
}

/* ------------------------------------------------------------------------- */
/* SHA-3 / Keccak                                                             */
/* ------------------------------------------------------------------------- */

/** Keccak-f[1600] 的轮常量：由 LFSR 生成 */
const KECCAK_RC: bigint[] = (() => {
  const rc: bigint[] = [];
  let lfsr = 1;
  for (let i = 0; i < 24; i++) {
    let c = 0n;
    for (let j = 0; j < 7; j++) {
      if (lfsr & 1) c |= 1n << BigInt((1 << j) - 1);
      lfsr = lfsr & 0x80 ? ((lfsr << 1) ^ 0x71) & 0xff : (lfsr << 1) & 0xff;
    }
    rc.push(c);
  }
  return rc;
})();

/** 旋转偏移表 */
const KECCAK_ROT = [
  [0, 36, 3, 41, 18],
  [1, 44, 10, 45, 2],
  [62, 6, 43, 15, 61],
  [28, 55, 25, 21, 56],
  [27, 20, 39, 8, 14],
];

function keccakF(state: bigint[]): void {
  const B: bigint[] = new Array(25);
  const C: bigint[] = new Array(5);
  for (let round = 0; round < 24; round++) {
    // θ
    for (let x = 0; x < 5; x++) {
      C[x] = state[x] ^ state[x + 5] ^ state[x + 10] ^ state[x + 15] ^ state[x + 20];
    }
    for (let x = 0; x < 5; x++) {
      const D = C[(x + 4) % 5] ^ rotl64b(C[(x + 1) % 5], 1n);
      for (let y = 0; y < 25; y += 5) state[x + y] ^= D;
    }
    // ρ 与 π
    for (let x = 0; x < 5; x++) {
      for (let y = 0; y < 5; y++) {
        const idx = x + 5 * y;
        const rot = BigInt(KECCAK_ROT[x][y]);
        B[y + 5 * ((2 * x + 3 * y) % 5)] = rotl64b(state[idx], rot);
      }
    }
    // χ
    for (let y = 0; y < 25; y += 5) {
      for (let x = 0; x < 5; x++) {
        const b1 = B[y + ((x + 1) % 5)];
        const b2 = B[y + ((x + 2) % 5)];
        state[y + x] = (B[y + x] ^ ((~b1 & MASK64) & b2)) & MASK64;
      }
    }
    // ι
    state[0] ^= KECCAK_RC[round];
  }
}

/** Sponge 构造；domainPad 决定 SHA-3（0x06）还是 Keccak（0x01） */
function keccakSponge(bytes: Uint8Array, outBytes: number, rateBytes: number, domainPad: number): Uint8Array {
  const state: bigint[] = new Array(25).fill(0n);
  // 吸收：按 rate 分块，每块异或进 state 再置换
  const padded = new Uint8Array(Math.ceil((bytes.length + 1) / rateBytes) * rateBytes);
  padded.set(bytes);
  padded[bytes.length] ^= domainPad;
  padded[padded.length - 1] ^= 0x80;
  for (let off = 0; off < padded.length; off += rateBytes) {
    for (let i = 0; i < rateBytes / 8; i++) {
      state[i] ^= readLaneLE(padded, off + i * 8);
    }
    keccakF(state);
  }
  // 挤出
  const out = new Uint8Array(outBytes);
  let written = 0;
  while (written < outBytes) {
    for (let i = 0; i < rateBytes / 8 && written < outBytes; i++) {
      const lane = state[i];
      for (let b = 0; b < 8 && written < outBytes; b++) {
        out[written++] = Number((lane >> BigInt(8 * b)) & 0xffn);
      }
    }
    if (written < outBytes) keccakF(state);
  }
  return out;
}

function readLaneLE(bytes: Uint8Array, off: number): bigint {
  let lane = 0n;
  for (let i = 0; i < 8; i++) lane |= BigInt(bytes[off + i] ?? 0) << BigInt(8 * i);
  return lane;
}

export function sha3_256(bytes: Uint8Array): Uint8Array {
  return keccakSponge(bytes, 32, 136, 0x06);
}

export function sha3_512(bytes: Uint8Array): Uint8Array {
  return keccakSponge(bytes, 64, 72, 0x06);
}

/** Keccak-256（以太坊使用；与 SHA-3-256 的填充不同） */
export function keccak256(bytes: Uint8Array): Uint8Array {
  return keccakSponge(bytes, 32, 136, 0x01);
}

/* ------------------------------------------------------------------------- */
/* RIPEMD-160                                                                 */
/* ------------------------------------------------------------------------- */

const RMD_R = [
  0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15,
  7, 4, 13, 1, 10, 6, 15, 3, 12, 0, 9, 5, 2, 14, 11, 8,
  3, 10, 14, 4, 9, 15, 8, 1, 2, 7, 0, 6, 13, 11, 5, 12,
  1, 9, 11, 10, 0, 8, 12, 4, 13, 3, 7, 15, 14, 5, 6, 2,
  4, 0, 5, 9, 7, 12, 2, 10, 14, 1, 3, 8, 11, 6, 15, 13,
];
const RMD_RP = [
  5, 14, 7, 0, 9, 2, 11, 4, 13, 6, 15, 8, 1, 10, 3, 12,
  6, 11, 3, 7, 0, 13, 5, 10, 14, 15, 8, 12, 4, 9, 1, 2,
  15, 5, 1, 3, 7, 14, 6, 9, 11, 8, 12, 2, 10, 0, 4, 13,
  8, 6, 4, 1, 3, 11, 15, 0, 5, 12, 2, 13, 9, 7, 10, 14,
  12, 15, 10, 4, 1, 5, 8, 7, 6, 2, 13, 14, 0, 3, 9, 11,
];
const RMD_S = [
  11, 14, 15, 12, 5, 8, 7, 9, 11, 13, 14, 15, 6, 7, 9, 8,
  7, 6, 8, 13, 11, 9, 7, 15, 7, 12, 15, 9, 11, 7, 13, 12,
  11, 13, 6, 7, 14, 9, 13, 15, 14, 8, 13, 6, 5, 12, 7, 5,
  11, 12, 14, 15, 14, 15, 9, 8, 9, 14, 5, 6, 8, 6, 5, 12,
  9, 15, 5, 11, 6, 8, 13, 12, 5, 12, 13, 14, 11, 8, 5, 6,
];
const RMD_SP = [
  8, 9, 9, 11, 13, 15, 15, 5, 7, 7, 8, 11, 14, 14, 12, 6,
  9, 13, 15, 7, 12, 8, 9, 11, 7, 7, 12, 7, 6, 15, 13, 11,
  9, 7, 15, 11, 8, 6, 6, 14, 12, 13, 5, 14, 13, 13, 7, 5,
  15, 5, 8, 11, 14, 14, 6, 14, 6, 9, 12, 9, 12, 5, 15, 8,
  8, 5, 12, 9, 12, 5, 14, 6, 8, 13, 6, 5, 15, 13, 11, 11,
];
const RMD_K = [0x00000000, 0x5a827999, 0x6ed9eba1, 0x8f1bbcdc, 0xa953fd4e];
const RMD_KP = [0x50a28be6, 0x5c4dd124, 0x6d703ef3, 0x7a6d76e9, 0x00000000];

function rmdF(j: number, x: number, y: number, z: number): number {
  if (j < 16) return (x ^ y ^ z) >>> 0;
  if (j < 32) return ((x & y) | (~x & z)) >>> 0;
  if (j < 48) return ((x | ~y) ^ z) >>> 0;
  if (j < 64) return ((x & z) | (y & ~z)) >>> 0;
  return (x ^ (y | ~z)) >>> 0;
}

export function ripemd160(bytes: Uint8Array): Uint8Array {
  // 填充：与 MD5 相同的少量端小端填充
  const len = bytes.length;
  const total = Math.ceil((len + 9) / 64) * 64;
  const padded = new Uint8Array(total);
  padded.set(bytes);
  padded[len] = 0x80;
  const bitLen = BigInt(len) * 8n;
  const dv = new DataView(padded.buffer, total - 8, 8);
  dv.setUint32(0, Number(bitLen & 0xffffffffn), true);
  dv.setUint32(4, Number((bitLen >> 32n) & 0xffffffffn), true);

  let h0 = 0x67452301;
  let h1 = 0xefcdab89;
  let h2 = 0x98badcfe;
  let h3 = 0x10325476;
  let h4 = 0xc3d2e1f0;

  const X = new Uint32Array(16);
  for (let off = 0; off < total; off += 64) {
    for (let i = 0; i < 16; i++) X[i] = new DataView(padded.buffer, off, 64).getUint32(i * 4, true);
    let al = h0, bl = h1, cl = h2, dl = h3, el = h4;
    let ar = h0, br = h1, cr = h2, dr = h3, er = h4;
    for (let j = 0; j < 80; j++) {
      const round = Math.floor(j / 16);
      // 左线
      const t1 = (al + rmdF(j, bl, cl, dl) + X[RMD_R[j]] + RMD_K[round]) >>> 0;
      const tl = (rotl32(t1, RMD_S[j]) + el) >>> 0;
      al = el;
      el = dl;
      dl = rotl32(cl, 10);
      cl = bl;
      bl = tl;
      // 右线
      const t2 = (ar + rmdF(79 - j, br, cr, dr) + X[RMD_RP[j]] + RMD_KP[round]) >>> 0;
      const tr = (rotl32(t2, RMD_SP[j]) + er) >>> 0;
      ar = er;
      er = dr;
      dr = rotl32(cr, 10);
      cr = br;
      br = tr;
    }
    const t = (h1 + cl + dr) >>> 0;
    h1 = (h2 + dl + er) >>> 0;
    h2 = (h3 + el + ar) >>> 0;
    h3 = (h4 + al + br) >>> 0;
    h4 = (h0 + bl + cr) >>> 0;
    h0 = t;
  }
  const out = new Uint8Array(20);
  const ov = new DataView(out.buffer);
  [h0, h1, h2, h3, h4].forEach((h, i) => ov.setUint32(i * 4, h >>> 0, true));
  return out;
}

/* ------------------------------------------------------------------------- */
/* SM3（国密）                                                                */
/* ------------------------------------------------------------------------- */

const SM3_IV = [0x7380166f, 0x4914b2b9, 0x172442d7, 0xda8a0600, 0xa96f30bc, 0x163138aa, 0xe38dee4d, 0xb0fb0e4e];

const SM3_T = Array.from({ length: 64 }, (_, j) => (j < 16 ? 0x79cc4519 : 0x7a879d8a));

function sm3P0(x: number): number {
  return (x ^ rotl32(x, 9) ^ rotl32(x, 17)) >>> 0;
}

function sm3P1(x: number): number {
  return (x ^ rotl32(x, 15) ^ rotl32(x, 23)) >>> 0;
}

export function sm3(bytes: Uint8Array): Uint8Array {
  const len = bytes.length;
  const total = Math.ceil((len + 9) / 64) * 64;
  const padded = new Uint8Array(total);
  padded.set(bytes);
  padded[len] = 0x80;
  const bitLen = BigInt(len) * 8n;
  const dv = new DataView(padded.buffer, total - 8, 8);
  // 大端：前 4 字节放高位，后 4 字节放低位（len 远小于 2^32 时高位为 0）
  dv.setUint32(0, Number((bitLen >> 32n) & 0xffffffffn), false);
  dv.setUint32(4, Number(bitLen & 0xffffffffn), false);

  const V = SM3_IV.slice();
  const W = new Uint32Array(68);
  const W1 = new Uint32Array(64);

  for (let off = 0; off < total; off += 64) {
    const view = new DataView(padded.buffer, off, 64);
    for (let i = 0; i < 16; i++) W[i] = view.getUint32(i * 4, false);
    for (let j = 16; j < 68; j++) {
      W[j] =
        (sm3P1((W[j - 16] ^ W[j - 9] ^ rotl32(W[j - 3], 15)) >>> 0) ^ rotl32(W[j - 13], 7) ^ W[j - 6]) >>> 0;
    }
    for (let j = 0; j < 64; j++) W1[j] = (W[j] ^ W[j + 4]) >>> 0;

    let [A, B, C, D, E, F, G, H] = V;
    for (let j = 0; j < 64; j++) {
      const Tj = rotl32(SM3_T[j], j % 32);
      const SS1 = rotl32((rotl32(A, 12) + E + Tj) >>> 0, 7);
      const SS2 = (SS1 ^ rotl32(A, 12)) >>> 0;
      const FF = j < 16 ? (A ^ B ^ C) >>> 0 : ((A & B) | (A & C) | (B & C)) >>> 0;
      const GG = j < 16 ? (E ^ F ^ G) >>> 0 : ((E & F) | (~E & G)) >>> 0;
      const TT1 = (FF + D + SS2 + W1[j]) >>> 0;
      const TT2 = (GG + H + SS1 + W[j]) >>> 0;
      D = C;
      C = rotl32(B, 9);
      B = A;
      A = TT1;
      H = G;
      G = rotl32(F, 19);
      F = E;
      E = sm3P0(TT2);
    }
    V[0] ^= A; V[1] ^= B; V[2] ^= C; V[3] ^= D;
    V[4] ^= E; V[5] ^= F; V[6] ^= G; V[7] ^= H;
  }

  const out = new Uint8Array(32);
  const ov = new DataView(out.buffer);
  V.forEach((h, i) => ov.setUint32(i * 4, h >>> 0, false));
  return out;
}

/* ------------------------------------------------------------------------- */
/* NTLM：MD4(UTF-16LE(password))                                             */
/* ------------------------------------------------------------------------- */

/**
 * NTLM 就是 MD4 之于 UTF-16LE 编码的密码。
 * Windows SAM / NTDS.dit 导出、mimikatz 输出里最常见。
 * 实现在 hashes.ts 里（复用现有 MD4），这里只提供编码。
 */
export function utf16leEncode(s: string): Uint8Array {
  const out = new Uint8Array(s.length * 2);
  for (let i = 0; i < s.length; i++) {
    const code = s.charCodeAt(i);
    out[i * 2] = code & 0xff;
    out[i * 2 + 1] = code >> 8;
  }
  return out;
}

/** UTF-8 编码再算摘要的便捷入口，供测试与调用方复用 */
export function digestHexOf(fn: (b: Uint8Array) => Uint8Array, input: string | Uint8Array): string {
  return bytesToHex(fn(typeof input === 'string' ? utf8Encode(input) : input));
}

/* ------------------------------------------------------------------------- */
/* BLAKE2s-256                                                                */
/* ------------------------------------------------------------------------- */

/** BLAKE2s 的 IV：前 8 个素数的平方根前 32 位（与 SHA-256 IV 相同来源） */
const BLAKE2S_IV = [
  0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
  0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
];

/** BLAKE2s 消息调度 */
const BLAKE2S_SIGMA = [
  [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
  [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
  [11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4],
  [7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8],
  [9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13],
  [2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9],
  [12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11],
  [13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10],
  [6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5],
  [10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0],
];

function blake2sG(v: Uint32Array, a: number, b: number, c: number, d: number, x: number, y: number): void {
  v[a] = (v[a] + v[b] + x) >>> 0;
  v[d] = rotRight(v[d] ^ v[a], 16);
  v[c] = (v[c] + v[d]) >>> 0;
  v[b] = rotRight(v[b] ^ v[c], 12);
  v[a] = (v[a] + v[b] + y) >>> 0;
  v[d] = rotRight(v[d] ^ v[a], 8);
  v[c] = (v[c] + v[d]) >>> 0;
  v[b] = rotRight(v[b] ^ v[c], 7);
}

function rotRight(x: number, n: number): number {
  return ((x >>> n) | (x << (32 - n))) >>> 0;
}

export function blake2s256(bytes: Uint8Array): Uint8Array {
  // 带 32 位输出的 BLAKE2s：参数块只有 digest 长度与 key 长度非零
  const h = BLAKE2S_IV.slice();
  h[0] ^= 0x01010020; // depth=1, fanout=1, keylen=0, digestlen=32
  const blocks = Math.max(1, Math.ceil(bytes.length / 64));
  const padded = new Uint8Array(blocks * 64);
  padded.set(bytes);
  const v = new Uint32Array(16);
  const m = new Uint32Array(16);
  let t = 0;
  for (let i = 0; i < blocks; i++) {
    const off = i * 64;
    for (let j = 0; j < 16; j++) {
      const d = new DataView(padded.buffer, off + j * 4, 4);
      m[j] = d.getUint32(0, true);
    }
    // 压缩函数：只有最后一块计入消息长度
    const isLast = i === blocks - 1;
    t += isLast ? bytes.length - off : 64;
    // 空输入时长度记为 0
    if (bytes.length === 0) t = 0;
    for (let j = 0; j < 8; j++) v[j] = h[j];
    for (let j = 0; j < 8; j++) v[j + 8] = BLAKE2S_IV[j];
    v[12] ^= t & 0xffffffff;
    v[13] ^= 0;
    if (isLast) v[14] = ~v[14] >>> 0;
    for (let r = 0; r < 10; r++) {
      const s = BLAKE2S_SIGMA[r];
      blake2sG(v, 0, 4, 8, 12, m[s[0]], m[s[1]]);
      blake2sG(v, 1, 5, 9, 13, m[s[2]], m[s[3]]);
      blake2sG(v, 2, 6, 10, 14, m[s[4]], m[s[5]]);
      blake2sG(v, 3, 7, 11, 15, m[s[6]], m[s[7]]);
      blake2sG(v, 0, 5, 10, 15, m[s[8]], m[s[9]]);
      blake2sG(v, 1, 6, 11, 12, m[s[10]], m[s[11]]);
      blake2sG(v, 2, 7, 8, 13, m[s[12]], m[s[13]]);
      blake2sG(v, 3, 4, 9, 14, m[s[14]], m[s[15]]);
    }
    for (let j = 0; j < 8; j++) h[j] = (h[j] ^ v[j] ^ v[j + 8]) >>> 0;
  }
  const out = new Uint8Array(32);
  const ov = new DataView(out.buffer);
  for (let i = 0; i < 8; i++) ov.setUint32(i * 4, h[i], true);
  return out;
}
