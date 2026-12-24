/**
 * 哈希实现：用于「已知明文 → 验证是哪种哈希」。
 *
 * 仅凭摘要本身无法反推算法，只能按长度估计；但当用户/Agent 同时提供
 * 原文时，可以逐一计算并精确判定。因此这里内置常见算法。
 *
 * SHA-256 / SHA-384 / SHA-512 的常量通过 BigInt 整数平方根 / 立方根
 * 从素数生成，避免手抄常量表出错；MD5 常量由 sin 生成。
 */

import type { HashAlgo } from './types.ts';
import { bytesToHex, utf8Encode } from './bytes.ts';
import { blake2s256, keccak256, ripemd160, sha3_256, sha3_512, sm3, utf16leEncode } from './hashes-ext.ts';

export type { HashAlgo } from './types.ts';
export const HASH_ALGOS: HashAlgo[] = [
  'md5', 'md4', 'sha1', 'sha224', 'sha256', 'sha384', 'sha512', 'crc32',
  'sha3-256', 'sha3-512', 'keccak256', 'sha512-256',
  'ripemd160', 'sm3', 'ntlm', 'blake2s256',
];

/** SHA-512/256 的 IV：8 个素数的立方根小数部分（FIPS 180-4 定义） */
const SHA512_256_H: bigint[] = [
  BigInt('0x22312194FC2BF72C'), BigInt('0x9F555FA3C84C64C2'),
  BigInt('0x2393B86B6F53B151'), BigInt('0x963877195940EABD'),
  BigInt('0x96283EE2A88EFFE3'), BigInt('0xBE5E1E2553863992'),
  BigInt('0x2B0199FC2C85B8AA'), BigInt('0x0EB72DDC81C52CA2'),
];

function rotl32(x: number, n: number): number {
  return ((x << n) | (x >>> (32 - n))) >>> 0;
}

function rotr32(x: number, n: number): number {
  return ((x >>> n) | (x << (32 - n))) >>> 0;
}

function add32(...xs: number[]): number {
  let s = 0;
  for (const x of xs) s = (s + (x >>> 0)) >>> 0;
  return s;
}

/** 任意个 uint32 相加并取低 32 位（与 add32 等价，但接受数组，更易读） */
function addInts32(xs: number[]): number {
  let s = 0;
  for (const x of xs) s = (s + (x >>> 0)) >>> 0;
  return s;
}

// ---------------------------------------------------------------------------
// MD5 / MD4
// ---------------------------------------------------------------------------

const MD5_K = Array.from({ length: 64 }, (_, i) => Math.floor(Math.abs(Math.sin(i + 1)) * 4294967296) >>> 0);
const MD5_S = [
  7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22,
  5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20,
  4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23,
  6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
];
const MD4_S1 = [3, 7, 11, 19, 3, 7, 11, 19, 3, 7, 11, 19, 3, 7, 11, 19];
const MD4_S2 = [3, 5, 9, 13, 3, 5, 9, 13, 3, 5, 9, 13, 3, 5, 9, 13];
const MD4_S3 = [3, 9, 11, 15, 3, 9, 11, 15, 3, 9, 11, 15, 3, 9, 11, 15];

function padBigEndian(bytes: Uint8Array, blockSize: number, trailer: number): Uint8Array {
  const len = bytes.length;
  const total = Math.ceil((len + 1 + trailer) / blockSize) * blockSize;
  const out = new Uint8Array(total);
  out.set(bytes);
  out[len] = 0x80;
  const bitLen = BigInt(len) * 8n;
  const data = new DataView(out.buffer, total - trailer, trailer);
  if (trailer === 8) {
    data.setUint32(0, Number((bitLen >> 32n) & 0xffffffffn), false);
    data.setUint32(4, Number(bitLen & 0xffffffffn), false);
  } else {
    data.setBigUint64(0, (bitLen >> 64n) & MASK64, false);
    data.setBigUint64(8, bitLen & MASK64, false);
  }
  return out;
}

function md5Pad(bytes: Uint8Array): Uint8Array {
  const len = bytes.length;
  const total = Math.ceil((len + 1 + 8) / 64) * 64;
  const out = new Uint8Array(total);
  out.set(bytes);
  out[len] = 0x80;
  const bitLen = BigInt(len) * 8n;
  const view = new DataView(out.buffer, total - 8, 8);
  view.setUint32(0, Number(bitLen & 0xffffffffn), true);
  view.setUint32(4, Number((bitLen >> 32n) & 0xffffffffn), true);
  return out;
}

function md5(bytes: Uint8Array): Uint8Array {
  const padded = md5Pad(bytes);
  let a0 = 0x67452301;
  let b0 = 0xefcdab89;
  let c0 = 0x98badcfe;
  let d0 = 0x10325476;
  const view = new DataView(padded.buffer, padded.byteOffset);
  for (let off = 0; off < padded.length; off += 64) {
    const M: number[] = [];
    for (let j = 0; j < 16; j++) M.push(view.getUint32(off + j * 4, true));
    let A = a0;
    let B = b0;
    let C = c0;
    let D = d0;
    for (let i = 0; i < 64; i++) {
      let F: number;
      let g: number;
      if (i < 16) {
        F = (B & C) | (~B & D);
        g = i;
      } else if (i < 32) {
        F = (D & B) | (~D & C);
        g = (5 * i + 1) % 16;
      } else if (i < 48) {
        F = B ^ C ^ D;
        g = (3 * i + 5) % 16;
      } else {
        F = C ^ (B | ~D);
        g = (7 * i) % 16;
      }
      F = add32(F, A, MD5_K[i], M[g]);
      A = D;
      D = C;
      C = B;
      B = add32(B, rotl32(F, MD5_S[i]));
    }
    a0 = add32(a0, A);
    b0 = add32(b0, B);
    c0 = add32(c0, C);
    d0 = add32(d0, D);
  }
  const out = new Uint8Array(16);
  const ov = new DataView(out.buffer);
  ov.setUint32(0, a0, true);
  ov.setUint32(4, b0, true);
  ov.setUint32(8, c0, true);
  ov.setUint32(12, d0, true);
  return out;
}

function md4(bytes: Uint8Array): Uint8Array {
  const padded = md5Pad(bytes);
  let a0 = 0x67452301;
  let b0 = 0xefcdab89;
  let c0 = 0x98badcfe;
  let d0 = 0x10325476;
  const view = new DataView(padded.buffer, padded.byteOffset);
  for (let off = 0; off < padded.length; off += 64) {
    const M: number[] = [];
    for (let j = 0; j < 16; j++) M.push(view.getUint32(off + j * 4, true));
    let A = a0;
    let B = b0;
    let C = c0;
    let D = d0;
    for (let i = 0; i < 16; i++) {
      const F = (B & C) | (~B & D);
      const r = add32(A, F, M[i]);
      A = D;
      D = C;
      C = B;
      B = rotl32(r, MD4_S1[i]);
    }
    for (let i = 0; i < 16; i++) {
      const F = (B & C) | (B & D) | (C & D);
      const r = add32(A, F, M[(i % 4) * 4 + Math.floor(i / 4)], 0x5a827999);
      A = D;
      D = C;
      C = B;
      B = rotl32(r, MD4_S2[i]);
    }
    for (let i = 0; i < 16; i++) {
      const F = B ^ C ^ D;
      const order = [0, 8, 4, 12, 2, 10, 6, 14, 1, 9, 5, 13, 3, 11, 7, 15];
      const r = add32(A, F, M[order[i]], 0x6ed9eba1);
      A = D;
      D = C;
      C = B;
      B = rotl32(r, MD4_S3[i]);
    }
    a0 = add32(a0, A);
    b0 = add32(b0, B);
    c0 = add32(c0, C);
    d0 = add32(d0, D);
  }
  const out = new Uint8Array(16);
  const ov = new DataView(out.buffer);
  ov.setUint32(0, a0, true);
  ov.setUint32(4, b0, true);
  ov.setUint32(8, c0, true);
  ov.setUint32(12, d0, true);
  return out;
}

// ---------------------------------------------------------------------------
// SHA-1
// ---------------------------------------------------------------------------

function sha1(bytes: Uint8Array): Uint8Array {
  const padded = padBigEndian(bytes, 64, 8);
  let h0 = 0x67452301;
  let h1 = 0xefcdab89;
  let h2 = 0x98badcfe;
  let h3 = 0x10325476;
  let h4 = 0xc3d2e1f0;
  const view = new DataView(padded.buffer, padded.byteOffset);
  for (let off = 0; off < padded.length; off += 64) {
    const W = new Uint32Array(80);
    for (let i = 0; i < 16; i++) W[i] = view.getUint32(off + i * 4, false);
    for (let i = 16; i < 80; i++) W[i] = rotl32(W[i - 3] ^ W[i - 8] ^ W[i - 14] ^ W[i - 16], 1);
    let A = h0;
    let B = h1;
    let C = h2;
    let D = h3;
    let E = h4;
    for (let i = 0; i < 80; i++) {
      let F: number;
      let K: number;
      if (i < 20) {
        F = (B & C) | (~B & D);
        K = 0x5a827999;
      } else if (i < 40) {
        F = B ^ C ^ D;
        K = 0x6ed9eba1;
      } else if (i < 60) {
        F = (B & C) | (B & D) | (C & D);
        K = 0x8f1bbcdc;
      } else {
        F = B ^ C ^ D;
        K = 0xca62c1d6;
      }
      const temp = add32(rotl32(A, 5), F, E, K, W[i]);
      E = D;
      D = C;
      C = rotl32(B, 30);
      B = A;
      A = temp;
    }
    h0 = add32(h0, A);
    h1 = add32(h1, B);
    h2 = add32(h2, C);
    h3 = add32(h3, D);
    h4 = add32(h4, E);
  }
  const out = new Uint8Array(20);
  const ov = new DataView(out.buffer);
  ov.setUint32(0, h0, false);
  ov.setUint32(4, h1, false);
  ov.setUint32(8, h2, false);
  ov.setUint32(12, h3, false);
  ov.setUint32(16, h4, false);
  return out;
}

// ---------------------------------------------------------------------------
// 素数、整数平方根 / 立方根 → SHA-2 常量
// ---------------------------------------------------------------------------

function firstPrimes(n: number): bigint[] {
  const primes: bigint[] = [];
  let candidate = 2;
  while (primes.length < n) {
    let isPrime = true;
    for (let d = 2; d * d <= candidate; d++) {
      if (candidate % d === 0) {
        isPrime = false;
        break;
      }
    }
    if (isPrime) primes.push(BigInt(candidate));
    candidate++;
  }
  return primes;
}

function isqrtBig(n: bigint): bigint {
  if (n < 2n) return n;
  let x = 1n << BigInt(Math.ceil(n.toString(2).length / 2) + 1);
  let y = (x + n / x) >> 1n;
  while (y < x) {
    x = y;
    y = (x + n / x) >> 1n;
  }
  return x;
}

function icbrtBig(n: bigint): bigint {
  if (n < 8n) return n < 2n ? n : 1n;
  let x = 1n << BigInt(Math.ceil(n.toString(2).length / 3) + 1);
  let y = (2n * x + n / (x * x)) / 3n;
  while (y < x) {
    x = y;
    y = (2n * x + n / (x * x)) / 3n;
  }
  while ((x + 1n) ** 3n <= n) x++;
  while (x ** 3n > n) x--;
  return x;
}

const PRIMES_80 = firstPrimes(80);
const MASK32 = 0xffffffffn;
const MASK64 = (1n << 64n) - 1n;

const SHA256_K = PRIMES_80.slice(0, 64).map((p) => Number(icbrtBig(p << 96n) & MASK32));
const SHA256_H = PRIMES_80.slice(0, 8).map((p) => Number(isqrtBig(p << 64n) & MASK32));
const SHA512_K = PRIMES_80.map((p) => icbrtBig(p << 192n) & MASK64);
const SHA512_H = PRIMES_80.slice(0, 8).map((p) => isqrtBig(p << 128n) & MASK64);
const SHA384_H = PRIMES_80.slice(8, 16).map((p) => isqrtBig(p << 128n) & MASK64);

// ---------------------------------------------------------------------------
// SHA-256
// ---------------------------------------------------------------------------

function sha256(bytes: Uint8Array): Uint8Array {
  const padded = padBigEndian(bytes, 64, 8);
  const H = SHA256_H.slice();
  const view = new DataView(padded.buffer, padded.byteOffset);
  for (let off = 0; off < padded.length; off += 64) {
    const W = new Uint32Array(64);
    for (let i = 0; i < 16; i++) W[i] = view.getUint32(off + i * 4, false);
    for (let i = 16; i < 64; i++) {
      const s0 = rotr32(W[i - 15], 7) ^ rotr32(W[i - 15], 18) ^ (W[i - 15] >>> 3);
      const s1 = rotr32(W[i - 2], 17) ^ rotr32(W[i - 2], 19) ^ (W[i - 2] >>> 10);
      W[i] = add32(W[i - 16], s0, W[i - 7], s1);
    }
    let a = H[0];
    let b = H[1];
    let c = H[2];
    let d = H[3];
    let e = H[4];
    let f = H[5];
    let g = H[6];
    let h = H[7];
    for (let i = 0; i < 64; i++) {
      const S1 = rotr32(e, 6) ^ rotr32(e, 11) ^ rotr32(e, 25);
      const ch = (e & f) ^ (~e & g);
      const t1 = addInts32([h, S1, ch, SHA256_K[i], W[i]]);
      const S0 = rotr32(a, 2) ^ rotr32(a, 13) ^ rotr32(a, 22);
      const maj = (a & b) ^ (a & c) ^ (b & c);
      const t2 = addInts32([S0, maj]);
      h = g;
      g = f;
      f = e;
      e = add32(d, t1);
      d = c;
      c = b;
      b = a;
      a = add32(t1, t2);
    }
    H[0] = add32(H[0], a);
    H[1] = add32(H[1], b);
    H[2] = add32(H[2], c);
    H[3] = add32(H[3], d);
    H[4] = add32(H[4], e);
    H[5] = add32(H[5], f);
    H[6] = add32(H[6], g);
    H[7] = add32(H[7], h);
  }
  const out = new Uint8Array(32);
  const ov = new DataView(out.buffer);
  for (let i = 0; i < 8; i++) ov.setUint32(i * 4, H[i], false);
  return out;
}

// ---------------------------------------------------------------------------
// SHA-512 / SHA-384（BigInt）
// ---------------------------------------------------------------------------

function rotr64(x: bigint, n: bigint): bigint {
  return ((x >> n) | ((x << (64n - n)) & MASK64)) & MASK64;
}

function padBigIntBE(bytes: Uint8Array): Uint8Array {
  const len = bytes.length;
  const total = Math.ceil((len + 1 + 16) / 128) * 128;
  const out = new Uint8Array(total);
  out.set(bytes);
  out[len] = 0x80;
  const bitLen = BigInt(len) * 8n;
  const v = new DataView(out.buffer, total - 16, 16);
  v.setBigUint64(0, (bitLen >> 64n) & MASK64, false);
  v.setBigUint64(8, bitLen & MASK64, false);
  return out;
}

function sha512Core(bytes: Uint8Array, iv: bigint[], outBytes: number): Uint8Array {
  const padded = padBigIntBE(bytes);
  const H = iv.slice();
  const view = new DataView(padded.buffer, padded.byteOffset);
  for (let off = 0; off < padded.length; off += 128) {
    const W: bigint[] = [];
    for (let i = 0; i < 16; i++) W.push(view.getBigUint64(off + i * 8, false));
    for (let i = 16; i < 80; i++) {
      const s0 = rotr64(W[i - 15], 1n) ^ rotr64(W[i - 15], 8n) ^ (W[i - 15] >> 7n);
      const s1 = rotr64(W[i - 2], 19n) ^ rotr64(W[i - 2], 61n) ^ (W[i - 2] >> 6n);
      W.push((W[i - 16] + s0 + W[i - 7] + s1) & MASK64);
    }
    let a = H[0];
    let b = H[1];
    let c = H[2];
    let d = H[3];
    let e = H[4];
    let f = H[5];
    let g = H[6];
    let h = H[7];
    for (let i = 0; i < 80; i++) {
      const S1 = rotr64(e, 14n) ^ rotr64(e, 18n) ^ rotr64(e, 41n);
      const ch = (e & f) ^ (~e & MASK64 & g);
      const t1 = (h + S1 + ch + SHA512_K[i] + W[i]) & MASK64;
      const S0 = rotr64(a, 28n) ^ rotr64(a, 34n) ^ rotr64(a, 39n);
      const maj = (a & b) ^ (a & c) ^ (b & c);
      const t2 = (S0 + maj) & MASK64;
      h = g;
      g = f;
      f = e;
      e = (d + t1) & MASK64;
      d = c;
      c = b;
      b = a;
      a = (t1 + t2) & MASK64;
    }
    H[0] = (H[0] + a) & MASK64;
    H[1] = (H[1] + b) & MASK64;
    H[2] = (H[2] + c) & MASK64;
    H[3] = (H[3] + d) & MASK64;
    H[4] = (H[4] + e) & MASK64;
    H[5] = (H[5] + f) & MASK64;
    H[6] = (H[6] + g) & MASK64;
    H[7] = (H[7] + h) & MASK64;
  }
  const full = new Uint8Array(64);
  const ov = new DataView(full.buffer);
  for (let i = 0; i < 8; i++) ov.setBigUint64(i * 8, H[i], false);
  return full.slice(0, outBytes);
}

function sha512(bytes: Uint8Array): Uint8Array {
  return sha512Core(bytes, SHA512_H, 64);
}

function sha384(bytes: Uint8Array): Uint8Array {
  return sha512Core(bytes, SHA384_H, 48);
}

/** SHA-224：与 SHA-256 同构，取特殊 IV 并截断到 28 字节 */
const SHA224_H = [
  0xc1059ed8, 0x367cd507, 0x3070dd17, 0xf70e5939,
  0xffc00b31, 0x68581511, 0x64f98fa7, 0xbefa4fa4,
];

function sha224(bytes: Uint8Array): Uint8Array {
  const padded = padBigEndian(bytes, 64, 8);
  const H = SHA224_H.slice();
  const view = new DataView(padded.buffer, padded.byteOffset);
  for (let off = 0; off < padded.length; off += 64) {
    const W = new Uint32Array(64);
    for (let i = 0; i < 16; i++) W[i] = view.getUint32(off + i * 4, false);
    for (let i = 16; i < 64; i++) {
      const s0 = rotr32(W[i - 15], 7) ^ rotr32(W[i - 15], 18) ^ (W[i - 15] >>> 3);
      const s1 = rotr32(W[i - 2], 17) ^ rotr32(W[i - 2], 19) ^ (W[i - 2] >>> 10);
      W[i] = addInts32([W[i - 16], s0, W[i - 7], s1]);
    }
    let a = H[0], b = H[1], c = H[2], d = H[3];
    let e = H[4], f = H[5], g = H[6], h = H[7];
    for (let i = 0; i < 64; i++) {
      const S1 = rotr32(e, 6) ^ rotr32(e, 11) ^ rotr32(e, 25);
      const ch = (e & f) ^ (~e & g);
      const t1 = addInts32([h, S1, ch, SHA256_K[i], W[i]]);
      const S0 = rotr32(a, 2) ^ rotr32(a, 13) ^ rotr32(a, 22);
      const maj = (a & b) ^ (a & c) ^ (b & c);
      const t2 = addInts32([S0, maj]);
      h = g; g = f; f = e; e = addInts32([d, t1]);
      d = c; c = b; b = a; a = addInts32([t1, t2]);
    }
    H[0] = addInts32([H[0], a]); H[1] = addInts32([H[1], b]);
    H[2] = addInts32([H[2], c]); H[3] = addInts32([H[3], d]);
    H[4] = addInts32([H[4], e]); H[5] = addInts32([H[5], f]);
    H[6] = addInts32([H[6], g]); H[7] = addInts32([H[7], h]);
  }
  const out = new Uint8Array(32);
  const ov = new DataView(out.buffer);
  for (let i = 0; i < 8; i++) ov.setUint32(i * 4, H[i], false);
  return out.slice(0, 28);
}

// ---------------------------------------------------------------------------
// CRC32
// ---------------------------------------------------------------------------

const CRC32_TABLE = (() => {
  const table = new Uint32Array(256);
  for (let i = 0; i < 256; i++) {
    let c = i;
    for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    table[i] = c >>> 0;
  }
  return table;
})();

function crc32(bytes: Uint8Array): Uint8Array {
  let crc = 0xffffffff;
  for (const b of bytes) crc = CRC32_TABLE[(crc ^ b) & 0xff] ^ (crc >>> 8);
  crc = (crc ^ 0xffffffff) >>> 0;
  const out = new Uint8Array(4);
  new DataView(out.buffer).setUint32(0, crc, false);
  return out;
}

// ---------------------------------------------------------------------------
// 统一入口
// ---------------------------------------------------------------------------

export function digest(algo: HashAlgo, bytes: Uint8Array): Uint8Array {
  switch (algo) {
    case 'md5':
      return md5(bytes);
    case 'md4':
      return md4(bytes);
    case 'sha1':
      return sha1(bytes);
    case 'sha256':
      return sha256(bytes);
    case 'sha224':
      return sha224(bytes);
    case 'sha384':
      return sha384(bytes);
    case 'sha512':
      return sha512(bytes);
    case 'crc32':
      return crc32(bytes);
    case 'sha3-256':
      return sha3_256(bytes);
    case 'sha3-512':
      return sha3_512(bytes);
    case 'keccak256':
      return keccak256(bytes);
    case 'sha512-256':
      return sha512Core(bytes, SHA512_256_H, 32);
    case 'ripemd160':
      return ripemd160(bytes);
    case 'sm3':
      return sm3(bytes);
    case 'ntlm':
      // NTLM = MD4(UTF-16LE(password))；这里传入的是已编码字节
      return md4(bytes);
    case 'blake2s256':
      return blake2s256(bytes);
  }
}

export function digestHex(algo: HashAlgo, input: string | Uint8Array): string {
  // NTLM 对 UTF-16LE 编码的密码求 MD4；字符串输入需先按 Windows 的编码转换。
  // 传 Uint8Array 时视为调用方已完成编码。
  const bytes =
    typeof input === 'string'
      ? algo === 'ntlm'
        ? utf16leEncode(input)
        : utf8Encode(input)
      : input;
  // 异常兜底：纯 JS 实现保证不发生，但绝不能让识别流程因哈希崩溃
  try {
    return bytesToHex(digest(algo, bytes));
  } catch {
    return '';
  }
}

/** 双重 SHA-256，用于 Base58Check 校验 */
export function doubleSha256(bytes: Uint8Array): Uint8Array {
  return sha256(sha256(bytes));
}

const HASH_BYTES: Record<HashAlgo, number> = {
  md4: 16,
  md5: 16,
  sha1: 20,
  sha256: 32,
  sha224: 28,
  sha384: 48,
  sha512: 64,
  crc32: 4,
  'sha3-256': 32,
  'sha3-512': 64,
  keccak256: 32,
  'sha512-256': 32,
  ripemd160: 20,
  sm3: 32,
  ntlm: 16,
  blake2s256: 32,
};

export function hashBytes(algo: HashAlgo): number {
  return HASH_BYTES[algo];
}

/**
 * 校验一个十六进制摘要是否等于某个算法的结果。
 * 返回命中的算法列表（同长度算法可能同时命中，概率极低）。
 */
export function matchHash(algo: HashAlgo, digestHexStr: string, plaintext: string): boolean {
  const normalized = digestHexStr.replace(/^0x/i, '').toLowerCase();
  if (normalized.length !== HASH_BYTES[algo] * 2) return false;
  const computed = digestHex(algo, plaintext);
  return computed.length > 0 && computed === normalized;
}
