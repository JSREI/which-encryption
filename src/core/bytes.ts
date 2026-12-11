/** 字节与文本之间的编解码工具。 */

const textEncoder = new TextEncoder();

export function utf8Encode(s: string): Uint8Array {
  return textEncoder.encode(s);
}

/** 严格 UTF-8 解码：不是合法 UTF-8 时返回 null */
export function utf8DecodeStrict(bytes: Uint8Array): string | null {
  try {
    return new TextDecoder('utf-8', { fatal: true }).decode(bytes);
  } catch {
    return null;
  }
}

/** 宽松 UTF-8 解码：非法字节替换为 U+FFFD */
export function utf8DecodeLenient(bytes: Uint8Array): string {
  return new TextDecoder('utf-8').decode(bytes);
}

export function bytesToHex(bytes: Uint8Array): string {
  let out = '';
  for (const b of bytes) out += b.toString(16).padStart(2, '0');
  return out;
}

export function hexToBytes(hex: string): Uint8Array | null {
  const clean = hex.replace(/^0x/i, '');
  if (clean.length % 2 !== 0 || /[^0-9a-fA-F]/.test(clean)) return null;
  const bytes = new Uint8Array(clean.length / 2);
  for (let i = 0; i < bytes.length; i++) bytes[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  return bytes;
}

export const BASE64_STD = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
export const BASE64_URL = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';
const B64_LOOKUP_STD = new Map<string, number>([...BASE64_STD].map((c, i) => [c, i]));
const B64_LOOKUP_URL = new Map<string, number>([...BASE64_URL].map((c, i) => [c, i]));

export interface Base64DecodeResult {
  bytes: Uint8Array | null;
  /** 输入里有填充符 */
  padded: boolean;
  /** 是否需要 URL-safe 变体才能全部解码 */
  usedUrlAlphabet: boolean;
  /** 非字母表字符（去掉空白后） */
  foreign: string[];
  error?: string;
}

/**
 * Base64 解码。
 *
 * 标准 Base64 与 URL-safe Base64 的区别仅在 `+/` 与 `-_`；
 * 为了识别，先按标准字母表尝试，若出现 `-_` 则改用 URL 字母表。
 * 允许缺失填充，允许内部换行 / 空白。
 */
export function decodeBase64(input: string): Base64DecodeResult {
  const raw = input.replace(/[\r\n\t ]/g, '');
  const padded = raw.endsWith('=');
  const stripped = raw.replace(/=+$/, '');
  const usedUrlAlphabet = /[-_]/.test(stripped);
  const lookup = usedUrlAlphabet ? B64_LOOKUP_URL : B64_LOOKUP_STD;
  const foreign: string[] = [];
  const values: number[] = [];
  for (const ch of stripped) {
    const v = lookup.get(ch);
    if (v === undefined) foreign.push(ch);
    else values.push(v);
  }
  if (foreign.length) {
    return { bytes: null, padded, usedUrlAlphabet, foreign, error: '包含 Base64 字母表之外的字符' };
  }
  if (raw.length % 4 === 1) {
    return { bytes: null, padded, usedUrlAlphabet, foreign, error: '长度模 4 为 1，无法构成完整的 Base64' };
  }
  if (padded && raw.length % 4 !== 0) {
    return { bytes: null, padded, usedUrlAlphabet, foreign, error: '有填充符但总长度不是 4 的倍数' };
  }
  // 填充符只允许在末尾，且最多两个
  if (/=[^=]/.test(raw) || /=+$/.test(raw) && raw.match(/=+/)![0].length > 2) {
    return { bytes: null, padded, usedUrlAlphabet, foreign, error: '填充符位置或数量不对' };
  }

  const outLen = Math.floor((values.length * 6) / 8);
  const bytes = new Uint8Array(outLen);
  let acc = 0;
  let bits = 0;
  let o = 0;
  for (const v of values) {
    acc = (acc << 6) | v;
    bits += 6;
    if (bits >= 8) {
      bits -= 8;
      bytes[o++] = (acc >> bits) & 0xff;
    }
  }
  // 剩余的低 bits 位应该全为 0（否则不是规范编码，但依然可解码）
  return { bytes, padded, usedUrlAlphabet, foreign };
}

export function encodeBase64(bytes: Uint8Array, urlSafe = false): string {
  const alphabet = urlSafe ? BASE64_URL : BASE64_STD;
  let out = '';
  for (let i = 0; i < bytes.length; i += 3) {
    const b0 = bytes[i];
    const b1 = bytes[i + 1];
    const b2 = bytes[i + 2];
    out += alphabet[b0 >> 2];
    out += alphabet[((b0 & 0x03) << 4) | (b1 === undefined ? 0 : b1 >> 4)];
    out += b1 === undefined ? '=' : alphabet[((b1 & 0x0f) << 2) | (b2 === undefined ? 0 : b2 >> 6)];
    out += b2 === undefined ? '=' : alphabet[b2 & 0x3f];
  }
  return out;
}

export const BASE32_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
const B32_LOOKUP = new Map<string, number>([...BASE32_ALPHABET].map((c, i) => [c, i]));

export interface Base32DecodeResult {
  bytes: Uint8Array | null;
  error?: string;
}

/** RFC 4648 Base32 解码，允许缺省填充 */
export function decodeBase32(input: string): Base32DecodeResult {
  const raw = input.replace(/[\r\n\t ]/g, '').replace(/=+$/, '');
  if (/[^A-Za-z2-7=]/.test(raw)) return { bytes: null, error: '包含 Base32 字母表之外的字符' };
  const upper = raw.toUpperCase();
  if (upper.length % 8 === 1 || upper.length % 8 === 3 || upper.length % 8 === 6) {
    // 这些余数非法（Base32 的合法余数为 0,2,4,5,7）
    return { bytes: null, error: '长度余数不是合法的 Base32 长度' };
  }
  const outLen = Math.floor((upper.length * 5) / 8);
  const bytes = new Uint8Array(outLen);
  let acc = 0;
  let bits = 0;
  let o = 0;
  for (const ch of upper) {
    const v = B32_LOOKUP.get(ch);
    if (v === undefined) return { bytes: null, error: '非法字符' };
    acc = (acc << 5) | v;
    bits += 5;
    if (bits >= 8) {
      bits -= 8;
      bytes[o++] = (acc >> bits) & 0xff;
    }
  }
  return { bytes };
}

export const BASE58_ALPHABET = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';
const B58_LOOKUP = new Map<string, number>([...BASE58_ALPHABET].map((c, i) => [c, i]));

/** Base58 解码（BigInt 实现，允许前导 '1' 对应前导零字节） */
export function decodeBase58(input: string): Uint8Array | null {
  let zeros = 0;
  for (const ch of input) {
    if (ch === '1') zeros++;
    else break;
  }
  let value = 0n;
  for (const ch of input) {
    const v = B58_LOOKUP.get(ch);
    if (v === undefined) return null;
    value = value * 58n + BigInt(v);
  }
  const bodyHex = value.toString(16);
  const body = new Uint8Array(Math.max(0, Math.ceil(bodyHex.length / 2)));
  for (let i = 0; i < body.length; i++) {
    body[body.length - 1 - i] = parseInt(bodyHex.slice(Math.max(0, bodyHex.length - 2 - i * 2), bodyHex.length - i * 2), 16);
  }
  const out = new Uint8Array(zeros + body.length);
  out.set(body, zeros);
  return out;
}

export function bytesToBase58(bytes: Uint8Array): string {
  let zeros = 0;
  while (zeros < bytes.length && bytes[zeros] === 0) zeros++;
  let value = 0n;
  for (const b of bytes) value = value * 256n + BigInt(b);
  let out = '';
  while (value > 0n) {
    const rem = Number(value % 58n);
    out = BASE58_ALPHABET[rem] + out;
    value /= 58n;
  }
  return '1'.repeat(zeros) + out;
}

/** 拉丁字符（Latin-1）解码：每字节一个字符 */
export function latin1Decode(bytes: Uint8Array): string {
  let out = '';
  for (const b of bytes) out += String.fromCharCode(b);
  return out;
}

/** 将字符串按 code unit 转成字节（Latin-1，非 ASCII 会被截断，仅用于展示） */
export function charCodesToBytes(s: string): number[] {
  const out: number[] = [];
  for (let i = 0; i < s.length; i++) out.push(s.charCodeAt(i));
  return out;
}
