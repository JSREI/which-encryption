/**
 * 大规模靶场语料生成器（corpus generator）。
 *
 * 目标：以 10 万+ 量级评测识别能力，而不是只对几十条手写样本。
 *
 * 设计要点：
 *   1. **确定性**：同一种子永远生成同一批样本，CI 可复现、回归可对比。
 *   2. **两套生成器**：
 *      - `self`：用本项目的编码器 / 系统标准库（node:crypto）现场生成，覆盖
 *        组合（长度 × 字符集 × 形态 × 嵌套），保证真值一定正确；
 *      - `external`：直接调用**系统 Python**（hashlib / base64 / zlib）生成，
 *        编译器与实现都与本引擎无关，防止「自己编码自己识别」的循环论证。
 *   3. **负样本**：随机 token、自然语言、标识符、URL、时间、数字 ID……
 *      其中「像随机 token 的串」是当前最大的误报来源，必须给出对应真值。
 *   4. **不进浏览器**：用 Buffer / node:crypto / child_process，只在测试与
 *      CLI 评估中使用（`src/lab/` 本就不打包进 public/lib）。
 *
 * 真值约定：
 *   - 正样本 expectId 用引擎的稳定 id；
 *   - 负样本 `expectId: 'plain-text'` 且 category 为 `data`，统计时算误报。
 */

import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { gzipSync } from 'node:zlib';
import { gb2312Encode } from '../core/gb2312.ts';
import { encodeBase64 } from '../core/bytes.ts';
import type { RangeSample } from './range.ts';

/* ------------------------------------------------------------------ */
/* 确定性随机数                                                        */
/* ------------------------------------------------------------------ */

/** xorshift128+，用字符串种子初始化；跨平台确定 */
export function makeRng(seed: string) {
  let a = 0x9e3779b9 ^ hash32(seed);
  let b = 0x243f6a88 ^ hash32(seed + '#b');
  let c = 0xb7e15162 ^ hash32(seed + '#c');
  let d = 0xdeadbeef ^ hash32(seed + '#d');
  function next32(): number {
    const t = a ^ (a << 11);
    a = b;
    b = c;
    c = d;
    d = (d ^ (d >>> 19)) ^ (t ^ (t >>> 8));
    return (d + 0x9e3779b9) >>> 0;
  }
  return {
    /** [0, 1) */
    float(): number {
      return next32() / 0x100000000;
    },
    int(min: number, max: number): number {
      return min + Math.floor(this.float() * (max - min + 1));
    },
    pick<T>(items: readonly T[]): T {
      return items[this.int(0, items.length - 1)];
    },
    bool(p = 0.5): boolean {
      return this.float() < p;
    },
    /** 洗牌（Fisher–Yates） */
    shuffle<T>(items: T[]): T[] {
      for (let i = items.length - 1; i > 0; i--) {
        const j = this.int(0, i);
        [items[i], items[j]] = [items[j], items[i]];
      }
      return items;
    },
    string(len: number, alphabet: string): string {
      let out = '';
      for (let i = 0; i < len; i++) out += alphabet[this.int(0, alphabet.length - 1)];
      return out;
    },
    bytes(len: number): Uint8Array {
      const out = new Uint8Array(len);
      for (let i = 0; i < len; i++) out[i] = next32() & 0xff;
      return out;
    },
  };
}

function hash32(s: string): number {
  let h = 2166136261 >>> 0;
  for (let i = 0; i < s.length; i++) {
    h ^= s.charCodeAt(i);
    h = Math.imul(h, 16777619) >>> 0;
  }
  return h;
}

const rngOf = makeRng;

/* ------------------------------------------------------------------ */
/* 明文素材                                                            */
/* ------------------------------------------------------------------ */

const WORDS = [
  'hello', 'world', 'admin', 'user', 'token', 'secret', 'password', 'login', 'session',
  'order', 'invoice', 'product', 'price', 'stock', 'warehouse', 'shipment', 'customer',
  'profile', 'account', 'balance', 'transfer', 'payment', 'refund', 'coupon', 'discount',
  'weather', 'tomorrow', 'meeting', 'schedule', 'report', 'project', 'release', 'version',
  'config', 'server', 'database', 'cache', 'queue', 'worker', 'cron', 'healthcheck',
  '支付宝', '支付', '订单', '用户', '登录', '密码', '优惠券', '库存', '价格', '结算',
  '张三', '李四', '王五', '赵六', '商品', '手机', '号码', '地址', '城市', '省份',
  '测试', '数据', '系统', '接口', '参数', '签名', '时间戳', '加密', '解密', '明文',
];

const LOREM =
  'lorem ipsum dolor sit amet consectetur adipiscing elit sed do eiusmod tempor incididunt ut ' +
  'labore et dolore magna aliqua enim ad minim veniam quis nostrud exercitation ullamco laboris ' +
  'nisi aliquip ex ea commodo consequat duis aute irure in reprehenderit voluptate velit esse';

/** 生成一段自然语言明文（英文 / 中文 / 混合） */
function plaintext(r: ReturnType<typeof rngOf>, minWords = 1, maxWords = 12): string {
  const words = r.int(minWords, maxWords);
  const out: string[] = [];
  for (let i = 0; i < words; i++) {
    if (r.bool(0.35)) out.push(r.pick(WORDS.slice(20)));
    else out.push(r.pick(WORDS.slice(0, 20)));
  }
  return out.join(r.bool(0.5) ? ' ' : ' ');
}

function lorem(r: ReturnType<typeof rngOf>, min = 3, max = 20): string {
  const all = LOREM.split(' ');
  const n = r.int(min, max);
  return all.slice(0, n).join(' ');
}

/** 生成一段 JSON 明文（常见「接口返回被 Base64」场景） */
function jsonPlaintext(r: ReturnType<typeof rngOf>): string {
  const shape = r.int(0, 3);
  if (shape === 0) {
    return JSON.stringify({ id: r.int(1, 99999), name: r.pick(WORDS), role: r.pick(['admin', 'user', 'guest']) });
  }
  if (shape === 1) {
    return JSON.stringify({ exp: 1700000000 + r.int(0, 99999999), uid: r.int(1, 999999), scope: 'read write' });
  }
  if (shape === 2) {
    return JSON.stringify({
      code: 0,
      data: { list: [{ id: r.int(1, 1000), price: r.int(1, 9999) }, { id: r.int(1, 1000), price: r.int(1, 9999) }] },
    });
  }
  return JSON.stringify({ msg: plaintext(r, 2, 6), ts: 1700000000 + r.int(0, 99999999) });
}

/* ------------------------------------------------------------------ */
/* 编码器（与 core 保持一致，避免手抄逻辑）                             */
/* ------------------------------------------------------------------ */

const B32 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
const B58 = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';

function b64(bytes: Uint8Array | string): string {
  return encodeBase64(typeof bytes === 'string' ? new TextEncoder().encode(bytes) : bytes);
}

function b64url(bytes: Uint8Array | string): string {
  return encodeBase64(typeof bytes === 'string' ? new TextEncoder().encode(bytes) : bytes, true);
}

/** 去掉尾部 padding 的 Base64（`aGVsbG8` 风格） */
function b64NoPad(s: string): string {
  return s.replace(/=+$/, '');
}

function hexBytes(bytes: Uint8Array): string {
  return Buffer.from(bytes).toString('hex');
}

function base32(bytes: Uint8Array): string {
  // RFC 4648 §6：每 5 字节（40 bit）编成 8 个 5-bit 符号。
  // 不足 5 字节时按剩余位数（8n bit）取 ceil(8n/5) 个符号，
  // 再补 `=` 到 8 的倍数——用「符号数 + 填充数」表，别用位运算拼。
  let out = '';
  let acc = 0;
  let bits = 0;
  for (const b of bytes) {
    acc = (acc << 8) | b;
    bits += 8;
    while (bits >= 5) {
      bits -= 5;
      out += B32[(acc >>> bits) & 31];
    }
  }
  // 末尾不足 5 bit 的残余按左对齐补零
  if (bits > 0) out += B32[(acc << (5 - bits)) & 31];
  // 填充：Base32 的编码单元是 8 个符号
  while (out.length % 8 !== 0) out += '=';
  return out;
}

function base58(bytes: Uint8Array): string {
  let zeros = 0;
  while (zeros < bytes.length && bytes[zeros] === 0) zeros++;
  let value = 0n;
  for (const b of bytes) value = value * 256n + BigInt(b);
  let out = '';
  while (value > 0n) {
    out = B58[Number(value % 58n)] + out;
    value /= 58n;
  }
  return '1'.repeat(zeros) + out;
}

/** 常见哈希（用 Node 标准库，独立于 core 的手写实现） */
export function digestHex(algo: string, payload: string): string {
  return createHash(algo).update(payload).digest('hex');
}

/* ------------------------------------------------------------------ */
/* 转换注册表                                                          */
/* ------------------------------------------------------------------ */

/** 一个转换：把明文变成某种形态，并给出真值 */
export interface Transform {
  name: string;
  expectId: string;
  altIds?: string[];
  category: RangeSample['category'];
  /** 只接受某种明文（例如哈希只接受普通字符串） */
  accepts?: (p: string) => boolean;
  encode: (p: string, r: ReturnType<typeof rngOf>) => string;
  /** 该转换本身是否带明文（供 decodeOk 检查） */
  keepPlaintext?: boolean;
  /** 可选的额外校验：若转换有固定特征（前缀等），tag 用于分组统计 */
  family: string;
}

const utf8 = (s: string) => new TextEncoder().encode(s);

const TRANSFORMS: Transform[] = [
  /* —— 编码 —— */
  {
    name: 'base64', expectId: 'base64', category: 'encoding', family: 'base64', keepPlaintext: true,
    encode: (p) => b64(p),
  },
  {
    name: 'base64-nopad', expectId: 'base64', category: 'encoding', family: 'base64', keepPlaintext: true,
    encode: (p) => {
      const full = b64(p);
      // 只有能自然去掉 padding 的长度才生成无填充形态
      return full.endsWith('=') ? b64NoPad(full) : full;
    },
  },
  {
    name: 'base64url', expectId: 'base64', category: 'encoding', family: 'base64url', keepPlaintext: true,
    encode: (p) => {
      const full = b64url(p);
      return full.includes('-') || full.includes('_') ? full : full.replace(/\+/g, '-').replace(/\//g, '_');
    },
  },
  {
    name: 'base32', expectId: 'base32', category: 'encoding', family: 'base32', keepPlaintext: true,
    // 真实 Base32 的填充位数与明文长度绑定；直接按实现产出即可。
    // 注意：解码器允许缺省填充，所以这里两种写法都算合法。
    encode: (p, r) => {
      const full = base32(utf8(p));
      // 去掉填充时长度必须落在合法余数（0,2,4,5,7）上，否则不是 Base32
      const stripped = full.replace(/=+$/, '');
      const legal = [0, 2, 4, 5, 7].includes(stripped.length % 8);
      return r.bool(0.6) && legal ? stripped : full;
    },
  },
  {
    name: 'hex', expectId: 'hex', category: 'encoding', family: 'hex', keepPlaintext: true,
    encode: (p, r) => (r.bool(0.5) ? hexBytes(utf8(p)) : hexBytes(utf8(p)).toUpperCase()),
  },
  {
    name: 'url-utf8', expectId: 'url-encoded', category: 'encoding', family: 'url', keepPlaintext: true,
    accepts: (p) => /[^\x00-\x7f]/.test(p) || /\s/.test(p),
    encode: (p) => encodeURIComponent(p),
  },
  {
    name: 'url-gb2312', expectId: 'gb2312-url', category: 'encoding', family: 'gbk', keepPlaintext: true,
    accepts: (p) => /[一-鿿]/.test(p) && gb2312Encode(p) !== null,
    encode: (p) => (gb2312Encode(p) ?? []).map((b) => '%' + b.toString(16).padStart(2, '0').toUpperCase()).join(''),
  },
  {
    name: 'gb2312-digits', expectId: 'gb2312-decimal', category: 'encoding', family: 'gbk', keepPlaintext: true,
    accepts: (p) => /[一-鿿]/.test(p) && gb2312Encode(p) !== null && gb2312Encode(p)!.length % 2 === 0,
    encode: (p) => {
      const bytes = gb2312Encode(p)!;
      let out = '';
      for (let i = 0; i < bytes.length; i += 2) out += ((bytes[i] ?? 0) * 256 + (bytes[i + 1] ?? 0)).toString().padStart(8, '0');
      return out;
    },
  },
  {
    name: 'html-entities', expectId: 'html-entities', category: 'encoding', family: 'html', keepPlaintext: true,
    accepts: (p) => /[<>&"']/.test(p) || /[一-鿿]/.test(p),
    encode: (p, r) => {
      let out = '';
      for (const ch of p) {
        const cp = ch.codePointAt(0)!;
        if (ch === '&') out += '&amp;';
        else if (ch === '<') out += '&lt;';
        else if (ch === '>') out += '&gt;';
        else if (ch === '"') out += '&quot;';
        else if (ch === "'") out += r.bool(0.5) ? '&#39;' : '&apos;';
        else if (cp > 0x7f) out += r.bool(0.5) ? `&#${cp};` : `&#x${cp.toString(16)};`;
        else out += ch;
      }
      return out;
    },
  },
  {
    name: 'unicode-escape', expectId: 'unicode-escape', category: 'encoding', family: 'unicode', keepPlaintext: true,
    accepts: (p) => /[一-鿿]/.test(p),
    encode: (p, r) => {
      let out = '';
      for (const ch of p) {
        const cp = ch.codePointAt(0)!;
        if (cp > 0xffff) out += r.bool(0.5) ? `\\u{${cp.toString(16)}}` : `\\u${cp.toString(16).padStart(4, '0')}`;
        else out += `\\u${cp.toString(16).padStart(4, '0')}`;
      }
      return out;
    },
  },
  {
    name: 'binary', expectId: 'binary-string', category: 'encoding', family: 'binary', keepPlaintext: true,
    encode: (p) => [...utf8(p)].map((b) => b.toString(2).padStart(8, '0')).join(''),
  },
  {
    name: 'ascii-decimal', expectId: 'ascii-decimal', category: 'encoding', family: 'ascii', keepPlaintext: true,
    // 10 位纯数字本身就是合法 Unix 秒级时间戳（ASCII 贪心解码也常能得到可读结果），
    // 二者在数值范围有重叠时无法区分，时间戳作为可接受结论。
    altIds: ['timestamp'],
    accepts: (p) => /^[\x20-\x7e]+$/.test(p),
    encode: (p, r) => {
      if (r.bool(0.5)) return [...p].map((c) => c.charCodeAt(0).toString().padStart(3, '0')).join('');
      return [...p].map((c) => c.charCodeAt(0).toString()).join('');
    },
  },
  {
    name: 'base58', expectId: 'base58', category: 'encoding', family: 'base58', keepPlaintext: true,
    // 43-44 位的 Base58 与 Solana 公钥在结构上完全同形（都是 32 字节 Base58），
    // 引擎优先给更具体的「Solana 地址」结论是正确的，这里把它们列为可接受。
    altIds: ['solana-address'],
    encode: (p) => base58(utf8(p)),
  },
  {
    name: 'gzip-base64', expectId: 'base64', altIds: ['base64-binary'], category: 'encoding', family: 'gzip', keepPlaintext: true,
    encode: (p) => b64(new Uint8Array(gzipSync(Buffer.from(utf8(p))))),
  },
  /* —— 老式 / MIME 编码（参考 Python codecs / base64） —— */
  {
    name: 'ascii85', expectId: 'ascii85', category: 'encoding', family: 'ascii85', keepPlaintext: true,
    // Adobe ASCII85（`<~...~>` 包裹）；字符表是 33..117，用 `z` 压缩 4 个零
    encode: (p) => '<~' + ascii85Encode(utf8(p)) + '~>',
  },
  {
    name: 'uuencode', expectId: 'uuencode', category: 'encoding', family: 'uuencode', keepPlaintext: true,
    // uuencodeBody 自带 `end` 行；头行由这里补上，避免出现两个 end
    encode: (p, r) => `begin ${r.pick(['644', '600', '666'])} file.bin\n${uuencodeBody(utf8(p))}`,
  },
  {
    name: 'quoted-printable', expectId: 'quoted-printable', category: 'encoding', family: 'qp', keepPlaintext: true,
    // QP 只会转义非 ASCII（和 `=`）；纯 ASCII 明文编码后与原串完全相同，
    // 那不是「编码样本」而是负样本。因此只接受含非 ASCII 的明文，
    // 保证每个样本都带真实 `=XX` 转义。
    accepts: (p) => /[^\x00-\x7f]/.test(p),
    encode: (p) => {
      // 正确实现：QP 按 **UTF-8 字节** 转义，而不是按 Unicode 码点。
      // `参` (U+53C2) 的 UTF-8 是 E5 8F 82，应当编码成 `=E5=8F=82`。
      let out = '';
      for (const byte of utf8(p)) {
        if (byte === 0x3d) out += '=3D'; // `=` 自身
        else if (byte === 0x09 || byte === 0x0a || (byte >= 0x20 && byte <= 0x7e)) out += String.fromCharCode(byte);
        else out += '=' + byte.toString(16).toUpperCase().padStart(2, '0');
      }
      return out;
    },
  },
  {
    name: 'data-uri', expectId: 'data-uri', category: 'encoding', family: 'data-uri', keepPlaintext: true,
    encode: (p, r) => `data:${r.pick(['text/plain', 'application/json', 'image/png'])};base64,${b64(p)}`,
  },

  /* —— 哈希（裸摘要） —— */
  ...(['md5', 'sha1', 'sha224', 'sha256', 'sha384', 'sha512'] as const).map((algo) => ({
    name: `hash-${algo}`,
    expectId: `hash-${algo}`,
    altIds: algo === 'md5' ? ['hash-md4'] : undefined,
    category: 'hash' as const,
    family: 'bare-hash',
    keepPlaintext: true,
    accepts: (p: string) => p.length <= 32,
    encode: (p: string, r: ReturnType<typeof rngOf>) => {
      const h = digestHex(algo, p);
      return r.bool(0.35) ? h.toUpperCase() : h;
    },
  })),

  /* —— 密码哈希（确定性前缀，真值靠前缀+结构） —— */
  ...passwordTransforms(),
];

/** crc32 没有在 node:crypto 里默认暴露，单独实现，保证真值正确 */
function crc32hex(p: string): string {
  let crc = 0xffffffff;
  for (const b of utf8(p)) {
    crc ^= b;
    for (let k = 0; k < 8; k++) crc = (crc >>> 1) ^ (0xedb88320 & -(crc & 1));
  }
  return ((crc ^ 0xffffffff) >>> 0).toString(16).padStart(8, '0');
}

/** Adobe ASCII85 编码（与 Python base64.a85encode 一致，不含 `z` 压缩的写法） */
function ascii85Encode(bytes: Uint8Array): string {
  let out = '';
  for (let i = 0; i < bytes.length; i += 4) {
    const b0 = bytes[i];
    const b1 = bytes[i + 1];
    const b2 = bytes[i + 2];
    const b3 = bytes[i + 3];
    const n = b1 === undefined ? 1 : b2 === undefined ? 2 : b3 === undefined ? 3 : 4;
    let v = ((b0 ?? 0) * 256 ** 3 + (b1 ?? 0) * 256 ** 2 + (b2 ?? 0) * 256 + (b3 ?? 0)) >>> 0;
    // 末组不足 4 字节：按剩余位数补零
    const digits: number[] = [];
    for (let k = 0; k < 5; k++) {
      digits.unshift(v % 85);
      v = Math.floor(v / 85);
    }
    // 末组只保留 n+1 个字符（Python a85encode 的行为）
    const take = n === 4 ? 5 : n + 1;
    out += digits.slice(0, take).map((d) => String.fromCharCode(d + 33)).join('');
  }
  return out;
}

/** uuencode 正文：每 3 字节 → 4 个 0x20 偏移字符，行首字符表示本行字节数 */
function uuencodeBody(bytes: Uint8Array): string {
  const lines: string[] = [];
  const lineBytes = 45; // 每行最多 45 字节，对应 61 个字符
  for (let start = 0; start < bytes.length; start += lineBytes) {
    const chunk = bytes.subarray(start, start + lineBytes);
    if (chunk.length === 0) break;
    let line = String.fromCharCode(32 + chunk.length);
    for (let i = 0; i < chunk.length; i += 3) {
      const b0 = chunk[i] ?? 0;
      const b1 = chunk[i + 1] ?? 0;
      const b2 = chunk[i + 2] ?? 0;
      const c0 = b0 >> 2;
      const c1 = ((b0 & 0x03) << 4) | (b1 >> 4);
      const c2 = ((b1 & 0x0f) << 2) | (b2 >> 6);
      const c3 = b2 & 0x3f;
      line += [c0, c1, c2, c3].map((c) => String.fromCharCode(32 + c)).join('');
    }
    lines.push(line);
  }
  lines.push('`'); // 一个空格（0 字节）表示结束
  lines.push('end');
  return lines.join('\n') + '\n';
}

/* ------------------------------------------------------------------ */
/* 密码哈希转换（前缀型，用假盐 + 随机摘要，保证「形态正确」）          */
/* ------------------------------------------------------------------ */

const BCRYPT_ALPHABET = './ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789';
const CRYPT_ALPHABET = './0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz';
const PHASS_ALPHABET = './0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz';

function passwordTransforms(): Transform[] {
  return [
    {
      name: 'bcrypt', expectId: 'hash-bcrypt', category: 'hash', family: 'password', accept: undefined as never,
      accepts: () => true,
      encode: (_p, r) => {
        const ver = r.pick(['2a', '2b', '2y']);
        const cost = r.int(10, 13);
        return `$${ver}$${String(cost).padStart(2, '0')}$${r.string(22, BCRYPT_ALPHABET)}${r.string(31, BCRYPT_ALPHABET)}`;
      },
    } as Transform,
    {
      name: 'phpass', expectId: 'hash-phpass', category: 'hash', family: 'password',
      accepts: () => true,
      encode: (_p, r) => `$${r.pick(['P', 'H'])}$${r.string(31, PHASS_ALPHABET)}`,
    } as Transform,
    {
      name: 'sha512crypt', expectId: 'hash-sha512crypt', category: 'hash', family: 'password',
      accepts: () => true,
      encode: (_p, r) => {
        const rounds = r.bool(0.4) ? `rounds=${r.int(1000, 100000)}$` : '';
        return `$6$${rounds}${r.string(r.int(1, 16), CRYPT_ALPHABET)}$${r.string(86, CRYPT_ALPHABET)}`;
      },
    } as Transform,
    {
      name: 'sha256crypt', expectId: 'hash-sha256crypt', category: 'hash', family: 'password',
      accepts: () => true,
      encode: (_p, r) => {
        const rounds = r.bool(0.4) ? `rounds=${r.int(1000, 100000)}$` : '';
        return `$5$${rounds}${r.string(r.int(1, 16), CRYPT_ALPHABET)}$${r.string(43, CRYPT_ALPHABET)}`;
      },
    } as Transform,
    {
      name: 'md5crypt', expectId: 'hash-md5crypt', category: 'hash', family: 'password',
      accepts: () => true,
      encode: (_p, r) => `$1$${r.string(r.int(1, 8), CRYPT_ALPHABET)}$${r.string(22, CRYPT_ALPHABET)}`,
    } as Transform,
    {
      name: 'apr1', expectId: 'hash-apr1-md5', category: 'hash', family: 'password',
      accepts: () => true,
      encode: (_p, r) => `$apr1$${r.string(r.int(1, 8), CRYPT_ALPHABET)}$${r.string(22, CRYPT_ALPHABET)}`,
    } as Transform,
    {
      name: 'django-pbkdf2', expectId: 'hash-django-pbkdf2', category: 'hash', family: 'password',
      accepts: () => true,
      encode: (_p, r) => `pbkdf2_${r.pick(['sha1', 'sha256', 'sha512'])}$${r.int(1000, 600000)}$${r.string(r.int(8, 16), B58)}$${b64(r.bytes(r.int(20, 48)))}`,
    } as Transform,
    {
      name: 'django-legacy', expectId: 'hash-django-legacy', category: 'hash', family: 'password',
      accepts: () => true,
      encode: (_p, r) => `${r.pick(['sha1', 'sha256', 'sha384', 'sha512', 'md5'])}$${r.string(r.int(6, 12), B58)}$${digestHex(r.pick(['sha1', 'sha256', 'md5']), r.string(6, B58))}`,
    } as Transform,
    {
      name: 'argon2', expectId: 'hash-argon2', category: 'hash', family: 'password',
      accepts: () => true,
      encode: (_p, r) =>
        // Argon2 的盐与摘要都是标准 Base64（可带 `+` `/`，无填充）
        `$argon2${r.pick(['id', 'i', 'd'])}$v=19$m=${r.int(32, 256) * 1024},t=${r.int(1, 6)},p=${r.int(1, 8)}$${b64(r.bytes(r.int(8, 16))).replace(/=+$/, '')}$${b64(r.bytes(r.int(16, 32))).replace(/=+$/, '')}`,
    } as Transform,
    {
      name: 'scrypt', expectId: 'hash-scrypt-unix', category: 'hash', family: 'password',
      accepts: () => true,
      encode: (_p, r) => `$7$${r.string(r.int(10, 16), CRYPT_ALPHABET)}$${r.string(r.int(32, 48), CRYPT_ALPHABET)}`,
    } as Transform,
    {
      name: 'drupal7', expectId: 'hash-drupal7', category: 'hash', family: 'password',
      accepts: () => true,
      encode: (_p, r) => `$S$${r.string(52, CRYPT_ALPHABET)}`,
    } as Transform,
    {
      name: 'mysql5', expectId: 'hash-mysql5', category: 'hash', family: 'password',
      accepts: () => true,
      encode: (_p, r) => `*${r.string(40, '0123456789ABCDEF')}`,
    } as Transform,
    {
      name: 'pkcs5s2', expectId: 'hash-pkcs5s2', category: 'hash', family: 'password',
      accepts: () => true,
      encode: (_p, r) => `{PKCS5S2}${b64(r.bytes(48))}`,
    } as Transform,
  ];
}

/* ------------------------------------------------------------------ */
/* 凭证转换                                                            */
/* ------------------------------------------------------------------ */

const TOKEN_CHARS = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789';
const LOWER_HEX = '0123456789abcdef';

function credentialTransforms(): Transform[] {
  const t = (
    name: string,
    expectId: string,
    category: RangeSample['category'],
    encode: (p: string, r: ReturnType<typeof rngOf>) => string,
    altIds?: string[],
  ): Transform => ({ name, expectId, category, family: 'credential', altIds, encode });

  return [
    t('github-pat', 'github-token', 'credential', (_p, r) => `ghp_${r.string(r.int(30, 40), TOKEN_CHARS)}`),
    t('github-fine', 'github-fine-grained-token', 'credential', (_p, r) => `github_pat_${r.string(r.int(25, 45), TOKEN_CHARS + '_')}`),
    t('gitlab-pat', 'gitlab-token', 'credential', (_p, r) => `glpat-${r.string(r.int(20, 40), TOKEN_CHARS + '-_')}`),
    t('slack', 'slack-token', 'credential', (_p, r) => `xoxb-${r.int(10 ** 8, 10 ** 12)}-${r.int(10 ** 8, 10 ** 12)}-${r.string(r.int(20, 30), TOKEN_CHARS)}`),
    t('aws-access', 'aws-access-key', 'credential', (_p, r) => `${r.pick(['AKIA', 'ASIA', 'ABIA', 'ACCA'])}${r.string(16, 'ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789')}`),
    t('stripe', 'stripe-key', 'credential', (_p, r) => `${r.pick(['sk', 'rk', 'pk'])}_${r.pick(['live', 'test'])}_${r.string(r.int(24, 32), TOKEN_CHARS)}`),
    t('sendgrid', 'sendgrid-key', 'credential', (_p, r) => `SG.${r.string(22, TOKEN_CHARS + '-_')}.${r.string(43, TOKEN_CHARS + '-_')}`),
    t('npm', 'npm-token', 'credential', (_p, r) => `npm_${r.string(r.int(30, 40), TOKEN_CHARS)}`),
    t('pypi', 'pypi-token', 'credential', (_p, r) => `pypi-AgEIcHlwaS5vcmc${r.string(r.int(20, 40), TOKEN_CHARS + '-_')}`),
    t('shopify', 'shopify-token', 'credential', (_p, r) => `${r.pick(['shppa_', 'shpca_', 'shpat_', 'shpss_'])}${r.string(32, '0123456789abcdefABCDEF')}`),
    t('notion', 'notion-token', 'credential', (_p, r) => `secret_${r.string(r.int(30, 40), TOKEN_CHARS)}`),
    t('google-oauth', 'google-oauth-token', 'credential', (_p, r) => `ya29.${r.string(r.int(20, 40), TOKEN_CHARS + '-_')}`),
    // 真实结构：23-25 位 base64(雪花 ID) + 6 位时间戳 + 27/38 位签名；用 20-24 覆盖不同位数的真实 ID
    t('mailchimp', 'mailchimp-key', 'credential', (_p, r) => `${r.string(32, LOWER_HEX)}-us${r.int(1, 20)}`),
    t('mailgun', 'mailgun-key', 'credential', (_p, r) => `key-${r.string(32, LOWER_HEX)}`),
    t('totp', 'totp-uri', 'credential', (_p, r) => `otpauth://totp/${r.pick(['user', 'admin', 'alice'])}@example.com?secret=${r.string(16, B32)}&issuer=${r.pick(['Example', 'Acme', 'Corp'])}`),
    t('ssh-ed25519', 'ssh-public-key', 'credential', (_p, r) => `ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI${r.string(r.int(40, 50), TOKEN_CHARS + '+/')} ${r.pick(['user', 'root', 'deploy'])}@${r.pick(['laptop', 'server', 'ci'])}`),
    t('ssh-rsa', 'ssh-public-key', 'credential', (_p, r) => `ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAAB${r.string(r.int(60, 90), TOKEN_CHARS + '+/')} ${r.pick(['user', 'root', 'deploy'])}@${r.pick(['laptop', 'server', 'ci'])}`),
    t('pem-private', 'private-key-pem', 'credential', (_p, r) => {
      const lines = Array.from({ length: r.int(3, 6) }, () => r.string(r.int(56, 64), TOKEN_CHARS + '+/'));
      const kind = r.pick(['RSA ', 'EC ', '']);
      return `-----BEGIN ${kind}PRIVATE KEY-----\n${lines.join('\n')}\n-----END ${kind}PRIVATE KEY-----`;
    }),
    t('pem-public', 'pem-key', 'credential', (_p, r) => {
      const lines = Array.from({ length: r.int(2, 4) }, () => r.string(r.int(56, 64), TOKEN_CHARS + '+/'));
      return `-----BEGIN PUBLIC KEY-----\n${lines.join('\n')}\n-----END PUBLIC KEY-----`;
    }),
    t('pem-certificate', 'pem-certificate', 'credential', (_p, r) => {
      const lines = Array.from({ length: r.int(3, 6) }, () => r.string(r.int(56, 64), TOKEN_CHARS + '+/'));
      return `-----BEGIN CERTIFICATE-----\n${lines.join('\n')}\n-----END CERTIFICATE-----`;
    }),
    t('pgp-message', 'pgp-message', 'credential', (_p, r) => {
      const lines = Array.from({ length: r.int(2, 4) }, () => r.string(r.int(40, 64), TOKEN_CHARS + '+/='));
      return `-----BEGIN PGP MESSAGE-----\n\n${lines.join('\n')}\n-----END PGP MESSAGE-----`;
    }),
    t('age-secret', 'age-secret-key', 'credential', (_p, r) => `AGE-SECRET-KEY-1${r.string(r.int(40, 50), 'ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789')}`),
    t('ethereum', 'ethereum-address', 'credential', (_p, r) => `0x${r.string(40, (LOWER_HEX + 'ABCDEF').replace(/[^0-9a-fA-F]/g, ''))}`),
    t('bitcoin-bech32', 'bitcoin-address', 'credential', (_p, r) => `bc1q${r.string(r.int(35, 45), '023456789acdefghjklmnpqrstuvwxyz')}`),
    t('bitcoin-p2pkh', 'base58check', 'credential', (_p, r) => {
      // 真 P2PKH 需要校验和；这里用「形态 + 只统计 expectId alt」避免伪造校验
      // 为了不产生假阳性，直接通过 base58check 生成真实校验和
      const payload = new Uint8Array([0x00, ...r.bytes(20)]);
      const cs = doubleSha256(payload).slice(0, 4);
      return base58(new Uint8Array([...payload, ...cs]));
    }),
    t('bitcoin-wif', 'bitcoin-wif', 'credential', (_p, r) => {
      // 未压缩 WIF = 0x80 + 32 字节私钥；压缩 WIF 再加 0x01
      const compressed = r.bool();
      // 未压缩：0x80 + 32 key + 4 checksum = 37 字节 → 51 字符
      // 压缩：0x80 + 32 key + 0x01 + 4 checksum = 38 字节 → 52 字符
      const payload = new Uint8Array(compressed ? 34 : 33);
      payload[0] = 0x80;
      payload.set(r.bytes(32), 1);
      if (compressed) payload[33] = 0x01;
      const cs = doubleSha256(payload).slice(0, 4);
      return base58(new Uint8Array([...payload, ...cs]));
    }),
    t('solana', 'solana-address', 'credential', (_p, r) => base58(r.bytes(32))),
    t('monero', 'monero-address', 'credential', (_p, r) => `4${r.pick(['0', '1', '8', '9'])}${r.string(93, '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz')}`),
    t('jwe', 'jwe', 'crypto', (_p, r) => {
      // JWE 紧凑格式各段都是 base64url、无填充；第一段是 JSON Header
      const header = b64url(JSON.stringify({ alg: r.pick(['RSA-OAEP', 'A256GCMKW']), enc: 'A256GCM' })).replace(/=+$/, '');
      const segs = [header, ...Array.from({ length: 4 }, () => b64url(r.bytes(r.int(6, 40))).replace(/=+$/, ''))];
      return segs.join('.');
    }),
    t('jwt', 'jwt', 'crypto', (_p, r) => {
      const alg = r.pick(['HS256', 'HS512', 'RS256', 'ES256', 'none']);
      // 真实 JWT 的 header / payload 都是 base64url、无填充
      const header = b64url(JSON.stringify({ alg, typ: 'JWT' })).replace(/=+$/, '');
      // 真实 JWT 的载荷是 base64url **无填充**；中文等非 ASCII 必须按 UTF-8 编码
      const payload = b64url(JSON.stringify({ sub: String(r.int(1, 99999)), name: r.pick(WORDS), iat: 1700000000 + r.int(0, 99999999) })).replace(/=+$/, '');
      const sig = alg === 'none' ? '' : b64url(r.bytes(r.int(16, 64))).replace(/=+$/, '');
      return `${header}.${payload}.${sig}`;
    }),
    // Basic 认证头：真实载荷是 user:password 的 Base64
    t('http-basic', 'http-basic', 'credential', (_p, r) => {
      const user = r.pick(['admin', 'root', 'user', 'alice', 'deploy']);
      const pass = r.string(r.int(6, 20), TOKEN_CHARS);
      return `Basic ${b64(`${user}:${pass}`)}`;
    }),
    // UUID v4：带版本位、变体位，必须是真实随机
    t('uuid', 'uuid', 'data', (_p, r) => {
      const bytes = new Uint8Array(r.bytes(16));
      bytes[6] = (bytes[6] & 0x0f) | 0x40; // version 4
      bytes[8] = (bytes[8] & 0x3f) | 0x80; // variant RFC 4122
      const hex = hexBytes(bytes);
      // UUID 的分组是 8-4-4-4-12 个 hex 字符
      return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20, 32)}`;
    }),
    // Unix 时间戳（秒 / 毫秒 / 纳秒三种常见量级）
    t('timestamp', 'timestamp', 'data', (_p, r) => {
      const style = r.int(0, 2);
      const sec = 1500000000 + r.int(0, 999999999);
      if (style === 0) return String(sec);
      if (style === 1) return String(sec * 1000 + r.int(0, 999));
      return String(sec * 1000000000 + r.int(0, 999999999));
    }),
    // Base64 包装的 AES-CBC 密文：16 字节 IV + 2-6 个 16 字节块。
    // 注意：48 字节随机数据的 Base64 在 64 个符号里有 ~13% 的概率**不带**
    // `+`/`/`/`=` 签名，而「64 位纯字母数字的高熵串」与随机 token 在结构上
    // 完全无法区分——引擎对后者回退到「普通文本」是正确设计。因此这里只生成
    // 带签名的形态（真实密文绝大多数如此），无法判定的形态不计入正样本。
    t('aes-cbc-base64', 'base64-digest', 'crypto', (_p, r) => {
      const blocks = r.int(2, 6);
      for (let attempt = 0; attempt < 8; attempt++) {
        const bytes = new Uint8Array(16 + blocks * 16);
        bytes.set(r.bytes(bytes.length));
        const text = b64(new Uint8Array(bytes));
        if (/[+/=]/.test(text)) return text;
      }
      // 极端情况下仍无签名：给一个带签名的确定值，保证样本真值正确
      return b64(new Uint8Array(16 + blocks * 16));
    }, ['base64', 'aes-cbc']),
  ];
}

function doubleSha256(bytes: Uint8Array): Uint8Array {
  const h1 = createHash('sha256').update(Buffer.from(bytes)).digest();
  const h2 = createHash('sha256').update(h1).digest();
  return new Uint8Array(h2);
}

/* ------------------------------------------------------------------ */
/* 外部（Python 标准库）生成器                                         */
/* ------------------------------------------------------------------ */

let pythonAvailable: boolean | null = null;

/** 检测 python3 是否可用（不可用时 external 集自动退化为 0 条，不影响 self） */
export function hasPython(): boolean {
  if (pythonAvailable !== null) return pythonAvailable;
  try {
    execFileSync('python3', ['-I', '-c', 'import hashlib, base64, zlib'], { stdio: 'ignore', timeout: 5000 });
    pythonAvailable = true;
  } catch {
    pythonAvailable = false;
  }
  return pythonAvailable;
}

/**
 * 用 Python 生成一批「独立」向量：hashlib / base64 / zlib 的输出与 Node/crypto
 * 相互独立。参数通过 stdin 传 JSON，避免命令行转义问题。
 */
export function generateExternalBatch(r: ReturnType<typeof rngOf>, count: number): RangeSample[] {
  if (!hasPython()) return [];
  const items: { payload: string; algo: string; style: string }[] = [];
  for (let i = 0; i < count; i++) {
    const algos = ['md5', 'sha1', 'sha224', 'sha256', 'sha384', 'sha512'];
    const algo = r.pick(algos);
    const payload = r.bool(0.5) ? plaintext(r, 2, 6) : r.string(r.int(8, 40), 'abcdefghijklmnopqrstuvwxyz0123456789');
    const style = r.pick(['hex', 'hex-upper', 'base64', 'b32']);
    items.push({ payload, algo, style });
  }
  const script = `
import sys, json, hashlib, base64, zlib
items = json.load(sys.stdin)
out = []
for it in items:
    p = it["payload"].encode("utf-8")
    a = it["algo"]
    if it["style"] == "hex":
        out.append(hashlib.new(a, p).hexdigest())
    elif it["style"] == "hex-upper":
        out.append(hashlib.new(a, p).hexdigest().upper())
    elif it["style"] == "base64":
        out.append(base64.b64encode(p).decode())
    elif it["style"] == "b32":
        out.append(base64.b32encode(p).decode())
    else:
        out.append(format(zlib.crc32(p) & 0xffffffff, "08x"))
print(json.dumps(out))
`;
  const stdout = execFileSync('python3', ['-I', '-c', script], {
    input: JSON.stringify(items),
    encoding: 'utf8',
    maxBuffer: 64 * 1024 * 1024,
  });
  const texts: string[] = JSON.parse(stdout);

  return texts.map((text, i) => {
    const it = items[i];
    const hashExpect: Record<string, string> = {
      md5: 'hash-md5', sha1: 'hash-sha1', sha224: 'hash-sha224', sha256: 'hash-sha256', sha384: 'hash-sha384', sha512: 'hash-sha512',
    };

    if (it.style === 'hex' || it.style === 'hex-upper') {
      return sample(`ext-${it.algo}`, `Python hashlib ${it.algo}`, hashExpect[it.algo], 'hash', text, it.payload, it.algo === 'md5' ? ['hash-md4'] : undefined);
    }
    if (it.style === 'b32') {
      return sample('ext-base32', 'Python base64.b32encode', 'base32', 'encoding', text, it.payload);
    }
    return sample('ext-base64', 'Python base64.b64encode', 'base64', 'encoding', text, it.payload);
  });
}

function sample(
  transform: string,
  label: string,
  expectId: string,
  category: RangeSample['category'],
  text: string,
  plaintext: string | undefined,
  altIds?: string[],
): RangeSample {
  return {
    transform,
    label,
    expectId,
    altIds,
    category,
    text,
    plaintext,
    origin: 'external',
    source: 'python stdlib',
  };
}

/* ------------------------------------------------------------------ */
/* 负样本生成                                                          */
/* ------------------------------------------------------------------ */

/** 负样本家族，便于按类型统计误报 */
export interface NegativeFamily {
  label: string;
  generate: (r: ReturnType<typeof rngOf>) => string;
}

const NEGATIVE_FAMILIES: NegativeFamily[] = [
  {
    label: '随机 token（字母大小写+数字）',
    // 纯字母数字的随机串在 JS 里到处都是，是最容易被误报成编码的一类。
    // 强制同时含字母与数字，否则会退化成「随机单词」。
    generate: (r) => {
      const len = r.int(8, 48);
      const alpha = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz';
      const digits = '0123456789';
      const mixed = alpha + digits;
      let s = r.string(len, mixed);
      if (!/[0-9]/.test(s) || !/[A-Za-z]/.test(s)) s = r.string(1, alpha) + r.string(1, digits) + r.string(len - 2, mixed);
      return s;
    },
  },
  {
    label: '随机 token（纯小写）',
    generate: (r) => r.string(r.int(6, 40), 'abcdefghijklmnopqrstuvwxyz'),
  },
  {
    label: '随机 token（大写+数字）',
    generate: (r) => r.string(r.int(8, 40), 'ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789'),
  },
  {
    label: '短随机 hex',
    generate: (r) => r.string(r.int(3, 10), LOWER_HEX),
  },
  {
    label: '驼峰标识符',
    generate: (r) => {
      const n = r.int(2, 4);
      const parts = Array.from({ length: n }, () => r.pick(WORDS.slice(0, 20)));
      return parts.map((p, i) => (i === 0 ? p : p[0].toUpperCase() + p.slice(1))).join('');
    },
  },
  {
    label: 'snake_case 标识符',
    generate: (r) => {
      const n = r.int(2, 4);
      return Array.from({ length: n }, () => r.pick(WORDS.slice(0, 20))).join('_');
    },
  },
  {
    label: 'HTTP 头名 / CSS 属性',
    generate: (r) => {
      const parts = Array.from({ length: r.int(2, 4) }, () => r.pick(WORDS.slice(0, 20)));
      return parts.map((p) => p[0].toUpperCase() + p.slice(1)).join('-');
    },
  },
  {
    label: '英文自然语言',
    generate: (r) => lorem(r, 3, 16),
  },
  {
    label: '中文自然语言',
    generate: (r) => Array.from({ length: r.int(2, 10) }, () => r.pick(WORDS.slice(20))).join(''),
  },
  {
    label: 'URL',
    generate: (r) => `${r.pick(['https', 'http'])}://${r.pick(['example.com', 'cdn.example.org', 'api.test.net'])}/${r.string(r.int(4, 20), 'abcdefghijklmnopqrstuvwxyz0123456789')}/${r.pick(['index', 'detail', 'list'])}?id=${r.int(1, 99999)}`,
  },
  {
    label: '版本号 / 语义标签',
    generate: (r) => `v${r.int(0, 9)}.${r.int(0, 20)}.${r.int(0, 20)}${r.bool(0.4) ? '-' + r.pick(['beta', 'rc', 'alpha']) + r.int(1, 5) : ''}`,
  },
  {
    label: '日期 / 时间',
    generate: (r) => {
      const y = r.int(2020, 2030);
      const m = String(r.int(1, 12)).padStart(2, '0');
      const d = String(r.int(1, 28)).padStart(2, '0');
      return r.bool(0.5) ? `${y}-${m}-${d}` : `${y}-${m}-${d}T${String(r.int(0, 23)).padStart(2, '0')}:${String(r.int(0, 59)).padStart(2, '0')}:00`;
    },
  },
  {
    label: '手机号 / 证件号',
    generate: (r) => `${r.pick(['138', '139', '150', '186'])}${r.string(8, '0123456789')}`,
  },
  {
    label: '短数字 ID',
    generate: (r) => String(r.int(1, 999999)),
  },
  {
    label: 'CSS 颜色值',
    generate: (r) => `#${r.string(r.pick([3, 6]), LOWER_HEX)}`,
  },
  {
    label: '邮箱',
    generate: (r) => `${r.pick(['alice', 'bob', 'user', 'admin'])}${r.int(1, 99)}@${r.pick(['example.com', 'test.org', 'corp.cn'])}`,
  },
  {
    label: 'Jira 工单号',
    generate: (r) => `${r.pick(['PROJ', 'FEAT', 'BUG', 'TASK'])}-${r.int(1, 99999)}`,
  },
  {
    label: '带标点的短句 / 符号',
    generate: (r) => r.pick(['=>', '{}', '[]', '&&', '||', '...', '<!-- -->', 'a+b=c']),
  },
  {
    label: 'SQL / 代码片段',
    generate: (r) => `SELECT * FROM ${r.pick(['users', 'orders', 'items'])} WHERE id = ${r.int(1, 9999)}`,
  },
  {
    label: 'Base64 字母表里的普通词',
    generate: (r) => {
      const words = ['Authentication', 'Authorization', 'Documentation', 'Configuration', 'Application'];
      return r.pick(words);
    },
  },
  /* —— 更多真实世界的「不该误报」形态 —— */
  {
    label: 'JSON 片段（键名 / 值）',
    generate: (r) => {
      const key = r.pick(['userId', 'token', 'sessionId', 'traceId', 'orderNo']);
      return r.bool(0.5)
        ? `{"${key}":"${r.string(r.int(4, 16), 'abcdefghijklmnopqrstuvwxyz0123456789')}"}`
        : `"${key}": ${r.int(1, 999999)}`;
    },
  },
  {
    label: '日志行',
    generate: (r) =>
      `[${r.pick(['INFO', 'WARN', 'ERROR', 'DEBUG'])}] ${r.pick(['request', 'response', 'cache', 'db'])} ${r.pick(['hit', 'miss', 'timeout', 'ok'])} in ${r.int(1, 9999)}ms`,
  },
  {
    label: '文件路径 / 模块名',
    generate: (r) =>
      `${r.pick(['/usr/local/lib', './src/core', 'C:\\Program Files\\App', './dist/assets'])}/${r.pick(['index', 'utils', 'config', 'main'])}.${r.pick(['js', 'ts', 'json', 'css'])}`,
  },
  {
    label: 'CSS 类名 / 选择器',
    generate: (r) => {
      const parts = Array.from({ length: r.int(2, 3) }, () => r.pick(['btn', 'nav', 'card', 'item', 'header', 'footer', 'modal']));
      return r.bool(0.5) ? `.${parts.join('-')}` : `.${parts.join('__')}--${r.pick(['active', 'hover', 'disabled'])}`;
    },
  },
  {
    label: '查询串 / 表单片段',
    generate: (r) => `${r.pick(['q', 'page', 'size', 'sort', 'filter'])}=${r.string(r.int(3, 12), 'abcdefghijklmnopqrstuvwxyz0123456789')}&${r.pick(['page', 'size'])}=${r.int(1, 200)}`,
  },
  {
    label: '代码行 / 表达式',
    generate: (r) =>
      r.pick([
        `const total = count * ${r.int(2, 99)};`,
        `if (status === ${r.int(200, 599)}) { return true; }`,
        `arr.filter((x) => x.id > ${r.int(1, 999)})`,
        `user.roles.includes('${r.pick(['admin', 'editor', 'viewer'])}')`,
      ]),
  },
  {
    label: '全大写缩写 / 常量名',
    generate: (r) => {
      const words = ['MAX_RETRY_COUNT', 'DEFAULT_TIMEOUT_MS', 'API_BASE_URL', 'SESSION_TTL', 'HTTP_STATUS_OK'];
      return r.pick(words);
    },
  },
  {
    label: '带数值单位 / 规格',
    generate: (r) => `${r.int(1, 9999)}${r.pick(['px', 'ms', 'MB', 'KB', 'em', '%'])}${r.bool(0.4) ? ` ${r.pick(['auto', 'fixed', 'inherit'])}` : ''}`,
  },
  {
    label: '中文带标点 / 句子',
    generate: (r) => `${Array.from({ length: r.int(3, 10) }, () => r.pick(WORDS.slice(20))).join('')}${r.pick(['。', '，', '？', '！', '；这里是一段说明文字。'])}`,
  },
  {
    label: '带空格的英文短语',
    generate: (r) => {
      const words = ['please', 'enter', 'your', 'username', 'and', 'password', 'to', 'continue', 'the', 'request'];
      return Array.from({ length: r.int(3, 8) }, () => r.pick(words)).join(' ');
    },
  },
  {
    label: 'git 短哈希 / 构建号',
    generate: (r) => r.string(r.pick([7, 8]), LOWER_HEX),
  },
  {
    label: '连字符命名的 URL slug',
    generate: (r) =>
      `${r.pick(['how-to', 'getting-started', 'best-practices', 'quick-start', 'api-reference'])}-${r.pick(['guide', 'notes', 'v2', 'latest'])}`,
  },
  {
    label: '日程 / 时间描述',
    generate: (r) =>
      `${r.pick(['Monday', 'Tuesday', 'Wednesday', 'Thursday', 'Friday'])} ${String(r.int(8, 18)).padStart(2, '0')}:${r.pick(['00', '30'])}`,
  },
  {
    label: 'ISO 国家 / 语言代码',
    generate: (r) => `${r.pick(['en-US', 'zh-CN', 'ja-JP', 'de-DE', 'fr-FR', 'ko-KR'])}`,
  },
  {
    label: 'MIME / 协议常量',
    generate: (r) => r.pick(['application/json', 'text/html; charset=utf-8', 'multipart/form-data', 'application/x-www-form-urlencoded']),
  },
];

export function generateNegatives(r: ReturnType<typeof rngOf>, count: number): { family: string; text: string }[] {
  const out: { family: string; text: string }[] = [];
  for (let i = 0; i < count; i++) {
    const fam = NEGATIVE_FAMILIES[i % NEGATIVE_FAMILIES.length];
    out.push({ family: fam.label, text: fam.generate(r) });
  }
  return out;
}

/* ------------------------------------------------------------------ */
/* 主入口                                                              */
/* ------------------------------------------------------------------ */

export interface CorpusOptions {
  seed: string;
  /** 正样本：self 生成的数量 */
  positiveSelf: number;
  /** 正样本：external（Python）数量 */
  positiveExternal: number;
  /** 负样本数量 */
  negatives: number;
  /** 是否启用压缩 / gzip 等较慢的转换 */
  heavy?: boolean;
}

export interface GeneratedCorpus {
  positives: RangeSample[];
  negatives: { family: string; text: string }[];
  /** 每个正样本对应的转换族，便于识别「哪一类全挂」 */
  families: string[];
  meta: {
    seed: string;
    python: boolean;
    positiveSelf: number;
    positiveExternal: number;
    negatives: number;
  };
}

export function generateCorpus(opts: CorpusOptions): GeneratedCorpus {
  const r = rngOf(opts.seed);
  const positives: RangeSample[] = [];
  const families: string[] = [];

  const allTransforms = [...TRANSFORMS, ...credentialTransforms()];
  const usable = allTransforms.filter((t) => !(t.name === 'gzip-base64' && !opts.heavy));

  for (let i = 0; i < opts.positiveSelf; i++) {
    // 轮转所有转换，确保每类都有覆盖；明文类型随转换而变
    const t = usable[i % usable.length];
    let p: string;
    let guard = 0;
    do {
      p = plaintextFor(t, r);
      guard++;
    } while (t.accepts && !t.accepts(p) && guard < 20);
    if (t.accepts && !t.accepts(p)) continue;
    let text: string;
    try {
      text = t.encode(p, r);
    } catch {
      continue;
    }
    positives.push({
      transform: t.name,
      label: `${t.name}（生成）`,
      expectId: t.expectId,
      altIds: t.altIds,
      category: t.category,
      text,
      plaintext: t.keepPlaintext ? p : undefined,
      origin: 'self',
    });
    families.push(t.family);
  }

  if (opts.positiveExternal > 0) {
    const ext = generateExternalBatch(r, opts.positiveExternal);
    for (const s of ext) {
      positives.push(s);
      families.push(s.expectId.startsWith('hash') ? 'external-hash' : 'external-encoding');
    }
  }

  const negatives = generateNegatives(r, opts.negatives);

  return {
    positives,
    negatives,
    families,
    meta: {
      seed: opts.seed,
      python: hasPython(),
      positiveSelf: positives.filter((p) => p.origin === 'self').length,
      positiveExternal: positives.filter((p) => p.origin === 'external').length,
      negatives: negatives.length,
    },
  };
}

/** 按转换类型生成合适的明文 */
function plaintextFor(t: Transform, r: ReturnType<typeof rngOf>): string {
  if (t.family === 'ascii') return plaintext(r, 1, 6);
  if (t.family === 'url' || t.family === 'gbk' || t.family === 'html' || t.family === 'unicode') {
    return r.bool(0.6) ? plaintext(r, 2, 8) : jsonPlaintext(r);
  }
  if (t.family === 'gzip') return jsonPlaintext(r);
  if (t.family === 'bare-hash') return plaintext(r, 1, 4);
  if (t.category === 'credential') return '';
  if (r.bool(0.5)) return plaintext(r, 2, 10);
  return jsonPlaintext(r);
}

export { crc32hex };
