/**
 * 解码链：把输入逐层解开，供 UI 展示「经过了几层编码」，
 * 也供 Agent 直接获取最终明文。
 *
 * decodeChain 是分析器里唯一有副作用的环节（把字符串还原成文本），
 * 不做检测，只负责「能不能解、解出来是什么」。
 */

import {
  bytesToHex,
  decodeBase32,
  decodeBase58,
  decodeBase64,
  latin1Decode,
  utf8DecodeStrict,
} from './bytes.ts';
import { gb2312Encode, gb2312Stats } from './gb2312.ts';
import { htmlEntityDecode, unicodeUnescape } from './detect/encoding.ts';
import {
  ascii85Decode,
  quotedPrintableDecodeBytes,
  uuencodeDecode,
} from './detect/special-encoding.ts';
import type { ChainStep } from './types.ts';
import { truncateMiddle } from './util.ts';

export type DecoderName =
  | 'base64'
  | 'base64url'
  | 'hex'
  | 'url'
  | 'url-legacy'
  | 'html'
  | 'unicode'
  | 'base32'
  | 'base58'
  | 'gb2312-url'
  | 'gb2312-decimal'
  | 'ascii-decimal'
  | 'binary'
  | 'ascii85'
  | 'uuencode'
  | 'quoted-printable';

export interface DecodeOutcome {
  decoder: DecoderName;
  name: string;
  output: string;
  /** 输出是否是严格合法 UTF-8 文本 */
  utf8Valid: boolean;
  /** 输出是否值得继续解码（下一步的来源） */
  continueWith: boolean;
  error?: string;
}

const DECODER_NAMES: Record<DecoderName, string> = {
  base64: 'Base64 解码',
  'base64url': 'Base64URL 解码',
  hex: 'Hex → 字节 → 文本',
  url: 'URL 解码（decodeURIComponent）',
  'url-legacy': '旧式 %uXXXX 解码',
  html: 'HTML 实体解码',
  unicode: 'Unicode 转义解码',
  base32: 'Base32 解码',
  base58: 'Base58 解码',
  'gb2312-url': 'GB2312（URL 编码）解码',
  'gb2312-decimal': 'GB2312（8 位数字）解码',
  'ascii-decimal': 'ASCII 十进制解码',
  binary: '二进制 → 字节 → 文本',
  ascii85: 'ASCII85 解码',
  uuencode: 'uuencode 解码',
  'quoted-printable': 'Quoted-Printable 解码',
};

export function decoderName(d: DecoderName): string {
  return DECODER_NAMES[d];
}

function textOfBytes(bytes: Uint8Array): { text: string; valid: boolean } {
  const strict = utf8DecodeStrict(bytes);
  if (strict !== null) return { text: strict, valid: true };
  return { text: latin1Decode(bytes), valid: false };
}

/** 对给定字符串尝试所有解码器，成功的放在前面 */
export function tryDecoders(input: string): DecodeOutcome[] {
  const s = input;
  const out: DecodeOutcome[] = [];

  // JWT / JOSE：把各段分别做 base64url 解码，拼成可读结构
  const joseParts = s.split('.');
  if (joseParts.length === 3 && joseParts.every((p) => /^[A-Za-z0-9_-]+$/.test(p))) {
    const decoded = joseParts.map((p) => {
      try {
        const bytes = decodeBase64(p).bytes;
        return bytes ? new TextDecoder('utf-8').decode(bytes) : '';
      } catch {
        return '';
      }
    });
    if (decoded[0].trim().startsWith('{') && decoded[1].trim().startsWith('{')) {
      out.push({
        decoder: 'base64',
        name: 'JWT 分段（Header.Payload.Signature）',
        output: `Header: ${prettyJson(decoded[0])}\n\nPayload: ${prettyJson(decoded[1])}\n\nSignature（需密钥验证）: ${joseParts[2]}`,
        utf8Valid: true,
        continueWith: false,
      });
    }
  }

  // Base64（纯 0/1 串是二进制数据，不是 Base64）
  const isBitString = /^[01]+$/.test(s.replace(/\s/g, '')) && s.replace(/\s/g, '').length >= 8;
  if (!isBitString && /^[A-Za-z0-9+/\-=_\r\n\t ]+$/.test(s) && s.replace(/[\r\n\t ]/g, '').length >= 8) {
    const dec = decodeBase64(s);
    if (dec.bytes) {
      const { text, valid } = textOfBytes(dec.bytes);
      out.push({
        decoder: dec.usedUrlAlphabet ? 'base64url' : 'base64',
        name: DECODER_NAMES[dec.usedUrlAlphabet ? 'base64url' : 'base64'],
        output: text,
        utf8Valid: valid,
        continueWith: false,
      });
      // 十六进制输出也值得继续解
      const hex = bytesToHex(dec.bytes);
      if (hex.length >= 8 && dec.bytes.length >= 8 && /^[0-9a-f]+$/.test(hex)) {
        // 标记为可继续，由上层决定
        out[out.length - 1] = { ...out[out.length - 1], continueWith: true } as DecodeOutcome;
      }
    }
  }

  // Hex（同理，纯 0/1 串优先按二进制处理）
  const hexRaw = s.replace(/^0x/i, '');
  if (!/^[01]+$/.test(hexRaw) && /^[0-9a-fA-F]+$/.test(hexRaw) && hexRaw.length % 2 === 0 && hexRaw.length >= 8) {
    const bytes = new Uint8Array(hexRaw.length / 2);
    for (let i = 0; i < bytes.length; i++) bytes[i] = parseInt(hexRaw.slice(i * 2, i * 2 + 2), 16);
    const { text, valid } = textOfBytes(bytes);
    if (valid || bytes.length >= 4) {
      out.push({
        decoder: 'hex',
        name: DECODER_NAMES.hex,
        output: text,
        utf8Valid: valid,
        continueWith: valid,
      });
    }
  }

  // URL
  if (/%[0-9A-Fa-f]{2}/.test(s)) {
    try {
      out.push({
        decoder: 'url',
        name: DECODER_NAMES.url,
        output: decodeURIComponent(s.replace(/\+/g, ' ')),
        utf8Valid: true,
        continueWith: true,
      });
    } catch {
      // decodeURIComponent 遇非 UTF-8 会失败，交回给 GB2312
    }
    // 旧式 escape()
    if (/%u[0-9A-Fa-f]{4}/.test(s)) {
      out.push({
        decoder: 'url-legacy',
        name: DECODER_NAMES['url-legacy'],
        output: legacyUnescape(s),
        utf8Valid: true,
        continueWith: true,
      });
    }
    // GB2312 百分号编码
    const gbText = gb2312FromPercent(s);
    if (gbText !== null) {
      out.push({
        decoder: 'gb2312-url',
        name: DECODER_NAMES['gb2312-url'],
        output: gbText,
        utf8Valid: true,
        continueWith: true,
      });
    }
  }

  // HTML 实体
  if (/&(?:amp|lt|gt|quot|apos|nbsp|#x?[0-9a-fA-F]+);/.test(s)) {
    out.push({
      decoder: 'html',
      name: DECODER_NAMES.html,
      output: htmlEntityDecode(s),
      utf8Valid: true,
      continueWith: true,
    });
  }

  // Unicode 转义
  if (/\\u[0-9a-fA-F]{4}|\\u\{|\\U[0-9a-fA-F]{8}|\\x[0-9a-fA-F]{2}/.test(s)) {
    out.push({
      decoder: 'unicode',
      name: DECODER_NAMES.unicode,
      output: unicodeUnescape(s),
      utf8Valid: true,
      continueWith: true,
    });
  }

  // Base32
  const b32 = s.replace(/=+$/, '');
  if (/^[A-Za-z2-7]+$/.test(b32) && b32.length >= 10) {
    const dec = decodeBase32(b32);
    if (dec.bytes) {
      const { text, valid } = textOfBytes(dec.bytes);
      const pr = printableRatio(text);
      if (valid && pr > 0.9) {
        out.push({
          decoder: 'base32',
          name: DECODER_NAMES.base32,
          output: text,
          utf8Valid: true,
          continueWith: true,
        });
      }
    }
  }

  // Base58
  if (/^[1-9A-HJ-NP-Za-km-z]{10,}$/.test(s) && !/[0OIl]/.test(s)) {
    const bytes = decodeBase58(s);
    if (bytes) {
      const { text, valid } = textOfBytes(bytes);
      if (valid && printableRatio(text) > 0.9 && text.length >= 2) {
        out.push({
          decoder: 'base58',
          name: DECODER_NAMES.base58,
          output: text,
          utf8Valid: true,
          continueWith: true,
        });
      }
    }
  }

  // 8 位数字 GB2312
  if (/^[0-9]+$/.test(s) && s.length % 8 === 0 && s.length >= 16) {
    const text = gb2312FromDecimal(s);
    if (text !== null) {
      out.push({
        decoder: 'gb2312-decimal',
        name: DECODER_NAMES['gb2312-decimal'],
        output: text,
        utf8Valid: true,
        continueWith: true,
      });
    }
  }

  // 二进制
  const binRaw = s.replace(/[\s]/g, '');
  if (/^[01]+$/.test(binRaw) && binRaw.length % 8 === 0 && binRaw.length >= 8) {
    const bytes = new Uint8Array(binRaw.length / 8);
    for (let i = 0; i < bytes.length; i++) bytes[i] = parseInt(binRaw.slice(i * 8, i * 8 + 8), 2);
    const { text, valid } = textOfBytes(bytes);
    if (valid && printableRatio(text) > 0.9) {
      out.push({
        decoder: 'binary',
        name: DECODER_NAMES.binary,
        output: text,
        utf8Valid: true,
        continueWith: true,
      });
    }
  }

  // ASCII85（Adobe 变体）
  if (/^<~[\s\S]*~>$/.test(s.replace(/\s/g, ''))) {
    const bytes = ascii85Decode(s);
    if (bytes) {
      const { text, valid } = textOfBytes(bytes);
      if (valid && printableRatio(text) > 0.9) {
        out.push({
          decoder: 'ascii85',
          name: DECODER_NAMES.ascii85,
          output: text,
          utf8Valid: true,
          continueWith: true,
        });
      }
    }
  }

  // uuencode
  if (/^begin\s+\d{3}/.test(s)) {
    const bytes = uuencodeDecode(s);
    if (bytes && bytes.length) {
      const { text, valid } = textOfBytes(bytes);
      if (valid && printableRatio(text) > 0.9) {
        out.push({
          decoder: 'uuencode',
          name: DECODER_NAMES.uuencode,
          output: text,
          utf8Valid: true,
          continueWith: true,
        });
      }
    }
  }

  // Quoted-Printable（MIME 邮件）：与 URL 编码的 %XX 区分
  if (/=[0-9A-Fa-f]{2}/.test(s) && !/%[0-9A-Fa-f]{2}/.test(s)) {
    const bytes = quotedPrintableDecodeBytes(s);
    const { text, valid } = textOfBytes(bytes);
    if (valid && printableRatio(text) > 0.9 && text !== s) {
      out.push({
        decoder: 'quoted-printable',
        name: DECODER_NAMES['quoted-printable'],
        output: text,
        utf8Valid: true,
        continueWith: true,
      });
    }
  }

  // ASCII 十进制
  if (/^[0-9]+$/.test(s) && s.length % 2 === 0 && s.length >= 8) {
    const text = asciiFromDecimalPairs(s);
    if (text !== null) {
      out.push({
        decoder: 'ascii-decimal',
        name: DECODER_NAMES['ascii-decimal'],
        output: text,
        utf8Valid: true,
        continueWith: true,
      });
    }
  }

  // 去重：同一 decoder + output 只保留一次
  const seen = new Set<string>();
  return out.filter((o) => {
    const key = `${o.decoder}::${o.output}`;
    if (seen.has(key)) return false;
    seen.add(key);
    return true;
  });
}

/** 全 hex 且长度为常见摘要长度 */
function isLikelyDigest(s: string): boolean {
  const t = s.replace(/^0x/i, '');
  if (!/^[0-9a-fA-F]+$/.test(t)) return false;
  return [32, 40, 48, 56, 64, 128].includes(t.length);
}

function prettyJson(s: string): string {
  try {
    return JSON.stringify(JSON.parse(s), null, 2);
  } catch {
    return s;
  }
}

function printableRatioOf(s: string): number {
  if (!s.length) return 0;
  let n = 0;
  for (const ch of s) {
    const cp = ch.codePointAt(0)!;
    if (cp === 9 || cp === 10 || cp === 13 || (cp >= 0x20 && cp !== 0x7f)) n++;
  }
  return n / s.length;
}

function printableRatio(s: string): number {
  if (!s.length) return 0;
  let n = 0;
  for (const ch of s) {
    const cp = ch.codePointAt(0)!;
    if (cp === 9 || cp === 10 || cp === 13 || (cp >= 0x20 && cp !== 0x7f)) n++;
  }
  return n / s.length;
}

/** 旧式 escape() 解码：%uXXXX 还原为字符 */
export function legacyUnescape(s: string): string {
  return s
    .replace(/%u([0-9a-fA-F]{4})/g, (_m, h: string) => String.fromCharCode(parseInt(h, 16)))
    .replace(/%([0-9a-fA-F]{2})/g, (_m, h: string) => {
      try {
        return decodeURIComponent(`%${h}`);
      } catch {
        return `%${h}`;
      }
    });
}

function gb2312FromPercent(s: string): string | null {
  const all = s.match(/%[0-9A-Fa-f]{2}/g);
  if (!all || all.length < 2) return null;
  const bytes = all.map((p) => parseInt(p.slice(1), 16));
  // 只处理整串都是 %XX 拼接、或含少量 ASCII 的情况
  const leftovers = s.replace(/%[0-9A-Fa-f]{2}/g, '');
  if (leftovers.replace(/\s/g, '').length > 8) return null;
  const stats = gb2312Stats(bytes);
  if (!stats.valid) return null;
  return stats.decoded + leftovers;
}

function gb2312FromDecimal(s: string): string | null {
  const bytes: number[] = [];
  for (let i = 0; i < s.length; i += 8) {
    const n = parseInt(s.slice(i, i + 8), 10);
    if (!Number.isFinite(n)) return null;
    bytes.push(n >> 8, n & 0xff);
  }
  const stats = gb2312Stats(bytes);
  return stats.valid ? stats.decoded : null;
}

function asciiFromDecimalPairs(s: string): string | null {
  let out = '';
  for (let i = 0; i < s.length; i += 2) {
    const code = parseInt(s.slice(i, i + 2), 10);
    if (code < 32 || code > 126) return null;
    out += String.fromCharCode(code);
  }
  return out;
}

/**
 * 沿着最可能的方向一层层解开编码，直到内容不再像编码。
 *
 * 选择下一个解码器的优先级由「输出可读性」决定：
 * 每轮把候选解码器的结果跑一遍 textLikelihood，取最高分继续。
 */
export function buildDecodeChain(input: string, maxDepth = 3): ChainStep[] {
  const steps: ChainStep[] = [];
  let current = input.trim();
  const usedDecoders = new Set<string>();

  for (let depth = 0; depth < maxDepth; depth++) {
    const outcomes = tryDecoders(current).filter((o) => !usedDecoders.has(o.decoder));
    if (!outcomes.length) break;

    // 打分：可打印 + 结构 + 是否继续
    const scored = outcomes
      .map((o) => ({
        o,
        score: (o.utf8Valid ? textLikelihoodLocal(o.output) + 0.15 : textLikelihoodLocal(o.output) * 0.25) +
          (o.continueWith ? 0.05 : 0),
      }))
      .sort((a, b) => b.score - a.score);

    const best = scored[0];
    if (!best) break;
    // 解出来的东西不应该和原串一样
    if (best.o.output === current || best.o.output.length === 0) break;
    // 解码结果是一堆不可打印字节：这种「解码」没有信息量，不要放进链里
    if (!best.o.utf8Valid && printableRatioOf(best.o.output) < 0.85) break;
    // 明显是摘要（全 hex + 常见摘要长度）时，Base64/Hex 的「解码」只是在
    // 把随机字节渲染成乱码，没有解码意义，不再往下走
    if (isLikelyDigest(current) && (best.o.decoder === 'base64' || best.o.decoder === 'base64url' || best.o.decoder === 'hex')) {
      break;
    }

    steps.push({
      name: best.o.name,
      value: truncateMiddle(best.o.output, 300),
      truncated: best.o.output.length > 300,
      reason: best.o.utf8Valid
        ? '结果是合法 UTF-8 文本'
        : '结果不是合法 UTF-8，按 Latin-1 展示',
    });
    usedDecoders.add(best.o.decoder);
    current = best.o.output;

    // 如果已经像自然语言了，就别再拆
    if (looksLikeNaturalText(current)) break;
  }
  return steps;
}

export function textLikelihoodLocal(s: string): number {
  if (!s) return 0;
  let printable = 0;
  let cjk = 0;
  let letters = 0;
  for (const ch of s) {
    const cp = ch.codePointAt(0)!;
    if (cp === 9 || cp === 10 || cp === 13 || (cp >= 0x20 && cp !== 0x7f)) printable++;
    if (cp >= 0x4e00 && cp <= 0x9fff) cjk++;
    if ((cp >= 0x41 && cp <= 0x5a) || (cp >= 0x61 && cp <= 0x7a)) letters++;
  }
  const len = Math.max(1, s.length);
  return printable / len + cjk / len * 0.5 + letters / len * 0.3;
}

/** 判断文本是否已经「不用再解码」：中文、带空格的英文、JSON、URL 等 */
export function looksLikeNaturalText(s: string): boolean {
  if (!s) return false;
  if (/[一-鿿]/.test(s)) return true;
  if (/^\s*[{[]/.test(s) && /^\s*[{[][\s\S]*[}\]]\s*$/.test(s)) return true;
  if (/^(https?:|wss?:|ftp:)/i.test(s)) return true;
  if (/^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$/.test(s)) return true;
  if (/\b[a-zA-Z]{4,}\s+[a-zA-Z]{3,}\b/.test(s)) return true;
  // 一行普通英文文本（含空格 + 多个词）：`hello world` 不需要再解码
  if (/\s/.test(s) && /[A-Za-z]{3,}/.test(s) && !/^[A-Za-z0-9+/=_\-\s]+$/.test(s)) return true;
  if (/^[A-Za-z0-9+/=]{8,}$/.test(s) && !/[=]{1,2}$/.test(s) === false) return false;
  return false;
}

/**
 * 逐层 Base64 解码（用于「套娃」识别），返回每层结果。
 * 只在结果仍是可打印 Base64 字符集时才继续。
 */
export function deepBase64Chain(s: string, maxDepth = 4): string[] {
  const chain: string[] = [s];
  let current = s.replace(/[\r\n\t ]/g, '');
  for (let i = 0; i < maxDepth; i++) {
    if (!/^[A-Za-z0-9+/=]{8,}$/.test(current)) break;
    const dec = decodeBase64(current);
    if (!dec.bytes) break;
    let next: string;
    try {
      next = new TextDecoder('utf-8', { fatal: true }).decode(dec.bytes);
    } catch {
      break;
    }
    if (!next || next === current) break;
    chain.push(next);
    current = next.trim();
    if (looksLikeNaturalText(current)) break;
  }
  return chain;
}

/** 按 UTF-8 编码后再按 GB2312 还原的辅助（UI 用作“中文 → GBK 字节”展示） */
export function gb2312RoundTrip(s: string): number[] | null {
  return gb2312Encode(s);
}
