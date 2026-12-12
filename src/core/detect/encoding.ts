/**
 * 编码类检测器：只做「识别」，不追求把每一种都完美还原。
 * 返回 CandidateDraft[]，score 为 0..1；null / 低分表示不匹配。
 */

import type { CandidateDraft, DetectionContext } from '../types.ts';
import { decodeBase32, decodeBase58, decodeBase64 } from '../bytes.ts';
import { gb2312Stats } from '../gb2312.ts';
import { deepBase64Chain } from '../decoders.ts';
import { clamp, entropy, nonAsciiRatio } from '../util.ts';

export interface Ctx {
  ctx: DetectionContext;
  /** 可选：明文，用于哈希精确校验 */
  plaintext?: string;
}

/** Base64 及变体 */
export function detectBase64(ctx: DetectionContext): CandidateDraft[] {
  const s = ctx.s;
  const len = s.length;
  // 最短 4 个字符；带填充时有效字符可以更少（"MA==" 是合法的单字节 Base64）
  if (len < 4 || !/^[A-Za-z0-9+/_\-\r\n\t ]+=*$/.test(s)) return [];
  const st = ctx.base64;
  const coreLen = len - st.equals;
  if (coreLen < 4 && st.equals < 2) return [];
  // 纯数字串（如时间戳）虽然落在字母表里，但不可能是 Base64
  if (/^[0-9]+$/.test(s.replace(/=+$/, ''))) return [];
  // 短 hex 串（颜色值、ID 片段等）大多含数字；纯字母（如 AAAA）更可能是 Base64
  if (s.length <= 12 && /^[0-9a-fA-F]+$/.test(s.trim()) && /[0-9]/.test(s)) return [];
  // 普通标识符（变量名 / 方法名 / 驼峰命名）也能通过字母表检查，
  // 但真实 Base64 几乎不会出现「连续 8 个以上纯字母且无大小写-数字交替」
  if (st.equals === 0 && looksLikeIdentifier(s)) return [];
  const alphaChars = st.lower + st.upper + st.digit + st.plus + st.slash;
  if (alphaChars / coreLen < 0.95) return [];

  const dec = decodeBase64(s);
  if (!dec.bytes) return [];
  const bytes = dec.bytes;
  // 长度恰好是常见摘要长度，且整串是 hex → 更像哈希摘要而非 Base64
  const digestLen = [32, 40, 48, 56, 64, 128].includes(len);

  // 判定：解码结果是不是像「有语义的东西」
  const variantName = dec.usedUrlAlphabet ? 'Base64URL' : 'Base64';
  const evidence: string[] = [];
  const candidates: CandidateDraft[] = [];
  // 类似比特币地址的 Base58Check 串也能通过 base64 字母表检查，
  // 但 Base58Check 的分数更高，这里只是保留少量权重给它作备选
  const base58Like = /^[1-9A-HJ-NP-Za-km-z]+$/.test(s) && !/[0OIl]/.test(s) && s.length >= 20;
  const best: CandidateDraft = {
    id: 'base64',
    name: variantName,
    category: 'encoding',
    score: 0,
    note: '长度与字符集符合 Base64，可直接尝试 atob 解码',
    evidence,
  };
  evidence.push(`长度 ${coreLen}，字符全部落在 Base64 字母表内`);
  if (dec.padded) evidence.push('带 `=` 填充，是典型的 padding 形式');
  if (dec.usedUrlAlphabet) evidence.push('使用 `-`/`_` 而非 `+`/`/`，是 URL-safe 变体');
  if (bytes.length >= 6) {
    const printable = utf8Printable(bytes);
    if (printable) {
      evidence.push(`UTF-8 解码成功：${preview(printable)}`);
      best.score = Math.max(best.score ?? 0, base64Score(ctx, bytes, true));
      best.note = dec.usedUrlAlphabet
        ? 'URL-safe Base64（RFC 4648 §5），可直接用 atob 解码'
        : '标准 Base64（RFC 4648），解码后是可读文本';
    } else {
      // 二进制：可能是被 Base64 包起来的压缩 / 加密数据
      const ratio = nonAsciiRatio(latin1Of(bytes));
      const looksLikeDigestHex = /^[0-9a-fA-F]+$/.test(s) && digestLen;
      if (bytes.length >= 24 && !looksLikeDigestHex) {
        evidence.push('解码结果为二进制数据，不能当作纯文本');
        candidates.push({
          id: 'base64-binary',
          name: variantName + '（二进制）',
          category: 'encoding',
          score: 0.35 + (ratio > 0 ? 0.05 : 0),
          note: 'Base64 封装了二进制数据（可能是压缩/加密后的内容）',
          evidence,
        });
      }
    }
  }

  // 字母表层面：Base64 字母表 = 6 位的 64 字符集；不论内容是不是文本，
  // 只要整串符合约束、长度合法，就有较高的实际概率。
  let structural = 0.55 + (coreLen >= 20 ? 0.15 : 0) + (dec.padded ? 0.1 : 0);
  // 纯字母且解码结果不是可读文本：字母表匹配的弱信号，不能让它当冠军。
  // 例外：全大写短串（AQAB/AAAA）是常见 base64 控制值，解码出连续零字节或
  // 高位字节很常见，允许它们以中等分进入候选。
  if (/^[A-Za-z]+$/.test(s.replace(/=+$/, '')) && utf8Printable(bytes) === null) {
    // AQAB/AAAA 这类短控制值解码后是 0-31 的字节，属于「有意义的协议字段」；
    // SECRET 之类解码出混合字节，且字母表匹配本身没有证据，按弱信号处理。
    const controlBytes = bytes.every((b) => b < 0x20);
    const shortCaps = coreLen <= 8 && s === s.toUpperCase();
    structural = shortCaps && (controlBytes || bytes.every((b) => b === 0)) ? 0.42 : 0.12;
  }
  // 若整串同时是合法 hex 且长度对应摘要，更可能是哈希而不是 Base64
  if (/^[0-9a-fA-F]+$/.test(s) && s.length % 8 === 0) structural -= 0.2;
  if (base58Like) structural -= 0.25;
  // 解码出像样的非文本二进制时才保留「二进制封装」的可能；对纯 hex 摘要则降权
  if (bytes.length >= 6 && utf8Printable(bytes) === null) structural -= 0.15;


  best.score = Math.max(best.score ?? 0, structural);
  if (!best.evidence.length) best.evidence = [`长度 ${coreLen}，全部字符在 Base64 字母表内`];
  candidates.unshift(best);
  return candidates;
}

/**
 * 判断一个字符串是否更像编程标识符而不是编码：
 * 完全由字母组成、或驼峰/下划线命名、没有填充符与数字乱序。
 */
function looksLikeIdentifier(s: string): boolean {
  const t = s.replace(/=+$/, '');
  // 纯字母串几乎不会是 base64。全大写也不足以说明是编码——
  // SECRET / MAGIC 这类单词同样全大写，因此只有满足以下之一才放过：
  //   * 带填充（base64 的强信号）
  //   * 含 + / 或至少 2 位数字（base64 常见字符混合）
  //   * 长度 >= 12 且字母分布不像英文单词（这里用「能否被视作常见词」的启发式）
  if (/^[A-Za-z]+$/.test(t)) {
    // 带填充 → 肯定是 base64
    if (s.includes('=')) return false;
    // 短串（<=8）在控制字段里大量出现（AQAB / AAAA），保留
    if (t.length <= 8) return false;
    // 长纯字母串：check 是否是「像英文单词」的形态，是则当标识符
    return !/^[A-Z]{6,}$/.test(t) && looksLikeWord(t);
  }
  if (/^[A-Za-z]+(?:_[A-Za-z]+)+$/.test(t)) return true; // snake_case
  // 驼峰：小写开头 + 中间大写 + 结尾字母，且没有数字
  if (/^[A-Za-z]{2,}(?:[A-Z][a-z]+)+$/.test(t) && !/[0-9]/.test(t)) return true;
  return false;
}

/** 粗粒度判断：是否是像英文单词/标识符的纯字母串，而不是随机字母 */
function looksLikeWord(t: string): boolean {
  if (t.length < 4) return false;
  // 至少有元音，且不是「全辅音/无规律」
  const vowels = (t.match(/[aeiouAEIOU]/g) ?? []).length;
  if (vowels / t.length < 0.2) return false;
  // 连续 5 个以上辅音/无元音片段，更像随机串而不是单词
  if (!/[aeiouAEIOU]{1,}[\s]?/i.test(t)) return false;
  // 驼峰/大小写交替更像标识符
  if (/[A-Z]+[a-z]+/.test(t)) return true;
  return true;
}

function preview(s: string): string {
  return s.length > 40 ? s.slice(0, 40) + '…' : s;
}

function latin1Of(bytes: Uint8Array): string {
  let out = '';
  for (const b of bytes) out += String.fromCharCode(b);
  return out;
}

/** 尝试严格 UTF-8 解码，成功且大部分可打印则返回解码文本 */
export function utf8Printable(bytes: Uint8Array): string | null {
  try {
    const text = new TextDecoder('utf-8', { fatal: true }).decode(bytes);
    let visible = 0;
    for (const ch of text) {
      const cp = ch.codePointAt(0)!;
      if (cp === 9 || cp === 10 || cp === 13 || (cp >= 0x20 && cp !== 0x7f)) visible++;
    }
    if (text.length === 0) return null;
    if (visible / text.length < 0.95) return null;
    return text;
  } catch {
    return null;
  }
}

function base64Score(ctx: DetectionContext, _bytes: Uint8Array, decodedText: boolean): number {
  const len = ctx.s.replace(/=+$/, '').length;
  let score = 0.62;
  if (len >= 16) score += 0.06;
  if (len >= 32) score += 0.06;
  if (len % 4 === 0) score += 0.08;
  if (ctx.base64.equals > 0) score += 0.08;
  if (decodedText) score += 0.06;
  if (len % 4 !== 0) score -= 0.15;
  return clamp(score);
}

/** Base64url（JWT 段等）单独展示的字母表检测；分数较低，避免与 Base64 重复冠军 */
export function detectBase64UrlSegment(ctx: DetectionContext): CandidateDraft[] {
  const s = ctx.s;
  if (s.length < 16) return [];
  if (!/^[A-Za-z0-9_\-]+$/.test(s)) return [];
  if (!/[_-]/.test(s)) return [];
  // UUID / GUID 也符合 base64url 字母表，这里必须排除
  if (/^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$/.test(s)) return [];
  // 普通标识符（HTTP 头名、变量名、CSS 类名）也是单词 + 连字符/下划线，
  // 真正的 base64url 片段通常同时含数字且没有连续小写单词结构
  if (!/[0-9]/.test(s) && /[a-z]{3,}/.test(s) && !/[A-Z]/.test(s)) return [];
  if (/^[A-Za-z]+(?:[-_][A-Za-z]+)+$/.test(s)) return [];
  const dec = decodeBase64(s);
  if (!dec.bytes) return [];
  return [
    {
      id: 'base64url-segment',
      name: 'Base64URL 片段',
      category: 'encoding',
      score: 0.4,
      note: '可能是 JWT / URL-safe Base64 的一段（尝试把 `.` 拆开看整体）',
      evidence: ['仅含 base64url 字符（A-Z a-z 0-9 _ -）'],
    },
  ];
}

/** Base32（RFC 4648） */
export function detectBase32(ctx: DetectionContext): CandidateDraft[] {
  const s = ctx.s.toUpperCase().replace(/\s/g, '');
  if (s.length < 10 || !/^[A-Z2-7]+=*$/.test(s)) return [];
  if (!/[2-7]/.test(s)) return [];
  // 重复的同一字符（比如 "6666666666"）没有任何编码信息量，不是 Base32
  if (new Set(s.replace(/=+$/, '')).size < 4) return [];
  const dec = decodeBase32(s);
  if (!dec.bytes) return [];
  const text = utf8Printable(dec.bytes);
  return [
    {
      id: 'base32',
      name: 'Base32',
      category: 'encoding',
      score: text ? 0.7 : 0.42,
      note: text ? `Base32 解码后得到可读文本：${preview(text)}` : '字符集与长度符合 Base32（RFC 4648）',
      evidence: ['字符全部位于 A-Z 与 2-7'],
    },
  ];
}

/** Base58（比特币地址 / Solana 公钥常用） */
export function detectBase58(ctx: DetectionContext): CandidateDraft[] {
  const s = ctx.s;
  if (s.length < 10) return [];
  if (!/^[1-9A-HJ-NP-Za-km-z]+$/.test(s)) return [];
  // 出现了 0 / O / I / l 就直接排除
  if (/[0OIl]/.test(s)) return [];
  const bytes = decodeBase58(s);
  if (!bytes) return [];
  const text = utf8Printable(bytes);
  // Base58 字母表与普通字母数字几乎一致，必须观察到真正的结果（可读文本）
  // 或有足够长度/熵的随机字节，才值得作为一个候选；否则只是普通词串。
  if (!text && !(bytes.length >= 20 && entropy(s) > 4.3)) return [];
  const evidence = ['不含 0 / O / I / l，字符集符合 Base58'];
  let score = 0.36;
  if (s.length >= 30) score += 0.1;
  if (bytes.length >= 20 && entropy(s) > 4.3) score += 0.05;
  if (text) score += 0.15;
  return [
    {
      id: 'base58',
      name: 'Base58',
      category: 'encoding',
      score,
      note: text
        ? `Base58 解码后得到可读文本：${preview(text)}`
        : '可能是 Base58（比特币/Solana 地址、短链）',
      evidence,
    },
  ];
}

/** 16 进制字符串 */
export function detectHex(ctx: DetectionContext): CandidateDraft[] {
  const raw = ctx.s.replace(/^0x/i, '');
  if (!/^[0-9a-fA-F]+$/.test(raw) || raw.length < 8) return [];
  // 纯 0/1 串按二进制处理，避免同一个串同时命中 hex 与 binary
  if (/^[01]+$/.test(raw)) return [];
  // 纯数字串只有 0-9，不可能是 hex 字节编码（hex 至少需要 a-f 之一）
  if (/^[0-9]+$/.test(raw) && !/[a-f]/.test(raw.toLowerCase())) return [];
  const isEven = raw.length % 2 === 0;
  if (!isEven) {
    // 只有很短时才可能是地址之类，否则奇数 hex 几乎没有意义
    if (raw.length > 12) return [];
  }
  const st = ctx.base64;
  const evidence = [`全部为 16 进制字符，长度 ${raw.length}`];
  let score = 0.5;
  if (isEven) score += 0.1;

  // 严格 UTF-8 解码
  const bytes = new Uint8Array(raw.length / 2 || 1);
  if (isEven && raw.length >= 4) {
    for (let i = 0; i < bytes.length; i++) bytes[i] = parseInt(raw.slice(i * 2, i * 2 + 2), 16);
    const text = utf8Printable(bytes);
    if (text && text.length >= 2) {
      evidence.push(`UTF-8 解码为：${preview(text)}`);
      score += 0.15;
    }
  }

  // 常见定长 hex：CRC32(8) / MD5(32) / SHA-1(40) / SHA-256(64) 等，
  // 交给 hash 检测器给更高分；长度命中摘要时 hex 降权
  const special: Record<number, string> = { 8: 'CRC32', 32: 'MD5', 40: 'SHA-1', 64: 'SHA-256/SHA-512 的一半' };
  if (special[raw.length]) score -= raw.length === 8 ? 0.3 : 0.18;

  const out: CandidateDraft[] = [
    {
      id: 'hex',
      name: 'Hex 编码（十六进制）',
      category: 'encoding',
      score: score + (special[raw.length] ? 0.05 : 0),
      note: isEven ? '16 进制字节串，可还原为原始字节' : '16 进制字符，但长度为奇数',
      evidence,
    },
  ];
  if (!isEven) out[0].score = 0.22;

  // 若包含数字和字母的显著比例，说明不是纯数字，不是随机数
  if (st.digit === st.upper + st.lower + st.digit) {
    // 全是数字，可能会被误判为纯数字 ID
    out[0].score = (out[0].score as number) * 0.6;
  }
  return out;
}

/** URL 百分号编码 */
export function detectUrlEncoded(ctx: DetectionContext): CandidateDraft[] {
  const s = ctx.s;
  const matches = s.match(/%[0-9A-Fa-f]{2}/g);
  if (!matches || matches.length < 2) return [];
  const ratio = (matches.length * 3) / s.length;
  const plus = (s.match(/\+/g) ?? []).length;
  const hasStructure = /%[0-9A-Fa-f]{2}%[0-9A-Fa-f]{2}/.test(s);
  const candidates: CandidateDraft[] = [
    {
      id: 'url-encoded',
      name: 'URL 编码（百分号编码）',
      category: 'encoding',
      score: clamp(0.4 + Math.min(0.22, ratio) + (hasStructure ? 0.05 : 0) + (plus > 0 ? 0.02 : 0)),
      note: '含 %XX 转义序列，可用 decodeURIComponent 解码',
      evidence: [`${matches.length} 个 %XX 转义序列，占长度 ${(ratio * 100).toFixed(0)}%`],
    },
  ];

  // %uXXXX 是老式 escape() 产物，单独标记
  if (/%u[0-9A-Fa-f]{4}/.test(s)) {
    candidates.push({
      id: 'url-unicode-escape',
      name: "escape() / %uXXXX 编码",
      category: 'encoding',
      score: clamp(0.55 + (/%u[0-9A-Fa-f]{4}/g.exec(s) ? 0.1 : 0)),
      note: '旧式 JavaScript escape() 的输出，中文被编码为 %uXXXX',
      evidence: ['出现 %uXXXX 形式'],
    });
  }
  return candidates;
}

/** HTML 实体 / XML 数字字符引用 */
export function detectHtmlEntities(ctx: DetectionContext): CandidateDraft[] {
  const named = ctx.s.match(/&(?:amp|lt|gt|quot|apos|nbsp|#x?[0-9a-fA-F]+);/g);
  if (!named || named.length < 1) return [];
  const source = htmlEntityDecode(ctx.s.slice(0, 300));
  const evidence = [`${named.length} 个 HTML 实体（如 ${named.slice(0, 3).join(' ')}）`];
  if (source.slice(0, 40) !== ctx.s.slice(0, 40) && source.length) {
    evidence.push(`解码预览：${preview(source)}`);
  }
  return [
    {
      id: 'html-entities',
      name: 'HTML 实体编码',
      category: 'encoding',
      score: clamp(0.42 + Math.min(0.25, named.length / 20) + (/&#x?[0-9a-fA-F]+;/.test(ctx.s) ? 0.1 : 0)),
      note: '&amp; / &#xXXXX; 形式的转义，常见于 JSON 内嵌 HTML',
      evidence,
    },
  ];
}

export function htmlEntityDecode(s: string): string {
  const map: Record<string, string> = {
    amp: '&',
    lt: '<',
    gt: '>',
    quot: '"',
    apos: "'",
    nbsp: ' ',
  };
  return s.replace(/&(#x?[0-9a-fA-F]+|[a-zA-Z]+);/g, (full, body: string) => {
    if (body[0] === '#') {
      const code = body[1] === 'x' || body[1] === 'X' ? parseInt(body.slice(2), 16) : parseInt(body.slice(1), 10);
      if (Number.isFinite(code)) return String.fromCodePoint(code);
      return full;
    }
    return map[body.toLowerCase()] ?? full;
  });
}

/** Unicode 转义（\uXXXX / \u{XXXXX} / 大写 U+） */
export function detectUnicodeEscapes(ctx: DetectionContext): CandidateDraft[] {
  const u = ctx.s.match(/\\u([0-9a-fA-F]{4}|\{[0-9a-fA-F]{1,6}\})/g);
  const U = ctx.s.match(/\\U([0-9a-fA-F]{8})/g);
  const short = ctx.s.match(/\\x[0-9a-fA-F]{2}/g);
  if ((!u || u.length < 2) && !U && (!short || short.length < 2)) return [];
  const n = (u?.length ?? 0) + (U?.length ?? 0) + (short?.length ?? 0);
  const decoded = unicodeUnescape(ctx.s);
  return [
    {
      id: 'unicode-escape',
      name: 'Unicode 转义 (\\uXXXX)',
      category: 'encoding',
      score: clamp(0.5 + Math.min(0.3, n / 20) + (decoded !== ctx.s ? 0.05 : 0)),
      note: 'JavaScript / JSON 中的 \\uXXXX 转义序列',
      evidence: [`${n} 个转移序列，解码预览：${preview(decoded)}`],
    },
  ];
}

export function unicodeUnescape(s: string): string {
  return s
    .replace(/\\u\{([0-9a-fA-F]{1,6})\}/g, (_m, h: string) => String.fromCodePoint(parseInt(h, 16)))
    .replace(/\\u([0-9a-fA-F]{4})/g, (_m, h: string) => String.fromCharCode(parseInt(h, 16)))
    .replace(/\\U([0-9a-fA-F]{8})/g, (_m, h: string) => String.fromCodePoint(parseInt(h, 16)))
    .replace(/\\x([0-9a-fA-F]{2})/g, (_m, h: string) => String.fromCharCode(parseInt(h, 16)));
}

/** 连续数字（可能是 ASCII 码序列） */
export function detectDigitSequence(ctx: DetectionContext): CandidateDraft[] {
  const s = ctx.s;
  if (!/^[0-9]+$/.test(s)) return [];
  const len = s.length;

  // 每个字符转 ASCII 码（更长的数字串通常不是）
  const out: CandidateDraft[] = [];
  // 「25 2525 等」——两位一组是最常见写法，但混入 3 位字符会破坏整体
  // 分组，所以这里按常见 ASCII 码范围做「贪心 + 固定三位」两种尝试。
  const tryDecodings: { text: string; width: string }[] = [];
  for (const w of [2] as const) {
    const t = asciiPairDecode(s);
    if (t) tryDecodings.push({ text: t, width: `${w} 位` });
  }
  for (const w of [3] as const) {
    const t = asciFixedWidthDecode(s, w);
    if (t) tryDecodings.push({ text: t, width: `${w} 位` });
  }
  const greedy = asciiGreedyDecode(s);
  if (greedy) tryDecodings.push({ text: greedy, width: '1-3 位混合' });

  for (const cand of tryDecodings.slice(0, 2)) {
    const printableRatio = [...cand.text].filter((c) => c >= ' ' && c <= '~').length / cand.text.length;
    if (printableRatio > 0.85 && cand.text.length >= 2) {
      out.push({
        id: 'ascii-decimal',
        name: 'ASCII 码（十进制）',
        category: 'encoding',
        score: clamp(0.6 + printableRatio * 0.25),
        note: `按 ${cand.width} ASCII 码拼接，解码为：${preview(cand.text)}`,
        evidence: ['由连续数字构成，按 ASCII 范围分组后得到可打印文本'],
      });
      break;
    }
  }
  // 大数：可能是进制转换的结果
  if (len >= 16) {
    out.push({
      id: 'numeric-string',
      name: '大十进制数 / 数字串',
      category: 'encoding',
      score: 0.22,
      note: '可能是大整数或数字 ID，也可能是其他进制转换前的中间结果',
      evidence: [`长度 ${len} 的纯数字串`],
    });
  }
  if (len >= 14 && len <= 16 && /^[0-9]{14,16}$/.test(s)) {
    // 留给时间戳检测器
  }
  return out;
}

function asciFixedWidthDecode(s: string, width: number): string | null {
  if (s.length % width !== 0) return null;
  let out = '';
  for (let i = 0; i < s.length; i += width) {
    const code = parseInt(s.slice(i, i + width), 10);
    if (code < 32 || code > 126) return null;
    out += String.fromCharCode(code);
  }
  return out;
}

/**
 * 贪心按 1-3 位数字还原 ASCII：优先取 3 位（32-126），否则 2 位（32-126），
 * 再否则 1 位（32-126）。这是 JS 混淆里常见的「每个字符的 charCodeAt」写法。
 */
function asciiGreedyDecode(s: string): string | null {
  const parts: string[] = [];
  let i = 0;
  while (i < s.length) {
    const three = s.slice(i, i + 3);
    const two = s.slice(i, i + 2);
    const one = s.slice(i, i + 1);
    let taken = '';
    for (const t of [three, two, one]) {
      const n = parseInt(t, 10);
      if (t.length === (t === three ? 3 : t === two ? 2 : 1) && n >= 32 && n <= 126) {
        taken = t;
        break;
      }
    }
    if (!taken) return null;
    parts.push(String.fromCharCode(parseInt(taken, 10)));
    i += taken.length;
  }
  const text = parts.join('');
  // 单字符可打印但整体不连续时不给高分
  if (text.length < 3) return null;
  const readable = /[a-zA-Z]{2,}/.test(text) || /[^\x00-\x7f]/.test(text) || /\s/.test(text);
  return readable ? text : null;
}

function asciiPairDecode(s: string): string | null {
  if (s.length % 2 !== 0) return null;
  let out = '';
  for (let i = 0; i < s.length; i += 2) {
    const code = parseInt(s.slice(i, i + 2), 10);
    if (code < 32 || code > 126) return null;
    out += String.fromCharCode(code);
  }
  return out;
}

/** 摩尔电码 */
export function detectMorse(ctx: DetectionContext): CandidateDraft[] {
  const s = ctx.s;
  const valid = /^[.\-][.\- \/|]*[.\-]?$/.test(s) && /[.\-]/.test(s);
  if (!valid || s.length < 5) return [];
  const hasSep = /[ /|]/.test(s);
  return [
    {
      id: 'morse',
      name: '摩尔斯电码',
      category: 'encoding',
      score: clamp(0.45 + (hasSep ? 0.15 : 0) + Math.min(0.2, s.length / 100)),
      note: '由点、划与分隔符组成，可按 Morse 表解码',
      evidence: ['只包含 . / - / 空格 / |'],
    },
  ];
}

/** 二进制串 */
export function detectBinaryString(ctx: DetectionContext): CandidateDraft[] {
  const s = ctx.s.replace(/\s/g, '');
  if (!/^[01]+$/.test(s) || s.length < 8) return [];
  const byteAligned = s.length % 8 === 0;
  let text: string | null = null;
  if (byteAligned) {
    const bytes = new Uint8Array(s.length / 8);
    for (let i = 0; i < bytes.length; i++) bytes[i] = parseInt(s.slice(i * 8, i * 8 + 8), 2);
    text = utf8Printable(bytes);
  }
  return [
    {
      id: 'binary-string',
      name: '二进制字符串',
      category: 'encoding',
      score: byteAligned ? 0.86 : 0.3,
      note: byteAligned
        ? `每 8 位成组${text ? `，解码为：${preview(text)}` : '，可还原为字节'}` : '二进制字符，但长度不足以按字节对齐',
      evidence: [`长度 ${s.length}，全部为 0/1`],
    },
  ];
}

/** GB2312 / GBK 字节串（常见于 escape / 百分号编码的旧站点） */
export function detectGb2312(ctx: DetectionContext): CandidateDraft[] {
  const s = ctx.s;
  // 形如 8 位数字的组合，或 %XX%XX
  const percentPairs = s.match(/%[89A-Fa-f][0-9A-Fa-f]/g);
  if (percentPairs && percentPairs.length >= 2) {
    const bytes: number[] = [];
    const all = s.match(/%[0-9A-Fa-f]{2}/g);
    if (!all) return [];
    for (const p of all) bytes.push(parseInt(p.slice(1), 16));
    const stats = gb2312Stats(bytes);
    if (stats.valid) {
      return [
        {
          id: 'gb2312-url',
          name: 'GB2312 / GBK（URL 编码）',
          category: 'encoding',
          score: 0.96,
          note: `GB2312 解码出中文：${preview(stats.decoded)}`,
          evidence: [`${percentPairs.length} 个双字节区段成功解码为汉字`],
        },
      ];
    }
  }
  // 8 位十进制块：每块是一个 16 位 GB2312 码（hi*256+lo）
  if (/^[0-9]+$/.test(s) && s.length % 8 === 0 && s.length >= 16) {
    const bytes: number[] = [];
    for (let i = 0; i < s.length; i += 8) {
      const v = parseInt(s.slice(i, i + 8), 10);
      bytes.push(v >> 8, v & 0xff);
    }
    const stats = gb2312Stats(bytes);
    if (stats.valid) {
      return [
        {
          id: 'gb2312-decimal',
          name: 'GB2312 / GBK（8 位数字）',
          category: 'encoding',
          score: 1.0,
          note: `每 8 位数字是一个 GB2312 双字节值，解码出中文：${preview(stats.decoded)}`,
          evidence: ['.decoded 全部位于 GB2312 常用汉字区'],
        },
      ];
    }
  }
  return [];
}

/** Base64 深层（解码后仍是 base64，或解码后是 hex / 可读）由 decode 层处理，这里只提示 */
export function detectBase64ChainHint(ctx: DetectionContext): CandidateDraft[] {
  const s = ctx.s;
  if (s.length < 8 || !/^[A-Za-z0-9+/=]+$/.test(s)) return [];
  const chain = deepBase64Chain(s, 3);
  if (chain.length < 3) return [];
  return [
    {
      id: 'base64-multi',
      name: 'Base64 套娃',
      category: 'encoding',
      score: clamp(0.3 + Math.min(0.2, chain.length / 10)),
      note: `连续 ${chain.length} 层 Base64，最终解码：${preview(chain[chain.length - 1])}`,
      evidence: ['逐层 Base64 解码后仍符合 Base64 特征'],
    },
  ];
}

/** 混合度 / 集中度工具 */
export function detectLowEntropy(ctx: DetectionContext): CandidateDraft[] {
  if (ctx.length < 12) return [];
  if (ctx.entropy >= 2.2) return [];
  if (!ctx.isAsciiPrintable) return [];
  // 单字符重复
  const counts = new Map<string, number>();
  for (const ch of ctx.s) counts.set(ch, (counts.get(ch) ?? 0) + 1);
  const top = Math.max(...counts.values());
  if (top / ctx.length < 0.6) return [];
  return [
    {
      id: 'repetition',
      name: '重复字符 / 填充',
      category: 'data',
      score: 0.3,
      note: '高度重复的字符，可能是填充、掩码或占位符，而不是密文',
      evidence: [`最频繁字符占比 ${((top / ctx.length) * 100).toFixed(0)}%`],
    },
  ];
}
