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
  // 0x 前缀的 hex 串（颜色 / 地址 / 字节串）不是 Base64
  if (/^0x[0-9a-fA-F]+$/.test(s)) return [];
  const len = s.length;
  // 最短 4 个字符；带填充时有效字符可以更少（"MA==" / "emU=" 是合法的 Base64）
  if (len < 4 || !/^[A-Za-z0-9+/_\-\r\n\t ]+=*$/.test(s)) return [];
  const st = ctx.base64;
  const coreLen = len - st.equals;
  if (coreLen < 4 && st.equals < 1) return [];
  // 纯数字串（如时间戳）虽然落在字母表里，但不可能是 Base64
  if (/^[0-9]+$/.test(s.replace(/=+$/, ''))) return [];
  // 短 hex 串（颜色值、ID 片段等）大多含数字；纯字母（如 AAAA）更可能是 Base64
  if (s.length <= 12 && /^[0-9a-fA-F]+$/.test(s.trim()) && /[0-9]/.test(s)) return [];
  // 普通标识符（变量名 / 方法名 / 驼峰命名）也能通过字母表检查，
  // 但真实 Base64 几乎不会出现「连续 8 个以上纯字母且无大小写-数字交替」
  if (st.equals === 0 && looksLikeIdentifier(s)) return [];
  // MIME 类型 / 文件路径 / URL 片段：`application/json`、`/usr/local/lib/main.js`
  // 也落在 Base64 字母表里，但它们是「用小写单词拼起来的路径」，
  // 真实 Base64 不会恰好由 `/` 分隔出多个完整英文单词。
  if (looksLikeWordPath(s)) return [];
  // 凭证 / Token（ghp_ / AKIA / xoxb- / PEM ...）常常也落在 Base64 字母表内，
  // 但它们是确定性结构，Base64 只是巧合，直接不参与。
  if (looksLikeCredentialShape(s)) return [];
  // 注意：URL-safe 字母表里的 `-` / `_` 不在 CharClassStats 的五类里，
  // 必须把它们算进「合法字符」，否则含少量 `-`/`_` 的真实 base64url 会被拒。
  // 分母用**含填充的总长度**（equals 本身就是合法字符）。
  const alphaChars = st.lower + st.upper + st.digit + st.plus + st.slash + st.equals + st.other;
  if (alphaChars / len < 0.95) return [];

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
    // 「解码成功」不等于「有意义的文本」：随机 token 也可能解出 1 个字母 +
    // 高位字节组成的字符串（如 `=.T䃺`）。先做质量判定，再决定是否给正文明文分。
    // 短且无填充的串额外要求明确的文本结构：`SC05VU90S5` 恰好解出
    // `H-9UOtK` 这种随机碎片，不能因为「UTF-8 合法」就当作明文。
    const meaningful =
      printable !== null &&
      !isShortMeaninglessText(printable) &&
      !isSpuriousShortToken(printable) &&
      (!(coreLen <= 16 && !dec.padded) || /[a-z]{3,}|[一-鿿]{2,}|\s/.test(printable));
    if (meaningful) {
      evidence.push(`UTF-8 解码成功：${preview(printable)}`);
      best.score = Math.max(best.score ?? 0, base64Score(ctx, bytes, true));
      best.note = dec.usedUrlAlphabet
        ? 'URL-safe Base64（RFC 4648 §5），可直接用 atob 解码'
        : '标准 Base64（RFC 4648），解码后是可读文本';
    } else if (printable === null) {
      // 二进制：可能是被 Base64 包起来的压缩 / 加密数据
      const ratio = nonAsciiRatio(latin1Of(bytes));
      const looksLikeDigestHex = /^[0-9a-fA-F]+$/.test(s) && digestLen;
      // 二进制封装同样需要 `+/=` 签名，否则随机 token 会成为「二进制 Base64」
      if (bytes.length >= 24 && !looksLikeDigestHex && /[+/=]/.test(s)) {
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
  // 「解码后不是文本」本身不是可靠的编码证据：随机 Token / session id
  // 与「Base64 封装的二进制」在字母表层面无法区分。真实 Base64 几乎都
  // 带 `+` / `/` / `=` 至少一个（64 个符号里只有字母数字的串不算证据），
  // 因此：非文本且无签名 → 弱信号；有签名但仍像随机 token → 中等信号。
  if (structural >= 0.55) {
    const text = utf8Printable(bytes);
    if (text === null) {
      // 带显式填充的二进制 Base64 是强信号（impossible for random token）
      if (s.endsWith('=')) {
        if (looksLikeRandomToken(s)) structural = 0.3;
      } else if (!/[+/=]/.test(s)) structural = 0.2;
      else if (looksLikeRandomToken(s)) structural = 0.3;
      // 但「已知二进制格式的魔数」是强证据：gzip / zlib / PNG / PDF / zip 等
      // 都是先被压缩再 Base64 的常见做法，和随机 token 有本质区别。
      if (knownBinarySignature(bytes)) structural = 0.8;
    } else if (!s.includes('=') && (isShortMeaninglessText(text) || isSpuriousShortToken(text))) {
      // 「解码出可读文本」也要看质量：8 个字符解出 `yw_XC` 这种碎片、
      // 或 `=.T䃺` 这种单字母+高位字节，是随机 token 的常见巧合，
      // 不是编码后的明文。
      structural = 0.25;
    } else if (!s.includes('=') && coreLen < 16 && !looksLikeRealText(text)) {
      // 短串解出的内容没有文本结构（`ekdkfb` → `zGd}`、`PS5U5IO6` → `=.T䃺`）：
      // 与随机 token 无法区分，只给弱信号，避免被归一化成 100%。
      structural = 0.25;
    }
  }
  // 若整串同时是合法 hex 且长度对应摘要，更可能是哈希而不是 Base64
  if (/^[0-9a-fA-F]+$/.test(s) && s.length % 8 === 0) structural -= 0.2;
  // 整串是 hex 字节串、且按字节解码后是合法可打印 UTF-8：这是「hex 编码的明文」，
  // 不是 Base64。Base64 解码 hex 字符只会得到随机字节，不会得到一手可读文本。
  if (/^[0-9a-fA-F]+$/.test(s) && s.length % 2 === 0) {
    const hexText = hexBytesToText(s);
    if (hexText !== null) structural -= 0.4;
  }
  if (base58Like) structural -= 0.25;
  // 解码出像样的非文本二进制时才保留「二进制封装」的可能；对纯 hex 摘要则降权
  if (bytes.length >= 6 && utf8Printable(bytes) === null) structural -= 0.15;

  best.score = Math.max(best.score ?? 0, structural);
  if (!best.evidence.length) best.evidence = [`长度 ${coreLen}，全部字符在 Base64 字母表内`];
  candidates.unshift(best);
  return candidates;
}

/** 判断 hex / base64 / base32 / base58 解码出的文本是否「像真实明文」而非随机碎片 */
function looksLikeRealText(text: string): boolean {
  // 两个连续汉字是最可靠的文本签名（单个汉字可能是随机字节巧合）
  if (/[一-鿿]{2,}/.test(text)) return true;
  // 空白 + 至少 4 个连续字母数字（`user price` / `balance 手机`）
  if (/\s/.test(text) && /[A-Za-z0-9]{4,}/.test(text)) return true;
  // JSON / 结构化文本：`{"code":0,...}` 是编码后明文最常见的形态。
  // 随机字节碎片几乎不可能恰好构成合法 JSON。
  if (looksLikeJson(text)) return true;
  // 6 个连续字母数字：自然语言 / 随机 ID 明文都有；
  // 随机字节碎片（`EtUh%H"`、`|\\:\nvtV`）最多 5 个连续。
  if (/[A-Za-z0-9]{6,}/.test(text)) return true;
  // 短明文（`hello` / `Hello`）没有 6 连字母数字，但字节几乎全是字母数字；
  // 随机字节碎片如 `ʗW=9Z%rdydp*` 的字母数字占比只有 ~66%，借此区分。
  const alnum = (text.match(/[A-Za-z0-9]/g) ?? []).length;
  if (text.length >= 4 && alnum / text.length >= 0.85 && /[a-z]{4,}/.test(text)) return true;
  return false;
}

/** 粗判：解码结果是否像 JSON（以 { 或 [ 开头、含键值结构） */
function looksLikeJson(text: string): boolean {
  const t = text.trim();
  if (!(t.startsWith('{') || t.startsWith('['))) return false;
  if (!(t.endsWith('}') || t.endsWith(']'))) return false;
  try {
    JSON.parse(t);
    return true;
  } catch {
    return false;
  }
}

/** 把整串 hex 按字节解码为 UTF-8 文本；不可打印则返回 null */
function hexBytesToText(hex: string): string | null {
  if (hex.length < 8) return null;
  const bytes = new Uint8Array(hex.length / 2);
  for (let i = 0; i < bytes.length; i++) bytes[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  return utf8Printable(bytes);
}

/**
 * 判断一个「字母表合法」的串是否更像随机 Token 而不是编码后的文本。
 *
 * 判据不是「有没有数字」——真实 Base64（尤其是短串）也常带数字——
 * 而是「字母与数字是否互相穿插、且各字符出现频率接近均匀」：
 *   - 随机串：大小写/数字交错，每个字符平均出现 1 次左右；
 *   - 文本编码：字母远多于数字，且会出现重复的常见字母（如 `hello` → aGVsbG8）。
 */
/**
 * 解码结果是否是「短而无意义的碎片」：短于 6 个字符、几乎没有空格/中文，
 * 更像 1-4 字节随机数据的巧合，而不是编码后的自然文本。
 */
function isShortMeaninglessText(t: string): boolean {
  if (t.length >= 6) return false;
  if (/\s/.test(t)) return false;
  // 至少两个连续 ASCII 字母或两个连续汉字才算「文本」；高位字节碰巧凑出的
  // 单个汉字（如 `你`）是巧合。
  if (/[A-Za-z]{2,}/.test(t)) return false;
  if (/[一-鿿]{2,}/.test(t)) return false;
  return true;
}

/**
 * Base64 解码结果是否命中「已知二进制格式」的魔数。
 * 这些格式被 Base64 包裹后仍是确定性结构，而不是随机字节：
 *   gzip 1f 8b / zlib 78 01|9c|da / PNG 89 50 4e 47 / PDF 25 50 44 46 /
 *   zip 50 4b 03 04 / JPEG ff d8 ff / ELF 7f 45 4c 46 / WebP RIFF。
 */
function knownBinarySignature(bytes: Uint8Array): boolean {
  const b = bytes;
  if (b.length < 4) return false;
  if (b[0] === 0x1f && b[1] === 0x8b) return true; // gzip
  if (b[0] === 0x78 && [0x01, 0x9c, 0xda, 0x5e].includes(b[1])) return true; // zlib
  if (b[0] === 0x89 && b[1] === 0x50 && b[2] === 0x4e && b[3] === 0x47) return true; // PNG
  if (b[0] === 0x25 && b[1] === 0x50 && b[2] === 0x44 && b[3] === 0x46) return true; // PDF
  if (b[0] === 0x50 && b[1] === 0x4b && b[2] === 0x03 && b[3] === 0x04) return true; // zip
  if (b[0] === 0xff && b[1] === 0xd8 && b[2] === 0xff) return true; // JPEG
  if (b[0] === 0x7f && b[1] === 0x45 && b[2] === 0x4c && b[3] === 0x46) return true; // ELF
  return false;
}

/**
 * 「8 个大小写+数字混合的字符解出 5-6 个可读字母」同样是巧合：
 * 随机 token `PS5U5IO6` 会解出 `=.T䃺`，真正的短编码（`aGVsbG8=`）通常带填充。
 * 判据：无填充、长度 <= 10、且结果没有空格/英文标点/两个连续字母等文本结构。
 */
/**
 * 「8 个字符解出 5 个左右的字母」也可能是巧合，但真实英文 Base64（如
 * `cHJvZHVjdCBoZWFsdGhjaGVjaw==` → `product healthcheck`）就是这种形状。
 * 判据：结果至少要有两个独立单词 / 空格 / 英文标点，才像「编码后的文本」；
 * `=.T䃺`、`zXYq` 这种单字母或乱码仍按巧合处理。
 */
function isSpuriousShortToken(text: string): boolean {
  // 8 个及以上「文本字符」基本是真实编码结果（`你好世界` 恰好 4 个汉字/4 字节）。
  if (text.length >= 8) return false;
  if (/[一-鿿]{2,}/.test(text)) return false; // 两个连续汉字是真文本
  // 解码结果里出现长度 >= 4 的连续字母（`hello` / `world`）就是真实文本；
  // `g2go7r` / `ne5` 这类随机 ID 的碎片没有这种结构。
  if (/[A-Za-z]{4,}/.test(text)) return false;
  // 5-7 个字符且无上述结构：与随机 ID 无法区分，只给弱信号。
  if (text.length >= 5) return true;
  if (/[\s.,:;!?'"()<>{}]/.test(text)) return false; // 含空白或标点
  return true;
}

function looksLikeRandomToken(s: string): boolean {
  const t = s.replace(/=+$/, '');
  if (t.length < 8) return false;
  // base64url 的 `-` / `_` 几乎不会出现在自然语言 token 里，是编码的强信号
  if (/[-_]/.test(t)) return false;
  // 显式填充同样是强信号
  if (s.endsWith('=')) return false;  let letters = 0;
  let digits = 0;
  for (const ch of t) {
    if (ch >= '0' && ch <= '9') digits++;
    else if (/[A-Za-z]/.test(ch)) letters++;
    else return false;
  }
  // 文本编码里字母通常占绝对多数；随机 Token 的数字比例约 1/4 上下
  if (digits / t.length < 0.08) return false;
  // 字符多样性：随机串几乎每个字符只出现一次，文本编码会有重复字母
  const distinct = new Set(t).size;
  if (distinct / t.length < 0.75) return false;
  return true;
}

/** 短前缀型凭证：命中这些前缀的串不应被当作 Base64 */
const CREDENTIAL_PREFIXES = [
  'ghp_', 'gho_', 'ghu_', 'ghs_', 'ghr_', 'github_pat_',
  'glpat-', 'gldt-', 'glrt-', 'glcbt-',
  'AKIA', 'ASIA', 'ABIA', 'ACCA', 'amzn.mws.',
  'xoxb-', 'xoxp-', 'xoxa-', 'xoxr-', 'xoxs-',
  'sk_live_', 'sk_test_', 'rk_live_', 'rk_test_', 'pk_live_', 'pk_test_',
  'npm_', 'pypi-', 'shppa_', 'shpca_', 'shpat_', 'shpss_',
  'secret_', 'ya29.', 'sqOatp-', 'sq0csp-', 'key-',
];

/** 多行密钥块（PEM / PGP / OpenSSH）也不能当 Base64 */
const KEY_BLOCK_PREFIXES = [
  '-----BEGIN PRIVATE KEY-----',
  '-----BEGIN RSA PRIVATE KEY-----',
  '-----BEGIN EC PRIVATE KEY-----',
  '-----BEGIN OPENSSH PRIVATE KEY-----',
  '-----BEGIN PUBLIC KEY-----',
  '-----BEGIN PGP ',
];

function looksLikeCredentialShape(s: string): boolean {
  if (KEY_BLOCK_PREFIXES.some((p) => s.startsWith(p))) return true;
  if (CREDENTIAL_PREFIXES.some((p) => s.startsWith(p))) return true;
  // ssh-ed25519 AAA... user@host 形式
  if (/^(?:ssh-rsa|ssh-ed25519|ssh-dss|ecdsa-sha2-nistp(?:256|384|521)) /.test(s)) return true;
  return false;
}

/**
 * 判断一个字符串是否更像编程标识符而不是编码：
 * 完全由字母组成、或驼峰/下划线命名、没有填充符与数字乱序。
 */
function looksLikeIdentifier(s: string): boolean {  const t = s.replace(/=+$/, '');
  // 纯字母串通常不是 base64。全大写也不足以说明是编码——
  // SECRET / MAGIC 这类单词同样全大写，因此只有满足以下之一才放过：
  //   * 带填充（base64 的强信号）
  //   * 含 + / 或至少 2 位数字（base64 常见字符混合）
  //   * 长度 >= 12 且字母分布不像英文单词（这里用「能否被视作常见词」的启发式）
  if (/^[A-Za-z]+$/.test(t)) {
    // 带填充 → 肯定是 base64
    if (s.includes('=')) return false;
    // 短串（<=8）在控制字段里大量出现（AQAB / AAAA），保留
    if (t.length <= 8) return false;
    // 全小写：像英文单词才是标识符（`authentication`），随机小写串不是
    if (/^[a-z]+$/.test(t)) return looksLikeWord(t);
    // 全大写：常量 / 缩写（`AUTHENTICATION`），按标识符处理
    if (/^[A-Z]+$/.test(t)) return true;
    // 大小写混合：只有规范的驼峰命名才是标识符。
    // `andibnJtNGEw` 这种「小写 + 大写连跑 + 小写」的随机串不是驼峰，
    // 它是 Base64 编码后的随机载荷，不能因为「含元音」就放过。
    return /^[a-z]+(?:[A-Z][a-z]+)+$/.test(t);
  }
  if (/^[A-Za-z]+(?:_[A-Za-z]+)+$/.test(t)) return true; // snake_case
  // 驼峰：小写开头 + 中间大写 + 结尾字母，且没有数字
  if (/^[A-Za-z]{2,}(?:[A-Z][a-z]+)+$/.test(t) && !/[0-9]/.test(t)) return true;
  return false;
}

/** slug 判定：`getting-started-v2` / `api-reference-v2` 这类由单词+连字符组成 */
function looksLikeSlug(s: string): boolean {
  if (s.length < 10 || s.length > 80) return false;
  if (!/[-_]/.test(s)) return false;
  const parts = s.split(/[-_]/).filter(Boolean);
  if (parts.length < 3) return false;
  // 至少 3 段里 2 段是「纯小写单词」（允许最后一段带数字，如 v2）
  const wordLike = parts.filter((p) => /^[a-z]{2,}$/.test(p));
  return wordLike.length >= 2;
}

/**
 * 判断是否是「由小写单词组成的路径 / 媒体类型」：
 *   application/json、text/html、/usr/local/lib/main.js、a.b.c.d
 * 真实 Base64 里 `/` 只是随机出现的符号，不会恰好把整串切成若干个
 * 可读的英文小写单词。
 */
function looksLikeWordPath(s: string): boolean {
  if (s.length < 8 || s.length > 64) return false;
  // 只考虑含 `/` 或 `.` 的串（不含这两种符号的交给 identifier 规则）
  if (!/[/.]/.test(s)) return false;
  const parts = s.split(/[/.]/);
  if (parts.length < 2) return false;
  // 每段都必须是「3 个以上小写字母组成的单词」（允许末尾少量大写/数字）
  const wordParts = parts.filter((p) => p.length > 0);
  if (wordParts.length < 2) return false;
  const wordLike = wordParts.filter((p) => /^[a-z]{3,}[a-z0-9]*$/i.test(p) && /^[a-z]/.test(p));
  return wordLike.length / wordParts.length >= 0.8;
}

/** 粗粒度判断：是否是像英文单词/标识符的纯字母串，而不是随机字母 */function looksLikeWord(t: string): boolean {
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
  // slug（`getting-started-v2`）：连字符切出来的每段都是可读单词，
  // 真实 base64url 片段不会有这种「单词-连字符-单词」结构
  if (looksLikeSlug(s)) return [];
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
  // Base32 不区分大小写：`obrwg33vnb2ca43ppbzw...` 也是合法 Base32，
  // 所以统一按大写判定，但长度检查要放在压缩空白之后。
  const s = ctx.s.replace(/\s/g, '').toUpperCase();
  if (s.length < 10 || !/^[A-Z2-7]+=*$/.test(s)) return [];
  // 注意：不能要求一定出现 2-7。Base32 的字母表是 A-Z2-7，但编码普通
  // 英文明文时经常只用到字母部分（`MJQWYYLOMNSSBZUJRPTJZOQ` → `balance 手机`），
  // 硬性要求数字会把真实 Base32 全部漏掉。是否可信由解码结果决定。
  // AWS Access Key 恰好全是 A-Z0-9 且不带 2-7 之外的字符，会落进 Base32 判定；
  // 它是确定性凭证，不能被当作 Base32 编码。
  if (/(?:AKIA|ASIA|ABIA|ACCA)[A-Z0-9]{16}$/.test(s) && s.length === 20) return [];
  // 重复的同一字符（比如 "6666666666"）没有任何编码信息量，不是 Base32
  if (new Set(s.replace(/=+$/, '')).size < 4) return [];
  const dec = decodeBase32(s);
  if (!dec.bytes) return [];
  const text = utf8Printable(dec.bytes);
  // 解码后不是文本时，Base32 字母表（A-Z2-7）只是「恰好合法」，
  // 随机 Token 也很容易满足；只有带填充、或解码出可读文本才算证据。
  // 纯字母数字的长串里 Base32 的数字占比约 6/32（1/4），随机串同理，
  // 单凭长度无法区分——所以没有填充就不"只有长度"下结论。
  // 另外，「解出文本」也要像真实明文：`passwordProfile` 恰好能解出
  // `x%+:#|\T,` 这种符号噪声，它不是编码。
  const realText = text !== null && looksLikeRealText(text);
  if (!realText && !s.includes('=')) return [];
  // 纯字母（无 2-7）且解不出真实文本：更像英文标识符，不是 Base32
  if (!/[2-7]/.test(s) && !realText) return [];
  // 无填充时，长度必须落在合法余数（0,2,4,5,7）；否则只是「恰好落在字母表」
  if (!s.includes('=') && ![0, 2, 4, 5, 7].includes(s.length % 8)) return [];
  // 无填充且解不出真实文本（无 2-7 之外的证据）：不接受
  // 注：这里不再额外要求数字——真实 Base32 编码纯字母明文时可能没有 2-7。
  return [
    {
      id: 'base32',
      name: 'Base32',
      category: 'encoding',
      score: realText ? 0.7 : 0.42,
      note: realText ? `Base32 解码后得到可读文本：${preview(text!)}` : '字符集与长度符合 Base32（RFC 4648）',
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
  // 纯 26 字母的大写/小写串只是普通单词或随机串；真正 Base58 一定有数字，
  // 且字母与数字互相穿插。这条规则同时覆盖 Base58 / 比特币地址 / Solana。
  // 但「把普通英文明文按 Base58 编码」完全可能一个数字都没有
  // （`profile database` → `EtMcHGcEKBPWFtxosGZEBV`），所以数字只做加分项，
  // 最终由「能不能解出可读文本」决定是否给候选。
  const bytes = decodeBase58(s);
  if (!bytes) return [];
  const text = utf8Printable(bytes);
  // Base58 字母表与普通大小写混合串几乎一致（这也是 JS 里最常见的随机
  // token / 变量名形态）。只有在解码出**可读文本**，或长度 ≥ 32 且解码结果
  // 20+ 字节时，才把它当候选；否则普通 token 会成为「Base58」。
  // 解码出的「文本」也要够长：34 位随机串解出 2-3 个字符的碎片是巧合。
  // 随机串解出的「文本」通常是 4-6 个字母的碎片；编码后的真正明文会包含
  // 空格 / 标点 / 中文等可读结构，或长度明显大于 8。
  const meaningfulText =
    text !== null &&
    (text.length >= 8 || /[\s一-鿿.,:;!?'"()<>{}]/.test(text));
  // Base58 字母表与 JS 里的随机 token 几乎完全重合（不含 0OIl 只排除了
  // 少数 token）。没有可读文本证据时，「长度像公钥」根本不足以给出候选：
  // 32-48 位随机 token 很容易解码成 30 字节随机数据，与 Solana 公钥无法区分。
  // 这类串交给 plain-text 兜底，宁可漏报也不要把随机 token 当编码。
  if (!meaningfulText || (text !== null && !looksLikeRealText(text))) return [];
  const evidence = ['不含 0 / O / I / l，字符集符合 Base58'];
  let score = meaningfulText ? 0.36 : 0.12;
  if (s.length >= 30) score += 0.1;
  if (/[0-9]/.test(s)) score += 0.04;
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
  // Ethereum 等 0x 前缀地址是确定性凭证，不是 hex 编码的明文
  if (/^0x[0-9a-fA-F]{40}$/i.test(ctx.s)) return [];
  // 纯 0/1 串按二进制处理，避免同一个串同时命中 hex 与 binary
  if (/^[01]+$/.test(raw)) return [];
  // 纯数字串默认不是 hex 字节编码（hex 通常需要 a-f 之一）；但若整串按字节
  // 解码后是可读文本（`75736572207072696365` → `user price`），它就是
  // 真实的 hex 编码。先置标记，解码后再决定。
  const pureDigits = /^[0-9]+$/.test(raw);
  const isEven = raw.length % 2 === 0;
  if (!isEven) {
    // 只有很短时才可能是地址之类，否则奇数 hex 几乎没有意义
    if (raw.length > 12) return [];
  }
  const st = ctx.base64;
  const evidence = [`全部为 16 进制字符，长度 ${raw.length}`];
  // 短 hex（<= 12 位）没有足够长度证明它是「编码后的字节」：git 短哈希、
  // 颜色值、ID 片段都长这样。这类串只给弱候选；若整串能按字节解出文本
  // （`48656C6C6F` = "Hello"），才是编码的强证据。
  const shortHex = raw.length <= 12;
  let score = shortHex ? 0.12 : 0.5;
  if (isEven && !shortHex) score += 0.1;
  let decodedText: string | null = null;

  // 严格 UTF-8 解码
  const bytes = new Uint8Array(raw.length / 2 || 1);
  if (isEven && raw.length >= 4) {
    for (let i = 0; i < bytes.length; i++) bytes[i] = parseInt(raw.slice(i * 2, i * 2 + 2), 16);
    const text = utf8Printable(bytes);
    // 短 hex 只有解出的文本 ≥ 5 个字符才算证据；10 位随机 hex 常碰巧解出
    // 3-4 个字母（`6fef6ae4` → `o…k…`），但 `48656C6C6F` → `Hello` 是真实编码。
    // 进一步的「文本质量」判定：随机 hex 解出的碎片常是 `7T[$` 这种字母少、
    // 符号多的混合串；真实明文有连续字母 / 空格 / 中文（`user price`）。
    const minLen = shortHex ? 5 : 2;
    if (text !== null && text.length >= minLen && looksLikeRealText(text)) {
      decodedText = text;
      evidence.push(`UTF-8 解码为：${preview(text)}`);
      score = Math.max(score, 0.5 + 0.15);
    }
  }
  // 纯数字且解不出文本：不是 hex 编码（只是数字 ID / 时间戳等）
  if (pureDigits && !decodedText) return [];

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
  // 单个 `%20` 之类的百分号转义也可能是 URL 编码；只要整串里出现了 %XX
  // 且解码后内容确实发生变化，就应当作为候选（弱一点的分数即可）。
  if (!matches || matches.length < 1) return [];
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
    // 2 位数一组的「ASCII」很容易把普通数字 ID（如 364751 → "6G"）当成编码；
    // 更常见的是像 `79887244` → `OXH,` 这种「全大写+符号」的随机碎片。
    // 真实明文应当带空格 / 有大小写变化 / 有 ≥3 个连续小写字母。
    const meaningful =
      cand.text.length >= 4 && /[A-Za-z]/.test(cand.text) && looksLikeAsciiText(cand.text);
    if (printableRatio > 0.85 && meaningful) {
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

/**
 * ASCII 码解码结果的质量判定：普通数字串按 2 位贪心解码，
 * 几乎总能得到「全大写字母 + 符号」（`79887244` → `OXH,`、`32815187` → ` Q3W`）。
 * 真正的明文编码（`Hi there` → `072105032116104101114101`）会带空格，
 * 或至少含连续小写字母 / 大小写混合，且通常更长。
 */
function looksLikeAsciiText(text: string): boolean {
  // 4 个连续字母是最可靠的签名：`admin` / `price` / `HELLO` 都能命中；
  // 随机数字串贪心解码出的 ` Q3W` / `OXH,` 里字母被数字/符号隔开。
  if (/[A-Za-z]{4,}/.test(text)) return true;
  if (/[a-z]{2,}/.test(text)) return true;
  if (/[一-鿿]/.test(text)) return true;
  // 含空格的多个词（`Hi there`）
  if (/\s/.test(text) && (text.match(/[A-Za-z]/g) ?? []).length >= 4) return true;
  return false;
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
