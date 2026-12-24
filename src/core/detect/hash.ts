/**
 * 哈希类检测器。
 *
 * 只给 hex 摘要时，算法无法唯一确定，只能按长度猜：
 * 32 位 → MD5/MD4（16 字节），40 位 → SHA-1（20 字节），
 * 64 位 → SHA-256（32 字节），48 位 → SHA-384，128 位 → SHA-512。
 * 如果提供了明文，则直接计算校验，能给出精确结论。
 */

import type { CandidateDraft, DetectionContext } from '../types.ts';
import { decodeBase64 } from '../bytes.ts';
import { HASH_ALGOS, hashBytes, matchHash } from '../hashes.ts';
import type { HashAlgo } from '../types.ts';
import { clamp } from '../util.ts';

interface Probe {
  hexLen: number;
  algorithms: HashAlgo[];
  score: number;
  note: string;
}

const BY_LENGTH: Probe[] = [
  {
    hexLen: 32,
    algorithms: ['md5', 'md4', 'ntlm'],
    score: 0.9,
    note: '32 个 hex 字符 = 16 字节摘要，最常见的对应 MD5；也可能是 Windows NTLM 密码哈希',
  },
  { hexLen: 40, algorithms: ['sha1', 'ripemd160'], score: 0.86, note: '40 个 hex 字符 = 20 字节，对应 SHA-1 或 RIPEMD-160' },
  { hexLen: 96, algorithms: ['sha384'], score: 0.85, note: '96 个 hex 字符 = 48 字节，对应 SHA-384' },
  { hexLen: 56, algorithms: ['sha224'], score: 0.55, note: '56 个 hex 字符 = 28 字节，对应 SHA-224' },
  {
    hexLen: 64,
    algorithms: ['sha256', 'sha3-256', 'keccak256', 'sm3', 'sha512-256', 'blake2s256'],
    score: 0.86,
    note: '64 个 hex 字符 = 32 字节，对应 SHA-256 / SHA-3-256 / Keccak-256 / SM3 / SHA-512/256',
  },
  { hexLen: 128, algorithms: ['sha512', 'sha3-512'], score: 0.8, note: '128 个 hex 字符 = 64 字节，对应 SHA-512 或 SHA-3-512' },
];

/** 同长度算法的现实使用频率（仅用于无明文时的排序权重） */
const POPULARITY: Record<string, number> = {
  md5: 1,
  sha256: 1,
  sha1: 1,
  sha512: 1,
  sha384: 1,
  sha224: 0.6,
  md4: 0.25,
  ntlm: 0.8,
  ripemd160: 0.35,
  'sha3-256': 0.55,
  keccak256: 0.6,
  'sha3-512': 0.4,
  sm3: 0.4,
  'sha512-256': 0.2,
  blake2s256: 0.55,
};

/**
 * 同长度算法的展示细节。
 * 未列出的算法走默认展示（SHAn / MDn 由 displayAlgo 处理）。
 */
const ALGO_DETAIL: Record<string, { note: string; tag?: string }> = {
  md4: { note: '常与 MD5 同长，实际使用场景较少，常见于旧版 NTLM 家族' },
  ntlm: { note: 'Windows 密码哈希（MD4 of UTF-16LE password），常见于 SAM / NTDS.dit 导出' },
  ripemd160: { note: '常见于比特币地址中间值与 OpenSSL 输出' },
  'sha3-256': { note: 'NIST SHA-3（Keccak 带 SHA-3 填充），常用于新标准与区块链生态' },
  keccak256: { note: '以太坊使用的 Keccak-256（与 SHA-3-256 填充不同）' },
  'sha3-512': { note: 'NIST SHA-3 的 512 位版本' },
  sm3: { note: '中国国密 SM3 摘要，常见于国密改造后的接口与证书' },
  'sha512-256': { note: 'SHA-512 的 256 位截断版本（FIPS 180-4 定义）' },
  blake2s256: { note: 'BLAKE2s-256，常见于现代工具链与 WireGuard / libsodium 生态' },
  sha224: { note: 'SHA-224 是 SHA-256 的截断版本' },
  sha384: { note: 'SHA-384 是 SHA-512 的截断版本' },
};

/** 由「hex 长度」与「内容像不像随机摘要」给出候选 */
export function detectHexHash(ctx: DetectionContext, plaintext?: string): CandidateDraft[] {  const raw = ctx.s.replace(/^0x/i, '');
  if (!/^[0-9a-fA-F]+$/.test(raw)) return [];
  // 0x + 40 位 hex 是 Ethereum 地址（确定性凭证），不是 SHA-1 摘要
  if (/^0x[0-9a-fA-F]{40}$/i.test(ctx.s)) return [];
  // 纯 0/1 串（二进制数据）虽然也落在 hex 字母表里，但不应被当作摘要
  if (/^[01]+$/.test(raw)) return [];
  const len = raw.length;
  const digits = (raw.match(/[0-9]/g) ?? []).length;
  const alpha = len - digits;
  const lower = raw === raw.toLowerCase();

  const out: CandidateDraft[] = [];

  // 有明文时做精确校验（这是最可靠的路径）
  if (plaintext) {
    for (const algo of HASH_ALGOS) {
      if (hashBytes(algo) * 2 !== len) continue;
      if (matchHash(algo, raw, plaintext)) {
        out.push({
          id: `hash-${algo}`,
          name: `${displayAlgo(algo)} 哈希（已校验）`,
          category: 'hash',
          score: 0.98,
          note: `用你提供的明文计算 ${algo.toUpperCase()}，结果与输入完全一致`,
          evidence: [`${algo}("${plaintext.slice(0, 20)}…") = ${raw.toLowerCase()}`],
          algorithm: algo,
          verified: true,
        });
      }
    }
  }

  // 按长度猜。
  // 但「整串 hex 按字节解码后是合法文本」是「hex 编码的明文」的强证据：
  // 真摘要的字节是随机的，不可能整体构成可打印 UTF-8。此时长度恰好撞上
  // 某个摘要长度（如 56=SHA-224）也只是巧合，不该当哈希。
  const hexDecodedText = len % 2 === 0 ? hexToReadableText(raw) : null;
  const hit = hexDecodedText ? undefined : BY_LENGTH.find((p) => p.hexLen === len);
  if (hit) {
    const names = hit.algorithms.map((a) => a.toUpperCase());
    let score = hit.score;
    const evidence: string[] = [`长度 ${len}，与 ${names.join(' / ')} 的输出长度一致`];
    // 随机摘要的统计特征：十六进制字符分布均匀、大小写一致
    if (lower) evidence.push('全部小写，常见于标准输出格式');
    if (digits > 0 && alpha > 0) score += 0.04;
    // 16 进制字符分布的均匀度：真摘要里 0-9 与 a-f 大致各半
    const hexUse = new Set(raw.toLowerCase().split('')).size;
    if (hexUse >= 12) score += 0.06;
    if (hexUse >= 15) evidence.push(`覆盖了 16 个 hex 字符中的 ${hexUse} 个，分布接近随机摘要`);
    else if (alpha > 0) evidence.push('字母多样性不足，可能不是摘要');
    // 纯数字串只是「长度恰好等于摘要长度」，不是摘要
    if (alpha === 0) return [];

    // 同长度算法拆成多个候选；提供明文时只保留真正命中的那个。
    //
    // 没有明文时的排序依据是「现实中出现频率」，不是平均分配：
    // 32 位以 MD5 为主（NTLM 次之，MD4 几乎绝迹）；
    // 64 位以 SHA-256 为主（SHA-3 / SM3 / Keccak 各有专门场景）。
    // 这是经验排序，所以把「无法仅凭长度区分」明确写进 note，而不是假装确定。
    const sameLen = hit.algorithms.length > 1;
    const verifiedAny = out.some((c) => c.verified);
    const popularity = POPULARITY[hit.algorithms[0]] ?? 1;

    for (let i = 0; i < hit.algorithms.length; i++) {
      const a = hit.algorithms[i];
      if (verifiedAny) continue;
      const rank = POPULARITY[a] ?? 0.35;
      // 同长度时：最常见的算法拿满分，其余按相对频率衰减。
      // 不再统一乘 0.52——那会让「SHA-512 摘要」整体低于 hex 编码的猜测，
      // 而真实世界里 128 位 hex 是 SHA-512 摘要远比 hex 编码常见。
      const weight = i === 0 ? 1 : Math.max(0.3, rank / popularity);
      const detail = ALGO_DETAIL[a];
      const noteLine = i === 0
        ? (sameLen ? `${len} 位 hex 符合 ${hit.algorithms.map((x) => displayAlgo(x)).join(' / ')}，按常见程度首选 ${displayAlgo(a)}` : hit.note)
        : detail?.note
          ? `${detail.note}；${len} 位 hex 无法仅凭长度区分`
          : `${len} 位 hex 无法仅凭长度区分，属于备选`;
      out.push({
        id: `hash-${a}`,
        name: `${displayAlgo(a)}${sameLen ? '（长度匹配）' : ''}`,
        category: 'hash',
        score: score * (i === 0 ? 1 : 0.55) * weight,
        note: noteLine,
        evidence,
        algorithm: a,
      });
    }
    // 提供明文时：算出所有同长算法，把真正匹配的直接升级为「已校验」
    if (plaintext) {
      for (const a of hit.algorithms) {
        const computed = matchHash(a, raw, plaintext);
        if (!computed) continue;
        const existing = out.find((c) => c.algorithm === a);
        const upgraded: CandidateDraft = {
          id: `hash-${a}`,
          name: `${displayAlgo(a)} 哈希（已校验）`,
          category: 'hash',
          score: 0.99,
          note: `用你提供的明文计算 ${displayAlgo(a)}，结果与输入完全一致`,
          evidence: [`${displayAlgo(a)}("${plaintext.slice(0, 20)}…") = ${raw.toLowerCase()}`],
          algorithm: a,
          verified: true,
        };
        if (existing) Object.assign(existing, upgraded, { evidence: [...evidence, ...upgraded.evidence!] });
        else out.push(upgraded);
      }
    }
  }

  // 短 hex：CRC 或截断
  // 8 位 hex 是 CRC32 / 截断哈希的形态，但 git 短哈希、颜色值也长这样。
  // 单凭长度不足以成为结论：给一个弱候选，让它不会成为「唯一候选被归一化 100%」。
  if (len === 8) {
    out.push({
      id: 'hash-crc32',
      name: 'CRC32 / 截断哈希（8 位 hex）',
      category: 'hash',
      score: 0.28,
      note: '8 位 hex 常见于 CRC32 校验值、git 短哈希或截断过的哈希',
      evidence: ['长度 8 = 4 字节'],
      algorithm: 'crc32',
    });
  }

  // Base64 形式的哈希摘要（如 SHA-256 后 base64）
  return out;
}

/** Base64 包裹的摘要：解码后是 16/20/32/48/64 字节的随机数据 */
export function detectBase64Digest(ctx: DetectionContext, bytes: Uint8Array | null): CandidateDraft[] {
  if (!bytes) return [];
  // 纯 hex 的输入（如 hex 编码的明文）本身就是 hex 字节串，
  // 再叠一个「base64 封装摘要」属过度解读，直接跳过
  const s = ctx.s.replace(/^0x/i, '');
  if (/^[0-9a-fA-F]+$/.test(s) && s.length % 2 === 0) return [];
  const n = bytes.length;
  // 摘要封装至少要 16 字节，短于此的证据过弱
  if (n < 16) return [];
  const byLen: Record<number, string[]> = {
    16: ['MD5', 'MD4'],
    20: ['SHA-1'],
    32: ['SHA-256'],
    48: ['SHA-384'],
    64: ['SHA-512'],
  };
  const algs = byLen[n];
  if (!algs) return [];
  // 解码结果是可读文本（API 里的 base64 JSON / 中文）时，
  // 它是「编码后的明文」而不是「摘要封装」；摘要字节不可能是可读文本。
  if (decodesToReadableText(ctx.s)) return [];
  // 「Base64 封装摘要」的证据必须更充分：摘要的 Base64 通常带 `=` 填充，
  // 或至少含 `+` / `/`（64 个符号只有字母数字 62 个里的 62/64，纯字母数字的
  // 随机 Token 与摘要看起来完全一样）。没有这些签名就不下这个结论。
  if (!/[+/=]/.test(ctx.s)) return [];
  // 只是「解码后长度等于摘要长度」证据太弱：AES 密文、随机数据也常是这个长度。
  // 要求字节分布足够随机（接近均匀，无明显结构/重复），才怀疑是摘要封装。
  const distinct = new Set(bytes).size;
  // 16 字节时最多只有 16 个不同字节；要求至少 3/4 的字节空间被用到
  if (distinct < Math.min(12, Math.floor(n * 0.4))) return [];
  // 短样本（16-20 字节）熵天然偏低，只看是否接近理论最大值的 2/3
  const byteEntropy = shannonBytes(bytes);
  const entropyFloor = Math.log2(n) * 0.65;
  if (byteEntropy < entropyFloor) return [];
  const names = algs.join(' / ');
  return [
    {
      id: 'base64-digest',
      name: `Base64 封装的 ${names} 摘要`,
      category: 'hash',
      score: clamp(0.72 + (n >= 16 ? 0.06 : 0)),
      note: `Base64 解码后正好是 ${n} 字节 ${names} 摘要，常见于 API 签名`,
      evidence: [`解码长度 ${n} 字节与服务端摘要输出一致`],
      algorithm: algs[0].toLowerCase().replace('-', '') as never,
    },
  ];
}

/** 整串 hex 按字节解码是否是「可读文本」（可打印比例 ≥ 0.9 且含字母/中文） */
function hexToReadableText(hex: string): string | null {
  const bytes = new Uint8Array(hex.length / 2);
  for (let i = 0; i < bytes.length; i++) bytes[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  // 必须是严格合法 UTF-8：随机摘要几乎不可能通过这一关
  let text: string;
  try {
    text = new TextDecoder('utf-8', { fatal: true }).decode(bytes);
  } catch {
    return null;
  }
  // 且要像文本：含空格 / 两个连续字母 / 两个连续汉字
  if (!/[\s]/.test(text) && !/[A-Za-z]{2,}/.test(text) && !/[一-鿿]{2,}/.test(text)) return null;
  let printable = 0;
  for (const ch of text) {
    const cp = ch.codePointAt(0)!;
    if (cp === 9 || cp === 10 || cp === 13 || (cp >= 0x20 && cp !== 0x7f)) printable++;
  }
  return printable / text.length >= 0.95 ? text : null;
}

/** Base64 解码后是否是「可读文本」（可打印比例 ≥ 0.9 且含字母/中文） */
function decodesToReadableText(b64: string): boolean {
  const dec = decodeBase64(b64);
  if (!dec.bytes) return false;
  let printable = 0;
  let letters = 0;
  for (const b of dec.bytes) {
    if (b === 9 || b === 10 || b === 13 || (b >= 0x20 && b < 0x7f) || b >= 0x80) printable++;
    if ((b >= 0x30 && b <= 0x39) || (b >= 0x41 && b <= 0x5a) || (b >= 0x61 && b <= 0x7a) || b >= 0x80) letters++;
  }
  const n = dec.bytes.length;
  return n > 0 && printable / n >= 0.9 && letters / n >= 0.5;
}

/** SHA1 -> SHA-1 / SHA224 -> SHA-224 / MD5 保持原样 */
function displayAlgo(algo: string): string {
  const m = /^(sha)(\d+)$/.exec(algo);
  return m ? `${m[1].toUpperCase()}-${m[2]}` : algo.toUpperCase();
}

/** 字节级香农熵（0-8） */
function shannonBytes(bytes: Uint8Array): number {
  const counts = new Map<number, number>();
  for (const b of bytes) counts.set(b, (counts.get(b) ?? 0) + 1);
  let h = 0;
  for (const c of counts.values()) {
    const p = c / bytes.length;
    h -= p * Math.log2(p);
  }
  return h;
}
