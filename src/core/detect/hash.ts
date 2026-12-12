/**
 * 哈希类检测器。
 *
 * 只给 hex 摘要时，算法无法唯一确定，只能按长度猜：
 * 32 位 → MD5/MD4（16 字节），40 位 → SHA-1（20 字节），
 * 64 位 → SHA-256（32 字节），48 位 → SHA-384，128 位 → SHA-512。
 * 如果提供了明文，则直接计算校验，能给出精确结论。
 */

import type { CandidateDraft, DetectionContext } from '../types.ts';
import { HASH_ALGOS, hashBytes, matchHash } from '../hashes.ts';
import { clamp } from '../util.ts';

interface Probe {
  hexLen: number;
  algorithms: string[];
  score: number;
  note: string;
}

const BY_LENGTH: Probe[] = [
  { hexLen: 32, algorithms: ['md5', 'md4'], score: 0.9, note: '32 个 hex 字符 = 16 字节摘要，最常见的对应 MD5' },
  { hexLen: 40, algorithms: ['sha1'], score: 0.86, note: '40 个 hex 字符 = 20 字节，对应 SHA-1' },
  { hexLen: 96, algorithms: ['sha384'], score: 0.85, note: '96 个 hex 字符 = 48 字节，对应 SHA-384' },
  { hexLen: 56, algorithms: ['sha224'], score: 0.55, note: '56 个 hex 字符 = 28 字节，对应 SHA-224' },
  { hexLen: 64, algorithms: ['sha256'], score: 0.86, note: '64 个 hex 字符 = 32 字节，对应 SHA-256' },
  { hexLen: 128, algorithms: ['sha512'], score: 0.8, note: '128 个 hex 字符 = 64 字节，对应 SHA-512' },
];

/** 由「hex 长度」与「内容像不像随机摘要」给出候选 */
export function detectHexHash(ctx: DetectionContext, plaintext?: string): CandidateDraft[] {
  const raw = ctx.s.replace(/^0x/i, '');
  if (!/^[0-9a-fA-F]+$/.test(raw)) return [];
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

  // 按长度猜
  const hit = BY_LENGTH.find((p) => p.hexLen === len);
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

    // MD5 / MD4 同长，拆成两个候选；能精确校验时只保留命中的那个
    const sameLen = hit.algorithms.length > 1;
    const verifiedAny = out.some((c) => c.verified);
    for (const a of hit.algorithms) {
      if (verifiedAny) continue;
      // MD4 实际使用场景极少，与 MD5 同长时降低权重，让 MD5 自然领先
      const md4Hedge = a === 'md4' ? 0.6 : 1;
      out.push({
        id: `hash-${a}`,
        name: `${displayAlgo(a)}${sameLen ? '（长度匹配）' : ''}`,
        category: 'hash',
        score: (sameLen ? score * 0.52 : score) * md4Hedge,
        note: sameLen
          ? `${len} 位 hex 同时符合 MD4 与 MD5 的输出长度，默认猜测是 MD5（无法仅凭长度区分）`
          : hit.note,
        evidence,
        algorithm: a,
      });
    }
    // 如果提供明文但没命中，就提示可能不是「直接哈希」
    if (plaintext && !out.some((c) => (c.score as number) >= 0.9)) {
      evidence.push('用提供的明文计算未能匹配，可能是加盐 / 迭代 / 截断后的结果');
    }
  }

  // 短 hex：CRC 或截断
  if (len === 8) {
    out.push({
      id: 'hash-crc32',
      name: 'CRC32',
      category: 'hash',
      score: 0.62,
      note: '8 位 hex 常见于 CRC32 校验值，或截断过的哈希',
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
