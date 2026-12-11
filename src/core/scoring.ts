import type { Candidate, CandidateDraft } from './types.ts';
import { clamp, entropy, round4 } from './util.ts';

/**
 * 候选评分与概率归一化。
 *
 * 每个检测器给出 0..1 的原始分数和可解释依据；这里统一把原始分数
 * 换算成「相对概率」：所有候选的分数归一化后再做一次轻微锐化，
 * 让确定性格式（JWT、Base64）显著领先，而模糊格式（Base58 vs Base64url）
 * 保留合理的第二梯队。
 */

export type RawScore = number | null;



/**
 * 归一化公式：
 *   1. 分数 <= 0 或 null 直接丢弃；
 *   2. w = score^1.4（轻微锐化）；
 *   3. 概率 = w / sum(w)，再截断到 4 位小数。
 *
 * 之所以不用 softmax 的温度参数，是因为我们想让分数本身保持
 * 「可解释的置信度」含义，而不是引入一个难以调参的指数。
 */
export function normalize(drafts: CandidateDraft[], minScore = 0.02): Candidate[] {
  const kept = drafts.filter((d) => d.score !== null && d.score >= minScore && Number.isFinite(d.score));
  if (!kept.length) return [];

  // 同 id 只保留最高分
  const best = new Map<string, CandidateDraft>();
  for (const d of kept) {
    const cur = best.get(d.id);
    if (!cur || (d.score as number) > (cur.score as number)) best.set(d.id, d);
  }

  const items = [...best.values()].map((d) => ({
    d,
    score: clamp(d.score as number),
    // 精确验证的候选（如 hash 明文命中）用权重直接压倒其他猜测
    w: d.verified ? 60 : Math.pow(clamp(d.score as number), 1.4),
  }));

  const total = items.reduce((a, b) => a + b.w, 0);
  return items
    .sort((a, b) => b.score - a.score || a.d.id.localeCompare(b.d.id))
    .map(({ d, score, w }) => ({
      id: d.id,
      name: d.name,
      category: d.category,
      probability: round4(total ? w / total : 0),
      note: d.note,
      evidence: d.evidence.length ? d.evidence : undefined,
      rawScore: round4(score),
      algorithm: d.algorithm,
      verified: d.verified || undefined,
    }));
}

/** 合并同一分组的概率（把 category 的候选概率加总） */
export function groupProbabilities(cands: Candidate[]): Record<string, number> {
  const out: Record<string, number> = {};
  for (const c of cands) {
    out[c.category] = round4((out[c.category] ?? 0) + c.probability);
  }
  // 四舍五入后总和可能不是 1，归一到 1
  const sum = Object.values(out).reduce((a, b) => a + b, 0);
  if (sum > 0 && Math.abs(sum - 1) > 1e-9) {
    for (const k of Object.keys(out)) out[k] = round4(out[k] / sum);
  }
  return out;
}

/** 文本可读性打分，用于「解码后看起来像不像明文」的通用判定 */
export function textLikelihood(s: string): number {
  if (!s) return 0;
  let score = 0;
  const len = s.length;
  // 字母数字空格占比
  let alnum = 0;
  let cjk = 0;
  let printable = 0;
  for (const ch of s) {
    const cp = ch.codePointAt(0)!;
    if ((cp >= 0x30 && cp <= 0x39) || (cp >= 0x41 && cp <= 0x5a) || (cp >= 0x61 && cp <= 0x7a)) alnum++;
    else if (cp >= 0x4e00 && cp <= 0x9fff) cjk++;
    if (cp >= 0x20 && cp !== 0x7f) printable++;
  }
  score += 0.25 * (alnum / len + cjk / len);
  score += 0.2 * (printable / len);
  // 常见文本结构加分
  if (/^[\x20-\x7e\r\n\t一-鿿]+$/.test(s)) score += 0.15;
  if (/\s/.test(s)) score += 0.1;
  if (/[a-zA-Z]{3,}/.test(s)) score += 0.1;
  if (/[一-鿿]{2,}/.test(s)) score += 0.1;
  // 低熵（自然语言）是文本的典型特征
  const h = entropy(s);
  if (h < 5.5) score += 0.1;
  return clamp(score);
}
