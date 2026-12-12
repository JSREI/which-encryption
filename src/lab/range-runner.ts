/**
 * 靶场运行器：把 buildRange() 的样本喂给 analyze()，统计识别质量。
 *
 * 指标：
 *   - top1：最可能结论就是真值的比例（核心指标）
 *   - top3：真值出现在前三的比例
 *   - mrr：真值的倒数排名平均（越大越好，1 表示永远排第一）
 *   - fp：负面样本被识别成编码/哈希/加密（不含 plain-text / data）的比例
 */

import { analyze } from '../core/analyze.ts';
import { buildRange, type RangeSample } from './range.ts';
import type { AnalysisResult } from '../core/types.ts';

export interface SampleOutcome {
  label: string;
  transform: string;
  expectId: string;
  expectedIds: string[];
  /** 任一可接受 id 的排名（1 起；未出现为 0） */
  rank: number;
  /** 严格预期 id 的排名 */
  expectRank: number;
  top: { id: string; name: string; probability: number } | null;
  passedTop1: boolean;
  passedTop3: boolean;
  /** 对编码/加密类：解码链是否成功产出明文（仅在有明文时统计） */
  decodeOk?: boolean;
}

export interface RangeReport {
  total: number;
  top1: number;
  top3: number;
  mrr: number;
  /** 按类别 */
  byCategory: Record<string, { total: number; top1: number }>;
  /** 失败样本，便于改进 */
  failures: SampleOutcome[];
  outcomes: SampleOutcome[];
  negatives: {
    total: number;
    /** 被错误识别成 encoding/hash/crypto 的数量 */
    falsePositive: number;
    falsePositiveSamples: { label: string; top: string | null }[];
  };
}

function runPositive(sample: RangeSample): SampleOutcome {
  const result: AnalysisResult = analyze(sample.text, { plaintext: sample.plaintext });
  const expectedIds = [sample.expectId, ...(sample.altIds ?? [])];
  const idx = result.candidates.findIndex((c) => expectedIds.includes(c.id));
  const rank = idx === -1 ? 0 : idx + 1;
  const expectIdx = result.candidates.findIndex((c) => c.id === sample.expectId);
  const expectRank = expectIdx === -1 ? 0 : expectIdx + 1;
  const top = result.candidates[0]
    ? {
        id: result.candidates[0].id,
        name: result.candidates[0].name,
        probability: result.candidates[0].probability,
      }
    : null;

  // 解码链是否还原出明文前缀
  let decodeOk: boolean | undefined;
  if (sample.plaintext !== undefined) {
    const joined = result.decodeChain.map((s) => s.value).join('\n');
    decodeOk = sample.plaintext.length > 0 && joined.includes(sample.plaintext.slice(0, Math.min(12, sample.plaintext.length)));
  }

  return {
    label: sample.label,
    transform: sample.transform,
    expectId: sample.expectId,
    expectedIds,
    rank,
    top,
    passedTop1: expectRank === 1,
    expectRank,
    passedTop3: rank >= 1 && rank <= 3,
    decodeOk,
  };
}

export function runRange(): RangeReport {
  const range = buildRange();
  const outcomes = range.positives.map(runPositive);

  const total = outcomes.length;
  const top1 = outcomes.filter((o) => o.passedTop1).length;
  const top3 = outcomes.filter((o) => o.passedTop3).length;
  const mrr = outcomes.reduce((a, o) => a + (o.rank > 0 ? 1 / o.rank : 0), 0) / Math.max(1, total);

  const byCategory: RangeReport['byCategory'] = {};
  for (const [i, sample] of range.positives.entries()) {
    const cat = sample.category;
    byCategory[cat] ??= { total: 0, top1: 0 };
    byCategory[cat].total++;
    if (outcomes[i].passedTop1) byCategory[cat].top1++;
  }

  const falsePositiveSamples: { label: string; top: string | null }[] = [];
  for (const neg of range.negatives) {
    const r = analyze(neg.text);
    const top = r.candidates[0] ?? null;
    const bad = top !== null && top.id !== 'plain-text' && top.category !== 'data' && top.id !== 'numeric-id';
    if (bad) falsePositiveSamples.push({ label: neg.label, top: `${top.id} ${(top.probability * 100).toFixed(0)}%` });
  }

  return {
    total,
    top1,
    top3,
    mrr,
    byCategory,
    failures: outcomes.filter((o) => !o.passedTop1),
    outcomes,
    negatives: {
      total: range.negatives.length,
      falsePositive: falsePositiveSamples.length,
      falsePositiveSamples,
    },
  };
}
