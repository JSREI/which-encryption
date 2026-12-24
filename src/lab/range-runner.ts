/**
 * 靶场运行器：把样本喂给 analyze()，统计识别质量。
 *
 * 指标：
 *   - top1：最可能结论就是真值的比例（核心指标）
 *   - top3：真值出现在前三的比例
 *   - mrr：真值的倒数排名平均（越大越好，1 表示永远排第一）
 *   - fp：负面样本被识别成编码/哈希/加密/凭证（不含 plain-text / data）的比例
 *   - 校准：在错误时给到的最高概率平均有多高（越低越好）；正确时的平均概率
 *
 * 样本有三类来源，分别统计：
 *   - curated：range.ts + external.ts 里手写 / 冻结的小规模精选样本（回归用）
 *   - generated：generator.ts 按种子生成的大规模语料（默认 11.5 万正样本 + 4 万负样本）
 *   - stress：真实世界会遇到、但未必覆盖的形态（只统计覆盖率，不设门槛）
 */

import { analyze } from '../core/analyze.ts';
import { buildRange, stressVectors, type RangeSample } from './range.ts';
import { externalSamples } from './external.ts';
import { generateCorpus, type CorpusOptions } from './generator.ts';
import type { AnalysisResult, Candidate } from '../core/types.ts';

export type FailReason =
  | 'top-wrong' // 真值在候选里，但不是第一
  | 'missed' // 真值完全不在候选里
  | 'no-candidates' // 引擎没有给出任何候选
  | 'ok';

export interface SampleOutcome {
  label: string;
  transform: string;
  source: string;
  origin: 'self' | 'external' | 'generated';
  category: RangeSample['category'];
  expectId: string;
  expectedIds: string[];
  /** 任一可接受 id 的排名（1 起；未出现为 0） */
  rank: number;
  /** 严格预期 id 的排名 */
  expectRank: number;
  top: { id: string; name: string; probability: number } | null;
  passedTop1: boolean;
  passedTop3: boolean;
  failReason: FailReason;
  notes: string[];
  /** 对编码/加密类：解码链是否成功产出明文（仅在有明文时统计） */
  decodeOk?: boolean;
}

export interface RangeReport {
  total: number;
  top1: number;
  top3: number;
  mrr: number;
  /** 按类别 */
  byCategory: Record<string, { total: number; top1: number; top3: number; mrr: number }>;
  /** 按来源：curated 是手写/冻结精选，generated 是大规模生成，external 是第三方冻结串 */
  byOrigin: Record<'curated' | 'generated' | 'external', { total: number; top1: number; top3: number; mrr: number }>;
  /** 按生成器的转换族（仅 generated），快速定位「哪一类全挂」 */
  byFamily: Record<string, { total: number; top1: number }>;
  /** 失败样本，便于改进 */
  failures: SampleOutcome[];
  outcomes: SampleOutcome[];
  negatives: {
    total: number;
    /** 被错误识别成 encoding/hash/crypto/credential 的数量 */
    falsePositive: number;
    falsePositiveSamples: { label: string; top: string | null }[];
    /** 分类型误报率（生成器的负样本家族） */
    byFamily: Record<string, { total: number; falsePositive: number }>;
  };
  /** 校准：错误样本的平均置信度（越低越诚实） */
  calibration: { wrongAvgProb: number; rightAvgProb: number };
  /** 门槛是否全部满足（与 range-cli.ts 的 --strict 一致） */
  passed: boolean;
  /** 压力样本：真实世界会遇到、但未必已覆盖的形态；只看覆盖率趋势 */
  stress: StressOutcome[];
  meta: {
    seed: string;
    python: boolean;
    failureLabels: string[];
  };
}

export interface StressOutcome {
  label: string;
  usage: string;
  /** 当前引擎能否（在可接受 id 内）识别；没有 expectId 的样本记 null */
  supported: boolean | null;
  /** 当前 top（无论是否支持），便于人工核对 */
  top: string | null;
}

/** 门槛：与 README / range-cli 保持一致 */
export const THRESHOLDS = {
  top1: 0.95,
  mrr: 0.95,
  /** 误报按类别分别看，避免「编码类零误报掩盖凭证类全错」 */
  falsePositivePerCategory: 0.1,
  /** 错误样本的平均置信度不应高于 0.5（否则就是「错得很自信」） */
  maxWrongAvgProb: 0.5,
};

/** 默认的大规模语料规模（覆盖 10 万+；少量配置好的 `npm test` 用 curated） */
export const LARGE_CORPUS: CorpusOptions = {
  seed: 'which-encryption-2026',
  positiveSelf: 110000,
  positiveExternal: 5000,
  negatives: 40000,
  heavy: false,
};

function runPositive(sample: RangeSample, origin: SampleOutcome['origin']): SampleOutcome {
  const result: AnalysisResult = analyze(sample.text, { plaintext: sample.plaintext });
  const expectedIds = [sample.expectId, ...(sample.altIds ?? [])];
  const idx = result.candidates.findIndex((c) => expectedIds.includes(c.id));
  const rank = idx === -1 ? 0 : idx + 1;
  const top = result.candidates[0]
    ? {
        id: result.candidates[0].id,
        name: result.candidates[0].name,
        probability: result.candidates[0].probability,
      }
    : null;

  let decodeOk: boolean | undefined;
  if (sample.plaintext !== undefined) {
    const joined = result.decodeChain.map((s) => s.value).join('\n');
    decodeOk =
      sample.plaintext.length > 0 && joined.includes(sample.plaintext.slice(0, Math.min(12, sample.plaintext.length)));
  }

  const passedTop1 = top !== null && expectedIds.includes(top.id);
  let failReason: FailReason = 'ok';
  const notes: string[] = [];
  if (!result.candidates.length) failReason = 'no-candidates';
  else if (!passedTop1) {
    failReason = rank > 0 ? 'top-wrong' : 'missed';
    notes.push(
      rank > 0 ? `期望 ${sample.expectId} 排在第 ${rank} 位` : `候选里没有 ${sample.expectId}`,
    );
    if (top) notes.push(`冠军是 ${top.name}（${(top.probability * 100).toFixed(1)}%）`);
    if (sample.note) notes.push(sample.note);
  }

  return {
    label: sample.label,
    transform: sample.transform,
    source: sample.source ?? '生成',
    origin,
    category: sample.category,
    expectId: sample.expectId,
    expectedIds,
    rank,
    expectRank: rank,
    top,
    passedTop1,
    passedTop3: rank >= 1 && rank <= 3,
    failReason,
    notes,
    decodeOk,
  };
}

interface Bucket {
  total: number;
  top1: number;
  top3: number;
  mrr: number;
}

function emptyBucket(): Bucket {
  return { total: 0, top1: 0, top3: 0, mrr: 0 };
}

/** 累加统计并用 _rrs 暂存 RR 总和 */
function accumulate(bucket: Bucket & { _rrs?: number }, o: SampleOutcome) {
  bucket.total++;
  if (o.passedTop1) bucket.top1++;
  if (o.passedTop3) bucket.top3++;
  bucket._rrs = (bucket._rrs ?? 0) + (o.rank > 0 ? 1 / o.rank : 0);
}

function finalizeBucket(bucket: Bucket & { _rrs?: number }): Bucket {
  const rrs = bucket._rrs ?? 0;
  return { total: bucket.total, top1: bucket.top1, top3: bucket.top3, mrr: rrs / Math.max(1, bucket.total) };
}

/** 默认规模：精选集（快、用于 npm test 与日常查看） */
export function runCuratedRange(): RangeReport {
  const range = buildRange();
  const samples: RangeSample[] = [...range.positives, ...externalSamples()];
  return summarize({
    outcomes: samples.map((s) => runPositive(s, s.origin === 'external' ? 'external' : 'self')),
    negatives: range.negatives.map((n) => ({ family: n.label, text: n.text })),
    stress: runStress(),
  });
}

/** 大规模语料：默认 11.5 万正样本 + 4 万负样本，覆盖更多组合 */
export function runLargeRange(opts: CorpusOptions = LARGE_CORPUS): RangeReport {
  const corpus = generateCorpus(opts);
  const outcomes = corpus.positives.map((s) =>
    runPositive(s, s.origin === 'external' ? 'external' : 'generated'),
  );
  return summarize(
    { outcomes, negatives: corpus.negatives, stress: runStress() },
    { seed: corpus.meta.seed, python: corpus.meta.python, families: corpus.families },
  );
}

interface SummarizeInput {
  outcomes: SampleOutcome[];
  negatives: { family: string; text: string }[];
  stress: StressOutcome[];
}

function summarize(input: SummarizeInput, meta?: { seed: string; python: boolean; families?: string[] }): RangeReport {
  const outcomes = input.outcomes;
  const total = outcomes.length;
  const top1 = outcomes.filter((o) => o.passedTop1).length;
  const top3 = outcomes.filter((o) => o.passedTop3).length;
  const mrr = outcomes.reduce((a, o) => a + (o.rank > 0 ? 1 / o.rank : 0), 0) / Math.max(1, total);

  const byCategory: RangeReport['byCategory'] = {};
  const byOrigin: RangeReport['byOrigin'] = { curated: emptyBucket(), generated: emptyBucket(), external: emptyBucket() };
  const byFamily: RangeReport['byFamily'] = {};
  for (const o of outcomes) {
    const c = (byCategory[o.category] ??= emptyBucket());
    accumulate(c, o);

    const originKey: keyof RangeReport['byOrigin'] =
      o.origin === 'generated' ? 'generated' : o.origin === 'external' ? 'external' : 'curated';
    accumulate(byOrigin[originKey], o);

    const fam = byFamily[o.transform] ??= { total: 0, top1: 0 };
    fam.total++;
    if (o.passedTop1) fam.top1++;
  }
  for (const k of Object.keys(byCategory)) {
    byCategory[k] = finalizeBucket(byCategory[k] as Bucket & { _rrs?: number });
  }
  for (const k of ['curated', 'generated', 'external'] as const) {
    byOrigin[k] = finalizeBucket(byOrigin[k] as Bucket & { _rrs?: number });
  }

  const falsePositivesByCategory: Record<string, number> = {};
  const falsePositiveSamples: { label: string; top: string | null }[] = [];
  const negByFamily: Record<string, { total: number; falsePositive: number }> = {};
  for (const neg of input.negatives) {
    const r = analyze(neg.text);
    const top: Candidate | null = r.candidates[0] ?? null;
    const fam = (negByFamily[neg.family] ??= { total: 0, falsePositive: 0 });
    fam.total++;
    const bad = top !== null && top.id !== 'plain-text' && top.category !== 'data' && top.id !== 'numeric-id';
    if (bad) {
      fam.falsePositive++;
      falsePositivesByCategory[top.category] = (falsePositivesByCategory[top.category] ?? 0) + 1;
      if (falsePositiveSamples.length < 50) {
        falsePositiveSamples.push({ label: `${neg.family}: ${neg.text.slice(0, 48)}`, top: `${top.id} ${(top.probability * 100).toFixed(0)}%` });
      }
    }
  }
  const fpCategoryRates: Record<string, number> = {};
  for (const [cat, n] of Object.entries(falsePositivesByCategory)) {
    fpCategoryRates[cat] = n / Math.max(1, input.negatives.length);
  }

  // 校准：错误样本的「自信程度」
  const wrong = outcomes.filter((o) => !o.passedTop1 && o.top);
  const right = outcomes.filter((o) => o.passedTop1 && o.top);
  const avg = (arr: SampleOutcome[]) =>
    arr.length ? arr.reduce((a, o) => a + (o.top as { probability: number }).probability, 0) / arr.length : 0;

  const passed =
    total > 0 &&
    top1 / total >= THRESHOLDS.top1 &&
    mrr >= THRESHOLDS.mrr &&
    Object.values(fpCategoryRates).every((r) => r <= THRESHOLDS.falsePositivePerCategory) &&
    avg(wrong) <= THRESHOLDS.maxWrongAvgProb;

  return {
    total,
    top1,
    top3,
    mrr,
    byCategory,
    byOrigin,
    byFamily,
    failures: outcomes.filter((o) => !o.passedTop1),
    outcomes,
    negatives: {
      total: input.negatives.length,
      falsePositive: falsePositiveSamples.length,
      falsePositiveSamples,
      byFamily: negByFamily,
    },
    calibration: { wrongAvgProb: avg(wrong), rightAvgProb: avg(right) },
    passed,
    stress: input.stress,
    meta: {
      seed: meta?.seed ?? '',
      python: meta?.python ?? true,
      failureLabels: outcomes.filter((o) => !o.passedTop1).map((o) => `${o.label}(${o.failReason})`),
    },
  };
}

/**
 * 兼容旧入口：默认跑精选集（快）。需要 10 万+ 规模时调用 runLargeRange()
 * 或 CLI 的 `--large`。
 */
export function runRange(): RangeReport {
  return runCuratedRange();
}

/** 压力样本：有 expectId 的按 top1 判断是否已支持；没有 expectId 的仅记录 top */
function runStress(): StressOutcome[] {
  return stressVectors().map((v: ReturnType<typeof stressVectors>[number]) => {
    const r = analyze(v.text, v.plaintext ? { plaintext: v.plaintext } : {});
    const top = r.candidates[0]?.id ?? null;
    let supported: boolean | null = null;
    if (v.expectId) {
      const expected = [v.expectId, ...(v.altIds ?? [])];
      supported = top !== null && expected.includes(top);
    }
    return { label: v.label, usage: v.usage, supported, top };
  });
}
