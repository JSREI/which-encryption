import { describe, expect, it } from 'vitest';
import { analyze } from '../src/core/analyze.ts';
import { independentVectors } from '../src/lab/range.ts';
import { runRange } from '../src/lab/range-runner.ts';

/**
 * 靶场回归测试。
 *
 * 阈值设得比当前实际分数略低一点：目标不是「锁死 100%」，而是
 * 任何一次改动都不能把这个数明显拉坏，同时把异常暴露在 CI 里。
 */

describe('靶场', () => {
  const report = runRange();

  it('样本数量足够评估', () => {
    expect(report.total).toBeGreaterThanOrEqual(40);
    expect(report.negatives.total).toBeGreaterThanOrEqual(15);
  });

  it('top-1 命中率不低于 95%', () => {
    expect(report.top1 / report.total).toBeGreaterThanOrEqual(0.95);
  });

  it('top-3 命中率不低于 97%', () => {
    expect(report.top3 / report.total).toBeGreaterThanOrEqual(0.97);
  });

  it('MRR 不低于 0.95', () => {
    expect(report.mrr).toBeGreaterThanOrEqual(0.95);
  });

  it('负面样本误报率不超过 5%', () => {
    expect(report.negatives.falsePositive / report.negatives.total).toBeLessThanOrEqual(0.05);
  });

  it('各类别都有覆盖', () => {
    for (const cat of ['encoding', 'hash', 'crypto', 'data']) {
      expect(report.byCategory[cat]?.total ?? 0).toBeGreaterThan(0);
    }
  });
});

describe('独立验证集（非本引擎生成）', () => {
  it('来自 hashlib / base64 等标准输出的样本全部命中', () => {
    const vectors = independentVectors();
    let passed = 0;
    for (const v of vectors) {
      const r = analyze(v.text, { plaintext: v.plaintext });
      if (r.candidates[0] && [v.expectId, ...(v.altIds ?? [])].includes(r.candidates[0].id)) passed++;
    }
    expect(passed).toBe(vectors.length);
  });

  it('SHA-224 / SHA-384 摘要长度与实测一致', () => {
    // 若长度表写错（例如把 SHA-384 当成 48 hex），这里会立刻失败
    const sha384 = '58a775ba4112be3005ae4407ce757d88fda71d40497bb8026ecac54d4e3ffc7232ce8de3ab5acb30ae39760fee7c53ed';
    expect(sha384.replace(/^0x/, '').length).toBe(96);
    const a = analyze(sha384);
    expect(a.candidates.some((c) => c.id === 'hash-sha384')).toBe(true);
  });
});
