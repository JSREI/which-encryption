import { describe, expect, it } from 'vitest';
import { analyze } from '../src/core/analyze.ts';
import { independentVectors } from '../src/lab/range.ts';
import { externalVectors } from '../src/lab/external.ts';
import { runRange, THRESHOLDS } from '../src/lab/range-runner.ts';

/**
 * 靶场回归测试。
 *
 * 阈值设得比当前实际分数略低一点：目标不是「锁死 100%」，而是
 * 任何一次改动都不能把这个数明显拉坏，同时把异常暴露在 CI 里。
 *
 * 除了「自造样本」，这里还跑两套外部语料：
 *   - external：来自 lemmeknow / hashID / openssl / Python 标准输出的冻结串；
 *   - stress：真实世界会遇到、但未必已覆盖的形态（只看覆盖率，不设门槛）。
 *
 * 大规模语料（10 万+）不放进 `npm test`（太慢），由 `node bin/which-encryption-range.mjs --large`
 * 与 CI 夜间任务跑；这里只保证精选集与两套外部语料不倒退。
 */

describe('靶场', () => {
  const report = runRange();

  it('样本数量足够评估', () => {
    expect(report.total).toBeGreaterThanOrEqual(60);
    expect(report.negatives.total).toBeGreaterThanOrEqual(20);
  });

  it('top-1 命中率不低于 95%', () => {
    expect(report.top1 / report.total).toBeGreaterThanOrEqual(THRESHOLDS.top1);
  });

  it('top-3 命中率不低于 97%', () => {
    expect(report.top3 / report.total).toBeGreaterThanOrEqual(0.97);
  });

  it('MRR 不低于 0.95', () => {
    expect(report.mrr).toBeGreaterThanOrEqual(THRESHOLDS.mrr);
  });

  it('负面样本误报率不超过 5%', () => {
    expect(report.negatives.falsePositive / report.negatives.total).toBeLessThanOrEqual(0.05);
  });

  it('各类别都有覆盖（含凭证类）', () => {
    for (const cat of ['encoding', 'hash', 'crypto', 'data', 'credential']) {
      expect(report.byCategory[cat]?.total ?? 0).toBeGreaterThan(0);
    }
  });

  it('第三方冻结语料单独统计且达到门槛', () => {
    expect(report.byOrigin.external.total).toBeGreaterThanOrEqual(20);
    expect(report.byOrigin.external.top1 / report.byOrigin.external.total).toBeGreaterThanOrEqual(0.9);
  });

  it('压力集覆盖率不会倒退', () => {
    // 已覆盖的形态应保持覆盖；新增检测器时这个数只会上升
    const supported = report.stress.filter((s) => s.supported === true).length;
    expect(supported).toBeGreaterThanOrEqual(16);
  });

  it('失败样本带可读的失败原因', () => {
    for (const f of report.failures) {
      expect(f.failReason).not.toBe('ok');
      expect(f.notes.length).toBeGreaterThan(0);
    }
  });
});

describe('大规模语料（10 万+，默认由 range CLI 跑）', () => {
  // 规模保持在 10 万+，但用固定种子；跑一次约 30-40s，CI 可接受。
  // 运行方式：WE_RANGE_LARGE=1 npx vitest run tests/range.test.ts
  const enabled = process.env.WE_RANGE_LARGE === '1';

  it.skipIf(!enabled)('负样本误报率低于 0.1%、top1/MRR 不低于门槛', async () => {
    const { runLargeRange } = await import('../src/lab/range-runner.ts');
    const report = runLargeRange();
    expect(report.total).toBeGreaterThanOrEqual(100000);
    expect(report.negatives.total).toBeGreaterThanOrEqual(30000);
    expect(report.top1 / report.total).toBeGreaterThanOrEqual(THRESHOLDS.top1);
    expect(report.mrr).toBeGreaterThanOrEqual(THRESHOLDS.mrr);
    expect(report.negatives.falsePositive / report.negatives.total).toBeLessThanOrEqual(0.001);
    expect(report.passed).toBe(true);
  }, 120000);
});

describe('第三方语料（冻结，不随引擎改）', () => {
  it('来自 lemmeknow / hashID / openssl / Python 的样本全部命中', () => {
    const vectors = externalVectors();
    const misses: string[] = [];
    for (const v of vectors) {
      const r = analyze(v.text, { plaintext: v.plaintext });
      const top = r.candidates[0]?.id;
      if (!top || ![v.expectId, ...(v.altIds ?? [])].includes(top)) {
        misses.push(`${v.label}: 期望 ${v.expectId} 实际 ${top ?? '无'}`);
      }
    }
    expect(misses, misses.join('\n')).toEqual([]);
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
