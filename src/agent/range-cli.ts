#!/usr/bin/env node
/**
 * 靶场报告：运行识别引擎的评测语料，打印识别质量指标。
 *
 *   node bin/which-encryption-range.mjs              # 精选集（快，默认）
 *   node bin/which-encryption-range.mjs --large      # 大规模语料（11.5 万正样本 + 4 万负样本）
 *   node bin/which-encryption-range.mjs --json       # 机器可读（CI / 看板）
 *   node bin/which-encryption-range.mjs --strict     # 未达门槛时退出码 1
 *   node bin/which-encryption-range.mjs --failures   # 只列出失败样本
 *
 * --large 规模可用环境变量调整（CI 夜间任务可调大）：
 *   WE_RANGE_SELF / WE_RANGE_EXTERNAL / WE_RANGE_NEGATIVES / WE_RANGE_SEED
 */

import { LARGE_CORPUS, THRESHOLDS, runCuratedRange, runLargeRange } from '../lab/range-runner.ts';
import type { CorpusOptions } from '../lab/generator.ts';

const args = process.argv.slice(2);
const json = args.includes('--json');
const strict = args.includes('--strict');
const onlyFailures = args.includes('--failures');
const large = args.includes('--large');

const envNum = (name: string, fallback: number) => {
  const v = Number(process.env[name]);
  return Number.isFinite(v) && v > 0 ? Math.floor(v) : fallback;
};

const corpus: CorpusOptions = {
  seed: process.env.WE_RANGE_SEED || LARGE_CORPUS.seed,
  positiveSelf: envNum('WE_RANGE_SELF', LARGE_CORPUS.positiveSelf),
  positiveExternal: envNum('WE_RANGE_EXTERNAL', LARGE_CORPUS.positiveExternal),
  negatives: envNum('WE_RANGE_NEGATIVES', LARGE_CORPUS.negatives),
  heavy: args.includes('--heavy'),
};

const t0 = Date.now();
const report = large ? runLargeRange(corpus) : runCuratedRange();
const elapsed = ((Date.now() - t0) / 1000).toFixed(1);
const top1Rate = report.top1 / report.total;
const fpRate = report.negatives.falsePositive / report.negatives.total;
const passed = report.passed;

if (json) {
  console.log(
    JSON.stringify(
      {
        passed,
        mode: large ? 'large' : 'curated',
        elapsedSeconds: Number(elapsed),
        corpus: large ? corpus : null,
        thresholds: THRESHOLDS,
        total: report.total,
        top1: { count: report.top1, rate: top1Rate },
        top3: { count: report.top3, rate: report.top3 / report.total },
        mrr: report.mrr,
        calibration: {
          wrongAvgProb: Number(report.calibration.wrongAvgProb.toFixed(4)),
          rightAvgProb: Number(report.calibration.rightAvgProb.toFixed(4)),
        },
        byCategory: report.byCategory,
        byOrigin: report.byOrigin,
        byFamily: report.byFamily,
        negatives: {
          total: report.negatives.total,
          falsePositive: report.negatives.falsePositive,
          rate: fpRate,
          samples: report.negatives.falsePositiveSamples,
          byFamily: report.negatives.byFamily,
        },
        failures: report.failures.map((f) => ({
          label: f.label,
          origin: f.origin,
          category: f.category,
          expectId: f.expectId,
          got: f.top?.id ?? null,
          rank: f.rank,
          failReason: f.failReason,
          notes: f.notes,
        })),
        stress: report.stress,
        meta: report.meta,
      },
      null,
      2,
    ),
  );
} else {
  const pct = (n: number) => `${(n * 100).toFixed(1)}%`;
  const src = (n: number, t: number) => (t ? pct(n / t) : '—');

  console.log(
    `靶场（${large ? '大规模' : '精选'}）：${report.total} 个正样本，${report.negatives.total} 个负样本，耗时 ${elapsed}s\n`,
  );

  console.log('指标');
  console.log(`  top-1 命中     ${report.top1}/${report.total}  (${pct(top1Rate)})`);
  console.log(`  top-3 命中     ${report.top3}/${report.total}  (${pct(report.top3 / report.total)})`);
  console.log(`  MRR            ${report.mrr.toFixed(3)}`);
  console.log(`  误报（负样本）  ${report.negatives.falsePositive}/${report.negatives.total}  (${pct(fpRate)})`);
  console.log(
    `  校准           正确时平均置信 ${pct(report.calibration.rightAvgProb)} / 错误时 ${pct(report.calibration.wrongAvgProb)}`,
  );
  console.log();

  console.log('按来源');
  for (const [name, v] of Object.entries(report.byOrigin)) {
    if (v.total === 0) continue;
    console.log(`  ${name.padEnd(10)} ${v.top1}/${v.total}  top1 ${src(v.top1, v.total)}  MRR ${v.mrr.toFixed(3)}`);
  }
  console.log();

  console.log('按类别');
  for (const [cat, v] of Object.entries(report.byCategory)) {
    console.log(`  ${cat.padEnd(12)} ${v.top1}/${v.total}  top1 ${src(v.top1, v.total)}  MRR ${v.mrr.toFixed(3)}`);
  }
  console.log();

  // 只在有失败时列「最差的转换族」，避免刷屏
  if (report.failures.length) {
    const worst = Object.entries(report.byFamily)
      .filter(([, v]) => v.total >= 3 && v.top1 / v.total < 0.95)
      .sort((a, b) => a[1].top1 / a[1].total - b[1].top1 / b[1].total)
      .slice(0, 12);
    if (worst.length) {
      console.log('命中率不足 95% 的转换族（top-1）');
      for (const [name, v] of worst) console.log(`  ${name.padEnd(22)} ${v.top1}/${v.total}  ${src(v.top1, v.total)}`);
      console.log();
    }
  }

  if (report.failures.length) {
    console.log(`未命中的样本（前 40 条，共 ${report.failures.length} 条）`);
    for (const f of report.failures.slice(0, 40)) {
      const reason = f.failReason === 'top-wrong' ? '排序错' : f.failReason === 'missed' ? '未识别' : '无候选';
      console.log(
        `  ✗ [${f.origin}] ${f.label.padEnd(26)} 期望 ${f.expectId.padEnd(20)} 实际 ${(f.top?.id ?? '(无)').padEnd(20)} ${reason}`,
      );
    }
    console.log();
  } else if (onlyFailures) {
    console.log('没有失败样本 ✓\n');
  }

  if (report.negatives.falsePositiveSamples.length) {
    console.log('误报样本（前 20 条）');
    for (const n of report.negatives.falsePositiveSamples.slice(0, 20)) {
      console.log(`  ✗ ${n.label.slice(0, 60).padEnd(62)} 被判为 ${n.top}`);
    }
    console.log();
  }

  const supported = report.stress.filter((s) => s.supported === true).length;
  const tracked = report.stress.filter((s) => s.supported !== null).length;
  console.log(`压力集覆盖率（不计入门槛）：${supported}/${tracked}`);
  for (const s of report.stress) {
    if (s.supported === true) continue;
    console.log(`  ${s.supported === false ? '·' : ' '} ${s.label.padEnd(24)} 当前 ${String(s.top ?? '(无)').padEnd(20)} ${s.usage}`);
  }
  console.log();

  const t = THRESHOLDS;
  console.log(
    `门槛：top1 ≥ ${pct(t.top1)}、MRR ≥ ${t.mrr}、各类别误报 ≤ ${pct(t.falsePositivePerCategory)}、错误时平均置信 ≤ ${pct(t.maxWrongAvgProb)}`,
  );
  console.log(passed ? '靶场达到门槛 ✓' : '靶场未达到门槛 ✗');
}

if (strict && !passed) {
  console.error('靶场未达到门槛');
  process.exit(1);
}
