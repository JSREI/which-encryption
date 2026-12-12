#!/usr/bin/env node
/**
 * 靶场报告：运行 runRange()，打印识别质量指标。
 * 可用于本地调参与 CI 日志。
 *
 *   node --import tsx src/agent/range-cli.ts
 *   node bin/which-encryption-range.mjs     # 构建产物
 */

import { runRange } from '../lab/range-runner.ts';

const report = runRange();

console.log(`靶场：${report.total} 个正样本，${report.negatives.total} 个负样本\n`);

console.log('指标');
console.log(`  top-1 命中    ${report.top1}/${report.total}  (${((report.top1 / report.total) * 100).toFixed(1)}%)`);
console.log(`  top-3 命中    ${report.top3}/${report.total}  (${((report.top3 / report.total) * 100).toFixed(1)}%)`);
console.log(`  MRR           ${report.mrr.toFixed(3)}`);
console.log(
  `  误报（负样本） ${report.negatives.falsePositive}/${report.negatives.total}`,
);
console.log();

console.log('按类别');
for (const [cat, v] of Object.entries(report.byCategory)) {
  console.log(`  ${cat.padEnd(10)} ${v.top1}/${v.total}`);
}
console.log();

if (report.failures.length) {
  console.log('未命中的样本');
  for (const f of report.failures) {
    console.log(`  ✗ ${f.label.padEnd(26)} 期望 ${f.expectId.padEnd(16)} 实际 ${f.top?.id ?? '(无)'}`);
  }
  console.log();
}

if (report.negatives.falsePositiveSamples.length) {
  console.log('误报样本');
  for (const n of report.negatives.falsePositiveSamples) {
    console.log(`  ✗ ${n.label.padEnd(20)} 被判为 ${n.top}`);
  }
  console.log();
}

// 存在明显问题时以非零码退出，供 CI 使用
const top1Rate = report.top1 / report.total;
const fpRate = report.negatives.falsePositive / report.negatives.total;
if (top1Rate < 0.95 || report.mrr < 0.95 || fpRate > 0.05) {
  console.error('靶场未达到门槛（top1>=95% / MRR>=0.95 / 误报<=5%）');
  process.exit(1);
}
console.log('靶场达到门槛 ✓');
