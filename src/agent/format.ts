/**
 * Agent 友好的紧凑输出：把 analyze 的结果压成一屏能读完的
 * Markdown 文本或单行 JSON，方便 LLM / 脚本直接消费。
 */

import type { AnalysisResult, Candidate } from '../core/types.ts';
import { pct } from '../core/util.ts';

const CATEGORY_LABEL: Record<string, string> = {
  encoding: '编码',
  hash: '哈希',
  crypto: '加密',
  credential: '凭证',
  data: '数据',
};

export function toCompactJson(result: AnalysisResult): Record<string, unknown> {
  return {
    top: result.top
      ? {
          id: result.top.id,
          name: result.top.name,
          category: result.top.category,
          probability: result.top.probability,
        }
      : null,
    candidates: result.candidates.map((c) => ({
      id: c.id,
      name: c.name,
      category: c.category,
      probability: c.probability,
    })),
    decodeChain: result.decodeChain.map((s) => ({ step: s.name, value: s.value })),
  };
}

export function toMarkdown(result: AnalysisResult): string {
  const lines: string[] = [];
  if (!result.top) {
    lines.push('无法识别：输入为空。');
    return lines.join('\n');
  }
  lines.push(`**最可能是 ${result.top.name}**（${pct(result.top.probability)}）`);
  lines.push('');
  lines.push(result.top.note);
  lines.push('');
  if (result.candidates.length > 1) {
    lines.push('| 候选 | 类别 | 概率 |');
    lines.push('| --- | --- | --- |');
    for (const c of result.candidates) {
      lines.push(`| ${c.name} | ${CATEGORY_LABEL[c.category] ?? c.category} | ${pct(c.probability)} |`);
    }
  }
  if (result.decodeChain.length) {
    lines.push('');
    lines.push('解码链：');
    for (const [i, step] of result.decodeChain.entries()) {
      lines.push(`${i + 1}. ${step.name} → \`${step.value.replace(/\n/g, '\\n').slice(0, 80)}\``);
    }
  }
  return lines.join('\n');
}

/** 给 Agent 看的一行摘要 */
export function toOneLiner(result: AnalysisResult): string {
  if (!result.top) return '无法识别';
  const top: Candidate = result.top;
  const alts = result.candidates
    .slice(1, 3)
    .map((c) => `${c.name} ${pct(c.probability)}`)
    .join('，');
  return `${top.name} (${pct(top.probability)})${alts ? `；次选：${alts}` : ''}`;
}
