/**
 * 页面通用的类别、格式化与小工具。
 */

import type { Candidate, AnalysisResult } from '../core/index.ts';

export type CategoryKey = 'encoding' | 'hash' | 'crypto' | 'credential' | 'data';

export const CATEGORY_META: Record<string, { label: string; color: string; short: string }> = {
  encoding: { label: '编码', color: 'var(--mark-encoding)', short: '可逆编码' },
  hash: { label: '哈希', color: 'var(--mark-hash)', short: '单向摘要' },
  crypto: { label: '加密 / 令牌', color: 'var(--mark-crypto)', short: '需要密钥' },
  credential: { label: '凭证', color: 'var(--mark-credential)', short: '密钥材料' },
  data: { label: '数据 / 文本', color: 'var(--mark-data)', short: '标识与纯文本' },
  plain: { label: '文本', color: 'var(--mark-data)', short: '标识与纯文本' },
};

export const CATEGORIES: CategoryKey[] = ['encoding', 'hash', 'crypto', 'credential', 'data'];

export function catOf(c: Candidate) {
  return CATEGORY_META[c.category] ?? CATEGORY_META.data;
}

export function percent(p: number): string {
  const v = p * 100;
  if (v >= 99.995) return '100%';
  if (v < 0.01) return '<0.01%';
  if (v >= 10) return `${v.toFixed(1)}%`;
  return `${v.toFixed(2)}%`;
}

/** 结论摘要（用于复制） */
export function summarize(result: AnalysisResult): string {
  const top = result.top;
  if (!top) return '';
  const cat = catOf(top).label;
  const lines = [`结论：${top.name}（${cat}，把握 ${percent(top.probability)}）`, top.note];
  if (top.evidence?.length) lines.push(`依据：${top.evidence.join('；')}`);
  const alts = result.candidates.slice(1, 4);
  if (alts.length) lines.push(`其他可能：${alts.map((c) => `${c.name} ${percent(c.probability)}`).join('、')}`);
  const last = result.decodeChain[result.decodeChain.length - 1];
  if (last) {
    lines.push('解码链：' + result.decodeChain.map((s) => s.name.replace(' 解码', '')).join(' → '));
    lines.push(`最终内容：${last.value}`);
  }
  return lines.join('\n');
}

export const MAX_INPUT = 200;
