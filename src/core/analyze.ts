/**
 * 分析总入口：`analyze(input, options)`。
 *
 * 流程：
 *   1. buildContext 预归一化；
 *   2. 调用各检测器并收集 CandidateDraft；
 *   3. normalize 得到概率；
 *   4. 生成解码链与解码尝试；
 *   5. 输出 meta。
 */

import { buildContext } from './context.ts';
import { decodeBase64 } from './bytes.ts';
import { buildDecodeChain, tryDecoders } from './decoders.ts';
import {
  detectAes,
  detectBase58Check,
  detectJwt,
  detectNumericId,
  detectRsa,
  detectTimestamp,
  detectUuid,
} from './detect/crypto.ts';
import { detectBase64Digest, detectHexHash } from './detect/hash.ts';
import * as enc from './detect/encoding.ts';
import { groupProbabilities, normalize } from './scoring.ts';
import type {
  AnalysisOptions,
  AnalysisResult,
  CandidateDraft,
  Candidate,
  ChainStep,
  DecodeAttempt,
  DetectionContext,
} from './types.ts';
import { entropy } from './util.ts';

export type { AnalysisOptions, AnalysisResult } from './types.ts';

const DEFAULTS = {
  maxCandidates: 8,
  tryDecode: true,
  maxDepth: 3,
  minSegmentLength: 6,
};

/** 主入口：分析任意字符串 */
export function analyze(input: string, options: AnalysisOptions = {}): AnalysisResult {
  const opts = { ...DEFAULTS, ...options } as Required<AnalysisOptions>;
  if (options.plaintext === undefined) opts.plaintext = undefined as unknown as string;
  const ctx = buildContext(input);
  const candidates = detectCandidates(ctx, opts);

  const attempts = opts.tryDecode ? buildAttempts(ctx) : [];
  const decodeChain = opts.tryDecode ? buildDecodeChain(ctx.s, opts.maxDepth) : [];
  // JWT 的「解码链」在 buildDecodeChain 里被 looksLikeNaturalText 跳过，单独补上
  if (opts.tryDecode && decodeChain.length === 0 && /^[A-Za-z0-9_-]+\.([A-Za-z0-9_-]+)\.([A-Za-z0-9_-]+)$/.test(ctx.s)) {
    const jwtStep = tryDecoders(ctx.s).find((o) => o.name.startsWith('JWT'));
    if (jwtStep) decodeChain.push({ name: jwtStep.name, value: jwtStep.output, reason: 'JWT 由 base64url 编码的三段组成' });
  }

  const meta = {
    inputLength: input.length,
    trimmedLength: ctx.length,
    isPureToken: ctx.isPureToken,
    entropy: Math.round(entropy(ctx.s) * 1000) / 1000,
    charsetName: classifyCharset(ctx),
    hadFormatting: ctx.hasInnerWhitespace,
    segmented: false,
  };

  return {
    probabilities: groupProbabilities(candidates),
    top: candidates[0] ?? null,
    candidates,
    attempts,
    decodeChain,
    extraction: null,
    meta,
  };
}

export function classifyCharset(ctx: DetectionContext): string {
  if (ctx.length === 0) return '空';
  if (/^[0-9]+$/.test(ctx.s)) return '纯数字';
  if (/^[0-9a-fA-F]+$/.test(ctx.s)) return '16 进制';
  if (/^[A-Za-z0-9+/=_-]+$/.test(ctx.s)) return 'Base64 类字母表';
  if (/[^\x00-\x7f]/.test(ctx.s)) return ctx.cjkRatio > 0.2 ? '中文为主' : '含非 ASCII 字符';
  if (ctx.isAsciiPrintable) return ctx.isPureToken ? 'ASCII 单词符号' : 'ASCII 文本';
  return '混合字符集';
}

function detectCandidates(ctx: DetectionContext, opts: { maxCandidates: number; plaintext?: string }): Candidate[] {
  const drafts: CandidateDraft[] = [];

  // 先做一次 Base64 解码，供 AES / digest 检测复用
  let bytes: Uint8Array | null = null;
  if (/^[A-Za-z0-9+/=_-]+$/.test(ctx.s) && ctx.length >= 8) {
    bytes = decodeBase64(ctx.s).bytes;
  }

  drafts.push(...detectJwt(ctx));
  drafts.push(...detectHexHash(ctx, opts.plaintext));
  drafts.push(...detectBase64Digest(ctx, bytes));
  drafts.push(...detectUuid(ctx));
  drafts.push(...detectBase58Check(ctx));
  drafts.push(...detectTimestamp(ctx));
  drafts.push(...detectAes(ctx, bytes));
  drafts.push(...detectRsa(ctx));

  drafts.push(...enc.detectBase32(ctx));
  drafts.push(...enc.detectBase58(ctx));
  drafts.push(...enc.detectHex(ctx));
  drafts.push(...enc.detectUrlEncoded(ctx));
  drafts.push(...enc.detectHtmlEntities(ctx));
  drafts.push(...enc.detectUnicodeEscapes(ctx));
  drafts.push(...enc.detectGb2312(ctx));
  drafts.push(...enc.detectBase64(ctx));
  drafts.push(...enc.detectBase64UrlSegment(ctx));
  drafts.push(...enc.detectBase64ChainHint(ctx));
  drafts.push(...enc.detectBinaryString(ctx));
  drafts.push(...enc.detectMorse(ctx));
  drafts.push(...enc.detectDigitSequence(ctx));
  drafts.push(...enc.detectLowEntropy(ctx));
  drafts.push(...detectNumericId(ctx));

  const result = normalize(drafts);

  // 没有任何候选：给出「普通文本」兜底
  if (!result.length && ctx.length > 0) {
    return [
      {
        id: 'plain-text',
        name: ctx.cjkRatio > 0.2 ? '普通中文文本' : '普通文本',
        category: 'data',
        probability: 1,
        note: '没有匹配到已知编码 / 哈希 / 加密结构，更像是普通文本',
      },
    ];
  }

  const merged = result.slice(0, opts.maxCandidates);
  const sum = merged.reduce((a, c) => a + c.probability, 0);
  if (sum > 0 && Math.abs(sum - 1) > 1e-9) {
    for (const c of merged) c.probability = Math.round((c.probability / sum) * 10000) / 10000;
  }
  return merged;
}

function buildAttempts(ctx: DetectionContext): DecodeAttempt[] {
  return tryDecoders(ctx.s).map((o) => ({
    decoder: o.decoder,
    name: o.name,
    decoderOutput: o.output,
    utf8Valid: o.utf8Valid,
    error: o.error,
  }));
}

/** 逐层深入：对输入逐层解码 */
export function analyzeDeep(input: string, maxDepth = 3): ChainStep[] {
  return buildDecodeChain(input, maxDepth);
}
