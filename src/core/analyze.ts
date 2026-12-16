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
import { detectPasswordHash } from './detect/password.ts';
import { detectCredential } from './detect/credentials.ts';
import {
  detectAscii85,
  detectDataUri,
  detectHttpBasic,
  detectQuotedPrintable,
  detectUuencode,
} from './detect/special-encoding.ts';
import * as enc from './detect/encoding.ts';
import { groupProbabilities, normalize } from './scoring.ts';
import type {
  AnalysisOptions,
  AnalysisResult,
  CandidateDraft,
  Candidate,
  DecodeAttempt,
  DetectionContext,
} from './types.ts';
import { entropy } from './util.ts';

export type { AnalysisOptions, AnalysisResult } from './types.ts';

const DEFAULTS = {
  maxCandidates: 8,
  tryDecode: true,
  maxDepth: 3,
};

/** 主入口：分析任意字符串 */
export function analyze(input: string, options: AnalysisOptions = {}): AnalysisResult {
  const opts = { ...DEFAULTS, ...options } as Required<AnalysisOptions>;
  if (options.plaintext === undefined) opts.plaintext = undefined as unknown as string;
  const ctx = buildContext(input);
  const candidates = detectCandidates(ctx, opts);

  const attempts = opts.tryDecode ? buildAttempts(ctx) : [];
  // 凭证 / 密钥 / 密码哈希是确定性结构：对它们做 Base64 解码只会得到乱码，
  // 展示出来反而误导，所以不再生成解码链（JWT 例外，它本身就要拆段）。
  const topIsOpaque = candidates[0]?.category === 'credential' || candidates[0]?.category === 'hash';
  const decodeChain = opts.tryDecode && !topIsOpaque ? buildDecodeChain(ctx.s, opts.maxDepth) : [];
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
  };

  return {
    probabilities: groupProbabilities(candidates),
    top: candidates[0] ?? null,
    candidates,
    attempts,
    decodeChain,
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
  drafts.push(...detectCredential(ctx));
  drafts.push(...detectHttpBasic(ctx));
  drafts.push(...detectPasswordHash(ctx));
  drafts.push(...detectHexHash(ctx, opts.plaintext));
  drafts.push(...detectBase64Digest(ctx, bytes));
  drafts.push(...detectUuid(ctx));
  drafts.push(...detectBase58Check(ctx));
  drafts.push(...detectTimestamp(ctx));
  drafts.push(...detectAes(ctx, bytes));
  drafts.push(...detectRsa(ctx));
  drafts.push(...detectDataUri(ctx));
  drafts.push(...detectUuencode(ctx));
  drafts.push(...detectQuotedPrintable(ctx));
  drafts.push(...detectAscii85(ctx));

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

  // 凭证 / 密码哈希 / 密钥类命中是确定性结构：此时「字母表猜测」类候选
  // （Base64、Base58、Base32、hex）不应该再并列冠军。例如 AWS Access Key
  // 恰好落在 Base64 字母表里，但它是明确的 AWS 凭证。
  // 注意：只有**高分**凭证才有这种压制力。币地址形态这类 0.2 分的弱提示
  // （例如 32 位 MD5 恰好以 1 开头）不能把真正的哈希结论压掉。
  const credentialTop = result.find((c) => (c.category === 'credential' && (c.rawScore ?? 0) >= 0.7) || c.verified);
  const strongHashTop = result.find(
    (c) => c.category === 'hash' && (c.rawScore ?? 0) >= 0.9 && c.id !== 'hash-md5' && c.id !== 'hash-md4',
  );
  if (credentialTop || strongHashTop) {
    const winner = credentialTop ?? strongHashTop!;
    for (const c of result) {
      if (c === winner) continue;
      if (c.category === 'encoding' && (c.rawScore ?? 0) < 0.75) c.probability = 0;
      if (c.category === 'hash' && c !== winner && (c.rawScore ?? 0) < 0.75) c.probability = 0;
    }
    // 概率重新归一到 1
    const sum = result.reduce((a, c) => a + c.probability, 0);
    if (sum > 0) for (const c of result) c.probability = Math.round((c.probability / sum) * 10000) / 10000;
  }

  // 候选分数太弱（例如仅字母表匹配、无任何解码证据）时不强行给结论；
  // 单一弱候选会被归一化成 100%，这会误导用户，所以退回普通文本兜底。
  const weak = result.length > 0 && (result[0].rawScore ?? 0) < 0.3;

  // 没有任何候选，或只有很弱的候选：给出「普通文本」兜底
  if ((!result.length || weak) && ctx.length > 0) {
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

  // 「仅形态匹配」的凭证（Solana / 未通过校验的 XRP 地址）与随机 Base58 串
  // 在结构上无法区分。识别优先：仍把它作为 top（真实的 Solana 地址远多于
  // 恰好同形的随机 token），但保留普通文本作为并列候选、概率压到 0.6，
  // 避免给用户「100% 确定」的假象。
  const topIsShapeOnlyCredential =
    result[0]?.category === 'credential' && (result[0].rawScore ?? 0) < 0.5;
  if (topIsShapeOnlyCredential) {
    const shape = result[0];
    return [
      {
        ...shape,
        probability: 0.6,
        note: `${shape.note}；无法与随机 Base58 串区分，请结合上下文确认`,
      },
      {
        id: 'plain-text',
        name: ctx.cjkRatio > 0.2 ? '普通中文文本' : '普通文本',
        category: 'data',
        probability: 0.4,
        note: '也可能是随机 token / 普通字符串（该格式没有可验证的校验和）',
      },
    ];
  }

  const merged = result.filter((c) => c.probability > 0).slice(0, opts.maxCandidates);  const sum = merged.reduce((a, c) => a + c.probability, 0);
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
