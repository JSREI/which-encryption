/**
 * 库的统一出口。给 Agent 用的稳定 API 就这几个，
 * 加任何新检测器都不应该改变这里的函数签名。
 */

export type {
  AnalysisOptions,
  AnalysisResult,
  Candidate,
  Category,
  ChainStep,
  DecodeAttempt,
  HashAlgo,
} from './types.ts';

export { analyze, classifyCharset } from './analyze.ts';
export { buildDecodeChain, tryDecoders, decoderName } from './decoders.ts';
export { digestHex, HASH_ALGOS, matchHash } from './hashes.ts';
export { groupProbabilities } from './scoring.ts';
