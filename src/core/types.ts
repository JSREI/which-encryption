/**
 * which-encryption 的纯 TypeScript 核心。
 *
 * 约束：不依赖 Node.js 内置模块，浏览器和 Node 都能跑，
 * 这样 web 界面、CLI、MCP server 可以共用同一套逻辑。
 */

export type Category = 'encoding' | 'hash' | 'crypto' | 'data';

export type HashAlgo = 'md5' | 'md4' | 'sha1' | 'sha256' | 'sha384' | 'sha512' | 'crc32';

export interface CharClassStats {
  lower: number;
  upper: number;
  digit: number;
  plus: number;
  slash: number;
  equals: number;
  other: number;
}

/** 检测器共享的只读预处理视图（由 buildContext 生成） */
export interface DetectionContext {
  raw: string;
  /** 去掉首尾空白后的输入 */
  s: string;
  length: number;
  /** 内部不含空白，像单个 token */
  isPureToken: boolean;
  hasInnerWhitespace: boolean;
  /** 全部是 ASCII 可打印字符或换行制表 */
  isAsciiPrintable: boolean;
  /** 每字符香农熵，bits */
  entropy: number;
  /** 中文字符占比 */
  cjkRatio: number;
  base64: CharClassStats;
}

export interface Candidate {
  /** 稳定且唯一的标识，供 Agent / 程序消费：base64 / jwt / hex-md5-sha1 ... */
  id: string;
  /** 展示名称，例如 "Base64" */
  name: string;
  category: Category;
  /** 0-1 的概率，保留 4 位小数 */
  probability: number;
  /** 一句话结论 */
  note: string;
  /** 具体的判断依据（可展示给用户，也可留着解释） */
  evidence?: string[];
  /** 原始命中分数（调试用，可不展示） */
  rawScore?: number;
  /** 相关算法：哈希位数、可能的 AES 模式等 */
  algorithm?: string;
  /** 是否被精确验证（提供明文后哈希完全匹配） */
  verified?: boolean;
}

/** 检测器的输出：未归一化的原始分数与解释 */
export interface CandidateDraft {
  id: string;
  name: string;
  category: Category;
  /** 0..1 的原始分数；null 表示不适用 */
  score: number | null;
  note: string;
  evidence: string[];
  algorithm?: string;
  /** 精确验证（提供明文计算哈希命中） */
  verified?: boolean;
}

export interface ChainStep {
  /** 解码名，例如 "Base64 解码" */
  name: string;
  /** 解码后的内容（有损或太长时给出预览） */
  value: string;
  truncated?: boolean;
  /** 该步骤的依据 */
  reason: string;
}

export interface DecodeAttempt {
  /** 归一化名称：base64 / url / hex / ... */
  decoder: string;
  name: string;
  /** 解码后的可读文本，失败则为空 */
  decoderOutput: string;
  /** 真实 UTF-8 校验是否通过 */
  utf8Valid: boolean;
  /** 对解码结果再做分析的顶部候选，便于快速下钻 */
  innerTop?: Candidate;
  /** 失败原因 */
  error?: string;
}

export interface ExtractionResult {
  /** 从原文中剥离出来的候选片段（可能多个） */
  found: string[];
  /** 被剥离的片段名称，例如 "JWT" */
  parts?: string[];
}

export interface AnalysisOptions {
  /** 最多返回的候选数量，默认 8 */
  maxCandidates?: number;
  /** 是否尝试解码后再分析（默认 true） */
  tryDecode?: boolean;
  /** 解码链往下钻的最大深度，默认 3 */
  maxDepth?: number;
  /** 候选片段长于该值才展示，默认 6 */
  minSegmentLength?: number;
  /** 可选明文：提供后可以精确校验是哪种哈希 */
  plaintext?: string;
}

export interface AnalysisMeta {
  inputLength: number;
  trimmedLength: number;
  isPureToken: boolean;
  entropy: number;
  charsetName: string;
  hadFormatting: boolean;
  segmented: boolean;
  /** 提供明文时，是否精确校验到了哈希算法 */
  hashVerified?: boolean;
}

export interface AnalysisResult {
  probabilities: Record<string, number>;
  top: Candidate | null;
  candidates: Candidate[];
  /** 链式解码结果，顶层一次尝试 */
  attempts: DecodeAttempt[];
  /** 最可信的链式解码过程 */
  decodeChain: ChainStep[];
  /** 原文剥离出的片段 */
  extraction: ExtractionResult | null;
  meta: AnalysisMeta;
}
