/** 小工具集合：纯函数，无副作用，浏览器 / Node 通用。 */

export function clamp(n: number, min = 0, max = 1): number {
  return Math.min(max, Math.max(min, n));
}

export function round4(n: number): number {
  return Math.round(n * 10000) / 10000;
}

/** 熵（每字符的香农熵，bits）。随机密文接近 6，普通文本约 4 左右。 */
export function entropy(s: string): number {
  if (!s.length) return 0;
  const counts = new Map<string, number>();
  for (const ch of s) counts.set(ch, (counts.get(ch) ?? 0) + 1);
  let h = 0;
  for (const c of counts.values()) {
    const p = c / s.length;
    h -= p * Math.log2(p);
  }
  return h;
}

/** 非 ASCII 字符占比 */
export function nonAsciiRatio(s: string): number {
  if (!s.length) return 0;
  let n = 0;
  for (const ch of s) if (ch.codePointAt(0)! > 0x7f) n++;
  return n / s.length;
}

/** 中文（CJK 统一表意文字）字符占比 */
export function cjkRatio(s: string): number {
  if (!s.length) return 0;
  let n = 0;
  for (const ch of s) {
    const cp = ch.codePointAt(0)!;
    if (cp >= 0x4e00 && cp <= 0x9fff) n++;
  }
  return n / s.length;
}

/**
 * 视觉上的分隔符：换行、空格、制表符。只用来帮助识别，
 * 判定前会先去掉首尾空白；如果内部有空白通常说明是格式化文本。
 */
export function hasInnerWhitespace(s: string): boolean {
  return /\s/.test(s.trim());
}

/** 常见分隔符切分后再聚合，处理 "abc 123 xyz" 这类排版 */
export function splitSegments(s: string): string[] {
  return s
    .split(/[\s,;|]+/)
    .map((x) => x.trim())
    .filter(Boolean);
}

/** 简单的矩形文本检测（多行且每行长度接近） */
export function looksStructured(s: string): boolean {
  const lines = s
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter(Boolean);
  if (lines.length < 2) return false;
  const lens = lines.map((l) => l.length);
  const min = Math.min(...lens);
  const max = Math.max(...lens);
  return min >= 8 && max / min < 1.35;
}

/** 安全截断，用于展示 */
export function truncateMiddle(s: string, max = 80): string {
  if (s.length <= max) return s;
  const half = Math.floor((max - 1) / 2);
  return `${s.slice(0, half)}…${s.slice(s.length - half)}`;
}

/** 是否是「不可见 / 无打印字符」 */
export function printableRatio(s: string): number {
  if (!s.length) return 0;
  let n = 0;
  for (const ch of s) {
    const cp = ch.codePointAt(0)!;
    if (cp === 0x9 || cp === 0xa || cp === 0xd) n++;
    else if (cp >= 0x20 && cp !== 0x7f) n++;
  }
  return n / s.length;
}

export interface CharClassStats {
  lower: number;
  upper: number;
  digit: number;
  plus: number;
  slash: number;
  equals: number;
  other: number;
}

/** 按 ASCII 字符类别统计 Base64 字符集 */
export function base64Stats(s: string): CharClassStats {
  const stats: CharClassStats = {
    lower: 0,
    upper: 0,
    digit: 0,
    plus: 0,
    slash: 0,
    equals: 0,
    other: 0,
  };
  for (const ch of s) {
    const code = ch.codePointAt(0)!;
    if (code >= 0x61 && code <= 0x7a) stats.lower++;
    else if (code >= 0x41 && code <= 0x5a) stats.upper++;
    else if (code >= 0x30 && code <= 0x39) stats.digit++;
    else if (ch === '+') stats.plus++;
    else if (ch === '/') stats.slash++;
    else if (ch === '=') stats.equals++;
    else stats.other++;
  }
  return stats;
}

/** 字节计数的基尼集中度：0 完全均匀，1 完全集中 */
export function concentration(counts: number[]): number {
  const total = counts.reduce((a, b) => a + b, 0);
  if (total === 0 || counts.length < 2) return 0;
  let sq = 0;
  for (const c of counts) sq += (c / total) ** 2;
  const min = 1 / counts.length;
  return clamp((sq - min) / (1 - min));
}

/** 格式化成百分比字符串 */
export function pct(p: number): string {
  const v = round4(p) * 100;
  if (v >= 99.999) return '100%';
  if (v < 0.01) return '<0.01%';
  return `${v.toFixed(2)}%`;
}
