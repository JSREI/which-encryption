/**
 * 检测上下文：所有检测器都接收同一个 normalized 视图，
 * 避免每个检测器各自重复做 trim / 空白处理。
 *
 * 检测器只读 ctx，不做修改。
 */

import type { CharClassStats, DetectionContext } from './types.ts';
import { cjkRatio, entropy, printableRatio } from './util.ts';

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

export function buildContext(rawInput: string): DetectionContext {
  const s = rawInput.trim();
  // 可打印字节占比：把输入按 UTF-8 编码成字节再看可打印比例。
  // 纯 ASCII 字母表串与「随机字节渲染成 Latin-1 的串」在这里差别很大，
  // 后者在字节层面会大量落在 0x80 以上。
  return {
    raw: rawInput,
    s,
    length: s.length,
    isPureToken: s.length > 0 && !/\s/.test(s),
    hasInnerWhitespace: /\s/.test(s),
    isAsciiPrintable: /^[\x20-\x7e\r\n\t]*$/.test(s),
    entropy: entropy(s),
    cjkRatio: cjkRatio(s),
    base64: base64Stats(s),
    lineCount: s.length ? s.split('\n').length : 0,
    compactLength: s.replace(/[\r\n\t ]/g, '').length,
    printableByteRatio: printableRatio(s),
  };
}

/** 由于 bytes 视图只用于统计，这里不需要额外暴露 */
export function bytePrintability(bytes: Uint8Array): number {
  let printable = 0;
  for (const b of bytes) if (b === 9 || b === 10 || b === 13 || (b >= 0x20 && b !== 0x7f)) printable++;
  return bytes.length ? printable / bytes.length : 0;
}
