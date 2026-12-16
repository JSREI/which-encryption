/**
 * 特殊 / 老式编码检测器（special encodings）。
 *
 * 这里收的是「不在 RFC 4648 家族、但在真实逆向 / 邮件 / PDF 场景里会出现」
 * 的编码：
 *
 *   <~ ... ~>          Adobe ASCII85（PDF / PostScript）
 *   begin 644 ... end  uuencode / uudecode（老邮件附件、老 BBS）
 *   =E4=BD=A0          quoted-printable（邮件正文 / MIME）
 *   data:...;base64,   Data URI（内联图片 / 前端配置）
 *   Basic dXNlcjpwYXNz HTTP Basic 认证头
 *
 * 这些格式都有明确的「头 / 尾 / 固定分隔」，属于确定性结构，
 * 命中时可以直接当作结论，而不是字母表猜测。
 */

import type { CandidateDraft, DetectionContext } from '../types.ts';
import { decodeBase64 } from '../bytes.ts';
import { clamp } from '../util.ts';

/* ------------------------------------------------------------------ */
/* Adobe ASCII85                                                       */
/* ------------------------------------------------------------------ */

/** ASCII85 的字符集是 `!`(33) 到 `u`(117)，用 `<~ ... ~>` 包裹（Adobe 变体） */
export function detectAscii85(ctx: DetectionContext): CandidateDraft[] {
  const s = ctx.s;
  // 只认 Adobe 的 `<~ ... ~>` 包裹形式。裸 ASCII85（字符都在 33..117）与
  // 随机 token / URL / SQL 片段的字符集几乎完全重合，任何「熵高 + 多字符类」
  // 的启发式都会把大量普通串误判成 ASCII85，因此不做裸格式猜测。
  if (!/^<~[\s\S]*~>$/.test(s.replace(/\s/g, ''))) return [];
  return [
    {
      id: 'ascii85',
      name: 'Adobe ASCII85',
      category: 'encoding',
      score: 0.99,
      note: 'PDF / PostScript 常用的 ASCII85 编码（<~ … ~> 包裹）',
      evidence: ['以 <~ 开头、~> 结尾'],
    },
  ];
}

/* ------------------------------------------------------------------ */
/* uuencode                                                            */
/* ------------------------------------------------------------------ */

/** uuencode：`begin 644 <name>` 头、`end` 尾，正文行以 64 进制字符表编码 */
export function detectUuencode(ctx: DetectionContext): CandidateDraft[] {
  const s = ctx.s;
  const m = /^begin\s+(\d{3})\s+([^\n]+)\n[\s\S]*?\nend\s*$/m.exec(s);
  if (!m) return [];
  const mode = m[1];
  const body = s.slice(m.index + m[0].indexOf('\n') + 1, s.lastIndexOf('end'));
  // 正文只应包含 `空格..反引号`（0x20-0x60，0x60 是部分实现的填充符）与换行
  if (!/^[\x20-\x60\r\n]*$/.test(body)) return [];
  return [
    {
      id: 'uuencode',
      name: 'uuencode / uudecode',
      category: 'encoding',
      score: 0.97,
      note: `老邮件 / BBS 附件编码（begin ${mode} … end），可用 uudecode 还原`,
      evidence: [`begin ${mode} <文件名> 头 + end 尾`],
    },
  ];
}

/* ------------------------------------------------------------------ */
/* quoted-printable                                                    */
/* ------------------------------------------------------------------ */

/** quoted-printable：`=XX` 转义（`=` 本身写成 `=3D`），常见于 MIME 邮件 */
export function detectQuotedPrintable(ctx: DetectionContext): CandidateDraft[] {
  const s = ctx.s;
  // 与 URL 编码区分：QP 用 `=XX`，URL 用 `%XX`
  if (/%[0-9A-Fa-f]{2}/.test(s)) return [];
  const esc = s.match(/=[0-9A-Fa-f]{2}/g);
  if (!esc || esc.length < 2) return [];
  // 软换行（行尾 `=`）是 QP 的强签名
  const softBreak = /=\r?\n/.test(s);
  // 核心判据：QP 转义通常**连续成片**出现（UTF-8 汉字至少 2 字节 →
  // 至少两个连续 `=XX`，如 `=E5=95=86`）。而查询串 / 表单里的 `=` 是
  // 键值分隔符，`size=da32` 只是「恰好」以两个 hex 字符开头，前后
  // 都会被普通文本隔开。没有软换行时，要求至少一组连续的 `=XX=XX`。
  if (!softBreak && !/=([0-9A-Fa-f]{2})=([0-9A-Fa-f]{2})/.test(s)) return [];
  return [
    {
      id: 'quoted-printable',
      name: 'Quoted-Printable（MIME）',
      category: 'encoding',
      score: clamp(0.72 + (softBreak ? 0.15 : 0) + Math.min(0.1, esc.length / 200)),
      note: 'MIME 邮件正文的 =XX 转义编码；`=3D` 表示等号，行尾 `=` 是软换行',
      evidence: [`${esc.length} 个 =XX 转义${softBreak ? '，含软换行' : ''}`],
    },
  ];
}

/* ------------------------------------------------------------------ */
/* Data URI                                                            */
/* ------------------------------------------------------------------ */

export function detectDataUri(ctx: DetectionContext): CandidateDraft[] {
  const s = ctx.s;
  const m = /^data:([a-z0-9/+.-]+)?(;base64)?,([\s\S]*)$/i.exec(s);
  if (!m) return [];
  const media = m[1] || 'text/plain';
  const isBase64 = Boolean(m[2]);
  return [
    {
      id: 'data-uri',
      name: 'Data URI',
      category: 'encoding',
      score: 0.95,
      note: `内联数据 URI（${media}${isBase64 ? '，Base64 载荷' : '，百分号编码载荷'}），常嵌在前端配置 / 内联图片里`,
      evidence: ['以 data: 开头', isBase64 ? '含 ;base64 段' : '无 base64 段'],
    },
  ];
}

/* ------------------------------------------------------------------ */
/* HTTP Basic 认证                                                     */
/* ------------------------------------------------------------------ */

export function detectHttpBasic(ctx: DetectionContext): CandidateDraft[] {
  const s = ctx.s;
  const m = /^(?:Authorization:\s*)?Basic\s+([A-Za-z0-9+/=]+)$/i.exec(s);
  if (!m) return [];
  const dec = decodeBase64(m[1]);
  if (!dec.bytes) return [];
  let text: string;
  try {
    text = new TextDecoder('utf-8', { fatal: true }).decode(dec.bytes);
  } catch {
    return [];
  }
  // Basic 的载荷是 user:password，必须包含冒号才算认证头
  if (!text.includes(':')) return [];
  return [
    {
      id: 'http-basic',
      name: 'HTTP Basic 认证头',
      category: 'credential',
      score: 0.95,
      note: `Basic 认证（base64 解码为 \`${text.slice(0, 64)}\`），明文包含账号:密码`,
      evidence: ['Basic 前缀 + Base64 载荷', '解码后含 user:password 冒号'],
    },
  ];
}

/* ------------------------------------------------------------------ */
/* 解码                                                               */
/* ------------------------------------------------------------------ */

/** ASCII85 解码（Adobe 变体，忽略空白） */
export function ascii85Decode(input: string): Uint8Array | null {
  let s = input.replace(/[\r\n\t ]/g, '');
  if (s.startsWith('<~')) s = s.slice(2);
  if (s.endsWith('~>')) s = s.slice(0, -2);
  const bytes: number[] = [];
  let group: number[] = [];
  for (const ch of s) {
    const code = ch.charCodeAt(0);
    if (code < 33 || code > 117) return null;
    if (ch === 'z' && group.length === 0) {
      bytes.push(0, 0, 0, 0);
      continue;
    }
    group.push(code - 33);
    if (group.length === 5) {
      let v = 0;
      for (const g of group) v = v * 85 + g;
      bytes.push((v >>> 24) & 0xff, (v >>> 16) & 0xff, (v >>> 8) & 0xff, v & 0xff);
      group = [];
    }
  }
  if (group.length) {
    // 末组不足 5 位：补 84（'u'）后再取前 n-1 字节
    const pad = 5 - group.length;
    const v0 = group.reduce((acc, g) => acc * 85 + g, 0);
    let v = v0;
    for (let i = 0; i < pad; i++) v = v * 85 + 84;
    const chunk = [(v >>> 24) & 0xff, (v >>> 16) & 0xff, (v >>> 8) & 0xff, v & 0xff];
    bytes.push(...chunk.slice(0, group.length - 1));
  }
  return new Uint8Array(bytes);
}

/** uuencode 解码：每行首字符是字节数，其余按 0x20 偏移的 64 进制 */
export function uuencodeDecode(input: string): Uint8Array | null {
  const lines = input.split(/\r?\n/);
  if (!/^begin\s+\d{3}/.test(lines[0] ?? '')) return null;
  const bytes: number[] = [];
  for (const line of lines.slice(1)) {
    if (/^end\s*$/.test(line)) break;
    if (!line) continue;
    const count = line.charCodeAt(0) - 32;
    if (count <= 0) break;
    // 每 4 个字符编码 3 个字节
    let produced = 0;
    for (let i = 1; i + 3 < line.length + 1; i += 4) {
      const c = (k: number) => ((line.charCodeAt(k) - 32) & 0x3f);
      const a = c(i);
      const b = c(i + 1);
      const cc = c(i + 2);
      const d = c(i + 3);
      if (produced < count) bytes.push((a << 2) | (b >> 4));
      if (produced + 1 < count) bytes.push(((b & 0x0f) << 4) | (cc >> 2));
      if (produced + 2 < count) bytes.push(((cc & 0x03) << 6) | d);
      produced += 3;
    }
  }
  return new Uint8Array(bytes);
}

/** quoted-printable 解码为字节：`=XX` → 字节，行尾 `=` 表示软换行 */
export function quotedPrintableDecodeBytes(input: string): Uint8Array {
  const cleaned = input.replace(/=\r?\n/g, '');
  const bytes: number[] = [];
  for (let i = 0; i < cleaned.length; i++) {
    const ch = cleaned[i];
    if (ch === '=' && /^[0-9A-Fa-f]{2}$/.test(cleaned.slice(i + 1, i + 3))) {
      bytes.push(parseInt(cleaned.slice(i + 1, i + 3), 16));
      i += 2;
    } else {
      bytes.push(ch.charCodeAt(0));
    }
  }
  return new Uint8Array(bytes);
}
