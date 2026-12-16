import { describe, expect, it } from 'vitest';
import { analyze } from '../src/core/analyze.ts';
import {
  ascii85Decode,
  detectAscii85,
  detectHttpBasic,
  detectQuotedPrintable,
  detectUuencode,
  quotedPrintableDecodeBytes,
  uuencodeDecode,
} from '../src/core/detect/special-encoding.ts';
import { buildContext } from '../src/core/context.ts';

/**
 * 老式 / MIME 编码的识别与解码。
 *
 * 这些格式都有明确的头尾或固定转义（`<~ ~>`、`begin/end`、`=XX`、`data:`），
 * 属于确定性结构，不应该靠字母表猜测。
 */

describe('特殊编码检测', () => {
  it('Adobe ASCII85（<~ ~>）', () => {
    const ctx = buildContext('<~BOu!rD]j7BEbo7~>');
    expect(detectAscii85(ctx)[0]?.id).toBe('ascii85');
    expect(analyze('<~BOu!rD]j7BEbo7~>').top?.id).toBe('ascii85');
  });

  it('裸 ASCII85 不做猜测（避免把普通符号串误判）', () => {
    // 裸字符集与随机 token / URL / SQL 片段的字符集重合，任何启发式都会误报
    expect(analyze('SELECT * FROM users WHERE id = 1').top?.id).toBe('plain-text');
    expect(analyze('https://example.com/a/b?id=1').top?.id).toBe('plain-text');
  });

  it('uuencode（begin/end）', () => {
    const text = 'begin 644 test.bin\n#86)C\n`\nend';
    const ctx = buildContext(text);
    expect(detectUuencode(ctx)[0]?.id).toBe('uuencode');
    expect(analyze(text).top?.id).toBe('uuencode');
  });

  it('quoted-printable（=XX）', () => {
    const ctx = buildContext('=E4=BD=A0=E5=A5=BD');
    expect(detectQuotedPrintable(ctx)[0]?.id).toBe('quoted-printable');
    expect(analyze('=E4=BD=A0=E5=A5=BD').top?.id).toBe('quoted-printable');
    // 与 URL 编码（%XX）区分
    expect(analyze('%E4%BD%A0%E5%A5%BD').top?.id).toBe('url-encoded');
  });

  it('Data URI', () => {
    expect(analyze('data:image/png;base64,iVBORw0KGgo=').top?.id).toBe('data-uri');
  });

  it('HTTP Basic 认证头（含 user:pass）', () => {
    const text = 'Basic dXNlcjpwYXNzd29yZA==';
    expect(detectHttpBasic(buildContext(text))[0]?.id).toBe('http-basic');
    expect(analyze(text).top?.id).toBe('http-basic');
  });

  it('普通文本不会被判成 Basic 认证', () => {
    expect(analyze('Basic authentication is required').top?.id).toBe('plain-text');
  });
});

describe('特殊编码解码', () => {
  it('ASCII85 解码（与 Python base64.a85encode 对齐）', () => {
    expect(new TextDecoder().decode(ascii85Decode('<~BOu!rD]j7BEbo7~>')!)).toBe('hello world');
    expect(new TextDecoder().decode(ascii85Decode('BOu!rD]j7BEbo7')!)).toBe('hello world');
  });

  it('uuencode 解码', () => {
    const text = 'begin 666 test\n+:&5L;&\\@=V]R;&0 \n \nend\n';
    expect(new TextDecoder().decode(uuencodeDecode(text)!)).toBe('hello world');
  });

  it('quoted-printable 解码', () => {
    expect(new TextDecoder().decode(quotedPrintableDecodeBytes('=E4=BD=A0=E5=A5=BD=21'))).toBe('你好!');
  });

  it('解码链在 ASCII85 / uuencode 后停止', () => {
    const a85 = analyze('<~BOu!rD]j7BEbo7~>');
    expect(a85.decodeChain).toHaveLength(1);
    expect(a85.decodeChain[0].name).toContain('ASCII85');
    const uu = analyze('begin 666 test\n+:&5L;&\\@=V]R;&0 \n \nend\n');
    expect(uu.decodeChain).toHaveLength(1);
    expect(uu.decodeChain[0].name).toContain('uuencode');
  });
});
