import { describe, expect, it } from 'vitest';
import { analyze } from '../src/core/analyze.ts';
import { tryDecoders } from '../src/core/decoders.ts';

const topId = (s: string) => analyze(s).candidates[0]?.id;
const has = (s: string, id: string) => analyze(s).candidates.some((c) => c.id === id);

describe('常见逆向场景', () => {
  it('Base64 编码的 JSON', () => {
    const payload = Buffer.from('{"user":"admin","role":1}').toString('base64');
    expect(topId(payload)).toBe('base64');
    const dec = tryDecoders(payload).find((d) => d.decoder === 'base64');
    expect(dec?.output).toContain('"user"');
  });

  it('Hex 编码的明文', () => {
    const hex = Buffer.from('hello world').toString('hex');
    expect(topId(hex)).toBe('hex');
    expect(analyze(hex).decodeChain.length).toBeGreaterThan(0);
  });

  it('摩尔斯电码', () => {
    expect(topId('.... . .-.. .-.. ---')).toBe('morse');
  });

  it('Unicode 转义', () => {
    expect(has('\\u4e00\\u4ea6\\u4ee5\\u65af\\u5e5f', 'unicode-escape')).toBe(true);
  });

  it('HTML 实体', () => {
    expect(has('&#x4e00;&#x751f;&amp;&#x5d5f;', 'html-entities')).toBe(true);
  });

  it('二进制字符串', () => {
    const bin = '01001000 01100101 01101100 01101100 01101111'.replace(/ /g, '');
    expect(topId(bin)).toBe('binary-string');
    expect(analyze(bin).attempts.some((a) => a.decoderOutput.includes('Hello'))).toBe(true);
    expect(analyze(bin).decodeChain[0]?.value).toBe('Hello');
  });
});

describe('加密结构', () => {
  it('Base58Check 比特币地址', () => {
    // 1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa（创世区块地址）
    const r = analyze('1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa');
    expect(r.candidates.some((c) => c.id === 'base58check')).toBe(true);
    expect(r.candidates[0].probability).toBeGreaterThan(0.5);
  });

  it('AES 形态 Base64（32 字节）', () => {
    // 16 字节 IV + 1 块密文 = 32 字节，解码后 32 字节
    const b64 = Buffer.from(new Uint8Array(32).fill(7)).toString('base64');
    const r = analyze(b64);
    expect(r.candidates.some((c) => c.id === 'base64' || c.id === 'aes-cbc')).toBe(true);
  });

  it('PEM 公钥', () => {
    const pem = '-----BEGIN PUBLIC KEY-----\nMIIBIjANBgkq\n-----END PUBLIC KEY-----';
    expect(topId(pem)).toBe('pem-key');
  });

  it('JWT alg=none 会被标记', () => {
    const h = Buffer.from('{"alg":"none","typ":"JWT"}').toString('base64url');
    const p = Buffer.from('{"sub":"123"}').toString('base64url');
    const r = analyze(`${h}.${p}.`);
    expect(r.top?.id).toBe('jwt');
    expect(r.top?.evidence?.join(' ')).toContain('alg=none');
  });
});

describe('边界与稳定性', () => {
  it('空字符串不崩溃', () => {
    const r = analyze('');
    expect(r.candidates.length).toBe(0);
    expect(r.meta.trimmedLength).toBe(0);
  });

  it('普通英文句子不被误判为密文', () => {
    const r = analyze('the quick brown fox jumps over the lazy dog');
    expect(r.top?.id).toBe('plain-text');
  });

  it('非常长的字符串仍然能给出结果', () => {
    const long = Buffer.from('a'.repeat(2000)).toString('base64');
    const r = analyze(long);
    expect(r.top).not.toBeNull();
  });

  it('纯数字短串识别为数字而不是 Base64', () => {
    expect(topId('1234567890')).not.toBe('base64');
  });

  it('多行 Base64 能解码', () => {
    const b64 = Buffer.from('hello hello hello').toString('base64');
    const wrapped = b64.replace(/(.{20})/g, '$1\n');
    expect(analyze(wrapped).candidates.some((c) => c.id === 'base64')).toBe(true);
  });
});

describe('概率一致性', () => {
  it('每个结果的概率总和为 1', () => {
    for (const input of [
      'aGVsbG8gd29ybGQ=',
      '5d41402abc4b2a76b9719d911017c592',
      'f81d4fae-7dec-11d0-a765-00a0c91e6bf6',
      '%C4%E3%BA%C3',
      'hello',
    ]) {
      const r = analyze(input);
      const sum = r.candidates.reduce((a, c) => a + c.probability, 0);
      expect(Math.abs(sum - 1)).toBeLessThan(0.001);
    }
  });
});

describe('误报回归', () => {
  const topId = (s: string) => analyze(s).top?.id;

  it('CSS 颜色值不应被当作 Base64', () => {
    expect(topId('#1e3a8a')).toBe('plain-text');
  });

  it('短 hex 片段不应被当作 Base64', () => {
    expect(topId('02f0a3')).toBe('plain-text');
  });

  it('HTTP 头名 / 标识符不应被当作 Base64URL 片段', () => {
    expect(topId('X-Request-Signature')).toBe('plain-text');
    expect(topId('X-Auth-Token')).toBe('plain-text');
  });

  it('纯 0/1 串只命中二进制，不同时命中 hex', () => {
    const r = analyze('0011000100110010');
    expect(r.top?.id).toBe('binary-string');
    expect(r.candidates.some((c) => c.id === 'hex')).toBe(false);
  });

  it('纯数字串不会被算成哈希摘要', () => {
    const r = analyze('12345678901234567890123456789012');
    expect(r.candidates.some((c) => c.id.startsWith('hash-'))).toBe(false);
  });
});

describe('短串合法 Base64', () => {
  it('带填充的单字节 Base64 能识别', () => {
    expect(analyze('MA==').top?.id).toBe('base64');
  });

  it('短 Base64 能识别', () => {
    expect(analyze('AQAB').top?.id).toBe('base64');
  });
});
