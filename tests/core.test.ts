import { describe, expect, it } from 'vitest';
import { analyze } from '../src/core/analyze.ts';
import { HASH_ALGOS, digestHex } from '../src/core/hashes.ts';
import { buildDecodeChain } from '../src/core/decoders.ts';

const topId = (s: string) => analyze(s).candidates[0]?.id;

describe('哈希校验', () => {
  it('MD5 / SHA-1 / SHA-256 / SHA-512 与小写十六进制结果一致', async () => {
    expect(digestHex('md5', 'hello')).toBe('5d41402abc4b2a76b9719d911017c592');
    expect(digestHex('sha1', 'hello')).toBe('aaf4c61ddcc5e8a2dabede0f3b482cd9aea9434d');
    expect(digestHex(
      'sha256',
      'hello',
    )).toBe('2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824');
    expect(digestHex('sha512', 'hello')).toBe(
      '9b71d224bd62f3785d96d46ad3ea3d73319bfbc2890caadae2dff72519673ca72323c3d99ba5c11d7c7acc6e14b8c5da0c4663475c2e5c3adef46f73bcdec043',
    );
    expect(digestHex('sha384', 'hello')).toBe(
      '59e1748777448c69de6b800d7a33bbfb9ff1b463e44354c3553bcdb9c666fa90125a3c79f90397bdf5f6a13de828684f',
    );
    expect(digestHex('crc32', 'hello')).toBe('3610a686');
  });
});

describe('顶层识别', () => {
  it('识别 Base64', () => {
    expect(topId('aGVsbG8gd29ybGQ=')).toBe('base64');
  });
  it('识别 JWT', () => {
    const jwt =
      'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIn0.YWhvZ3NLZm9vX2Jhcg';
    expect(topId(jwt)).toBe('jwt');
  });
  it('识别 UTF-8 URL 编码', () => {
    expect(topId('%E4%BD%A0%E5%A5%BD%E4%B8%96%E7%95%8C')).toBe('url-encoded');
  });
  it('识别 GB2312 风格的百分号编码', () => {
    // escape() 时代的 URL 编码：%C4%E3%BA%C3 = 你好
    expect(topId('%C4%E3%BA%C3%CA%C0%BD%E7')).toBe('gb2312-url');
  });
  it('识别 MD5 摘要', () => {
    const r = analyze('5d41402abc4b2a76b9719d911017c592');
    // 32 位 hex 同时符合 MD4 / MD5，二者并列，且高于「hex 编码」
    expect(['hash-md5', 'hash-md4']).toContain(r.candidates[0].id);
    expect(r.candidates[0].probability).toBeGreaterThan(0.25);
  });
  it('明文校验后能精确判定算法', () => {
    const r = analyze('5d41402abc4b2a76b9719d911017c592', { plaintext: 'hello' });
    expect(r.candidates[0].id).toBe('hash-md5');
    expect(r.candidates[0].probability).toBeGreaterThan(0.9);
    expect(r.candidates[0].note).toContain('完全一致');
  });
  it('识别 UUID', () => {
    expect(topId('f81d4fae-7dec-11d0-a765-00a0c91e6bf6')).toBe('uuid');
  });
  it('识别时间戳', () => {
    expect(topId('1700000000')).toBe('timestamp');
  });
  it('纯中文文本不会误判', () => {
    const r = analyze('今天天气不错，适合出去走走。');
    expect(r.top?.id).toBe('plain-text');
  });
});

describe('解码链', () => {
  it('Base64 之后能还原明文', () => {
    const chain = buildDecodeChain('aGVsbG8gd29ybGQ=', 3);
    expect(chain.length).toBeGreaterThan(0);
    expect(chain[0].value).toContain('hello');
  });
});

describe('哈希算法列表', () => {
  it('包含常见算法', () => {
    expect(HASH_ALGOS).toContain('md5');
    expect(HASH_ALGOS).toContain('sha256');
  });
});
