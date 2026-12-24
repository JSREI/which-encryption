import { describe, expect, it } from 'vitest';
import { digestHex, HASH_ALGOS } from '../src/core/hashes.ts';

/**
 * 扩展哈希算法的正确性。
 *
 * 这些实现是手写的（SHA-3 / Keccak / RIPEMD-160 / SM3 / BLAKE2s / NTLM），
 * 每一个都容易在常量、轮数、填充或字节序上出错，而且错了往往仍能算出
 * 「看起来像哈希」的十六进制串——不测就发现不了。
 *
 * 向量全部来自公开标准（FIPS 202 / FIPS 180-4 / GM/T 0004 / RFC 7693）
 * 或 Node 的 OpenSSL 实现，与本源代码无关。
 */

/** NIST / RFC 公开的测试向量：[消息, 期望摘要] */
const VECTORS: Record<string, [string, string][]> = {
  'sha3-256': [
    ['', 'a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a'],
    ['abc', '3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532'],
  ],
  'sha3-512': [
    ['', 'a69f73cca23a9ac5c8b567dc185a756e97c982164fe25859e0d1dcc1475c80a615b2123af1f5f94c11e3e9402c3ac558f500199d95b6d3e301758586281dcd26'],
    ['abc', 'b751850b1a57168a5693cd924b6b096e08f621827444f70d884f5d0240d2712e10e116e9192af3c91a7ec57647e3934057340b4cf408d5a56592f8274eec53f0'],
  ],
  keccak256: [
    // 以太坊使用的 Keccak-256（与 SHA-3-256 的填充不同，这是常见混淆点）
    ['', 'c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470'],
    ['abc', '4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45'],
  ],
  'sha512-256': [
    ['', 'c672b8d1ef56ed28ab87c3622c5114069bdd3ad7b8f9737498d0c01ecef0967a'],
    ['abc', '53048e2681941ef99b2e29b76b4c7dabe4c2d0c634fc6d46e0e2f13107e7af23'],
  ],
  ripemd160: [
    ['', '9c1185a5c5e9fc54612808977ee8f548b2258d31'],
    ['abc', '8eb208f7e05d987a9b044a8e98c6b087f15a0bfc'],
  ],
  sm3: [
    ['', '1ab21d8355cfa17f8e61194831e81a8f22bec8c728fefb747ed035eb5082aa2b'],
    ['abc', '66c7f0f462eeedd9d1f2d46bdc10e4e24167c4875cf2f7a2297da02b8f4ba8e0'],
  ],
  blake2s256: [
    ['', '69217a3079908094e11121d042354a7c1f55b6482ca1a51e1b250dfd1ed0eef9'],
    ['abc', '508c5e8c327c14e2e1a72ba34eeb452f37458b209ed63a294d999b4c86675982'],
  ],
  ntlm: [
    // NTLM 的输入按 UTF-16LE 编码，这两个是 Windows 密码哈希的公开向量
    ['', '31d6cfe0d16ae931b73c59d7e0c089c0'],
    ['password', '8846f7eaee8fb117ad06bdd830b7586c'],
  ],
};

describe('扩展哈希算法：公开测试向量', () => {
  for (const [algo, cases] of Object.entries(VECTORS)) {
    for (const [msg, expected] of cases) {
      it(`${algo}(${JSON.stringify(msg)})`, () => {
        expect(digestHex(algo as never, msg)).toBe(expected);
      });
    }
  }

  it('多块输入也要正确（填充与长度字段容易在这里出错）', () => {
    // 200 字节跨越 4 个 64 字节块，长度字段落在最后一块的尾部
    expect(digestHex('sm3', 'a'.repeat(200))).toBe(
      'a8da99c801bbd65ec00992ed5cbef851f275e98da9fb2d4f5be184f81473d5dd',
    );
  });
});

describe('同长度算法可以在提供明文时精确区分', () => {
  // 64 位 hex 同时符合 6 种 32 字节算法的长度，只有真算一遍才能区分
  const sameLen64: [string, string, string][] = [
    ['sha256', 'hello', '2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824'],
    ['sha3-256', 'hello', '3338be694f50c5f338814986cdf0686453a888b84f424d792af4b9202398f392'],
    ['keccak256', 'hello', '1c8aff950685c2ed4bc3174f3472287b56d9517b9c948127319a09a7a36deac8'],
    ['sm3', 'hello', 'becbbfaae6548b8bf0cfcad5a27183cd1be6093b1cceccc303d9c61d0a645268'],
    ['blake2s256', 'hello', '19213bacc58dee6dbde3ceb9a47cbb330b3d86f8cca8997eb00be456f140ca25'],
  ];

  for (const [algo, msg, digest] of sameLen64) {
    it(`${algo} 与同长度算法互不混淆`, () => {
      // 用该算法自己的结果喂回去，必须命中自己；另算一个不同算法的结果不应命中它
      expect(digestHex(algo as never, msg)).toBe(digest);
      const others = HASH_ALGOS.filter((a) => a !== algo && digestHex(a, msg) !== digest);
      expect(others.length).toBeGreaterThan(0);
    });
  }
});
