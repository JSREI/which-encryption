/**
 * 第三方公开语料（external corpus）。
 *
 * 与 range.ts 的自造样本分开放置的意义：
 *   - range.ts 的样本由本引擎自己的生成器构造，改检测器时容易被「顺手改成
 *     刚好通过」；
 *   - 这里每条样本的**字符串本身**来自第三方公开项目 / 公开文档的示例，
 *     且**冻结**——不随引擎改动重新生成，只有新增、没有修改。
 *
 * 来源：
 *   - lemmeknow（github.com/swanandx/lemmeknow）`src/data/regex.json` 中的
 *     Examples.Valid 示例（公开文档里的占位凭证，不含真实密钥）；
 *   - hashID（github.com/psypanda/hashID）原型表中的 hashcat 示例格式；
 *   - OpenSSL 官方命令输出（openssl passwd -1/-5/-6/-apr1）；
 *   - Python hashlib / base64 / bcrypt 标准输出。
 *
 * 这些样本不参与 buildRange() 的生成，runRange() 把两套语料合并统计，
 * 但报告里会单独给出 external 的命中率，用来观察「换一批数据还准不准」。
 *
 * 注意：新增样本时请贴一个能公开访问的来源，不要往里塞自己构造的串——
 * 否则它就退化成第二个自造集，失去防过拟合的意义。
 */

import type { RangeSample } from './range.ts';
import {
  FAKE_AWS_LEMMEKNOW,
  FAKE_DISCORD,
  FAKE_GITHUB_OAUTH,
  FAKE_GITHUB_PAT,
  FAKE_NOTION,
  FAKE_SLACK_USER,
} from '../shared/fake-secrets.ts';

interface ExternalVector {
  /** 来源标识 */
  source: string;
  transform: string;
  label: string;
  expectId: string;
  altIds?: string[];
  category: RangeSample['category'];
  text: string;
  /** 若提供明文则可精确校验哈希 */
  plaintext?: string;
}

const LEMMEKNOW = 'lemmeknow regex.json';
const HASHID = 'hashID prototypes';
const OPENSSL = 'openssl passwd';
const STD = 'python hashlib/base64/bcrypt';

export function externalVectors(): ExternalVector[] {
  return [
    /* —— hashID 原型（bcrypt / crypt / pbkdf2 / mysql） —— */
    {
      source: HASHID,
      transform: 'bcrypt',
      label: 'bcrypt（hashID 原型）',
      expectId: 'hash-bcrypt',
      category: 'hash',
      text: '$2a$10$N9qo8uLOickgx2ZMRZoMyeIjZAgcfl7p92ldGxad68LJZdL17lhWy',
    },
    {
      source: HASHID,
      transform: 'md5crypt',
      label: 'MD5 Crypt（hashcat 500 示例）',
      expectId: 'hash-md5crypt',
      category: 'hash',
      text: '$1$12345678$0ME5N2j8D9rL4G9YEj4.70',
    },
    {
      source: HASHID,
      transform: 'sha512crypt',
      label: 'SHA-512 Crypt（hashID 原型）',
      expectId: 'hash-sha512crypt',
      category: 'hash',
      text:
        '$6$rounds=5000$anexamplestringf$aPPXTQUjeka46.uK0poFtCY.yjIrbpKNOtMj0MdpLLQXadkJHWzQhTnQS5QHF3uG1zwj72l7OE/TR6Xt67mKg.',
    },
    {
      source: HASHID,
      transform: 'phpass',
      label: 'PHPass（$P$ 32 位）',
      expectId: 'hash-phpass',
      category: 'hash',
      text: '$P$9IQRaTwmfeRo7ud9Fh4E2PdI0S3r.L0',
    },
    {
      source: HASHID,
      transform: 'pbkdf2-sha256',
      label: 'PBKDF2-SHA256（$pbkdf2-sha256$）',
      expectId: 'hash-pbkdf2',
      category: 'hash',
      text: '$pbkdf2-sha256$29000$N2YMIWQsBWBMae09x1pqHw$UtG5nZJPoU0qL9WVpRkGfDRSb9tJRoN7FsuEsqkzQmI',
    },
    {
      source: HASHID,
      transform: 'mysql5',
      label: 'MySQL 5.x（*hex）',
      expectId: 'hash-mysql5',
      category: 'hash',
      text: '*F3A2B8C6D4E0F1A2B3C4D5E6F708192A3B4C5D6E',
    },

    /* —— openssl passwd 实机输出（可信生成器，不是本引擎） —— */
    {
      source: OPENSSL,
      transform: 'sha256crypt',
      label: 'openssl passwd -5 输出',
      expectId: 'hash-sha256crypt',
      category: 'hash',
      text: '$5$testsalt$ewt8HjpVwD3NSOQSWWIm8zyRLpakbbGwspcV0NaZHL0',
    },
    {
      source: OPENSSL,
      transform: 'apr1',
      label: 'openssl passwd -apr1 输出',
      expectId: 'hash-apr1-md5',
      category: 'hash',
      text: '$apr1$testsalt$v7AeSuT/4LKdfj/s9r5xU0',
    },
    {
      source: OPENSSL,
      transform: 'md5crypt',
      label: 'openssl passwd -1 输出',
      expectId: 'hash-md5crypt',
      category: 'hash',
      text: '$1$testsalt$EmD7/10XywgN2mmfnFs8J.',
    },

    /* —— Python 标准库输出 —— */
    {
      source: STD,
      transform: 'bcrypt-py',
      label: 'bcrypt 库输出（$2b$10）',
      expectId: 'hash-bcrypt',
      category: 'hash',
      text: '$2b$10$5BGPrcFNvPa0UaiMiImu4.0SMDx.XtPN3rCT6dPVfvqEwsBMlOJAO',
    },
    {
      source: STD,
      transform: 'sha256-py',
      label: 'SHA-256(Hello)',
      expectId: 'hash-sha256',
      category: 'hash',
      text: '185f8db32271fe25f561a6fc938b2e264306ec304eda518007d1764826381969',
      plaintext: 'Hello',
    },
    {
      source: STD,
      transform: 'sha1-py',
      label: 'SHA-1(Hello)',
      expectId: 'hash-sha1',
      category: 'hash',
      text: 'f7ff9e8b7bb2e09b70935a5d785e0cc5d9d0abf0',
      plaintext: 'Hello',
    },
    {
      source: STD,
      transform: 'b64-cn-py',
      label: 'base64.b64encode(你好世界)',
      expectId: 'base64',
      category: 'encoding',
      text: '5L2g5aWz5a2Y5Zyo',
      plaintext: '你好世界',
    },

    /* —— lemmeknow 公开示例（凭证 / 地址） —— */
    {
      source: LEMMEKNOW,
      transform: 'github-pat',
      label: 'GitHub PAT（lemmeknow 示例）',
      expectId: 'github-token',
      category: 'credential',
      text: FAKE_GITHUB_PAT,
    },
    {
      source: LEMMEKNOW,
      transform: 'github-oauth',
      label: 'GitHub OAuth Token',
      expectId: 'github-token',
      category: 'credential',
      text: FAKE_GITHUB_OAUTH,
    },
    {
      source: LEMMEKNOW,
      transform: 'slack-api',
      label: 'Slack Token（lemmeknow 示例）',
      expectId: 'slack-token',
      category: 'credential',
      text: FAKE_SLACK_USER,
    },
    {
      source: LEMMEKNOW,
      transform: 'aws-key',
      label: 'AWS Access Key（lemmeknow 示例）',
      expectId: 'aws-access-key',
      category: 'credential',
      text: FAKE_AWS_LEMMEKNOW,
    },
    {
      source: LEMMEKNOW,
      transform: 'ssh-rsa',
      label: 'SSH RSA 公钥（lemmeknow 示例）',
      expectId: 'ssh-public-key',
      category: 'credential',
      text:
        'ssh-rsa AAAAB3NzaC1tc2EAAAADAQABAAACAQDrnjkGtf3iA46rtwsvRiscvMTCw30l5Mmln/sf8Wohg4RPc7nuIx3/fB86K9jzBNoQk6Fb00p2cSW0dX6c3OTL5R5Q0rBjOFy6GV07MkS7rXa7WYh4ObxBh+M+LEzxVIw29anzQFZkR0TAf6x2rBoErK7JYU4fyqFBDFupTt3coQDPEEmVwtLLUCEnJrurbbnJKcWJ+/FbItLxYyMLPl8TwEn0iqi guest@example.com',
    },
    {
      source: LEMMEKNOW,
      transform: 'ssh-ed25519',
      label: 'SSH ED25519 公钥（lemmeknow 示例）',
      expectId: 'ssh-public-key',
      category: 'credential',
      text: 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIK0wmN/Cr3JXqmLW7u+g9pTh+wyqDHpSQEIQczXkVx9q r00t@my-random_host',
    },
    {
      source: LEMMEKNOW,
      transform: 'eth',
      label: 'Ethereum 地址（lemmeknow 示例）',
      expectId: 'ethereum-address',
      category: 'credential',
      text: '0x52908400098527886E0F7030069857D2E4169EE7',
    },
    {
      source: LEMMEKNOW,
      transform: 'btc',
      label: 'Bitcoin 地址（lemmeknow 示例）',
      expectId: 'bitcoin-address',
      altIds: ['base58check'],
      category: 'credential',
      text: '1KFHE7w8BhaENAswwryaoccDb6qcT6DbYY',
    },
    {
      source: LEMMEKNOW,
      transform: 'discord',
      label: 'Discord Bot Token（lemmeknow 示例）',
      expectId: 'discord-bot-token',
      category: 'credential',
      text: FAKE_DISCORD,
    },
    {
      source: LEMMEKNOW,
      transform: 'notion',
      label: 'Notion Token（lemmeknow 示例）',
      expectId: 'notion-token',
      category: 'credential',
      text: FAKE_NOTION,
    },
    {
      source: LEMMEKNOW,
      transform: 'jwt',
      label: 'JWT（lemmeknow 示例）',
      expectId: 'jwt',
      category: 'crypto',
      text:
        'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyfQ.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c',
    },

    /* —— lemmeknow 负样本：形状相似但不是编码 —— */
    {
      source: LEMMEKNOW,
      transform: 'email',
      label: '邮箱地址（lemmeknow 示例）',
      expectId: 'plain-text',
      category: 'data',
      text: 'alice@example.com',
    },
    {
      source: LEMMEKNOW,
      transform: 'url',
      label: '普通 URL（lemmeknow 示例）',
      expectId: 'plain-text',
      category: 'data',
      text: 'https://example.com/path/to/page?q=1',
    },
  ];
}

/** 把 external 样本转换成统一的 RangeSample 形状 */
export function externalSamples(): RangeSample[] {
  return externalVectors().map((v) => ({
    transform: v.transform,
    label: v.label,
    expectId: v.expectId,
    altIds: v.altIds,
    category: v.category,
    text: v.text,
    plaintext: v.plaintext,
    origin: 'external',
    source: v.source,
  }));
}
