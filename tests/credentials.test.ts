import { describe, expect, it } from 'vitest';
import { analyze } from '../src/core/analyze.ts';
import {
  FAKE_AWS_LONG,
  FAKE_AWS_TEMP,
  FAKE_DISCORD,
  FAKE_GITHUB_FINE,
  FAKE_GITHUB_PAT,
  FAKE_GITLAB_PAT,
  FAKE_MAILCHIMP,
  FAKE_NPM,
  FAKE_SENDGRID,
  FAKE_SLACK_BOT,
  FAKE_STRIPE,
} from '../src/shared/fake-secrets.ts';

/**
 * 密码哈希与凭证 / 密钥形态。
 *
 * 这些格式都有一个共同点：带**算法前缀或明确结构**，因此引擎应当
 * 给出确定性结论（top1 且不给字母表猜测留并列冠军），而不是「有点像」。
 */

const top = (s: string) => analyze(s).top;

describe('密码哈希（带算法标识）', () => {
  const cases: [string, string, string][] = [
    ['bcrypt $2b$12', '$2b$12$RaRaYN3SfQVsEABir2nXnO3V8RGh694/EETgcDvrcJLr0SKSNPIB2', 'hash-bcrypt'],
    ['bcrypt $2a$10', '$2a$10$N9qo8uLOickgx2ZMRZoMyeIjZAgcfl7p92ldGxad68LJZdL17lhWy', 'hash-bcrypt'],
    ['PHPass $P$', '$P$BxDfXBimLDMz9FEj3nQ8MP0hYq0jcT/', 'hash-phpass'],
    ['PHPass $H$', '$H$9IQRaTwmfeRo7ud9Fh4E2PdI0S3r.L0', 'hash-phpass'],
    ['SHA-512 Crypt', '$6$testsalt$aPPXTQUjeka46.uK0poFtCY.yjIrbpKNOtMj0MdpLLQXadkJHWzQhTnQS5QHF3uG1zwj72l7OE/TR6Xt67mKg.', 'hash-sha512crypt'],
    ['SHA-256 Crypt', '$5$testsalt$ewt8HjpVwD3NSOQSWWIm8zyRLpakbbGwspcV0NaZHL0', 'hash-sha256crypt'],
    ['MD5 Crypt', '$1$testsalt$EmD7/10XywgN2mmfnFs8J.', 'hash-md5crypt'],
    ['APR1-MD5', '$apr1$testsalt$v7AeSuT/4LKdfj/s9r5xU0', 'hash-apr1-md5'],
    ['Django PBKDF2', 'pbkdf2_sha256$260000$c2FsdA$aGFzaGFzaGFzaGFzaGFzaGFzaGFzaGFzaGFzaGFzaGFzaGFzaGFzaGFzaGFzaGFzaGFzaGFzaA=', 'hash-django-pbkdf2'],
    ['Django 旧版', 'sha256$abc$5f4dcc3b5aa765d61d8327deb882cf99', 'hash-django-legacy'],
    ['Argon2id', '$argon2id$v=19$m=65536,t=3,p=1$FBMjI4RJBhIykCgol1KEJA$2ky5GAdhT1kH4kIgPN/oERE3Taiy43vNN70a3HpiKQU', 'hash-argon2'],
    ['Drupal 7', '$S$E5Me0OndOd7wyXFhlzPhrxg0fZXhAVLN0sB4g5DiBcgLQ5tUzJcJ', 'hash-drupal7'],
    ['MySQL 5.x', '*94BDCEBE19083CE2A1F959FD02F964C7AF4CFC29', 'hash-mysql5'],
    ['加盐 MD5（hash:salt）', '5f4dcc3b5aa765d61d8327deb882cf99:1234567890abcdef', 'hash-salted'],
    ['PKCS5S2', '{PKCS5S2}NU5jQjV0VHVFYmtXZFVjS0R3c09UbFpMRm95PT0hAAAAAAAAAAAAAAAAAAAAAAAA', 'hash-pkcs5s2'],
    ['scrypt $7$', '$7$C6..../....nRiFmykMMn62$SxIhqyA0SkQFM1dimuhCTqWH4zlIFIvfF.1IzSL.Rb/', 'hash-scrypt-unix'],
  ];

  for (const [label, text, expectId] of cases) {
    it(`识别 ${label}`, () => {
      const t = top(text);
      expect(t?.id).toBe(expectId);
      expect(t?.category).toBe('hash');
      expect(t?.probability).toBeGreaterThan(0.8);
    });
  }

  it('hashcat / john 线索出现在依据里', () => {
    const t = top('$2a$10$N9qo8uLOickgx2ZMRZoMyeIjZAgcfl7p92ldGxad68LJZdL17lhWy');
    expect(t?.evidence?.join(' ')).toContain('hashcat -m 3200');
    expect(t?.evidence?.join(' ')).toContain('john --format=bcrypt');
  });
});

describe('凭证 / 令牌 / 密钥', () => {
  const cases: [string, string, string][] = [
    ['GitHub PAT', FAKE_GITHUB_PAT, 'github-token'],
    ['GitHub 细粒度', FAKE_GITHUB_FINE, 'github-fine-grained-token'],
    ['GitLab PAT', FAKE_GITLAB_PAT, 'gitlab-token'],
    ['Slack Bot', FAKE_SLACK_BOT, 'slack-token'],
    ['AWS Access Key', FAKE_AWS_LONG, 'aws-access-key'],
    ['AWS 临时', FAKE_AWS_TEMP, 'aws-access-key'],
    ['Stripe Secret', FAKE_STRIPE, 'stripe-key'],
    ['SendGrid', FAKE_SENDGRID, 'sendgrid-key'],
    ['npm', FAKE_NPM, 'npm-token'],
    ['Discord Bot', FAKE_DISCORD, 'discord-bot-token'],
    ['Mailchimp', FAKE_MAILCHIMP, 'mailchimp-key'],
    ['TOTP URI', 'otpauth://totp/Example:alice@google.com?secret=JBSWY3DPEHPK3PXP&issuer=Example', 'totp-uri'],
    ['SSH ed25519 公钥', 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIK0wmN/Cr3JXqmLW7u+g9pTh+wyqDHpSQEIQczXkVx9q r00t@my-random_host', 'ssh-public-key'],
    ['Ethereum 地址', '0x52908400098527886E0F7030069857D2E4169EE7', 'ethereum-address'],
    ['Bitcoin Bech32', 'bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq', 'bitcoin-address'],
    ['Solana 地址', '4Nd1mBQtrMJVYVfKf2PJy9NZUZdTAsp7D4xWLs4gDB4T', 'solana-address'],
    ['XRP 地址', 'rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh', 'xrp-address'],
    ['比特币 WIF', '5HueCGU8rMjxEXxiPuD5BDku4MkFqeZyd4dZ1jvhTVqvbTLvyTJ', 'bitcoin-wif'],
    ['Dogecoin 地址', 'DH5yaieqoZN36fDVciNyRueRGvGLR3mr7L', 'dogecoin-address'],
    ['age 私钥', 'AGE-SECRET-KEY-1GFPYYSJZGFPYYSJZGFPYYSJZGFPYYSJZGFPYYSJZGFPW7Q', 'age-secret-key'],
  ];

  for (const [label, text, expectId] of cases) {
    it(`识别 ${label}`, () => {
      const t = top(text);
      // Solana 公钥是 32 字节随机 Base58、没有校验和，与随机 token 无法区分：
      // 引擎把它作为 top，但概率压到 0.6 并与「普通文本」并列，不假装确定。
      if (expectId === 'solana-address') {
        const r = analyze(text);
        expect(r.top?.id).toBe('solana-address');
        expect(r.top?.probability).toBeLessThan(0.8);
        expect(r.candidates.some((c) => c.id === 'plain-text')).toBe(true);
        return;
      }
      expect(t?.id).toBe(expectId);
      expect(t?.category).toBe('credential');
    });
  }

  it('PEM 私钥 / 公钥 / 证书 / PGP 分开', () => {
    expect(top('-----BEGIN RSA PRIVATE KEY-----\nMIIEoQIBAAKCAQBYNGcp1Jm7GOGffs9wvpIsi9RKPE/a4usQyEdf8G2C0pLcOoypfG1MiOQCDDRN4HtMDoe9KTVjVnnREfmQq2k1Nk\n-----END RSA PRIVATE KEY-----')?.id).toBe('private-key-pem');
    expect(top('-----BEGIN PUBLIC KEY-----\nMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA\n-----END PUBLIC KEY-----')?.id).toBe('pem-key');
    expect(top('-----BEGIN CERTIFICATE-----\nMIIBszCCARygAwIBAgIFEDRVM3AwDQYJKoZIhvcNAQELBQAwXjELMAkGA1UE\n-----END CERTIFICATE-----')?.id).toBe('pem-certificate');
    expect(top('-----BEGIN PGP MESSAGE-----\nhQEMAyC1GdYzW5QBAQf/ZrZu\n-----END PGP MESSAGE-----')?.id).toBe('pgp-message');
  });

  it('凭证命中时不给 Base64 并列冠军', () => {
    const r = analyze(FAKE_AWS_LONG);
    expect(r.top?.id).toBe('aws-access-key');
    expect(r.candidates.some((c) => c.id === 'base64' || c.id === 'base32')).toBe(false);
  });

  it('Ethereum 地址不会被算成 SHA-1 摘要', () => {
    const r = analyze('0x52908400098527886E0F7030069857D2E4169EE7');
    expect(r.candidates.some((c) => c.id.startsWith('hash-'))).toBe(false);
  });
});

describe('解码链：确定性结构不做无意义解码', () => {
  it('凭证 / 密码哈希没有解码链（避免把 Base64 解码乱码当结果展示）', () => {
    expect(analyze(FAKE_AWS_LONG).decodeChain.length).toBe(0);
    expect(analyze('$2b$12$RaRaYN3SfQVsEABir2nXnO3V8RGh694/EETgcDvrcJLr0SKSNPIB2').decodeChain.length).toBe(0);
    expect(analyze('5d41402abc4b2a76b9719d911017c592').decodeChain.length).toBe(0);
  });

  it('真正的编码仍然产出解码链', () => {
    expect(analyze('aGVsbG8gd29ybGQ=').decodeChain[0]?.value).toContain('hello');
  });
});

describe('凭证类负向：不像凭证的串不应命中', () => {
  const negatives = [
    'the quick brown fox jumps over the lazy dog',
    'user_info_token',
    'X-Request-Signature',
    'application/json;charset=utf-8',
    'MAX_RETRY_COUNT',
    'alice@example.com',
    'SELECT * FROM users WHERE id = 1',
    'https://example.com/path/to/page',
  ];
  for (const s of negatives) {
    it(`不误报：${s.slice(0, 30)}`, () => {
      const r = analyze(s);
      expect(r.top?.category).not.toBe('credential');
    });
  }
});
