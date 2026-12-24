/**
 * 靶场用「已知明文」生成器。
 *
 * 目的：构造被编码 / 加密 / 哈希后的字符串，并知道它们的真值，
 * 从而量化识别引擎的命中率、误报率与排序质量。
 *
 * 这里只实现 Node 环境可用的部分（用 node:crypto 做标准哈希校验）；
 * 靶场本身只在测试与本地评估中运行，不进入浏览器产物。
 */

import { createHash } from 'node:crypto';
import { gb2312Encode } from '../core/gb2312.ts';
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
} from '../shared/fake-secrets.ts';

/** 一条靶场样本：原始明文 + 实际使用的变换 + 生成的字符串 */
export interface RangeSample {
  /** 稳定标识，如 "base64" */
  transform: string;
  /** 展示名，如 "Base64（标准）" */
  label: string;
  /** 预期 top 候选的 id（引擎的稳定 id） */
  expectId: string;  /** 该样本属于哪类，便于分项统计 */
  category: 'encoding' | 'hash' | 'crypto' | 'data' | 'credential';
  /** 编码 / 加密后的字符串 */
  text: string;
  /** 生成时的明文（哈希类可用于校验） */
  plaintext?: string;
  /** 允许并列的预期 id（例如 MD5 与 MD4 同长） */
  altIds?: string[];
  /** 备注，例如「MSVC 风格 base64」 */
  note?: string;
  /** 样本来源：自造 / 第三方公开语料 */
  origin?: 'self' | 'external';
  /** 第三方来源说明 */
  source?: string;
}

/* ------------------------------------------------------------------ */
/* 编码类                                                              */
/* ------------------------------------------------------------------ */

function b64(buf: Buffer | string): string {
  return Buffer.from(buf).toString('base64');
}

function base64Url(buf: Buffer | string): string {
  return Buffer.from(buf).toString('base64url');
}

function hex(buf: Buffer | string): string {
  return Buffer.from(buf).toString('hex');
}

/** 标准 Base64 */
function smpBase64(payload = 'The quick brown fox 敏捷的狐狸'): RangeSample {
  return {
    transform: 'base64',
    label: 'Base64（标准，含中文）',
    expectId: 'base64',
    category: 'encoding',
    text: b64(payload),
    plaintext: payload,
  };
}

/** 带换行折行的 Base64（MIME 风格） */
function smpBase64Wrapped(payload = 'data: ' + 'x'.repeat(80)): RangeSample {
  const raw = b64(payload);
  return {
    transform: 'base64-wrapped',
    label: 'Base64（MIME 折行）',
    expectId: 'base64',
    category: 'encoding',
    text: raw.replace(/(.{48})/g, '$1\n'),
    plaintext: payload,
  };
}

/** URL-safe Base64 */
function smpBase64Url(payload = '{"uid":10086,"exp":1700000000}'): RangeSample {
  return {
    transform: 'base64url',
    label: 'Base64URL（JWT 风格载荷）',
    expectId: 'base64',
    category: 'encoding',
    text: base64Url(payload),
    plaintext: payload,
    altIds: ['base64url-segment'],
  };
}

/** 十六进制编码 */
function smpHex(payload = 'Hello World! 你好'): RangeSample {
  return {
    transform: 'hex',
    label: 'Hex 编码（UTF-8）',
    expectId: 'hex',
    category: 'encoding',
    text: hex(payload),
    plaintext: payload,
  };
}

/** Base32 */
function smpBase32(payload = 'hello base32 world'): RangeSample {
  const bytes = Buffer.from(payload);
  const alpha = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
  let out = '';
  for (let i = 0; i < bytes.length; i += 5) {
    const chunk = bytes.subarray(i, i + 5);
    const n = chunk.length;
    const bits =
      ((chunk[0] ?? 0) << 32) >>> 0 |
      ((chunk[1] ?? 0) << 24) |
      ((chunk[2] ?? 0) << 16) |
      ((chunk[3] ?? 0) << 8) |
      (chunk[4] ?? 0);
    const count = [0, 1, 3, 4, 6, 8][n];
    for (let k = 0; k < count; k++) {
      out += alpha[(bits >>> (35 - 5 * k)) & 31];
    }
    out += '='.repeat([0, 6, 4, 3, 1][n]);
  }
  return {
    transform: 'base32',
    label: 'Base32（RFC 4648）',
    expectId: 'base32',
    category: 'encoding',
    text: out,
    plaintext: payload,
  };
}

/** URL 百分号编码（UTF-8） */
function smpUrlUtf8(payload = 'name=张三&city=上海'): RangeSample {
  return {
    transform: 'url-utf8',
    label: 'URL 编码（UTF-8）',
    expectId: 'url-encoded',
    category: 'encoding',
    text: encodeURIComponent(payload),
    plaintext: payload,
  };
}

/** 老式 escape() / GB2312 百分号编码 */
function smpUrlGb2312(payload = '你好世界'): RangeSample {
  const bytes = gb2312Encode(payload);
  if (!bytes) throw new Error('GB2312 编码失败');
  return {
    transform: 'url-gb2312',
    label: 'URL 编码（GB2312）',
    expectId: 'gb2312-url',
    category: 'encoding',
    text: bytes.map((b) => '%' + b.toString(16).padStart(2, '0').toUpperCase()).join(''),
    plaintext: payload,
  };
}

/** GB2312 8 位数字拼接（每个双字节值一位不减地补零到 8 位） */
function smpGb2312Digits(payload = '测试数据'): RangeSample {
  const bytes = gb2312Encode(payload);
  if (!bytes) throw new Error('GB2312 编码失败');
  let text = '';
  for (let i = 0; i < bytes.length; i += 2) {
    const hi = bytes[i] ?? 0;
    const lo = bytes[i + 1] ?? 0;
    text += (hi * 256 + lo).toString().padStart(8, '0');
  }
  return {
    transform: 'gb2312-digits',
    label: 'GB2312（8 位数字）',
    expectId: 'gb2312-decimal',
    category: 'encoding',
    text,
    plaintext: payload,
  };
}

/** HTML 实体 */
function smpHtmlEntities(payload = '<div class="a">中文 & more</div>'): RangeSample {
  let text = '';
  for (const ch of payload) {
    const cp = ch.codePointAt(0)!;
    if (ch === '&') text += '&amp;';
    else if (ch === '<') text += '&lt;';
    else if (ch === '>') text += '&gt;';
    else if (ch === '"') text += '&quot;';
    else if (cp > 0x7f) text += `&#x${cp.toString(16)};`;
    else text += ch;
  }
  return {
    transform: 'html-entities',
    label: 'HTML 实体',
    expectId: 'html-entities',
    category: 'encoding',
    text,
    plaintext: payload,
  };
}

/** Unicode 转义 */
function smpUnicodeEscapes(payload = '你好，世界'): RangeSample {
  let text = '';
  for (const ch of payload) {
    text += '\\u' + ch.codePointAt(0)!.toString(16).padStart(4, '0');
  }
  return {
    transform: 'unicode-escape',
    label: 'Unicode 转义（\\uXXXX）',
    expectId: 'unicode-escape',
    category: 'encoding',
    text,
    plaintext: payload,
  };
}

/** 二进制字符串 */
function smpBinary(payload = 'Flag{bin}'): RangeSample {
  const bytes = Buffer.from(payload);
  let text = '';
  for (const b of bytes) text += b.toString(2).padStart(8, '0');
  return {
    transform: 'binary',
    label: '二进制字符串',
    expectId: 'binary-string',
    category: 'encoding',
    text,
    plaintext: payload,
  };
}

/** 摩尔斯电码 */
function smpMorse(payload = 'SOS HELLO WORLD'): RangeSample {
  const table: Record<string, string> = {
    A: '.-', B: '-...', C: '-.-.', D: '-..', E: '.', F: '..-.', G: '--.', H: '....',
    I: '..', J: '.---', K: '-.-', L: '.-..', M: '--', N: '-.', O: '---', P: '.--.',
    Q: '--.-', R: '.-.', S: '...', T: '-', U: '..-', V: '...-', W: '.--', X: '-..-',
    Y: '-.--', Z: '--..', ' ': '/',
  };
  const text = [...payload]
    .map((ch) => table[ch.toUpperCase()] ?? '')
    .join(' ')
    .replace(/\/ /g, '/ ');
  return {
    transform: 'morse',
    label: '摩尔斯电码',
    expectId: 'morse',
    category: 'encoding',
    text,
    plaintext: payload,
  };
}

/** 多层嵌套：Base64(Hex(明文)) */
function smpDoubleEncoded(payload = 'deep nesting'): RangeSample {
  return {
    transform: 'base64-of-hex',
    label: 'Base64(Hex(明文)) 双层',
    expectId: 'base64',
    category: 'encoding',
    text: b64(hex(payload)),
    plaintext: payload,
    note: '解码链应能走到第二层',
  };
}

/** ASCII 十进制（每个字符三位 ASCII 码，整串可用固定宽度还原） */
function smpAsciiDecimal(payload = 'Hi there'): RangeSample {
  let text = '';
  for (const ch of payload) text += ch.codePointAt(0)!.toString().padStart(3, '0');
  return {
    transform: 'ascii-decimal',
    label: 'ASCII 十进制',
    expectId: 'ascii-decimal',
    category: 'encoding',
    text,
    plaintext: payload,
  };
}

/* ------------------------------------------------------------------ */
/* 哈希类                                                              */
/* ------------------------------------------------------------------ */

function hashSample(algorithm: string, plaintext: string, expectId: string): RangeSample {
  const text = createHash(algorithm).update(plaintext).digest('hex');
  return {
    transform: `hash-${expectId}`,
    label: `${algorithm.toUpperCase()} 摘要`,
    expectId,
    category: 'hash',
    text,
    plaintext,
    // 32 字符同时是 MD4 / MD5
    altIds: expectId === 'hash-md5' ? ['hash-md4'] : undefined,
  };
}

/* ------------------------------------------------------------------ */
/* 加密 / 令牌类                                                       */
/* ------------------------------------------------------------------ */

/** JWT（music 命名空间签名段为伪签名，仅用于形态识别） */
function smpJwt(alg = 'HS256', payload: Record<string, unknown> = { sub: '1', name: 'admin', iat: 1700000000 }): RangeSample {
  const header = base64Url(JSON.stringify({ alg, typ: 'JWT' }));
  const body = base64Url(JSON.stringify(payload));
  const sig = base64Url(Buffer.from('fake-signature-for-shape-testing'));
  return {
    transform: 'jwt',
    label: `JWT（${alg}）`,
    expectId: 'jwt',
    category: 'crypto',
    text: `${header}.${body}.${sig}`,
  };
}

/** 形态上像 AES-CBC 的 Base64：16 字节 IV + 32 字节密文 */
function smpAesCbc(): RangeSample {
  const bytes = Buffer.alloc(48);
  for (let i = 0; i < bytes.length; i++) bytes[i] = (i * 37 + 11) % 256;
  return {
    transform: 'aes-cbc-shape',
    label: 'AES-CBC 形态（Base64）',
    expectId: 'base64-digest',
    category: 'crypto',
    text: b64(bytes),
    note: '16 字节 IV + 2 个块；引擎应能以 base64 / aes-cbc / 摘要封装识别',
    altIds: ['base64', 'aes-cbc', 'base64-digest'],
  };
}

/** PEM 公钥 */
function smpPem(): RangeSample {
  return {
    transform: 'pem',
    label: 'PEM 公钥',
    expectId: 'pem-key',
    category: 'crypto',
    text: '-----BEGIN PUBLIC KEY-----\nMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA\n-----END PUBLIC KEY-----',
  };
}

/* ------------------------------------------------------------------ */
/* 密码哈希 / 凭证类                                                    */
/* ------------------------------------------------------------------ */

function passwordSample(transform: string, label: string, expectId: string, text: string): RangeSample {
  return { transform, label, expectId, category: 'hash', text };
}

function credentialSample(transform: string, label: string, expectId: string, text: string): RangeSample {
  return { transform, label, expectId, category: 'credential', text };
}

/* ------------------------------------------------------------------ */
/* 数据类                                                              */
/* ------------------------------------------------------------------ */

function smpUuid(): RangeSample {
  return {
    transform: 'uuid',
    label: 'UUID v4',
    expectId: 'uuid',
    category: 'data',
    text: 'f81d4fae-7dec-41d0-a765-00a0c91e6bf6',
  };
}

function smpTimestamp(): RangeSample {
  return {
    transform: 'timestamp',
    label: 'Unix 时间戳（秒）',
    expectId: 'timestamp',
    category: 'data',
    text: '1700000000',
  };
}

function smpBase58Check(): RangeSample {
  return {
    transform: 'base58check',
    label: '比特币地址（Base58Check）',
    expectId: 'base58check',
    category: 'data',
    text: '1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa',
  };
}

/** 负面样本：不该被识别为任何编码/加密 */
export interface NegativeSample {
  label: string;
  text: string;
  /** 允许的 top 类别 */
  expectedCategory: 'data';
}

export interface RangeDefinition {
  name: string;
  description: string;
  positives: RangeSample[];
  negatives: NegativeSample[];
}

/** 完整靶场定义（确定性生成） */
export function buildRange(): RangeDefinition {
  const positives: RangeSample[] = [
    smpBase64(),
    smpBase64Wrapped(),
    smpBase64Url(),
    smpHex(),
    smpBase32(),
    smpUrlUtf8(),
    smpUrlGb2312(),
    smpGb2312Digits(),
    smpHtmlEntities(),
    smpUnicodeEscapes(),
    smpBinary(),
    smpMorse(),
    smpDoubleEncoded(),
    smpAsciiDecimal(),
    hashSample('md5', 'hello', 'hash-md5'),
    hashSample('sha1', 'hello', 'hash-sha1'),
    hashSample('sha256', 'hello', 'hash-sha256'),
    hashSample('sha384', 'hello', 'hash-sha384'),
    hashSample('sha512', 'hello', 'hash-sha512'),

    // —— 密码哈希（带算法标识的确定性结构）——
    passwordSample('bcrypt', 'bcrypt（$2b$12）', 'hash-bcrypt', '$2b$12$RaRaYN3SfQVsEABir2nXnO3V8RGh694/EETgcDvrcJLr0SKSNPIB2'),
    passwordSample('phpass', 'PHPass（WordPress）', 'hash-phpass', '$P$BxDfXBimLDMz9FEj3nQ8MP0hYq0jcT/'),
    passwordSample('sha512crypt', 'SHA-512 Crypt（shadow）', 'hash-sha512crypt', '$6$testsalt$aPPXTQUjeka46.uK0poFtCY.yjIrbpKNOtMj0MdpLLQXadkJHWzQhTnQS5QHF3uG1zwj72l7OE/TR6Xt67mKg.'),
    passwordSample('sha256crypt', 'SHA-256 Crypt', 'hash-sha256crypt', '$5$testsalt$ewt8HjpVwD3NSOQSWWIm8zyRLpakbbGwspcV0NaZHL0'),
    passwordSample('md5crypt', 'MD5 Crypt（$1$）', 'hash-md5crypt', '$1$testsalt$EmD7/10XywgN2mmfnFs8J.'),
    passwordSample('apr1', 'Apache APR1-MD5', 'hash-apr1-md5', '$apr1$testsalt$v7AeSuT/4LKdfj/s9r5xU0'),
    passwordSample('django-pbkdf2', 'Django PBKDF2-SHA256', 'hash-django-pbkdf2', 'pbkdf2_sha256$260000$c2FsdA$aGFzaGFzaGFzaGFzaGFzaGFzaGFzaGFzaGFzaGFzaGFzaGFzaGFzaGFzaGFzaGFzaGFzaGFzaA='),
    passwordSample('argon2id', 'Argon2id', 'hash-argon2', '$argon2id$v=19$m=65536,t=3,p=1$FBMjI4RJBhIykCgol1KEJA$2ky5GAdhT1kH4kIgPN/oERE3Taiy43vNN70a3HpiKQU'),
    passwordSample('drupal7', 'Drupal 7（$S$）', 'hash-drupal7', '$S$E5Me0OndOd7wyXFhlzPhrxg0fZXhAVLN0sB4g5DiBcgLQ5tUzJcJ'),
    passwordSample('mysql5', 'MySQL 5.x（*hex）', 'hash-mysql5', '*94BDCEBE19083CE2A1F959FD02F964C7AF4CFC29'),
    passwordSample('salted-md5', '加盐 MD5（hash:salt）', 'hash-salted', '5f4dcc3b5aa765d61d8327deb882cf99:1234567890abcdef'),

    // —— 凭证 / Token / 密钥 ——
    credentialSample('github-pat', 'GitHub PAT（ghp_）', 'github-token', FAKE_GITHUB_PAT),
    credentialSample('gitlab-pat', 'GitLab PAT（glpat-）', 'gitlab-token', FAKE_GITLAB_PAT),
    credentialSample('github-fine', 'GitHub 细粒度 Token', 'github-fine-grained-token', FAKE_GITHUB_FINE),
    credentialSample('slack-bot', 'Slack Bot Token', 'slack-token', FAKE_SLACK_BOT),
    credentialSample('aws-access', 'AWS Access Key ID', 'aws-access-key', FAKE_AWS_LONG),
    credentialSample('aws-temp', 'AWS 临时密钥（ASIA）', 'aws-access-key', FAKE_AWS_TEMP),
    credentialSample('stripe-secret', 'Stripe Secret Key', 'stripe-key', FAKE_STRIPE),
    credentialSample('sendgrid', 'SendGrid API Key', 'sendgrid-key', FAKE_SENDGRID),
    credentialSample('npm-token', 'npm Token', 'npm-token', FAKE_NPM),
    credentialSample('discord-bot', 'Discord Bot Token', 'discord-bot-token', FAKE_DISCORD),
    credentialSample('mailchimp', 'Mailchimp Key', 'mailchimp-key', FAKE_MAILCHIMP),
    credentialSample('totp', 'TOTP URI', 'totp-uri', 'otpauth://totp/Example:alice@google.com?secret=JBSWY3DPEHPK3PXP&issuer=Example'),
    credentialSample('ssh-ed25519', 'SSH 公钥（ed25519）', 'ssh-public-key', 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIK0wmN/Cr3JXqmLW7u+g9pTh+wyqDHpSQEIQczXkVx9q r00t@my-random_host'),
    credentialSample('pem-public', 'PEM 公钥', 'pem-key', '-----BEGIN PUBLIC KEY-----\nMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA\n-----END PUBLIC KEY-----'),
    credentialSample('pem-private', 'PEM 私钥', 'private-key-pem', '-----BEGIN RSA PRIVATE KEY-----\nMIIEoQIBAAKCAQBYNGcp1Jm7GOGffs9wvpIsi9RKPE/a4usQyEdf8G2C0pLcOoypfG1MiOQCDDRN4HtMDoe9KTVjVnnREfmQq2k1Nk\n-----END RSA PRIVATE KEY-----'),
    credentialSample('ethereum', 'Ethereum 地址', 'ethereum-address', '0x52908400098527886E0F7030069857D2E4169EE7'),
    credentialSample('bitcoin-bech32', 'Bitcoin Bech32 地址', 'bitcoin-address', 'bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq'),
    credentialSample('solana', 'Solana 地址', 'solana-address', '4Nd1mBQtrMJVYVfKf2PJy9NZUZdTAsp7D4xWLs4gDB4T'),

    smpJwt(),
    smpJwt('RS256'),
    smpAesCbc(),
    smpPem(),
    smpUuid(),
    smpTimestamp(),
    smpBase58Check(),

    // —— 边界与短样本 ——
    { transform: 'base64-min', label: '最短 Base64（单字节）', expectId: 'base64', category: 'encoding', text: 'MA==', plaintext: '0' },
    { transform: 'base64-nopad', label: 'Base64（无填充）', expectId: 'base64', category: 'encoding', text: 'aGVsbG8', plaintext: 'hello' },
    { transform: 'hex-upper', label: 'Hex（大写）', expectId: 'hex', category: 'encoding', text: '48656C6C6F', plaintext: 'Hello' },
    { transform: 'url-plus', label: 'URL 编码（含 + 号）', expectId: 'url-encoded', category: 'encoding', text: '%E4%BD%A0%E5%A5%BD+world', plaintext: '你好 world' },
    { transform: 'html-named', label: 'HTML 命名实体', expectId: 'html-entities', category: 'encoding', text: '&lt;html&gt;&amp;&quot;&#39;&lt;/html&gt;', plaintext: '<html>&"' },
    { transform: 'unicode-braces', label: 'Unicode 码点转义', expectId: 'unicode-escape', category: 'encoding', text: '\\u{4f60}\\u{597d}', plaintext: '你好' },
    { transform: 'binary-multiline', label: '二进制（折行）', expectId: 'binary-string', category: 'encoding', text: '01001000 01100101 01101100 01101100 01101111', plaintext: 'Hello' },
    { transform: 'morse-sos', label: '摩尔斯 SOS', expectId: 'morse', category: 'encoding', text: '... --- ...', plaintext: 'SOS' },
    { transform: 'base64-of-url', label: 'Base64(URL 编码(明文))', expectId: 'base64', category: 'encoding', text: b64(encodeURIComponent('name=张三')), plaintext: 'name=张三', note: '双层编码' },

    // —— 哈希：带盐 / 大写 / 带前缀 ——
    {...hashSample('md5', '123456', 'hash-md5'), transform: 'hash-md5-common', label: 'MD5（常见弱口令）'},
    { transform: 'hash-md5-upper', label: 'MD5（大写）', expectId: 'hash-md5', category: 'hash', text: createHash('md5').update('ABC').digest('hex').toUpperCase(), plaintext: 'ABC', altIds: ['hash-md4'] },
    {...hashSample('sha224', 'hello', 'hash-sha224'), transform: 'hash-sha224', label: 'SHA-224 摘要'},
    { transform: 'hash-crc32', label: 'CRC32', expectId: 'hash-crc32', category: 'hash', text: '3610a686', plaintext: 'hello' },
    { transform: 'hash-b64-md5', label: 'Base64 包装的 MD5', expectId: 'base64-digest', category: 'hash', text: b64(createHash('md5').update('hello').digest()), plaintext: 'hello' },
  ];

  const negatives: NegativeSample[] = [
    { label: '普通中文句子', text: '今天天气不错，适合出去走走。', expectedCategory: 'data' },
    { label: '普通英文句子', text: 'the quick brown fox jumps over the lazy dog', expectedCategory: 'data' },
    { label: 'HTTP 头名', text: 'X-Request-Signature', expectedCategory: 'data' },
    { label: 'CSS 颜色值', text: '#1e3a8a', expectedCategory: 'data' },
    { label: '变量名', text: 'getUserInfoByToken', expectedCategory: 'data' },
    { label: '短数字 ID', text: '84021', expectedCategory: 'data' },
    { label: '驼峰变量名', text: 'getUserNameByToken', expectedCategory: 'data' },
    { label: '纯英文单词', text: 'authentication', expectedCategory: 'data' },
    { label: '带下划线的标识符', text: 'user_info_token', expectedCategory: 'data' },
    { label: 'URL 片段', text: 'https://example.com/path/to/page', expectedCategory: 'data' },
    { label: '版本号', text: 'v2.1.0-beta3', expectedCategory: 'data' },
    { label: '日期', text: '2026-12-12', expectedCategory: 'data' },
    { label: '手机号', text: '13800138000', expectedCategory: 'data' },
    { label: '两句中文', text: '这是一段普通的中文说明文字，不是任何编码。', expectedCategory: 'data' },
    { label: '英文短语', text: 'please enter your username and password', expectedCategory: 'data' },
    { label: 'CSS 规则片段', text: 'color: #fff; background: #1e3a8a;', expectedCategory: 'data' },
    { label: '短 symbol', text: '=>', expectedCategory: 'data' },
    { label: '两个字母', text: 'AB', expectedCategory: 'data' },
    // —— 新检测器上线后仍需保持「不误报」的负样本 ——
    { label: 'AWS 区域名（形似全局 ID）', text: 'us-east-1', expectedCategory: 'data' },
    { label: 'Jira 工单号', text: 'PROJ-1234', expectedCategory: 'data' },
    { label: 'Base64 字母表里的普通单词', text: 'Authentication', expectedCategory: 'data' },
    { label: 'MIME 类型', text: 'application/json;charset=utf-8', expectedCategory: 'data' },
    { label: '带点号的版本标签', text: 'release-2.0.1', expectedCategory: 'data' },
    { label: '16 位数字订单号', text: '20261213142201', expectedCategory: 'data' },
    { label: '普通邮箱（不是凭证）', text: 'alice@example.com', expectedCategory: 'data' },
    { label: '带下划线的常量名', text: 'MAX_RETRY_COUNT', expectedCategory: 'data' },
    { label: '普通 SQL 片段', text: 'SELECT * FROM users WHERE id = 1', expectedCategory: 'data' },
    { label: 'HTML 标签文本', text: '<span class="label">用户名</span>', expectedCategory: 'data' },
    { label: '普通 URL 查询串', text: 'q=hello&page=2', expectedCategory: 'data' },
    { label: 'git 短哈希（7 位）', text: 'a1b2c3d', expectedCategory: 'data' },
  ];

  return {
    name: 'which-encryption 靶场',
    description: '确定性生成的编码/哈希/加密样本 + 对真值的预期',
    positives,
    negatives,
  };
}

/**
 * 独立验证集：样本来自 Python hashlib / base64 等标准库的输出，
 * 或来自常见真实口令，而不是用本引擎自己的生成器构造。
 * 用来检查靶场是否只是「对着自己造的样本过拟合」。
 */
export interface IndependentVector {
  label: string;
  text: string;
  expectId: string;
  altIds?: string[];
  plaintext?: string;
}

export function independentVectors(): IndependentVector[] {
  return [
    { label: 'MD5(admin123)', text: '0192023a7bbd73250516f069df18b500', expectId: 'hash-md5', altIds: ['hash-md4'], plaintext: 'admin123' },
    { label: 'SHA-1(password123)', text: 'cbfdac6008f9cab4083784cbd1874f76618d2a97', expectId: 'hash-sha1', plaintext: 'password123' },
    { label: 'SHA-256(correct horse…)', text: 'c4bbcb1fbec99d65bf59d85c8cb62ee2db963f0fe106f483d9afa73bd4e39a8a', expectId: 'hash-sha256' },
    { label: 'SHA-384(secret)', text: '58a775ba4112be3005ae4407ce757d88fda71d40497bb8026ecac54d4e3ffc7232ce8de3ab5acb30ae39760fee7c53ed', expectId: 'hash-sha384' },
    { label: 'SHA-512(letmein)', text: 'adfb6dd1ab1238afc37acd8ca24c1279f8d46f61907dd842faab35b0cc41c6e8ad84cbdbef4964b8334c22c4985c2387d53bc47e6c3d0940ac962f521a127d9f', expectId: 'hash-sha512' },
    { label: 'Base64(逆向分析)', text: '6YCG5ZCR5YiG5p6Q', expectId: 'base64', plaintext: '逆向分析' },
    { label: 'Base64URL(hello-world-123)', text: 'aGVsbG8td29ybGQtMTIz', expectId: 'base64' },
  ];
}

/**
 * 对抗 / 压力样本集（adversarial）。
 *
 * 与 positive 样本不同，这里的形态**不要求**全部命中——它记录的是
 * 「真实世界会遇到、但当前引擎未必覆盖」的形态，用来观察覆盖率趋势：
 * 每次补一个检测器，这个集合的命中数应该上升，而不是靠改样本让它变绿。
 * 只统计，不参与 top1 门槛。
 */
export interface StressSample {
  label: string;
  text: string;
  /** 若当前引擎已支持，则给出预期 id；否则留空，表示「当前不支持，仅记录」 */
  expectId?: string;
  altIds?: string[];
  category: RangeSample['category'];
  /** 该形态常见于哪里 */
  usage: string;
  /** 可选的明文：已知原文时，同长度算法可以被精确校验区分 */
  plaintext?: string;
}

export function stressVectors(): StressSample[] {
  return [
    { label: 'JWE 紧凑格式（5 段）', text: 'eyJhbGciOiJSU0EtT0FFUCJ9.Zm9v.Zm9v.Zm9v.Zm9v', expectId: 'jwe', category: 'crypto', usage: 'OIDC 加密令牌' },
    { label: 'PEM 证书', text: '-----BEGIN CERTIFICATE-----\nMIIBszCCARygAwIBAgIFEDRVM3AwDQYJKoZIhvcNAQELBQAwXjELMAkGA1UE\n-----END CERTIFICATE-----', expectId: 'pem-certificate', category: 'credential', usage: '服务器 TLS 证书' },
    { label: 'PGP 加密消息', text: '-----BEGIN PGP MESSAGE-----\nhQEMAyC1GdYzW5QBAQf/ZrZu\n-----END PGP MESSAGE-----', expectId: 'pgp-message', category: 'credential', usage: '邮件 / 文件加密' },
    { label: 'age 私钥', text: 'AGE-SECRET-KEY-1GFPYYSJZGFPYYSJZGFPYYSJZGFPYYSJZGFPYYSJZGFPW7Q', expectId: 'age-secret-key', category: 'credential', usage: 'age 文件加密' },
    { label: '比特币 WIF 私钥', text: '5HueCGU8rMjxEXxiPuD5BDku4MkFqeZyd4dZ1jvhTVqvbTLvyTJ', expectId: 'bitcoin-wif', altIds: ['base58check'], category: 'credential', usage: '钱包导入私钥' },
    { label: 'Ripple 地址', text: 'rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh', expectId: 'xrp-address', category: 'credential', usage: 'XRP 收款地址' },
    { label: 'Dogecoin 地址', text: 'DH5yaieqoZN36fDVciNyRueRGvGLR3mr7L', expectId: 'dogecoin-address', altIds: ['base58check'], category: 'credential', usage: 'DOGE 收款地址' },
    { label: 'Django 旧版哈希', text: 'sha256$abc$5f4dcc3b5aa765d61d8327deb882cf99', expectId: 'hash-django-legacy', category: 'hash', usage: 'Django 1.x 数据库' },
    // 下面三条现在已能精确识别：提供明文后可算出对应算法并校验。
    // 压力集约定「已支持就写 expectId」，所以这里标上，让覆盖率真实反映能力。
    {
      label: 'SHA-3-256 摘要',
      text: '3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532',
      expectId: 'hash-sha3-256',
      category: 'hash',
      plaintext: 'abc',
      usage: 'NIST SHA-3 / 新版摘要',
    },
        {
      label: 'BLAKE2s-256 摘要',
      text: '508c5e8c327c14e2e1a72ba34eeb452f37458b209ed63a294d999b4c86675982',
      expectId: 'hash-blake2s256',
      category: 'hash',
      plaintext: 'abc',
      usage: '现代摘要 / libsodium 生态',
    },
    {
      label: 'RIPEMD-160 摘要',
      text: '8eb208f7e05d987a9b044a8e98c6b087f15a0bfc',
      expectId: 'hash-ripemd160',
      category: 'hash',
      plaintext: 'abc',
      usage: '比特币地址中间值',
    },
    {
      label: 'SM3 摘要（国密）',
      text: '66c7f0f462eeedd9d1f2d46bdc10e4e24167c4875cf2f7a2297da02b8f4ba8e0',
      expectId: 'hash-sm3',
      category: 'hash',
      plaintext: 'abc',
      usage: '国密改造的接口 / 证书',
    },
    {
      label: 'Keccak-256（以太坊）',
      text: '4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45',
      expectId: 'hash-keccak256',
      category: 'hash',
      plaintext: 'abc',
      usage: '以太坊交易哈希',
    },
    {
      label: 'NTLM（Windows 密码）',
      text: '8846f7eaee8fb117ad06bdd830b7586c',
      expectId: 'hash-ntlm',
      altIds: ['hash-md5', 'hash-md4'],
      category: 'hash',
      plaintext: 'password',
      usage: 'SAM / NTDS.dit 导出',
    },
    {
      label: 'Django 新格式 sha256$',
      text: 'sha256$abcdefgh$5f4dcc3b5aa765d61d8327deb882cf99',
      expectId: 'hash-django-legacy',
      category: 'hash',
      usage: 'Django 2.x',
    },
    {
      label: 'yescrypt（Linux 新 shadow）',
      text: '$y$j9T$abcdefghijklmnopqrstuv$abcdefghijklmnopqrstuvwxyz1234567890',
      expectId: 'hash-yescrypt',
      category: 'hash',
      usage: 'Debian/Ubuntu 新版 shadow',
    },
    { label: 'base85（Adobe ASCII85）', text: '<~BOu!rD]j7BEbo7~>', expectId: 'ascii85', category: 'encoding', usage: 'PDF / PostScript' },
    { label: 'uuencode', text: 'begin 644 test.bin\n#86)C\n`\nend', expectId: 'uuencode', category: 'encoding', usage: '老邮件附件' },
    { label: 'quoted-printable', text: '=E4=BD=A0=E5=A5=BD', expectId: 'quoted-printable', category: 'encoding', usage: '邮件正文 / MIME' },
    { label: 'Data URI', text: 'data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8z8BQDwAEhQGAhKmMIQAAAABJRU5ErkJggg==', expectId: 'data-uri', category: 'encoding', usage: '内联图片 / 前端配置' },
    { label: 'HTTP Basic 认证头', text: 'Authorization: Basic dXNlcjpwYXNzd29yZA==', expectId: 'http-basic', category: 'credential', usage: '抓包 / 接口调试' },
    { label: 'gzip 后的 Base64', text: 'H4sIAAAAAAAAA8tIzcnJBwCGphA2BQAAAA==', expectId: 'base64', altIds: ['base64-binary'], category: 'encoding', usage: '压缩后传输' },
    { label: 'protobuf 字节 hex', text: '0a05616c69636512043c2a04', expectId: 'hex', category: 'encoding', usage: 'gRPC / protobuf 抓包' },
    { label: 'NTLM（与 MD5 同长小写）', text: '5d41402abc4b2a76b9719d911017c592', expectId: 'hash-md5', altIds: ['hash-md4'], category: 'hash', usage: 'Windows SAM 导出' },
  ];
}
