/**
 * 凭证 / 令牌 / 密钥形态检测（credential）。
 *
 * 这一类的价值在于「拿到一串东西先认出它是哪家的什么凭证」：
 *
 *   ghp_xxx         → GitHub PAT
 *   AKIA...         → AWS Access Key ID
 *   xoxb-...        → Slack Bot Token
 *   -----BEGIN ... -----BEGIN PRIVATE KEY----- → PEM 私钥
 *   ssh-ed25519 ... → SSH 公钥
 *   0x5290...       → Ethereum 地址
 *
 * 设计原则（借鉴 lemmeknow 的 Rarity 分级）：
 *   1. 只收「带强前缀 / 强结构」的格式，纯长度猜测一律不要——否则一整类
 *      随机 base64 / base52 都会误命中；
 *   2. 前缀 + 长度 + 字符集三层同时满足才算命中，因此分数可以直接给到
 *      0.93+，它是确定性结构而不是猜测；
 *   3. AWS Secret / 40 位随机 base64 这类「没有可区分前缀」的格式不收，
 *      避免把普通 base64 连坐成凭证。
 *
 * 正则来源：lemmeknow（swanandx/lemmeknow）的 regex.json 中的公开示例格式，
 * 均为公开文档里的测试向量或占位符，不含任何真实凭证。
 */

import type { CandidateDraft, DetectionContext } from '../types.ts';
import { decodeBase58 } from '../bytes.ts';
import { doubleSha256 } from '../hashes.ts';

interface CredentialProto {
  id: string;
  name: string;
  re: RegExp;
  /** 0..1；带强前缀的给 0.93+，结构性较弱的给 0.8 左右 */
  score: number;
  note: string;
  evidence: string[];
}

const PROTOTYPES: CredentialProto[] = [
  /* ------------------------------ 凭证 / 密钥 ------------------------------ */
  {
    id: 'private-key-pem',
    name: 'PEM 私钥',
    re: /^-----BEGIN (?:[A-Z0-9]+ )?(?:RSA |DSA |EC |OPENSSH |ENCRYPTED )?PRIVATE KEY-----[\s\S]{32,}-----END (?:[A-Z0-9]+ )?(?:RSA |DSA |EC |OPENSSH |ENCRYPTED )?PRIVATE KEY-----$/,
    score: 0.99,
    note: 'PEM 编码的私钥（RSA / DSA / EC / OpenSSH），泄露即可冒充身份',
    evidence: ['包含 -----BEGIN PRIVATE KEY----- 头'],
  },
  {
    id: 'openssh-private-key',
    name: 'OpenSSH 私钥',
    re: /^-----BEGIN OPENSSH PRIVATE KEY-----[\s\S]{64,}-----END OPENSSH PRIVATE KEY-----$/,
    score: 0.99,
    note: 'OpenSSH 新版私钥格式（ssh-keygen 默认生成的 id_ed25519 / id_rsa）',
    evidence: ['-----BEGIN OPENSSH PRIVATE KEY-----'],
  },
  {
    id: 'pem-certificate',
    name: 'PEM 证书',
    re: /^-----BEGIN (?:TRUSTED |X509 )?CERTIFICATE-----[\s\S]{32,}-----END (?:TRUSTED |X509 )?CERTIFICATE-----$/,
    score: 0.98,
    note: 'X.509 证书的 PEM 封装（服务器证书 / CA 证书），含公钥与签名',
    evidence: ['-----BEGIN CERTIFICATE-----'],
  },
  {
    id: 'pgp-message',
    name: 'PGP 加密消息',
    re: /^-----BEGIN PGP MESSAGE-----[\s\S]{8,}-----END PGP MESSAGE-----$/,
    score: 0.98,
    note: 'PGP / GPG 加密消息（ASCII 装甲），需要私钥才能解密',
    evidence: ['-----BEGIN PGP MESSAGE-----'],
  },
  {
    id: 'age-secret-key',
    name: 'age 私钥',
    re: /^AGE-SECRET-KEY-1[A-Z0-9]{20,}$/,
    score: 0.97,
    note: 'age 加解密工具的私钥（AGE-SECRET-KEY-1…），常用于文件加密',
    evidence: ['AGE-SECRET-KEY-1 前缀'],
  },
  {
    id: 'pgp-key',
    name: 'PGP 密钥块',
    re: /^-----BEGIN PGP (?:PUBLIC|PRIVATE) KEY BLOCK-----[\s\S]{32,}-----END PGP (?:PUBLIC|PRIVATE) KEY BLOCK-----$/,
    score: 0.98,
    note: 'PGP / GPG 的公钥或私钥 ASCII 装甲块',
    evidence: ['-----BEGIN PGP ... KEY BLOCK-----'],
  },
  {
    id: 'ssh-public-key',
    name: 'SSH 公钥',
    re: /^(?:ssh-rsa|ssh-ed25519|ssh-dss|ecdsa-sha2-nistp(?:256|384|521)|sk-ssh-ed25519@openssh\.com) [A-Za-z0-9+/=]{40,}(?: [^\n]{0,80})?$/,
    score: 0.97,
    note: 'SSH 公钥（authorized_keys / known_hosts 里的写法），base64 部分是密钥本体',
    evidence: ['以 ssh-rsa / ssh-ed25519 / ecdsa-… 开头'],
  },
  {
    id: 'aws-access-key',
    name: 'AWS Access Key ID',
    re: /^(?:AKIA|ASIA|ABIA|ACCA)[A-Z0-9]{16}$/,
    score: 0.96,
    note: 'AWS 访问密钥 ID（AKIA 为长期密钥，ASIA 为临时 STS 密钥），通常与 Secret 成对出现',
    evidence: ['AKIA / ASIA / ABIA / ACCA 前缀 + 16 位大写字母数字'],
  },
  {
    id: 'aws-mws-token',
    name: 'AWS MWS 授权令牌',
    re: /^amzn\.mws\.[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i,
    score: 0.97,
    note: 'Amazon MWS 授权令牌（amzn.mws.<uuid>）',
    evidence: ['amzn.mws. 前缀 + UUID'],
  },
  {
    id: 'github-token',
    name: 'GitHub Token',
    re: /^(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}$/,
    score: 0.97,
    note: 'GitHub 个人访问 / OAuth / App / Refresh Token；ghp_ 为 PAT，ghs_ 为 App 安装令牌',
    evidence: ['ghp_ / gho_ / ghu_ / ghs_ / ghr_ 前缀'],
  },
  {
    id: 'github-fine-grained-token',
    name: 'GitHub 细粒度 Token',
    re: /^github_pat_[A-Za-z0-9_]{25,}$/,
    score: 0.97,
    note: 'GitHub 细粒度个人访问令牌（github_pat_ 前缀）',
    evidence: ['github_pat_ 前缀'],
  },
  {
    id: 'gitlab-token',
    name: 'GitLab Token',
    re: /^gl(?:pat|dt|rt|cbt|oath)-[A-Za-z0-9_-]{20,}$/,
    score: 0.97,
    note: 'GitLab 个人 / 部署 / Runner 令牌（glpat- / gldt- / glrt- / glcbt- / gloas-）',
    evidence: ['gl 系前缀'],
  },
  {
    id: 'slack-token',
    name: 'Slack Token',
    re: /^xox(?:a|b|p|o|r|s)-\d{6,}-[A-Za-z0-9_-]{6,}(?:-[A-Za-z0-9_-]{6,}){0,2}$/,
    score: 0.97,
    note: 'Slack Bot / User / App Token（xoxb / xoxp / xoxa / xoxr / xoxs）',
    evidence: ['xox 系前缀 + 三段式 ID'],
  },
  {
    id: 'stripe-key',
    name: 'Stripe API Key',
    re: /^(?:sk|rk|pk)_(?:live|test)_[A-Za-z0-9]{20,}$/,
    score: 0.97,
    note: 'Stripe 密钥：sk_ 为 Secret（可直接调用扣款），pk_ 为公开 key',
    evidence: ['sk_ / rk_ / pk_ + live/test 段'],
  },
  {
    id: 'sendgrid-key',
    name: 'SendGrid API Key',
    re: /^SG\.[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{30,}$/,
    score: 0.97,
    note: 'SendGrid 邮件 API 密钥（SG.xxx.xxx 三段结构）',
    evidence: ['SG. 前缀 + 两段 base64url'],
  },
  {
    id: 'npm-token',
    name: 'npm Token',
    re: /^npm_[A-Za-z0-9]{30,}$/,
    score: 0.97,
    note: 'npm 发布令牌，可直接发布/删除包',
    evidence: ['npm_ 前缀'],
  },
  {
    id: 'pypi-token',
    name: 'PyPI Upload Token',
    re: /^pypi-(?:AgEIcHlwaS5vcmc|AgA)[A-Za-z0-9_-]{10,}$/,
    score: 0.97,
    note: 'PyPI 上传令牌（pypi-…）',
    evidence: ['pypi- 前缀 + 特定载荷头'],
  },
  {
    id: 'shopify-token',
    name: 'Shopify Token',
    re: /^shp(?:pa|ca|at|ss)_[A-Za-z0-9]{20,}$/,
    score: 0.97,
    note: 'Shopify 私有 / 自定义应用 / 访问令牌',
    evidence: ['shppa_ / shpca_ / shpat_ / shpss_ 前缀'],
  },
  {
    id: 'notion-token',
    name: 'Notion Integration Token',
    re: /^secret_[A-Za-z0-9]{30,}$/,
    score: 0.93,
    note: 'Notion 集成令牌（secret_ 前缀）',
    evidence: ['secret_ 前缀'],
  },
  {
    id: 'google-oauth-token',
    name: 'Google OAuth Token',
    re: /^ya29\.[A-Za-z0-9_-]{20,}$/,
    score: 0.93,
    note: 'Google OAuth 访问令牌（ya29. 前缀），有效期约 1 小时',
    evidence: ['ya29. 前缀'],
  },
  {
    id: 'discord-bot-token',
    name: 'Discord Bot Token',
    re: /^(?:[NMO][A-Za-z0-9_-]{20,26}\.[A-Za-z0-9_-]{6}\.[A-Za-z0-9_-]{27,38}|mfa\.[A-Za-z0-9_-]{84})$/,
    score: 0.95,
    note: 'Discord Bot 令牌（第一段是 base64 编码的雪花 ID，第二段 6 位时间戳，第三段 27-38 位签名）',
    evidence: ['首段以 N/M/O 开头的三段式结构'],
  },
  {
    id: 'square-token',
    name: 'Square Token',
    re: /^(?:sqOatp|sq0csp)-[A-Za-z0-9_-]{20,}|^EAAA[A-Za-z0-9_-]{40,}$/,
    score: 0.95,
    note: 'Square 访问 / OAuth 令牌',
    evidence: ['sqOatp- / sq0csp- / EAAA 前缀'],
  },
  {
    id: 'facebook-access-token',
    name: 'Facebook Access Token',
    re: /^EA[A-Za-z0-9]{150,}$/,
    score: 0.94,
    note: 'Facebook（Meta）长寿命访问令牌（EA… 前缀 + 超长载荷）',
    evidence: ['EA 前缀 + 长度 ≥ 150'],
  },
  {
    id: 'mailchimp-key',
    name: 'Mailchimp API Key',
    re: /^[0-9a-f]{32}-us[0-9]{1,2}$/,
    score: 0.94,
    note: 'Mailchimp API 密钥（32 位小写 hex + `-usN` 数据中心后缀）',
    evidence: ['-usN 数据中心后缀'],
  },
  {
    id: 'mailgun-key',
    name: 'Mailgun API Key',
    re: /^key-[0-9a-f]{16,64}$/i,
    score: 0.93,
    note: 'Mailgun API 密钥（key- 前缀 + 长 hex）',
    evidence: ['key- 前缀 + 32 位 hex'],
  },

  /* ------------------------------ 加密地址 ------------------------------ */
  {
    id: 'ethereum-address',
    name: 'Ethereum 地址',
    re: /^(?:0x|0X)[0-9a-fA-F]{40}$/,
    score: 0.95,
    note: 'Ethereum / EVM 兼容链地址（20 字节 hex），大小写混写时是 EIP-55 校验和格式',
    evidence: ['0x 前缀 + 恰好 40 位 hex'],
  },
  {
    id: 'bitcoin-address',
    name: 'Bitcoin 地址',
    // Bech32（bc1/tb1）数据部分不含 1 / b / i / o；总长 42-62 时才可能是地址。
    // P2PKH / P2SH 只有 Base58Check 校验通过（见 detectBase58Check）才是真地址，
    // 这里只做形态提示，交给校验和检测器给最终结论。
    re: /^(?:1[1-9A-HJ-NP-Za-km-z]{24,34}|3[1-9A-HJ-NP-Za-km-z]{32,34}|(?:bc1|tb1)[02-9ac-hj-np-z]{31,57})$/,
    score: 0.62,
    note: 'Bitcoin 地址：1… 为 P2PKH，3… 为 P2SH，bc1… 为 Bech32/SegWit',
    evidence: ['1 / 3 / bc1 前缀 + Base58 或 Bech32 字符集'],
  },
  {
    id: 'solana-address',
    name: 'Solana 地址',
    re: /^[1-9A-HJ-NP-Za-km-z]{43,44}$/,
    score: 0.7,
    note: 'Solana 公钥是 32 字节 Base58，长度 43-44 位（与普通 Base58 串存在竞争）',
    evidence: ['Base58 字符集 + 43/44 位长度'],
  },
  {
    id: 'monero-address',
    name: 'Monero 地址',
    re: /^[48][0-9AB][1-9A-HJ-NP-Za-km-z]{92,93}$/,
    score: 0.96,
    note: 'Monero 地址（4/8 开头，共 95 位 Base58）',
    evidence: ['长度 95 + Base58 字符集'],
  },
  {
    id: 'dogecoin-address',
    name: 'Dogecoin 地址',
    re: /^D[5-9A-HJ-NP-U][1-9A-HJ-NP-Za-km-z]{32}$/,
    score: 0.99,
    note: 'Dogecoin 地址以 D 开头，同样是 Base58Check 双 SHA-256 校验',
    evidence: ['D 开头 + Base58 字符集'],
  },
  {
    id: 'bitcoin-wif',
    name: '比特币 WIF 私钥',
    // 实测与规范化长度：未压缩 WIF 51 位（5 + 49），压缩 WIF 52 位（K/L + 50），
    // 测试网 52 位（c + 51）。精确约束总长，避免把普通 Base58 当 WIF。
    // K/L 压缩 WIF 实测有 51-52 两种总长（不同钱包实现的填充差异）。
    re: /^(?:5[HJK][1-9A-HJ-NP-Za-km-z]{49}|[KL][1-9A-HJ-NP-Za-km-z]{50,51}|[cC][1-9A-HJ-NP-Za-km-z]{51})$/,
    // 高于 base58check（0.97）：WIF 命中时已确认「这是一把比特币私钥」，
    // 应该优先于泛化的「校验和通过」结论。
    score: 1,
    note: 'Wallet Import Format 私钥：5…（未压缩）/ K,L…（压缩）/ c…（测试网），泄露即丢币',
    evidence: ['Base58Check + WIF 版本字节'],
  },
  {
    id: 'xrp-address',
    name: 'XRP 地址',
    re: /^r[1-9A-HJ-NP-Za-km-z]{24,34}$/,
    score: 0.78,
    note: 'Ripple（XRP）地址以 r 开头，与普通 Base58 串存在竞争',
    evidence: ['r 开头 + Base58 字符集'],
  },
  {
    id: 'jwe',
    name: 'JWE（JOSE 加密令牌）',
    // JWE 各段都是 base64url（无填充），5 段以 `.` 分隔
    re: /^[A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]*){4}$/,
    score: 0.9,
    note: '五段 base64url 结构 = JWE 紧凑序列化，载荷是加密的，需密钥才能解',
    evidence: ['5 个 base64url 段以 `.` 分隔'],
  },

  /* ------------------------------ 其他凭证 ------------------------------ */
  {
    id: 'totp-uri',
    name: 'TOTP 认证 URI',
    re: /^otpauth:\/\/(?:totp|hotp)\/[^?\n]+(?:[?&]secret=[A-Z2-7=]+)/i,
    score: 0.95,
    note: '一次性密码（2FA）URI，secret= 是 Base32 编码的共享密钥',
    evidence: ['otpauth:// + secret= 参数'],
  },
  {
    id: 'jdbc-connection',
    name: '数据库连接串（含密码）',
    re: /^(?:jdbc:)?(?:mysql|postgresql|postgres|mongodb(?:\+srv)?|redis|mssql|clickhouse|oracle|elasticsearch):\/\/[^:/]+:[^@]+@[\w.-]+/i,
    score: 0.94,
    note: '连接串里明文携带数据库账号密码，属于高危泄露',
    evidence: ['scheme://user:pass@host 结构'],
    },
];

/** 计算「看上去是否像随机凭证」的辅助：不带奇怪的可打印字符 */
function looksRandom(s: string): boolean {
  return /^[\x20-\x7e\s一-鿿]*$/.test(s);
}

/** Base58Check：末尾 4 字节是否为 payload 的双 SHA-256 校验和 */
function base58CheckOk(s: string): boolean {
  const bytes = decodeBase58(s);
  if (!bytes || bytes.length < 5) return false;
  const payload = bytes.slice(0, bytes.length - 4);
  const checksum = bytes.slice(bytes.length - 4);
  const expected = doubleSha256(payload).slice(0, 4);
  return checksum.every((b, i) => b === expected[i]);
}

/** Ripple 地址用的 Base58 字母表（与比特币不同：去掉了 0/O/I/l，但顺序不同） */
const XRP_ALPHABET = 'rpshnaf39wBUDNEGHJKLM4PQRST7VWXYZ2bcdeCg65jkm8oFqi1tuvAxyz';

/** XRP 地址校验：Ripple 字母表解码 + 版本字节 0x00 + 双 SHA-256 校验和 */
function xrpCheckOk(s: string): boolean {
  const bytes = xrpBase58Decode(s);
  if (!bytes || bytes.length < 5 || bytes[0] !== 0x00) return false;
  const payload = bytes.slice(0, bytes.length - 4);
  const checksum = bytes.slice(bytes.length - 4);
  const expected = doubleSha256(payload).slice(0, 4);
  return checksum.every((b, i) => b === expected[i]);
}

/** 按 Ripple 字母表解码 Base58（前导 'r' 对应零字节） */
function xrpBase58Decode(s: string): Uint8Array | null {
  let zeros = 0;
  for (const ch of s) {
    if (ch === 'r') zeros++;
    else break;
  }
  let value = 0n;
  for (const ch of s) {
    const idx = XRP_ALPHABET.indexOf(ch);
    if (idx < 0) return null;
    value = value * 58n + BigInt(idx);
  }
  const bodyHex = value.toString(16);
  const body = new Uint8Array(Math.max(0, Math.ceil(bodyHex.length / 2)));
  for (let i = 0; i < body.length; i++) {
    body[body.length - 1 - i] = parseInt(bodyHex.slice(Math.max(0, bodyHex.length - 2 - i * 2), bodyHex.length - i * 2), 16);
  }
  const out = new Uint8Array(zeros + body.length);
  out.set(body, zeros);
  return out;
}

export function detectCredential(ctx: DetectionContext): CandidateDraft[] {
  const s = ctx.s;
  if (s.length < 13) return [];
  const out: CandidateDraft[] = [];
  for (const p of PROTOTYPES) {
    if (!p.re.test(s)) continue;
    if (!looksRandom(s)) continue;
    // Solana / XRP 这种「只有长度 + Base58」的格式，要求熵足够高，
    // 否则普通英文单词（如 "authentication"）也会被归类成加密地址。
    // 它们与随机 token 在结构上无法区分（Solana 公钥本来就是 32 字节随机数），
    // 因此只能作为**低置信形态提示**：分数压到 0.45，note 明确说明「无法校验」。
    // 真实地址查询仍然会看到结论，但引擎不会假装 100% 确定。
    if (p.id === 'solana-address') {
      if (ctx.entropy < 4.3) continue;
      out.push({
        id: p.id,
        name: p.name,
        category: 'credential',
        score: 0.45,
        note: `${p.note}（仅形态匹配：没有校验和，与随机 Base58 串无法区分）`,
        evidence: [...p.evidence, '缺少可验证的校验和 / 前缀'],
      });
      break;
    }
    // XRP 地址是 Base58Check 的一个变体（Ripple 字母表 + 双 SHA-256 校验和，
    // 但版本字节是 0x00 且要按 Ripple 的字母表解码）。校验通过就是真地址；
    // 校验不过则只是「r 开头的 Base58 串」——随机 token 常常长这样。
    if (p.id === 'xrp-address') {
      if (ctx.entropy < 4.3) continue;
      if (xrpCheckOk(s)) {
        out.push({
          id: p.id,
          name: p.name,
          category: 'credential',
          score: 0.95,
          note: `${p.note}；双 SHA-256 校验和通过`,
          evidence: [...p.evidence, 'Base58Check 校验和通过（Ripple 字母表）'],
        });
      } else {
        out.push({
          id: p.id,
          name: p.name,
          category: 'credential',
          score: 0.45,
          note: `${p.note}（仅形态匹配：校验和未通过，与随机 Base58 串无法区分）`,
          evidence: [...p.evidence, 'Base58Check 校验未通过'],
        });
      }
      break;
    }
    // Bitcoin P2PKH（1…）只有 Base58Check 校验通过才是真地址；否则一个
    // 32 位大写 hex 摘要以 `1` 开头（`13628B4A…`）也会被当成地址。
    // 这里保留形态提示，但压到极低分，让哈希/hex 检测器拿冠军。
    const weakShapeOnly = p.id === 'bitcoin-address' && /^(?:1|3)/.test(s) && !/[0OIl]/.test(s);
    if (weakShapeOnly) {
      out.push({
        id: p.id,
        name: p.name,
        category: 'credential',
        score: 0.2,
        note: '形似 Base58 比特币地址，但未通过 Base58Check 校验和（可能是普通 hex / 随机串）',
        evidence: [...p.evidence, '缺少 Base58Check 双 SHA-256 校验'],
      });
      break;
    }
    // WIF 也只是 Base58 形态：必须校验和通过才配得上「私钥」结论。
    // 否则任意 52 位 K/L 开头的 Base58（含把 JSON 明文编码后的结果）会被误判。
    if (p.id === 'bitcoin-wif' && !base58CheckOk(s)) {
      out.push({
        id: 'base58check-like',
        name: 'Base58Check 形态（校验未通过）',
        category: 'encoding',
        score: 0.3,
        note: '长度与字符集符合 Base58Check / WIF，但双 SHA-256 校验不通过；更像普通 Base58 编码',
        evidence: [...p.evidence, 'Base58Check 校验和不匹配'],
      });
      break;
    }
    out.push({
      id: p.id,
      name: p.name,
      category: 'credential',
      score: p.score,
      note: p.note,
      evidence: p.evidence,
    });
    // 强前缀格式互斥，命中即停，避免同一个串既算 Slack 又算 GitHub
    break;
  }
  return out;
}

/**
 * 在 Base64 等通用字母表检测里请求「降权」：如果命中凭证格式，
 * 那么 Base64 的字母表匹配只是巧合，不应该并列冠军。
 */
export function credentialHint(ctx: DetectionContext): boolean {
  return detectCredential(ctx).length > 0;
}

/** PEM / SSH 这类多行块：只有明确头尾才认 */
export function detectMultilineBlock(ctx: DetectionContext): CandidateDraft[] {
  if (ctx.lineCount < 2) return [];
  return detectCredential(ctx);
}

/** 供测试：把 PGP / PEM 等 base64 载荷段剥掉，便于做「只看头部」的断言 */
export function stripPemBody(s: string): string {
  return s.replace(/[A-Za-z0-9+/=\s]{40,}/g, '');
}
