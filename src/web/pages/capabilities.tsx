import { CATEGORY_META } from '../lib.ts';

type Group = { title: string; note: string; items: string[] };

const GROUPS: Group[] = [
  {
    title: '编码',
    note: '可逆。识别后会尝试逐层解开，直到看到可读内容。',
    items: [
      'Base64 / Base64URL / Base32 / Base58',
      'Hex（含 0x 前缀、大写形式）',
      'URL 百分号编码，含老式 escape() 产生的 %uXXXX',
      'GB2312 / GBK（URL 编码与 8 位数字两种形态）',
      'HTML 命名实体与数字实体',
      'Unicode 转义（\\uXXXX 与 \\u{XXXX}）',
      '摩尔斯电码',
      '二进制串（8 位一组，允许折行）',
      'ASCII 十进制串',
      '多层套娃：解开一层后如果仍是编码，会继续往下解',
    ],
  },
  {
    title: '哈希（裸摘要）',
    note: '单向，解不开。提供原文时可以在本地逐一计算比对，精确确定是哪种算法，而不是猜。',
    items: [
      'MD4 / MD5',
      'SHA-1 / SHA-224 / SHA-256 / SHA-384 / SHA-512',
      'SHA-3-256 / SHA-3-512（NIST 标准）',
      'Keccak-256（以太坊，填充与 SHA-3 不同）',
      'SHA-512/256（FIPS 180-4 截断版本）',
      'RIPEMD-160（比特币地址中间值）',
      'SM3（国密）',
      'BLAKE2s-256',
      'NTLM（Windows 密码哈希，MD4 of UTF-16LE）',
      'CRC32、Base64 封装的摘要',
      '同长度算法（64 位 hex 有 6 种可能）按常见程度排序；提供原文可精确区分',
    ],
  },
  {
    title: '哈希（带算法标识）',
    note: '带前缀或固定结构的密码哈希，确定性很高，命中后给出 hashcat / john 线索。',
    items: [
      'bcrypt（$2a / $2b / $2y）',
      'PHPass（$P$ / $H$，WordPress、phpBB、Joomla）',
      'SHA-512 Crypt（$6$）、SHA-256 Crypt（$5$）、MD5 Crypt（$1$）',
      'Apache APR1-MD5',
      'Django PBKDF2 与旧版 sha256$ 格式',
      'Argon2、scrypt',
      'Drupal 7、MySQL 5.x、MySQL323',
      'PKCS5S2',
      '加盐 hash:salt',
    ],
  },
  {
    title: '加密与令牌',
    note: '需要密钥，识别的是结构而不是明文。',
    items: [
      'JWT：解析 Header 与 Payload，alg=none 会单独预警',
      'JWE：五段紧凑格式',
      'AES-CBC / GCM 密文的形态特征',
      'RSA 密文',
      'PEM 公钥、证书、OpenSSH 私钥',
      'PGP 消息',
      'HTTP Basic 认证头',
    ],
  },
  {
    title: '凭证与密钥',
    note: '带强前缀的凭证按确定性给分，命中时会把 Base64 / Base32 / hex 等字母表猜测压到 0。',
    items: [
      'GitHub（ghp_ / gho_ / ghu_ / ghs_ / ghr_ / github_pat_）',
      'GitLab（glpat- / gldt- / glrt- / glcbt- / gloas-）',
      'AWS Access Key（AKIA / ASIA / ABIA / ACCA）',
      'Slack（xoxb- / xoxp- / xoxa- / xoxr- / xoxs-）',
      'Stripe（sk_live_ / sk_test_ / rk_ / pk_）',
      'SendGrid（SG.xxx.xxx）、Mailchimp、Mailgun',
      'npm、PyPI、Shopify（shppa_ / shpat_ 等）',
      'Notion、Discord、Google',
      'TOTP URI（otpauth://）',
      'SSH 公钥与 age 私钥',
      'Ethereum、Bitcoin（P2PKH / P2SH / Bech32 / WIF）、Solana、XRP、Dogecoin、Monero 地址',
      '数据库连接串',
    ],
  },
  {
    title: '数据与文本',
    note: '标识类与兜底判断。',
    items: [
      'UUID（v1 与 v4 分别识别）',
      'Base58Check（比特币地址与 WIF）',
      'Unix 时间戳',
      '数字 ID',
      '普通文本兜底：没有任何结构命中时不会硬给结论',
    ],
  },
  {
    title: '特殊编码',
    note: '常见于邮件、UUCP 与老系统。',
    items: ['Data URI', 'uuencode', 'ASCII85', 'Quoted-Printable'],
  },
];

export function CapabilitiesPage() {
  return (
    <>
      <section className="lede">
        <p className="lede-kicker">能力</p>
        <h1 className="lede-title">它能识别什么，以及为什么</h1>
        <p className="lede-body">
          识别靠三件事：格式结构、内容可信度、以及解开之后是不是像明文。下面按类别列出覆盖范围。
          同一份能力也穿过 CLI、MCP Server 与浏览器库，三处用的是同一套判断逻辑。
        </p>
      </section>

      <section className="caps">
        {GROUPS.map((g, i) => {
          const cat = (['encoding', 'hash', 'hash', 'crypto', 'credential', 'data', 'encoding'] as const)[i];
          const color = CATEGORY_META[cat].color;
          return (
            <article className="cap-group" key={g.title}>
              <header className="cap-head">
                <span className="cap-mark" style={{ background: color }} />
                <h2 className="cap-title">{g.title}</h2>
              </header>
              <p className="cap-note">{g.note}</p>
              <ul className="cap-list">
                {g.items.map((it) => (
                  <li key={it}>{it}</li>
                ))}
              </ul>
            </article>
          );
        })}
      </section>

      <section className="principles">
        <span className="detail-key">判断原则</span>
        <div className="principle-list">
          <p>
            <b>格式匹配只给候选，不给概率。</b>
            正则命中只能说明「长得像」，概率来自内容可信度与能否解开。
          </p>
          <p>
            <b>确定性结构压过字母表猜测。</b>
            AWS Access Key 恰好落在 Base64 字母表内，但它不是 Base64，所以强凭证命中时弱候选直接归零。
          </p>
          <p>
            <b>弱匹配不会被归一化成 100%。</b>
            只有一个弱候选时，结果退回「普通文本」，而不是假装确定。
          </p>
          <p>
            <b>无法区分的形态会明说。</b>
            Solana 地址与随机 Base58 串没有校验和可用，引擎把它作为首选但概率压到 60%，并保留普通文本并列。
          </p>
          <p>
            <b>能算的就不猜。</b>
            拿到原文时，同长度的 SHA-256 / SHA-3-256 / Keccak-256 / SM3 / BLAKE2s / SHA-512/256
            会在本地逐一计算再比对，结论是「已验证」而不是「可能是」。这类计算必须逐字节精确，
            正是本地工具比让模型凭印象判断更可靠的地方。
          </p>
        </div>
      </section>

      <section className="page-next">
        <span className="detail-key">下一步</span>
        <div className="next-links">
          <a className="next-link" href="#/">
            拿一串真实内容试一下
          </a>
          <a className="next-link" href="#/benchmark">
            看这些能力在靶场上的成绩
          </a>
        </div>
      </section>
    </>
  );
}
