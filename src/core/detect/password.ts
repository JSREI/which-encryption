/**
 * 密码哈希（password hashing）格式检测。
 *
 * 与「裸摘要」不同，现代密码哈希几乎都自带算法标识：
 *   $2b$12$...            → bcrypt（Blowfish/OpenBSD）
 *   $P$B...               → PHPass（WordPress / phpBB / Joomla）
 *   $6$rounds=...$salt$.. → SHA-512 Crypt（Linux shadow / /etc/passwd）
 *   pbkdf2_sha256$...     → Django
 *   $argon2id$...         → Argon2
 *
 * 原型正则与 hashcat 模式编号参考 hashID（psypanda/hashID）与 hashcat 官方
 * example_hashes，这里只做识别：格式一旦命中就是确定性结构，概率可以给高；
 * 真正破解仍然需要 hashcat / john。
 *
 * 约束：不引入任何哈希库，纯字符串结构判定，浏览器可用。
 */

import type { CandidateDraft, DetectionContext } from '../types.ts';

/** 一条密码哈希原型 */
interface PasswordProto {
  id: string;
  name: string;
  /** 展示用的家族名，例如 "bcrypt" */
  family: string;
  /** 正则；必须整串匹配（已去掉首尾空白） */
  re: RegExp;
  /** 该格式的 hashcat 模式，仅在确实知道时填写 */
  hashcat?: number;
  /** 约翰（John the Ripper）格式名 */
  john?: string;
  /** 基础分数：确定性前缀越强分越高 */
  score: number;
  note: string;
}

/**
 * 原型按「前缀确定性」从高到低排；命中第一个就返回，
 * 因为如 $2b$ 只会命中 bcrypt 而不会命中其他。
 */
const PROTOTYPES: PasswordProto[] = [
  {
    id: 'hash-argon2',
    name: 'Argon2 哈希',
    family: 'Argon2',
    re: /^\$argon2(id|i|d)\$v=[0-9]+\$m=[0-9]+,t=[0-9]+,p=[0-9]+\$[A-Za-z0-9+/.]+\$[A-Za-z0-9+/.]*$/,
    hashcat: 34000,
    score: 0.98,
    note: '现代抗 GPU 密码哈希，参数（内存/迭代/并行度）可见；验证需要原密码',
  },
  {
    id: 'hash-bcrypt',
    name: 'bcrypt 哈希',
    family: 'bcrypt',
    re: /^\$2[abxy]\$[0-9]{2}\$[A-Za-z0-9/.]{53}$/,
    hashcat: 3200,
    john: 'bcrypt',
    score: 0.98,
    note: 'bcrypt（Blowfish/OpenBSD），$2b$/$2a$ 前缀 + 22 字符盐 + 31 字符摘要',
  },
  {
    id: 'hash-bcrypt-sha256',
    name: 'bcrypt-sha256 哈希',
    family: 'bcrypt-sha256',
    re: /^\$bcrypt-sha256\$(2[abxy]|2),[0-9]+\$[A-Za-z0-9/.]{22}\$[A-Za-z0-9/.]{31}$/,
    score: 0.98,
    note: 'bcrypt-sha256（先 SHA-256 再 bcrypt），常见于 passlib 新格式',
  },
  {
    id: 'hash-phpass',
    name: 'PHPass 哈希',
    family: 'PHPass',
    re: /^\$[PH]\$[A-Za-z0-9/.]{31}$/,
    hashcat: 400,
    john: 'phpass',
    score: 0.97,
    note: '$P$ / $H$ 前缀是 WordPress、phpBB、Joomla 等的便携哈希（PHPass）',
  },
  {
    id: 'hash-md5crypt',
    name: 'MD5 Crypt 哈希',
    family: 'MD5 Crypt',
    re: /^\$1\$(?:rounds=[0-9]+\$)?[A-Za-z0-9/.]{0,8}\$[A-Za-z0-9/.]{22}$/,
    hashcat: 500,
    john: 'md5crypt',
    score: 0.97,
    note: '在 $1$...$ 前缀下对 Unix 密码做 1000 轮 MD5，常见于旧版 Cisco/FreeBSD/WordPress',
  },
  {
    id: 'hash-apr1-md5',
    name: 'Apache APR1-MD5 哈希',
    family: 'APR1',
    re: /^\$apr1\$[A-Za-z0-9/.]{0,8}\$[A-Za-z0-9/.]{22}$/,
    hashcat: 1600,
    score: 0.97,
    note: '$apr1$ 是 Apache htpasswd 的 MD5 变体，`openssl passwd -apr1` 生成',
  },
  {
    id: 'hash-sha512crypt',
    name: 'SHA-512 Crypt 哈希',
    family: 'SHA-512 Crypt',
    re: /^\$6\$(?:rounds=[0-9]+\$)?[A-Za-z0-9/.]{0,16}\$[A-Za-z0-9/.]{86}$/,
    hashcat: 1800,
    john: 'sha512crypt',
    score: 0.97,
    note: '$6$ 前缀是 Linux shadow 默认的 SHA-512 Crypt，86 字符摘要 + 可选轮数',
  },
  {
    id: 'hash-sha256crypt',
    name: 'SHA-256 Crypt 哈希',
    family: 'SHA-256 Crypt',
    re: /^\$5\$(?:rounds=[0-9]+\$)?[A-Za-z0-9/.]{0,16}\$[A-Za-z0-9/.]{43}$/,
    hashcat: 7400,
    john: 'sha256crypt',
    score: 0.97,
    note: '$5$ 前缀是 SHA-256 Crypt，43 字符摘要 + 可选轮数',
  },
  {
    id: 'hash-django-argon2',
    name: 'Django Argon2 哈希',
    family: 'Django',
    re: /^argon2[a-z0-9_]*\$[^$]+\$[^$]+\$[A-Za-z0-9+/=.]*$/,
    score: 0.95,
    note: 'Django 默认密码哈希（>4.0）为 Argon2，形如 argon2$<params>$<salt>$<hash>',
  },
  {
    id: 'hash-django-legacy',
    name: 'Django 旧版加盐哈希',
    family: 'Django',
    re: /^(?:sha1|sha256|sha384|sha512|md5)\$[A-Za-z0-9]+\$[0-9a-f]{16,128}$/,
    score: 0.93,
    note: 'Django 1.x 的 `算法$盐$摘要` 写法，如 sha256$salt$<hex>',
  },
  {
    id: 'hash-django-pbkdf2',
    name: 'Django PBKDF2 哈希',
    family: 'Django',
    re: /^(?:\$django\$\*1\*)?pbkdf2_(sha1|sha256|sha384|sha512)\$[0-9]+\$[A-Za-z0-9]+\$[A-Za-z0-9+/=]+$/,
    hashcat: 10000,
    john: 'django',
    score: 0.97,
    note: 'Django 的默认密码哈希，算法与迭代次数明写在串里',
  },
  {
    id: 'hash-pbkdf2',
    name: 'PBKDF2 哈希',
    family: 'PBKDF2',
    re: /^\$pbkdf2(-sha1|-sha256|-sha512)?\$[0-9]+\$[A-Za-z0-9/.]+\$[A-Za-z0-9/.]{27,}$/,
    score: 0.95,
    note: 'PBKDF2 通用格式（Atlassian / OpenLDAP 等）：$pbkdf2-sha256$迭代$盐$摘要',
  },
  {
    id: 'hash-pkcs5s2',
    name: 'PBKDF2（Atlassian PKCS5S2）',
    family: 'PKCS5S2',
    re: /^\{PKCS5S2\}[A-Za-z0-9+/]{64}$/,
    score: 0.96,
    note: '{PKCS5S2} 是 Atlassian 产品（Jira/Confluence）的 PBKDF2 密码格式',
  },
  {
    id: 'hash-mysql5',
    name: 'MySQL 5.x 密码哈希',
    family: 'MySQL',
    re: /^\*[0-9A-F]{40}$/,
    hashcat: 300,
    john: 'mysql-sha1',
    score: 0.95,
    note: '* 开头的 40 位大写 hex 是 MySQL 4.1+/5.x 的 password() 输出',
  },
  {
    id: 'hash-pbkdf2-php',
    name: 'PBKDF2-HMAC-SHA256（PHP）',
    family: 'PBKDF2-PHP',
    re: /^\$pbkdf2-sha256\$[0-9]{1,3}\$[A-Za-z0-9]+\$[A-Za-z0-9+/=]{32,}$/,
    hashcat: 10900,
    score: 0.9,
    note: '常见于 PHP `password_hash` / Laravel 早期版本',
  },
  {
    id: 'hash-yescrypt',
    name: 'yescrypt 哈希',
    family: 'yescrypt',
    re: /^\$y\$[./0-9A-Za-z]+\$[./0-9A-Za-z]{1,64}\$[./0-9A-Za-z]{20,}$/,
    score: 0.96,
    note: '$y$ 前缀是 yescrypt（Debian/Ubuntu 新版 libxcrypt 默认 password hash）',
  },
  {
    id: 'hash-scrypt-unix',
    name: 'scrypt 哈希',
    family: 'scrypt',
    re: /^\$7\$[A-Za-z0-9/.]{10,}\$[A-Za-z0-9/.]{32,}$/,
    hashcat: 36300,
    score: 0.95,
    note: '$7$ 前缀是 scrypt 的 crypt(3) 格式（hashcat 36300）',
  },
  {
    id: 'hash-scrypt-param',
    name: 'scrypt 参数串',
    family: 'scrypt',
    re: /^SCRYPT:[0-9]+:[0-9]+:[0-9]+:[A-Za-z0-9:/+=.]+$/,
    score: 0.9,
    note: '显式 SCRYPT:N:r:p:salt:hash 形式的密码记录',
  },
  {
    id: 'hash-mysql323',
    name: 'MySQL323 密码哈希',
    family: 'MySQL',
    re: /^[0-9a-f]{16}$/,
    hashcat: 200,
    john: 'mysql',
    score: 0.6,
    note: '16 位小写 hex = 8 字节，可能是 MySQL323 / Half MD5 / CRC-64 或截断哈希',
  },
  {
    id: 'hash-drupal7',
    name: 'Drupal 7 密码哈希',
    family: 'Drupal',
    re: /^\$S\$[A-Za-z0-9/.]{52}$/,
    hashcat: 7900,
    score: 0.96,
    note: '$S$ 前缀是 Drupal 7 的 SHA-512 便携格式',
  },
  {
    id: 'hash-salted',
    name: '加盐小写哈希',
    family: 'salted',
    // 形如 hash:salt 或 salt:hash；两边都必须是纯 hex，且至少一边是常见摘要长度
    re: /^[0-9a-f]{16,128}:[0-9a-f]{4,64}$|^[0-9a-f]{4,64}:[0-9a-f]{16,128}$/,
    score: 0.62,
    note: '`摘要:盐` 结构，常见于 `md5($pass.$salt)`、Django SHA-1、IP.Board 等加盐写法',
  },
  {
    id: 'hash-prefixed',
    name: '带算法前缀的哈希',
    family: 'prefixed',
    re: /^\$[a-z0-9_]+\$[^$]+\$[^$]+$/i,
    score: 0.55,
    note: '`$算法$盐$摘要` 通用结构，具体算法需要对照前缀',
  },
];

/** crypt 格式的盐字符集（crypt base64，非标准 alphabet） */
function detectPasswordHash(ctx: DetectionContext): CandidateDraft[] {
  const s = ctx.s;
  // 这些格式都以内置前缀开头或为短定长，普通文本不会命中
  if (s.length < 12) return [];
  const out: CandidateDraft[] = [];
  for (const p of PROTOTYPES) {
    if (!p.re.test(s)) continue;
    const evidence: string[] = [];
    const prefix = s.match(/^([^:$\s]{1,8}$|(?:\$|pbkdf2_|argon2|\{)[^$]{0,24})/)?.[1];
    if (prefix) evidence.push(`前缀 ${prefix}`);
    if (p.hashcat) evidence.push(`hashcat -m ${p.hashcat}`);
    if (p.john) evidence.push(`john --format=${p.john}`);
    return [
      {
        id: p.id,
        name: p.name,
        category: 'hash',
        score: p.score,
        note: p.note,
        evidence,
        algorithm: p.family.toLowerCase(),
      },
    ];
  }
  return out;
}

/**
 * 裸 hex 的「加盐 / 双哈希」提示。
 *
 * 裸 32 位 hex 仍按 MD5/MD4 输出，但若上下文里出现了可疑的固定片段
 * （如 `md5` / `sha1` 注释），这里不抢哈希检测器的主判定。
 */
function hintSalted(ctx: DetectionContext): CandidateDraft[] {
  const s = ctx.s;
  if (!/^[0-9a-f]{32}$/.test(s)) return [];
  return [];
}

export { detectPasswordHash, hintSalted };

/** 供测试枚举格式名 */
export function passwordHashFamilies(): string[] {
  return PROTOTYPES.map((p) => p.family);
}
