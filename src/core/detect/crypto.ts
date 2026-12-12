/**
 * 加密 / 密钥 / 令牌类检测器：JWT、AES、RSA、HMAC、UUID、Base58Check、时间戳等。
 *
 * 这类结果通常是「结构可判定但算法需要密钥」——概率表达的是
 * 「这个结构像某种已知格式的可能性」，不代表可以解密。
 */

import type { CandidateDraft, DetectionContext } from '../types.ts';
import { decodeBase58, decodeBase64 } from '../bytes.ts';
import { doubleSha256 } from '../hashes.ts';
import { clamp } from '../util.ts';

/** JWT / JOSE（`xxx.yyy.zzz`） */
export function detectJwt(ctx: DetectionContext): CandidateDraft[] {
  const s = ctx.s;
  const parts = s.split('.');
  if (parts.length !== 2 && parts.length !== 3) return [];
  const segs = parts.filter(Boolean);
  const b64url = /^[A-Za-z0-9_-]+$/;
  if (!segs.every((p) => b64url.test(p))) return [];

  const out: CandidateDraft[] = [];

  // 解析 header
  let header: Record<string, unknown> | null = null;
  let headerSeg = '';
  if (parts.length === 3) {
    headerSeg = parts[0];
  } else {
    headerSeg = parts[0];
  }
  try {
    const dec = decodeBase64(headerSeg).bytes;
    if (dec) {
      const txt = new TextDecoder('utf-8').decode(dec);
      const parsed = JSON.parse(txt);
      if (parsed && typeof parsed === 'object') header = parsed;
    }
  } catch {
    header = null;
  }

  if (parts.length === 3 && header && (header.alg || header.typ)) {
    const alg = String(header.alg ?? '');
    const typ = String(header.typ ?? 'JWT');
    const evidence = [`Header 可解码：alg=${alg}${typ ? `, typ=${typ}` : ''}`];
    if (alg === 'none') evidence.push('⚠ alg=none：签名被禁用，属于不安全配置');
    if (/^RS/.test(alg)) evidence.push('RSA 非对称签名，需要公钥验签');
    if (/^HS/.test(alg)) evidence.push('HMAC 对称签名，需要密钥验签');

    out.push({
      id: 'jwt',
      name: `JWT（${typ}${alg ? ` / ${alg}` : ''}）`,
      category: 'crypto',
      score: 0.97,
      note: `JSON Web Token，Header 声明 alg=${alg || '未声明'}${alg === 'none' ? '（无签名）' : '，签名需要密钥/公钥验证'}`,
      evidence,
      algorithm: alg || undefined,
    });
    // 拆出 payload 预览
    try {
      const payload = JSON.parse(new TextDecoder().decode(decodeBase64(parts[1]).bytes!));
      const visible = Object.keys(payload).slice(0, 8).join(', ');
      out[0].evidence!.push(`Payload 字段：${visible}`);
    } catch {
      /* payload 不是 JSON 也无妨 */
    }
    return out;
  }

  // 2 段：JWE（5 段）之外，可能是 JWS compact（2 段少见）或 Encrypted JWT
  if (parts.length === 2 && segs.every((p) => p.length >= 8)) {
    return [
      {
        id: 'jws-compact',
        name: 'JOSE / 双段令牌',
        category: 'crypto',
        score: 0.4,
        note: '两段 base64url 结构，可能是精简 JWS / 加密令牌的一部分',
        evidence: ['由 2 个 base64url 段以 `.` 分隔'],
      },
    ];
  }

  // 3 段但 header 解不出 JSON：可能是 JWT 变体 / OAuth 令牌。
  // 版本号（v2.1.0-beta3）之类也会出现 3 段，段长必须足够才算令牌。
  if (parts.length === 3 && segs.every((p) => p.length >= 8)) {
    return [
      {
        id: 'jwt-like',
        name: 'JWT 形状令牌（Header 不可解析）',
        category: 'crypto',
        score: 0.45,
        note: '三段 base64url 结构与 JWT 相同，但第一段不是合法 JSON Header',
        evidence: ['3 个 base64url 段以 `.` 分隔'],
      },
    ];
  }
  return [];
}

/** AES 密文形态（Base64 + 块长度 / IV 拼接） */
export function detectAes(_ctx: DetectionContext, bytes: Uint8Array | null): CandidateDraft[] {
  const out: CandidateDraft[] = [];
  if (bytes && bytes.length >= 16) {
    const n = bytes.length;
    const sizes = [
      { iv: 16, note: '16 字节 IV + 密文' },
      { iv: 12, note: '12 字节 IV（GCM 常用）+ 密文' },
      { iv: 0, note: '无 IV 的裸密文' },
    ];
    for (const sz of sizes) {
      const body = n - sz.iv;
      const block = 16;
      if (body > 0 && body % block === 0) {
        const blocks = body / block;
        if (blocks >= 2) {
          out.push({
            id: 'aes-cbc',
            name: 'AES-CBC 密文（Base64）',
            category: 'crypto',
            score: clamp(0.3 + Math.min(0.35, blocks / 20)),
            note: `${sz.note}，共 ${blocks} 个 16 字节块；AES-CBC 需要密钥与 IV 才能解密`,
            evidence: [`Base64 解码长度 ${n} 字节，${body} 是 16 的倍数`],
            algorithm: 'aes-cbc',
          });
          return out;
        }
      }
    }
    // 非 16 倍数但有 12 字节 IV 的 GCM：GCM 密文本身可以是任意长度
    if (n >= 28 && (n - 12) % 16 === 0) {
      out.push({
        id: 'aes-gcm',
        name: 'AES-GCM 密文（Base64）',
        category: 'crypto',
        score: 0.4,
        note: '可能是 AES-GCM（12 字节 IV + 密文，GCM 密文长度不受 16 约束）',
        evidence: [`Base64 解码长度 ${n} 字节`],
        algorithm: 'aes-gcm',
      });
    }
  }
  return out;
}

/** RSA 密文 / PEM 公钥 */
export function detectRsa(ctx: DetectionContext): CandidateDraft[] {
  const s = ctx.s;
  if (/-----BEGIN (RSA )?(PUBLIC|PRIVATE) KEY-----/.test(s)) {
    return [
      {
        id: 'pem-key',
        name: 'PEM 密钥',
        category: 'crypto',
        score: 0.98,
        note: 'PEM 编码的 RSA/EC 公钥或私钥',
        evidence: ['包含 -----BEGIN ... KEY----- 头'],
      },
    ];
  }
  if (s.length >= 200 && /^[A-Za-z0-9+/=\r\n]+$/.test(s)) {
    const dec = decodeBase64(s);
    if (dec.bytes && dec.bytes.length >= 128 && dec.bytes[0] === 0x00) {
      return [
        {
          id: 'rsa-cipher',
          name: 'RSA 密文（Base64，无填充）',
          category: 'crypto',
          score: 0.42,
          note: '解码后以 0x00 开头、长度接近 RSA 模数，常见于 JSEncrypt 输出',
          evidence: [`解码长度 ${dec.bytes.length} 字节`],
        },
      ];
    }
  }
  return [];
}

/** HMAC / 签名形态的短摘要 */
export function detectHmac(ctx: DetectionContext): CandidateDraft[] {
  const raw = ctx.s.replace(/^0x/i, '');
  if (!/^[0-9a-fA-F]+$/.test(raw)) return [];
  const len = raw.length;
  if (len !== 32 && len !== 40 && len !== 64) return [];
  // 由 hash 检测器负责主判定，这里只做「可能是 HMAC」的补充说明
  return [];
}

/** UUID / GUID */
export function detectUuid(ctx: DetectionContext): CandidateDraft[] {
  const s = ctx.s;
  // 标准 8-4-4-4-12；也兼容 sans 大括号写法
  const m = /^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$/.exec(s);
  if (!m) return [];
  const variants = [
    { key: 'v1', re: /^.{14}1/, note: '时间戳版本（MAC 地址）' },
    { key: 'v3', re: /^.{14}3/, note: 'MD5 名称哈希' },
    { key: 'v4', re: /^.{14}4/, note: '随机生成' },
    { key: 'v5', re: /^.{14}5/, note: 'SHA-1 名称哈希' },
  ];
  const v = variants.find((x) => x.re.test(s.toLowerCase()));
  return [
    {
      id: 'uuid',
      name: `UUID${v ? ` ${v.key}` : ''}`,
      category: 'data',
      score: 0.9,
      note: v ? `标准 UUID：${v.note}` : '符合 UUID 格式的 36 位标识符',
      evidence: ['16 进制 + 固定分隔位置'],
      algorithm: v?.key,
    },
  ];
}

/** Base58Check（比特币地址 / WIF） */
export function detectBase58Check(ctx: DetectionContext): CandidateDraft[] {
  const s = ctx.s;
  if (!/^[1-9A-HJ-NP-Za-km-z]{20,}$/.test(s)) return [];
  if (/[0OIl]/.test(s)) return [];
  const bytes = decodeBase58(s);
  if (!bytes || bytes.length < 5) return [];
  const payload = bytes.slice(0, bytes.length - 4);
  const checksum = bytes.slice(bytes.length - 4);
  const expected = doubleSha256(payload).slice(0, 4);
  const ok = checksum.every((b, i) => b === expected[i]);
  if (!ok) return [];
  const version = payload[0];
  let kind = 'Base58Check';
  if (version === 0x00) kind = '比特币地址（P2PKH）';
  else if (version === 0x05) kind = '比特币地址（P2SH）';
  else if (version === 0x80) kind = '比特币 WIF 私钥';
  return [
    {
      id: 'base58check',
      name: kind,
      category: 'data',
      score: 0.97,
      note: `校验和通过（双 SHA-256），${kind}`,
      evidence: ['后 4 字节 = payload 的 SHA-256 双哈希前 4 字节'],
    },
  ];
}

/** 时间戳（Unix 秒 / 毫秒、ISO 8601） */
export function detectTimestamp(ctx: DetectionContext): CandidateDraft[] {
  const s = ctx.s;
  if (/^[0-9]{10}$/.test(s)) {
    const n = Number(s);
    if (n >= 946684800 && n <= 4102444800) return [tsDraft(`Unix 时间戳（秒）：${new Date(n * 1000).toISOString()}`)];
  }
  if (/^[0-9]{13}$/.test(s)) {
    const ms = Number(s);
    if (ms >= 946684800000 && ms <= 4102444800000) return [tsDraft(`Unix 时间戳（毫秒）：${new Date(ms).toISOString()}`)];
  }
  if (/^[0-9]{17,19}$/.test(s)) {
    const ns = BigInt(s);
    const sec = Number(ns / 1000000000n);
    if (sec > 946684800 && sec < 4102444800) return [tsDraft(`纳秒时间戳：${new Date(sec * 1000).toISOString()}`)];
  }
  if (/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}/.test(s)) {
    const d = new Date(s);
    if (!isNaN(+d)) return [tsDraft(`ISO 8601 时间：${d.toISOString()}`)];
  }
  return [];
}

function tsDraft(note: string): CandidateDraft {
  return {
    id: 'timestamp',
    name: '时间戳',
    category: 'data',
    score: 0.88,
    note,
    evidence: ['数值落在 2000-2100 年的时间范围内'],
  };
}

/** 纯数字 / 短标识 */
export function detectNumericId(ctx: DetectionContext): CandidateDraft[] {
  if (!/^[0-9]+$/.test(ctx.s)) return [];
  const len = ctx.s.length;
  if (len >= 1 && len <= 12) {
    return [
      {
        id: 'numeric-id',
        name: '数字 ID / 普通数字',
        category: 'data',
        score: 0.25,
        note: '普通十进制数字，不是编码或密文',
        evidence: [`长度 ${len} 的纯数字`],
      },
    ];
  }
  return [];
}
