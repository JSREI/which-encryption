import { describe, expect, it } from 'vitest';
import { analyze } from '../src/core/analyze.ts';

/**
 * 真实世界误报回归集。
 *
 * 这些串都来自「代码 / 日志 / 查询串 / CSS / MIME」等日常文本，它们与
 * 某种编码的字符集高度重合，是引擎最容易被骗的地方。每一条都曾是
 * 靶场里真实抓出来的误报，修好后冻结在这里。
 */

describe('普通代码 / 日志文本不误报', () => {
  const negatives: [string, string][] = [
    // 查询串里的 `=` 只是键值分隔，不是 QP 的 `=XX`
    ['查询串 1', 'size=b09pgm0cgc&page=69'],
    ['查询串 2', 'sort=e6t&page=80'],
    ['查询串 3', 'page=da32&size=152'],
    ['查询串 4', 'q=8f1123vbfra&size=126'],
    // CSS 类名被 `.` 切成两段，像 JWS compact
    ['CSS 类名 1', '.nav-btn-card'],
    ['CSS 类名 2', '.card__header--hover'],
    ['CSS 类名 3', '.footer-item-header'],
    // MIME 类型 / 文件路径落在 Base64 字母表
    ['MIME 类型', 'application/json'],
    ['文件路径', '/usr/local/lib/main.js'],
    ['文件路径 2', './dist/assets/index.js'],
    // slug 落在 base64url 字母表
    ['URL slug', 'getting-started-v2'],
    ['URL slug 2', 'api-reference-v2'],
    // 短大写数字串恰好能「解出」可读碎片
    ['短大写 token', 'SC05VU90S5'],
    // 8 位数字贪心解码出 ` Q3W` / `OXH,`
    ['git 短哈希', '32815187'],
    ['数字 ID', '79887244'],
    // 常见代码 / 配置
    ['JSON 片段', '{"userId":"a1b2c3d4"}'],
    ['代码行', 'const total = count * 2;'],
    ['日志行', '[INFO] request hit in 123ms'],
    ['日志行 2', '[ERROR] db timeout in 5000ms'],
    ['常量名', 'MAX_RETRY_COUNT'],
    ['协议常量', 'text/html; charset=utf-8'],
    ['语言标签', 'zh-CN'],
    ['带单位数值', '1024px'],
    ['日程', 'Monday 09:00'],
  ];

  for (const [label, text] of negatives) {
    it(`不误报：${label}`, () => {
      const r = analyze(text);
      expect(r.top?.id, `输入 ${JSON.stringify(text)} 被判成 ${r.top?.id}`).toBe('plain-text');
    });
  }
});

describe('真实编码仍然命中', () => {
  const positives: [string, string, string][] = [
    ['quoted-printable（UTF-8 字节）', 'name= =E5=95=86=E5=93=81', 'quoted-printable'],
    ['quoted-printable（JSON 内嵌）', '{"name":"=E4=BB=B7=E6=A0=BC"}', 'quoted-printable'],
    ['ASCII 十进制', '97100109105110', 'ascii-decimal'],
    ['ASCII 十进制（三位）', '072105032116104101114101', 'ascii-decimal'],
  ];

  for (const [label, text, expectId] of positives) {
    it(`命中：${label}`, () => {
      expect(analyze(text).top?.id).toBe(expectId);
    });
  }
});
