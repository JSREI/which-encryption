# which-encryption

> 粘贴一段字符串，自动判断它**是什么编码 / 哈希 / 加密结构**，以及对应的**概率**。

[在线使用](https://jsrei.github.io/which-encryption/) · [给 Agent 用](#四给-agent-用cli--mcp--npm-库) · [JSREI](https://github.com/JSREI)

---

## 它解决什么问题

逆向、安全分析、日志排查时，最常遇到的第一个问题是「这一串到底是什么」：

```text
aGVsbG8gd29ybGQ=                     → Base64
eyJhbGciOi...eyJzdWIiOi...           → JWT
5d41402abc4b2a76b9719d911017c592     → MD5
%C4%E3%BA%C3%CA%C0%BD%E7             → GB2312（URL 编码）
.... . .-.. .-.. ---                 → 摩尔斯电码
f81d4fae-7dec-11d0-a765-00a0c91e6bf6 → UUID
```

which-encryption 会把候选按概率排序，给出**依据**，并尝试**逐层解码**直到看到明文。
它不保证破解（AES/RSA 没有密钥谁也破不了），但它能告诉你：

- 这串东西**最可能是什么**，有多大把握；
- 如果是可逆编码，**解码链**是什么、结果是什么；
- 如果是哈希，**可能是哪种算法**——若你提供明文，还能**精确校验**。

## 支持识别

| 类别 | 内容 |
| --- | --- |
| 编码 | Base64 / Base64URL / Base32 / Base58、Hex、URL 百分号编码、GB2312/GBK（含老式 `escape()`）、HTML 实体、Unicode 转义、摩尔斯、二进制串、ASCII 十进制、多层编码套娃 |
| 哈希 | 「裸摘要」MD4 / MD5 / SHA-1 / SHA-224 / SHA-256 / SHA-384 / SHA-512 / CRC32，支持提供明文精确校验；Base64 封装的摘要 |
| 哈希（带标识） | 现代密码哈希格式：bcrypt（`$2a/$2b/$2y`）、PHPass（`$P$/$H$`，WordPress/phpBB/Joomla）、SHA-512 Crypt（`$6$`）、SHA-256 Crypt（`$5$`）、MD5 Crypt（`$1$`）、Apache APR1、Django PBKDF2/旧版 `sha256$`、Argon2、scrypt、Drupal 7、MySQL 5.x / MySQL323、PKCS5S2、加盐 `hash:salt`；命中后给出 hashcat / john 模式线索 |
| 加密 / 令牌 | JWT（Header/Payload 解析、`alg=none` 预警）、JWE（5 段紧凑格式）、AES-CBC/GCM 形态、RSA 密文、PEM 公钥/证书、PGP 消息 |
| 凭证 / 密钥 | GitHub / GitLab / Slack / Stripe / SendGrid / npm / PyPI / Shopify / Notion / Discord / Google / Mailchimp / Mailgun、AWS Access Key、TOTP URI、SSH 公钥、PEM/OpenSSH 私钥、age 私钥；Ethereum / Bitcoin（P2PKH/P2SH/Bech32/WIF）/ Solana / XRP / Dogecoin / Monero 地址、数据库连接串 |
| 数据 | UUID、Base58Check（比特币地址 / WIF）、Unix 时间戳、数字 ID |

识别结果带概率，并显式区分「确定性结构」（JWT、UUID、bcrypt、带前缀的 Token）与「字母表猜测」（Base58 vs Base64）。**凭证 / 密码哈希命中时，会主动把 Base64 / Base32 / hex 等字母表候选压到 0**——AWS Access Key 恰好落在 Base64 字母表里，但它不是 Base64。

## 实现要点

- **纯 TypeScript 核心**，不依赖 Node 内置模块，浏览器 / Node 共用一套逻辑；
- 所有分析在浏览器本地完成，**不上传任何数据**；
- 哈希算法（MD5/SHA-1/SHA-256/SHA-512 等）为手写实现，SHA-2 常量由素数平方根/立方根程序生成，避免抄常量出错；
- 内置 GB2312 常用汉字表，用于识别老式中文 URL 编码；
- 概率来自每个检测器的原始分数归一化，并对「已精确校验」的结果加权。

## 一、参考的检测思路

设计时对照了几个成熟项目，只借鉴「判定原理」，没有直接搬代码：

| 项目 | 借鉴的点 | 在本项目中的落点 |
| --- | --- | --- |
| [Ciphey](https://github.com/bee-san/Ciphey) | 用 **checker 组合**判定「解出来是不是明文」，而不是只匹配格式；明文检查采用英文词表 + 四元组统计 + JSON/代码结构 | 解码链的「是否继续向下解」、`textLikelihood`、plain-text 兜底 |
| [lemmeknow](https://github.com/swanandx/lemmeknow)（Ciphey 的格式库） | 120+ 条带 **Rarity** 等级的格式正则；匹配后还要做「可信度」二次校验（URL 必须有 scheme 等） | `src/core/detect/credentials.ts`：只收带强前缀的凭证格式，按确定性给分；靶场的 `external.ts` 直接采用其公开示例 |
| [Name-That-Hash](https://github.com/HashPals/Name-That-Hash) | 用 hashcat / john 的 **原型正则 + 流行度排序**：32 位 hex 同时命中 MD5/MD4/NTLM 等，按常见程度排序 | 哈希按长度出候选、同长算法按使用频率排序（MD5 优先于 MD4） |
| [hashID](https://github.com/psypanda/hashID) / hash-identifier | 覆盖带前缀 / 带盐的哈希形态（`$md5$`、`md5:salt`）；**长度表必须准确** | `src/core/detect/password.ts`：bcrypt / PHPass / crypt / PBKDF2 / Argon2 / scrypt 等原型（hashcat 编号已对照官方 wiki）；修正了 SHA-384 长度（96 hex 而非 48） |

关键结论：**「长度 + 正则」只能给出候选，不能给出概率**。所以本项目把「格式匹配」与「内容可信度」分开打分，再用归一化得到概率；「弱匹配」不会因为只有一个候选就被归一化成 100%。

实现时踩过 / 修掉的真实误报（都进了回归测试）：

- `Base64(明文)` 曾被当成「Base64 封装的摘要」——摘要字节不可能是可读 UTF-8，现在先做可读性判定；
- hex 编码的明文曾被 Base64 抢冠军——先按字节解码，可读则 Base64 大幅降权；
- `AWS Access Key` 曾与 Base64/Base32 并列——凭证 / 密码哈希命中时，弱字母表候选直接压到 0；
- `Ethereum 地址（0x + 40 hex）` 曾被当成 SHA-1 摘要；`Django Token 式` 前缀曾漏识别。

## 二、靶场（评测识别能力）

靶场是知道**真值**的样本集，用来量化而不是凭感觉判断「准不准」。它分四套：

| 语料 | 位置 | 作用 |
| --- | --- | --- |
| **curated** | `src/lab/range.ts` | 手写边界样本 + 每种编码 / 哈希 / 凭证的确定性样例（快，`npm test` 用） |
| **generated** | `src/lab/generator.ts` | 按固定种子生成的 **10 万+** 大规模语料：长度 × 字符集 × 形态 × 嵌套 × 哈希算法 × 凭证类型轮流覆盖 |
| **external** | `src/lab/external.ts` | **冻结**的第三方串：直接取自 lemmeknow / hashID / openssl / Python 标准库的公开示例，不随引擎改动重新生成 |
| **stress** | `src/lab/range.ts` 的 `stressVectors()` | 真实世界会遇到、但未必已覆盖的形态（SHA-3、yescrypt、base85、uuencode、QP、protobuf…）。**只统计覆盖率，不设门槛**，用来观察引擎能力趋势 |

```bash
npm run build:agent
node bin/which-encryption-range.mjs              # 精选集（快，默认）
node bin/which-encryption-range.mjs --large      # 大规模语料：11.5 万正样本 + 4 万负样本
node bin/which-encryption-range.mjs --json       # 机器可读（CI / 看板）
node bin/which-encryption-range.mjs --strict     # 未达门槛时退出码 1
node bin/which-encryption-range.mjs --failures   # 只看失败样本
# --large 规模可调（CI 夜间任务）：
WE_RANGE_SELF=200000 WE_RANGE_EXTERNAL=10000 WE_RANGE_NEGATIVES=80000 node bin/which-encryption-range.mjs --large
```

当前指标（固定种子，可复现）：

| 指标 | 精选集 | 大规模语料（`--large`） |
| --- | --- | --- |
| 正样本 | 95 | **114 997** |
| top-1 命中 | 95/95（100%） | 114 997/114 997（100%） |
| top-3 命中 | 100% | 100% |
| MRR | 1.000 | 1.000 |
| 负样本误报 | 0/30 | 7/40 000（0.02%） |
| 第三方冻结语料 | 26/26 | 5 000/5 000 |
| 压力集覆盖率 | 16/16 | 16/16 |

门槛写在 `range-runner.ts` 的 `THRESHOLDS`（top1 ≥ 95%、MRR ≥ 0.95、**按类别**误报 ≤ 10%），`tests/range.test.ts` 与 `--strict` 共用同一份定义。Nightly 工作流 `.github/workflows/large-range.yml` 每天跑一次 10 万+ 的 `--strict`，未达门槛会让 CI 失败。

失败样本会带失败原因（`top-wrong` 排序错 / `missed` 未识别 / `no-candidates`），并列出冠军是谁，方便直接定位是「缺检测器」还是「打分被抢」。按来源、按类别、按转换族分别统计，避免「自造样本全过就以为天下无敌」。

**剩余 7 条负样本「误报」是刻意保留的**：Solana 公钥与随机 token 在结构上完全无法区分（都是 32 字节随机 Base58、没有校验和）。真实地址远多于同形随机串，所以引擎仍把它作为 top，但概率压到 60% 并与「普通文本」并列，不假装确定。XRP 地址则用 Ripple 字母表做 Base58Check 校验，通过才是 95% 的确定结论。

> 100% 本身是过拟合的警示而不是炫耀的资本：self 与 generated 都是「已知形态」，真实世界的未知形态都在 stress 里。要提升泛化能力，正确做法是**把真实遇到的新形态补进 stress → 实现检测器 → 它才会变成 positive**，而不是只改阈值让报告变绿。

## 三、本地开发与部署

```bash
npm install
npm run dev          # http://localhost:5173
npm test             # 运行识别引擎测试
npm run build        # 构建 web + 库 + CLI/MCP 产物
```

部署：推送到 `main` 后由 GitHub Actions 自动构建并发布到 <https://jsrei.github.io/which-encryption/>。
首次部署需要在仓库 **Settings → Pages → Source** 选择 **GitHub Actions**（本仓库已配置）。

## 四、给 Agent 用：CLI / MCP / npm 库

**线上已发布**：

- 网页：<https://jsrei.github.io/which-encryption/>
- 浏览器可直接 import 的库：`https://jsrei.github.io/which-encryption/lib/which-encryption.mjs`

同一套识别逻辑有三种对接方式。

### 1. CLI

```bash
# 直接运行（克隆后）
node bin/which-encryption.mjs "aGVsbG8gd29ybGQ="
node bin/which-encryption.mjs "5d41402abc4b2a76b9719d911017c592" --plaintext hello --json

# 从标准输入读取
echo "aGVsbG8=" | node bin/which-encryption.mjs --stdin

# 安装后使用
npm i -g which-encryption   # 之后可直接 which-encryption "..."
```

选项：

| 参数 | 说明 |
| --- | --- |
| `--json` | 输出 JSON，便于程序消费 |
| `-m, --markdown` | 输出 Markdown 表格 |
| `--one-line` | 一行摘要 |
| `--stdin` | 从标准输入读取 |
| `--plaintext <明文>` | 精确校验是哪种哈希 |
| `--max-candidates N` | 最多返回几个候选 |
| `--fail-under N` | 最高概率低于 N 时退出码为 2 |

### 2. MCP Server

零依赖、stdio 协议，`initialize / tools/list / tools/call` 均已实现，可直接挂到
Claude Code、Cursor、其它支持 MCP 的 Agent 上。

```jsonc
// Claude Code: ~/.claude.json 或项目 .mcp.json
{
  "mcpServers": {
    "which-encryption": {
      "command": "node",
      "args": ["/absolute/path/to/which-encryption/bin/which-encryption-mcp.mjs"]
    }
  }
}
```

提供的工具：

- `analyze_text`：返回概率排序的候选 + 依据；
- `explain_encoding`：只给最可能的结论与解码链；
- `decode_chain`：逐层解码；
- `run_range`：运行靶场，返回命中率与误报数。

### 3. npm 库 / 浏览器模块

```ts
import { analyze } from 'which-encryption';

const result = analyze('5d41402abc4b2a76b9719d911017c592', { plaintext: 'hello' });
// result.top     → { id: 'hash-md5', name: 'MD5 哈希（已校验）', probability: 0.99, ... }
// result.candidates
// result.decodeChain
// result.probabilities  → { encoding, hash, crypto, data } 各类别概率
```

浏览器里也可直接动态加载 Pages 上发布的模块：

```js
const { analyze } = await import('https://jsrei.github.io/which-encryption/lib/which-encryption.mjs');
```

`analyze` 的返回结构（Agent 消费建议只看这几个字段）：

```ts
interface AnalysisResult {
  top: Candidate | null;          // 最可能结论
  candidates: Candidate[];        // 概率排序的候选
  probabilities: Record<string, number>;  // 按类别聚合
  decodeChain: ChainStep[];       // 逐层解码结果
  attempts: DecodeAttempt[];      // 每种解码器能否解开
  meta: { inputLength; isPureToken; entropy; charsetName; ... };
}
```

## 五、测试

```bash
npm run build   # 集成测试依赖 bin/ 产物
npm test        # 115 个测试：识别引擎、密码哈希 / 凭证、特殊编码、靶场、误报回归、CLI 与 MCP 握手
WE_RANGE_LARGE=1 npx vitest run tests/range.test.ts   # 额外跑 10 万+ 大规模语料（约 40s）
```

集成测试直接驱动 `bin/which-encryption.mjs` 与 `bin/which-encryption-mcp.mjs`，
验证 CLI 参数、JSON 输出和 stdio JSON-RPC 调用链。

## 六、项目结构

```text
src/
├── core/              纯 TS 识别引擎（浏览器 / Node 通用）
│   ├── analyze.ts     主入口 analyze()
│   ├── detect/        编码 / 哈希 / 加密结构 / 密码哈希 / 凭证 / 特殊编码检测器
│   ├── decoders.ts    逐层解码链
│   ├── hashes.ts      MD5/SHA 等手写实现
│   ├── gb2312.ts      中文编码表
├── lab/               靶场（Node only，不进浏览器产物）
│   ├── range.ts       手写样本 + 压力集
│   ├── generator.ts   10 万+ 大规模确定性语料（含 Python 标准库交叉验证）
│   ├── external.ts    第三方冻结语料
│   └── range-runner.ts 指标统计
├── agent/             CLI / MCP server / 靶场报告 / 格式化
├── main.tsx           React 界面
public/lib/            发布的浏览器库（构建产物）
```

## License

MIT

[JSREI](https://github.com/JSREI) · JavaScript Reverse Engineering Infrastructure
