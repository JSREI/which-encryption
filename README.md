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
| 哈希 | MD4 / MD5 / SHA-1 / SHA-224 / SHA-256 / SHA-384 / SHA-512 / CRC32，支持提供明文精确校验 |
| 加密 / 令牌 | JWT（含 Header/Payload 解析、`alg=none` 预警）、AES-CBC/GCM 密文形态、RSA 密文、PEM 密钥 |
| 数据 | UUID、Base58Check（比特币地址 / WIF）、Unix 时间戳、数字 ID |

识别结果带概率，并显式区分「确定性结构」（JWT、UUID）与「字母表猜测」（Base58 vs Base64）。

## 实现要点

- **纯 TypeScript 核心**，不依赖 Node 内置模块，浏览器 / Node 共用一套逻辑；
- 所有分析在浏览器本地完成，**不上传任何数据**；
- 哈希算法（MD5/SHA-1/SHA-256/SHA-512 等）为手写实现，SHA-2 常量由素数平方根/立方根程序生成，避免抄常量出错；
- 内置 GB2312 常用汉字表，用于识别老式中文 URL 编码；
- 概率来自每个检测器的原始分数归一化，并对「已精确校验」的结果加权。

## 一、本地开发与部署

```bash
npm install
npm run dev          # http://localhost:5173
npm test             # 运行识别引擎测试
npm run build        # 构建 web + 库 + CLI/MCP 产物
```

部署：推送到 `main` 后由 GitHub Actions 自动构建并发布到 <https://jsrei.github.io/which-encryption/>。
首次部署需要在仓库 **Settings → Pages → Source** 选择 **GitHub Actions**（本仓库已配置）。

## 二、给 Agent 用：CLI / MCP / npm 库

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
- `decode_chain`：逐层解码。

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

## 三、测试

```bash
npm run build   # 集成测试依赖 bin/ 产物
npm test        # 42 个测试：识别引擎、误报回归、CLI 与 MCP 握手
```

集成测试直接驱动 `bin/which-encryption.mjs` 与 `bin/which-encryption-mcp.mjs`，
验证 CLI 参数、JSON 输出和 stdio JSON-RPC 调用链。

## 四、项目结构

```text
src/
├── core/              纯 TS 识别引擎（浏览器 / Node 通用）
│   ├── analyze.ts     主入口 analyze()
│   ├── detect/        编码 / 哈希 / 加密结构检测器
│   ├── decoders.ts    逐层解码链
│   ├── hashes.ts      MD5/SHA 等手写实现
│   └── gb2312.ts      中文编码表
├── agent/             CLI / MCP server / 格式化
├── main.tsx           React 界面
public/lib/            发布的浏览器库（构建产物）
```

## License

MIT

[JSREI](https://github.com/JSREI) · JavaScript Reverse Engineering Infrastructure
