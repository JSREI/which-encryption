import { useClipboard } from '../hooks.ts';

function CodeBlock({ label, code }: { label: string; code: string }) {
  const { copied, copy } = useClipboard();
  return (
    <div className="code-block">
      <div className="code-head">
        <span className="code-label">{label}</span>
        <button className="text-action" onClick={() => copy(code, label)}>
          {copied === label ? '已复制' : '复制'}
        </button>
      </div>
      <pre className="code-body">{code}</pre>
    </div>
  );
}

export function IntegratePage() {
  // 线上发布的固定地址：文档里写死更稳妥，避免本地预览时抄到 localhost
  const libUrl = 'https://jsrei.github.io/which-encryption/lib/which-encryption.mjs';
  const mcpPath = '/absolute/path/to/which-encryption/bin/which-encryption-mcp.mjs';

  return (
    <>
      <section className="lede">
        <p className="lede-kicker">接入</p>
        <h1 className="lede-title">同一套判断逻辑，四种用法</h1>
        <p className="lede-body">
          网页、CLI、MCP Server 与浏览器模块都调用同一份纯 TypeScript 核心。
          在网页里识别的结果，和 Agent 拿到的是同一个数据结构。
        </p>
      </section>

      <section className="integrations">
        <article className="integration">
          <header className="integration-head">
            <span className="integration-name">CLI</span>
            <span className="integration-note">单次调用、脚本、管道</span>
          </header>
          <CodeBlock
            label="命令行"
            code={`# 直接识别
node bin/which-encryption.mjs "aGVsbG8gd29ybGQ="

# 提供原文，精确判断哈希算法
node bin/which-encryption.mjs "5d41402abc4b2a76b9719d911017c592" --plaintext hello --json

# 从标准输入读
echo "aGVsbG8=" | node bin/which-encryption.mjs --stdin

# 全局安装后
npm i -g which-encryption
which-encryption "5d41402abc4b2a76b9719d911017c592"`}
          />
          <p className="integration-detail">
            <code>--json</code> 输出机器可读结果，<code>--one-line</code> 输出一行摘要，
            <code>--fail-under N</code> 在最高概率低于 N 时以退出码 2 结束，便于脚本判定。
          </p>
        </article>

        <article className="integration">
          <header className="integration-head">
            <span className="integration-name">MCP Server</span>
            <span className="integration-note">Claude Code、Cursor 等支持 MCP 的 Agent</span>
          </header>
          <CodeBlock
            label="claude_desktop_config / .mcp.json"
            code={`{
  "mcpServers": {
    "which-encryption": {
      "command": "node",
      "args": ["${mcpPath}"]
    }
  }
}`}
          />
          <p className="integration-detail">
            零依赖、stdio 协议，实现 <code>initialize</code>、<code>tools/list</code>、<code>tools/call</code>。
            提供四个工具：<code>analyze_text</code>、<code>explain_encoding</code>、
            <code>decode_chain</code>、<code>run_range</code>。
          </p>
        </article>

        <article className="integration">
          <header className="integration-head">
            <span className="integration-name">npm 库</span>
            <span className="integration-note">Node 项目里直接调用</span>
          </header>
          <CodeBlock
            label="TypeScript"
            code={`import { analyze } from 'which-encryption';

const result = analyze('5d41402abc4b2a76b9719d911017c592', { plaintext: 'hello' });

result.top;          // 最可能的结论
result.candidates;   // 概率排序的候选
result.decodeChain;  // 逐层解码结果
result.probabilities; // 按类别聚合`}
          />
        </article>

        <article className="integration">
          <header className="integration-head">
            <span className="integration-name">浏览器模块</span>
            <span className="integration-note">无需安装，直接从线上加载</span>
          </header>
          <CodeBlock
            label="ES module"
            code={`const { analyze } = await import(
  '${libUrl}'
);

console.log(analyze('aGVsbG8gd29ybGQ=').top);`}
          />
          <p className="integration-detail">
            这个模块就是网页本身用的那份代码，同样在浏览器里运行，不上传数据。
          </p>
        </article>
      </section>

      <section className="payload">
        <span className="detail-key">返回结构</span>
        <CodeBlock
          label="AnalysisResult"
          code={`interface Candidate {
  id: string;           // 稳定标识，如 hash-md5 / jwt / github-token
  name: string;         // 展示名称
  category: 'encoding' | 'hash' | 'crypto' | 'credential' | 'data';
  probability: number;  // 0 到 1
  note: string;         // 一句话结论
  evidence?: string[];  // 判断依据
  algorithm?: string;
  verified?: boolean;   // 提供原文后精确校验通过
}

interface AnalysisResult {
  top: Candidate | null;
  candidates: Candidate[];
  probabilities: Record<string, number>;
  decodeChain: ChainStep[];
  attempts: DecodeAttempt[];
  meta: { inputLength; isPureToken; entropy; charsetName; ... };
}`}
        />
      </section>

      <section className="page-next">
        <span className="detail-key">下一步</span>
        <div className="next-links">
          <a className="next-link" href="#/">
            先在网页里试一串
          </a>
          <a className="next-link" href="#/benchmark">
            看评测口径
          </a>
        </div>
      </section>
    </>
  );
}
