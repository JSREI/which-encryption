import { describe, expect, it } from 'vitest';
import { execFileSync, spawnSync } from 'node:child_process';
import { join } from 'node:path';

/**
 * 这些测试验证打包后的 Agent 产物（bin/*.mjs）真实可用：
 *   - CLI 参数与 JSON 输出；
 *   - MCP server 的 stdio JSON-RPC 握手与工具调用。
 * 需要先执行 `npm run build`（或 `npm run build:agent`）。
 * CI 工作流里 build 步骤排在 test 之前；本地跑测试前也请先构建一次。
 */

const ROOT = join(import.meta.dirname, '..');
const CLI = join(ROOT, 'bin/which-encryption.mjs');
const MCP = join(ROOT, 'bin/which-encryption-mcp.mjs');

describe('CLI', () => {
  it('输出 JSON 且包含 top 结果', () => {
    const out = execFileSync(process.execPath, [CLI, 'aGVsbG8gd29ybGQ=', '--json'], {
      encoding: 'utf8',
    });
    const parsed = JSON.parse(out);
    expect(parsed.top.id).toBe('base64');
    expect(parsed.candidates[0].probability).toBeGreaterThan(0.5);
  });

  it('提供明文时精确判定哈希', () => {
    const out = execFileSync(
      process.execPath,
      [CLI, '5d41402abc4b2a76b9719d911017c592', '--plaintext', 'hello', '--json'],
      { encoding: 'utf8' },
    );
    const parsed = JSON.parse(out);
    expect(parsed.top.id).toBe('hash-md5');
    expect(parsed.top.probability).toBeGreaterThan(0.9);
  });

  it('--stdin 从标准输入读取', () => {
    const res = spawnSync(process.execPath, [CLI, '--stdin', '--one-line'], {
      input: 'aGVsbG8gd29ybGQ=',
      encoding: 'utf8',
    });
    expect(res.stdout).toContain('Base64');
  });

  it('--fail-under 未达标时退出码为 2', () => {
    const ambiguous = spawnSync(process.execPath, [CLI, '1e3a8a', '--fail-under', '1.01'], {
      encoding: 'utf8',
    });
    expect(ambiguous.status).toBe(2);
  });
});

describe('MCP server', () => {
  function call(lines: unknown[]): unknown[] {
    const res = spawnSync(process.execPath, [MCP], {
      input: lines.map((l) => JSON.stringify(l)).join('\n') + '\n',
      encoding: 'utf8',
      timeout: 10_000,
    });
    return res.stdout
      .split('\n')
      .filter(Boolean)
      .map((l) => JSON.parse(l));
  }

  it('完成 initialize / tools/list 握手', () => {
    const out = call([
      { jsonrpc: '2.0', id: 1, method: 'initialize', params: {} },
      { jsonrpc: '2.0', method: 'notifications/initialized' },
      { jsonrpc: '2.0', id: 2, method: 'tools/list' },
    ]);
    const init = out.find((m) => (m as { id?: number }).id === 1) as {
      result: { serverInfo: { name: string }; capabilities: { tools: object } };
    };
    expect(init.result.serverInfo.name).toBe('which-encryption');
    expect(init.result.capabilities.tools).toBeTruthy();
    const tools = out.find((m) => (m as { id?: number }).id === 2) as {
      result: { tools: { name: string }[] };
    };
    expect(tools.result.tools.map((t) => t.name)).toContain('analyze_text');
  });

  it('tools/call 调用 analyze_text 返回结论', () => {
    const out = call([
      { jsonrpc: '2.0', id: 1, method: 'initialize', params: {} },
      {
        jsonrpc: '2.0',
        id: 2,
        method: 'tools/call',
        params: { name: 'analyze_text', arguments: { text: 'aGVsbG8gd29ybGQ=' } },
      },
    ]);
    const res = out.find((m) => (m as { id?: number }).id === 2) as {
      result: { content: { text: string }[] };
    };
    const text = res.result.content[0].text;
    expect(text).toContain('base64');
  });

  it('未知方法返回 JSON-RPC 错误', () => {
    const out = call([{ jsonrpc: '2.0', id: 9, method: 'no/such/method' }]);
    const err = out.find((m) => (m as { id?: number }).id === 9) as { error: { code: number } };
    expect(err.error.code).toBe(-32601);
  });
});

