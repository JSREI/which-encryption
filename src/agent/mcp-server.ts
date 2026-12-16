#!/usr/bin/env node
/**
 * 极简 MCP（Model Context Protocol）server。
 *
 * 目标：让任意支持 MCP 的 Agent 直接对接到本项目的识别能力，
 * 同时不引入第三方依赖（零安装即可 npx 运行）。
 *
 * 协议：stdio + JSON-RPC 2.0，覆盖 initialize / tools/list / tools/call / ping。
 * 使用方式：
 *   which-encryption-mcp                 # 由 Agent 托管 stdio
 */

import { createInterface } from 'node:readline';
import { analyze } from '../core/index.ts';
import { runRange } from '../lab/range-runner.ts';
import { toCompactJson } from './format.ts';

const SERVER_NAME = 'which-encryption';
const SERVER_VERSION = '0.1.0';

const TOOLS = [
  {
    name: 'analyze_text',
    description:
      '识别任意字符串是什么编码 / 哈希 / 加密结构，返回概率排序的候选、判断依据与解码链。输入可以是 Base64、URL 编码、Hex、JWT、AES 密文等。',
    inputSchema: {
      type: 'object',
      properties: {
        text: { type: 'string', description: '待识别的字符串' },
        plaintext: {
          type: 'string',
          description: '可选：若能提供原文，将精确校验 MD5/SHA 等哈希算法',
        },
        maxCandidates: { type: 'number', description: '最多返回候选数，默认 8' },
      },
      required: ['text'],
    },
  },
  {
    name: 'explain_encoding',
    description: '只返回最可能的一个结论和解码链，适合快速判断。',
    inputSchema: {
      type: 'object',
      properties: {
        text: { type: 'string', description: '待识别的字符串' },
      },
      required: ['text'],
    },
  },
  {
    name: 'run_range',
    description: '运行内置靶场（确定性生成的编码/哈希/加密样本 + 负样本），返回 top-1 命中率、MRR 与误报数。',
    inputSchema: { type: 'object', properties: {} },
  },
  {
    name: 'decode_chain',
    description: '逐层解码一个经过多层编码的字符串（如 Base64 → Hex → UTF-8），返回每一步的结果。',
    inputSchema: {
      type: 'object',
      properties: {
        text: { type: 'string', description: '待解码的字符串' },
        maxDepth: { type: 'number', description: '最大解码深度，默认 3' },
      },
      required: ['text'],
    },
  },
];

interface JsonRpcRequest {
  jsonrpc: '2.0';
  id?: number | string | null;
  method: string;
  params?: Record<string, unknown>;
}

function send(payload: unknown) {
  process.stdout.write(JSON.stringify(payload) + '\n');
}

function reply(id: number | string | null | undefined, result: unknown) {
  send({ jsonrpc: '2.0', id: id ?? null, result });
}

function replyError(id: number | string | null | undefined, code: number, message: string) {
  send({ jsonrpc: '2.0', id: id ?? null, error: { code, message } });
}

function textContent(text: string) {
  return { content: [{ type: 'text', text }] };
}

function callTool(name: string, args: Record<string, unknown>) {
  if (name === 'run_range') {
    const report = runRange();
    const top1 = (report.top1 / report.total) * 100;
    const stressSupported = report.stress.filter((s) => s.supported === true).length;
    const stressTracked = report.stress.filter((s) => s.supported !== null).length;
    return textContent(
      `top-1 ${report.top1}/${report.total} (${top1.toFixed(1)}%) · top-3 ${report.top3}/${report.total} · MRR ${report.mrr.toFixed(3)} · 误报 ${report.negatives.falsePositive}/${report.negatives.total}` +
        ` · 第三方语料 ${report.byOrigin.external.top1}/${report.byOrigin.external.total}` +
        ` · 压力集覆盖 ${stressSupported}/${stressTracked}` +
        (report.failures.length
          ? '\n失败样本：' + report.failures.map((f) => `${f.label}→${f.top?.id ?? 'none'}(${f.failReason})`).join('，')
          : ''),
    );
  }

  const text = String(args.text ?? '');
  if (!text) return textContent('错误：text 不能为空');

  if (name === 'analyze_text') {
    const result = analyze(text, {
      plaintext: args.plaintext ? String(args.plaintext) : undefined,
      maxCandidates: Number(args.maxCandidates) || 8,
    });
    return textContent(JSON.stringify(toCompactJson(result), null, 2));
  }

  if (name === 'explain_encoding') {
    const result = analyze(text);
    const top = result.top;
    if (!top) return textContent('无法识别');
    const chain = result.decodeChain.map((s, i) => `${i + 1}. ${s.name} → ${s.value}`).join('\n');
    return textContent(`${top.name}（概率 ${(top.probability * 100).toFixed(2)}%）\n${top.note}${chain ? `\n\n${chain}` : ''}`);
  }

  if (name === 'decode_chain') {
    const result = analyze(text, { maxDepth: Math.min(Number(args.maxDepth) || 3, 6), tryDecode: true });
    if (!result.decodeChain.length) return textContent('没有可解码的层');
    return textContent(
      result.decodeChain.map((s, i) => `[${i + 1}] ${s.name}\n${s.value}`).join('\n\n'),
    );
  }

  return textContent(`未知工具：${name}`);
}

function handle(req: JsonRpcRequest) {
  switch (req.method) {
    case 'initialize':
      reply(req.id, {
        protocolVersion: '2024-11-05',
        capabilities: { tools: {} },
        serverInfo: { name: SERVER_NAME, version: SERVER_VERSION },
      });
      return;
    case 'notifications/initialized':
    case 'initialized':
      return;
    case 'ping':
      reply(req.id, {});
      return;
    case 'tools/list':
      reply(req.id, { tools: TOOLS });
      return;
    case 'tools/call': {
      const params = req.params ?? {};
      const name = String(params.name ?? '');
      const result = callTool(name, (params.arguments as Record<string, unknown>) ?? {});
      reply(req.id, result);
      return;
    }
    default:
      replyError(req.id, -32601, `不支持的方法：${req.method}`);
  }
}

function main() {
  const rl = createInterface({ input: process.stdin });
  rl.on('line', (line) => {
    const trimmed = line.trim();
    if (!trimmed) return;
    let req: JsonRpcRequest;
    try {
      req = JSON.parse(trimmed);
    } catch {
      replyError(null, -32700, 'JSON 解析失败');
      return;
    }
    if (!req || typeof req !== 'object' || typeof req.method !== 'string') {
      replyError((req as JsonRpcRequest | undefined)?.id, -32600, '不是合法的 JSON-RPC 请求');
      return;
    }
    try {
      handle(req);
    } catch (err) {
      replyError(req.id, -32603, err instanceof Error ? err.message : '内部错误');
    }
  });
  rl.on('close', () => process.exit(0));
}

main();
