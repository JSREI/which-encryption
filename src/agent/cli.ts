#!/usr/bin/env node
/**
 * which-encryption 命令行工具。
 *
 * 用法：
 *   which-encryption <string>
 *   which-encryption <string> --json
 *   which-encryption <string> --plaintext hello    # 精确校验哈希
 *   echo '<string>' | which-encryption --stdin
 *
 * 退出码：
 *   0 正常；1 无输入/用法错误。
 *   --fail-under 0.8 时，若最高概率低于阈值则退出码为 2（便于脚本判断）。
 */

import { analyze } from '../core/index.ts';
import { toCompactJson, toMarkdown, toOneLiner } from './format.ts';

interface CliOptions {
  input: string | null;
  json: boolean;
  markdown: boolean;
  oneLine: boolean;
  stdin: boolean;
  plaintext?: string;
  maxCandidates?: number;
  depth?: number;
  failUnder?: number;
}

function parseArgs(argv: string[]): CliOptions {
  const opts: CliOptions = { input: null, json: false, markdown: false, oneLine: false, stdin: false };
  const positional: string[] = [];
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    switch (arg) {
      case '--json':
        opts.json = true;
        break;
      case '--markdown':
      case '-m':
        opts.markdown = true;
        break;
      case '--one-line':
        opts.oneLine = true;
        break;
      case '--stdin':
        opts.stdin = true;
        break;
      case '--plaintext':
        opts.plaintext = argv[++i];
        break;
      case '--max-candidates':
        opts.maxCandidates = Number(argv[++i]);
        break;
      case '--depth':
        opts.depth = Number(argv[++i]);
        break;
      case '--fail-under':
        opts.failUnder = Number(argv[++i]);
        break;
      case '--help':
      case '-h':
        printHelp();
        process.exit(0);
      default:
        if (arg.startsWith('--')) {
          console.error(`未知参数：${arg}`);
          process.exit(1);
        }
        positional.push(arg);
    }
  }
  opts.input = positional.join(' ') || null;
  return opts;
}

function printHelp() {
  console.log(`which-encryption — 识别字符串是什么编码 / 加密 / 哈希

用法：
  which-encryption "字符串" [选项]
  echo "字符串" | which-encryption --stdin [选项]

选项：
  --json              输出 JSON（便于程序消费）
  -m, --markdown      输出 Markdown 表格
  --one-line          输出一行摘要
  --stdin             从标准输入读取
  --plaintext <明文>   提供明文时，精确校验是哪种哈希
  --max-candidates N  最多返回候选数（默认 8）
  --depth N           解码链最大深度（默认 3）
  --fail-under N      最高概率低于 N 时退出码为 2
  -h, --help          显示帮助

示例：
  which-encryption "aGVsbG8gd29ybGQ="
  which-encryption 5d41402abc4b2a76b9719d911017c592 --plaintext hello --json
`);
}

async function readStdin(): Promise<string> {
  const chunks: string[] = [];
  for await (const chunk of process.stdin) chunks.push(chunk.toString());
  return chunks.join('');
}

async function main() {
  const opts = parseArgs(process.argv.slice(2));
  let input = opts.input;
  if (opts.stdin) input = await readStdin();
  if (input === null) {
    printHelp();
    process.exit(1);
  }

  const result = analyze(input, {
    plaintext: opts.plaintext,
    maxCandidates: opts.maxCandidates,
    maxDepth: opts.depth,
  });

  if (opts.json) {
    console.log(JSON.stringify(toCompactJson(result), null, 2));
  } else if (opts.oneLine) {
    console.log(toOneLiner(result));
  } else if (opts.markdown) {
    console.log(toMarkdown(result));
  } else {
    // 默认：人类可读的简要输出
    console.log(toMarkdown(result));
  }

  if (opts.failUnder !== undefined && (result.top?.probability ?? 0) < opts.failUnder) {
    process.exit(2);
  }
}

main().catch((err) => {
  console.error(err instanceof Error ? err.message : String(err));
  process.exit(1);
});
