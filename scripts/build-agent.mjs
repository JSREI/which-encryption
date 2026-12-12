/**
 * 构建 Agent 产物：
 *   - bin/which-encryption.mjs   CLI
 *   - bin/which-encryption-mcp.mjs MCP stdio server
 *
 * 都通过 esbuild 打包成单文件，方便 `npx` 或直接 node 运行。
 */

import { build } from 'esbuild';
import { chmodSync, mkdirSync } from 'node:fs';

mkdirSync('bin', { recursive: true });

await build({
  entryPoints: ['src/agent/cli.ts'],
  outfile: 'bin/which-encryption.mjs',
  bundle: true,
  platform: 'node',
  format: 'esm',
  target: 'node18',
});

await build({
  entryPoints: ['src/agent/mcp-server.ts'],
  outfile: 'bin/which-encryption-mcp.mjs',
  bundle: true,
  platform: 'node',
  format: 'esm',
  target: 'node18',
});

await build({
  entryPoints: ['src/agent/range-cli.ts'],
  outfile: 'bin/which-encryption-range.mjs',
  bundle: true,
  platform: 'node',
  format: 'esm',
  target: 'node18',
});

chmodSync('bin/which-encryption.mjs', 0o755);
chmodSync('bin/which-encryption-mcp.mjs', 0o755);
chmodSync('bin/which-encryption-range.mjs', 0o755);
console.log('agent binaries built');
