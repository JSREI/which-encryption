/**
 * 极简 hash 路由。
 *
 * GitHub Pages 是纯静态托管，没有服务端重写，所以用 `#/路径` 而不是 History API：
 * 任何形态的链接都能直接打开，刷新也不会 404。页面之间用 `navigate()` 切换，
 * 浏览器前进/后退由 `hashchange` 驱动。
 */

export type PageKey = 'identify' | 'capabilities' | 'benchmark' | 'integrate';

export const PAGES: { key: PageKey; path: string; label: string; summary: string }[] = [
  {
    key: 'identify',
    path: '#/',
    label: '识别',
    summary: '粘贴字符串，得到候选结论与解码结果',
  },
  {
    key: 'capabilities',
    path: '#/capabilities',
    label: '能力',
    summary: '能识别哪些编码、哈希、凭证与加密结构',
  },
  {
    key: 'benchmark',
    path: '#/benchmark',
    label: '评测',
    summary: '靶场成绩与已知限制',
  },
  {
    key: 'integrate',
    path: '#/integrate',
    label: '接入',
    summary: 'CLI、MCP Server 与浏览器库',
  },
];

export function parsePage(hash: string): PageKey {
  const clean = hash.replace(/^#\/?/, '').replace(/\/$/, '');
  if (!clean) return 'identify';
  const found = clean.split('/')[0].toLowerCase();
  if (found === 'capabilities' || found === 'benchmark' || found === 'integrate') return found;
  return 'identify';
}

export function pathOf(page: PageKey): string {
  if (page === 'identify') return '#/';
  return `#/${page}`;
}
