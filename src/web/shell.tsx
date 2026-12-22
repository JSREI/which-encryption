import type { PageKey } from './router.ts';
import type { Theme } from './hooks.ts';

const PAGES: { key: PageKey; path: string; label: string }[] = [
  { key: 'identify', path: '#/', label: '识别' },
  { key: 'capabilities', path: '#/capabilities', label: '能力' },
  { key: 'benchmark', path: '#/benchmark', label: '评测' },
  { key: 'integrate', path: '#/integrate', label: '接入' },
];

/** 主题切换：报告抬头里的三态文字，不用分段控件 */
export function ThemeSwitch({ theme, onChange }: { theme: Theme; onChange: (t: Theme) => void }) {
  const options: { value: Theme; label: string }[] = [
    { value: 'system', label: '系统' },
    { value: 'dark', label: '深色' },
    { value: 'light', label: '浅色' },
  ];
  return (
    <div className="theme-switch" role="radiogroup" aria-label="界面主题">
      {options.map((o) => (
        <button
          key={o.value}
          type="button"
          role="radio"
          aria-checked={theme === o.value}
          className="theme-opt"
          onClick={() => onChange(o.value)}
        >
          {o.label}
        </button>
      ))}
    </div>
  );
}

export function Masthead({ page, theme, setTheme }: { page: PageKey; theme: Theme; setTheme: (t: Theme) => void }) {
  return (
    <header className="masthead">
      <div className="masthead-inner">
        <a className="brand" href="#/" aria-label="which-encryption 首页">
          <span className="brand-name">which-encryption</span>
          <span className="brand-meta">本地运行，不上传</span>
        </a>

        <nav className="site-nav" aria-label="站点导航">
          {PAGES.map((p) => (
            <a
              key={p.key}
              className="nav-item"
              href={p.path}
              aria-current={page === p.key ? 'page' : undefined}
            >
              {p.label}
            </a>
          ))}
        </nav>

        <div className="masthead-tools">
          <a className="bare-link" href="https://github.com/JSREI/which-encryption" target="_blank" rel="noreferrer">
            仓库
          </a>
          <ThemeSwitch theme={theme} onChange={setTheme} />
        </div>
      </div>
    </header>
  );
}

export function Colophon() {
  return (
    <footer className="colophon">
      <div className="colophon-inner">
        <span>全部识别与解码在浏览器本地完成，不上传任何内容</span>
        <span>
          <a href="https://github.com/JSREI/which-encryption" target="_blank" rel="noreferrer">
            JSREI / which-encryption
          </a>
        </span>
        <span>MIT License</span>
      </div>
    </footer>
  );
}
