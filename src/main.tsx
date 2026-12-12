import { StrictMode, useEffect, useMemo, useRef, useState } from 'react';
import { createRoot } from 'react-dom/client';
import './styles.css';

/* ------------------------------------------------------------------------- */
/* 简单的状态工具                                                             */
/* ------------------------------------------------------------------------- */

type Theme = 'system' | 'light' | 'dark';

function useTheme(): [Theme, () => void] {
  const [theme, setTheme] = useState<Theme>(() => {
    try {
      const saved = localStorage.getItem('we-theme');
      if (saved === 'light' || saved === 'dark') return saved;
    } catch {
      /* 忽略 */
    }
    return 'system';
  });

  useEffect(() => {
    const root = document.documentElement;
    if (theme === 'system') root.removeAttribute('data-theme');
    else root.setAttribute('data-theme', theme);
    try {
      if (theme === 'system') localStorage.removeItem('we-theme');
      else localStorage.setItem('we-theme', theme);
    } catch {
      /* 忽略 */
    }
  }, [theme]);

  const cycle = () => setTheme((t) => (t === 'system' ? 'dark' : t === 'dark' ? 'light' : 'system'));
  return [theme, cycle];
}

function ThemeButton({ theme, onToggle }: { theme: Theme; onToggle: () => void }) {
  const label = theme === 'system' ? '跟随系统' : theme === 'dark' ? '深色' : '浅色';
  const icon = theme === 'system' ? '◐' : theme === 'dark' ? '☾' : '☀';
  return (
    <button className="theme-btn" onClick={onToggle} title={`当前：${label}，点击切换`} aria-label="切换主题">
      <span className="theme-icon">{icon}</span>
      {label}
    </button>
  );
}

function useDebounced<T>(value: T, delay: number): T {
  const [debounced, setDebounced] = useState(value);
  useEffect(() => {
    const t = setTimeout(() => setDebounced(value), delay);
    return () => clearTimeout(t);
  }, [value, delay]);
  return debounced;
}

function useClipboard() {
  const [copied, setCopied] = useState<string | null>(null);
  const timer = useRef<number | undefined>(undefined);
  const copy = (text: string, key?: string) => {
    navigator.clipboard
      .writeText(text)
      .then(() => {
        setCopied(key ?? text);
        clearTimeout(timer.current);
        timer.current = window.setTimeout(() => setCopied(null), 1500);
      })
      .catch(() => {});
  };
  return { copied, copy };
}

/* ------------------------------------------------------------------------- */
/* 视觉组件                                                                   */
/* ------------------------------------------------------------------------- */

const CATEGORY_INFO: Record<string, { label: string; color: string; icon: string }> = {
  encoding: { label: '编码', color: 'var(--cat-encoding)', icon: '↻' },
  hash: { label: '哈希', color: 'var(--cat-hash)', icon: '#' },
  crypto: { label: '加密', color: 'var(--cat-crypto)', icon: '🔒' },
  data: { label: '数据', color: 'var(--cat-data)', icon: '◈' },
  plain: { label: '文本', color: 'var(--cat-plain)', icon: 'T' },
};

function percent(p: number): string {
  const v = p * 100;
  if (v >= 99.99) return '100%';
  if (v < 0.01) return '<0.01%';
  return `${v.toFixed(2)}%`;
}

function TopLine({ top, candidates }: { top: Candidate; candidates: Candidate[] }) {
  const secondary = candidates.slice(1, 3);
  return (
    <div className="verdict">
      <div className="verdict-eyebrow">最可能的结论</div>
      <div className="verdict-main">
        {top.name}
        <span className="verdict-prob">{percent(top.probability)}</span>
      </div>
      <div className="verdict-note">{top.note}</div>
      {top.evidence && top.evidence.length > 0 && (
        <div className="verdict-evidence">
          {top.evidence.map((e, i) => (
            <span key={i} className="evidence-chip">{e}</span>
          ))}
        </div>
      )}
      {secondary.length > 0 && (
        <div className="verdict-secondary">
          其他可能：
          {secondary.map((c) => (
            <span key={c.id} className="alts">
              {c.name} {percent(c.probability)}
            </span>
          ))}
        </div>
      )}
    </div>
  );
}

function ProbabilityBar({ c, compact }: { c: Candidate; compact?: boolean }) {
  const info = CATEGORY_INFO[c.category] ?? CATEGORY_INFO.data;
  return (
    <div className="row">
      <div className="row-head">
        <span className="row-name">
          <span className="cat-dot" style={{ background: info.color }} />
          {c.name}
        </span>
        <span className="row-pct">{percent(c.probability)}</span>
      </div>
      <div className="bar-track">
        <div className="bar-fill" style={{ width: `${Math.max(c.probability * 100, 0.3)}%`, background: info.color }} />
      </div>
      {!compact && c.evidence && c.evidence.length > 0 && (
        <div className="row-evidence">
          {c.evidence.map((e, i) => (
            <span key={i} className="evidence-chip small">{e}</span>
          ))}
        </div>
      )}
    </div>
  );
}

function Rows({ candidates, active, onSelect }: {
  candidates: Candidate[];
  active: string | null;
  onSelect: (id: string) => void;
}) {
  return (
    <div className="candidates">
      {candidates.map((c, i) => (
        <div
          key={c.id}
          className={active === c.id ? 'row-wrap active' : 'row-wrap'}
          onClick={() => onSelect(c.id)}
        >
          <ProbabilityBar c={c} compact={i === 0} />
        </div>
      ))}
    </div>
  );
}

function MetaStrip({ meta }: { meta: { inputLength: number; isPureToken: boolean; entropy: number; charsetName: string } }) {
  return (
    <div className="meta-strip">
      <span>长度 <b>{meta.inputLength}</b></span>
      <span>字符集 <b>{meta.charsetName}</b></span>
      <span>熵 <b>{meta.entropy.toFixed(2)} bits</b></span>
      <span>{meta.isPureToken ? '单 token' : '含空白'}</span>
    </div>
  );
}

function DecodeSteps({ steps }: { steps: { name: string; value: string; reason: string }[] }) {
  if (steps.length === 0) {
    return <div className="empty">没有可解码的层，当前内容已经像某种最终形态。</div>;
  }
  return (
    <div className="steps">
      {steps.map((s, i) => (
        <div key={i} className="step">
          <div className="step-index">{i + 1}</div>
          <div className="step-body">
            <div className="step-name">{s.name}</div>
            <pre className="step-value">{s.value}</pre>
          </div>
        </div>
      ))}
    </div>
  );
}

function Examples({ onPick }: { onPick: (s: string) => void }) {
  const examples: { label: string; value: string }[] = [
    { label: 'Base64', value: 'aGVsbG8gd29ybGQ=' },
    { label: 'JWT', value: 'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c' },
    { label: 'MD5', value: '5d41402abc4b2a76b9719d911017c592' },
    { label: 'GBK 编码', value: '%C4%E3%BA%C3%CA%C0%BD%E7' },
    { label: '摩尔斯', value: '.... . .-.. .-.. ---' },
    { label: 'UUID', value: 'f81d4fae-7dec-11d0-a765-00a0c91e6bf6' },
    { label: 'Unicode', value: '\\u4f60\\u597d\\uff0c\\u4e16\\u754c' },
  ];
  return (
    <div className="examples">
      <span className="examples-label">试试：</span>
      {examples.map((e) => (
        <button key={e.label} className="chip" onClick={() => onPick(e.value)}>
          {e.label}
        </button>
      ))}
    </div>
  );
}

function ViewTabs({ view, setView }: { view: 'overview' | 'decode'; setView: (v: 'overview' | 'decode') => void }) {
  return (
    <div className="tabs" role="tablist">
      <button
        role="tab"
        aria-selected={view === 'overview'}
        className={view === 'overview' ? 'tab active' : 'tab'}
        onClick={() => setView('overview')}
      >
        识别结果
      </button>
      <button
        role="tab"
        aria-selected={view === 'decode'}
        className={view === 'decode' ? 'tab active' : 'tab'}
        onClick={() => setView('decode')}
      >
        解码链
      </button>
    </div>
  );
}

function CopyLine({ text }: { text: string }) {
  const { copied, copy } = useClipboard();
  // 站点部署在子路径下（/which-encryption/），库位于同目录的 lib/
  const base = location.pathname.endsWith('/') ? location.pathname : `${location.pathname}/`;
  const libUrl = new URL('lib/which-encryption.mjs', `${location.origin}${base}`).href;
  const snippet = `const { analyze } = await import('${libUrl}');\nconsole.log(analyze(${JSON.stringify(text)}).top)`;
  const short = text.length > 28 ? text.slice(0, 28) + '…' : text;
  return (
    <div className="copy-line">
      <span className="copy-label">Agent API</span>
      <code className="copy-code">{short}</code>
      <button className="tiny-btn" onClick={() => copy(snippet, 'api')}>
        {copied === 'api' ? '已复制' : '复制调用'}
      </button>
    </div>
  );
}

/* ------------------------------------------------------------------------- */
/* 主应用                                                                     */
/* ------------------------------------------------------------------------- */

const MAX_INPUT = 200;

function App() {
  const [input, setInput] = useState('');
  const [activeCandidate, setActiveCandidate] = useState<string | null>(null);
  const [view, setView] = useState<'overview' | 'decode'>('overview');
  const [plaintext, setPlaintext] = useState('');
  const [showPlaintext, setShowPlaintext] = useState(false);
  const [analyzeEnabled, setAnalyzeEnabled] = useState(true);
  const debounced = useDebounced(input, 250);


  const result = useMemo(() => {
    if (!analyzeEnabled || !debounced.trim()) return null;
    if (debounced.length > MAX_INPUT) return null;
    return coreAnalyze(debounced, { plaintext: plaintext || undefined, maxCandidates: 8 });
  }, [debounced, plaintext, analyzeEnabled]);

  const [theme, cycleTheme] = useTheme();

  return (
    <div className="app">
      <header className="hero">
        <div className="hero-title">
          <span className="logo-mark">{'{ }'}</span>
          which-encryption
          <ThemeButton theme={theme} onToggle={cycleTheme} />
        </div>
        <div className="hero-sub">粘贴一段字符串，判断它是什么编码 / 哈希 / 加密，以及有多大把握。</div>
      </header>

      <main className="card input-card">
        <div className="textarea-wrap">
          <textarea
            value={input}
            spellCheck={false}
            placeholder="在这里粘贴字符串，例如 aGVsbG8gd29ybGQ= 或 5d41402abc4b2a76b9719d911017c592"
            onChange={(e) => setInput(e.target.value)}
            rows={4}
            autoFocus
          />
          {input.length > 0 && (
            <button className="clear-btn" onClick={() => setInput('')} title="清空" aria-label="清空输入">
              ×
            </button>
          )}
        </div>
        <div className="input-row">
          <Examples onPick={setInput} />
          <div className="input-tools">
            <label className="switch">
              <input
                type="checkbox"
                checked={showPlaintext}
                onChange={(e) => {
                  setShowPlaintext(e.target.checked);
                  if (!e.target.checked) setPlaintext('');
                }}
              />
              <span>提供明文校验哈希</span>
            </label>
            <label className="switch">
              <input type="checkbox" checked={analyzeEnabled} onChange={(e) => setAnalyzeEnabled(e.target.checked)} />
              <span>即时分析</span>
            </label>
          </div>
        </div>
        {showPlaintext && (
          <input
            className="plaintext-input"
            value={plaintext}
            onChange={(e) => setPlaintext(e.target.value)}
            placeholder="输入原文，例如 hello —— 若输入是 MD5/SHA，会精确判定算法"
          />
        )}
        {input.length > MAX_INPUT && (
          <div className="warn">输入过长（{input.length} &gt; {MAX_INPUT}），为避免卡顿已暂停分析。</div>
        )}
      </main>

      {input.trim() === '' && (
        <div className="empty-hero">
          <div className="empty-art">
            <span className="empty-glyph">?</span>
          </div>
          <div>从上面粘贴内容开始识别。</div>
        </div>
      )}

      {result && (
        <section className="card result-card">
          {result.meta && <MetaStrip meta={result.meta} />}
          <TopLine top={result.top!} candidates={result.candidates} />
          <ViewTabs view={view} setView={setView} />
          {view === 'overview' ? (
            <>
              <Rows candidates={result.candidates} active={activeCandidate} onSelect={(id) => setActiveCandidate(id)} />
              {result.decodeChain.length > 0 && <Scan chain={result.decodeChain} />}
            </>
          ) : (
            <DecodeSteps steps={result.decodeChain} />
          )}
          <CopyLine text={input.trim()} />
        </section>
      )}

      <footer className="foot">
        所有分析都在浏览器本地完成，不会上传任何数据。·{' '}
        <a href="https://github.com/JSREI/which-encryption" target="_blank" rel="noreferrer">JSREI / which-encryption</a>
      </footer>
    </div>
  );
}

/** 用动画展示解码链，让人感觉「正在揭开」 */
function Scan({ chain }: { chain: { name: string; value: string }[] }) {
  return (
    <div className="scan">
      {chain.map((s, i) => (
        <span key={i} className="scan-token">
          {s.name.replace(' 解码', '')}
          <span className="scan-arrow">→</span>
        </span>
      ))}
      <span className="scan-final">{chain[chain.length - 1].value.slice(0, 40)}</span>
    </div>
  );
}

/* ------------------------------------------------------------------------- */
/* 引擎：在 web 里直接调用核心；可选的动态加载 public/lib 供外部脚本复用    */
/* ------------------------------------------------------------------------- */

import { analyze as coreAnalyze } from './core/index.ts';
import type { Candidate, AnalysisResult } from './core/index.ts';



createRoot(document.getElementById('root')!).render(
  <StrictMode>
    <App />
  </StrictMode>,
);

export type { Candidate, AnalysisResult };
