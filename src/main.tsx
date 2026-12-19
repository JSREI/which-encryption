import { StrictMode, useEffect, useMemo, useRef, useState } from 'react';
import { createRoot } from 'react-dom/client';
import './styles.css';

import { analyze as coreAnalyze } from './core/index.ts';
import type { Candidate, AnalysisResult, ChainStep, DecodeAttempt } from './core/index.ts';
import { FAKE_GITHUB_PAT } from './shared/fake-secrets.ts';

/* ------------------------------------------------------------------------- */
/* 状态工具                                                                   */
/* ------------------------------------------------------------------------- */

type Theme = 'system' | 'light' | 'dark';

function useTheme(): [Theme, (t: Theme) => void] {
  const [theme, setTheme] = useState<Theme>(() => {
    try {
      const saved = localStorage.getItem('we-theme');
      if (saved === 'light' || saved === 'dark') return saved;
    } catch {
      /* localStorage 不可用时忽略 */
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

  return [theme, setTheme];
}

/** 主题切换：报告抬头里的三态文字链接，不用分段控件 */
function ThemeSwitch({ theme, onChange }: { theme: Theme; onChange: (t: Theme) => void }) {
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
  const copy = (text: string, key: string) => {
    const done = () => {
      setCopied(key);
      clearTimeout(timer.current);
      timer.current = window.setTimeout(() => setCopied(null), 1600);
    };
    navigator.clipboard?.writeText(text).then(done, () => {
      try {
        const ta = document.createElement('textarea');
        ta.value = text;
        ta.style.position = 'fixed';
        ta.style.opacity = '0';
        document.body.appendChild(ta);
        ta.select();
        document.execCommand('copy');
        document.body.removeChild(ta);
        done();
      } catch {
        /* 忽略 */
      }
    });
  };
  return { copied, copy };
}

/* ------------------------------------------------------------------------- */
/* 图标：线条极简，无填充                                                 */
/* ------------------------------------------------------------------------- */

const svgProps = {
  viewBox: '0 0 24 24',
  fill: 'none',
  stroke: 'currentColor',
  strokeWidth: 1.6,
  strokeLinecap: 'round' as const,
  strokeLinejoin: 'round' as const,
  'aria-hidden': true,
};

function IconClose() {
  return (
    <svg {...svgProps} style={{ width: 11, height: 11 }}>
      <path d="m6 6 12 12M18 6 6 18" />
    </svg>
  );
}

function IconChevron() {
  return (
    <svg className="chevron" {...svgProps}>
      <path d="m5 9 7 7 7-7" />
    </svg>
  );
}

/* ------------------------------------------------------------------------- */
/* 类别与格式                                                                 */
/* ------------------------------------------------------------------------- */

type CategoryKey = 'encoding' | 'hash' | 'crypto' | 'credential' | 'data';

const CATEGORY_META: Record<string, { label: string; color: string }> = {
  encoding: { label: '编码', color: 'var(--mark-encoding)' },
  hash: { label: '哈希', color: 'var(--mark-hash)' },
  crypto: { label: '加密 / 令牌', color: 'var(--mark-crypto)' },
  credential: { label: '凭证', color: 'var(--mark-credential)' },
  data: { label: '数据 / 文本', color: 'var(--mark-data)' },
  plain: { label: '文本', color: 'var(--mark-data)' },
};

const CATEGORIES: CategoryKey[] = ['encoding', 'hash', 'crypto', 'credential', 'data'];

function catOf(c: Candidate) {
  return CATEGORY_META[c.category] ?? CATEGORY_META.data;
}

function percent(p: number): string {
  const v = p * 100;
  if (v >= 99.995) return '100%';
  if (v < 0.01) return '<0.01%';
  if (v >= 10) return `${v.toFixed(1)}%`;
  return `${v.toFixed(2)}%`;
}

/** 结论摘要（用于复制） */
function summarize(result: AnalysisResult): string {
  const top = result.top;
  if (!top) return '';
  const cat = catOf(top).label;
  const lines = [`结论：${top.name}（${cat}，把握 ${percent(top.probability)}）`, top.note];
  if (top.evidence?.length) lines.push(`依据：${top.evidence.join('；')}`);
  const alts = result.candidates.slice(1, 4);
  if (alts.length) lines.push(`其他可能：${alts.map((c) => `${c.name} ${percent(c.probability)}`).join('、')}`);
  const last = result.decodeChain[result.decodeChain.length - 1];
  if (last) {
    lines.push('解码链：' + result.decodeChain.map((s) => s.name.replace(' 解码', '')).join(' → '));
    lines.push(`最终内容：${last.value}`);
  }
  return lines.join('\n');
}

/* ------------------------------------------------------------------------- */
/* 样本                                                                       */
/* ------------------------------------------------------------------------- */

const SAMPLES: { label: string; value: string; cat: CategoryKey }[] = [
  { label: 'Base64', value: 'aGVsbG8gd29ybGQ=', cat: 'encoding' },
  { label: 'JWT', value: 'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c', cat: 'crypto' },
  { label: 'MD5', value: '5d41402abc4b2a76b9719d911017c592', cat: 'hash' },
  { label: 'bcrypt', value: '$2b$12$RaRaYN3SfQVsEABir2nXnO3V8RGh694/EETgcDvrcJLr0SKSNPIB2', cat: 'credential' },
  { label: 'GitHub Token', value: FAKE_GITHUB_PAT, cat: 'credential' },
  { label: 'GBK 编码', value: '%C4%E3%BA%C3%CA%C0%BD%E7', cat: 'encoding' },
  { label: '摩尔斯', value: '.... . .-.. .-.. ---', cat: 'encoding' },
  { label: 'UUID', value: 'f81d4fae-7dec-11d0-a765-00a0c91e6bf6', cat: 'data' },
  { label: 'Unicode', value: '\\u4f60\\u597d\\uff0c\\u4e16\\u754c', cat: 'encoding' },
  { label: '多层嵌套', value: 'aGVsbG8gd29ybGQ%3D', cat: 'encoding' },
];

const MAX_INPUT = 200;

/* ------------------------------------------------------------------------- */
/* 页头与导语                                                                 */
/* ------------------------------------------------------------------------- */

function Masthead({ theme, setTheme }: { theme: Theme; setTheme: (t: Theme) => void }) {
  return (
    <header className="masthead">
      <div className="masthead-inner">
        <a className="brand" href={location.pathname} aria-label="which-encryption 首页">
          <span className="brand-name">which-encryption</span>
          <span className="brand-meta">本地运行，不上传</span>
        </a>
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

function Lede() {
  return (
    <section className="lede">
      <h1 className="lede-title">
        这段字符串
        <br />
        是什么编码、加密或哈希？
      </h1>
      <p className="lede-body">
        粘贴任意一串可疑文本，工具会按概率排出候选结论、列出判断依据，并尝试逐层解码直到看到明文。
        识别与解码都在本机浏览器内完成，不上传任何内容。
      </p>
    </section>
  );
}

/* ------------------------------------------------------------------------- */
/* 输入                                                                       */
/* ------------------------------------------------------------------------- */

function InputBlock({
  input,
  setInput,
  plaintext,
  setPlaintext,
  showPlaintext,
  setShowPlaintext,
  analyzeEnabled,
  setAnalyzeEnabled,
  conformance,
}: {
  input: string;
  setInput: (s: string) => void;
  plaintext: string;
  setPlaintext: (s: string) => void;
  showPlaintext: boolean;
  setShowPlaintext: (b: boolean) => void;
  analyzeEnabled: boolean;
  setAnalyzeEnabled: (b: boolean) => void;
  conformance: { length: number; charset: string; entropy: string; shape: string } | null;
}) {
  const over = input.length > MAX_INPUT;
  return (
    <section className="block">
      <div className="block-head">
        <span className="block-title">待检验字符串</span>
        <span className={'block-aside' + (over ? ' over-limit' : '')}>
          {input.length} / {MAX_INPUT} 字符
        </span>
      </div>

      <div className="field">
        <textarea
          value={input}
          spellCheck={false}
          placeholder="粘贴字符串，例如 aGVsbG8gd29ybGQ= 或 5d41402abc4b2a76b9719d911017c592"
          onChange={(e) => setInput(e.target.value)}
          onKeyDown={(e) => {
            if (e.key === 'Enter' && (e.metaKey || e.ctrlKey)) e.currentTarget.blur();
          }}
          rows={6}
          autoFocus
          aria-label="待检验字符串"
        />
        {input.length > 0 && (
          <button className="clear-btn" onClick={() => setInput('')} title="清空" aria-label="清空输入">
            <IconClose />
          </button>
        )}
      </div>

      <div className="autos">
        <div className="checks">
          <label className="check">
            <input
              type="checkbox"
              checked={showPlaintext}
              onChange={(e) => {
                setShowPlaintext(e.target.checked);
                if (!e.target.checked) setPlaintext('');
              }}
            />
            <span>提供原文以精确校验哈希</span>
          </label>
          <label className="check">
            <input
              type="checkbox"
              checked={analyzeEnabled}
              onChange={(e) => setAnalyzeEnabled(e.target.checked)}
            />
            <span>边输入边分析</span>
          </label>
        </div>
        {conformance && !over && (
          <span className="conformance">
            <span>{conformance.length} 字符</span>
            <span>{conformance.charset}</span>
            <span>熵 {conformance.entropy}</span>
            <span>{conformance.shape}</span>
          </span>
        )}
      </div>

      {showPlaintext && (
        <div className="plaintext-field">
          <label className="plaintext-label" htmlFor="plaintext">
            原文
          </label>
          <input
            id="plaintext"
            className="plaintext-input"
            value={plaintext}
            onChange={(e) => setPlaintext(e.target.value)}
            placeholder="例如 hello；提供后能确定输入是 MD5 还是 MD4、SHA-256 还是 SHA-224"
            spellCheck={false}
          />
        </div>
      )}

      {over && (
        <p className="notice">
          输入超过 {MAX_INPUT} 字符，已暂停分析。请缩短后重试。
        </p>
      )}

      <div className="samples">
        <span className="samples-label">样本</span>
        {SAMPLES.map((s) => (
          <button
            key={s.label}
            className="sample"
            style={{ '--sample-mark': CATEGORY_META[s.cat].color } as React.CSSProperties}
            onClick={() => setInput(s.value)}
            title={s.value}
          >
            {s.label}
          </button>
        ))}
      </div>
    </section>
  );
}

/* ------------------------------------------------------------------------- */
/* 空态                                                                       */
/* ------------------------------------------------------------------------- */

function Idle({ mode, onEnable }: { mode: 'empty' | 'disabled' | 'too-long'; onEnable: () => void }) {
  const copy =
    mode === 'empty'
      ? {
          title: '还没有待检验的内容',
          body: '在上方粘贴字符串，或点一个样本。识别会自动开始，无需额外操作。',
        }
      : mode === 'disabled'
        ? {
            title: '边输入边分析已关闭',
            body: '当前输入不会被自动分析。打开上方「边输入边分析」，或在下面重新开启。',
          }
        : {
            title: '输入超出分析上限',
            body: `内容超过 ${MAX_INPUT} 字符。请缩短到上限以内，或分段粘贴。`,
          };
  return (
    <section className="idle">
      <h2 className="idle-title">{copy.title}</h2>
      <p className="idle-body">{copy.body}</p>
      {mode === 'disabled' && (
        <button className="text-action" style={{ marginTop: 12 }} onClick={onEnable}>
          重新开启分析
        </button>
      )}
      {mode === 'empty' && (
        <>
          <div className="idle-steps">
            <span className="idle-step">
              <b>形态</b>是否符合已知结构
            </span>
            <span className="idle-step">
              <b>概率</b>按确定程度排出候选
            </span>
            <span className="idle-step">
              <b>解码</b>逐层还原到明文
            </span>
          </div>
          <div className="key-legend">
            {CATEGORIES.map((k) => (
              <span
                key={k}
                className="key-item"
                style={{ '--key-mark': CATEGORY_META[k].color } as React.CSSProperties}
              >
                {CATEGORY_META[k].label}
              </span>
            ))}
          </div>
        </>
      )}
    </section>
  );
}

/* ------------------------------------------------------------------------- */
/* 结论                                                                       */
/* ------------------------------------------------------------------------- */

/** 刻度尺：100 格细尺，表达概率而不是一个装饰性圆环 */
function Scale({ probability, color }: { probability: number; color: string }) {
  const filled = Math.round(Math.min(Math.max(probability, 0), 1) * 100);
  return (
    <div className="scale" style={{ '--c': color } as React.CSSProperties} aria-hidden>
      {Array.from({ length: 100 }, (_, i) => {
        const major = i === 0 || i === 49 || i === 99;
        const isFilled = i < filled;
        const cls = ['', major ? 'major' : '', isFilled ? 'filled' : '', isFilled && !major ? 'minor' : '']
          .filter(Boolean)
          .join(' ');
        return <i key={i} className={cls} />;
      })}
    </div>
  );
}

function Finding({
  result,
  onCopy,
  copied,
}: {
  result: AnalysisResult;
  onCopy: (text: string) => void;
  copied: boolean;
}) {
  const top = result.top!;
  const info = catOf(top);
  return (
    <section className="finding">
      <div className="finding-label">
        <span style={{ width: 3, height: 9, background: info.color }} />
        结论
      </div>

      <div className="finding-verdict">
        <div className="verdict-text">
          <h2 className="verdict-name">{top.name}</h2>
          <p className="verdict-note">{top.note}</p>
          <div className="verdict-flags">
            <span className="flag">
              <span className="flag-mark" style={{ '--flag-mark': info.color } as React.CSSProperties} />
              {info.label}
            </span>
            {top.algorithm && <span className="flag">{top.algorithm}</span>}
            {top.verified && <span className="flag">原文校验通过</span>}
            <button className="text-action" onClick={() => onCopy(summarize(result))}>
              {copied ? '已复制' : '复制结论'}
            </button>
          </div>
        </div>

        <div className="confidence">
          <div className="confidence-number">
            {percent(top.probability).replace('%', '')}
            <span className="confidence-unit">%</span>
          </div>
          <div className="confidence-caption">把握</div>
          <Scale probability={top.probability} color={info.color} />
        </div>
      </div>

      {top.evidence && top.evidence.length > 0 && (
        <div className="detail-evidence" style={{ marginTop: 14 }}>
          {top.evidence.map((e, i) => (
            <span key={i}>{e}</span>
          ))}
        </div>
      )}
    </section>
  );
}

/* ------------------------------------------------------------------------- */
/* 候选列表                                                                   */
/* ------------------------------------------------------------------------- */

function Candidates({
  candidates,
  openId,
  onToggle,
  onCopy,
  copiedKey,
}: {
  candidates: Candidate[];
  openId: string | null;
  onToggle: (id: string) => void;
  onCopy: (text: string, key: string) => void;
  copiedKey: string | null;
}) {
  return (
    <section className="candidates" aria-label="候选结论">
      {candidates.map((c, i) => {
        const info = catOf(c);
        const open = openId === c.id;
        return (
          <div
            key={c.id}
            className="candidate"
            style={{ '--c': info.color } as React.CSSProperties}
            aria-expanded={open}
          >
            <div
              className="candidate-row"
              role="button"
              tabIndex={0}
              onClick={() => onToggle(c.id)}
              onKeyDown={(e) => {
                if (e.key === 'Enter' || e.key === ' ') {
                  e.preventDefault();
                  onToggle(c.id);
                }
              }}
            >
              <span className="rank">{i + 1}</span>
              <span className="mark" />
              <span className="candidate-name">
                {c.name}
                {c.verified && <span className="candidate-verified">已校验</span>}
              </span>
              <span className="candidate-pct">{percent(c.probability)}</span>
              <IconChevron />
            </div>

            {!open && c.note && <div className="candidate-note-line">{c.note}</div>}
            {open && (
              <div className="candidate-detail">
                <div className="detail-evidence">
                  <span className="detail-key">判断依据</span>
                  {c.evidence && c.evidence.length > 0 ? (
                    c.evidence.map((e, j) => <span key={j}>{e}</span>)
                  ) : (
                    <span>没有可进一步说明的依据</span>
                  )}
                </div>
                <div className="detail-meta">
                  {c.note}
                  <br />
                  类别 {info.label}
                  {c.algorithm ? ` · 算法 ${c.algorithm}` : ''} · id {c.id}
                </div>
                <div className="detail-actions">
                  <button
                    className="text-action"
                    onClick={(e) => {
                      e.stopPropagation();
                      onCopy(`${c.name}\t${percent(c.probability)}\t${c.note}`, `cand-${c.id}`);
                    }}
                  >
                    {copiedKey === `cand-${c.id}` ? '已复制' : '复制这条结论'}
                  </button>
                </div>
              </div>
            )}
          </div>
        );
      })}
    </section>
  );
}

/* ------------------------------------------------------------------------- */
/* 解码链                                                                     */
/* ------------------------------------------------------------------------- */

/** 解码链末步的单行预览：跳过标签行，取第一条真正的数据 */
function chainPreview(value: string): string {
  const lines = value
    .split('\n')
    .map((l) => l.trim())
    .filter(Boolean);
  for (const raw of lines) {
    let t = raw.replace(/^[A-Za-z][A-Za-z0-9 _/()]{1,22}:\s*/, '');
    t = t.replace(/^[{[]\s*/, '').replace(/[}\],;]+\s*$/, '').trim();
    if (t.length >= 3 && !/^[{}]$/.test(t)) {
      return t.replace(/\s+/g, ' ').slice(0, 64);
    }
  }
  return '';
}

function ChainBrief({ chain, onOpen }: { chain: ChainStep[]; onOpen: () => void }) {
  if (chain.length === 0) return null;
  const preview = chainPreview(chain[chain.length - 1].value);
  return (
    <button className="chain-brief" onClick={onOpen} title="查看完整解码过程">
      <span className="brief-key">解码</span>
      {chain.map((s, i) => (
        <span className="brief-step" key={i}>
          {s.name.replace(' 解码', '')}
          {i < chain.length - 1 && <span className="brief-arrow"> → </span>}
        </span>
      ))}
      {preview && <span className="brief-result">= {preview}</span>}
    </button>
  );
}

function Decodes({ chain, attempts }: { chain: ChainStep[]; attempts: DecodeAttempt[] }) {
  const { copied, copy } = useClipboard();
  const used = new Set(chain.map((s) => s.name));
  const others = attempts.filter((a) => a.decoderOutput && !a.error && !used.has(a.name));

  return (
    <section className="decodes">
      {chain.length === 0 ? (
        <p className="decode-empty">
          没有可解码的层。当前内容看起来已经是最终形态：哈希、凭证与密文在没有密钥的情况下都解不开，这是预期结果。
        </p>
      ) : (
        chain.map((s, i) => {
          const last = i === chain.length - 1;
          return (
            <div key={i} className={'decode-item' + (last ? ' decode-final' : '')}>
              <div className="decode-index">
                <b>{i + 1}</b>
                层
              </div>
              <div>
                <div className="decode-name">{s.name}</div>
                <div className="decode-reason">{s.reason}</div>
                <pre className="decode-value">{s.value}</pre>
                <div className="decode-tools">
                  <button className="text-action" onClick={() => copy(s.value, `step-${i}`)}>
                    {copied === `step-${i}` ? '已复制' : '复制这一步'}
                  </button>
                </div>
              </div>
            </div>
          );
        })
      )}

      {others.length > 0 && (
        <div className="other-decodes">
          <span className="detail-key">其他可解出的结果</span>
          <div className="other-list">
            {others.map((a, i) => (
              <span key={i} className="other-item">
                {a.name.replace(' 解码', '')}
                <em>{a.decoderOutput.replace(/\s+/g, ' ').slice(0, 24)}</em>
              </span>
            ))}
          </div>
        </div>
      )}
    </section>
  );
}

/* ------------------------------------------------------------------------- */
/* Agent 接口                                                                 */
/* ------------------------------------------------------------------------- */

function ApiLine({ text }: { text: string }) {
  const { copied, copy } = useClipboard();
  const base = location.pathname.endsWith('/') ? location.pathname : `${location.pathname}/`;
  const libUrl = new URL('lib/which-encryption.mjs', `${location.origin}${base}`).href;
  const snippet = `const { analyze } = await import('${libUrl}');\nconsole.log(analyze(${JSON.stringify(text)}).top)`;
  return (
    <section className="api">
      <span className="detail-key">给 Agent 调用</span>
      <div className="api-line">
        <code className="api-code">{snippet.split('\n')[0]}</code>
        <button className="text-action" onClick={() => copy(snippet, 'api')}>
          {copied === 'api' ? '已复制' : '复制调用'}
        </button>
      </div>
    </section>
  );
}

/* ------------------------------------------------------------------------- */
/* 主应用                                                                     */
/* ------------------------------------------------------------------------- */

function App() {
  const [input, setInput] = useState('');
  const [openId, setOpenId] = useState<string | null>(null);
  const [view, setView] = useState<'candidates' | 'decode'>('candidates');
  const [plaintext, setPlaintext] = useState('');
  const [showPlaintext, setShowPlaintext] = useState(false);
  const [analyzeEnabled, setAnalyzeEnabled] = useState(true);
  const [theme, setTheme] = useTheme();
  const debounced = useDebounced(input, 220);

  const { copied, copy } = useClipboard();

  const result = useMemo(() => {
    if (!analyzeEnabled || !debounced.trim()) return null;
    if (debounced.length > MAX_INPUT) return null;
    try {
      return coreAnalyze(debounced, { plaintext: plaintext || undefined, maxCandidates: 8 });
    } catch {
      return null;
    }
  }, [debounced, plaintext, analyzeEnabled]);

  useEffect(() => {
    setOpenId(null);
  }, [debounced, plaintext]);

  const conformance = result?.meta
    ? {
        length: result.meta.inputLength,
        charset: result.meta.charsetName,
        entropy: `${result.meta.entropy.toFixed(2)} bits`,
        shape: result.meta.isPureToken ? '单 token' : '含空白或多行',
      }
    : null;

  const idleMode: 'empty' | 'disabled' | 'too-long' =
    !analyzeEnabled && input.trim() ? 'disabled' : input.length > MAX_INPUT ? 'too-long' : 'empty';

  return (
    <div className="app">
      <Masthead theme={theme} setTheme={setTheme} />

      <main className="sheet">
        <Lede />

        <InputBlock
          input={input}
          setInput={setInput}
          plaintext={plaintext}
          setPlaintext={setPlaintext}
          showPlaintext={showPlaintext}
          setShowPlaintext={setShowPlaintext}
          analyzeEnabled={analyzeEnabled}
          setAnalyzeEnabled={setAnalyzeEnabled}
          conformance={conformance}
        />

        {!result ? (
          <Idle mode={idleMode} onEnable={() => setAnalyzeEnabled(true)} />
        ) : (
          <>
            <Finding result={result} onCopy={(t) => copy(t, 'finding')} copied={copied === 'finding'} />

            <div className="view-switch" role="tablist">
              <button
                role="tab"
                aria-selected={view === 'candidates'}
                className="view-tab"
                onClick={() => setView('candidates')}
              >
                候选排序<span className="view-count">{result.candidates.length}</span>
              </button>
              <button
                role="tab"
                aria-selected={view === 'decode'}
                className="view-tab"
                onClick={() => setView('decode')}
              >
                解码过程<span className="view-count">{result.decodeChain.length}</span>
              </button>
            </div>

            {view === 'candidates' ? (
              <>
                <Candidates
                  candidates={result.candidates}
                  openId={openId}
                  onToggle={(id) => setOpenId(openId === id ? null : id)}
                  onCopy={(text, key) => copy(text, key)}
                  copiedKey={copied}
                />
                <ChainBrief chain={result.decodeChain} onOpen={() => setView('decode')} />
              </>
            ) : (
              <Decodes chain={result.decodeChain} attempts={result.attempts} />
            )}

            <ApiLine text={input.trim()} />
          </>
        )}
      </main>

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
    </div>
  );
}

createRoot(document.getElementById('root')!).render(
  <StrictMode>
    <App />
  </StrictMode>,
);

export type { Candidate, AnalysisResult };
