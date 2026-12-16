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

function ThemeSwitch({ theme, onChange }: { theme: Theme; onChange: (t: Theme) => void }) {
  const options: { value: Theme; label: string; icon: React.ReactNode }[] = [
    { value: 'system', label: '跟随系统', icon: <IconMonitor /> },
    { value: 'dark', label: '深色', icon: <IconMoon /> },
    { value: 'light', label: '浅色', icon: <IconSun /> },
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
          title={o.label}
          onClick={() => onChange(o.value)}
        >
          {o.icon}
          <span>{o.label}</span>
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
      // 老浏览器 / 非安全上下文：退回到 textarea + execCommand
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
/* 图标（内联 SVG，避免外部依赖）                                             */
/* ------------------------------------------------------------------------- */

const svgProps = {
  viewBox: '0 0 24 24',
  fill: 'none',
  stroke: 'currentColor',
  strokeWidth: 1.7,
  strokeLinecap: 'round' as const,
  strokeLinejoin: 'round' as const,
  'aria-hidden': true,
};

function IconMonitor() {
  return (
    <svg {...svgProps}>
      <rect x="2.5" y="4" width="19" height="13" rx="2" />
      <path d="M8.5 21h7M12 17v4" />
    </svg>
  );
}
function IconMoon() {
  return (
    <svg {...svgProps}>
      <path d="M20 14.5A8.2 8.2 0 0 1 9.5 4a8.3 8.3 0 1 0 10.5 10.5Z" />
    </svg>
  );
}
function IconSun() {
  return (
    <svg {...svgProps}>
      <circle cx="12" cy="12" r="4.2" />
      <path d="M12 2.5v2M12 19.5v2M2.5 12h2M19.5 12h2M5.2 5.2l1.4 1.4M17.4 17.4l1.4 1.4M18.8 5.2l-1.4 1.4M6.6 17.4l-1.4 1.4" />
    </svg>
  );
}
function IconClose() {
  return (
    <svg {...svgProps}>
      <path d="m6 6 12 12M18 6 6 18" />
    </svg>
  );
}
function IconChevron() {
  return (
    <svg className="row-chevron" {...svgProps}>
      <path d="m6 9 6 6 6-6" />
    </svg>
  );
}
function IconCopy() {
  return (
    <svg {...svgProps}>
      <rect x="9" y="9" width="11" height="11" rx="2" />
      <path d="M15 9V6.5A1.5 1.5 0 0 0 13.5 5h-8A1.5 1.5 0 0 0 4 6.5v8A1.5 1.5 0 0 0 5.5 16H9" />
    </svg>
  );
}
function IconCheck() {
  return (
    <svg {...svgProps}>
      <path d="m4.5 12.5 5 5 10-11" />
    </svg>
  );
}
function IconShield() {
  return (
    <svg {...svgProps}>
      <path d="M12 3l7 3v5.5c0 4.3-2.8 7.8-7 9.5-4.2-1.7-7-5.2-7-9.5V6z" />
      <path d="m9 12 2.2 2.2L15.4 10" />
    </svg>
  );
}
function IconSpark() {
  return (
    <svg {...svgProps}>
      <path d="M12 3v3.5M12 17.5V21M3 12h3.5M17.5 12H21M5.7 5.7l2.4 2.4M15.9 15.9l2.4 2.4M18.3 5.7l-2.4 2.4M8.1 15.9L5.7 18.3" />
    </svg>
  );
}
function IconArrowUpRight() {
  return (
    <svg {...svgProps} style={{ width: 11, height: 11 }}>
      <path d="M7 17 17 7M9 7h8v8" />
    </svg>
  );
}
/* ------------------------------------------------------------------------- */
/* 基础映射与格式化                                                           */
/* ------------------------------------------------------------------------- */

type CategoryKey = 'encoding' | 'hash' | 'crypto' | 'credential' | 'data';

const CATEGORY_META: Record<string, { label: string; color: string }> = {
  encoding: { label: '编码', color: 'var(--cat-encoding)' },
  hash: { label: '哈希', color: 'var(--cat-hash)' },
  crypto: { label: '加密 / 令牌', color: 'var(--cat-crypto)' },
  credential: { label: '凭证', color: 'var(--cat-credential)' },
  data: { label: '数据 / 文本', color: 'var(--cat-data)' },
  plain: { label: '文本', color: 'var(--cat-plain)' },
};

const CATEGORIES: CategoryKey[] = ['encoding', 'hash', 'crypto', 'credential', 'data'];

function catOf(c: Candidate) {
  return CATEGORY_META[c.category] ?? CATEGORY_META.data;
}

function percent(p: number): string {
  const v = p * 100;
  if (v >= 99.995) return '100%';
  if (v < 0.01) return '<0.01%';
  return `${v.toFixed(v >= 10 ? 1 : 2)}%`;
}

function summarize(result: AnalysisResult): string {
  const top = result.top;
  if (!top) return '';
  const cat = catOf(top).label;
  const lines = [
    `结论：${top.name}（${cat}，把握 ${percent(top.probability)}）`,
    top.note,
  ];
  if (top.evidence?.length) lines.push(`依据：${top.evidence.join('；')}`);
  const alts = result.candidates.slice(1, 4);
  if (alts.length) lines.push(`其他可能：${alts.map((c) => `${c.name} ${percent(c.probability)}`).join('、')}`);
  const last = result.decodeChain[result.decodeChain.length - 1];
  if (last) lines.push('解码链：' + result.decodeChain.map((s) => s.name.replace(' 解码', '')).join(' → '));
  if (last) lines.push(`最终内容：${last.value}`);
  return lines.join('\n');
}

/* ------------------------------------------------------------------------- */
/* 子组件                                                                     */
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

function Hero() {
  return (
    <section className="hero">
      <h1 className="hero-title">
        这段字符串<span className="grad">到底是什么</span>？
      </h1>
      <p className="hero-sub">
        粘贴 <code>token</code> / <code>hash</code> / <code>密文</code>，立刻得到按概率排序的候选结论、判断依据，以及逐层解开后的明文。
        全部计算在浏览器本地完成。
      </p>
    </section>
  );
}

function Console({
  input,
  setInput,
  plaintext,
  setPlaintext,
  showPlaintext,
  setShowPlaintext,
  analyzeEnabled,
  setAnalyzeEnabled,
  onSample,
}: {
  input: string;
  setInput: (s: string) => void;
  plaintext: string;
  setPlaintext: (s: string) => void;
  showPlaintext: boolean;
  setShowPlaintext: (b: boolean) => void;
  analyzeEnabled: boolean;
  setAnalyzeEnabled: (b: boolean) => void;
  onSample: (s: string) => void;
}) {
  const over = input.length > MAX_INPUT;
  return (
    <div className="panel console">
      <div className="console-head">
        <span className="console-label">输入</span>
        <span className={'console-count' + (over ? ' over' : '')}>
          {input.length} / {MAX_INPUT}
        </span>
      </div>

      <div className="input-shell">
        <textarea
          value={input}
          spellCheck={false}
          placeholder="在这里粘贴字符串…"
          onChange={(e) => setInput(e.target.value)}
          onKeyDown={(e) => {
            if (e.key === 'Enter' && (e.metaKey || e.ctrlKey)) e.currentTarget.blur();
          }}
          rows={8}
          autoFocus
          aria-label="待识别的字符串"
        />
        {input.length > 0 && (
          <button className="clear-btn" onClick={() => setInput('')} title="清空" aria-label="清空输入">
            <IconClose />
          </button>
        )}
      </div>

      {showPlaintext && (
        <div className="plaintext-wrap">
          <label className="plaintext-label" htmlFor="plaintext">
            原文（提供后可精确校验是哪种哈希）
          </label>
          <input
            id="plaintext"
            className="plaintext-input"
            value={plaintext}
            onChange={(e) => setPlaintext(e.target.value)}
            placeholder="例如 hello"
            spellCheck={false}
          />
        </div>
      )}

      {over && (
        <div className="warn">输入过长（{input.length} &gt; {MAX_INPUT} 字符），为避免卡顿已暂停分析。</div>
      )}

      <div className="console-foot">
        <div className="toggles">
          <label className="toggle">
            <input
              type="checkbox"
              checked={showPlaintext}
              onChange={(e) => {
                setShowPlaintext(e.target.checked);
                if (!e.target.checked) setPlaintext('');
              }}
            />
            <span>提供原文校验</span>
          </label>
          <label className="toggle">
            <input
              type="checkbox"
              checked={analyzeEnabled}
              onChange={(e) => setAnalyzeEnabled(e.target.checked)}
            />
            <span>即时分析</span>
          </label>
        </div>
        <span className="kbd-hint">
          <kbd>⌘/Ctrl</kbd> + <kbd>Enter</kbd> 收起键盘
        </span>
      </div>

      <div className="example-block">
        <span className="block-label">样本</span>
        <div className="samples">
          {SAMPLES.map((s) => (
            <button
              key={s.label}
              className="sample-chip"
              style={{ '--sample-c': CATEGORY_META[s.cat].color } as React.CSSProperties}
              onClick={() => onSample(s.value)}
              title={s.value}
            >
              <span className="sample-dot" />
              {s.label}
            </button>
          ))}
        </div>
      </div>
    </div>
  );
}

function Waiting({ mode }: { mode: 'empty' | 'disabled' | 'too-long' }) {
  const copy =
    mode === 'empty'
      ? {
          title: '等待输入',
          sub: '粘贴一段可疑的字符串，或在左侧点一个样本试试。识别会给出概率、依据与可解码出的明文。',
        }
      : mode === 'disabled'
        ? {
            title: '即时分析已暂停',
            sub: '左侧的「即时分析」当前是关闭状态。打开它，输入内容会被自动识别——无需按任何按钮。',
          }
        : {
            title: '输入超出分析上限',
            sub: `当前内容超过 ${MAX_INPUT} 字符。请缩短到 ${MAX_INPUT} 字符以内，或分段粘贴后再分析。`,
          };
  return (
    <div className="panel waiting">
      <div className="wait-visual">
        <span className="wait-ring" />
        <span className="wait-ring r2" />
        <span className="wait-ring r3" />
        <span className="wait-q">{mode === 'empty' ? '?' : mode === 'disabled' ? '⏸' : '…'}</span>
      </div>
      <h2 className="wait-title">{copy.title}</h2>
      <p className="wait-sub">{copy.sub}</p>
      {mode === 'empty' && (
        <div className="how">
          <span className="how-step"><b>01</b>形态匹配</span>
          <span className="how-step"><b>02</b>概率打分</span>
          <span className="how-step"><b>03</b>逐层解码</span>
        </div>
      )}
      <div className="legend">
        {CATEGORIES.map((k) => (
          <span
            key={k}
            className="legend-item"
            style={{ '--legend-c': CATEGORY_META[k].color } as React.CSSProperties}
          >
            {CATEGORY_META[k].label}
          </span>
        ))}
      </div>
    </div>
  );
}

function Metrics({ result }: { result: AnalysisResult }) {
  const m = result.meta;
  if (!m) return null;
  return (
    <div className="report-metrics">
      <div className="metric">
        <span className="metric-label">长度</span>
        <span className="metric-value">{m.inputLength}</span>
      </div>
      <div className="metric">
        <span className="metric-label">字符集</span>
        <span className="metric-value">{m.charsetName}</span>
      </div>
      <div className="metric">
        <span className="metric-label">熵</span>
        <span className="metric-value">{m.entropy.toFixed(2)} bits</span>
      </div>
      <div className="metric">
        <span className="metric-label">形态</span>
        <span className="metric-value">{m.isPureToken ? '单 token' : '含空白 / 多行'}</span>
      </div>
    </div>
  );
}

function Gauge({ probability, color }: { probability: number; color: string }) {
  const p = Math.round(Math.min(Math.max(probability, 0), 1) * 1000) / 10;
  return (
    <div
      className="gauge"
      style={{ '--p': `${p}%`, '--c': color } as React.CSSProperties}
      role="img"
      aria-label={`把握 ${percent(probability)}`}
    >
      <div className="gauge-ring">
        <div className="gauge-inner">
          <span className="gauge-pct">{percent(probability)}</span>
          <span className="gauge-cap">把握</span>
        </div>
      </div>
    </div>
  );
}

function Verdict({
  top,
  candidates,
  onPickAlt,
  text,
}: {
  top: Candidate;
  candidates: Candidate[];
  onPickAlt: (id: string) => void;
  text: string;
}) {
  const info = catOf(top);
  const alts = candidates.slice(1, 4);
  const { copied, copy } = useClipboard();
  return (
    <div className="verdict" style={{ '--c': info.color } as React.CSSProperties}>
      <div className="verdict-body">
        <div className="verdict-eyebrow">
          <span className="eyebrow-dot" />
          最可能的结论
          <span className="cat-pill">{info.label}</span>
          {top.verified && <span className="verified-badge"><IconCheck />原文校验通过</span>}
          {top.algorithm && <span className="cat-pill" style={{ '--c': 'var(--text-3)' } as React.CSSProperties}>{top.algorithm}</span>}
        </div>
        <h2 className="verdict-name">{top.name}</h2>
        <p className="verdict-note">{top.note}</p>
        {top.evidence && top.evidence.length > 0 && (
          <div className="verdict-evidence">
            {top.evidence.map((e, i) => (
              <span key={i} className="evidence-chip">{e}</span>
            ))}
          </div>
        )}
        {alts.length > 0 && (
          <div className="verdict-alts">
            其他可能
            {alts.map((c) => (
              <button key={c.id} className="alt-chip" onClick={() => onPickAlt(c.id)} title={c.note}>
                {c.name} <b>{percent(c.probability)}</b>
              </button>
            ))}
          </div>
        )}
      </div>
      <Gauge probability={top.probability} color={info.color} />
      <button className="copy-verdict" onClick={() => copy(text, 'verdict')} title="复制结论">
        {copied === 'verdict' ? <IconCheck /> : <IconCopy />}
      </button>
    </div>
  );
}

function CandidateRows({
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
    <div className="rows">
      {candidates.map((c, i) => {
        const info = catOf(c);
        const open = openId === c.id;
        return (
          <div
            key={c.id}
            className={open ? 'row open' : 'row'}
            style={{ '--c': info.color } as React.CSSProperties}
            onClick={() => onToggle(c.id)}
            role="button"
            aria-expanded={open}
            tabIndex={0}
            onKeyDown={(e) => {
              if (e.key === 'Enter' || e.key === ' ') {
                e.preventDefault();
                onToggle(c.id);
              }
            }}
          >
            <div className="row-head">
              <span className="row-rank">{i + 1}</span>
              <span className="row-dot" />
              <span className="row-name">{c.name}</span>
              {c.verified && <span className="row-verified">已校验</span>}
              <span className="row-note">{c.note}</span>
              <span className="row-pct">{percent(c.probability)}</span>
              <IconChevron />
            </div>
            <div className="row-track">
              <div className="row-fill" style={{ width: `${Math.max(c.probability * 100, 0.4)}%` }} />
            </div>
            {open && (
              <div className="row-detail">
                {c.evidence && c.evidence.length > 0 && (
                  <>
                    <span className="row-detail-label">判断依据</span>
                    <div className="row-evidence">
                      {c.evidence.map((e, j) => (
                        <span key={j} className="evidence-chip">{e}</span>
                      ))}
                    </div>
                  </>
                )}
                <div className="row-algo">
                  类别<span>{info.label}</span>
                  {c.algorithm && (
                    <>
                  算法<span>{c.algorithm}</span>
                    </>
                  )}
                  <span style={{ opacity: 0.7 }}>id: {c.id}</span>
                </div>
                <button
                  className="row-copy"
                  onClick={(e) => {
                    e.stopPropagation();
                    onCopy(`${c.name}\t${percent(c.probability)}\t${c.note}`, `row-${c.id}`);
                  }}
                >
                  {copiedKey === `row-${c.id}` ? <IconCheck /> : <IconCopy />}
                  {copiedKey === `row-${c.id}` ? '已复制' : '复制此条结论'}
                </button>
              </div>
            )}
          </div>
        );
      })}
    </div>
  );
}

/** 解码链最后一步的单行预览：跳过 "Header: {" 这类纯标签/括号行，取第一条有内容的行 */
function chainPreview(value: string): string {
  const lines = value
    .split('\n')
    .map((l) => l.trim())
    .filter(Boolean);
  for (const raw of lines) {
    let t = raw.replace(/^[A-Za-z][A-Za-z0-9 _/()]{1,22}:\s*/, ''); // 去掉 "Header: " 这类前缀
    t = t.replace(/^[{[]\s*/, '').replace(/[}\],;]+\s*$/, '').trim();
    if (t.length >= 3 && !/^[{}]$/.test(t)) {
      return t.replace(/\s+/g, ' ').slice(0, 64);
    }
  }
  return '';
}

function ChainStrip({ chain, onOpen }: { chain: ChainStep[]; onOpen: () => void }) {
  if (chain.length === 0) return null;
  const final = chain[chain.length - 1];
  const preview = chainPreview(final.value);
  return (
    <button className="chain-strip" onClick={onOpen} title="查看完整解码链">
      <span className="chain-label">解码链</span>
      {chain.map((s, i) => (
        <span className="chain-step" key={i}>
          <span className="chain-dot" />
          {s.name.replace(' 解码', '')}
          {i < chain.length - 1 && <span className="chain-arrow">→</span>}
        </span>
      ))}
      {preview && <span className="chain-final">= {preview}</span>}
      <span className="chain-open">展开完整结果 →</span>
    </button>
  );
}

function DecodeTimeline({ chain, attempts }: { chain: ChainStep[]; attempts: DecodeAttempt[] }) {
  const { copied, copy } = useClipboard();
  if (chain.length === 0) {
    return (
      <div className="decode">
        <div className="empty-decode">
          <IconSpark />
          没有可解码的层。当前内容看起来已经是最终形态（哈希、凭证或密文都无法在无密钥的情况下解开）。
        </div>
        <OtherDecodes attempts={attempts} chain={chain} />
      </div>
    );
  }
  return (
    <div className="decode">
      <div className="timeline">
        {chain.map((s, i) => {
          const isFinal = i === chain.length - 1;
          return (
            <div key={i} className={isFinal ? 'tl-item final' : 'tl-item'}>
              <div className="tl-rail">
                <div className="tl-node">{i + 1}</div>
              </div>
              <div className="tl-card">
                <div className="tl-head">
                  <span className="tl-name">{s.name}</span>
                  <span className="tl-reason">{s.reason}</span>
                  <button
                    className="tl-copy"
                    onClick={() => copy(s.value, `step-${i}`)}
                    title="复制这一步的内容"
                    aria-label="复制这一步的内容"
                  >
                    {copied === `step-${i}` ? <IconCheck /> : <IconCopy />}
                  </button>
                </div>
                <pre className="tl-value">{s.value}</pre>
              </div>
            </div>
          );
        })}
      </div>
      <OtherDecodes attempts={attempts} chain={chain} />
    </div>
  );
}

function OtherDecodes({ attempts, chain }: { attempts: DecodeAttempt[]; chain: ChainStep[] }) {
  const used = new Set(chain.map((s) => s.name));
  const ok = attempts.filter((a) => a.decoderOutput && !a.error && !used.has(a.name));
  if (ok.length === 0) return null;
  return (
    <div className="other-decodes">
      <span className="block-label">其他可行的解码尝试</span>
      <div className="samples">
        {ok.map((a, i) => (
          <span
            key={i}
            className="attempt-chip"
            title={a.decoderOutput.slice(0, 300)}
          >
            {a.name.replace(' 解码', '')}
            <span className="attempt-preview">
              {a.decoderOutput.replace(/\s+/g, ' ').slice(0, 26)}
            </span>
          </span>
        ))}
      </div>
    </div>
  );
}

function AgentBar({ text }: { text: string }) {
  const { copied, copy } = useClipboard();
  // 站点部署在子路径下（/which-encryption/），库位于同目录的 lib/
  const base = location.pathname.endsWith('/') ? location.pathname : `${location.pathname}/`;
  const libUrl = new URL('lib/which-encryption.mjs', `${location.origin}${base}`).href;
  const snippet = `const { analyze } = await import('${libUrl}');\nconsole.log(analyze(${JSON.stringify(text)}).top)`;
  return (
    <div className="agent-bar">
      <span className="agent-label">Agent API</span>
      <code className="agent-code">{snippet.split('\n')[0]}</code>
      <button className="agent-copy" onClick={() => copy(snippet, 'agent')}>
        {copied === 'agent' ? <IconCheck /> : <IconCopy />}
        {copied === 'agent' ? '已复制' : '复制调用'}
      </button>
    </div>
  );
}

/* ------------------------------------------------------------------------- */
/* 主应用                                                                     */
/* ------------------------------------------------------------------------- */

function App() {
  const [input, setInput] = useState('');
  const [openId, setOpenId] = useState<string | null>(null);
  const [tab, setTab] = useState<'overview' | 'decode'>('overview');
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

  // 输入变化时收起展开项
  useEffect(() => {
    setOpenId(null);
  }, [debounced, plaintext]);

  return (
    <div className="app">
      <header className="topbar">
        <div className="topbar-inner">
          <a className="brand" href={location.pathname} aria-label="which-encryption 首页">
            <span className="brand-mark">{'{ }'}</span>
            <span className="brand-text">
              <span className="brand-name">which-encryption</span>
              <span className="brand-sub">encryption identifier</span>
            </span>
          </a>
          <nav className="topnav">
            <a className="nav-link" href="https://github.com/JSREI/which-encryption" target="_blank" rel="noreferrer">
              文档 <IconArrowUpRight />
            </a>
            <ThemeSwitch theme={theme} onChange={setTheme} />
          </nav>
        </div>
      </header>

      <Hero />

      <div className="layout">
        <Console
          input={input}
          setInput={setInput}
          plaintext={plaintext}
          setPlaintext={setPlaintext}
          showPlaintext={showPlaintext}
          setShowPlaintext={setShowPlaintext}
          analyzeEnabled={analyzeEnabled}
          setAnalyzeEnabled={setAnalyzeEnabled}
          onSample={(s) => setInput(s)}
        />

        {!result ? (
          <Waiting
            mode={
              !analyzeEnabled && input.trim()
                ? 'disabled'
                : input.length > MAX_INPUT
                  ? 'too-long'
                  : 'empty'
            }
          />
        ) : (
          <div className="panel report">
            <Metrics result={result} />
            {result.top && (
              <Verdict
                top={result.top}
                candidates={result.candidates}
                text={summarize(result)}
                onPickAlt={(id) => {
                  setOpenId(id);
                  setTab('overview');
                }}
              />
            )}

            <div className="tabsbar">
              <div className="seg" role="tablist">
                <button
                  role="tab"
                  aria-selected={tab === 'overview'}
                  className="seg-btn"
                  onClick={() => setTab('overview')}
                >
                  候选排序 <span className="seg-count">{result.candidates.length}</span>
                </button>
                <button
                  role="tab"
                  aria-selected={tab === 'decode'}
                  className="seg-btn"
                  onClick={() => setTab('decode')}
                >
                  解码链 <span className="seg-count">{result.decodeChain.length}</span>
                </button>
              </div>
              <span className="tabs-hint">{tab === 'overview' ? '点击某一行查看判断依据' : '每一步都可以单独复制'}</span>
            </div>

            {tab === 'overview' ? (
              <>
                <CandidateRows
                  candidates={result.candidates}
                  openId={openId}
                  onToggle={(id) => setOpenId(openId === id ? null : id)}
                  onCopy={(text, key) => copy(text, key)}
                  copiedKey={copied}
                />
                <ChainStrip chain={result.decodeChain} onOpen={() => setTab('decode')} />
              </>
            ) : (
              <DecodeTimeline chain={result.decodeChain} attempts={result.attempts} />
            )}

            <AgentBar text={input.trim()} />
          </div>
        )}
      </div>

      <footer className="foot">
        <div className="foot-inner">
          <span className="foot-privacy">
            <IconShield />
            所有分析均在浏览器本地完成，不会上传任何数据
          </span>
          <span className="foot-links">
            <a href="https://github.com/JSREI/which-encryption" target="_blank" rel="noreferrer">
              GitHub 仓库
            </a>
            <a href="https://github.com/JSREI" target="_blank" rel="noreferrer">
              JSREI
            </a>
          </span>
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
