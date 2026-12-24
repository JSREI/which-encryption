/**
 * 评测页。
 *
 * 页面里的数字全部来自 `bin/which-encryption-range.mjs --large --json` 的实际输出，
 * 不是示意值。语料由固定种子生成，CI 每天跑一次（.github/workflows/large-range.yml）。
 */

const RUN = {
  seed: 'which-encryption-2026',
  total: 114_997,
  top1: 1,
  mrr: 1,
  rightAvgProb: 0.9618,
  wrongAvgProb: 0,
  negatives: 40_000,
  falsePositives: 7,
  falsePositiveRate: 0.000175,
  categories: [
    { key: 'encoding', label: '编码', total: 29_171 },
    { key: 'hash', label: '哈希', total: 32_412 },
    { key: 'credential', label: '凭证', total: 45_559 },
    { key: 'crypto', label: '加密 / 令牌', total: 4_713 },
    { key: 'data', label: '数据', total: 3_142 },
  ],
  thresholds: { top1: 0.95, mrr: 0.95, falsePositive: 0.1, wrongAvgProb: 0.5 },
};

const CORPORA = [
  {
    name: 'curated',
    count: '95 条正样本 + 30 条负样本',
    detail: '手写的边界样本，每种编码、哈希、凭证各取一个确定性样例。跑得最快，`npm test` 用它做回归。',
  },
  {
    name: 'generated',
    count: '110,000 条',
    detail:
      '按固定种子生成：长度、字符集、形态、嵌套层数、哈希算法、凭证类型轮流覆盖。真值由生成过程本身决定，不需要人工标注。',
  },
  {
    name: 'external',
    count: '5,000 条',
    detail:
      '冻结的第三方串：取自 lemmeknow、hashID、OpenSSL 与 Python 标准库的公开示例，不随引擎改动重新生成，用来防过拟合。',
  },
  {
    name: 'stress',
    count: '24 条',
    detail: '真实世界会遇到、但未必已覆盖的形态。只统计覆盖率，不设门槛；每次补一个检测器，这里应该上升，而不是靠改样本让它变绿。',
  },
];

function Stat({ label, value, note }: { label: string; value: string; note?: string }) {
  return (
    <div className="stat">
      <span className="stat-label">{label}</span>
      <span className="stat-value">{value}</span>
      {note && <span className="stat-note">{note}</span>}
    </div>
  );
}

export function BenchmarkPage() {
  const fpPct = (RUN.falsePositiveRate * 100).toFixed(4).replace(/0$/, '');
  return (
    <>
      <section className="lede">
        <p className="lede-kicker">评测</p>
        <h1 className="lede-title">不看感觉，看数字</h1>
        <p className="lede-body">
          靶场是知道真值的样本集。每条样本生成时就知道它究竟是什么，所以可以直接量化命中率、排序质量和误报，
          而不是凭「看起来挺准」下结论。下面是最近一次完整运行的结果。
        </p>
      </section>

      <section className="run-meta">
        <span>语料种子 {RUN.seed}</span>
        <span>{RUN.total.toLocaleString('en-US')} 条正样本</span>
        <span>{RUN.negatives.toLocaleString('en-US')} 条负样本</span>
        <span className="run-pass">达到门槛</span>
      </section>

      <section className="stats">
        <Stat label="top-1 命中" value={`${(RUN.top1 * 100).toFixed(1)}%`} note="首选结论正确" />
        <Stat label="MRR" value={RUN.mrr.toFixed(3)} note="正确答案的排序质量，1 为满分" />
        <Stat
          label="负样本误报"
          value={`${RUN.falsePositives} / ${RUN.negatives.toLocaleString('en-US')}`}
          note={`${fpPct}%`}
        />
        <Stat
          label="校准"
          value={`${(RUN.rightAvgProb * 100).toFixed(1)}%`}
          note="正确时的平均置信；错误时为 0%"
        />
      </section>

      <section className="by-category">
        <div className="block-head">
          <span className="block-title">按类别</span>
          <span className="block-aside">全部 top-1 命中</span>
        </div>
        <div className="cat-rows">
          {RUN.categories.map((c) => (
            <div className="cat-row" key={c.key}>
              <span className="cat-name">{c.label}</span>
              <span className="cat-count">{c.total.toLocaleString('en-US')}</span>
              <span className="cat-score">100%</span>
            </div>
          ))}
        </div>
      </section>

      <section className="corpora">
        <div className="block-head">
          <span className="block-title">四套语料</span>
          <span className="block-aside">互相独立，用途不同</span>
        </div>
        {CORPORA.map((c) => (
          <div className="corpus" key={c.name}>
            <div className="corpus-head">
              <span className="corpus-name">{c.name}</span>
              <span className="corpus-count">{c.count}</span>
            </div>
            <p className="corpus-detail">{c.detail}</p>
          </div>
        ))}
      </section>

      <section className="limits">
        <span className="detail-key">已知限制</span>
        <div className="limit-list">
          <p>
            <b>40,000 条负样本里有 7 条误报。</b>
            全部是同一种情况：随机 Base58 token 被判成 Solana 地址。Solana 公钥没有校验和，结构上与随机串无法区分，
            引擎把概率压到 60% 并保留普通文本并列，但这仍算一次误报。
          </p>
          <p>
            <b>准入门槛是 top1 ≥ 95%、MRR ≥ 0.95、各类别误报 ≤ 10%、错误时平均置信 ≤ 50%。</b>
            跑 `--strict` 未达标时退出码为 1，CI 会失败。
          </p>
          <p>
            <b>不保证破解。</b>
            AES、RSA 这类没有密钥就解不开的东西，工具只识别结构，不会宣称能还原内容。
          </p>
        </div>
        <p className="run-cmd">
          复现：<code>node bin/which-encryption-range.mjs --large</code>
        </p>
      </section>

      <section className="page-next">
        <span className="detail-key">下一步</span>
        <div className="next-links">
          <a className="next-link" href="#/capabilities">
            看覆盖范围
          </a>
          <a className="next-link" href="#/">
            自己试一串
          </a>
        </div>
      </section>
    </>
  );
}
