import { StrictMode, useEffect, useState } from 'react';
import { createRoot } from 'react-dom/client';
import './styles.css';

import { useTheme } from './web/hooks.ts';
import { parsePage, type PageKey } from './web/router.ts';
import { Colophon, Masthead } from './web/shell.tsx';
import { IdentifyPage } from './web/pages/identify.tsx';
import { CapabilitiesPage } from './web/pages/capabilities.tsx';
import { BenchmarkPage } from './web/pages/benchmark.tsx';
import { IntegratePage } from './web/pages/integrate.tsx';

function usePage(): PageKey {
  const [page, setPage] = useState<PageKey>(() => parsePage(location.hash));

  useEffect(() => {
    const onChange = () => setPage(parsePage(location.hash));
    window.addEventListener('hashchange', onChange);
    return () => window.removeEventListener('hashchange', onChange);
  }, []);

  return page;
}

const TITLES: Record<PageKey, string> = {
  identify: '识别 · which-encryption',
  capabilities: '能力 · which-encryption',
  benchmark: '评测 · which-encryption',
  integrate: '接入 · which-encryption',
};

function App() {
  const [theme, setTheme] = useTheme();
  const page = usePage();

  useEffect(() => {
    document.title = TITLES[page];
  }, [page]);

  return (
    <div className="app">
      <Masthead page={page} theme={theme} setTheme={setTheme} />

      <main className="sheet" key={page}>
        {page === 'identify' && <IdentifyPage />}
        {page === 'capabilities' && <CapabilitiesPage />}
        {page === 'benchmark' && <BenchmarkPage />}
        {page === 'integrate' && <IntegratePage />}
      </main>

      <Colophon />
    </div>
  );
}

createRoot(document.getElementById('root')!).render(
  <StrictMode>
    <App />
  </StrictMode>,
);
