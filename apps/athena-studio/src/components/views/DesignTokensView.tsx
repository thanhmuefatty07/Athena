import React, { useEffect, useState } from 'react';
import { RefreshCw, Search } from 'lucide-react';
import { DEMO_DESIGN_KB } from '../../lib/demo-data';
import { fetchDesignKb, fetchDesignTokens } from '../../lib/gateway';
import type { DesignKbResponse, GatewayMode } from '../../lib/types';
import {
  BlueprintBadge,
  BlueprintButton,
  BlueprintInput,
  BlueprintPanel,
} from '../ui/primitives';

export interface DesignTokensViewProps {
  onModeDetected?: (mode: GatewayMode) => void;
}

const SWATCH_PAIRS = [
  { name: 'Canvas', light: '#F9F9F9', dark: '#0A0A0A', token: '--bg-canvas' },
  { name: 'Elevated Surface', light: '#FFFFFF', dark: '#141414', token: '--bg-elevated' },
  { name: 'Primary Ink', light: '#0A0A0A', dark: '#F9F9F9', token: '--text-primary' },
  { name: 'Blueprint Hairline', light: '#E5E5E5', dark: '#262626', token: '--border-hairline' },
  { name: 'Precision Accent', light: '#FA5D19', dark: '#FA5D19', token: '--accent-primary' },
];

export function DesignTokensView({ onModeDetected }: DesignTokensViewProps) {
  const [query, setQuery] = useState('developer infrastructure blueprint dashboard');
  const [projectName, setProjectName] = useState('Athena Studio');
  const [kbData, setKbData] = useState<DesignKbResponse>(DEMO_DESIGN_KB);
  const [artifactTab, setArtifactTab] = useState<'dtcg' | 'tailwind' | 'design-md'>('dtcg');
  const [loading, setLoading] = useState(false);

  useEffect(() => {
    let active = true;
    void fetchDesignTokens().then((res) => {
      if (!active) return;
      onModeDetected?.(res.mode);
      setKbData(res.data);
    });
    return () => {
      active = false;
    };
  }, [onModeDetected]);

  async function handleSearch(e: React.FormEvent) {
    e.preventDefault();
    setLoading(true);
    try {
      const res = await fetchDesignKb({ query, projectName, topK: 5 });
      onModeDetected?.(res.mode);
      setKbData(res.data);
    } finally {
      setLoading(false);
    }
  }

  const counts = kbData.counts || DEMO_DESIGN_KB.counts!;
  const bundle = kbData.bundle || DEMO_DESIGN_KB.bundle!;
  const hits = kbData.hits || DEMO_DESIGN_KB.hits || [];

  const activeArtifactContent =
    artifactTab === 'dtcg'
      ? bundle.tokens_json
      : artifactTab === 'tailwind'
        ? bundle.tailwind_css
        : bundle.design_md;

  return (
    <div className="space-y-4 min-w-0">
      <BlueprintPanel
        title="Athena Design KB & Token Registry"
        subtitle="Live /v2/design/kb & /v2/design/tokens inspector (W3C DTCG + Tailwind v4 @theme)"
        actions={
          <BlueprintBadge tone="accent">
            {counts.total_records.toLocaleString()} RECORDS
          </BlueprintBadge>
        }
      >
        <form onSubmit={handleSearch} className="grid grid-cols-1 md:grid-cols-12 gap-3 mb-4">
          <div className="md:col-span-6">
            <BlueprintInput
              id="kb-query-input"
              label="BM25 Design Query"
              value={query}
              onChange={(e) => setQuery(e.target.value)}
            />
          </div>
          <div className="md:col-span-4">
            <BlueprintInput
              id="kb-project-input"
              label="Project Name"
              value={projectName}
              onChange={(e) => setProjectName(e.target.value)}
            />
          </div>
          <div className="md:col-span-2 flex items-end">
            <BlueprintButton type="submit" variant="primary" className="w-full" disabled={loading}>
              {loading ? (
                <RefreshCw className="w-3.5 h-3.5" aria-hidden="true" />
              ) : (
                <Search className="w-3.5 h-3.5" aria-hidden="true" />
              )}
              <span>Query KB</span>
            </BlueprintButton>
          </div>
        </form>

        <div className="grid grid-cols-2 sm:grid-cols-4 lg:grid-cols-7 gap-2 border-t border-[var(--border-hairline)] pt-3">
          {[
            ['Styles', counts.styles],
            ['Palettes', counts.palettes],
            ['Typography', counts.typography],
            ['UX Rules', counts.ux_guidelines],
            ['Motion', counts.motion],
            ['Fonts', counts.google_fonts],
            ['Stack Guides', counts.stack_guidelines],
          ].map(([label, val]) => (
            <div
              key={String(label)}
              className="border border-[var(--border-hairline)] bg-[var(--bg-canvas)] rounded-sm px-3 py-2"
            >
              <div className="text-xs text-[var(--text-secondary)]">{label}</div>
              <div className="font-mono text-base font-semibold text-[var(--text-primary)] tabular-nums">
                {Number(val).toLocaleString()}
              </div>
            </div>
          ))}
        </div>
      </BlueprintPanel>

      <div className="grid grid-cols-1 lg:grid-cols-12 gap-4 min-w-0">
        <div className="lg:col-span-5 space-y-4 min-w-0">
          <BlueprintPanel
            title="Blueprint Polarity Swatches"
            subtitle={`Style: ${bundle.style_name} · Pairing: ${bundle.font_pairing_name}`}
          >
            <div tabIndex={0} role="region" aria-label="Color polarity swatches" className="overflow-x-auto">
              <table className="w-full border-collapse text-xs">
                <thead>
                  <tr className="border-b border-[var(--border-hairline)] text-left text-[var(--text-secondary)] font-mono">
                    <th className="py-2 pr-2">Role</th>
                    <th className="py-2 px-2">Light</th>
                    <th className="py-2 px-2">Dark</th>
                    <th className="py-2 pl-2">CSS Var</th>
                  </tr>
                </thead>
                <tbody>
                  {SWATCH_PAIRS.map((s) => (
                    <tr key={s.token} className="border-b border-[var(--border-hairline)]">
                      <td className="py-2 pr-2 font-medium text-[var(--text-primary)]">{s.name}</td>
                      <td className="py-2 px-2 font-mono">
                        <span className="inline-flex items-center gap-1.5">
                          <span
                            className="inline-block w-3.5 h-3.5 rounded-sm border border-[var(--border-hairline)]"
                            style={{ backgroundColor: s.light }}
                            aria-hidden="true"
                          />
                          {s.light}
                        </span>
                      </td>
                      <td className="py-2 px-2 font-mono">
                        <span className="inline-flex items-center gap-1.5">
                          <span
                            className="inline-block w-3.5 h-3.5 rounded-sm border border-[var(--border-hairline)]"
                            style={{ backgroundColor: s.dark }}
                            aria-hidden="true"
                          />
                          {s.dark}
                        </span>
                      </td>
                      <td className="py-2 pl-2 font-mono text-[var(--text-secondary)]">
                        {s.token}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </BlueprintPanel>

          <BlueprintPanel title="Top BM25 Matches" subtitle="Ranked records from athena-design-kb">
            <ul className="m-0 p-0 list-none divide-y divide-[var(--border-hairline)]">
              {hits.map((hit) => (
                <li key={`${hit.category}-${hit.id}`} className="py-2.5 first:pt-0 last:pb-0">
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-medium text-sm text-[var(--text-primary)]">
                      {hit.title}
                    </span>
                    <span className="font-mono text-xs text-[var(--accent-text)]">
                      {hit.category} · {hit.score.toFixed(2)}
                    </span>
                  </div>
                  <p className="m-0 mt-1 text-xs text-[var(--text-secondary)]">{hit.summary}</p>
                </li>
              ))}
            </ul>
          </BlueprintPanel>
        </div>

        <div className="lg:col-span-7 min-w-0">
          <BlueprintPanel
            title="Generated Design Artifacts"
            subtitle="Deterministic W3C DTCG $value JSON, Tailwind v4 @theme & DESIGN.md"
            actions={
              <div className="flex flex-wrap gap-1.5">
                <BlueprintButton
                  size="sm"
                  variant={artifactTab === 'dtcg' ? 'primary' : 'secondary'}
                  onClick={() => setArtifactTab('dtcg')}
                >
                  tokens.json
                </BlueprintButton>
                <BlueprintButton
                  size="sm"
                  variant={artifactTab === 'tailwind' ? 'primary' : 'secondary'}
                  onClick={() => setArtifactTab('tailwind')}
                >
                  @theme CSS
                </BlueprintButton>
                <BlueprintButton
                  size="sm"
                  variant={artifactTab === 'design-md' ? 'primary' : 'secondary'}
                  onClick={() => setArtifactTab('design-md')}
                >
                  DESIGN.md
                </BlueprintButton>
              </div>
            }
          >
            <pre tabIndex={0} aria-label="Generated design artifact" className="m-0 max-h-[28rem] overflow-auto rounded-sm border border-[var(--border-hairline)] bg-[var(--bg-canvas)] p-3 font-mono text-xs text-[var(--text-primary)] whitespace-pre-wrap break-words">
              {activeArtifactContent}
            </pre>
          </BlueprintPanel>
        </div>
      </div>
    </div>
  );
}
