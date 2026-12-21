import React, { useEffect, useRef, useState } from 'react';
import { Check, Copy, RefreshCw, Search } from 'lucide-react';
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

const SWATCH_MATRIX = [
  {
    name: 'Stage Canvas',
    light: '#F8F8F7',
    dark: '#0B0D12',
    cobalt: '#1235B8',
    contrast: '17.3:1 / 17.8:1 / 10.6:1',
    token: '--bg-canvas',
  },
  {
    name: 'Elevated Sheet',
    light: '#FFFFFF',
    dark: '#12161F',
    cobalt: '#FFFFFF',
    contrast: '18.4:1 / 16.2:1 / 17.9:1',
    token: '--bg-elevated',
  },
  {
    name: 'Primary Ink',
    light: '#141417',
    dark: '#F3F5F8',
    cobalt: '#10162F',
    contrast: 'AAA Verified',
    token: '--text-primary',
  },
  {
    name: 'Hairline Grid',
    light: '#E4E4E2',
    dark: '#232B3A',
    cobalt: '#D5E0FA',
    contrast: '1px Architectural',
    token: '--border-hairline',
  },
  {
    name: 'Cobalt Accent',
    light: '#1D4ED8',
    dark: '#60A5FA',
    cobalt: '#1235B8',
    contrast: '6.70:1 / 7.64:1 / 10.6:1',
    token: '--accent-primary',
  },
  {
    name: 'Ember Accent',
    light: '#C2410C',
    dark: '#FB923C',
    cobalt: '#B83B0A',
    contrast: '5.18:1 / 8.72:1 / 5.57:1',
    token: '--accent-ember',
  },
];

export function DesignTokensView({ onModeDetected }: DesignTokensViewProps) {
  const [query, setQuery] = useState('developer infrastructure blueprint dashboard');
  const [projectName, setProjectName] = useState('Athena Studio');
  const [kbData, setKbData] = useState<DesignKbResponse>(DEMO_DESIGN_KB);
  const [artifactTab, setArtifactTab] = useState<'dtcg' | 'tailwind' | 'design-md'>('dtcg');
  const [loading, setLoading] = useState(false);
  const [copied, setCopied] = useState(false);
  const copyTimerRef = useRef<number | null>(null);

  useEffect(() => {
    return () => {
      if (copyTimerRef.current !== null) {
        window.clearTimeout(copyTimerRef.current);
      }
    };
  }, []);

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

  async function handleCopyArtifact() {
    try {
      if (navigator.clipboard && typeof navigator.clipboard.writeText === 'function') {
        await navigator.clipboard.writeText(activeArtifactContent);
      }
    } catch {
      // ignore clipboard errors
    }
    setCopied(true);
    if (copyTimerRef.current !== null) {
      window.clearTimeout(copyTimerRef.current);
    }
    copyTimerRef.current = window.setTimeout(() => {
      setCopied(false);
      copyTimerRef.current = null;
    }, 1600);
  }

  return (
    <div className="space-y-5 min-w-0">
      <div className="stage-surface flex flex-wrap items-end justify-between gap-3 pb-1">
        <div>
          <h1 className="font-editorial font-normal text-[clamp(2rem,3.6vw,3rem)] leading-[1.06] tracking-[-0.02em] text-[var(--stage-ink)] m-0">
            Design Token Registry &amp; Contrast Matrix
          </h1>
          <p className="m-0 mt-1 text-sm text-[var(--stage-ink-muted)] max-w-[64ch]">
            Query W3C DTCG tokens, Tailwind v4 @theme definitions, and WCAG 2.2 AA+ polarity swatches.
          </p>
        </div>
        <BlueprintBadge tone="accent">
          {counts.total_records.toLocaleString()} RECORDS
        </BlueprintBadge>
      </div>

      <BlueprintPanel
        title="Athena Design KB & Token Registry"
        subtitle="Live /v2/design/kb & /v2/design/tokens inspector (W3C DTCG + Tailwind v4 @theme)"
        coord="KB / BM25"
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
              className="border border-[var(--border-hairline)] bg-[var(--bg-input)] rounded-[4px] px-3 py-2"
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
        <div className="lg:col-span-6 space-y-4 min-w-0">
          <BlueprintPanel
            title="Tri-Theme Accessible Swatch Matrix"
            subtitle={`Style: ${bundle.style_name} · Pairing: ${bundle.font_pairing_name}`}
            coord="WCAG 2.2 AA+"
          >
            <div
              tabIndex={0}
              role="region"
              aria-label="Tri-theme color polarity swatches"
              className="overflow-x-auto"
            >
              <table className="w-full border-collapse text-xs">
                <thead>
                  <tr className="border-b border-[var(--border-hairline)] text-left text-[var(--text-muted-mono)] font-mono">
                    <th className="py-2 pr-2">Role</th>
                    <th className="py-2 px-2">Blueprint</th>
                    <th className="py-2 px-2">Obsidian</th>
                    <th className="py-2 px-2">Cobalt</th>
                    <th className="py-2 pl-2">Ratio</th>
                  </tr>
                </thead>
                <tbody>
                  {SWATCH_MATRIX.map((s) => (
                    <tr key={s.token} className="border-b border-[var(--border-hairline)] last:border-b-0">
                      <td className="py-2 pr-2 font-medium text-[var(--text-primary)] whitespace-nowrap">
                        {s.name}
                      </td>
                      <td className="py-2 px-2 font-mono whitespace-nowrap">
                        <span className="inline-flex items-center gap-1.5">
                          <span
                            className="inline-block w-3 h-3 rounded-[2px] border border-[var(--border-strong)]"
                            style={{ backgroundColor: s.light }}
                            aria-hidden="true"
                          />
                          {s.light}
                        </span>
                      </td>
                      <td className="py-2 px-2 font-mono whitespace-nowrap">
                        <span className="inline-flex items-center gap-1.5">
                          <span
                            className="inline-block w-3 h-3 rounded-[2px] border border-[var(--border-strong)]"
                            style={{ backgroundColor: s.dark }}
                            aria-hidden="true"
                          />
                          {s.dark}
                        </span>
                      </td>
                      <td className="py-2 px-2 font-mono whitespace-nowrap">
                        <span className="inline-flex items-center gap-1.5">
                          <span
                            className="inline-block w-3 h-3 rounded-[2px] border border-[var(--border-strong)]"
                            style={{ backgroundColor: s.cobalt }}
                            aria-hidden="true"
                          />
                          {s.cobalt}
                        </span>
                      </td>
                      <td className="py-2 pl-2 font-mono text-[11px] text-[var(--text-muted-mono)] whitespace-nowrap">
                        {s.contrast}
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
                <li key={`${hit.category}-${hit.record_index}`} className="py-2.5 first:pt-0 last:pb-0">
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-medium text-sm text-[var(--text-primary)]">
                      {hit.title}
                    </span>
                    <span className="font-mono text-xs text-[var(--accent-text)]">
                      {hit.category} · {hit.score.toFixed(2)}
                    </span>
                  </div>
                  <p className="m-0 mt-1 text-xs text-[var(--text-secondary)]">
                    {hit.subtitle}
                    {hit.stack_name ? ` · ${hit.stack_name}` : ''}
                  </p>
                </li>
              ))}
            </ul>
          </BlueprintPanel>
        </div>

        <div className="lg:col-span-6 min-w-0">
          <BlueprintPanel
            title="Generated Design Artifacts"
            subtitle="Deterministic W3C DTCG $value JSON, Tailwind v4 @theme & DESIGN.md"
            actions={
              <div className="flex flex-wrap items-center gap-1.5">
                <div
                  role="group"
                  aria-label="Artifact format"
                  className="inline-flex items-center rounded-[4px] border border-[var(--border-hairline)] bg-[var(--bg-subtle)] p-0.5 gap-0.5"
                >
                  {(
                    [
                      { id: 'dtcg', label: 'tokens.json' },
                      { id: 'tailwind', label: '@theme CSS' },
                      { id: 'design-md', label: 'DESIGN.md' },
                    ] as const
                  ).map((item) => (
                    <button
                      key={item.id}
                      type="button"
                      aria-pressed={artifactTab === item.id}
                      onClick={() => setArtifactTab(item.id)}
                      className={
                        artifactTab === item.id
                          ? 'studio-transition min-h-11 sm:min-h-8 px-2.5 rounded-[3px] font-mono text-xs font-semibold bg-[var(--accent-primary)] text-[var(--accent-ink)] border-0 cursor-pointer'
                          : 'studio-transition min-h-11 sm:min-h-8 px-2.5 rounded-[3px] font-mono text-xs text-[var(--text-secondary)] hover:text-[var(--text-primary)] bg-transparent border-0 cursor-pointer'
                      }
                    >
                      {item.label}
                    </button>
                  ))}
                </div>
                <BlueprintButton
                  size="sm"
                  onClick={() => void handleCopyArtifact()}
                  aria-label="Copy generated design artifact"
                >
                  {copied ? (
                    <Check className="w-3.5 h-3.5" aria-hidden="true" />
                  ) : (
                    <Copy className="w-3.5 h-3.5" aria-hidden="true" />
                  )}
                  <span>{copied ? 'Copied' : 'Copy'}</span>
                </BlueprintButton>
              </div>
            }
          >
            <pre
              tabIndex={0}
              aria-label="Generated design artifact"
              className="m-0 max-h-[28rem] overflow-auto rounded-[4px] border border-[var(--border-hairline)] bg-[var(--bg-input)] p-3.5 font-mono text-xs text-[var(--text-primary)] whitespace-pre-wrap break-words leading-relaxed"
            >
              {activeArtifactContent}
            </pre>
          </BlueprintPanel>
        </div>
      </div>
    </div>
  );
}
