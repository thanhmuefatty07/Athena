import React, { useEffect, useMemo, useRef, useState } from 'react';
import * as d3 from 'd3';
import * as echarts from 'echarts';
import {
  Bar,
  BarChart,
  CartesianGrid,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import { Activity, CheckCircle2, Play, ShieldCheck } from 'lucide-react';
import {
  DEMO_AUDIT,
  DEMO_CRITIC_VERDICT,
  DEMO_DIFF,
  DEMO_QA_LEDGER,
} from '../../lib/demo-data';
import {
  createProbeDiffPair,
  fetchQaLedger,
  runDesignAudit,
  runDesignDiff,
  runQaStaticCheck,
} from '../../lib/gateway';
import type { StudioTheme } from '../../lib/theme';
import type {
  CriticVerdict,
  DesignAuditResponse,
  DesignDiffResponse,
  GatewayMode,
  QaLedgerEntry,
} from '../../lib/types';
import {
  BlueprintBadge,
  BlueprintButton,
  BlueprintPanel,
  BlueprintTextarea,
} from '../ui/primitives';

export interface VisualQaViewProps {
  theme: 'light' | 'dark';
  studioTheme?: StudioTheme;
  onModeDetected?: (mode: GatewayMode) => void;
}

const DEFAULT_AUDIT_HTML = `<!doctype html>
<html lang="en">
  <head>
    <meta charset="UTF-8" />
    <meta name="viewport" content="width=device-width, initial-scale=1.0" />
    <title>Blueprint Audit Probe</title>
    <style>
      body { background: #F8F8F7; color: #141417; font-family: system-ui, sans-serif; font-size: 16px; line-height: 1.5; }
      h1 { font-size: 32px; }
    </style>
  </head>
  <body>
    <main>
      <h1>Athena Blueprint Check</h1>
      <p>Clean semantic markup verified against 34 design audit rules.</p>
    </main>
  </body>
</html>`;

export function VisualQaView({ theme, studioTheme = theme, onModeDetected }: VisualQaViewProps) {
  const [auditHtml, setAuditHtml] = useState(DEFAULT_AUDIT_HTML);
  const [auditRes, setAuditRes] = useState<DesignAuditResponse>(DEMO_AUDIT);
  const [diffRes, setDiffRes] = useState<DesignDiffResponse>(DEMO_DIFF);
  const [diffRunning, setDiffRunning] = useState(false);
  const [ledgerEntries, setLedgerEntries] = useState<QaLedgerEntry[]>(
    DEMO_QA_LEDGER.entries || [],
  );
  const [critic, setCritic] = useState<CriticVerdict>(DEMO_CRITIC_VERDICT);
  const [running, setRunning] = useState(false);
  const [qaError, setQaError] = useState<string | null>(null);

  const echartsRef = useRef<HTMLDivElement | null>(null);
  const isJsdom =
    typeof navigator !== 'undefined' && /jsdom/i.test(navigator.userAgent);

  const chartAccent = theme === 'dark' ? '#60A5FA' : studioTheme === 'cobalt' ? '#1235B8' : '#1D4ED8';
  const chartEmber = theme === 'dark' ? '#FB923C' : '#C2410C';
  const axisColor = theme === 'dark' ? '#A4AEBE' : '#4A4A52';
  const gridStroke = theme === 'dark' ? '#232B3A' : '#E4E4E2';

  useEffect(() => {
    let active = true;
    void fetchQaLedger().then((res) => {
      if (!active) return;
      onModeDetected?.(res.mode);
      if (res.data.entries && res.data.entries.length > 0) {
        setLedgerEntries(res.data.entries);
      }
    });
    return () => {
      active = false;
    };
  }, [onModeDetected]);

  useEffect(() => {
    const el = echartsRef.current;
    if (!el) return;
    let chart: echarts.ECharts | null = null;
    try {
      chart = echarts.init(el, undefined, {
        renderer: 'svg',
        width: isJsdom ? 360 : undefined,
        height: isJsdom ? 220 : undefined,
      });
      chart.setOption({
        animation: false,
        grid: { left: 42, right: 42, top: 24, bottom: 28 },
        tooltip: { trigger: 'axis' },
        xAxis: {
          type: 'category',
          data: ledgerEntries.map((e) => e.runId),
          axisLabel: { color: axisColor, fontSize: 11 },
          axisLine: { lineStyle: { color: gridStroke } },
        },
        yAxis: [
          {
            type: 'value',
            name: 'SSIM',
            min: 0.95,
            max: 1.0,
            axisLabel: { color: axisColor, fontSize: 11 },
            splitLine: { lineStyle: { color: gridStroke } },
          },
          {
            type: 'value',
            name: 'Diff %',
            min: 0,
            max: 1.0,
            axisLabel: { color: axisColor, fontSize: 11 },
            splitLine: { show: false },
          },
        ],
        series: [
          {
            name: 'SSIM',
            type: 'line',
            data: ledgerEntries.map((e) => e.ssim ?? 0.99),
            lineStyle: { color: chartAccent, width: 2 },
            itemStyle: { color: chartAccent },
          },
          {
            name: 'Mismatch %',
            type: 'bar',
            yAxisIndex: 1,
            barWidth: 16,
            data: ledgerEntries.map((e) => e.mismatchPercent ?? 0.05),
            itemStyle: { color: chartEmber },
          },
        ],
      });
    } catch {
      // jsdom or minimal canvas fallback
    }

    const handleResize = () => {
      chart?.resize();
    };
    window.addEventListener('resize', handleResize);
    return () => {
      window.removeEventListener('resize', handleResize);
      chart?.dispose();
    };
  }, [axisColor, chartAccent, chartEmber, gridStroke, isJsdom, ledgerEntries]);

  const categoryChartData = useMemo(() => {
    const cats = auditRes.scorecard?.categories;
    return [
      { category: 'Typo', score: cats?.typography ?? auditRes.scorecard?.typography ?? 96 },
      { category: 'Contrast', score: cats?.contrast_color ?? auditRes.scorecard?.contrast_color ?? 98 },
      { category: 'A11y', score: cats?.a11y_interaction ?? auditRes.scorecard?.a11y_interaction ?? 96 },
      { category: 'Layout', score: cats?.layout_spacing ?? auditRes.scorecard?.layout_spacing ?? 95 },
      { category: 'Motion', score: cats?.performance_motion ?? auditRes.scorecard?.performance_motion ?? 98 },
      { category: 'Anti-Slop', score: cats?.ai_slop ?? auditRes.scorecard?.ai_slop ?? 95 },
    ];
  }, [auditRes]);

  const d3Boxes = useMemo(() => {
    const width = diffRes.width || 1440;
    const height = diffRes.height || 900;
    const scaleX = d3.scaleLinear().domain([0, width]).range([0, 420]);
    const scaleY = d3.scaleLinear().domain([0, height]).range([0, 262]);
    return (diffRes.boundingBoxes || []).map((box, idx) => ({
      idx,
      x: scaleX(box.x),
      y: scaleY(box.y),
      w: Math.max(4, scaleX(box.width)),
      h: Math.max(4, scaleY(box.height)),
      raw: box,
    }));
  }, [diffRes]);

  async function handleRunQa(e: React.FormEvent) {
    e.preventDefault();
    setRunning(true);
    try {
      const [audit, qa] = await Promise.all([
        runDesignAudit(auditHtml),
        runQaStaticCheck(auditHtml),
      ]);
      const effectiveMode = audit.mode === 'live' && qa.mode === 'live' ? 'live' : 'demo';
      onModeDetected?.(effectiveMode);
      setAuditRes(audit.data);
      if (!qa.data.success || qa.data.gatewayOffline) {
        setQaError(
          qa.data.blockingReasons?.[0] ||
            'QA verification failed — gateway offline or /v2/qa/run unavailable',
        );
      } else {
        setQaError(null);
      }
      const firstIter = qa.data.iterations?.[0];
      if (firstIter?.criticVerdict) {
        setCritic(firstIter.criticVerdict);
      }
      if (qa.data.ledgerEntry) {
        setLedgerEntries((prev) => {
          const filtered = prev.filter((item) => item.runId !== qa.data.ledgerEntry?.runId);
          return [...filtered, qa.data.ledgerEntry!];
        });
      }
    } finally {
      setRunning(false);
    }
  }

  async function handleRunVisualDiff() {
    setDiffRunning(true);
    try {
      const diff = await runDesignDiff(createProbeDiffPair());
      onModeDetected?.(diff.mode);
      setDiffRes(diff.data);
    } finally {
      setDiffRunning(false);
    }
  }

  return (
    <div className="space-y-5 min-w-0">
      <div className="stage-surface flex flex-wrap items-end justify-between gap-3 pb-1">
        <div>
          <h1 className="font-editorial font-normal text-[clamp(2rem,3.6vw,3rem)] leading-[1.06] tracking-[-0.02em] text-[var(--stage-ink)] m-0">
            Visual Diff &amp; Isolated QA Critic
          </h1>
          <p className="m-0 mt-1 text-sm text-[var(--stage-ink-muted)] max-w-[64ch]">
            Deterministic 34-rule HTML audit, SSIM perceptual diff bounding boxes, and bounded convergence ledger.
          </p>
        </div>
        <BlueprintBadge tone={critic.status === 'pass' ? 'pass' : 'error'}>
          {critic.status.toUpperCase()} · {auditRes.scorecard?.composite_score ?? 96}/100
        </BlueprintBadge>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-12 gap-4 min-w-0">
        <div className="lg:col-span-6 min-w-0">
          <BlueprintPanel
            title="Design Audit & Isolated QA Critic"
            subtitle="Live /v2/design/audit + /v2/qa/run (34 anti-slop & WCAG/APCA rules)"
            coord="34 RULES"
          >
            <form onSubmit={handleRunQa} className="space-y-3">
              <BlueprintTextarea
                id="qa-audit-html-input"
                label="HTML Artifact Under Audit"
                rows={6}
                value={auditHtml}
                onChange={(e) => setAuditHtml(e.target.value)}
              />
              <div className="flex flex-wrap items-center justify-between gap-2">
                <span className="font-mono text-xs text-[var(--text-muted-mono)]">
                  errors={auditRes.summary?.error_count ?? 0} · warnings=
                  {auditRes.summary?.warning_count ?? 0} · anti_slop=
                  {auditRes.summary?.anti_slop_errors ?? 0}
                </span>
                <BlueprintButton type="submit" variant="primary" disabled={running}>
                  <Play className="w-3.5 h-3.5" aria-hidden="true" />
                  <span>{running ? 'Evaluating...' : 'Run Audit + Critic'}</span>
                </BlueprintButton>
              </div>
              {qaError ? (
                <div
                  role="alert"
                  data-testid="qa-offline-alert"
                  className="rounded-sm border border-[var(--status-err-ink)] bg-[var(--status-err-bg)] px-3 py-2 text-xs font-mono text-[var(--status-err-ink)]"
                >
                  {qaError}
                </div>
              ) : null}
            </form>

            <div className="mt-4 border-t border-[var(--border-hairline)] pt-3 space-y-2">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <span className="inline-flex items-center gap-1.5 text-xs font-semibold text-[var(--text-primary)]">
                  <ShieldCheck className="w-4 h-4 text-[var(--status-pass-ink)]" aria-hidden="true" />
                  <span>Isolated CriticVerdict</span>
                </span>
                <span className="font-mono text-[11px] text-[var(--text-muted-mono)]">
                  ZERO_PROMPT / ZERO_COT BOUNDARY
                </span>
              </div>
              <p className="m-0 text-xs text-[var(--text-secondary)]">{critic.summary}</p>
              {critic.fixes.length === 0 ? (
                <p className="m-0 font-mono text-xs text-[var(--status-pass-ink)] inline-flex items-center gap-1.5">
                  <CheckCircle2 className="w-3.5 h-3.5" aria-hidden="true" />
                  <span>0 blocking critic fixes required.</span>
                </p>
              ) : (
                <ul className="m-0 pl-4 text-xs font-mono text-[var(--status-err-ink)] space-y-1">
                  {critic.fixes.map((fix) => (
                    <li key={fix.id}>
                      [{fix.severity}] {fix.action}
                    </li>
                  ))}
                </ul>
              )}
            </div>
          </BlueprintPanel>
        </div>

        <div className="lg:col-span-6 min-w-0">
          <BlueprintPanel
            title="Category Scores (Recharts)"
            subtitle="Normalized 0-100 design scorecard across 6 orthogonal dimensions"
            coord="SCORECARD"
          >
            <div className="h-56 w-full min-w-0">
              {isJsdom ? (
                <BarChart width={320} height={220} data={categoryChartData}>
                  <CartesianGrid strokeDasharray="3 3" stroke={gridStroke} />
                  <XAxis dataKey="category" stroke={axisColor} fontSize={11} />
                  <YAxis domain={[0, 100]} stroke={axisColor} fontSize={11} />
                  <Tooltip
                      contentStyle={{
                        backgroundColor: 'var(--bg-elevated)',
                        border: '1px solid var(--border-hairline)',
                        borderRadius: '4px',
                        color: 'var(--text-primary)',
                        fontSize: '12px',
                        fontFamily: 'var(--font-mono)',
                      }}
                    />
                  <Bar dataKey="score" fill={chartAccent} radius={[2, 2, 0, 0]} />
                </BarChart>
              ) : (
                <ResponsiveContainer width="100%" height={220} minWidth={200}>
                  <BarChart data={categoryChartData}>
                    <CartesianGrid strokeDasharray="3 3" stroke={gridStroke} />
                    <XAxis dataKey="category" stroke={axisColor} fontSize={11} />
                    <YAxis domain={[0, 100]} stroke={axisColor} fontSize={11} />
                    <Tooltip
                      contentStyle={{
                        backgroundColor: 'var(--bg-elevated)',
                        border: '1px solid var(--border-hairline)',
                        borderRadius: '4px',
                        color: 'var(--text-primary)',
                        fontSize: '12px',
                        fontFamily: 'var(--font-mono)',
                      }}
                    />
                    <Bar dataKey="score" fill={chartAccent} radius={[2, 2, 0, 0]} />
                  </BarChart>
                </ResponsiveContainer>
              )}
            </div>
          </BlueprintPanel>
        </div>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-12 gap-4 min-w-0">
        <div className="lg:col-span-7 min-w-0">
          <BlueprintPanel
            title="SSIM & Pixel Mismatch Telemetry (ECharts)"
            subtitle="Per-run perceptual similarity (SSIM >= 0.95) and mismatch % (/v2/qa/ledger)"
          >
            <div ref={echartsRef} role="img" className="h-56 w-full min-w-0" aria-label="SSIM telemetry chart" />
          </BlueprintPanel>
        </div>

        <div className="lg:col-span-5 min-w-0">
          <BlueprintPanel
            title="DSU Bounding-Box Diff Map (D3)"
            subtitle={`SSIM ${(diffRes.ssim ?? 0.9942).toFixed(4)} · Mismatch ${(diffRes.mismatchPercent ?? 0.05).toFixed(2)}%`}
            actions={
              <BlueprintButton
                type="button"
                variant="secondary"
                disabled={diffRunning}
                onClick={handleRunVisualDiff}
                data-testid="run-visual-diff-button"
              >
                <Play className="w-3 h-3" aria-hidden="true" />
                <span>{diffRunning ? 'Diffing...' : 'Run Visual Diff'}</span>
              </BlueprintButton>
            }
          >
            <svg
              viewBox="0 0 420 262"
              className="w-full h-auto border border-[var(--border-hairline)] bg-[var(--bg-input)] rounded-[4px]"
              role="img"
              aria-label="D3 spatial bounding-box visual diff map"
            >
              <line x1="0" y1="65" x2="420" y2="65" stroke={gridStroke} strokeWidth="1" />
              <line x1="0" y1="131" x2="420" y2="131" stroke={gridStroke} strokeWidth="1" />
              <line x1="0" y1="196" x2="420" y2="196" stroke={gridStroke} strokeWidth="1" />
              <line x1="140" y1="0" x2="140" y2="262" stroke={gridStroke} strokeWidth="1" />
              <line x1="280" y1="0" x2="280" y2="262" stroke={gridStroke} strokeWidth="1" />
              {d3Boxes.map((b) => {
                const label = `#${b.idx + 1} (${b.raw.width}x${b.raw.height})`;
                const placeBelow = b.y < 18;
                const labelY = placeBelow ? Math.min(254, b.y + b.h + 13) : b.y - 5;
                const alignRight = b.x + 86 > 416;
                const labelX = alignRight ? Math.min(414, b.x + b.w) : Math.max(6, b.x);
                const pillW = Math.max(68, label.length * 5.6 + 8);
                const pillX = alignRight ? labelX - pillW : labelX - 3;
                return (
                  <g key={b.idx}>
                    <rect
                      x={b.x}
                      y={b.y}
                      width={b.w}
                      height={b.h}
                      fill={theme === 'dark' ? 'rgba(251, 146, 60, 0.22)' : 'rgba(194, 65, 12, 0.18)'}
                      stroke={chartEmber}
                      strokeWidth="1.5"
                    />
                    <rect
                      x={pillX}
                      y={labelY - 9}
                      width={pillW}
                      height={12}
                      rx="2"
                      fill={theme === 'dark' ? '#12161F' : '#FFFFFF'}
                      stroke={gridStroke}
                      strokeWidth="0.75"
                    />
                    <text
                      x={alignRight ? labelX - 4 : labelX + 1}
                      y={labelY}
                      textAnchor={alignRight ? 'end' : 'start'}
                      fill={theme === 'dark' ? '#F3F5F8' : '#141417'}
                      fontSize="9"
                      fontFamily="monospace"
                    >
                      {label}
                    </text>
                  </g>
                );
              })}
            </svg>
          </BlueprintPanel>
        </div>
      </div>

      <BlueprintPanel
        title="QA Coverage Ledger (/v2/qa/ledger)"
        subtitle="Bounded <= 3 iterations convergence records"
        actions={
          <span className="inline-flex items-center gap-1.5 font-mono text-xs text-[var(--text-muted-mono)]">
            <Activity className="w-3.5 h-3.5" aria-hidden="true" />
            <span>{ledgerEntries.length} runs</span>
          </span>
        }
      >
        <div tabIndex={0} role="region" aria-label="QA coverage ledger table" className="overflow-x-auto">
          <table className="w-full border-collapse text-xs">
            <thead>
              <tr className="border-b border-[var(--border-hairline)] text-left font-mono text-[var(--text-muted-mono)]">
                <th className="py-2 pr-3">Run ID</th>
                <th className="py-2 px-3">Archetype</th>
                <th className="py-2 px-3">Status</th>
                <th className="py-2 px-3">CLS</th>
                <th className="py-2 px-3">375px Overflow</th>
                <th className="py-2 px-3">UID Reduction</th>
                <th className="py-2 pl-3">SSIM</th>
              </tr>
            </thead>
            <tbody>
              {ledgerEntries.map((row) => (
                <tr key={row.runId} className="border-b border-[var(--border-hairline)] last:border-b-0">
                  <td className="py-2 pr-3 font-mono font-medium">{row.runId}</td>
                  <td className="py-2 px-3">{row.archetypeId}</td>
                  <td className="py-2 px-3 font-mono">
                    <span
                      className={
                        row.passed ? 'text-[var(--status-pass-ink)]' : 'text-[var(--status-err-ink)]'
                      }
                    >
                      {row.passed ? 'PASS' : 'FAIL'}
                    </span>
                  </td>
                  <td className="py-2 px-3 font-mono tabular-nums">{row.cls.toFixed(3)}</td>
                  <td className="py-2 px-3 font-mono tabular-nums">{row.overflowPx}px</td>
                  <td className="py-2 px-3 font-mono tabular-nums">
                    {row.uidReductionPct !== undefined ? `${row.uidReductionPct.toFixed(1)}%` : '—'}
                  </td>
                  <td className="py-2 pl-3 font-mono tabular-nums">
                    {row.ssim !== undefined ? row.ssim.toFixed(4) : '—'}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </BlueprintPanel>
    </div>
  );
}
