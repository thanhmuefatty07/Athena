import React, { Suspense, useEffect, useMemo, useRef, useState } from 'react';
import { ArrowRight, Check, Copy, Globe, ShieldAlert, Terminal } from 'lucide-react';
import {
  A2UI_PRESET_VALID,
  A2UI_PRESET_XSS_ATTACK,
  DEMO_AG_UI_EVENTS,
  DEMO_HEALTH,
} from '../../lib/demo-data';
import {
  fetchDesignTokens,
  fetchSkillsReport,
  runAgUiStream,
  runExtract,
  runScrape,
} from '../../lib/gateway';
import type { StudioTheme } from '../../lib/theme';
import type { AgUiEventRecord, GatewayMode, HealthResponse } from '../../lib/types';
import { A2uiRenderer } from '../A2uiRenderer';
import { ArchitecturalGridStage } from '../art/ArchitecturalGridStage';
import { DotIconExtract, DotIconSearch, DotIconStream } from '../art/DotMatrixIcons';
import { AgentSetupBar } from '../craft/AgentSetupBar';
import { BeamCommandInput } from '../craft/BeamCommandInput';
import { KineticEditorialHeading } from '../craft/KineticEditorialHeading';
import { PipelineWaterfall, type WaterfallStage } from '../craft/PipelineWaterfall';
import { TelemetryOdometer } from '../craft/TelemetryOdometer';
import {
  BlueprintButton,
  BlueprintPanel,
  BlueprintTextarea,
  cn,
} from '../ui/primitives';

const LazyAgUiRuntimeShell = React.lazy(() => import('./AgUiRuntimeShell'));

type CommandMode = 'url' | 'html' | 'stream';

export interface WorkbenchViewProps {
  theme?: StudioTheme;
  gatewayMode?: GatewayMode;
  health?: HealthResponse;
  onModeDetected?: (mode: GatewayMode) => void;
}

export function WorkbenchView({
  theme = 'light',
  gatewayMode = 'demo',
  health = DEMO_HEALTH,
  onModeDetected,
}: WorkbenchViewProps) {
  const [commandMode, setCommandMode] = useState<CommandMode>('url');
  const [targetUrl, setTargetUrl] = useState('https://example.org/');
  const [rawHtml, setRawHtml] = useState(
    '<main><h1>Athena Clean-Room Test</h1><p>Deterministic extraction via Lexbor SlabDom.</p></main>',
  );
  const [format, setFormat] = useState<'markdown' | 'toon' | 'aae-jsonl'>('markdown');
  const [onlyMainContent, setOnlyMainContent] = useState(true);
  const [sandbox, setSandbox] = useState(false);
  const [loading, setLoading] = useState(false);
  const [hasCompletedRun, setHasCompletedRun] = useState(false);
  const [runSeq, setRunSeq] = useState(1);
  const [copiedOutput, setCopiedOutput] = useState(false);
  const [extractOutput, setExtractOutput] = useState<string>(
    '# Athena Clean-Room Extraction\n\nRun Scrape / Extract to inspect Markdown, TOON, or AAE-JSONL output.',
  );
  const [extractMeta, setExtractMeta] = useState<string | null>(null);
  const [liveKbRecords, setLiveKbRecords] = useState<number | null>(null);
  const [liveSkillsSummary, setLiveSkillsSummary] = useState<string | null>(null);

  const [agUiEvents, setAgUiEvents] = useState<AgUiEventRecord[]>(DEMO_AG_UI_EVENTS);
  const [chatInput, setChatInput] = useState('Inspect example.org and emit AG-UI delta');
  const [assistantReplies, setAssistantReplies] = useState<Array<{ role: string; text: string }>>([
    {
      role: 'assistant',
      text: 'Ready. Submit a prompt or URL to stream live AG-UI SSE events from /v2/ag-ui/stream.',
    },
  ]);

  const [a2uiJsonText, setA2uiJsonText] = useState(() =>
    JSON.stringify(A2UI_PRESET_VALID, null, 2),
  );
  const [lastA2uiAction, setLastA2uiAction] = useState<string>('');

  const reqSeqRef = useRef(0);
  const copyTimerRef = useRef<number | null>(null);

  useEffect(() => {
    return () => {
      if (copyTimerRef.current !== null) {
        window.clearTimeout(copyTimerRef.current);
      }
    };
  }, []);

  useEffect(() => {
    if (gatewayMode !== 'live') {
      setLiveKbRecords(null);
      setLiveSkillsSummary(null);
      return;
    }
    let active = true;
    void Promise.all([fetchDesignTokens(), fetchSkillsReport()]).then(([kbRes, skillsRes]) => {
      if (!active) return;
      if (kbRes.mode === 'live' && typeof kbRes.data.counts?.total_records === 'number') {
        setLiveKbRecords(kbRes.data.counts.total_records);
      }
      if (skillsRes.mode === 'live') {
        const count = skillsRes.data.skills_count ?? 0;
        const hooksText = skillsRes.data.hook_free ? '0 hooks' : 'hooks flagged';
        setLiveSkillsSummary(`${count} skills · ${hooksText}`);
      }
    });
    return () => {
      active = false;
    };
  }, [gatewayMode]);

  const parsedA2ui = useMemo(() => {
    try {
      return JSON.parse(a2uiJsonText) as unknown;
    } catch {
      return [];
    }
  }, [a2uiJsonText]);

  const waterfallStages = useMemo<WaterfallStage[]>(() => {
    const idleOrDone: WaterfallStage['status'] = loading
      ? 'active'
      : hasCompletedRun
        ? 'verified'
        : 'ready';
    return [
      {
        id: 'ssrf-legal',
        label: '01 SSRF + Legal Gate',
        detail: commandMode === 'html' ? 'inline-html' : 'robots + allowlist',
        status: idleOrDone,
        offsetPct: 0,
        spanPct: 24,
      },
      {
        id: 'lexbor-arena',
        label: '02 Lexbor 32B Arena',
        detail: gatewayMode === 'live' ? health.parser_backend || 'html5ever' : 'offline-demo',
        status: idleOrDone,
        offsetPct: 20,
        spanPct: 30,
      },
      {
        id: 'projection',
        label: `03 ${format.toUpperCase()} Projection`,
        detail: sandbox ? 'wasmtime-sandbox' : onlyMainContent ? 'main-content' : 'full-dom',
        status: idleOrDone,
        offsetPct: 46,
        spanPct: 28,
      },
      {
        id: 'agui-a2ui',
        label: '04 AG-UI + A2UI Gate',
        detail: `${agUiEvents.length} SSE frames`,
        status: loading ? 'ready' : hasCompletedRun ? 'verified' : 'ready',
        offsetPct: 70,
        spanPct: 30,
      },
    ];
  }, [
    agUiEvents.length,
    commandMode,
    format,
    gatewayMode,
    hasCompletedRun,
    health.parser_backend,
    loading,
    onlyMainContent,
    sandbox,
  ]);

  async function handleCommandSubmit(e: React.FormEvent) {
    e.preventDefault();
    const seq = ++reqSeqRef.current;
    setLoading(true);
    setRunSeq((n) => n + 1);
    try {
      if (commandMode === 'stream') {
        if (!chatInput.trim()) return;
        const prompt = chatInput.trim();
        setAssistantReplies((prev) => [...prev, { role: 'user', text: prompt }]);
        const collected: AgUiEventRecord[] = [];
        const mode = await runAgUiStream(
          { url: targetUrl, query: prompt, prompt },
          (evt) => collected.push(evt),
        );
        if (seq !== reqSeqRef.current) return;
        onModeDetected?.(mode);
        setAgUiEvents(collected);
        const deltaEvt = collected.find((ev) => ev.type === 'TEXT_MESSAGE_CONTENT');
        const errEvt = collected.find((ev) => ev.type === 'RUN_ERROR');
        const summary =
          typeof deltaEvt?.payload?.delta === 'string'
            ? deltaEvt.payload.delta
            : typeof errEvt?.payload?.message === 'string'
              ? `Gateway policy response: ${errEvt.payload.message}`
              : `Streamed ${collected.length} AG-UI events (${mode}).`;
        setAssistantReplies((prev) => [...prev, { role: 'assistant', text: summary }]);
        setHasCompletedRun(true);
        return;
      }

      if (commandMode === 'url') {
        const res = await runScrape({
          url: targetUrl,
          formats: [format],
          onlyMainContent,
          sandbox,
        });
        if (seq !== reqSeqRef.current) return;
        onModeDetected?.(res.mode);
        const d = res.data.data;
        const body =
          (format === 'toon'
            ? d?.sandboxToon || d?.toon
            : format === 'aae-jsonl'
              ? d?.aaeJsonl
              : d?.markdown) || JSON.stringify(res.data, null, 2);
        setExtractOutput(body);
        const m = d?.metadata;
        const hashSeg = m?.contentBlake3 ? ` · blake3=${m.contentBlake3.slice(0, 16)}` : '';
        setExtractMeta(
          `mode=${res.mode} · parser=${m?.parserBackend || health.parser_backend || 'html5ever'} · rights=${m?.rightsState || 'ALLOWED'}${hashSeg}`,
        );
        setHasCompletedRun(true);
      } else {
        const res = await runExtract({
          html: rawHtml,
          formats: [format],
          onlyMainContent,
          sandbox,
        });
        if (seq !== reqSeqRef.current) return;
        onModeDetected?.(res.mode);
        const d = res.data.data;
        const body =
          (format === 'toon'
            ? d?.sandboxToon || d?.toon
            : format === 'aae-jsonl'
              ? d?.aaeJsonl
              : d?.markdown) || JSON.stringify(res.data, null, 2);
        setExtractOutput(body);
        setExtractMeta(
          `mode=${res.mode} · parser=${d?.metadata?.parserBackend || health.parser_backend || 'html5ever'} · status=${d?.metadata?.statusCode ?? 200}`,
        );
        setHasCompletedRun(true);
      }
    } finally {
      if (seq === reqSeqRef.current) {
        setLoading(false);
      }
    }
  }

  async function handleCopyOutput() {
    try {
      if (navigator.clipboard && typeof navigator.clipboard.writeText === 'function') {
        await navigator.clipboard.writeText(extractOutput);
      }
    } catch {
      // Ignore clipboard denials in headless browsers
    }
    setCopiedOutput(true);
    if (copyTimerRef.current !== null) {
      window.clearTimeout(copyTimerRef.current);
    }
    copyTimerRef.current = window.setTimeout(() => {
      setCopiedOutput(false);
      copyTimerRef.current = null;
    }, 1600);
  }

  const uptimeSeconds =
    gatewayMode === 'live' && typeof health.uptime_ms === 'number'
      ? Math.floor(health.uptime_ms / 1000)
      : null;

  const displayedExtractMeta =
    extractMeta ??
    (gatewayMode === 'live'
      ? `ready · parser=${health.parser_backend || 'html5ever'} · tls=${health.tls_backend || 'aws-lc-rs'}`
      : 'offline demo · awaiting extraction run');

  const streamSection = (
    <BlueprintPanel
      title="AG-UI SSE Stream & Thread"
      subtitle="Live /v2/ag-ui/stream event timeline parsed via @ag-ui/client"
      coord="03 / STREAM"
    >
      <div className="grid grid-cols-1 md:grid-cols-2 gap-3.5">
        <div className="space-y-2 min-w-0">
          <h3 className="text-xs font-mono font-semibold uppercase tracking-[0.04em] text-[var(--text-muted-mono)] m-0">
            Assistant Thread
          </h3>
          <div
            tabIndex={0}
            role="region"
            aria-label="Assistant thread messages"
            className="max-h-52 overflow-y-auto space-y-2 pr-1"
          >
            {assistantReplies.map((msg, i) => (
              <div
                key={`msg-${i}`}
                className="rounded-[4px] border border-[var(--border-hairline)] bg-[var(--bg-input)] p-2.5 text-xs"
              >
                <span className="font-mono font-semibold uppercase text-[var(--accent-text)]">
                  {msg.role}
                </span>
                <p className="m-0 mt-1 text-[var(--text-primary)] break-words leading-relaxed">
                  {msg.text}
                </p>
              </div>
            ))}
          </div>
        </div>

        <div className="space-y-2 min-w-0">
          <h3 className="text-xs font-mono font-semibold uppercase tracking-[0.04em] text-[var(--text-muted-mono)] m-0 inline-flex items-center gap-1.5">
            <Terminal className="w-3.5 h-3.5" aria-hidden="true" />
            <span>SSE Frames ({agUiEvents.length})</span>
          </h3>
          <ol
            tabIndex={0}
            aria-label="AG-UI SSE frames"
            className="m-0 list-none p-0 max-h-52 overflow-y-auto space-y-1.5 font-mono text-xs"
          >
            {agUiEvents.map((ev) => (
              <li
                key={ev.id}
                className="rounded-[4px] border border-[var(--border-hairline)] bg-[var(--bg-input)] px-2.5 py-1.5 flex items-start justify-between gap-2"
              >
                <span className="font-semibold text-[var(--text-primary)]">{ev.type}</span>
                <span className="text-[var(--text-muted-mono)] shrink-0">{ev.timestamp}</span>
              </li>
            ))}
          </ol>
        </div>
      </div>
    </BlueprintPanel>
  );

  return (
    <div className="space-y-5 min-w-0">
      <ArchitecturalGridStage
        theme={theme}
        gatewayMode={gatewayMode}
        parserBackend={health.parser_backend}
      >
        <div className="max-w-4xl mx-auto text-center space-y-5">
          <KineticEditorialHeading
            lineOne="Clean-room web intelligence"
            lineTwoPrefix="engineered for"
            accentWord="agents"
          />

          <p className="m-0 mx-auto max-w-[54ch] text-sm sm:text-[15px] leading-relaxed text-[var(--stage-ink-muted)]">
            Extract structured Markdown, TOON, and AAE-JSONL through Lexbor SlabDom with
            strict A2UI validation and isolated visual QA.
          </p>

          <form
            onSubmit={handleCommandSubmit}
            className="elevated-sheet text-left rounded-[6px] border border-[var(--border-hairline)] bg-[var(--bg-elevated)] overflow-hidden"
            style={{ boxShadow: 'var(--panel-shadow)' }}
          >
            <div className="command-input-ring px-4 py-3 border-b border-[var(--border-hairline)]">
              {commandMode === 'url' && (
                <BeamCommandInput
                  id="workbench-target-url"
                  label="Target URL (SSRF-Checked)"
                  type="url"
                  value={targetUrl}
                  onChange={setTargetUrl}
                  placeholder="https://example.org/"
                  leadingIcon={<Globe className="w-4 h-4" />}
                  required
                />
              )}

              {commandMode === 'stream' && (
                <BeamCommandInput
                  id="agui-prompt-input"
                  label="Agent Run Prompt"
                  type="text"
                  value={chatInput}
                  onChange={setChatInput}
                  placeholder="Ask Athena to inspect a URL and emit AG-UI SSE deltas..."
                  leadingIcon={<Terminal className="w-4 h-4" />}
                  required
                />
              )}

              {commandMode === 'html' && (
                <BlueprintTextarea
                  id="workbench-raw-html"
                  label="Raw HTML Fragment (/v2/extract)"
                  rows={3}
                  value={rawHtml}
                  onChange={(e) => setRawHtml(e.target.value)}
                />
              )}
            </div>

            <div className="px-3 py-2.5 bg-[var(--bg-subtle)] flex flex-wrap lg:flex-nowrap items-center justify-between gap-2">
              <div
                role="group"
                aria-label="Workbench execution mode"
                className="grid grid-cols-3 sm:inline-flex items-center gap-0.5 w-full sm:w-auto rounded-[4px] border border-[var(--border-hairline)] bg-[var(--bg-elevated)] p-0.5"
              >
                {(
                  [
                    { id: 'url', label: 'Scrape URL', short: 'Scrape', Icon: DotIconSearch },
                    { id: 'html', label: 'Extract HTML', short: 'HTML', Icon: DotIconExtract },
                    { id: 'stream', label: 'AG-UI Stream', short: 'Stream', Icon: DotIconStream },
                  ] as const
                ).map(({ id, label, short, Icon }) => {
                  const active = commandMode === id;
                  return (
                    <button
                      key={id}
                      type="button"
                      aria-pressed={active}
                      onClick={() => setCommandMode(id)}
                      className={cn(
                        'studio-transition min-h-11 min-w-11 sm:min-h-8 sm:min-w-0 px-2 sm:px-2.5 rounded-[3px] inline-flex items-center justify-center gap-1.5 text-xs font-medium cursor-pointer border-0 whitespace-nowrap',
                        active
                          ? 'bg-[var(--accent-primary)] text-[var(--accent-ink)] font-semibold'
                          : 'bg-transparent text-[var(--text-secondary)] hover:text-[var(--text-primary)]',
                      )}
                    >
                      <Icon className="w-3.5 h-3.5 shrink-0" />
                      <span className="hidden sm:inline">{label}</span>
                      <span className="sm:hidden">{short}</span>
                    </button>
                  );
                })}
              </div>

              <div className="flex flex-wrap items-center gap-1.5 sm:gap-2 min-w-0 w-full lg:w-auto lg:shrink-0">
                {commandMode !== 'stream' && (
                  <>
                    <div
                      role="group"
                      aria-label="Output projection format"
                      className="inline-flex items-center gap-0.5 rounded-[4px] border border-[var(--border-hairline)] bg-[var(--bg-elevated)] p-0.5"
                    >
                      {(['markdown', 'toon', 'aae-jsonl'] as const).map((fmt) => {
                        const selected = format === fmt;
                        return (
                          <button
                            key={fmt}
                            type="button"
                            aria-pressed={selected}
                            onClick={() => setFormat(fmt)}
                            className={cn(
                              'studio-transition min-h-11 min-w-11 sm:min-h-8 sm:min-w-0 px-1.5 sm:px-2 rounded-[3px] font-mono text-[11px] uppercase cursor-pointer border-0',
                              selected
                                ? 'bg-[var(--bg-subtle)] text-[var(--text-primary)] font-semibold'
                                : 'bg-transparent text-[var(--text-muted-mono)] hover:text-[var(--text-primary)]',
                            )}
                          >
                            {fmt === 'aae-jsonl' ? 'AAE/1' : fmt === 'markdown' ? 'MD' : 'TOON'}
                          </button>
                        );
                      })}
                    </div>

                    <label className="inline-flex items-center justify-center gap-1 min-h-11 min-w-11 sm:min-h-8 sm:min-w-0 px-1 sm:px-0 text-xs text-[var(--text-secondary)] cursor-pointer select-none">
                      <input
                        type="checkbox"
                        checked={onlyMainContent}
                        onChange={(e) => setOnlyMainContent(e.target.checked)}
                        className="h-4 w-4 accent-[var(--accent-primary)]"
                      />
                      <span>Main</span>
                    </label>

                    <label className="inline-flex items-center justify-center gap-1 min-h-11 min-w-11 sm:min-h-8 sm:min-w-0 px-1 sm:px-0 text-xs text-[var(--text-secondary)] cursor-pointer select-none">
                      <input
                        type="checkbox"
                        checked={sandbox}
                        onChange={(e) => setSandbox(e.target.checked)}
                        className="h-4 w-4 accent-[var(--accent-primary)]"
                      />
                      <span>Wasm</span>
                    </label>
                  </>
                )}

                <BlueprintButton
                  type="submit"
                  variant={theme === 'light' ? 'ember' : 'primary'}
                  size="sm"
                  disabled={loading}
                  className="w-full sm:w-auto"
                >
                  <span>
                    {loading
                      ? 'Running...'
                      : commandMode === 'stream'
                        ? 'Stream Run'
                        : 'Run Extraction'}
                  </span>
                  <ArrowRight className="w-3.5 h-3.5" aria-hidden="true" />
                </BlueprintButton>
              </div>
            </div>
          </form>

          <div className="pt-1 flex justify-center">
            <AgentSetupBar />
          </div>
        </div>

        <dl className="m-0 mt-7 mb-2 pt-6 border-t border-[var(--stage-border)] grid grid-cols-2 lg:grid-cols-4 gap-5">
          <div className="border-l-2 border-[var(--stage-cobalt)] pl-3 min-w-0">
            <dt className="font-mono text-[11px] uppercase tracking-[0.04em] text-[var(--stage-mono)]">
              Parser Engine
            </dt>
            <dd className="m-0 mt-0.5 font-mono text-sm font-semibold text-[var(--stage-ink)] truncate">
              {gatewayMode === 'live' ? health.parser_backend || 'html5ever' : '— (offline)'}
            </dd>
          </div>

          <div className="border-l-2 border-[var(--stage-accent)] pl-3 min-w-0">
            <dt className="font-mono text-[11px] uppercase tracking-[0.04em] text-[var(--stage-mono)]">
              Gateway Uptime
            </dt>
            <dd className="m-0 mt-0.5 text-sm font-semibold text-[var(--stage-ink)]">
              <TelemetryOdometer
                value={uptimeSeconds}
                suffix="s"
                offlineLabel="— (offline)"
                className="text-[var(--stage-ink)]"
              />
            </dd>
          </div>

          <div className="border-l-2 border-[var(--stage-cobalt)] pl-3 min-w-0">
            <dt className="font-mono text-[11px] uppercase tracking-[0.04em] text-[var(--stage-mono)]">
              Design KB Index
            </dt>
            <dd className="m-0 mt-0.5 text-sm font-semibold text-[var(--stage-ink)]">
              <TelemetryOdometer
                value={liveKbRecords}
                suffix=" records"
                offlineLabel="— (offline)"
                className="text-[var(--stage-ink)]"
              />
            </dd>
          </div>

          <div className="border-l-2 border-[var(--stage-accent)] pl-3 min-w-0">
            <dt className="font-mono text-[11px] uppercase tracking-[0.04em] text-[var(--stage-mono)]">
              Skills Manifest
            </dt>
            <dd className="m-0 mt-0.5 font-mono text-sm font-semibold text-[var(--stage-ink)] truncate">
              {liveSkillsSummary ?? '— (offline)'}
            </dd>
          </div>
        </dl>
      </ArchitecturalGridStage>

      <div className="grid grid-cols-1 lg:grid-cols-12 gap-4 min-w-0">
        <div className="lg:col-span-7 flex flex-col gap-4 min-w-0">
          <BlueprintPanel
            title="Projected Output"
            subtitle={displayedExtractMeta}
            coord="01 / EXTRACT"
            actions={
              <BlueprintButton
                size="sm"
                onClick={() => void handleCopyOutput()}
                aria-label="Copy projected extraction output"
              >
                {copiedOutput ? (
                  <>
                    <Check className="w-3.5 h-3.5" aria-hidden="true" />
                    <span>Copied</span>
                  </>
                ) : (
                  <>
                    <Copy className="w-3.5 h-3.5" aria-hidden="true" />
                    <span>Copy</span>
                  </>
                )}
              </BlueprintButton>
            }
          >
            <pre
              tabIndex={0}
              aria-label="Projected extraction output"
              className="m-0 max-h-60 overflow-auto rounded-[4px] border border-[var(--border-hairline)] bg-[var(--bg-input)] p-3.5 font-mono text-xs text-[var(--text-primary)] whitespace-pre-wrap break-words leading-relaxed"
            >
              {extractOutput}
            </pre>
          </BlueprintPanel>

          <BlueprintPanel
            title="Deterministic Pipeline Waterfall"
            subtitle="CSS-variable staggered stage progression across Athena clean-room boundaries"
            coord="02 / STAGES"
          >
            <PipelineWaterfall stages={waterfallStages} activeRunId={`run-${runSeq}`} />
          </BlueprintPanel>

          {commandMode === 'stream' ? (
            <Suspense fallback={streamSection}>
              <LazyAgUiRuntimeShell
                targetUrl={targetUrl}
                chatInput={chatInput}
                onModeDetected={onModeDetected}
                onEvents={setAgUiEvents}
              >
                {streamSection}
              </LazyAgUiRuntimeShell>
            </Suspense>
          ) : (
            streamSection
          )}
        </div>

        <div className="lg:col-span-5 flex flex-col gap-4 min-w-0">
          <BlueprintPanel
            title="Safe Google A2UI v0.8 Surface"
            subtitle="Strict 12-widget allowlist; rejects RawHtml, Script, Iframe & XSS"
            coord="04 / A2UI"
            actions={
              <div className="flex items-center gap-1.5">
                <BlueprintButton
                  size="sm"
                  onClick={() => setA2uiJsonText(JSON.stringify(A2UI_PRESET_VALID, null, 2))}
                >
                  Valid Preset
                </BlueprintButton>
                <BlueprintButton
                  size="sm"
                  onClick={() =>
                    setA2uiJsonText(JSON.stringify(A2UI_PRESET_XSS_ATTACK, null, 2))
                  }
                >
                  <ShieldAlert className="w-3.5 h-3.5" aria-hidden="true" />
                  <span>XSS Test</span>
                </BlueprintButton>
              </div>
            }
          >
            <div className="space-y-4">
              <A2uiRenderer
                messages={parsedA2ui}
                onAction={(act) => setLastA2uiAction(`Dispatched A2UI action: ${act}`)}
              />

              {lastA2uiAction && (
                <p className="text-xs font-mono text-[var(--accent-text)] m-0">
                  {lastA2uiAction}
                </p>
              )}

              <div className="border-t border-[var(--border-hairline)] pt-3">
                <BlueprintTextarea
                  id="a2ui-json-editor"
                  label="A2UI Surface JSON Payload"
                  rows={10}
                  value={a2uiJsonText}
                  onChange={(e) => setA2uiJsonText(e.target.value)}
                />
              </div>
            </div>
          </BlueprintPanel>
        </div>
      </div>
    </div>
  );
}
