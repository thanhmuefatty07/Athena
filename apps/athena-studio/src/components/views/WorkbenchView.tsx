import React, { useMemo, useState } from 'react';
import {
  AssistantRuntimeProvider,
  useLocalRuntime,
  type ChatModelAdapter,
} from '@assistant-ui/react';
import { ArrowRight, Check, Copy, Globe, ShieldAlert, Terminal } from 'lucide-react';
import {
  A2UI_PRESET_VALID,
  A2UI_PRESET_XSS_ATTACK,
  DEMO_AG_UI_EVENTS,
  DEMO_HEALTH,
  DEMO_KB_COUNTS,
} from '../../lib/demo-data';
import { runAgUiStream, runExtract, runScrape } from '../../lib/gateway';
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
  const [targetUrl, setTargetUrl] = useState('https://example.org/docs/architecture');
  const [rawHtml, setRawHtml] = useState(
    '<main><h1>Athena Clean-Room Test</h1><p>Deterministic extraction via Lexbor SlabDom.</p></main>',
  );
  const [format, setFormat] = useState<'markdown' | 'toon' | 'aae-jsonl'>('markdown');
  const [onlyMainContent, setOnlyMainContent] = useState(true);
  const [sandbox, setSandbox] = useState(false);
  const [loading, setLoading] = useState(false);
  const [runSeq, setRunSeq] = useState(1);
  const [copiedOutput, setCopiedOutput] = useState(false);
  const [extractOutput, setExtractOutput] = useState<string>(
    '# Athena Clean-Room Extraction\n\nRun Scrape / Extract to inspect Markdown, TOON, or AAE-JSONL output.',
  );
  const [extractMeta, setExtractMeta] = useState<string>(
    'parser=lexbor-simd · rights=ALLOWED · blake3=8f4c19a2d3e07b61',
  );

  const [agUiEvents, setAgUiEvents] = useState<AgUiEventRecord[]>(DEMO_AG_UI_EVENTS);
  const [chatInput, setChatInput] = useState('Inspect architecture doc and emit AG-UI delta');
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

  const chatModelAdapter = useMemo<ChatModelAdapter>(
    () => ({
      async run({ messages }) {
        const latest = messages[messages.length - 1];
        const promptText =
          latest?.content
            ?.filter((c): c is { type: 'text'; text: string } => c.type === 'text')
            .map((c) => c.text)
            .join('\n') || chatInput;
        const collected: AgUiEventRecord[] = [];
        const mode = await runAgUiStream(
          { url: targetUrl, query: promptText },
          (evt) => collected.push(evt),
        );
        onModeDetected?.(mode);
        setAgUiEvents(collected);
        const textMsg = collected.find((e) => e.type === 'TEXT_MESSAGE_CONTENT');
        const reply =
          typeof textMsg?.payload?.delta === 'string'
            ? textMsg.payload.delta
            : `Completed AG-UI run (${collected.length} events, mode=${mode}).`;
        return {
          content: [{ type: 'text' as const, text: reply }],
        };
      },
    }),
    [chatInput, onModeDetected, targetUrl],
  );

  const runtime = useLocalRuntime(chatModelAdapter);

  const parsedA2ui = useMemo(() => {
    try {
      return JSON.parse(a2uiJsonText) as unknown;
    } catch {
      return [];
    }
  }, [a2uiJsonText]);

  const waterfallStages = useMemo<WaterfallStage[]>(() => {
    return [
      {
        id: 'ssrf-legal',
        label: '01 SSRF + Legal Gate',
        detail: commandMode === 'html' ? 'inline-html' : 'robots + allowlist',
        status: loading ? 'active' : 'verified',
        offsetPct: 0,
        spanPct: 24,
      },
      {
        id: 'lexbor-arena',
        label: '02 Lexbor 32B Arena',
        detail: health.parser_backend || 'lexbor-simd',
        status: loading ? 'active' : 'verified',
        offsetPct: 20,
        spanPct: 30,
      },
      {
        id: 'projection',
        label: `03 ${format.toUpperCase()} Projection`,
        detail: sandbox ? 'wasmtime-sandbox' : onlyMainContent ? 'main-content' : 'full-dom',
        status: loading ? 'active' : 'verified',
        offsetPct: 46,
        spanPct: 28,
      },
      {
        id: 'agui-a2ui',
        label: '04 AG-UI + A2UI Gate',
        detail: `${agUiEvents.length} SSE frames`,
        status: loading ? 'ready' : 'verified',
        offsetPct: 70,
        spanPct: 30,
      },
    ];
  }, [agUiEvents.length, commandMode, format, health.parser_backend, loading, onlyMainContent, sandbox]);

  async function handleCommandSubmit(e: React.FormEvent) {
    e.preventDefault();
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
        onModeDetected?.(mode);
        setAgUiEvents(collected);
        const deltaEvt = collected.find((ev) => ev.type === 'TEXT_MESSAGE_CONTENT');
        const summary =
          typeof deltaEvt?.payload?.delta === 'string'
            ? deltaEvt.payload.delta
            : `Streamed ${collected.length} AG-UI events (${mode}).`;
        setAssistantReplies((prev) => [...prev, { role: 'assistant', text: summary }]);
        return;
      }

      if (commandMode === 'url') {
        const res = await runScrape({
          url: targetUrl,
          formats: [format],
          onlyMainContent,
          sandbox,
        });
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
        setExtractMeta(
          `mode=${res.mode} · parser=${m?.parserBackend || 'lexbor-simd'} · rights=${m?.rightsState || 'ALLOWED'} · blake3=${(m?.contentBlake3 || '').slice(0, 16)}`,
        );
      } else {
        const res = await runExtract({
          html: rawHtml,
          formats: [format],
          onlyMainContent,
          sandbox,
        });
        onModeDetected?.(res.mode);
        const d = res.data.data;
        const body =
          (format === 'toon' ? d?.sandboxToon || d?.toon : d?.markdown || d?.aaeJsonl) ||
          JSON.stringify(res.data, null, 2);
        setExtractOutput(body);
        setExtractMeta(
          `mode=${res.mode} · parser=${d?.metadata?.parserBackend || 'lexbor-simd'} · status=${d?.metadata?.statusCode ?? 200}`,
        );
      }
    } finally {
      setLoading(false);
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
    window.setTimeout(() => setCopiedOutput(false), 1600);
  }

  const uptimeSeconds =
    gatewayMode === 'live' && typeof health.uptime_ms === 'number'
      ? Math.floor(health.uptime_ms / 1000)
      : null;

  return (
    <AssistantRuntimeProvider runtime={runtime}>
      <div className="space-y-5 min-w-0">
        <ArchitecturalGridStage
          theme={theme}
          gatewayMode={gatewayMode}
          parserBackend={health.parser_backend || 'lexbor-simd'}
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
              <div className="px-4 py-3.5 border-b border-[var(--border-hairline)]">
                {commandMode === 'url' && (
                  <BeamCommandInput
                    id="workbench-target-url"
                    label="Target URL (SSRF-Checked)"
                    type="url"
                    value={targetUrl}
                    onChange={setTargetUrl}
                    placeholder="https://example.org/docs/architecture"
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

              <div className="px-3.5 py-2.5 bg-[var(--bg-subtle)] flex flex-wrap lg:flex-nowrap items-center justify-between gap-2">
                <div
                  role="group"
                  aria-label="Workbench execution mode"
                  className="inline-flex flex-wrap items-center gap-0.5 rounded-[4px] border border-[var(--border-hairline)] bg-[var(--bg-elevated)] p-0.5"
                >
                  {(
                    [
                      { id: 'url', label: 'Scrape URL', Icon: DotIconSearch },
                      { id: 'html', label: 'Extract HTML', Icon: DotIconExtract },
                      { id: 'stream', label: 'AG-UI Stream', Icon: DotIconStream },
                    ] as const
                  ).map(({ id, label, Icon }) => {
                    const active = commandMode === id;
                    return (
                      <button
                        key={id}
                        type="button"
                        aria-pressed={active}
                        onClick={() => setCommandMode(id)}
                        className={cn(
                          'studio-transition min-h-11 sm:min-h-8 px-2.5 rounded-[3px] inline-flex items-center gap-1.5 text-xs font-medium cursor-pointer border-0 whitespace-nowrap',
                          active
                            ? 'bg-[var(--accent-primary)] text-[var(--accent-ink)] font-semibold'
                            : 'bg-transparent text-[var(--text-secondary)] hover:text-[var(--text-primary)]',
                        )}
                      >
                        <Icon className="w-3.5 h-3.5 shrink-0" />
                        <span>{label}</span>
                      </button>
                    );
                  })}
                </div>

                <div className="flex flex-wrap items-center gap-2 min-w-0 w-full lg:w-auto lg:shrink-0">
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
                                'studio-transition min-h-11 sm:min-h-8 px-2 rounded-[3px] font-mono text-[11px] uppercase cursor-pointer border-0',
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

                      <label className="inline-flex items-center gap-1.5 min-h-11 sm:min-h-8 text-xs text-[var(--text-secondary)] cursor-pointer select-none">
                        <input
                          type="checkbox"
                          checked={onlyMainContent}
                          onChange={(e) => setOnlyMainContent(e.target.checked)}
                          className="h-4 w-4 accent-[var(--accent-primary)]"
                        />
                        <span>Main</span>
                      </label>

                      <label className="inline-flex items-center gap-1.5 min-h-11 sm:min-h-8 text-xs text-[var(--text-secondary)] cursor-pointer select-none">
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
                {health.parser_backend || 'lexbor-simd'}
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
                  value={DEMO_KB_COUNTS.total_records}
                  suffix=" records"
                  className="text-[var(--stage-ink)]"
                />
              </dd>
            </div>

            <div className="border-l-2 border-[var(--stage-accent)] pl-3 min-w-0">
              <dt className="font-mono text-[11px] uppercase tracking-[0.04em] text-[var(--stage-mono)]">
                Skills Manifest
              </dt>
              <dd className="m-0 mt-0.5 font-mono text-sm font-semibold text-[var(--stage-ink)]">
                0 hooks · SHA-256
              </dd>
            </div>
          </dl>
        </ArchitecturalGridStage>

        <div className="grid grid-cols-1 lg:grid-cols-12 gap-4 min-w-0">
          <div className="lg:col-span-7 flex flex-col gap-4 min-w-0">
            <BlueprintPanel
              title="Projected Output"
              subtitle={extractMeta}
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
              <PipelineWaterfall
                stages={waterfallStages}
                activeRunId={`run-${runSeq}`}
              />
            </BlueprintPanel>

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
                        <span className="text-[var(--text-muted-mono)] shrink-0">
                          {ev.timestamp}
                        </span>
                      </li>
                    ))}
                  </ol>
                </div>
              </div>
            </BlueprintPanel>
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
    </AssistantRuntimeProvider>
  );
}
