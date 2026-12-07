import React, { useMemo, useState } from 'react';
import {
  AssistantRuntimeProvider,
  useLocalRuntime,
  type ChatModelAdapter,
} from '@assistant-ui/react';
import { Play, Send, ShieldAlert, Terminal } from 'lucide-react';
import {
  A2UI_PRESET_VALID,
  A2UI_PRESET_XSS_ATTACK,
  DEMO_AG_UI_EVENTS,
} from '../../lib/demo-data';
import { runAgUiStream, runExtract, runScrape } from '../../lib/gateway';
import type { AgUiEventRecord, GatewayMode } from '../../lib/types';
import { A2uiRenderer } from '../A2uiRenderer';
import {
  BlueprintBadge,
  BlueprintButton,
  BlueprintInput,
  BlueprintPanel,
  BlueprintSelect,
  BlueprintTextarea,
} from '../ui/primitives';

export interface WorkbenchViewProps {
  onModeDetected?: (mode: GatewayMode) => void;
}

export function WorkbenchView({ onModeDetected }: WorkbenchViewProps) {
  const [sourceKind, setSourceKind] = useState<'url' | 'html'>('url');
  const [targetUrl, setTargetUrl] = useState('https://example.org/docs/architecture');
  const [rawHtml, setRawHtml] = useState(
    '<main><h1>Athena Clean-Room Test</h1><p>Deterministic extraction via Lexbor SlabDom.</p></main>',
  );
  const [format, setFormat] = useState<'markdown' | 'toon' | 'aae-jsonl'>('markdown');
  const [onlyMainContent, setOnlyMainContent] = useState(true);
  const [sandbox, setSandbox] = useState(false);
  const [loading, setLoading] = useState(false);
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

  async function handleRunExtraction(e: React.FormEvent) {
    e.preventDefault();
    setLoading(true);
    try {
      if (sourceKind === 'url') {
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

  async function handleTriggerAgUi(e: React.FormEvent) {
    e.preventDefault();
    if (!chatInput.trim()) return;
    const prompt = chatInput.trim();
    setAssistantReplies((prev) => [...prev, { role: 'user', text: prompt }]);
    const collected: AgUiEventRecord[] = [];
    const mode = await runAgUiStream(
      sourceKind === 'url'
        ? { url: targetUrl, query: prompt, prompt }
        : { html: rawHtml, query: prompt, prompt },
      (evt) => {
        collected.push(evt);
      },
    );
    onModeDetected?.(mode);
    setAgUiEvents(collected);
    const deltaEvt = collected.find((ev) => ev.type === 'TEXT_MESSAGE_CONTENT');
    const summary =
      typeof deltaEvt?.payload?.delta === 'string'
        ? deltaEvt.payload.delta
        : `Streamed ${collected.length} AG-UI events (${mode}).`;
    setAssistantReplies((prev) => [...prev, { role: 'assistant', text: summary }]);
  }

  return (
    <AssistantRuntimeProvider runtime={runtime}>
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-4 min-w-0">
        <div className="lg:col-span-7 flex flex-col gap-4 min-w-0">
          <BlueprintPanel
            title="Extraction & Projection Workbench"
            subtitle="Live /v2/scrape & /v2/extract pipeline via Lexbor SlabDom"
            actions={<BlueprintBadge tone="neutral">{format.toUpperCase()}</BlueprintBadge>}
          >
            <form onSubmit={handleRunExtraction} className="space-y-3">
              <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
                <BlueprintSelect
                  id="workbench-source-kind"
                  label="Input Mode"
                  value={sourceKind}
                  onChange={(e) => setSourceKind(e.target.value as 'url' | 'html')}
                  options={[
                    { value: 'url', label: 'URL (/v2/scrape)' },
                    { value: 'html', label: 'HTML (/v2/extract)' },
                  ]}
                />
                <BlueprintSelect
                  id="workbench-format"
                  label="Projection Format"
                  value={format}
                  onChange={(e) =>
                    setFormat(e.target.value as 'markdown' | 'toon' | 'aae-jsonl')
                  }
                  options={[
                    { value: 'markdown', label: 'Markdown' },
                    { value: 'toon', label: 'TOON' },
                    { value: 'aae-jsonl', label: 'AAE-JSONL' },
                  ]}
                />
                <div className="flex flex-col justify-end gap-2">
                  <label className="inline-flex items-center gap-2 text-xs text-[var(--text-primary)] cursor-pointer">
                    <input
                      type="checkbox"
                      checked={onlyMainContent}
                      onChange={(e) => setOnlyMainContent(e.target.checked)}
                      className="h-4 w-4 accent-[var(--accent-primary)]"
                    />
                    <span>Only main content</span>
                  </label>
                  <label className="inline-flex items-center gap-2 text-xs text-[var(--text-primary)] cursor-pointer">
                    <input
                      type="checkbox"
                      checked={sandbox}
                      onChange={(e) => setSandbox(e.target.checked)}
                      className="h-4 w-4 accent-[var(--accent-primary)]"
                    />
                    <span>Wasmtime sandbox</span>
                  </label>
                </div>
              </div>

              {sourceKind === 'url' ? (
                <BlueprintInput
                  id="workbench-target-url"
                  label="Target URL (SSRF-Checked)"
                  type="url"
                  value={targetUrl}
                  onChange={(e) => setTargetUrl(e.target.value)}
                  placeholder="https://example.org/docs"
                  required
                />
              ) : (
                <BlueprintTextarea
                  id="workbench-raw-html"
                  label="Raw HTML Fragment"
                  rows={4}
                  value={rawHtml}
                  onChange={(e) => setRawHtml(e.target.value)}
                />
              )}

              <div className="flex flex-wrap items-center justify-between gap-2">
                <span className="font-mono text-xs text-[var(--text-secondary)] break-all">
                  {extractMeta}
                </span>
                <BlueprintButton type="submit" variant="primary" disabled={loading}>
                  <Play className="w-3.5 h-3.5" aria-hidden="true" />
                  <span>{loading ? 'Running...' : 'Run Extraction'}</span>
                </BlueprintButton>
              </div>
            </form>

            <div className="mt-4 border-t border-[var(--border-hairline)] pt-3">
              <p className="text-xs font-mono uppercase tracking-wider text-[var(--text-secondary)] m-0 mb-2">
                Projected Output
              </p>
              <pre tabIndex={0} aria-label="Projected extraction output" className="m-0 max-h-56 overflow-auto rounded-sm border border-[var(--border-hairline)] bg-[var(--bg-canvas)] p-3 font-mono text-xs text-[var(--text-primary)] whitespace-pre-wrap break-words">
                {extractOutput}
              </pre>
            </div>
          </BlueprintPanel>

          <BlueprintPanel
            title="AG-UI SSE Stream & Thread"
            subtitle="Live /v2/ag-ui/stream event timeline parsed via @ag-ui/client"
          >
            <form onSubmit={handleTriggerAgUi} className="flex flex-col sm:flex-row gap-2 mb-3">
              <div className="flex-1 min-w-0">
                <BlueprintInput
                  id="agui-prompt-input"
                  label="Agent Run Prompt"
                  value={chatInput}
                  onChange={(e) => setChatInput(e.target.value)}
                  placeholder="Enter query for AG-UI stream..."
                />
              </div>
              <div className="flex items-end">
                <BlueprintButton type="submit" variant="primary" className="w-full sm:w-auto">
                  <Send className="w-3.5 h-3.5" aria-hidden="true" />
                  <span>Stream Run</span>
                </BlueprintButton>
              </div>
            </form>

            <div className="grid grid-cols-1 md:grid-cols-2 gap-3 border-t border-[var(--border-hairline)] pt-3">
              <div className="space-y-2 min-w-0">
                <p className="text-xs font-mono uppercase tracking-wider text-[var(--text-secondary)] m-0">
                  Assistant Thread
                </p>
                <div tabIndex={0} role="region" aria-label="Assistant thread messages" className="max-h-48 overflow-y-auto space-y-2 pr-1">
                  {assistantReplies.map((msg, i) => (
                    <div
                      key={`msg-${i}`}
                      className="rounded-sm border border-[var(--border-hairline)] bg-[var(--bg-canvas)] p-2.5 text-xs"
                    >
                      <span className="font-mono font-semibold uppercase text-[var(--accent-text)]">
                        {msg.role}
                      </span>
                      <p className="m-0 mt-1 text-[var(--text-primary)] break-words">{msg.text}</p>
                    </div>
                  ))}
                </div>
              </div>

              <div className="space-y-2 min-w-0">
                <p className="text-xs font-mono uppercase tracking-wider text-[var(--text-secondary)] m-0 inline-flex items-center gap-1.5">
                  <Terminal className="w-3.5 h-3.5" aria-hidden="true" />
                  <span>SSE Frames ({agUiEvents.length})</span>
                </p>
                <ol tabIndex={0} aria-label="AG-UI SSE frames" className="m-0 list-none p-0 max-h-48 overflow-y-auto space-y-1.5 font-mono text-xs">
                  {agUiEvents.map((ev) => (
                    <li
                      key={ev.id}
                      className="rounded-sm border border-[var(--border-hairline)] bg-[var(--bg-canvas)] px-2.5 py-1.5 flex items-start justify-between gap-2"
                    >
                      <span className="font-semibold text-[var(--text-primary)]">{ev.type}</span>
                      <span className="text-[var(--text-secondary)] shrink-0">{ev.timestamp}</span>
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
                  onClick={() => setA2uiJsonText(JSON.stringify(A2UI_PRESET_XSS_ATTACK, null, 2))}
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
                <p className="text-xs font-mono text-[var(--accent-text)] m-0">{lastA2uiAction}</p>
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
    </AssistantRuntimeProvider>
  );
}
