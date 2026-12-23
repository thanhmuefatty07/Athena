import {
  DEMO_AG_UI_EVENTS,
  DEMO_AUDIT,
  DEMO_DESIGN_KB,
  DEMO_DIFF,
  DEMO_EXTRACT,
  DEMO_HEALTH,
  DEMO_QA_LEDGER,
  DEMO_SCRAPE,
  DEMO_SKILLS_REPORT,
} from './demo-data';
import type {
  AgUiEventRecord,
  DesignAuditResponse,
  DesignDiffResponse,
  DesignKbResponse,
  ExtractResponse,
  GatewayMode,
  HealthResponse,
  QaLedgerResponse,
  QaRunResponse,
  ScrapeResponse,
  SkillsReportResponse,
} from './types';

interface TauriGatewayIpcResponse {
  status: number;
  ok: boolean;
  contentType: string;
  body: string;
}

interface TauriInternals {
  invoke?: <T>(cmd: string, args?: Record<string, unknown>) => Promise<T>;
}

function getTauriInvoke(): TauriInternals['invoke'] | null {
  if (typeof window === 'undefined') return null;
  const internals = (window as unknown as { __TAURI_INTERNALS__?: TauriInternals })
    .__TAURI_INTERNALS__;
  return typeof internals?.invoke === 'function' ? internals.invoke.bind(internals) : null;
}

export function isTauriDesktopRuntime(): boolean {
  return getTauriInvoke() !== null;
}

async function safeJsonFetch<T extends { gatewayOffline?: boolean }>(
  url: string,
  init?: RequestInit,
  timeoutMs = 4500,
): Promise<{ mode: GatewayMode; data: T | null }> {
  const tauriInvoke = getTauriInvoke();
  if (tauriInvoke) {
    try {
      const method = (init?.method || 'GET').toUpperCase();
      const body = typeof init?.body === 'string' ? init.body : undefined;
      const resp = await tauriInvoke<TauriGatewayIpcResponse>('athena_gateway_request', {
        request: {
          method,
          path: url,
          body,
          accept: 'application/json',
        },
      });
      if (!resp || !resp.ok) {
        return { mode: 'demo', data: null };
      }
      const json = JSON.parse(resp.body) as T;
      if (json && json.gatewayOffline) {
        return { mode: 'demo', data: null };
      }
      return { mode: 'live', data: json };
    } catch {
      return { mode: 'demo', data: null };
    }
  }

  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), timeoutMs);
  try {
    const resp = await fetch(url, {
      ...init,
      signal: ctrl.signal,
      headers: {
        'Content-Type': 'application/json',
        ...(init?.headers || {}),
      },
    });
    if (!resp.ok) {
      return { mode: 'demo', data: null };
    }
    const json = (await resp.json()) as T;
    if (json && json.gatewayOffline) {
      return { mode: 'demo', data: null };
    }
    return { mode: 'live', data: json };
  } catch {
    return { mode: 'demo', data: null };
  } finally {
    clearTimeout(timer);
  }
}

export async function fetchGatewayHealth(): Promise<{ mode: GatewayMode; data: HealthResponse }> {
  const res = await safeJsonFetch<HealthResponse>('/v2/health');
  if (res.mode === 'live' && res.data && res.data.success !== false) {
    return { mode: 'live', data: res.data };
  }
  return { mode: 'demo', data: DEMO_HEALTH };
}

export async function runScrape(payload: {
  url: string;
  formats: string[];
  onlyMainContent: boolean;
  sandbox: boolean;
}): Promise<{ mode: GatewayMode; data: ScrapeResponse }> {
  const res = await safeJsonFetch<ScrapeResponse>(
    '/v2/scrape',
    {
      method: 'POST',
      body: JSON.stringify(payload),
    },
    12000,
  );
  if (res.mode === 'live' && res.data) {
    return { mode: 'live', data: res.data };
  }
  return { mode: 'demo', data: DEMO_SCRAPE };
}

export async function runExtract(payload: {
  url?: string;
  html?: string;
  formats: string[];
  query?: string;
  onlyMainContent: boolean;
  sandbox: boolean;
}): Promise<{ mode: GatewayMode; data: ExtractResponse }> {
  const res = await safeJsonFetch<ExtractResponse>('/v2/extract', {
    method: 'POST',
    body: JSON.stringify(payload),
  });
  if (res.mode === 'live' && res.data) {
    return { mode: 'live', data: res.data };
  }
  return { mode: 'demo', data: DEMO_EXTRACT };
}

function parseSseFrames(rawSse: string, onEvent: (event: AgUiEventRecord) => void): number {
  let seq = 0;
  for (const block of rawSse.split(/\r?\n\r?\n/)) {
    let eventName = 'EVENT';
    const dataLines: string[] = [];
    for (const line of block.split(/\r?\n/)) {
      if (line.startsWith('event:')) {
        eventName = line.slice(6).trim();
      } else if (line.startsWith('data:')) {
        dataLines.push(line.startsWith('data: ') ? line.slice(6) : line.slice(5));
      }
    }
    if (dataLines.length === 0) continue;
    try {
      const rec = JSON.parse(dataLines.join('\n')) as Record<string, unknown>;
      seq += 1;
      onEvent({
        id: `agui-${seq}`,
        type: String(rec.type || eventName),
        timestamp: new Date().toISOString().slice(11, 23),
        payload: rec,
      });
    } catch {
      // ignore non-JSON SSE keepalive/comment frames
    }
  }
  return seq;
}

export async function runAgUiStream(
  payload: { url?: string; html?: string; query?: string; prompt?: string },
  onEvent: (event: AgUiEventRecord) => void,
): Promise<GatewayMode> {
  const tauriInvoke = getTauriInvoke();
  if (tauriInvoke) {
    try {
      const resp = await tauriInvoke<TauriGatewayIpcResponse>('athena_gateway_request', {
        request: {
          method: 'POST',
          path: '/v2/ag-ui/stream',
          body: JSON.stringify(payload),
          accept: 'text/event-stream',
        },
      });
      if (resp && resp.ok && resp.contentType.includes('text/event-stream')) {
        const count = parseSseFrames(resp.body, onEvent);
        if (count > 0) return 'live';
      }
    } catch {
      // fall through to demo events when daemon is offline
    }
    for (const evt of DEMO_AG_UI_EVENTS) {
      onEvent(evt);
    }
    return 'demo';
  }

  const endpoints = ['/v2/ag-ui/stream'];
  for (const endpoint of endpoints) {
    try {
      const probe = await fetch(endpoint, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Accept: 'text/event-stream' },
        body: JSON.stringify(payload),
      });
      const contentType = probe.headers.get('content-type') || '';
      if (!probe.ok || contentType.includes('application/json')) {
        if (contentType.includes('application/json')) {
          try {
            const errJson = (await probe.clone().json()) as {
              gatewayOffline?: boolean;
              error?: { code?: string; message?: string };
            };
            if (!errJson?.gatewayOffline && probe.status !== 404 && probe.status !== 405) {
              onEvent({
                id: 'agui-err-1',
                type: 'RUN_ERROR',
                timestamp: new Date().toISOString().slice(11, 23),
                payload: {
                  status: probe.status,
                  code: errJson?.error?.code || 'GATEWAY_ERROR',
                  message: errJson?.error?.message || `Gateway returned HTTP ${probe.status}`,
                },
              });
              return 'live';
            }
          } catch {
            // fall through
          }
        }
        continue;
      }

      const { runHttpRequest, transformHttpEventStream } = await import('@ag-ui/client');
      let seq = 0;
      await new Promise<void>((resolve) => {
        const stream$ = transformHttpEventStream(runHttpRequest(() => Promise.resolve(probe)));
        const sub = stream$.subscribe({
          next(evt) {
            seq += 1;
            const rec = evt as unknown as Record<string, unknown>;
            onEvent({
              id: `agui-${seq}`,
              type: String(rec.type || 'EVENT'),
              timestamp: new Date().toISOString().slice(11, 23),
              payload: rec,
            });
          },
          error() {
            sub.unsubscribe();
            resolve();
          },
          complete() {
            sub.unsubscribe();
            resolve();
          },
        });
      });

      if (seq > 0) return 'live';
    } catch {
      // fall through to demo events
    }
  }

  for (const evt of DEMO_AG_UI_EVENTS) {
    onEvent(evt);
  }
  return 'demo';
}

export async function fetchDesignKb(params: {
  query: string;
  projectName: string;
  topK?: number;
}): Promise<{ mode: GatewayMode; data: DesignKbResponse }> {
  const res = await safeJsonFetch<DesignKbResponse>('/v2/design/kb', {
    method: 'POST',
    body: JSON.stringify({
      query: params.query,
      projectName: params.projectName,
      topK: params.topK ?? 5,
    }),
  });
  if (res.mode === 'live' && res.data && res.data.success) {
    return { mode: 'live', data: res.data };
  }
  return { mode: 'demo', data: DEMO_DESIGN_KB };
}

export async function fetchDesignTokens(): Promise<{ mode: GatewayMode; data: DesignKbResponse }> {
  const res = await safeJsonFetch<DesignKbResponse>('/v2/design/tokens');
  if (res.mode === 'live' && res.data && res.data.success) {
    return { mode: 'live', data: res.data };
  }
  return { mode: 'demo', data: DEMO_DESIGN_KB };
}

function normalizeScorecard(raw: unknown): DesignAuditResponse['scorecard'] | undefined {
  if (!raw || typeof raw !== 'object') return undefined;
  const sc = raw as Record<string, unknown>;
  const cats = (sc.categories && typeof sc.categories === 'object'
    ? (sc.categories as Record<string, unknown>)
    : undefined);
  const compositeScore = Number(sc.composite_score ?? sc.composite ?? 100);
  return {
    composite_score: compositeScore,
    categories: cats
      ? {
          typography: Number(cats.typography ?? 100),
          contrast_color: Number(cats.contrast_color ?? cats.contrast ?? 100),
          a11y_interaction: Number(cats.a11y_interaction ?? cats.accessibility ?? 100),
          layout_spacing: Number(cats.layout_spacing ?? cats.layout ?? 100),
          performance_motion: Number(cats.performance_motion ?? cats.motion ?? 100),
          ai_slop: Number(cats.ai_slop ?? cats.originality ?? 100),
        }
      : undefined,
    typography: sc.typography !== undefined ? Number(sc.typography) : undefined,
    contrast_color: sc.contrast_color !== undefined ? Number(sc.contrast_color) : undefined,
    a11y_interaction: sc.a11y_interaction !== undefined ? Number(sc.a11y_interaction) : undefined,
    layout_spacing: sc.layout_spacing !== undefined ? Number(sc.layout_spacing) : undefined,
    performance_motion: sc.performance_motion !== undefined ? Number(sc.performance_motion) : undefined,
    ai_slop: sc.ai_slop !== undefined ? Number(sc.ai_slop) : undefined,
  };
}

function normalizeDesignAudit(raw: Record<string, unknown>): DesignAuditResponse {
  const diagnostics = Array.isArray(raw.diagnostics) ? raw.diagnostics : [];
  const rawSummary = (raw.summary && typeof raw.summary === 'object'
    ? (raw.summary as Record<string, unknown>)
    : {});
  const antiSlopCount =
    rawSummary.anti_slop_errors !== undefined
      ? Number(rawSummary.anti_slop_errors)
      : diagnostics.filter((d) => {
          const item = d as Record<string, unknown>;
          return item.category === 'ai_slop' && item.severity !== 'note';
        }).length;
  return {
    ...(raw as unknown as DesignAuditResponse),
    scorecard: normalizeScorecard(raw.scorecard),
    summary: {
      total_nodes: Number(rawSummary.total_nodes ?? 0),
      max_depth_seen: Number(rawSummary.max_depth_seen ?? rawSummary.max_observed_depth ?? 0),
      error_count: Number(rawSummary.error_count ?? 0),
      warning_count: Number(rawSummary.warning_count ?? 0),
      note_count: Number(rawSummary.note_count ?? 0),
      anti_slop_errors: antiSlopCount,
    },
    diagnostics: diagnostics as DesignAuditResponse['diagnostics'],
  };
}

function normalizeSkillsReport(raw: Record<string, unknown>): SkillsReportResponse {
  const idx = raw.index as SkillsReportResponse['index'] | undefined;
  const checked = (raw.checked_files ?? raw.checkedFiles) as
    | SkillsReportResponse['checked_files']
    | undefined;
  const skillsCount = Number(
    raw.skills_count ?? raw.skillsCount ?? idx?.skills?.length ?? 0,
  );
  const digestsChecked = Number(
    raw.digests_checked ?? raw.digestsChecked ?? checked?.length ?? 0,
  );
  return {
    success: raw.success !== undefined ? Boolean(raw.success) : true,
    verified: Boolean(raw.verified),
    hook_free: Boolean(raw.hook_free ?? raw.hookFree ?? false),
    skills_count: skillsCount,
    digests_checked: digestsChecked,
    index: idx,
    checked_files: checked,
  };
}

export async function runDesignAudit(html: string): Promise<{ mode: GatewayMode; data: DesignAuditResponse }> {
  const res = await safeJsonFetch<Record<string, unknown> & { gatewayOffline?: boolean; success?: boolean }>('/v2/design/audit', {
    method: 'POST',
    body: JSON.stringify({ html, includeSarif: false }),
  });
  if (res.mode === 'live' && res.data && res.data.success) {
    return { mode: 'live', data: normalizeDesignAudit(res.data) };
  }
  return { mode: 'demo', data: DEMO_AUDIT };
}

export interface DesignDiffPayload {
  expectedPngBase64?: string;
  actualPngBase64?: string;
  expectedRgbaBase64?: string;
  actualRgbaBase64?: string;
  width?: number;
  height?: number;
  threshold?: number;
  includeAa?: boolean;
  emitDiffPng?: boolean;
}

function bytesToBase64(bytes: Uint8Array): string {
  let bin = '';
  for (let i = 0; i < bytes.length; i += 1) {
    bin += String.fromCharCode(bytes[i]);
  }
  return btoa(bin);
}

/** Deterministic 32x32 baseline vs candidate RGBA pair with an 8x8 delta block for live /v2/design/diff probing. */
export function createProbeDiffPair(): DesignDiffPayload {
  const width = 32;
  const height = 32;
  const expected = new Uint8Array(width * height * 4);
  const actual = new Uint8Array(width * height * 4);
  for (let y = 0; y < height; y += 1) {
    for (let x = 0; x < width; x += 1) {
      const idx = (y * width + x) * 4;
      // Neutral blueprint paper (#F8F8F7)
      expected[idx] = 248;
      expected[idx + 1] = 248;
      expected[idx + 2] = 247;
      expected[idx + 3] = 255;

      const inDelta = x >= 4 && x < 12 && y >= 6 && y < 14;
      actual[idx] = inDelta ? 194 : 248;
      actual[idx + 1] = inDelta ? 65 : 248;
      actual[idx + 2] = inDelta ? 12 : 247;
      actual[idx + 3] = 255;
    }
  }
  return {
    expectedRgbaBase64: bytesToBase64(expected),
    actualRgbaBase64: bytesToBase64(actual),
    width,
    height,
    threshold: 0.1,
    includeAa: false,
    emitDiffPng: true,
  };
}

export async function runDesignDiff(
  payload: DesignDiffPayload,
): Promise<{ mode: GatewayMode; data: DesignDiffResponse }> {
  const res = await safeJsonFetch<DesignDiffResponse>(
    '/v2/design/diff',
    {
      method: 'POST',
      body: JSON.stringify(payload),
    },
    10000,
  );
  if (res.mode === 'live' && res.data && res.data.success) {
    return { mode: 'live', data: res.data };
  }
  return { mode: 'demo', data: DEMO_DIFF };
}

export async function runDesignDiffDemo(): Promise<{ mode: GatewayMode; data: DesignDiffResponse }> {
  return runDesignDiff(createProbeDiffPair());
}

export async function fetchQaLedger(): Promise<{ mode: GatewayMode; data: QaLedgerResponse }> {
  const res = await safeJsonFetch<QaLedgerResponse>('/v2/qa/ledger');
  if (res.mode === 'live' && res.data && res.data.success) {
    return { mode: 'live', data: res.data };
  }
  return { mode: 'demo', data: DEMO_QA_LEDGER };
}

export async function runQaStaticCheck(html: string): Promise<{ mode: GatewayMode; data: QaRunResponse }> {
  const res = await safeJsonFetch<QaRunResponse>('/v2/qa/run', {
    method: 'POST',
    body: JSON.stringify({
      archetypeId: 'athena-blueprint-studio',
      mode: 'static',
      html,
      includeSarif: false,
      autoRemediateStatic: false,
    }),
  });
  if (res.mode === 'live' && res.data && res.data.success) {
    const iters = (res.data.iterations || []).map((it) => ({
      ...it,
      scorecard: normalizeScorecard(it.scorecard),
    }));
    return { mode: 'live', data: { ...res.data, iterations: iters } };
  }
  return {
    mode: 'demo',
    data: {
      success: false,
      gatewayOffline: true,
      passed: false,
      iterationsRun: 0,
      blockingReasons: ['QA verification failed — gateway offline or /v2/qa/run unavailable'],
    },
  };
}

export async function fetchSkillsReport(): Promise<{ mode: GatewayMode; data: SkillsReportResponse }> {
  const res = await safeJsonFetch<Record<string, unknown> & { gatewayOffline?: boolean }>('/v2/skills');
  if (res.mode === 'live' && res.data && res.data.verified !== undefined) {
    return { mode: 'live', data: normalizeSkillsReport(res.data) };
  }
  return { mode: 'demo', data: DEMO_SKILLS_REPORT };
}
