import { runHttpRequest, transformHttpEventStream } from '@ag-ui/client';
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

async function safeJsonFetch<T extends { gatewayOffline?: boolean }>(
  url: string,
  init?: RequestInit,
  timeoutMs = 4500,
): Promise<{ mode: GatewayMode; data: T | null }> {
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
  const res = await safeJsonFetch<ScrapeResponse>('/v2/scrape', {
    method: 'POST',
    body: JSON.stringify(payload),
  });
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

export async function runAgUiStream(
  payload: { url?: string; html?: string; query?: string; prompt?: string },
  onEvent: (event: AgUiEventRecord) => void,
): Promise<GatewayMode> {
  const endpoints = ['/v2/ag-ui/stream', '/v2/ag-ui/run'];
  for (const endpoint of endpoints) {
    try {
      const probe = await fetch(endpoint, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Accept: 'text/event-stream' },
        body: JSON.stringify(payload),
      });
      const contentType = probe.headers.get('content-type') || '';
      if (!probe.ok || contentType.includes('application/json')) {
        // Offline proxy returns JSON { gatewayOffline: true } or gateway returned 404
        continue;
      }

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

export async function runDesignAudit(html: string): Promise<{ mode: GatewayMode; data: DesignAuditResponse }> {
  const res = await safeJsonFetch<DesignAuditResponse>('/v2/design/audit', {
    method: 'POST',
    body: JSON.stringify({ html, includeSarif: false }),
  });
  if (res.mode === 'live' && res.data && res.data.success) {
    return { mode: 'live', data: res.data };
  }
  return { mode: 'demo', data: DEMO_AUDIT };
}

export async function runDesignDiffDemo(): Promise<{ mode: GatewayMode; data: DesignDiffResponse }> {
  return { mode: 'demo', data: DEMO_DIFF };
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
    return { mode: 'live', data: res.data };
  }
  return {
    mode: 'demo',
    data: {
      success: true,
      gatewayOffline: true,
      passed: true,
      iterationsRun: 1,
      blockingReasons: [],
      ledgerEntry: DEMO_QA_LEDGER.entries?.[3],
    },
  };
}

export async function fetchSkillsReport(): Promise<{ mode: GatewayMode; data: SkillsReportResponse }> {
  const res = await safeJsonFetch<SkillsReportResponse>('/v2/skills');
  if (res.mode === 'live' && res.data && res.data.verified !== undefined) {
    return { mode: 'live', data: res.data };
  }
  return { mode: 'demo', data: DEMO_SKILLS_REPORT };
}
