import { createHmac, timingSafeEqual } from 'node:crypto';

export type AuthMode = 'hmac_bearer' | 'tenant_header' | 'bearer';

export interface AthenaClientOptions {
  baseUrl?: string;
  bearerToken?: string;
  hmacSecret?: string | Uint8Array;
  tenantId?: string;
  authMode?: AuthMode;
  timeoutMs?: number;
  defaultHeaders?: Record<string, string>;
  fetchImpl?: typeof fetch;
}

export interface ScrapeParams {
  url: string;
  formats?: string[];
  onlyMainContent?: boolean;
  query?: string;
  bypassCache?: boolean;
  sandbox?: boolean;
}

export interface ExtractParams {
  html?: string;
  url?: string;
  urls?: string[];
  contentBytes?: Uint8Array;
  contentBase64?: string;
  contentType?: string;
  filename?: string;
  baseUrl?: string;
  prompt?: string;
  query?: string;
  schema?: Record<string, unknown>;
  formats?: string[];
  onlyMainContent?: boolean;
  sandbox?: boolean;
  extractionMode?: 'auto' | 'deterministic' | 'llm';
}

export interface MapParams {
  url: string;
  limit?: number;
  search?: string;
  includeSitemap?: boolean;
}

export interface CrawlWebhookParams {
  url: string;
  secret?: string;
  headers?: Record<string, string>;
  events?: string[];
}

export interface CrawlParams {
  url: string;
  limit?: number;
  maxDepth?: number;
  formats?: string[];
  onlyMainContent?: boolean;
  includePaths?: string[];
  excludePaths?: string[];
  concurrency?: number;
  webhook?: CrawlWebhookParams;
}

export interface SearchScrapeOptions {
  formats?: string[];
  onlyMainContent?: boolean;
  maxResults?: number;
  bypassCache?: boolean;
  sandbox?: boolean;
}

export interface SearchParams {
  query: string;
  limit?: number;
  locale?: string;
  allowedDomains?: string[];
  excludedDomains?: string[];
  scrapeOptions?: SearchScrapeOptions;
}

export interface AgUiStreamParams {
  threadId?: string;
  runId?: string;
  url?: string;
  html?: string;
  baseUrl?: string;
  query?: string;
  formats?: string[];
  prompt?: string;
}

export interface AgUiStreamEvent {
  event: string;
  type: string;
  data: Record<string, unknown>;
  raw: string;
}

export class AthenaError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'AthenaError';
  }
}

export class AthenaHttpError extends AthenaError {
  readonly statusCode: number;
  readonly code: string;
  readonly payload: unknown;

  constructor(statusCode: number, message: string, code = 'HTTP_ERROR', payload: unknown = null) {
    super(`HTTP ${statusCode} (${code}): ${message}`);
    this.name = 'AthenaHttpError';
    this.statusCode = statusCode;
    this.code = code;
    this.payload = payload;
  }
}

export class AthenaAuthError extends AthenaHttpError {
  constructor(statusCode: number, message: string, code = 'UNAUTHORIZED', payload: unknown = null) {
    super(statusCode, message, code, payload);
    this.name = 'AthenaAuthError';
  }
}

const TENANT_RE = /^[A-Za-z0-9._:-]{1,64}$/;
const HEX64_RE = /^[0-9a-fA-F]{64}$/;

function toBuffer(input: string | Uint8Array): Buffer {
  return typeof input === 'string' ? Buffer.from(input, 'utf8') : Buffer.from(input);
}

function rejectHeaderControlChars(name: string, value: string): string {
  if (/[\r\n\x00]/.test(value)) {
    throw new Error(`header \`${name}\` contains forbidden control characters`);
  }
  return value;
}

export function validateTenantId(tenantId: string): string {
  if (!TENANT_RE.test(tenantId)) {
    throw new Error('tenantId must be 1..=64 ASCII characters matching [A-Za-z0-9._:-]');
  }
  return tenantId;
}

export function signHmacBearerToken(
  secret: string | Uint8Array,
  tenantId: string,
  issuedAtUnixS: number = Math.floor(Date.now() / 1000),
): string {
  const secretBuf = toBuffer(secret);
  if (secretBuf.length < 16) {
    throw new Error('HMAC auth secret must be at least 16 bytes');
  }
  const tenant = validateTenantId(tenantId);
  if (!Number.isInteger(issuedAtUnixS) || issuedAtUnixS < 0) {
    throw new Error('issuedAtUnixS must be a non-negative integer');
  }
  const payload = `${tenant}.${issuedAtUnixS}`;
  const mac = createHmac('sha256', secretBuf).update(payload, 'utf8').digest('hex');
  return `${payload}.${mac}`;
}

export function signTenantHeader(secret: string | Uint8Array, tenantId: string): string {
  const secretBuf = toBuffer(secret);
  if (secretBuf.length < 16) {
    throw new Error('HMAC auth secret must be at least 16 bytes');
  }
  const tenant = validateTenantId(tenantId);
  return createHmac('sha256', secretBuf)
    .update(`x-athena-tenant:${tenant}`, 'utf8')
    .digest('hex');
}

export function signWebhookPayload(
  secret: string | Uint8Array,
  timestampUnixS: number,
  body: string | Uint8Array,
): string {
  if (!Number.isInteger(timestampUnixS) || timestampUnixS < 0) {
    throw new Error('timestampUnixS must be a non-negative integer');
  }
  const secretBuf = toBuffer(secret);
  const bodyBuf = toBuffer(body);
  const prefix = Buffer.from(`${timestampUnixS}.`, 'ascii');
  const mac = createHmac('sha256', secretBuf)
    .update(Buffer.concat([prefix, bodyBuf]))
    .digest('hex');
  return `t=${timestampUnixS},v1=${mac}`;
}

export function verifyWebhookSignature(
  secret: string | Uint8Array,
  signatureHeader: string,
  body: string | Uint8Array,
  options?: { nowUnixS?: number; maxSkewSecs?: number },
): boolean {
  if (typeof signatureHeader !== 'string' || !signatureHeader.trim()) {
    return false;
  }
  const maxSkewSecs = options?.maxSkewSecs ?? 300;
  if (!Number.isFinite(maxSkewSecs) || maxSkewSecs < 0) {
    return false;
  }
  const secretBuf = toBuffer(secret);
  if (secretBuf.length === 0) {
    return false;
  }

  let tsRaw: string | null = null;
  let sigV1: string | null = null;
  for (const part of signatureHeader.split(',')) {
    const trimmed = part.trim();
    if (trimmed.startsWith('t=')) {
      if (tsRaw !== null) return false;
      tsRaw = trimmed.slice(2);
    } else if (trimmed.startsWith('v1=')) {
      if (sigV1 !== null) return false;
      sigV1 = trimmed.slice(3);
    }
  }
  if (!tsRaw || !sigV1 || !/^\d+$/.test(tsRaw) || !HEX64_RE.test(sigV1)) {
    return false;
  }

  const ts = Number.parseInt(tsRaw, 10);
  if (!Number.isSafeInteger(ts)) {
    return false;
  }
  const now = options?.nowUnixS ?? Math.floor(Date.now() / 1000);
  if (!Number.isFinite(now)) {
    return false;
  }
  if (Math.abs(now - ts) > maxSkewSecs) {
    return false;
  }

  const bodyBuf = toBuffer(body);
  const prefix = Buffer.from(`${ts}.`, 'ascii');
  const expectedHex = createHmac('sha256', secretBuf)
    .update(Buffer.concat([prefix, bodyBuf]))
    .digest('hex');
  const expectedBuf = Buffer.from(expectedHex, 'ascii');
  const actualBuf = Buffer.from(sigV1.toLowerCase(), 'ascii');
  if (expectedBuf.length !== actualBuf.length) {
    return false;
  }
  return timingSafeEqual(expectedBuf, actualBuf);
}

export class AthenaClient {
  readonly baseUrl: string;
  readonly timeoutMs: number;
  private readonly bearerToken?: string;
  private readonly hmacSecret?: string | Uint8Array;
  private readonly tenantId: string;
  private readonly authMode?: AuthMode;
  private readonly defaultHeaders: Record<string, string>;
  private readonly fetchImpl: typeof fetch;

  constructor(options: AthenaClientOptions = {}) {
    const rawBase = options.baseUrl ?? 'http://127.0.0.1:8787';
    let parsed: URL;
    try {
      parsed = new URL(rawBase);
    } catch {
      throw new Error(`baseUrl must be a valid http(s) URL, got ${rawBase}`);
    }
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
      throw new Error(`baseUrl must use http or https scheme, got ${parsed.protocol}`);
    }
    const timeoutMs = options.timeoutMs ?? 30_000;
    if (!Number.isFinite(timeoutMs) || timeoutMs <= 0) {
      throw new Error('timeoutMs must be > 0');
    }

    this.baseUrl = rawBase.replace(/\/+$/, '');
    this.timeoutMs = timeoutMs;
    this.bearerToken = options.bearerToken
      ? rejectHeaderControlChars('Authorization', options.bearerToken)
      : undefined;
    this.hmacSecret = options.hmacSecret;
    this.tenantId = validateTenantId(options.tenantId ?? 'default');
    this.authMode =
      options.authMode ??
      (options.bearerToken ? 'bearer' : options.hmacSecret ? 'hmac_bearer' : undefined);

    this.defaultHeaders = {};
    if (options.defaultHeaders) {
      for (const [k, v] of Object.entries(options.defaultHeaders)) {
        this.defaultHeaders[rejectHeaderControlChars('name', k)] = rejectHeaderControlChars(k, v);
      }
    }
    this.fetchImpl = options.fetchImpl ?? globalThis.fetch.bind(globalThis);
  }

  private static setHeaderCi(headers: Record<string, string>, name: string, value: string): void {
    const lower = name.toLowerCase();
    for (const existing of Object.keys(headers)) {
      if (existing.toLowerCase() === lower) {
        delete headers[existing];
      }
    }
    headers[name] = value;
  }

  private buildHeaders(accept = 'application/json', hasBody = false): Record<string, string> {
    const headers: Record<string, string> = {
      Accept: accept,
      'User-Agent': 'athena-js/0.1.0',
    };
    if (hasBody) {
      headers['Content-Type'] = 'application/json';
    }
    for (const [k, v] of Object.entries(this.defaultHeaders)) {
      AthenaClient.setHeaderCi(headers, k, v);
    }
    if (this.authMode === 'bearer') {
      if (!this.bearerToken) throw new Error("authMode='bearer' requires bearerToken");
      AthenaClient.setHeaderCi(headers, 'Authorization', `Bearer ${this.bearerToken}`);
    } else if (this.authMode === 'hmac_bearer') {
      if (!this.hmacSecret) throw new Error("authMode='hmac_bearer' requires hmacSecret");
      AthenaClient.setHeaderCi(
        headers,
        'Authorization',
        `Bearer ${signHmacBearerToken(this.hmacSecret, this.tenantId)}`,
      );
    } else if (this.authMode === 'tenant_header') {
      if (!this.hmacSecret) throw new Error("authMode='tenant_header' requires hmacSecret");
      AthenaClient.setHeaderCi(headers, 'X-Athena-Tenant', this.tenantId);
      AthenaClient.setHeaderCi(
        headers,
        'X-Athena-Signature',
        signTenantHeader(this.hmacSecret, this.tenantId),
      );
    }
    return headers;
  }

  private async requestRaw(
    method: string,
    path: string,
    opts?: {
      body?: Record<string, unknown>;
      query?: Record<string, string | number | undefined>;
      accept?: string;
      signal?: AbortSignal;
    },
  ): Promise<Response> {
    if (!path.startsWith('/')) {
      throw new Error(`request path must start with '/', got ${path}`);
    }
    let url = `${this.baseUrl}${path}`;
    if (opts?.query) {
      const sp = new URLSearchParams();
      for (const [k, v] of Object.entries(opts.query)) {
        if (v !== undefined && v !== null) sp.set(k, String(v));
      }
      const qs = sp.toString();
      if (qs) url += `?${qs}`;
    }

    const ctrl = new AbortController();
    const timer = setTimeout(() => ctrl.abort(), this.timeoutMs);
    const onExternalAbort = () => ctrl.abort();
    if (opts?.signal) {
      if (opts.signal.aborted) {
        clearTimeout(timer);
        ctrl.abort();
      } else {
        opts.signal.addEventListener('abort', onExternalAbort, { once: true });
      }
    }

    try {
      const hasBody = opts?.body !== undefined;
      const resp = await this.fetchImpl(url, {
        method: method.toUpperCase(),
        headers: this.buildHeaders(opts?.accept ?? 'application/json', hasBody),
        body: hasBody ? JSON.stringify(opts?.body) : undefined,
        signal: ctrl.signal,
      });
      if (!resp.ok) {
        const rawText = await resp.text();
        let payload: unknown = null;
        let code = 'HTTP_ERROR';
        let message = rawText.trim() || resp.statusText;
        try {
          payload = JSON.parse(rawText);
          if (payload && typeof payload === 'object' && 'error' in payload) {
            const errObj = (payload as { error?: { code?: unknown; message?: unknown } }).error;
            if (errObj && typeof errObj === 'object') {
              if (typeof errObj.code === 'string') code = errObj.code;
              if (typeof errObj.message === 'string') message = errObj.message;
            }
          }
        } catch {
          // keep rawText message
        }
        if (resp.status === 401 || resp.status === 403) {
          throw new AthenaAuthError(resp.status, message, code, payload);
        }
        throw new AthenaHttpError(resp.status, message, code, payload);
      }
      return resp;
    } catch (err) {
      if (err instanceof AthenaError) throw err;
      throw new AthenaError(`gateway transport error: ${err instanceof Error ? err.message : String(err)}`);
    } finally {
      clearTimeout(timer);
      if (opts?.signal) {
        opts.signal.removeEventListener('abort', onExternalAbort);
      }
    }
  }

  private async requestJson<T = Record<string, unknown>>(
    method: string,
    path: string,
    opts?: { body?: Record<string, unknown>; query?: Record<string, string | number | undefined> },
  ): Promise<T> {
    const resp = await this.requestRaw(method, path, { ...opts, accept: 'application/json' });
    return (await resp.json()) as T;
  }

  health(): Promise<Record<string, unknown>> {
    return this.requestJson('GET', '/v2/health');
  }

  openapi(): Promise<Record<string, unknown>> {
    return this.requestJson('GET', '/openapi.json');
  }

  async llmsTxt(): Promise<string> {
    const resp = await this.requestRaw('GET', '/llms.txt', { accept: 'text/plain' });
    return resp.text();
  }

  async authMd(): Promise<string> {
    const resp = await this.requestRaw('GET', '/auth.md', { accept: 'text/markdown' });
    return resp.text();
  }

  utcpManual(): Promise<Record<string, unknown>> {
    return this.requestJson('GET', '/.well-known/utcp.json');
  }

  scrape(params: ScrapeParams): Promise<Record<string, unknown>> {
    const body: Record<string, unknown> = { url: params.url };
    if (params.formats !== undefined) body.formats = params.formats;
    if (params.onlyMainContent !== undefined) body.onlyMainContent = params.onlyMainContent;
    if (params.query !== undefined) body.query = params.query;
    if (params.bypassCache) body.bypassCache = true;
    if (params.sandbox) body.sandbox = true;
    return this.requestJson('POST', '/v2/scrape', { body });
  }

  extract(params: ExtractParams): Promise<Record<string, unknown>> {
    if (params.contentBytes && params.contentBase64) {
      throw new Error('pass either `contentBytes` or `contentBase64`, not both');
    }
    const body: Record<string, unknown> = {};
    if (params.html !== undefined) body.html = params.html;
    if (params.url !== undefined) body.url = params.url;
    if (params.urls !== undefined) body.urls = params.urls;
    if (params.contentBytes !== undefined) {
      body.content_base64 = Buffer.from(params.contentBytes).toString('base64');
    } else if (params.contentBase64 !== undefined) {
      body.content_base64 = params.contentBase64;
    }
    if (params.contentType !== undefined) body.content_type = params.contentType;
    if (params.filename !== undefined) body.filename = params.filename;
    if (params.baseUrl !== undefined) body.baseUrl = params.baseUrl;
    if (params.prompt !== undefined) body.prompt = params.prompt;
    if (params.query !== undefined) body.query = params.query;
    if (params.schema !== undefined) body.schema = params.schema;
    if (params.formats !== undefined) body.formats = params.formats;
    if (params.onlyMainContent !== undefined) body.onlyMainContent = params.onlyMainContent;
    if (params.sandbox) body.sandbox = true;
    if (params.extractionMode !== undefined) body.extractionMode = params.extractionMode;
    return this.requestJson('POST', '/v2/extract', { body });
  }

  map(params: MapParams): Promise<Record<string, unknown>> {
    const body: Record<string, unknown> = { url: params.url };
    if (params.limit !== undefined) body.limit = params.limit;
    if (params.search !== undefined) body.search = params.search;
    if (params.includeSitemap !== undefined) body.includeSitemap = params.includeSitemap;
    return this.requestJson('POST', '/v2/map', { body });
  }

  crawl(params: CrawlParams): Promise<Record<string, unknown>> {
    const body: Record<string, unknown> = { url: params.url, async: false };
    if (params.limit !== undefined) body.limit = params.limit;
    if (params.maxDepth !== undefined) body.maxDepth = params.maxDepth;
    if (params.formats !== undefined) body.formats = params.formats;
    if (params.onlyMainContent !== undefined) body.onlyMainContent = params.onlyMainContent;
    if (params.includePaths !== undefined) body.includePaths = params.includePaths;
    if (params.excludePaths !== undefined) body.excludePaths = params.excludePaths;
    return this.requestJson('POST', '/v2/crawl', { body });
  }

  crawlAsync(params: CrawlParams): Promise<Record<string, unknown>> {
    const body: Record<string, unknown> = { url: params.url, async: true };
    if (params.limit !== undefined) body.limit = params.limit;
    if (params.maxDepth !== undefined) body.maxDepth = params.maxDepth;
    if (params.formats !== undefined) body.formats = params.formats;
    if (params.onlyMainContent !== undefined) body.onlyMainContent = params.onlyMainContent;
    if (params.includePaths !== undefined) body.includePaths = params.includePaths;
    if (params.excludePaths !== undefined) body.excludePaths = params.excludePaths;
    if (params.concurrency !== undefined) body.concurrency = params.concurrency;
    if (params.webhook !== undefined) body.webhook = params.webhook;
    return this.requestJson('POST', '/v2/crawl', { body });
  }

  getCrawlJob(
    jobId: string,
    opts?: { cursor?: string; limit?: number },
  ): Promise<Record<string, unknown>> {
    if (!jobId || !jobId.trim()) throw new Error('jobId must be non-empty');
    return this.requestJson('GET', `/v2/crawl/${encodeURIComponent(jobId.trim())}`, {
      query: { cursor: opts?.cursor, limit: opts?.limit },
    });
  }

  cancelCrawlJob(jobId: string): Promise<Record<string, unknown>> {
    if (!jobId || !jobId.trim()) throw new Error('jobId must be non-empty');
    return this.requestJson('DELETE', `/v2/crawl/${encodeURIComponent(jobId.trim())}`);
  }

  search(params: SearchParams): Promise<Record<string, unknown>> {
    const body: Record<string, unknown> = { query: params.query };
    if (params.limit !== undefined) body.limit = params.limit;
    if (params.locale !== undefined) body.locale = params.locale;
    if (params.allowedDomains !== undefined) body.allowedDomains = params.allowedDomains;
    if (params.excludedDomains !== undefined) body.excludedDomains = params.excludedDomains;
    if (params.scrapeOptions !== undefined) body.scrapeOptions = params.scrapeOptions;
    return this.requestJson('POST', '/v2/search', { body });
  }

  async *streamAgUi(
    params: AgUiStreamParams,
    options?: { signal?: AbortSignal },
  ): AsyncGenerator<AgUiStreamEvent> {
    const body: Record<string, unknown> = {};
    if (params.threadId !== undefined) body.threadId = params.threadId;
    if (params.runId !== undefined) body.runId = params.runId;
    if (params.url !== undefined) body.url = params.url;
    if (params.html !== undefined) body.html = params.html;
    if (params.baseUrl !== undefined) body.baseUrl = params.baseUrl;
    if (params.query !== undefined) body.query = params.query;
    if (params.formats !== undefined) body.formats = params.formats;
    if (params.prompt !== undefined) body.prompt = params.prompt;

    const streamCtrl = new AbortController();
    const onExternalAbort = () => streamCtrl.abort(options?.signal?.reason);
    if (options?.signal) {
      if (options.signal.aborted) {
        streamCtrl.abort(options.signal.reason);
      } else {
        options.signal.addEventListener('abort', onExternalAbort, { once: true });
      }
    }

    let reader: ReadableStreamDefaultReader<Uint8Array> | null = null;
    try {
      const resp = await this.requestRaw('POST', '/v2/ag-ui/stream', {
        body,
        accept: 'text/event-stream',
        signal: streamCtrl.signal,
      });
      if (!resp.body) {
        throw new AthenaError('AG-UI stream response has empty body');
      }

      reader = resp.body.getReader();
      const activeReader = reader;
      const onMidStreamAbort = () => {
        void activeReader.cancel(streamCtrl.signal.reason).catch(() => {});
      };
      if (streamCtrl.signal.aborted) {
        onMidStreamAbort();
      } else {
        streamCtrl.signal.addEventListener('abort', onMidStreamAbort, { once: true });
      }

      const decoder = new TextDecoder('utf-8');
      let buffer = '';

      const parseBlock = (block: string): AgUiStreamEvent | null => {
        let eventName = 'message';
        const dataLines: string[] = [];
        for (const rawLine of block.split(/\r?\n/)) {
          if (!rawLine || rawLine.startsWith(':')) continue;
          if (rawLine.startsWith('event:')) {
            eventName = rawLine.slice(6).trim();
          } else if (rawLine.startsWith('data:')) {
            dataLines.push(rawLine.startsWith('data: ') ? rawLine.slice(6) : rawLine.slice(5));
          }
        }
        if (dataLines.length === 0) return null;
        const raw = dataLines.join('\n');
        let parsed: Record<string, unknown> = {};
        try {
          const obj = JSON.parse(raw);
          if (obj && typeof obj === 'object') {
            parsed = obj as Record<string, unknown>;
          }
        } catch {
          parsed = { raw };
        }
        const eventType = typeof parsed.type === 'string' ? parsed.type : eventName;
        return { event: eventName, type: eventType, data: parsed, raw };
      };

      try {
        while (true) {
          if (streamCtrl.signal.aborted) {
            throw new AthenaError('AG-UI stream aborted');
          }
          const { done, value } = await activeReader.read();
          if (done) break;
          buffer += decoder.decode(value, { stream: true });
          let sepIdx = buffer.search(/\r?\n\r?\n/);
          while (sepIdx !== -1) {
            const block = buffer.slice(0, sepIdx);
            const sepMatch = buffer.slice(sepIdx).match(/^\r?\n\r?\n/);
            buffer = buffer.slice(sepIdx + (sepMatch ? sepMatch[0].length : 2));
            const evt = parseBlock(block);
            if (evt) yield evt;
            sepIdx = buffer.search(/\r?\n\r?\n/);
          }
        }
        if (streamCtrl.signal.aborted) {
          throw new AthenaError('AG-UI stream aborted');
        }
        buffer += decoder.decode();
        if (buffer.trim()) {
          const evt = parseBlock(buffer);
          if (evt) yield evt;
        }
      } finally {
        streamCtrl.signal.removeEventListener('abort', onMidStreamAbort);
      }
    } finally {
      if (options?.signal) {
        options.signal.removeEventListener('abort', onExternalAbort);
      }
      if (reader) {
        try {
          await reader.cancel();
        } catch {
          // ignore already-closed stream errors
        }
        reader.releaseLock();
      }
    }
  }
}
