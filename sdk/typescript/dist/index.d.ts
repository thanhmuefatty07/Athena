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
export declare class AthenaError extends Error {
    constructor(message: string);
}
export declare class AthenaHttpError extends AthenaError {
    readonly statusCode: number;
    readonly code: string;
    readonly payload: unknown;
    constructor(statusCode: number, message: string, code?: string, payload?: unknown);
}
export declare class AthenaAuthError extends AthenaHttpError {
    constructor(statusCode: number, message: string, code?: string, payload?: unknown);
}
export declare function validateTenantId(tenantId: string): string;
export declare function signHmacBearerToken(secret: string | Uint8Array, tenantId: string, issuedAtUnixS?: number): string;
export declare function signTenantHeader(secret: string | Uint8Array, tenantId: string): string;
export declare function signWebhookPayload(secret: string | Uint8Array, timestampUnixS: number, body: string | Uint8Array): string;
export declare function verifyWebhookSignature(secret: string | Uint8Array, signatureHeader: string, body: string | Uint8Array, options?: {
    nowUnixS?: number;
    maxSkewSecs?: number;
}): boolean;
export declare class AthenaClient {
    readonly baseUrl: string;
    readonly timeoutMs: number;
    private readonly bearerToken?;
    private readonly hmacSecret?;
    private readonly tenantId;
    private readonly authMode?;
    private readonly defaultHeaders;
    private readonly fetchImpl;
    constructor(options?: AthenaClientOptions);
    private static setHeaderCi;
    private buildHeaders;
    private requestRaw;
    private requestJson;
    health(): Promise<Record<string, unknown>>;
    openapi(): Promise<Record<string, unknown>>;
    llmsTxt(): Promise<string>;
    authMd(): Promise<string>;
    utcpManual(): Promise<Record<string, unknown>>;
    scrape(params: ScrapeParams): Promise<Record<string, unknown>>;
    extract(params: ExtractParams): Promise<Record<string, unknown>>;
    map(params: MapParams): Promise<Record<string, unknown>>;
    crawl(params: CrawlParams): Promise<Record<string, unknown>>;
    crawlAsync(params: CrawlParams): Promise<Record<string, unknown>>;
    getCrawlJob(jobId: string, opts?: {
        cursor?: string;
        limit?: number;
    }): Promise<Record<string, unknown>>;
    cancelCrawlJob(jobId: string): Promise<Record<string, unknown>>;
    search(params: SearchParams): Promise<Record<string, unknown>>;
    streamAgUi(params: AgUiStreamParams, options?: {
        signal?: AbortSignal;
    }): AsyncGenerator<AgUiStreamEvent>;
}
