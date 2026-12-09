#![forbid(unsafe_code)]
//! Athena vNext `athenad` daemon (`AF_UNIX 0600` UDS) and multi-protocol HTTP/Loopback gateway:
//! - `AF_UNIX` UDS NDJSON RPC listener (`ping`, `info`, `extract`, `scrape`, `health`, `shutdown`)
//! - Dual MCP (`2026-07-28` + `2025-11-25`) delegated through `athena-mcp`
//! - UTCP discovery & execution (`/.well-known/utcp.json` + `/utcp/call`)
//! - Firecrawl-compatible `/v2` REST (`/v2/scrape`, `/v2/crawl`, `/v2/map`, `/v2/search`, `/v2/extract`, `/v2/health`)
//! - Typed Phase 2 `/v2/design/*` placeholder models & routes
//! - AG-UI SSE (`/v2/ag-ui/stream`)
//! - Google A2UI (`/v2/a2ui/surface`) generator & strict allowlist validator

pub mod a2ui;
pub mod ag_ui;
pub mod daemon;
pub mod design;
pub mod engine;
pub mod error;
pub mod http;
pub mod qa_loop;
pub mod router;
pub mod skills_verify;
pub mod tier2_cdp;
pub mod tier3_providers;
pub mod uds;
pub mod utcp;
pub mod v2;

pub use a2ui::{
    A2UI_SPEC_VERSION, A2uiSurfaceRequest, A2uiSurfaceResponse, ALLOWED_A2UI_COMPONENTS,
    generate_a2ui_surface, validate_a2ui_messages,
};
pub use ag_ui::{AgUiEvent, AgUiStreamRequest};
pub use daemon::{
    AcquisitionRuntimeConfig, AthenadCli, DEFAULT_GATEWAY_MAX_BODY_BYTES, GatewayDaemonConfig,
    HARD_GATEWAY_MAX_BODY_BYTES, build_default_gateway_engine,
    build_gateway_engine_with_acquisition, build_tiered_router_from_config,
    derive_ed25519_seed_from_secret, load_auth_secret, run_athenad_cli, run_gateway_server,
    run_uds_daemon_server, wait_for_shutdown_signal,
};
pub use design::{
    DesignAuditRequest, DesignAuditResponse, DesignCompareRequest, DesignCompareResponse,
    DesignDiffRequest, DesignDiffResponse, DesignExtractRequest, DesignExtractResponse,
    DesignKbRequest, DesignKbResponse, DesignTokenBundle, DesignTokensRequest,
    run_design_audit_sync, run_design_diff_sync, run_design_kb_sync,
};
pub use engine::{
    AcquirerPageFetcher, ExtractionResultPayload, FetchPageOptions, FetchedPage,
    FixturePageFetcher, GatewayEngine, PageFetcher, PreProjectedHtml, active_parser_backend,
};
pub use error::{GatewayError, GatewayResult};
pub use http::{
    GatewayHttpConfig, GatewayHttpHandle, GatewayHttpState, GatewayMcpToolExecutor,
    build_gateway_router, gateway_mcp_tool_descriptors,
};
pub use qa_loop::{
    DEFAULT_QA_CLS_TARGET, MAX_LEDGER_ENTRIES, MAX_QA_ITERATIONS, MIN_UID_REDUCTION_PCT,
    QaCoverageLedger, QaIterationReport, QaLedgerEntry, QaLedgerResponse, QaLedgerSummary,
    QaRunMode, QaRunRequest, QaRunResponse, QaVisualDiffSummary, execute_qa_run_with_ledger,
    read_qa_ledger_file,
};
pub use router::{
    AcquisitionTier, BrowserFallbackTier2Adapter, RoutedAcquisitionRequest,
    RoutedAcquisitionResult, RouterCostPolicy, RouterCostSnapshot, Tier2BrowserProvider,
    Tier2BrowserRequest, Tier2BrowserResponse, Tier3ExternalProvider, Tier3ExternalRequest,
    Tier3ExternalResponse, TierAttemptRecord, TieredAcquisitionRouter,
};
pub use skills_verify::{SkillVerificationReport, discover_skills_root, verify_skills_tree};
pub use tier2_cdp::{
    DEFAULT_TIER2_COST_USD_MICRO, DEFAULT_TIER2_MAX_BROWSERS, MAX_TIER2_BROWSERS,
    PROXY_BLOCKED_HEADER, Tier2CdpConfig, Tier2CdpProvider, Tier2CdpTarget, Tier2ProxyTelemetry,
    discover_local_chrome_binary,
};
pub use tier3_providers::{
    BrightDataScraperConfig, BrightDataScraperProvider, BrightDataUnlockerConfig,
    BrightDataUnlockerProvider, DEFAULT_BRIGHTDATA_API_BASE,
    DEFAULT_BRIGHTDATA_SCRAPER_COST_USD_MICRO, DEFAULT_BRIGHTDATA_UNLOCKER_COST_USD_MICRO,
    DEFAULT_BRIGHTDATA_UNLOCKER_ENDPOINT, HttpProxyExternalConfig, HttpProxyExternalProvider,
    RedactedSecret, Tier3ProviderKind,
};
pub use uds::{
    DEFAULT_UDS_MAX_CONNECTIONS, MAX_UDS_FRAME_BYTES, UdsClient, UdsConfig, UdsRpcError,
    UdsRpcResponse, UdsServerHandle, current_effective_uid, default_lock_path, default_pid_path,
    default_runtime_dir, default_socket_path, verify_socket_security,
};
pub use utcp::{UtcpCallRequest, build_utcp_manual};
pub use v2::{
    CrawlRequest, ExtractV2Request, MAX_MAP_LINKS, MAX_SITEMAP_FETCHES, MAX_SITEMAP_HOPS,
    MAX_SITEMAP_XML_BYTES, MapRequest, ParsedSitemapXml, SITEMAP_MAX_EXPANSION_RATIO,
    SITEMAP_MAX_GZIP_MEMBERS, ScrapeDocumentData, ScrapeMetadata, ScrapeRequest, SearchV2Request,
    decode_sitemap_bytes_bounded, extract_robots_sitemaps, parse_sitemap_xml_bounded,
};
