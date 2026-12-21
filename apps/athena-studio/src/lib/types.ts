export type GatewayMode = 'live' | 'demo';

export interface HealthResponse {
  success: boolean;
  gatewayOffline?: boolean;
  status?: string;
  version?: string;
  uptime_ms?: number;
  parser_backend?: string;
  tls_backend?: string;
  active_connections?: number;
  max_connections?: number;
  error?: string;
}

export interface ScrapeResponse {
  success: boolean;
  gatewayOffline?: boolean;
  error?: string;
  data?: {
    markdown?: string;
    toon?: string;
    aaeJsonl?: string;
    sandboxToon?: string;
    links?: string[];
    metadata?: {
      title?: string;
      sourceURL?: string;
      statusCode?: number;
      contentType?: string;
      rightsState?: string;
      contentBlake3?: string;
      parserBackend?: string;
      chunksCount?: number;
      tablesCount?: number;
    };
  };
}

export interface ExtractResponse {
  success: boolean;
  gatewayOffline?: boolean;
  error?: string;
  data?: {
    url?: string;
    title?: string;
    markdown?: string;
    toon?: string;
    sandboxToon?: string;
    sandboxMetrics?: {
      fuelConsumed: number;
      tokenReductionPct: number;
      inputTokensEst: number;
      outputTokensEst: number;
    };
    aaeJsonl?: string;
    links?: string[];
    metadata?: {
      statusCode?: number;
      rightsState?: string;
      contentBlake3?: string;
      parserBackend?: string;
    };
    results?: Array<Record<string, unknown>>;
  };
}

export interface AgUiEventRecord {
  id: string;
  type: string;
  timestamp: string;
  payload: Record<string, unknown>;
}

export interface DatasetCounts {
  styles: number;
  active_styles: number;
  palettes: number;
  typography: number;
  charts: number;
  ux_guidelines: number;
  landing: number;
  products: number;
  icons: number;
  ui_reasoning: number;
  motion: number;
  app_interface: number;
  react_performance: number;
  google_fonts: number;
  stack_files: number;
  stack_guidelines: number;
  total_records: number;
}

export interface DesignBundle {
  style_id: string;
  style_name: string;
  palette_product: string;
  font_pairing_name: string;
  landing_pattern_id?: string | null;
  tokens_json: string;
  tailwind_css: string;
  design_md: string;
}

export interface DesignKbSearchHit {
  category: string;
  record_index: number;
  title: string;
  subtitle: string;
  stack_name?: string | null;
  score: number;
}

export interface DesignKbResponse {
  success: boolean;
  gatewayOffline?: boolean;
  phase?: string;
  query?: string;
  counts?: DatasetCounts;
  hits?: DesignKbSearchHit[];
  bundle?: DesignBundle;
  tokens?: Record<string, unknown>;
  error?: string;
}

export interface AuditCategoryScores {
  typography: number;
  contrast_color: number;
  a11y_interaction: number;
  layout_spacing: number;
  performance_motion: number;
  ai_slop: number;
}

export interface DesignScorecard {
  composite_score: number;
  categories?: AuditCategoryScores;
  typography?: number;
  contrast_color?: number;
  a11y_interaction?: number;
  layout_spacing?: number;
  performance_motion?: number;
  ai_slop?: number;
}

export interface AuditDiagnostic {
  rule_id: string;
  slug: string;
  category: string;
  severity: 'note' | 'warning' | 'error';
  message: string;
  help?: string;
  tag?: string;
  snippet?: string;
}

export interface AuditSummary {
  total_nodes?: number;
  max_depth_seen?: number;
  error_count: number;
  warning_count: number;
  note_count: number;
  anti_slop_errors?: number;
}

export interface DesignAuditResponse {
  success: boolean;
  gatewayOffline?: boolean;
  artifact_uri?: string;
  scorecard?: DesignScorecard;
  summary?: AuditSummary;
  diagnostics?: AuditDiagnostic[];
  error?: string;
}

export interface DiffBoundingBox {
  x: number;
  y: number;
  width: number;
  height: number;
  changed_pixels: number;
}

export interface DesignDiffResponse {
  success: boolean;
  gatewayOffline?: boolean;
  width?: number;
  height?: number;
  totalPixels?: number;
  diffPixels?: number;
  aaPixels?: number;
  mismatchRatio?: number;
  mismatchPercent?: number;
  ssim?: number;
  boundingBoxes?: DiffBoundingBox[];
  diffPngBase64?: string;
  error?: string;
}

export interface CriticFix {
  id: string;
  category: string;
  severity: string;
  action: string;
  target?: string;
}

export interface CriticVerdict {
  status: 'pass' | 'fail';
  composite_score: number;
  blocking_count: number;
  warning_count?: number;
  summary: string;
  fixes: CriticFix[];
}

export interface QaLedgerEntry {
  runId: string;
  timestampUnixS: number;
  archetypeId: string;
  artifactUri: string;
  mode: string;
  maxIterations: number;
  iterationsRun: number;
  passed: boolean;
  auditErrors: number;
  auditWarnings: number;
  axeCriticalSerious: number;
  cls: number;
  overflowPx: number;
  mismatchPercent?: number;
  ssim?: number;
  uidReductionPct?: number;
  screenshotCount?: number;
  blockingReasons: string[];
}

export interface QaLedgerResponse {
  success: boolean;
  gatewayOffline?: boolean;
  totalEntries?: number;
  passedCount?: number;
  failedCount?: number;
  maxIterationsBound?: number;
  entries?: QaLedgerEntry[];
  error?: string;
}

export interface QaRunResponse {
  success: boolean;
  gatewayOffline?: boolean;
  passed?: boolean;
  iterationsRun?: number;
  blockingReasons?: string[];
  iterations?: Array<{
    iteration: number;
    passed: boolean;
    blockingReasons: string[];
    scorecard?: DesignScorecard;
    auditSummary?: AuditSummary;
    criticVerdict?: CriticVerdict;
  }>;
  ledgerEntry?: QaLedgerEntry;
  error?: string;
}

export interface SkillEntry {
  name: string;
  description?: string;
  path: string;
  sha256: string;
}

export interface SkillDigestCheck {
  path: string;
  sha256: string;
  bytes: number;
}

export interface SkillsReportResponse {
  success?: boolean;
  gatewayOffline?: boolean;
  verified: boolean;
  hook_free: boolean;
  skills_count: number;
  digests_checked: number;
  index?: {
    skills: SkillEntry[];
  };
  checked_files?: SkillDigestCheck[];
  error?: string;
}
