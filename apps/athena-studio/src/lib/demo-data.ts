import type {
  AgUiEventRecord,
  CriticVerdict,
  DatasetCounts,
  DesignAuditResponse,
  DesignDiffResponse,
  DesignKbResponse,
  ExtractResponse,
  HealthResponse,
  QaLedgerResponse,
  ScrapeResponse,
  SkillsReportResponse,
} from './types';

export const DEMO_HEALTH: HealthResponse = {
  success: false,
  gatewayOffline: true,
  status: 'demo-offline',
  version: '0.1.0-cleanroom',
  uptime_ms: 0,
  parser_backend: 'lexbor-simd',
  tls_backend: 'rustls',
  active_connections: 0,
  max_connections: 256,
};

export const DEMO_KB_COUNTS: DatasetCounts = {
  styles: 84,
  active_styles: 67,
  palettes: 161,
  typography: 73,
  charts: 25,
  ux_guidelines: 99,
  landing: 32,
  products: 96,
  icons: 100,
  ui_reasoning: 100,
  motion: 40,
  app_interface: 48,
  react_performance: 54,
  google_fonts: 1471,
  stack_files: 13,
  stack_guidelines: 2043,
  total_records: 4426,
};

export const DEMO_DTCG_TOKENS = {
  $schema: 'https://tr.designtools.org/format/2025.10/schema.json',
  color: {
    brand: {
      primary: { $value: '#1D4ED8', $type: 'color', $description: 'WCAG AA+ cobalt blueprint accent (6.70:1 on white)' },
      'on-primary': { $value: '#FFFFFF', $type: 'color', $description: 'High-contrast white ink on cobalt (6.70:1)' },
      ember: { $value: '#C2410C', $type: 'color', $description: 'WCAG AA+ burnt-ember signal accent (5.18:1 with white)' },
    },
    light: {
      surface: { $value: '#F9F9F9', $type: 'color', $description: 'Architectural light blueprint canvas' },
      elevated: { $value: '#FFFFFF', $type: 'color', $description: 'Elevated light panel' },
      ink: { $value: '#0A0A0A', $type: 'color', $description: 'Primary light ink' },
      border: { $value: '#E5E5E5', $type: 'color', $description: '1px light blueprint hairline' },
    },
    dark: {
      surface: { $value: '#0A0A0A', $type: 'color', $description: 'Architectural dark blueprint canvas' },
      elevated: { $value: '#141414', $type: 'color', $description: 'Elevated dark panel' },
      ink: { $value: '#F9F9F9', $type: 'color', $description: 'Primary dark ink' },
      border: { $value: '#262626', $type: 'color', $description: '1px dark blueprint hairline' },
    },
  },
  typography: {
    sans: { $value: 'IBM Plex Sans, Plus Jakarta Sans, system-ui, sans-serif', $type: 'fontFamily' },
    mono: { $value: 'JetBrains Mono, ui-monospace, monospace', $type: 'fontFamily' },
  },
  spacing: {
    unit: { $value: '4px', $type: 'dimension' },
    panelPadding: { $value: '16px', $type: 'dimension' },
    sectionGap: { $value: '24px', $type: 'dimension' },
  },
  radius: {
    sm: { $value: '2px', $type: 'dimension' },
    md: { $value: '4px', $type: 'dimension' },
  },
};

export const DEMO_TAILWIND_CSS = `@import "tailwindcss";

@theme {
  --color-canvas: #F9F9F9;
  --color-elevated: #FFFFFF;
  --color-ink: #0A0A0A;
  --color-hairline: #E5E5E5;
  --color-accent: #C2410C;
  --color-dark-canvas: #0A0A0A;
  --color-dark-elevated: #141414;
  --color-dark-ink: #F9F9F9;
  --color-dark-hairline: #262626;
}`;

export const DEMO_DESIGN_MD = `# Athena Blueprint Studio — DESIGN.md

## Architectural Direction
- **Grid Discipline**: 1px hairlines (#E5E5E5 light / #262626 dark), 4px/8px modular spacing.
- **Surface Polarity**: #F9F9F9 / #FFFFFF light canvas with #0A0A0A ink; #0A0A0A / #141414 dark canvas with #F9F9F9 ink.
- **Primary Accent**: #C2410C precision orange paired with #0A0A0A ink for WCAG AA+ contrast.
- **Anti-Slop Policy**: Zero purple/cyan gradients, zero neon glows, zero transition: all, zero bounce easing.`;

export const DEMO_DESIGN_KB: DesignKbResponse = {
  success: true,
  gatewayOffline: true,
  phase: 'phase2',
  query: 'developer infrastructure blueprint dashboard',
  counts: DEMO_KB_COUNTS,
  hits: [
    {
      category: 'styles',
      record_index: 1,
      title: 'Architectural Blueprint Grid',
      subtitle: 'Crisp 1px hairlines, #F9F9F9/#0A0A0A polarity, monospace telemetry, zero decorative shadows.',
      stack_name: null,
      score: 9.42,
    },
    {
      category: 'palettes',
      record_index: 161,
      title: 'Infrastructure Telemetry Orange',
      subtitle: 'High-contrast neutral canvas paired with #C2410C precision orange interactive markers.',
      stack_name: null,
      score: 8.87,
    },
    {
      category: 'typography',
      record_index: 4,
      title: 'IBM Plex Sans + JetBrains Mono',
      subtitle: 'Modular 1.333 scale with tabular-nums alignment for SHA-256 digests and QA scores.',
      stack_name: null,
      score: 8.51,
    },
  ],
  bundle: {
    style_id: 'architectural-blueprint',
    style_name: 'Architectural Blueprint Grid',
    palette_product: 'Developer Infrastructure & QA Studio',
    font_pairing_name: 'IBM Plex Sans + JetBrains Mono',
    landing_pattern_id: 'split-telemetry-workbench',
    tokens_json: JSON.stringify(DEMO_DTCG_TOKENS, null, 2),
    tailwind_css: DEMO_TAILWIND_CSS,
    design_md: DEMO_DESIGN_MD,
  },
  tokens: DEMO_DTCG_TOKENS,
};

export const DEMO_SCRAPE: ScrapeResponse = {
  success: true,
  gatewayOffline: true,
  data: {
    markdown: '# Athena Clean-Room Extraction\n\nDeterministic HTML -> SlabDom -> Markdown/TOON pipeline verified.\n\n- Zero browser bloat for static HTML\n- SSRF & robots.txt checked before fetch\n- BLAKE3 content provenance attached',
    toon: 'title: Athena Clean-Room Extraction\nchunks[2]{id,tokens}:\n  c1,24\n  c2,19',
    aaeJsonl: '{"kind":"heading","level":1,"text":"Athena Clean-Room Extraction"}\n{"kind":"paragraph","text":"Deterministic HTML -> SlabDom -> Markdown/TOON pipeline verified."}',
    links: ['https://example.org/', 'https://example.org/docs/security'],
    metadata: {
      title: 'Athena Clean-Room Extraction',
      sourceURL: 'https://example.org/',
      statusCode: 200,
      contentType: 'text/html; charset=utf-8',
      rightsState: 'ALLOWED',
      contentBlake3: '8f4c19a2d3e07b61248f09c5a1b2e83c7f64d0a19c5e23b7a01d4f6e89b120c4',
      parserBackend: 'lexbor-simd',
      chunksCount: 2,
      tablesCount: 0,
    },
  },
};

export const DEMO_EXTRACT: ExtractResponse = {
  success: true,
  gatewayOffline: true,
  data: {
    url: 'https://example.org/',
    title: 'Athena Clean-Room Extraction',
    markdown: DEMO_SCRAPE.data?.markdown,
    toon: DEMO_SCRAPE.data?.toon,
    metadata: {
      statusCode: 200,
      rightsState: 'ALLOWED',
      contentBlake3: '8f4c19a2d3e07b61248f09c5a1b2e83c7f64d0a19c5e23b7a01d4f6e89b120c4',
      parserBackend: 'lexbor-simd',
    },
  },
};

export const DEMO_AG_UI_EVENTS: AgUiEventRecord[] = [
  {
    id: 'evt-1',
    type: 'RUN_STARTED',
    timestamp: '05:00:00.010',
    payload: { threadId: 'thread-demo-1', runId: 'run-demo-1' },
  },
  {
    id: 'evt-2',
    type: 'STEP_STARTED',
    timestamp: '05:00:00.014',
    payload: { stepName: 'athena_acquisition_and_projection' },
  },
  {
    id: 'evt-3',
    type: 'TOOL_CALL_START',
    timestamp: '05:00:00.018',
    payload: { toolCallId: 'call-1', toolCallName: 'athena_extract' },
  },
  {
    id: 'evt-4',
    type: 'TOOL_CALL_RESULT',
    timestamp: '05:00:00.042',
    payload: { toolCallId: 'call-1', tokensReducedPct: 38.4, parser: 'lexbor-simd' },
  },
  {
    id: 'evt-5',
    type: 'STATE_DELTA',
    timestamp: '05:00:00.048',
    payload: { delta: [{ op: 'replace', path: '/status', value: 'extracted' }] },
  },
  {
    id: 'evt-6',
    type: 'TEXT_MESSAGE_CONTENT',
    timestamp: '05:00:00.055',
    payload: { delta: 'Extracted 2 semantic chunks in Lexbor SlabDom with zero SSRF violations.' },
  },
  {
    id: 'evt-7',
    type: 'RUN_FINISHED',
    timestamp: '05:00:00.060',
    payload: { threadId: 'thread-demo-1', runId: 'run-demo-1' },
  },
];

export const A2UI_PRESET_VALID = [
  {
    beginRendering: {
      surfaceId: 'athena-surface-blueprint',
      root: 'root-col',
    },
  },
  {
    surfaceUpdate: {
      surfaceId: 'athena-surface-blueprint',
      components: [
        {
          id: 'root-col',
          component: {
            Column: { children: { explicitList: ['hdr-row', 'summary-card', 'metrics-list'] } },
          },
        },
        {
          id: 'hdr-row',
          component: {
            Row: { children: { explicitList: ['title-txt', 'status-badge'] } },
          },
        },
        {
          id: 'title-txt',
          component: {
            Text: { text: { path: '/document/title' }, usageHint: 'h3' },
          },
        },
        {
          id: 'status-badge',
          component: {
            Badge: { text: { literalString: 'ALLOWLISTED v0.8' }, tone: 'pass' },
          },
        },
        {
          id: 'summary-card',
          component: {
            Card: { child: 'summary-col' },
          },
        },
        {
          id: 'summary-col',
          component: {
            Column: { children: { explicitList: ['summary-body', 'div-1', 'code-sample'] } },
          },
        },
        {
          id: 'summary-body',
          component: {
            Text: { text: { path: '/document/summary' }, usageHint: 'body' },
          },
        },
        {
          id: 'div-1',
          component: { Divider: {} },
        },
        {
          id: 'code-sample',
          component: {
            Code: { text: { literalString: 'parser=lexbor-simd tls=rustls xss_blocked=true' } },
          },
        },
        {
          id: 'metrics-list',
          component: {
            List: {
              items: [
                'SSRF policy verified (loopback/metadata blocked)',
                '34 anti-slop & accessibility design rules clean',
                'A2UI strict 12-component allowlist active',
              ],
            },
          },
        },
      ],
    },
  },
  {
    dataModelUpdate: {
      surfaceId: 'athena-surface-blueprint',
      contents: [
        {
          key: 'document',
          valueMap: [
            { key: 'title', valueString: 'Athena Clean-Room Document Projection' },
            {
              key: 'summary',
              valueString:
                'Rendered exclusively from Google A2UI v0.8 allowlisted primitives with zero raw HTML or script execution.',
            },
          ],
        },
      ],
    },
  },
];

export const A2UI_PRESET_XSS_ATTACK = [
  {
    beginRendering: {
      surfaceId: 'xss-probe-surface',
      root: 'probe-root',
    },
  },
  {
    surfaceUpdate: {
      surfaceId: 'xss-probe-surface',
      components: [
        {
          id: 'probe-root',
          component: {
            Column: { children: { explicitList: ['evil-raw', 'evil-iframe', 'evil-link'] } },
          },
        },
        {
          id: 'evil-raw',
          component: {
            RawHtml: { html: '<script>alert("xss")</script>' },
          },
        },
        {
          id: 'evil-iframe',
          component: {
            Iframe: { src: 'javascript:alert(1)' },
          },
        },
        {
          id: 'evil-link',
          component: {
            Text: { text: '<img src=x onerror=alert(1)>' },
          },
        },
      ],
    },
  },
];

export const DEMO_AUDIT: DesignAuditResponse = {
  success: true,
  gatewayOffline: true,
  artifact_uri: 'apps/athena-studio/dist/index.html',
  scorecard: {
    composite_score: 96,
    categories: {
      typography: 97,
      contrast_color: 98,
      a11y_interaction: 96,
      layout_spacing: 95,
      performance_motion: 98,
      ai_slop: 95,
    },
  },
  summary: {
    total_nodes: 142,
    max_depth_seen: 9,
    error_count: 0,
    warning_count: 0,
    note_count: 0,
    anti_slop_errors: 0,
  },
  diagnostics: [],
};

export const DEMO_DIFF: DesignDiffResponse = {
  success: true,
  gatewayOffline: true,
  width: 1440,
  height: 900,
  totalPixels: 1296000,
  diffPixels: 648,
  aaPixels: 112,
  mismatchRatio: 0.0005,
  mismatchPercent: 0.05,
  ssim: 0.9942,
  boundingBoxes: [
    { x: 24, y: 16, width: 180, height: 32, changed_pixels: 244 },
    { x: 1180, y: 20, width: 220, height: 28, changed_pixels: 404 },
  ],
};

export const DEMO_CRITIC_VERDICT: CriticVerdict = {
  status: 'pass',
  composite_score: 96,
  blocking_count: 0,
  warning_count: 0,
  summary:
    'Isolated visual critic verified 4x2 light/dark viewports, CLS 0.004 <= 0.05, 0px overflow at 375px, and SSIM 0.9942.',
  fixes: [],
};

export const DEMO_QA_LEDGER: QaLedgerResponse = {
  success: true,
  gatewayOffline: true,
  totalEntries: 4,
  passedCount: 4,
  failedCount: 0,
  maxIterationsBound: 3,
  entries: [
    {
      runId: 'qa-0001',
      timestampUnixS: 1796688000,
      archetypeId: 'developer-infra-workbench',
      artifactUri: 'evals/design-20/01-workbench.html',
      mode: 'browser',
      maxIterations: 3,
      iterationsRun: 1,
      passed: true,
      auditErrors: 0,
      auditWarnings: 0,
      axeCriticalSerious: 0,
      cls: 0.002,
      overflowPx: 0,
      mismatchPercent: 0.08,
      ssim: 0.991,
      uidReductionPct: 54.2,
      screenshotCount: 8,
      blockingReasons: [],
    },
    {
      runId: 'qa-0002',
      timestampUnixS: 1796688300,
      archetypeId: 'design-token-inspector',
      artifactUri: 'evals/design-20/02-tokens.html',
      mode: 'browser',
      maxIterations: 3,
      iterationsRun: 2,
      passed: true,
      auditErrors: 0,
      auditWarnings: 0,
      axeCriticalSerious: 0,
      cls: 0.008,
      overflowPx: 0,
      mismatchPercent: 0.14,
      ssim: 0.986,
      uidReductionPct: 48.7,
      screenshotCount: 8,
      blockingReasons: [],
    },
    {
      runId: 'qa-0003',
      timestampUnixS: 1796688600,
      archetypeId: 'visual-qa-critic-console',
      artifactUri: 'evals/design-20/03-qa.html',
      mode: 'browser',
      maxIterations: 3,
      iterationsRun: 1,
      passed: true,
      auditErrors: 0,
      auditWarnings: 0,
      axeCriticalSerious: 0,
      cls: 0.003,
      overflowPx: 0,
      mismatchPercent: 0.05,
      ssim: 0.994,
      uidReductionPct: 51.9,
      screenshotCount: 8,
      blockingReasons: [],
    },
    {
      runId: 'qa-0004',
      timestampUnixS: 1796688900,
      archetypeId: 'athena-blueprint-studio',
      artifactUri: 'apps/athena-studio/dist/index.html',
      mode: 'browser',
      maxIterations: 3,
      iterationsRun: 1,
      passed: true,
      auditErrors: 0,
      auditWarnings: 0,
      axeCriticalSerious: 0,
      cls: 0.004,
      overflowPx: 0,
      mismatchPercent: 0.05,
      ssim: 0.9942,
      uidReductionPct: 58.1,
      screenshotCount: 8,
      blockingReasons: [],
    },
  ],
};

export const DEMO_SKILLS_REPORT: SkillsReportResponse = {
  success: true,
  gatewayOffline: true,
  verified: true,
  hook_free: true,
  skills_count: 6,
  digests_checked: 13,
  index: {
    skills: [
      {
        name: 'athena-research-extract',
        description: 'Zero-bypass extraction and markdown/TOON projection.',
        path: 'skills/athena-research-extract/SKILL.md',
        sha256: '4a72c9f1d0b3e4a8c76b2d0194e8f3c6a2b5d1e7098c4f3a1d2e3f4a5b6c7d8e',
      },
      {
        name: 'athena-design-system',
        description: 'DTCG tokens, Tailwind v4 @theme, and 4,426 KB records.',
        path: 'skills/athena-design-system/SKILL.md',
        sha256: '9f31b2c4d5e6f7a8b9c0d1e2f3a4b5c6d7e8f9a0b1c2d3e4f5a6b7c8d9e0f1a2',
      },
      {
        name: 'athena-a11y-audit',
        description: 'WCAG 2.2 AA, APCA Lc, and axe-core zero critical/serious gate.',
        path: 'skills/athena-a11y-audit/SKILL.md',
        sha256: '2b4c6d8e0f1a3b5c7d9e0f2a4b6c8d0e1f3a5b7c9d0e2f4a6b8c0d1e3f5a7b9c',
      },
      {
        name: 'athena-visual-qa',
        description: 'Bounded 3-iteration visual diff and isolated critic verdict.',
        path: 'skills/athena-visual-qa/SKILL.md',
        sha256: '7c8d9e0f1a2b3c4d5e6f7a8b9c0d1e2f3a4b5c6d7e8f9a0b1c2d3e4f5a6b7c8d',
      },
      {
        name: 'athena-motion-polish',
        description: 'GPU transform/opacity motion with prefers-reduced-motion.',
        path: 'skills/athena-motion-polish/SKILL.md',
        sha256: '5e6f7a8b9c0d1e2f3a4b5c6d7e8f9a0b1c2d3e4f5a6b7c8d9e0f1a2b3c4d5e6f',
      },
      {
        name: 'athena-security-gate',
        description: 'SSRF, zero-hooks manifest, and A2UI strict allowlist enforcement.',
        path: 'skills/athena-security-gate/SKILL.md',
        sha256: '1a2b3c4d5e6f7a8b9c0d1e2f3a4b5c6d7e8f9a0b1c2d3e4f5a6b7c8d9e0f1a2b',
      },
    ],
  },
  checked_files: [
    {
      path: '.well-known/agent-skills/index.json',
      sha256: 'c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3f4a5b6c7d8e9f0a1b2c3d4',
      bytes: 2122,
    },
    {
      path: 'skills/athena-research-extract/SKILL.md',
      sha256: '4a72c9f1d0b3e4a8c76b2d0194e8f3c6a2b5d1e7098c4f3a1d2e3f4a5b6c7d8e',
      bytes: 3420,
    },
    {
      path: 'skills/athena-design-system/SKILL.md',
      sha256: '9f31b2c4d5e6f7a8b9c0d1e2f3a4b5c6d7e8f9a0b1c2d3e4f5a6b7c8d9e0f1a2',
      bytes: 3180,
    },
    {
      path: 'skills/athena-a11y-audit/SKILL.md',
      sha256: '2b4c6d8e0f1a3b5c7d9e0f2a4b6c8d0e1f3a5b7c9d0e2f4a6b8c0d1e3f5a7b9c',
      bytes: 2940,
    },
    {
      path: 'skills/athena-visual-qa/SKILL.md',
      sha256: '7c8d9e0f1a2b3c4d5e6f7a8b9c0d1e2f3a4b5c6d7e8f9a0b1c2d3e4f5a6b7c8d',
      bytes: 3010,
    },
    {
      path: 'skills/athena-motion-polish/SKILL.md',
      sha256: '5e6f7a8b9c0d1e2f3a4b5c6d7e8f9a0b1c2d3e4f5a6b7c8d9e0f1a2b3c4d5e6f',
      bytes: 2760,
    },
    {
      path: 'skills/athena-security-gate/SKILL.md',
      sha256: '1a2b3c4d5e6f7a8b9c0d1e2f3a4b5c6d7e8f9a0b1c2d3e4f5a6b7c8d9e0f1a2b',
      bytes: 3350,
    },
  ],
};
