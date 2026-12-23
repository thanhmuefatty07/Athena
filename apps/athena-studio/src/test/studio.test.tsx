import fs from 'node:fs';
import path from 'node:path';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { act, cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { A2UI_PRESET_VALID, A2UI_PRESET_XSS_ATTACK } from '../lib/demo-data';
import { ALLOWED_A2UI_COMPONENTS, validateA2uiSurfaceMessages } from '../lib/a2ui';
import { A2uiRenderer } from '../components/A2uiRenderer';
import { SkillsGateView } from '../components/views/SkillsGateView';
import { ScrambleTelemetryTag } from '../components/craft/ScrambleTelemetryTag';
import { TelemetryOdometer } from '../components/craft/TelemetryOdometer';
import { BeamCommandInput } from '../components/craft/BeamCommandInput';
import { AgentSetupBar } from '../components/craft/AgentSetupBar';
import { AsciiByteStreamCanvas } from '../components/art/AsciiByteStreamCanvas';
import { PerspectiveWireframeCanvas } from '../components/art/PerspectiveWireframeCanvas';
import {
  DotIconExtract,
  DotIconFlow,
  DotIconQa,
  DotIconSearch,
  DotIconSkills,
  DotIconTokens,
} from '../components/art/DotMatrixIcons';
import { App } from '../App';
import { VisualQaView } from '../components/views/VisualQaView';
import { DesignTokensView } from '../components/views/DesignTokensView';
import {
  createProbeDiffPair,
  fetchGatewayHealth,
  isTauriDesktopRuntime,
  runDesignDiff,
  runQaStaticCheck,
} from '../lib/gateway';

describe('Athena Blueprint Studio', () => {
  beforeEach(() => {
    vi.stubGlobal(
      'fetch',
      vi.fn().mockResolvedValue({
        ok: true,
        headers: new Headers({ 'content-type': 'application/json' }),
        json: async () => ({ success: false, gatewayOffline: true }),
      }),
    );
  });

  afterEach(() => {
    cleanup();
    vi.unstubAllGlobals();
    document.documentElement.removeAttribute('data-theme');
    document.documentElement.classList.remove('dark');
  });

  it('allows valid allowlisted Google A2UI v0.8 components and binds dataModelUpdate', () => {
    const res = validateA2uiSurfaceMessages(A2UI_PRESET_VALID);
    expect(res.valid).toBe(true);
    expect(res.rejections).toHaveLength(0);

    render(<A2uiRenderer messages={A2UI_PRESET_VALID} />);
    expect(screen.getByText('Athena Clean-Room Document Projection')).toBeInTheDocument();
    expect(screen.getByText('ALLOWLISTED v0.8')).toBeInTheDocument();
    expect(screen.queryByTestId('a2ui-security-notice')).not.toBeInTheDocument();
  });

  it('rejects RawHtml, Script, Iframe, and XSS payloads cleanly with visible security notice', () => {
    const res = validateA2uiSurfaceMessages(A2UI_PRESET_XSS_ATTACK);
    expect(res.valid).toBe(false);
    expect(res.rejections.length).toBeGreaterThanOrEqual(3);

    const { container } = render(<A2uiRenderer messages={A2UI_PRESET_XSS_ATTACK} />);
    const notice = screen.getByTestId('a2ui-security-notice');
    expect(notice).toBeInTheDocument();
    expect(notice.textContent).toContain('A2UI_BLOCKED_COMPONENT');
    expect(notice.textContent).toContain('A2UI_XSS_PAYLOAD_REJECTED');
    expect(container.querySelector('script')).toBeNull();
    expect(container.querySelector('iframe')).toBeNull();
  });

  it('blocks prototype pollution keys and javascript: image URLs in A2UI', () => {
    const payload = JSON.parse(
      '[{"surfaceUpdate":{"surfaceId":"s1","components":[{"id":"img1","component":{"Image":{"url":"javascript:alert(1)"}}}]}}]',
    );
    const res = validateA2uiSurfaceMessages(payload);
    expect(res.valid).toBe(false);
    expect(res.rejections.some((r) => r.code === 'A2UI_XSS_PAYLOAD_REJECTED' || r.code === 'A2UI_UNSAFE_IMAGE_URL')).toBe(true);
  });

  it('toggles Light (#F9F9F9) and Dark (#0A0A0A) theme modes cleanly', async () => {
    const errorSpy = vi.spyOn(console, 'error').mockImplementation(() => {});
    render(<App />);

    const toggle = screen.getByTestId('theme-toggle-button');
    expect(toggle).toHaveAttribute('aria-pressed', 'false');

    fireEvent.click(toggle);
    expect(toggle).toHaveAttribute('aria-pressed', 'true');
    expect(document.documentElement.getAttribute('data-theme')).toBe('dark');
    expect(document.documentElement.classList.contains('dark')).toBe(true);

    fireEvent.click(toggle);
    expect(toggle).toHaveAttribute('aria-pressed', 'false');
    expect(document.documentElement.getAttribute('data-theme')).toBe('light');
    expect(document.documentElement.classList.contains('dark')).toBe(false);

    await waitFor(() => expect(errorSpy).not.toHaveBeenCalled());
    errorSpy.mockRestore();
  });

  it('filters and sorts the @tanstack/react-table v9 Skills & Security Gate ledger with 0 hooks', async () => {
    render(<SkillsGateView />);

    expect(await screen.findByText('0 HOOKS')).toBeInTheDocument();
    expect(screen.getByText('athena-research-extract')).toBeInTheDocument();
    expect(screen.getByText('athena-security-gate')).toBeInTheDocument();

    const filterInput = screen.getByLabelText(/Filter skills or SHA-256 digests/i);
    fireEvent.change(filterInput, { target: { value: 'security' } });

    expect(screen.getByText('athena-security-gate')).toBeInTheDocument();
    expect(screen.queryByText('athena-research-extract')).not.toBeInTheDocument();

    fireEvent.change(filterInput, { target: { value: '' } });
    const sortBtn = screen.getByRole('button', { name: /Skill \/ Artifact/i });
    fireEvent.click(sortBtn);
    const th = sortBtn.closest('th');
    expect(th).toHaveAttribute('aria-sort', 'ascending');
  });

  it('navigates all 5 Studio tabs with zero uncaught console errors when gateway is offline', async () => {
    const errorSpy = vi.spyOn(console, 'error').mockImplementation(() => {});
    render(<App />);

    fireEvent.click(screen.getByRole('tab', { name: /Tokens/i }));
    expect(await screen.findByText(/Athena Design KB & Token Registry/i, {}, { timeout: 4000 })).toBeInTheDocument();
    expect(screen.getByText(/4,426 RECORDS/i)).toBeInTheDocument();

    fireEvent.click(screen.getByRole('tab', { name: /QA Critic/i }));
    expect(await screen.findByText(/Design Audit & Isolated QA Critic/i, {}, { timeout: 4000 })).toBeInTheDocument();

    fireEvent.click(screen.getByRole('tab', { name: /Agent Flow/i }));
    expect(await screen.findByText(/Athena Execution Pipeline DAG/i, {}, { timeout: 4000 })).toBeInTheDocument();

    fireEvent.click(screen.getByRole('tab', { name: /Skills Gate/i }));
    expect(await screen.findByText(/Skills & Security Gate Ledger/i, {}, { timeout: 4000 })).toBeInTheDocument();

    expect(errorSpy).not.toHaveBeenCalled();
    errorSpy.mockRestore();
  });

  it('normalizes live camelCase /v2/skills and Rust DesignScorecard gateway payloads', async () => {
    const { fetchSkillsReport, runDesignAudit } = await import('../lib/gateway');
    const origFetch = globalThis.fetch;
    globalThis.fetch = vi.fn(async (input: RequestInfo | URL) => {
      const u = String(input);
      if (u.endsWith('/v2/skills')) {
        return new Response(
          JSON.stringify({
            verified: true,
            hookFree: true,
            skillsCount: 6,
            digestsChecked: 12,
            index: { skills: [] },
            checkedFiles: [{ path: 'skills/README.md', sha256: 'abc', bytes: 1380 }],
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } },
        );
      }
      return new Response(
        JSON.stringify({
          success: true,
          scorecard: {
            composite: 98,
            categories: {
              typography: 100,
              contrast: 97,
              accessibility: 99,
              layout: 96,
              motion: 100,
              originality: 95,
            },
          },
          summary: { total_nodes: 42, max_observed_depth: 5, error_count: 0, warning_count: 1, note_count: 0 },
          diagnostics: [],
        }),
        { status: 200, headers: { 'Content-Type': 'application/json' } },
      );
    }) as typeof fetch;

    try {
      const sk = await fetchSkillsReport();
      expect(sk.mode).toBe('live');
      expect(sk.data.hook_free).toBe(true);
      expect(sk.data.skills_count).toBe(6);
      expect(sk.data.digests_checked).toBe(12);
      expect(sk.data.checked_files?.[0]?.bytes).toBe(1380);

      const aud = await runDesignAudit('<html><body><h1>Hi</h1></body></html>');
      expect(aud.mode).toBe('live');
      expect(aud.data.scorecard?.composite_score).toBe(98);
      expect(aud.data.scorecard?.categories?.contrast_color).toBe(97);
      expect(aud.data.scorecard?.categories?.ai_slop).toBe(95);
    } finally {
      globalThis.fetch = origFetch;
    }
  });

  it('switches cleanly across all 3 accessible themes (Blueprint Light, Obsidian Dark, Cobalt Studio) and swaps procedural art canvas', async () => {
    render(<App />);

    // Default Blueprint Light renders ASCII byte-stream canvas
    expect(screen.getByTestId('ascii-bytestream-canvas')).toBeInTheDocument();
    expect(screen.queryByTestId('perspective-wireframe-canvas')).not.toBeInTheDocument();

    // Switch to Cobalt Studio -> renders 3D perspective wireframe chamber canvas
    const cobaltBtn = screen.getByTestId('theme-option-cobalt');
    fireEvent.click(cobaltBtn);
    expect(cobaltBtn).toHaveAttribute('aria-pressed', 'true');
    expect(document.documentElement.getAttribute('data-theme')).toBe('cobalt');
    expect(document.documentElement.classList.contains('dark')).toBe(false);
    expect(screen.getByTestId('perspective-wireframe-canvas')).toBeInTheDocument();

    // Switch back to Blueprint Light
    const lightBtn = screen.getByTestId('theme-option-light');
    fireEvent.click(lightBtn);
    expect(lightBtn).toHaveAttribute('aria-pressed', 'true');
    expect(document.documentElement.getAttribute('data-theme')).toBe('light');
    expect(screen.getByTestId('ascii-bytestream-canvas')).toBeInTheDocument();
    await waitFor(() => expect(screen.getByTestId('gateway-health-pill')).toBeInTheDocument());
  });

  it('enforces exactly one H1 heading on every active Studio tab', async () => {
    const { container } = render(<App />);
    expect(container.querySelectorAll('h1')).toHaveLength(1);

    for (const tabName of [/Tokens/i, /QA Critic/i, /Agent Flow/i, /Skills Gate/i, /Workbench/i]) {
      fireEvent.click(screen.getByRole('tab', { name: tabName }));
      await waitFor(() => {
        expect(container.querySelectorAll('h1')).toHaveLength(1);
      });
    }
  });

  it('renders deterministic ScrambleTelemetryTag with fixed width and instant resolution under reduced motion', () => {
    render(<ScrambleTelemetryTag label="32B ARENA" data-testid="tag-arena" />);
    const tag = screen.getByTestId('tag-arena');
    expect(tag).toHaveAttribute('data-resolved-label', '32B ARENA');
    expect(tag.textContent).toContain('32B ARENA');
    expect(tag.style.minWidth).toBe('13ch');
  });

  it('renders TelemetryOdometer with honest offline fallback (—) and tabular numeric output', () => {
    const { rerender } = render(<TelemetryOdometer value={null} offlineLabel="— (offline)" />);
    expect(screen.getByText('— (offline)')).toBeInTheDocument();

    rerender(<TelemetryOdometer value={4426} suffix=" records" />);
    expect(screen.getByText('4,426 records')).toBeInTheDocument();
  });

  it('tracks input value, focus beam caret, and accessible label in BeamCommandInput', () => {
    const onChange = vi.fn();
    render(
      <BeamCommandInput
        id="probe-cmd"
        label="Probe target URL"
        value=""
        onChange={onChange}
        placeholder="https://example.org"
      />,
    );
    const input = screen.getByLabelText('Probe target URL');
    expect(screen.queryByTestId('beam-caret-indicator')).not.toBeInTheDocument();

    fireEvent.focus(input);
    expect(screen.getByTestId('beam-caret-indicator')).toBeInTheDocument();

    fireEvent.change(input, { target: { value: 'https://athena.dev' } });
    expect(onChange).toHaveBeenCalledWith('https://athena.dev');

    fireEvent.blur(input);
    expect(screen.queryByTestId('beam-caret-indicator')).not.toBeInTheDocument();
  });

  it('switches agent setup protocols (MCP / CLI / cURL / Skill), toggles preview, and confirms copy', async () => {
    const writeText = vi.fn().mockResolvedValue(undefined);
    Object.defineProperty(navigator, 'clipboard', {
      configurable: true,
      value: { writeText },
    });

    render(<AgentSetupBar />);

    fireEvent.click(screen.getByRole('button', { name: 'CLI' }));
    fireEvent.click(screen.getByRole('button', { name: /Inspect agent setup snippet/i }));
    const preview = screen.getByTestId('agent-setup-preview');
    expect(preview.textContent).toContain('athena extract');

    fireEvent.click(screen.getByTestId('agent-setup-copy-btn'));
    await waitFor(() => expect(screen.getByText('Copied')).toBeInTheDocument());
    expect(writeText).toHaveBeenCalledWith(expect.stringContaining('athena extract'));
  });

  it('renders intrinsic-dimension zero-CLS procedural art canvases and aria-hidden 5x5 dot-matrix icons', () => {
    const { container } = render(
      <div>
        <AsciiByteStreamCanvas theme="light" />
        <PerspectiveWireframeCanvas />
        <DotIconSearch />
        <DotIconExtract />
        <DotIconTokens />
        <DotIconQa />
        <DotIconFlow />
        <DotIconSkills />
      </div>,
    );

    const asciiCanvas = screen.getByTestId('ascii-bytestream-canvas');
    expect(asciiCanvas).toHaveAttribute('width', '1200');
    expect(asciiCanvas).toHaveAttribute('height', '420');
    expect(asciiCanvas).toHaveAttribute('aria-hidden', 'true');

    const wireframeCanvas = screen.getByTestId('perspective-wireframe-canvas');
    expect(wireframeCanvas).toHaveAttribute('width', '1200');
    expect(wireframeCanvas).toHaveAttribute('height', '420');
    expect(wireframeCanvas).toHaveAttribute('aria-hidden', 'true');

    const svgs = container.querySelectorAll('svg');
    expect(svgs.length).toBe(6);
    for (const svg of svgs) {
      expect(svg).toHaveAttribute('aria-hidden', 'true');
    }
  });

  it('blocks unsafe Image URLs resolved via dataModelUpdate appearing after surfaceUpdate in A2UI', () => {
    const payload = [
      { beginRendering: { surfaceId: 'late-dm', root: 'img1' } },
      {
        surfaceUpdate: {
          surfaceId: 'late-dm',
          components: [{ id: 'img1', component: { Image: { url: { path: '/avatar' } } } }],
        },
      },
      {
        dataModelUpdate: {
          surfaceId: 'late-dm',
          contents: [{ key: 'avatar', valueString: 'file:///etc/passwd' }],
        },
      },
    ];
    const res = validateA2uiSurfaceMessages(payload);
    expect(res.valid).toBe(false);
    expect(res.rejections.some((r) => r.code === 'A2UI_UNSAFE_IMAGE_URL')).toBe(true);
  });

  it('restores native caret during IME composition and text selection in BeamCommandInput', () => {
    const onChange = vi.fn();
    render(
      <BeamCommandInput
        id="ime-probe"
        label="IME target URL"
        value="https://example.org/"
        onChange={onChange}
        placeholder="https://example.org/"
      />,
    );
    const input = screen.getByLabelText('IME target URL') as HTMLInputElement;
    fireEvent.focus(input);
    expect(screen.getByTestId('beam-caret-indicator')).toBeInTheDocument();
    expect(input.className).toContain('caret-transparent');

    fireEvent.compositionStart(input);
    expect(screen.queryByTestId('beam-caret-indicator')).not.toBeInTheDocument();
    expect(input.className).not.toContain('caret-transparent');

    fireEvent.compositionEnd(input);
    expect(screen.getByTestId('beam-caret-indicator')).toBeInTheDocument();

    act(() => {
      input.setSelectionRange(0, 5);
      fireEvent.select(input);
    });
    expect(screen.queryByTestId('beam-caret-indicator')).not.toBeInTheDocument();
  });

  it('renders aaeJsonl (not markdown) when Extract HTML is executed in AAE/1 format', async () => {
    const mockAae = '{"type":"meta","version":"aae/1","source_url":"https://example.org/"}';
    vi.stubGlobal(
      'fetch',
      vi.fn().mockImplementation(async (input: RequestInfo | URL) => {
        const url = String(input);
        if (url.includes('/v2/extract')) {
          return {
            ok: true,
            headers: new Headers({ 'content-type': 'application/json' }),
            json: async () => ({
              success: true,
              data: {
                markdown: '# Should Not Show Markdown',
                aaeJsonl: mockAae,
                metadata: { parserBackend: 'html5ever', statusCode: 200 },
              },
            }),
          };
        }
        return {
          ok: true,
          headers: new Headers({ 'content-type': 'application/json' }),
          json: async () => ({ success: false, gatewayOffline: true }),
        };
      }),
    );

    render(<App />);
    fireEvent.click(screen.getByRole('button', { name: /Extract HTML/i }));
    fireEvent.click(screen.getByRole('button', { name: 'AAE/1' }));
    fireEvent.click(screen.getByRole('button', { name: /Run Extraction/i }));

    await waitFor(() => {
      const pre = screen.getByLabelText('Projected extraction output');
      expect(pre.textContent).toContain('"version":"aae/1"');
      expect(pre.textContent).not.toContain('Should Not Show Markdown');
    });
  });

  it('displays honest offline telemetry (— (offline)) without fabricated hashes when gateway is offline', async () => {
    render(<App />);
    await waitFor(() => {
      const offlineMarkers = screen.getAllByText('— (offline)');
      expect(offlineMarkers.length).toBeGreaterThanOrEqual(3);
    });
    expect(screen.queryByText(/8f4c19a2d3e07b61/i)).not.toBeInTheDocument();
  });

  it('bundles SIL OFL 1.1 Vietnamese WOFF2 subsets with exact unicode-range splitting and zero eager preload on Latin pages', () => {
    const root = process.cwd();
    const tokensCss = fs.readFileSync(path.join(root, 'src/styles/tokens.css'), 'utf8');
    const indexHtml = fs.readFileSync(path.join(root, 'index.html'), 'utf8');
    const oflNotice = fs.readFileSync(path.join(root, 'public/fonts/OFL-NOTICE.txt'), 'utf8');
    const viRange =
      'U+0102-0103, U+0110-0111, U+0128-0129, U+0168-0169, U+01A0-01A1, U+01AF-01B0, U+0300-0301, U+0303-0304, U+0308-0309, U+0323, U+0329, U+1EA0-1EF9, U+20AB';

    expect(tokensCss).toContain('/fonts/ibm-plex-sans-vietnamese-normal-400-700.woff2');
    expect(tokensCss).toContain('/fonts/jetbrains-mono-vietnamese-normal-400-600.woff2');
    expect(tokensCss.split(viRange).length - 1).toBe(2);

    // Vietnamese @font-face rules must precede Latin rules so overlapping combining marks resolve to Latin on Latin-only pages
    expect(tokensCss.indexOf('/fonts/ibm-plex-sans-vietnamese-normal-400-700.woff2')).toBeLessThan(
      tokensCss.indexOf('/fonts/ibm-plex-sans-latin-normal-400-700.woff2'),
    );
    expect(tokensCss.indexOf('/fonts/jetbrains-mono-vietnamese-normal-400-600.woff2')).toBeLessThan(
      tokensCss.indexOf('/fonts/jetbrains-mono-latin-normal-400-600.woff2'),
    );

    // Latin-only pages must not eagerly preload Vietnamese font subsets
    expect(indexHtml).not.toContain('vietnamese');
    expect(oflNotice).toContain('Vietnamese');
    expect(oflNotice).toContain('SIL OFL 1.1');

    // Verify genuine wOF2 magic bytes for both Vietnamese subsets
    for (const file of [
      'public/fonts/ibm-plex-sans-vietnamese-normal-400-700.woff2',
      'public/fonts/jetbrains-mono-vietnamese-normal-400-600.woff2',
    ]) {
      const buf = fs.readFileSync(path.join(root, file));
      expect(buf.subarray(0, 4).toString('ascii')).toBe('wOF2');
      expect(buf.byteLength).toBeGreaterThan(2048);
    }
  });

  it('preserves zero-CLS header geometry with single-node backend telemetry and full-width centered badges across live hydration', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn().mockImplementation(async (input: RequestInfo | URL) => {
        if (String(input).includes('/v2/health')) {
          return {
            ok: true,
            headers: new Headers({ 'content-type': 'application/json' }),
            json: async () => ({
              success: true,
              status: 'ok',
              version: '0.1.0',
              uptime_ms: 42,
              parser_backend: 'html5ever',
              tls_backend: 'aws-lc-rs',
              active_connections: 1,
              max_connections: 64,
            }),
          };
        }
        return {
          ok: true,
          headers: new Headers({ 'content-type': 'application/json' }),
          json: async () => ({ success: false, gatewayOffline: true }),
        };
      }),
    );

    render(<App />);

    const telemetry = screen.getByTestId('header-backend-telemetry');
    expect(telemetry.className).toContain('h-[17px]');
    expect(telemetry.className).toContain('leading-[17px]');
    expect(telemetry.className).toContain('min-w-[22ch]');
    expect(telemetry.childNodes).toHaveLength(1);
    expect(telemetry.childNodes[0].nodeType).toBe(Node.TEXT_NODE);

    const pill = screen.getByTestId('gateway-health-pill');
    const pillInnerBefore = pill.querySelector('span');
    expect(pillInnerBefore?.textContent).toBe('DEMO / OFFLINE');

    const statusTag = screen.getByTestId('corner-telemetry-status');
    const statusInnerBefore = statusTag.querySelector('span[aria-hidden="true"]');
    expect(statusInnerBefore?.textContent).toBe('[ DEMO MODE ]');

    await waitFor(() => {
      expect(telemetry.textContent).toBe('html5ever · aws-lc-rs');
    });
    expect(telemetry.childNodes).toHaveLength(1);
    expect(telemetry.childNodes[0].nodeType).toBe(Node.TEXT_NODE);

    expect(pill.className).toContain('w-[144px]');
    const pillInnerAfter = pill.querySelector('span');
    expect(pillInnerAfter).not.toBeNull();
    expect(pillInnerAfter).not.toBe(pillInnerBefore);
    expect(pillInnerAfter?.className).toContain('w-full');
    expect(pillInnerAfter?.className).toContain('text-center');
    expect(pillInnerAfter?.textContent).toBe('LIVE · aws-lc-rs');

    const statusInnerAfter = statusTag.querySelector('span[aria-hidden="true"]');
    expect(statusInnerAfter).not.toBeNull();
    expect(statusInnerAfter).not.toBe(statusInnerBefore);
    expect(statusInnerAfter?.className).toContain('w-full');
    expect(statusInnerAfter?.className).toContain('text-center');
    expect(statusInnerAfter?.textContent).toBe('[ 200 OK ]');
    expect(statusInnerAfter?.childNodes).toHaveLength(1);
  });

  it('allows technical docs prose mentioning javascript:/onerror= in dataModelUpdate while blocking prop/URL XSS', () => {
    const validProse = validateA2uiSurfaceMessages([
      { beginRendering: { surfaceId: 'docs-1', root: 'card-1' } },
      {
        surfaceUpdate: {
          surfaceId: 'docs-1',
          components: [
            { id: 'card-1', component: { Card: { child: 'code-1' } } },
            { id: 'code-1', component: { Code: { text: { path: '/doc/summary' } } } },
          ],
        },
      },
      {
        dataModelUpdate: {
          surfaceId: 'docs-1',
          contents: [
            {
              key: 'doc',
              valueMap: [
                {
                  key: 'summary',
                  valueString: 'Avoid javascript:alert(1) URLs and onerror= handlers in templates.',
                },
              ],
            },
          ],
        },
      },
    ]);
    expect(validProse.valid).toBe(true);
    expect(validProse.rejections).toHaveLength(0);

    const blockedUrlKey = validateA2uiSurfaceMessages([
      { beginRendering: { surfaceId: 'xss-url', root: 't1' } },
      {
        surfaceUpdate: {
          surfaceId: 'xss-url',
          components: [{ id: 't1', component: { Text: { text: { path: '/doc/sourceUrl' } } } }],
        },
      },
      {
        dataModelUpdate: {
          surfaceId: 'xss-url',
          contents: [
            {
              key: 'doc',
              valueMap: [{ key: 'sourceUrl', valueString: 'javascript:alert(1)' }],
            },
          ],
        },
      },
    ]);
    expect(blockedUrlKey.valid).toBe(false);
    expect(blockedUrlKey.rejections.some((r) => r.code === 'A2UI_XSS_PAYLOAD_REJECTED')).toBe(true);

    // Valid standard-order bound Image (surfaceUpdate before dataModelUpdate) must pass
    const validBoundImg = validateA2uiSurfaceMessages([
      { beginRendering: { surfaceId: 'img-ok', root: 'img-1' } },
      {
        surfaceUpdate: {
          surfaceId: 'img-ok',
          components: [
            { id: 'img-1', component: { Image: { url: { path: '/doc/heroUrl' }, alt: 'Hero' } } },
          ],
        },
      },
      {
        dataModelUpdate: {
          surfaceId: 'img-ok',
          contents: [
            { key: 'doc', valueMap: [{ key: 'heroUrl', valueString: 'https://example.com/hero.png' }] },
          ],
        },
      },
    ]);
    expect(validBoundImg.valid).toBe(true);
    expect(validBoundImg.rejections).toHaveLength(0);

    // `value` carrier and nested `valueMap` under URL keys must be rejected
    const valueCarrier = validateA2uiSurfaceMessages([
      { beginRendering: { surfaceId: 'xss-val', root: 't1' } },
      {
        surfaceUpdate: {
          surfaceId: 'xss-val',
          components: [{ id: 't1', component: { Text: { text: { path: '/doc/sourceUrl' } } } }],
        },
      },
      {
        dataModelUpdate: {
          surfaceId: 'xss-val',
          contents: [
            { key: 'doc', valueMap: [{ key: 'sourceUrl', value: 'javascript:alert(1)' }] },
          ],
        },
      },
    ]);
    expect(valueCarrier.valid).toBe(false);

    const nestedUrlMap = validateA2uiSurfaceMessages([
      { beginRendering: { surfaceId: 'xss-nested', root: 't1' } },
      {
        surfaceUpdate: {
          surfaceId: 'xss-nested',
          components: [{ id: 't1', component: { Text: { text: { path: '/doc/url/primary' } } } }],
        },
      },
      {
        dataModelUpdate: {
          surfaceId: 'xss-nested',
          contents: [
            {
              key: 'doc',
              valueMap: [
                { key: 'url', valueMap: [{ key: 'primary', valueString: 'javascript:alert(1)' }] },
              ],
            },
          ],
        },
      },
    ]);
    expect(nestedUrlMap.valid).toBe(false);

    // Bound Image/Button resolving to unsafe URL via non-URL key name must be rejected
    const boundUnsafeAction = validateA2uiSurfaceMessages([
      { beginRendering: { surfaceId: 'xss-bind', root: 'b1' } },
      {
        surfaceUpdate: {
          surfaceId: 'xss-bind',
          components: [{ id: 'b1', component: { Button: { label: 'Go', action: { path: '/doc/note' } } } }],
        },
      },
      {
        dataModelUpdate: {
          surfaceId: 'xss-bind',
          contents: [
            { key: 'doc', valueMap: [{ key: 'note', valueString: 'javascript:alert(1)' }] },
          ],
        },
      },
    ]);
    expect(boundUnsafeAction.valid).toBe(false);
    expect(boundUnsafeAction.rejections.some((r) => r.code === 'A2UI_XSS_PAYLOAD_REJECTED')).toBe(true);
  });

  it('wires VisualQaView Run Visual Diff to real POST /v2/design/diff and updates SSIM/bboxes', async () => {
    const fetchMock = vi.fn().mockImplementation(async (url: string) => {
      if (url === '/v2/design/diff') {
        return {
          ok: true,
          headers: new Headers({ 'content-type': 'application/json' }),
          json: async () => ({
            success: true,
            width: 32,
            height: 32,
            totalPixels: 1024,
            diffPixels: 64,
            aaPixels: 0,
            mismatchRatio: 0.0625,
            mismatchPercent: 6.25,
            ssim: 0.9123,
            boundingBoxes: [{ x: 4, y: 6, width: 8, height: 8, changed_pixels: 64 }],
          }),
        };
      }
      return {
        ok: true,
        headers: new Headers({ 'content-type': 'application/json' }),
        json: async () => ({ success: false, gatewayOffline: true }),
      };
    });
    vi.stubGlobal('fetch', fetchMock);

    const direct = await runDesignDiff(createProbeDiffPair());
    expect(direct.mode).toBe('live');
    expect(direct.data.ssim).toBeCloseTo(0.9123, 4);
    expect(direct.data.boundingBoxes).toHaveLength(1);

    render(<VisualQaView theme="light" />);
    const btn = screen.getByTestId('run-visual-diff-button');
    fireEvent.click(btn);
    expect(await screen.findByText(/SSIM 0\.9123/i)).toBeInTheDocument();
    expect(fetchMock).toHaveBeenCalledWith(
      '/v2/design/diff',
      expect.objectContaining({ method: 'POST' }),
    );
  });

  it('auto-detects Tauri v2 IPC (__TAURI_INTERNALS__.invoke) and bypasses browser fetch', async () => {
    const fetchSpy = vi.fn();
    vi.stubGlobal('fetch', fetchSpy);
    const invokeSpy = vi.fn().mockResolvedValue({
      status: 200,
      ok: true,
      contentType: 'application/json',
      body: JSON.stringify({
        success: true,
        status: 'ok',
        version: '0.1.0',
        uptime_ms: 42,
        parser_backend: 'html5ever',
        tls_backend: 'rustls-aws-lc',
      }),
    });
    (window as unknown as { __TAURI_INTERNALS__?: { invoke: typeof invokeSpy } }).__TAURI_INTERNALS__ = {
      invoke: invokeSpy,
    };

    try {
      expect(isTauriDesktopRuntime()).toBe(true);
      const res = await fetchGatewayHealth();
      expect(res.mode).toBe('live');
      expect(res.data.status).toBe('ok');
      expect(invokeSpy).toHaveBeenCalledWith(
        'athena_gateway_request',
        expect.objectContaining({
          request: expect.objectContaining({ method: 'GET', path: '/v2/health' }),
        }),
      );
      expect(fetchSpy).not.toHaveBeenCalled();
    } finally {
      delete (window as unknown as { __TAURI_INTERNALS__?: unknown }).__TAURI_INTERNALS__;
    }
  });

  it('wave6 honest QA failure: never fakes passed=true or demo ledger when /v2/qa/run fails', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn().mockRejectedValue(new Error('ECONNREFUSED')),
    );
    const res = await runQaStaticCheck('<main><h1>Test</h1></main>');
    expect(res.data.success).toBe(false);
    expect(res.data.passed).toBe(false);
    expect(res.data.gatewayOffline).toBe(true);
    expect(res.data.ledgerEntry).toBeUndefined();
    expect(res.data.blockingReasons?.length).toBeGreaterThan(0);
  });

  it('wave6 VisualQaView surfaces honest offline/error banner when audit succeeds but QA fails', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn().mockImplementation(async (input: RequestInfo | URL) => {
        const u = String(input);
        if (u.includes('/v2/design/audit')) {
          return {
            ok: true,
            headers: new Headers({ 'content-type': 'application/json' }),
            json: async () => ({
              success: true,
              summary: { error_count: 0, warning_count: 0, total_diagnostics: 0 },
              scorecard: { composite_score: 98, categories: {} },
              diagnostics: [],
            }),
          };
        }
        return {
          ok: false,
          status: 503,
          headers: new Headers({ 'content-type': 'application/json' }),
          json: async () => ({ success: false, error: { code: 'UNAVAILABLE', message: 'qa down' } }),
        };
      }),
    );
    const modeSpy = vi.fn();
    render(<VisualQaView theme="light" onModeDetected={modeSpy} />);
    fireEvent.click(screen.getByRole('button', { name: /Run Audit \+ Critic/i }));
    expect(await screen.findByText(/qa verification failed|gateway offline/i)).toBeInTheDocument();
    expect(modeSpy).toHaveBeenCalledWith('demo');
  });

  it('wave6 DesignTokensView renders real backend SearchHit fields (record_index, subtitle, stack_name)', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn().mockImplementation(async (input: RequestInfo | URL) => {
        const u = String(input);
        if (u.includes('/v2/design/kb')) {
          return {
            ok: true,
            headers: new Headers({ 'content-type': 'application/json' }),
            json: async () => ({
              success: true,
              phase: 'phase2',
              query: 'telemetry',
              counts: { styles: 1, palettes: 1, typography: 1, ui_reasoning: 1, ux_guidelines: 1, icons: 1, charts: 1, products: 1, landing_patterns: 1, stacks: 1, total_records: 10 },
              hits: [
                {
                  category: 'styles',
                  record_index: 42,
                  title: 'Swiss Telemetry Grid',
                  subtitle: 'High-contrast 1px hairline blueprint',
                  stack_name: 'react-vite',
                  score: 11.25,
                },
              ],
              bundle: {
                style_id: 'swiss',
                style_name: 'Swiss Telemetry Grid',
                palette_product: 'Infra',
                font_pairing_name: 'IBM Plex Sans',
                tokens_json: '{}',
                tailwind_css: '',
                design_md: '# Swiss',
              },
            }),
          };
        }
        return {
          ok: true,
          headers: new Headers({ 'content-type': 'application/json' }),
          json: async () => ({ success: false, gatewayOffline: true }),
        };
      }),
    );
    render(<DesignTokensView />);
    fireEvent.click(screen.getByRole('button', { name: /query|search|synthesize/i }));
    expect(await screen.findByText(/High-contrast 1px hairline blueprint/i)).toBeInTheDocument();
    expect(screen.getByText(/react-vite/i)).toBeInTheDocument();
  });

  it('wave6 A2UI 20-widget parity accepts all 20 widgets and rejects legacy __defineGetter__', () => {
    const twenty = [
      'AudioPlayer', 'Badge', 'Button', 'Card', 'CheckBox', 'Code', 'Column',
      'DateTimeInput', 'Divider', 'Icon', 'Image', 'List', 'Modal',
      'MultipleChoice', 'Row', 'Slider', 'Tabs', 'Text', 'TextField', 'Video',
    ];
    expect(ALLOWED_A2UI_COMPONENTS.size).toBe(20);
    for (const w of twenty) {
      expect(ALLOWED_A2UI_COMPONENTS.has(w as never)).toBe(true);
    }
    const msgs = [
      {
        surfaceUpdate: {
          surfaceId: 's-all',
          components: [
            { id: 'root', component: { Column: { children: { explicitList: twenty.map((_, i) => `c${i}`) } } } },
            ...twenty.map((t, i) => ({
              id: `c${i}`,
              component: { [t]: t === 'Image' ? { url: 'https://example.org/a.png', alt: 'ok' } : { text: t, label: t } },
            })),
          ],
        },
      },
      { beginRendering: { surfaceId: 's-all', root: 'root' } },
    ];
    const ok = validateA2uiSurfaceMessages(msgs);
    expect(ok.valid).toBe(true);
    expect(ok.rejections).toHaveLength(0);

    const bad = validateA2uiSurfaceMessages([
      {
        dataModelUpdate: {
          surfaceId: 's-bad',
          contents: [{ key: '__defineGetter__', valueString: 'x' }],
        },
      },
    ]);
    expect(bad.valid).toBe(false);
  });

  it('rev3 blocks backslash URLs, onClick2, and allows unchecking pre-checked CheckBox', async () => {
    const bs = validateA2uiSurfaceMessages([
      {
        surfaceUpdate: {
          surfaceId: 's-bs',
          components: [
            { id: 'root', component: { Button: { label: 'go', url: '/\\evil.example/x' } } },
          ],
        },
      },
      { beginRendering: { surfaceId: 's-bs', root: 'root' } },
    ]);
    expect(bs.valid).toBe(false);

    const bs2 = validateA2uiSurfaceMessages([
      {
        surfaceUpdate: {
          surfaceId: 's-bs2',
          components: [
            { id: 'root', component: { Button: { label: 'go', url: '\\\\evil.example/x' } } },
          ],
        },
      },
      { beginRendering: { surfaceId: 's-bs2', root: 'root' } },
    ]);
    expect(bs2.valid).toBe(false);

    const oc2 = validateA2uiSurfaceMessages([
      {
        dataModelUpdate: {
          surfaceId: 's-oc2',
          contents: [{ key: 'onClick2', valueString: 'alert(1)' }],
        },
      },
    ]);
    expect(oc2.valid).toBe(false);

    const cbMessages = [
      {
        surfaceUpdate: {
          surfaceId: 's-cb',
          components: [
            { id: 'cb1', component: { CheckBox: { label: 'Accept terms', checked: true } } },
          ],
        },
      },
      { beginRendering: { surfaceId: 's-cb', root: 'cb1' } },
    ];
    expect(validateA2uiSurfaceMessages(cbMessages).valid).toBe(true);
    const { getByRole } = render(<A2uiRenderer messages={cbMessages} />);
    const cb = getByRole('checkbox', { name: 'Accept terms' }) as HTMLInputElement;
    expect(cb.checked).toBe(true);
    fireEvent.click(cb);
    expect(cb.checked).toBe(false);
    fireEvent.click(cb);
    expect(cb.checked).toBe(true);
  });

  it('hardens Tauri WebView CSP with strict navigation directives and loopback restricted to connect-src', () => {
    const confPath = path.join(process.cwd(), 'src-tauri', 'tauri.conf.json');
    const conf = JSON.parse(fs.readFileSync(confPath, 'utf8')) as {
      app?: { security?: { csp?: string } };
    };
    const csp = conf.app?.security?.csp ?? '';
    expect(csp.length).toBeGreaterThan(0);

    const directives = new Map<string, string>();
    for (const raw of csp.split(';')) {
      const part = raw.trim();
      if (!part) continue;
      const spaceIdx = part.indexOf(' ');
      const name = spaceIdx === -1 ? part : part.slice(0, spaceIdx);
      const value = spaceIdx === -1 ? '' : part.slice(spaceIdx + 1).trim();
      directives.set(name, value);
    }

    expect(directives.get('default-src')).toBe("'self'");
    expect(directives.get('connect-src')).toContain('http://127.0.0.1:*');
    expect(directives.get('connect-src')).toContain('ws://127.0.0.1:*');
    expect(directives.get('script-src')).toBe("'self'");
    expect(directives.get('object-src')).toBe("'none'");
    expect(directives.get('base-uri')).toBe("'none'");
    expect(directives.get('form-action')).toBe("'none'");
    expect(directives.get('frame-ancestors')).toBe("'none'");

    for (const restricted of ['default-src', 'script-src', 'frame-src', 'img-src', 'font-src']) {
      expect(directives.get(restricted) ?? '').not.toContain('http://127.0.0.1:*');
      expect(directives.get(restricted) ?? '').not.toContain('ws://127.0.0.1:*');
    }
  });
});
