import React, { Suspense, useCallback, useEffect, useState } from 'react';
import { Tabs as BaseTabs } from '@base-ui/react/tabs';
import { RefreshCw } from 'lucide-react';
import { DEMO_HEALTH } from './lib/demo-data';
import { fetchGatewayHealth } from './lib/gateway';
import { STUDIO_THEMES, toBinaryChartTheme, type StudioTheme } from './lib/theme';
import type { GatewayMode, HealthResponse } from './lib/types';
import { BlueprintBadge, cn } from './components/ui/primitives';
import {
  AthenaEmblemSvg,
  DotIconFlow,
  DotIconQa,
  DotIconSearch,
  DotIconSkills,
  DotIconTokens,
} from './components/art/DotMatrixIcons';
import { WorkbenchView } from './components/views/WorkbenchView';

const LazyDesignTokensView = React.lazy(() =>
  import('./components/views/DesignTokensView').then((m) => ({ default: m.DesignTokensView })),
);
const LazyVisualQaView = React.lazy(() =>
  import('./components/views/VisualQaView').then((m) => ({ default: m.VisualQaView })),
);
const LazyAgentFlowView = React.lazy(() =>
  import('./components/views/AgentFlowView').then((m) => ({ default: m.AgentFlowView })),
);
const LazySkillsGateView = React.lazy(() =>
  import('./components/views/SkillsGateView').then((m) => ({ default: m.SkillsGateView })),
);

type StudioTab = 'workbench' | 'tokens' | 'qa' | 'flow' | 'skills';

const TAB_ITEMS: Array<{
  id: StudioTab;
  label: string;
  shortLabel: string;
  Icon: React.ComponentType<{ className?: string }>;
}> = [
  { id: 'workbench', label: 'Workbench / Extract', shortLabel: 'Workbench', Icon: DotIconSearch },
  { id: 'tokens', label: 'Design Tokens', shortLabel: 'Tokens', Icon: DotIconTokens },
  { id: 'qa', label: 'Visual Diff & QA Critic', shortLabel: 'QA Critic', Icon: DotIconQa },
  { id: 'flow', label: 'Agent Flow & Canvas', shortLabel: 'Agent Flow', Icon: DotIconFlow },
  { id: 'skills', label: 'Skills & Security Gate', shortLabel: 'Skills Gate', Icon: DotIconSkills },
];

function getSystemTheme(): StudioTheme {
  if (typeof window !== 'undefined' && typeof window.matchMedia === 'function') {
    return window.matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light';
  }
  return 'light';
}

function ViewLoadingFallback({ label }: { label: string }) {
  return (
    <div
      role="status"
      aria-live="polite"
      className="elevated-sheet min-h-[320px] rounded-[4px] border border-[var(--border-hairline)] bg-[var(--bg-elevated)] p-6 flex items-center justify-center font-mono text-xs text-[var(--text-muted-mono)]"
    >
      Loading {label}...
    </div>
  );
}

export function App() {
  const [activeTab, setActiveTab] = useState<StudioTab>('workbench');
  const [theme, setTheme] = useState<StudioTheme>(getSystemTheme);
  const [manualThemePinned, setManualThemePinned] = useState(false);
  const [gatewayMode, setGatewayMode] = useState<GatewayMode>('demo');
  const [healthChecked, setHealthChecked] = useState(false);
  const [health, setHealth] = useState<HealthResponse>(DEMO_HEALTH);

  useEffect(() => {
    const root = document.documentElement;
    if (manualThemePinned) {
      root.setAttribute('data-theme', theme);
      root.classList.toggle('dark', theme === 'dark');
    } else {
      root.removeAttribute('data-theme');
      root.classList.toggle('dark', theme === 'dark');
    }
    const themeColorMeta = document.querySelector('meta[name="theme-color"]');
    if (themeColorMeta) {
      const activeMeta = STUDIO_THEMES.find((t) => t.id === theme);
      if (activeMeta) {
        themeColorMeta.setAttribute('content', activeMeta.canvasHex);
      }
    }
  }, [theme, manualThemePinned]);

  useEffect(() => {
    if (typeof window === 'undefined' || typeof window.matchMedia !== 'function') return;
    const mq = window.matchMedia('(prefers-color-scheme: dark)');
    const onChange = (e: MediaQueryListEvent) => {
      setManualThemePinned(false);
      setTheme(e.matches ? 'dark' : 'light');
    };
    mq.addEventListener('change', onChange);
    return () => mq.removeEventListener('change', onChange);
  }, []);

  const refreshHealth = useCallback(async () => {
    const res = await fetchGatewayHealth();
    setGatewayMode(res.mode);
    setHealth(res.data);
    setHealthChecked(true);
  }, []);

  useEffect(() => {
    void refreshHealth();
  }, [refreshHealth]);

  const handleSelectTheme = (next: StudioTheme) => {
    setManualThemePinned(true);
    if (next === 'dark') {
      setTheme((prev) => (prev === 'dark' ? 'light' : 'dark'));
      return;
    }
    setTheme(next);
  };

  const binaryChartTheme = toBinaryChartTheme(theme);

  return (
    <div className="min-h-[100dvh] blueprint-grid-bg text-[var(--text-primary)] flex flex-col min-w-0">
      <header className="stage-chrome border-b border-[var(--stage-border)] bg-[var(--bg-chrome)] backdrop-blur-md sticky top-0 z-30">
        <div className="max-w-7xl mx-auto px-3 sm:px-4 py-2 flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2.5 min-w-0">
            <div
              className="w-8 h-8 rounded-[4px] bg-[var(--stage-pill-active-bg)] text-[var(--stage-pill-active-ink)] flex items-center justify-center shrink-0"
              aria-hidden="true"
            >
              <AthenaEmblemSvg className="w-6 h-6" />
            </div>
            <div className="min-w-0">
              <div className="flex items-center gap-2">
                <span className="block h-[19px] sm:h-[20px] leading-[19px] sm:leading-[20px] text-[15px] sm:text-base font-semibold tracking-[-0.02em] text-[var(--stage-ink)] truncate">
                  Athena Blueprint Studio
                </span>
              </div>
              <p
                data-testid="header-backend-telemetry"
                className="font-mono text-[11px] leading-[17px] h-[17px] min-w-[22ch] text-[var(--stage-mono)] m-0 truncate"
              >
                {`${health.parser_backend || 'lexbor-simd'} · ${health.tls_backend || 'rustls'}`}
              </p>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-1.5 sm:gap-2 min-w-0">
            <BlueprintBadge
              tone={gatewayMode === 'live' ? 'pass' : 'warn'}
              data-testid="gateway-health-pill"
              className="w-[144px] justify-center"
            >
              <span
                key={`${gatewayMode}-${health.tls_backend || 'rustls'}`}
                className="block w-full text-center truncate"
              >
                {gatewayMode === 'live'
                  ? `LIVE · ${health.tls_backend || 'rustls'}`
                  : 'DEMO / OFFLINE'}
              </span>
            </BlueprintBadge>

            <button
              type="button"
              onClick={() => void refreshHealth()}
              aria-label="Re-check gateway health"
              className="studio-transition tactile-press inline-flex items-center justify-center gap-1.5 min-h-11 min-w-11 sm:min-h-9 sm:min-w-0 px-2.5 sm:px-3 rounded-[4px] border border-[var(--stage-border)] bg-transparent text-xs font-medium text-[var(--stage-ink)] hover:border-[var(--stage-accent)] cursor-pointer"
            >
              <RefreshCw className="w-3.5 h-3.5" aria-hidden="true" />
              <span className="hidden sm:inline">Health</span>
            </button>

            <div
              role="group"
              aria-label="Studio color theme"
              className="inline-flex items-center rounded-[4px] border border-[var(--stage-border)] bg-[var(--stage-surface)] p-0.5 gap-0.5"
            >
              {STUDIO_THEMES.map((item) => {
                const active = theme === item.id;
                const testId =
                  item.id === 'dark' ? 'theme-toggle-button' : `theme-option-${item.id}`;
                const ariaLabel =
                  item.id === 'dark' && active
                    ? 'Obsidian Dark theme active, activate to switch back to Blueprint Light'
                    : `Switch to ${item.label} theme`;
                return (
                  <button
                    key={item.id}
                    type="button"
                    data-testid={testId}
                    aria-pressed={active}
                    aria-label={ariaLabel}
                    onClick={() => handleSelectTheme(item.id)}
                    className={cn(
                      'studio-transition min-h-11 min-w-11 sm:min-h-8 sm:min-w-0 px-2 sm:px-2.5 rounded-[3px] text-xs font-medium cursor-pointer border-0 inline-flex items-center justify-center gap-1.5',
                      active
                        ? 'bg-[var(--stage-pill-active-bg)] text-[var(--stage-pill-active-ink)] font-semibold'
                        : 'bg-transparent text-[var(--stage-ink-muted)] hover:text-[var(--stage-ink)]',
                    )}
                  >
                    <span
                      aria-hidden="true"
                      className="hidden sm:inline-block w-2 h-2 rounded-full border border-current"
                      style={{ backgroundColor: item.canvasHex }}
                    />
                    <span>{item.shortLabel}</span>
                  </button>
                );
              })}
            </div>
          </div>
        </div>

        <BaseTabs.Root
          value={activeTab}
          onValueChange={(val) => setActiveTab(val as StudioTab)}
        >
          <div className="max-w-7xl mx-auto px-3 sm:px-4 border-t border-[var(--stage-border)] overflow-x-auto">
            <BaseTabs.List
              aria-label="Athena Studio Views"
              className="flex items-center gap-1 min-w-max"
            >
              {TAB_ITEMS.map(({ id, label, shortLabel, Icon }) => (
                <BaseTabs.Tab
                  key={id}
                  value={id}
                  className="studio-transition relative min-h-11 min-w-11 px-3 py-2 inline-flex items-center gap-2 text-xs sm:text-[13px] font-medium text-[var(--stage-ink-muted)] hover:text-[var(--stage-ink)] data-[active]:text-[var(--stage-ink)] data-[active]:font-semibold border-b-2 border-transparent data-[active]:border-[var(--stage-accent)] cursor-pointer whitespace-nowrap bg-transparent"
                >
                  <Icon className="w-3.5 h-3.5 shrink-0" />
                  <span className="hidden md:inline">{label}</span>
                  <span className="md:hidden">{shortLabel}</span>
                </BaseTabs.Tab>
              ))}
            </BaseTabs.List>
          </div>
        </BaseTabs.Root>
      </header>

      <main className="flex-1 max-w-7xl w-full mx-auto px-3 sm:px-4 py-5 min-w-0">
        <div key={activeTab} className="tab-panel-enter min-w-0">
          {activeTab === 'workbench' && (
            <WorkbenchView
              theme={theme}
              gatewayMode={gatewayMode}
              health={health}
              onModeDetected={setGatewayMode}
            />
          )}
          {activeTab === 'tokens' && (
            <Suspense fallback={<ViewLoadingFallback label="Design Tokens Registry" />}>
              <LazyDesignTokensView onModeDetected={setGatewayMode} />
            </Suspense>
          )}
          {activeTab === 'qa' && (
            <Suspense fallback={<ViewLoadingFallback label="Visual Diff & QA Critic" />}>
              <LazyVisualQaView
                theme={binaryChartTheme}
                studioTheme={theme}
                onModeDetected={setGatewayMode}
              />
            </Suspense>
          )}
          {activeTab === 'flow' && (
            <Suspense fallback={<ViewLoadingFallback label="Agent Flow & Canvas" />}>
              <LazyAgentFlowView theme={binaryChartTheme} studioTheme={theme} />
            </Suspense>
          )}
          {activeTab === 'skills' && (
            <Suspense fallback={<ViewLoadingFallback label="Skills & Security Gate" />}>
              <LazySkillsGateView onModeDetected={setGatewayMode} />
            </Suspense>
          )}
        </div>

        {healthChecked && gatewayMode === 'demo' && (
          <div
            role="status"
            className="stage-surface mt-4 rounded-[4px] border border-[var(--stage-border)] bg-[var(--stage-surface)] px-3.5 py-2.5 text-xs flex flex-wrap items-center justify-between gap-2"
          >
            <span className="text-[var(--stage-ink-muted)]">
              Gateway <code className="font-mono text-[var(--stage-ink)]">/v2/health</code>{' '}
              not detected on proxy upstream — displaying verified clean-room demo telemetry.
            </span>
            <span className="font-mono text-[11px] uppercase tracking-[0.04em] text-[var(--stage-accent)]">
              ZERO-ERROR OFFLINE FALLBACK
            </span>
          </div>
        )}
      </main>
    </div>
  );
}

export default App;
