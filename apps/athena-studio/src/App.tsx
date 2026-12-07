import React, { useCallback, useEffect, useState } from 'react';
import { Tabs as BaseTabs } from '@base-ui/react/tabs';
import { MotionConfig, motion } from 'motion/react';
import {
  Activity,
  Compass,
  GitBranch,
  Layers,
  Moon,
  RefreshCw,
  ShieldCheck,
  Sun,
} from 'lucide-react';
import { DEMO_HEALTH } from './lib/demo-data';
import { fetchGatewayHealth } from './lib/gateway';
import type { GatewayMode, HealthResponse } from './lib/types';
import { BlueprintBadge, BlueprintButton } from './components/ui/primitives';
import { WorkbenchView } from './components/views/WorkbenchView';
import { DesignTokensView } from './components/views/DesignTokensView';
import { VisualQaView } from './components/views/VisualQaView';
import { AgentFlowView } from './components/views/AgentFlowView';
import { SkillsGateView } from './components/views/SkillsGateView';

type StudioTab = 'workbench' | 'tokens' | 'qa' | 'flow' | 'skills';

const TAB_ITEMS: Array<{
  id: StudioTab;
  label: string;
  shortLabel: string;
  Icon: React.ComponentType<{ className?: string; 'aria-hidden'?: boolean | 'true' | 'false' }>;
}> = [
  { id: 'workbench', label: 'Workbench / Extract', shortLabel: 'Workbench', Icon: Compass },
  { id: 'tokens', label: 'Design Tokens', shortLabel: 'Tokens', Icon: Layers },
  { id: 'qa', label: 'Visual Diff & QA Critic', shortLabel: 'QA Critic', Icon: Activity },
  { id: 'flow', label: 'Agent Flow & Canvas', shortLabel: 'Agent Flow', Icon: GitBranch },
  { id: 'skills', label: 'Skills & Security Gate', shortLabel: 'Skills Gate', Icon: ShieldCheck },
];

function getSystemTheme(): 'light' | 'dark' {
  if (typeof window !== 'undefined' && typeof window.matchMedia === 'function') {
    return window.matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light';
  }
  return 'light';
}

export function App() {
  const [activeTab, setActiveTab] = useState<StudioTab>('workbench');
  const [theme, setTheme] = useState<'light' | 'dark'>(getSystemTheme);
  const [manualThemePinned, setManualThemePinned] = useState(false);
  const [gatewayMode, setGatewayMode] = useState<GatewayMode>('demo');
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
  }, []);

  useEffect(() => {
    void refreshHealth();
  }, [refreshHealth]);

  const handleToggleTheme = () => {
    setManualThemePinned(true);
    setTheme((prev) => (prev === 'dark' ? 'light' : 'dark'));
  };

  return (
    <MotionConfig reducedMotion="user">
      <div className="min-h-screen blueprint-grid-bg text-[var(--text-primary)] flex flex-col min-w-0">
        <header className="border-b border-[var(--border-hairline)] bg-[var(--bg-elevated)] sticky top-0 z-20">
          <div className="max-w-7xl mx-auto px-4 py-3 flex flex-wrap items-center justify-between gap-3">
            <div className="flex items-center gap-3 min-w-0">
              <div
                className="w-8 h-8 rounded-sm bg-[var(--accent-primary)] text-[var(--accent-ink)] font-mono font-bold text-sm flex items-center justify-center shrink-0"
                aria-hidden="true"
              >
                A4
              </div>
              <div className="min-w-0">
                <h1 className="text-lg sm:text-xl font-semibold tracking-tight text-[var(--text-primary)] m-0 leading-tight">
                  Athena Blueprint Studio
                </h1>
                <p className="font-mono text-xs text-[var(--text-secondary)] m-0 truncate">
                  CLEAN-ROOM ARCHITECTURAL WORKBENCH · {health.parser_backend || 'lexbor-simd'}
                </p>
              </div>
            </div>

            <div className="flex flex-wrap items-center gap-2 shrink-0">
              <BlueprintBadge
                tone={gatewayMode === 'live' ? 'pass' : 'warn'}
                data-testid="gateway-health-pill"
              >
                {gatewayMode === 'live'
                  ? `LIVE · ${health.tls_backend || 'rustls'}`
                  : 'DEMO / GATEWAY OFFLINE'}
              </BlueprintBadge>

              <BlueprintButton
                size="sm"
                onClick={() => void refreshHealth()}
                aria-label="Re-check gateway health"
              >
                <RefreshCw className="w-3.5 h-3.5" aria-hidden="true" />
                <span className="hidden sm:inline">Health</span>
              </BlueprintButton>

              <BlueprintButton
                size="sm"
                onClick={handleToggleTheme}
                aria-pressed={theme === 'dark'}
                aria-label={`Switch to ${theme === 'dark' ? 'light' : 'dark'} theme`}
                data-testid="theme-toggle-button"
              >
                {theme === 'dark' ? (
                  <Sun className="w-3.5 h-3.5" aria-hidden="true" />
                ) : (
                  <Moon className="w-3.5 h-3.5" aria-hidden="true" />
                )}
                <span>{theme === 'dark' ? 'Light' : 'Dark'}</span>
              </BlueprintButton>
            </div>
          </div>

          <BaseTabs.Root
            value={activeTab}
            onValueChange={(val) => setActiveTab(val as StudioTab)}
          >
            <div className="max-w-7xl mx-auto px-4 border-t border-[var(--border-hairline)]">
              <BaseTabs.List
                aria-label="Athena Studio Views"
                className="flex flex-wrap sm:flex-nowrap items-center gap-1 py-1.5"
              >
                {TAB_ITEMS.map(({ id, label, shortLabel, Icon }) => (
                  <BaseTabs.Tab
                    key={id}
                    value={id}
                    className="studio-transition min-h-10 px-2.5 sm:px-3 py-1.5 rounded-sm inline-flex items-center gap-1.5 text-xs sm:text-sm font-medium text-[var(--text-secondary)] hover:text-[var(--text-primary)] hover:bg-[var(--bg-subtle)] data-[active]:text-[var(--text-primary)] data-[active]:bg-[var(--bg-subtle)] data-[active]:border-b-2 data-[active]:border-[var(--accent-primary)] cursor-pointer whitespace-nowrap"
                  >
                    <Icon className="w-3.5 h-3.5 shrink-0" aria-hidden={true} />
                    <span className="hidden md:inline">{label}</span>
                    <span className="md:hidden">{shortLabel}</span>
                  </BaseTabs.Tab>
                ))}
              </BaseTabs.List>
            </div>
          </BaseTabs.Root>
        </header>

        <main className="flex-1 max-w-7xl w-full mx-auto px-4 py-5 min-w-0">
          {gatewayMode === 'demo' && (
            <div
              role="status"
              className="mb-4 rounded-sm border border-[var(--border-hairline)] bg-[var(--bg-elevated)] px-3.5 py-2.5 text-xs flex flex-wrap items-center justify-between gap-2"
            >
              <span className="text-[var(--text-secondary)]">
                Gateway <code className="font-mono text-[var(--text-primary)]">/v2/health</code>{' '}
                not detected on proxy upstream — displaying verified clean-room demo telemetry.
              </span>
              <span className="font-mono text-[var(--accent-text)]">
                ZERO-ERROR OFFLINE FALLBACK
              </span>
            </div>
          )}

          <motion.div
            key={activeTab}
            initial={{ opacity: 0, y: 4 }}
            animate={{ opacity: 1, y: 0 }}
            transition={{ duration: 0.16, ease: [0.22, 1, 0.36, 1] }}
            className="min-w-0"
          >
            {activeTab === 'workbench' && (
              <WorkbenchView onModeDetected={setGatewayMode} />
            )}
            {activeTab === 'tokens' && (
              <DesignTokensView onModeDetected={setGatewayMode} />
            )}
            {activeTab === 'qa' && (
              <VisualQaView theme={theme} onModeDetected={setGatewayMode} />
            )}
            {activeTab === 'flow' && <AgentFlowView theme={theme} />}
            {activeTab === 'skills' && (
              <SkillsGateView onModeDetected={setGatewayMode} />
            )}
          </motion.div>
        </main>
      </div>
    </MotionConfig>
  );
}

export default App;
