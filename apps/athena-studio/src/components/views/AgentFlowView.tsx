import React, { Suspense, useEffect, useId, useMemo, useState } from 'react';
import {
  Background,
  Controls,
  ReactFlow,
  type Edge,
  type Node,
} from '@xyflow/react';
import '@xyflow/react/dist/style.css';
import mermaid from 'mermaid';
import { PenTool } from 'lucide-react';
import type { StudioTheme } from '../../lib/theme';
import { BlueprintButton, BlueprintPanel } from '../ui/primitives';

const LazyExcalidrawCanvas = React.lazy(() => import('./ExcalidrawCanvas'));

export interface AgentFlowViewProps {
  theme: 'light' | 'dark';
  studioTheme?: StudioTheme;
}

const BASE_NODES: Array<{ id: string; position: { x: number; y: number }; label: string }> = [
  { id: 'acquire', position: { x: 20, y: 80 }, label: '1. ZeroBypassAcquirer\nSSRF + robots.txt' },
  { id: 'lexbor', position: { x: 230, y: 80 }, label: '2. Lexbor SlabDom\nO(N) Depth-Bounded' },
  { id: 'project', position: { x: 440, y: 20 }, label: '3a. MD / TOON / AAE\nWasmtime Filter' },
  { id: 'agui', position: { x: 440, y: 150 }, label: '3b. AG-UI + A2UI\nStrict Allowlist' },
  { id: 'audit', position: { x: 670, y: 80 }, label: '4. Design Audit\n34 Rules + SARIF' },
  { id: 'critic', position: { x: 880, y: 80 }, label: '5. Isolated Critic\n4x2 Capture + Diff' },
];

const PIPELINE_EDGES: Edge[] = [
  { id: 'e1-2', source: 'acquire', target: 'lexbor' },
  { id: 'e2-3a', source: 'lexbor', target: 'project' },
  { id: 'e2-3b', source: 'lexbor', target: 'agui' },
  { id: 'e3a-4', source: 'project', target: 'audit' },
  { id: 'e3b-4', source: 'agui', target: 'audit' },
  { id: 'e4-5', source: 'audit', target: 'critic' },
];

const MERMAID_PRESETS = {
  gateway: `flowchart LR
  Client[Athena Studio] -->|POST /v2/extract| Auth[Auth + Host Policy]
  Auth --> SSRF[SSRF + Legal Gate]
  SSRF --> Slab[Lexbor SlabDom]
  Slab --> SSE[AG-UI SSE Stream]
  Slab --> A2UI[A2UI Allowlist Check]
  A2UI --> Audit[34-Rule Design Audit]`,
  critic: `sequenceDiagram
  participant Studio as Studio UI
  participant GW as Gateway /v2/qa/run
  participant Driver as qa-driver Chrome
  participant Critic as Isolated Critic
  Studio->>GW: Trigger bounded QA (max 3)
  GW->>Driver: Capture 4x2 PNGs + axe + CLS
  Driver-->>GW: Telemetry (no prompts/CoT)
  GW->>Critic: Evaluate thresholds
  Critic-->>Studio: CriticVerdict PASS/FAIL`,
};

export function AgentFlowView({ theme }: AgentFlowViewProps) {
  const [diagramKey, setDiagramKey] = useState<'gateway' | 'critic'>('gateway');
  const [mermaidSvg, setMermaidSvg] = useState<string>('');
  const [showSketchpad, setShowSketchpad] = useState(false);
  const rawId = useId().replace(/:/g, '_');

  const styledNodes = useMemo<Node[]>(() => {
    const isDark = theme === 'dark';
    return BASE_NODES.map((n) => ({
      id: n.id,
      position: n.position,
      data: { label: n.label },
      style: {
        background: isDark ? '#12161F' : '#FFFFFF',
        color: isDark ? '#F3F5F8' : '#141417',
        border: `1px solid ${isDark ? '#354156' : '#C9C9C4'}`,
        borderRadius: '4px',
        fontFamily: 'var(--font-mono)',
        fontSize: '11px',
        whiteSpace: 'pre-line',
        padding: '8px 10px',
      },
    }));
  }, [theme]);

  useEffect(() => {
    let active = true;
    const isJsdom =
      typeof navigator !== 'undefined' && /jsdom/i.test(navigator.userAgent);
    if (isJsdom) {
      return () => {
        active = false;
      };
    }

    const isDark = theme === 'dark';
    mermaid.initialize({
      startOnLoad: false,
      securityLevel: 'strict',
      theme: 'base',
      themeVariables: isDark
        ? {
            background: '#0E121A',
            primaryColor: '#182030',
            primaryTextColor: '#F3F5F8',
            primaryBorderColor: '#60A5FA',
            secondaryColor: '#12161F',
            secondaryTextColor: '#F3F5F8',
            secondaryBorderColor: '#354156',
            tertiaryColor: '#181E2B',
            tertiaryTextColor: '#F3F5F8',
            lineColor: '#94A3B8',
            textColor: '#F3F5F8',
            edgeLabelBackground: '#12161F',
            actorBkg: '#182030',
            actorBorder: '#60A5FA',
            actorTextColor: '#F3F5F8',
            signalColor: '#94A3B8',
            signalTextColor: '#F3F5F8',
            fontFamily: 'IBM Plex Sans, ui-sans-serif, sans-serif',
          }
        : {
            background: '#FAFAFA',
            primaryColor: '#FFFFFF',
            primaryTextColor: '#141417',
            primaryBorderColor: '#1D4ED8',
            secondaryColor: '#F0F0EE',
            secondaryTextColor: '#141417',
            secondaryBorderColor: '#C9C9C4',
            tertiaryColor: '#FFFFFF',
            tertiaryTextColor: '#141417',
            lineColor: '#4A4A52',
            textColor: '#141417',
            edgeLabelBackground: '#FFFFFF',
            actorBkg: '#FFFFFF',
            actorBorder: '#1D4ED8',
            actorTextColor: '#141417',
            signalColor: '#4A4A52',
            signalTextColor: '#141417',
            fontFamily: 'IBM Plex Sans, ui-sans-serif, sans-serif',
          },
    });

    void mermaid
      .render(`athena_mmd_${rawId}_${diagramKey}`, MERMAID_PRESETS[diagramKey])
      .then((res) => {
        if (active) setMermaidSvg(res.svg);
      })
      .catch(() => {
        if (active) setMermaidSvg('');
      });

    return () => {
      active = false;
    };
  }, [diagramKey, rawId, theme]);

  return (
    <div className="space-y-5 min-w-0">
      <div className="stage-surface pb-1">
        <h1 className="font-editorial font-normal text-[clamp(2rem,3.6vw,3rem)] leading-[1.06] tracking-[-0.02em] text-[var(--stage-ink)] m-0">
          Agent Execution Topology &amp; Canvas
        </h1>
        <p className="m-0 mt-1 text-sm text-[var(--stage-ink-muted)] max-w-[64ch]">
          Inspect the zero-bypass acquisition DAG, Mermaid strict protocol sequences, and deferred sketchpad.
        </p>
      </div>

      <BlueprintPanel
        title="Athena Execution Pipeline DAG (@xyflow/react)"
        subtitle="Interactive architectural dataflow from zero-bypass fetch to isolated visual critic"
        coord="6 STAGES"
      >
        <div
          className="h-72 w-full rounded-[4px] border border-[var(--border-hairline)] bg-[var(--bg-input)] overflow-hidden"
          data-testid="xyflow-canvas"
        >
          <ReactFlow
            nodes={styledNodes}
            edges={PIPELINE_EDGES}
            fitView
            proOptions={{ hideAttribution: true }}
          >
            <Background gap={24} size={1} />
            <Controls showInteractive={false} />
          </ReactFlow>
        </div>
      </BlueprintPanel>

      <div className="grid grid-cols-1 lg:grid-cols-12 gap-4 min-w-0">
        <div className="lg:col-span-6 min-w-0">
          <BlueprintPanel
            title="Architecture Diagram (Mermaid Strict)"
            subtitle="Rendered with securityLevel: 'strict'"
            actions={
              <div
                role="group"
                aria-label="Mermaid diagram preset"
                className="inline-flex rounded-[4px] border border-[var(--border-hairline)] bg-[var(--bg-subtle)] p-0.5 gap-0.5"
              >
                <button
                  type="button"
                  aria-pressed={diagramKey === 'gateway'}
                  onClick={() => setDiagramKey('gateway')}
                  className={
                    diagramKey === 'gateway'
                      ? 'studio-transition min-h-11 sm:min-h-8 px-2.5 rounded-[3px] text-xs font-semibold bg-[var(--accent-primary)] text-[var(--accent-ink)] border-0 cursor-pointer'
                      : 'studio-transition min-h-11 sm:min-h-8 px-2.5 rounded-[3px] text-xs text-[var(--text-secondary)] hover:text-[var(--text-primary)] bg-transparent border-0 cursor-pointer'
                  }
                >
                  Gateway Flow
                </button>
                <button
                  type="button"
                  aria-pressed={diagramKey === 'critic'}
                  onClick={() => setDiagramKey('critic')}
                  className={
                    diagramKey === 'critic'
                      ? 'studio-transition min-h-11 sm:min-h-8 px-2.5 rounded-[3px] text-xs font-semibold bg-[var(--accent-primary)] text-[var(--accent-ink)] border-0 cursor-pointer'
                      : 'studio-transition min-h-11 sm:min-h-8 px-2.5 rounded-[3px] text-xs text-[var(--text-secondary)] hover:text-[var(--text-primary)] bg-transparent border-0 cursor-pointer'
                  }
                >
                  QA Sequence
                </button>
              </div>
            }
          >
            {mermaidSvg ? (
              <div
                tabIndex={0}
                role="region"
                aria-label="Mermaid architecture diagram"
                className="overflow-x-auto rounded-[4px] border border-[var(--border-hairline)] bg-[var(--bg-input)] p-3"
                dangerouslySetInnerHTML={{ __html: mermaidSvg }}
              />
            ) : (
              <pre
                tabIndex={0}
                aria-label="Mermaid diagram source"
                className="m-0 overflow-x-auto rounded-[4px] border border-[var(--border-hairline)] bg-[var(--bg-input)] p-3 font-mono text-xs text-[var(--text-primary)]"
              >
                {MERMAID_PRESETS[diagramKey]}
              </pre>
            )}
          </BlueprintPanel>
        </div>

        <div className="lg:col-span-6 min-w-0">
          <BlueprintPanel
            title="Architectural Sketchpad (Lazy Excalidraw)"
            subtitle="Loaded on demand via React.lazy() to preserve zero-CLS initial paint"
            actions={
              <BlueprintButton
                size="sm"
                variant={showSketchpad ? 'secondary' : 'primary'}
                onClick={() => setShowSketchpad((prev) => !prev)}
              >
                <PenTool className="w-3.5 h-3.5" aria-hidden="true" />
                <span>{showSketchpad ? 'Hide Sketchpad' : 'Launch Sketchpad'}</span>
              </BlueprintButton>
            }
          >
            {showSketchpad ? (
              <Suspense
                fallback={
                  <div className="h-[420px] flex items-center justify-center border border-[var(--border-hairline)] bg-[var(--bg-input)] font-mono text-xs text-[var(--text-muted-mono)]">
                    Loading Excalidraw clean-room MIT canvas...
                  </div>
                }
              >
                <LazyExcalidrawCanvas theme={theme} />
              </Suspense>
            ) : (
              <div className="h-56 flex flex-col items-center justify-center gap-2 border border-dashed border-[var(--border-hairline)] bg-[var(--bg-input)] rounded-[4px] p-4 text-center">
                <p className="m-0 text-sm font-medium text-[var(--text-primary)]">
                  Excalidraw Canvas Deferred
                </p>
                <p className="m-0 text-xs text-[var(--text-secondary)] max-w-sm">
                  Click Launch Sketchpad to hydrate the MIT @excalidraw/excalidraw workspace dynamically.
                </p>
              </div>
            )}
          </BlueprintPanel>
        </div>
      </div>
    </div>
  );
}
