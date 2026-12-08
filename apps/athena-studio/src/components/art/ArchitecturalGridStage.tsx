import React from 'react';
import type { StudioTheme } from '../../lib/theme';
import type { GatewayMode } from '../../lib/types';
import { cn } from '../ui/primitives';
import { ScrambleTelemetryTag } from '../craft/ScrambleTelemetryTag';
import { AsciiByteStreamCanvas } from './AsciiByteStreamCanvas';
import { PerspectiveWireframeCanvas } from './PerspectiveWireframeCanvas';
import { StarCrosshairSvg } from './DotMatrixIcons';

export interface ArchitecturalGridStageProps {
  theme: StudioTheme;
  gatewayMode: GatewayMode;
  parserBackend?: string;
  children: React.ReactNode;
  className?: string;
}

export function ArchitecturalGridStage({
  theme,
  gatewayMode,
  parserBackend = 'LEXBOR-SIMD',
  children,
  className,
}: ArchitecturalGridStageProps) {
  const statusTag = gatewayMode === 'live' ? '200 OK' : 'DEMO MODE';
  const parserTag = parserBackend.toUpperCase().slice(0, 14);

  return (
    <section
      aria-label="Athena command workbench stage"
      className={cn(
        'stage-surface relative overflow-hidden rounded-[6px] border border-[var(--stage-border)] bg-[var(--stage-bg)] blueprint-grid-bg',
        className,
      )}
    >
      {/* Volumetric directional beam in Obsidian Dark */}
      {theme === 'dark' && (
        <div
          aria-hidden="true"
          className="obsidian-beam-layer pointer-events-none absolute inset-0"
        />
      )}

      {/* Zero-CLS theme-specific procedural code-art canvas */}
      {theme === 'cobalt' ? (
        <PerspectiveWireframeCanvas className="pointer-events-none absolute inset-0 h-full w-full" />
      ) : (
        <AsciiByteStreamCanvas
          theme={theme}
          className="pointer-events-none absolute inset-0 h-full w-full"
        />
      )}

      {/* Corner architectural monospace telemetry brackets (hidden on narrow viewports to avoid collision) */}
      <div
        aria-hidden="true"
        className="pointer-events-none absolute top-3.5 left-4 hidden lg:flex items-center"
      >
        <ScrambleTelemetryTag
          label={statusTag}
          delayMs={40}
          data-testid="corner-telemetry-status"
        />
      </div>
      <div
        aria-hidden="true"
        className="pointer-events-none absolute top-3.5 right-4 hidden lg:flex items-center"
      >
        <ScrambleTelemetryTag label="AAE/1 JSONL" delayMs={110} />
      </div>
      <div
        aria-hidden="true"
        className="pointer-events-none absolute bottom-3.5 left-4 hidden lg:flex items-center"
      >
        <ScrambleTelemetryTag label="32B ARENA" delayMs={180} />
      </div>
      <div
        aria-hidden="true"
        className="pointer-events-none absolute bottom-3.5 right-4 hidden lg:flex items-center"
      >
        <ScrambleTelemetryTag label={parserTag || 'BLAKE3'} delayMs={250} />
      </div>

      {/* Twin 4-point star intersection crosshairs mounted on crisp circular grid nodes */}
      <div
        aria-hidden="true"
        className="pointer-events-none absolute top-20 left-[15%] hidden xl:flex h-8 w-8 items-center justify-center rounded-full border border-[var(--stage-border)] bg-[var(--stage-surface)] text-[var(--stage-accent)]"
      >
        <StarCrosshairSvg className="w-3.5 h-3.5" />
      </div>
      <div
        aria-hidden="true"
        className="pointer-events-none absolute top-20 right-[15%] hidden xl:flex h-8 w-8 items-center justify-center rounded-full border border-[var(--stage-border)] bg-[var(--stage-surface)] text-[var(--stage-accent)]"
      >
        <StarCrosshairSvg className="w-3.5 h-3.5" />
      </div>

      {/* Foreground interactive content slot */}
      <div className="relative z-10 px-4 pt-8 pb-10 sm:px-8 sm:pt-10 lg:pb-12">{children}</div>
    </section>
  );
}
