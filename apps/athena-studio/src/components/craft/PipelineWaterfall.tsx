import React from 'react';
import { cn } from '../ui/primitives';

export interface WaterfallStage {
  id: string;
  label: string;
  detail: string;
  status: 'ready' | 'active' | 'verified';
  spanPct: number;
  offsetPct: number;
}

export interface PipelineWaterfallProps {
  stages: WaterfallStage[];
  activeRunId?: string;
  className?: string;
}

export function PipelineWaterfall({
  stages,
  activeRunId = 'default',
  className,
}: PipelineWaterfallProps) {
  return (
    <ol
      key={activeRunId}
      aria-label="Athena execution pipeline stages"
      className={cn('m-0 p-0 list-none space-y-2.5', className)}
    >
      {stages.map((stage, idx) => (
        <li
          key={stage.id}
          className="waterfall-stage-row grid grid-cols-1 sm:grid-cols-12 items-center gap-2"
          style={{ '--stage-idx': idx } as React.CSSProperties}
        >
          <div className="sm:col-span-5 flex flex-col gap-0.5 min-w-0">
            <span className="font-mono text-xs font-semibold text-[var(--text-primary)] truncate">
              {stage.label}
            </span>
            <span className="font-mono text-[11px] text-[var(--text-muted-mono)] truncate">
              {stage.detail}
            </span>
          </div>

          <div className="sm:col-span-7 flex items-center gap-2.5 min-w-0">
            <div className="relative h-2.5 flex-1 rounded-[2px] bg-[var(--bg-subtle)] border border-[var(--border-hairline)] overflow-hidden">
              <div
                className={cn(
                  'waterfall-stage-bar absolute top-0 bottom-0 rounded-[1px]',
                  stage.status === 'verified' && 'bg-[var(--accent-primary)]',
                  stage.status === 'active' && 'bg-[var(--accent-ember)]',
                  stage.status === 'ready' && 'bg-[var(--border-strong)]',
                )}
                style={
                  {
                    left: `${stage.offsetPct}%`,
                    width: `${stage.spanPct}%`,
                    '--stage-idx': idx,
                  } as React.CSSProperties
                }
              />
            </div>
            <span
              className={cn(
                'font-mono text-[11px] uppercase w-16 text-right shrink-0',
                stage.status === 'verified' && 'text-[var(--status-pass-ink)]',
                stage.status === 'active' && 'text-[var(--accent-ember-text)]',
                stage.status === 'ready' && 'text-[var(--text-muted-mono)]',
              )}
            >
              {stage.status}
            </span>
          </div>
        </li>
      ))}
    </ol>
  );
}
