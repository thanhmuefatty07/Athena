import { useEffect, useMemo, useState } from 'react';
import { cn } from '../ui/primitives';
import { usePrefersReducedMotion } from './usePrefersReducedMotion';

const GLYPH_POOL = '0123456789ABCDEF/:_-';

function deterministicGlyph(seed: number, step: number, idx: number): string {
  const hash = Math.abs((seed * 31 + step * 17 + idx * 13) | 0);
  return GLYPH_POOL[hash % GLYPH_POOL.length];
}

function easeOutExpoBezier(x: number): number {
  if (x <= 0) return 0;
  if (x >= 1) return 1;
  const x1 = 0.22;
  const y1 = 1.0;
  const x2 = 0.36;
  const y2 = 1.0;
  let t = x;
  for (let i = 0; i < 4; i += 1) {
    const inv = 1 - t;
    const bx = 3 * inv * inv * t * x1 + 3 * inv * t * t * x2 + t * t * t;
    const dx = 3 * inv * inv * x1 + 6 * inv * t * (x2 - x1) + 3 * t * t * (1 - x2);
    if (Math.abs(dx) < 1e-5) break;
    t = Math.max(0, Math.min(1, t - (bx - x) / dx));
  }
  const inv = 1 - t;
  return 3 * inv * inv * t * y1 + 3 * inv * t * t * y2 + t * t * t;
}

export interface ScrambleTelemetryTagProps {
  label: string;
  tone?: 'stage' | 'accent' | 'ember';
  delayMs?: number;
  backed?: boolean;
  className?: string;
  'data-testid'?: string;
}

export function ScrambleTelemetryTag({
  label,
  tone = 'stage',
  delayMs = 0,
  backed = false,
  className,
  'data-testid': testId,
}: ScrambleTelemetryTagProps) {
  const reducedMotion = usePrefersReducedMotion();
  const isJsdom = typeof navigator !== 'undefined' && /jsdom/i.test(navigator.userAgent);
  const skipAnimation = reducedMotion || isJsdom;

  const seed = useMemo(() => {
    let acc = 7;
    for (let i = 0; i < label.length; i += 1) {
      acc = (acc * 33 + label.charCodeAt(i)) & 0xffff;
    }
    return acc;
  }, [label]);

  const [displayState, setDisplayState] = useState<{ forLabel: string; text: string }>(() => ({
    forLabel: label,
    text: label,
  }));

  useEffect(() => {
    if (skipAnimation) {
      setDisplayState({ forLabel: label, text: label });
      return;
    }

    let rafId = 0;
    let timeoutId = 0;
    const durationMs = 520;

    timeoutId = window.setTimeout(() => {
      const startedAt = performance.now();
      const tick = (now: number) => {
        const rawT = Math.min(1, (now - startedAt) / durationMs);
        const eased = easeOutExpoBezier(rawT);
        const settledCount = Math.floor(eased * label.length);
        const step = Math.floor((now - startedAt) / 42);

        let next = '';
        for (let i = 0; i < label.length; i += 1) {
          const ch = label[i];
          if (ch === ' ' || i < settledCount || rawT >= 1) {
            next += ch;
          } else {
            next += deterministicGlyph(seed, step, i);
          }
        }
        setDisplayState({ forLabel: label, text: next });

        if (rawT < 1) {
          rafId = window.requestAnimationFrame(tick);
        } else {
          setDisplayState({ forLabel: label, text: label });
        }
      };

      rafId = window.requestAnimationFrame(tick);
    }, delayMs);

    return () => {
      window.clearTimeout(timeoutId);
      window.cancelAnimationFrame(rafId);
    };
  }, [delayMs, label, seed, skipAnimation]);

  const display = displayState.forLabel === label ? displayState.text : label;
  const reservedChars = label.length + 4;

  return (
    <span
      data-testid={testId}
      data-resolved-label={label}
      style={{ minWidth: `${reservedChars}ch` }}
      className={cn(
        'inline-flex items-center justify-center font-mono text-[11px] font-medium tracking-[0.06em] uppercase select-none whitespace-nowrap',
        backed && 'bg-[var(--stage-tag-bg)] px-1.5 py-0.5 rounded-[2px]',
        tone === 'stage' && 'text-[var(--stage-mono)]',
        tone === 'accent' && 'text-[var(--accent-text)]',
        tone === 'ember' && 'text-[var(--accent-ember-text)]',
        className,
      )}
    >
      <span key={label} aria-hidden="true" className="block w-full text-center">
        {`[ ${display} ]`}
      </span>
      <span className="sr-only">{label}</span>
    </span>
  );
}
