import { useEffect, useMemo, useState } from 'react';
import { cn } from '../ui/primitives';
import { usePrefersReducedMotion } from './usePrefersReducedMotion';

const GLYPH_POOL = '0123456789ABCDEF/:_-';

function deterministicGlyph(seed: number, step: number, idx: number): string {
  const hash = Math.abs((seed * 31 + step * 17 + idx * 13) | 0);
  return GLYPH_POOL[hash % GLYPH_POOL.length];
}

export interface ScrambleTelemetryTagProps {
  label: string;
  tone?: 'stage' | 'accent' | 'ember';
  delayMs?: number;
  className?: string;
  'data-testid'?: string;
}

export function ScrambleTelemetryTag({
  label,
  tone = 'stage',
  delayMs = 0,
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

  const [display, setDisplay] = useState<string>(label);

  useEffect(() => {
    if (skipAnimation) {
      setDisplay(label);
      return;
    }

    let rafId = 0;
    let timeoutId = 0;
    const durationMs = 520;

    timeoutId = window.setTimeout(() => {
      const startedAt = performance.now();
      const tick = (now: number) => {
        const rawT = Math.min(1, (now - startedAt) / durationMs);
        const eased = 1 - Math.pow(1 - rawT, 3);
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
        setDisplay(next);

        if (rawT < 1) {
          rafId = window.requestAnimationFrame(tick);
        } else {
          setDisplay(label);
        }
      };

      rafId = window.requestAnimationFrame(tick);
    }, delayMs);

    return () => {
      window.clearTimeout(timeoutId);
      window.cancelAnimationFrame(rafId);
    };
  }, [delayMs, label, seed, skipAnimation]);

  const reservedChars = label.length + 4;

  return (
    <span
      data-testid={testId}
      data-resolved-label={label}
      style={{ minWidth: `${reservedChars}ch` }}
      className={cn(
        'inline-flex items-center justify-center font-mono text-[11px] font-medium tracking-[0.06em] uppercase select-none whitespace-nowrap',
        tone === 'stage' && 'text-[var(--stage-mono)]',
        tone === 'accent' && 'text-[var(--accent-text)]',
        tone === 'ember' && 'text-[var(--accent-ember-text)]',
        className,
      )}
    >
      <span aria-hidden="true">[ {display} ]</span>
      <span className="sr-only">{label}</span>
    </span>
  );
}
