import { useEffect, useRef, useState } from 'react';
import { cn } from '../ui/primitives';
import { usePrefersReducedMotion } from './usePrefersReducedMotion';

export interface TelemetryOdometerProps {
  value: number | null | undefined;
  suffix?: string;
  decimals?: number;
  offlineLabel?: string;
  className?: string;
}

export function TelemetryOdometer({
  value,
  suffix = '',
  decimals = 0,
  offlineLabel = '—',
  className,
}: TelemetryOdometerProps) {
  const reducedMotion = usePrefersReducedMotion();
  const isJsdom = typeof navigator !== 'undefined' && /jsdom/i.test(navigator.userAgent);
  const [displayed, setDisplayed] = useState<number | null>(
    typeof value === 'number' && Number.isFinite(value) ? value : null,
  );
  const previousRef = useRef<number | null>(displayed);

  useEffect(() => {
    if (typeof value !== 'number' || !Number.isFinite(value)) {
      previousRef.current = null;
      setDisplayed(null);
      return;
    }

    const from = previousRef.current ?? value;
    if (reducedMotion || isJsdom || from === value) {
      previousRef.current = value;
      setDisplayed(value);
      return;
    }

    let rafId = 0;
    const durationMs = 420;
    const startedAt = performance.now();

    const step = (now: number) => {
      const t = Math.min(1, (now - startedAt) / durationMs);
      const eased = 1 - Math.pow(1 - t, 3);
      const current = from + (value - from) * eased;
      setDisplayed(current);
      if (t < 1) {
        rafId = window.requestAnimationFrame(step);
      } else {
        previousRef.current = value;
        setDisplayed(value);
      }
    };

    rafId = window.requestAnimationFrame(step);
    return () => window.cancelAnimationFrame(rafId);
  }, [isJsdom, reducedMotion, value]);

  if (displayed === null) {
    return (
      <span
        key="offline"
        className={cn('font-mono tabular-nums text-[var(--text-muted-mono)]', className)}
      >
        {offlineLabel}
      </span>
    );
  }

  const formatted =
    decimals > 0
      ? displayed.toFixed(decimals)
      : Math.round(displayed).toLocaleString();

  return (
    <span key="live" className={cn('font-mono tabular-nums', className)}>
      {`${formatted}${suffix}`}
    </span>
  );
}
