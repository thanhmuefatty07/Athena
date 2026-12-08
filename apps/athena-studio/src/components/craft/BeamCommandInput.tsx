import React, { useCallback, useEffect, useLayoutEffect, useRef, useState } from 'react';
import { cn } from '../ui/primitives';
import { usePrefersReducedMotion } from './usePrefersReducedMotion';

export interface BeamCommandInputProps {
  id: string;
  label: string;
  value: string;
  onChange: (nextValue: string) => void;
  placeholder: string;
  type?: 'text' | 'url';
  leadingIcon?: React.ReactNode;
  disabled?: boolean;
  required?: boolean;
  className?: string;
}

export function BeamCommandInput({
  id,
  label,
  value,
  onChange,
  placeholder,
  type = 'text',
  leadingIcon,
  disabled = false,
  required = false,
  className,
}: BeamCommandInputProps) {
  const reducedMotion = usePrefersReducedMotion();
  const inputRef = useRef<HTMLInputElement | null>(null);
  const mirrorRef = useRef<HTMLSpanElement | null>(null);
  const rafRef = useRef<number>(0);

  const [focused, setFocused] = useState(false);
  const [isComposing, setIsComposing] = useState(false);
  const [isRtl, setIsRtl] = useState(false);
  const [caretIndex, setCaretIndex] = useState(value.length);
  const [hasSelectionRange, setHasSelectionRange] = useState(false);
  const [caretOffsetPx, setCaretOffsetPx] = useState<number | null>(0);
  const [measureTick, setMeasureTick] = useState(0);

  const measureCaret = useCallback(() => {
    const mirror = mirrorRef.current;
    const input = inputRef.current;
    if (!mirror || !input) return;
    const rawWidth = mirror.getBoundingClientRect().width;
    const scrollLeft = input.scrollLeft || 0;
    const relX = rawWidth - scrollLeft;
    const clientW = input.clientWidth || 0;
    if (clientW === 0) {
      setCaretOffsetPx(Math.max(0, relX));
      return;
    }
    const maxX = Math.max(0, clientW - 2);
    if (relX < -6 || relX > clientW + 18) {
      setCaretOffsetPx(null);
    } else {
      setCaretOffsetPx(Math.max(0, Math.min(relX, maxX)));
    }
  }, []);

  const syncCaretFromInput = useCallback(() => {
    const el = inputRef.current;
    if (!el) return;
    const start = el.selectionStart ?? el.value.length;
    const end = el.selectionEnd ?? start;
    setCaretIndex(start);
    setHasSelectionRange(start !== end);
    setMeasureTick((n) => n + 1);
    const isJsdom = typeof navigator !== 'undefined' && /jsdom/i.test(navigator.userAgent);
    if (!isJsdom && typeof window !== 'undefined' && typeof window.requestAnimationFrame === 'function') {
      window.cancelAnimationFrame(rafRef.current);
      rafRef.current = window.requestAnimationFrame(() => {
        measureCaret();
      });
    }
  }, [measureCaret]);

  useLayoutEffect(() => {
    measureCaret();
  }, [value, caretIndex, focused, measureTick, measureCaret]);

  useEffect(() => {
    if (!focused || typeof document === 'undefined') return;
    const isJsdom = typeof navigator !== 'undefined' && /jsdom/i.test(navigator.userAgent);
    if (isJsdom) return;
    const onSelectionChange = () => {
      if (document.activeElement === inputRef.current) {
        syncCaretFromInput();
      }
    };
    document.addEventListener('selectionchange', onSelectionChange);
    return () => document.removeEventListener('selectionchange', onSelectionChange);
  }, [focused, syncCaretFromInput]);

  useEffect(() => {
    const el = inputRef.current;
    if (!el) return;
    if (typeof window !== 'undefined' && typeof window.getComputedStyle === 'function') {
      setIsRtl(window.getComputedStyle(el).direction === 'rtl');
    }
    const ro =
      typeof ResizeObserver !== 'undefined'
        ? new ResizeObserver(() => {
            measureCaret();
          })
        : null;
    ro?.observe(el);

    let active = true;
    const isJsdom = typeof navigator !== 'undefined' && /jsdom/i.test(navigator.userAgent);
    const fontSet = !isJsdom && typeof document !== 'undefined' ? document.fonts : undefined;
    void fontSet?.ready?.then(() => {
      if (active) measureCaret();
    });

    return () => {
      active = false;
      ro?.disconnect();
      window.cancelAnimationFrame(rafRef.current);
    };
  }, [measureCaret]);

  const useCustomBeam =
    focused && !hasSelectionRange && !isComposing && !isRtl && !reducedMotion && !disabled;
  const textBeforeCaret = value.slice(0, caretIndex);

  return (
    <div className={cn('min-w-0 flex-1', className)}>
      <label htmlFor={id} className="sr-only">
        {label}
      </label>
      <div className="relative flex items-center gap-2.5 min-w-0">
        {leadingIcon && (
          <span className="shrink-0 text-[var(--text-muted-mono)]" aria-hidden="true">
            {leadingIcon}
          </span>
        )}
        <div className="relative flex-1 min-w-0">
          {!value && (
            <span
              aria-hidden="true"
              className={cn(
                'pointer-events-none absolute inset-y-0 left-0 right-0 flex items-center truncate text-[15px] text-[var(--text-muted-mono)] select-none',
                !focused && 'beam-placeholder-shimmer',
              )}
            >
              {placeholder}
            </span>
          )}

          <span
            ref={mirrorRef}
            aria-hidden="true"
            className="pointer-events-none invisible absolute left-0 top-0 whitespace-pre text-[15px] font-sans tracking-[-0.01em]"
          >
            {textBeforeCaret}
          </span>

          <input
            ref={inputRef}
            id={id}
            type={type}
            value={value}
            required={required}
            disabled={disabled}
            onChange={(e) => {
              onChange(e.target.value);
              const pos = e.target.selectionStart ?? e.target.value.length;
              setCaretIndex(pos);
              setHasSelectionRange(false);
              setMeasureTick((n) => n + 1);
            }}
            onCompositionStart={() => setIsComposing(true)}
            onCompositionEnd={() => {
              setIsComposing(false);
              syncCaretFromInput();
            }}
            onFocus={() => {
              setFocused(true);
              syncCaretFromInput();
            }}
            onBlur={() => {
              setFocused(false);
              setIsComposing(false);
            }}
            onClick={syncCaretFromInput}
            onKeyDown={syncCaretFromInput}
            onKeyUp={syncCaretFromInput}
            onSelect={syncCaretFromInput}
            onScroll={syncCaretFromInput}
            className={cn(
              'beam-input-native w-full min-h-11 bg-transparent border-0 p-0 text-[15px] font-sans tracking-[-0.01em] text-[var(--text-primary)]',
              useCustomBeam ? 'caret-transparent' : 'caret-[var(--accent-primary)]',
            )}
          />

          {useCustomBeam && caretOffsetPx !== null && (
            <span
              aria-hidden="true"
              data-testid="beam-caret-indicator"
              className="beam-caret pointer-events-none absolute top-1/2 left-0 -mt-[10px] h-[20px] w-[2px] bg-[var(--accent-primary)]"
              style={{ transform: `translate3d(${caretOffsetPx}px, 0, 0)` }}
            />
          )}
        </div>
      </div>
    </div>
  );
}
