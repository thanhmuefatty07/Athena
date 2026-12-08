import React, { useCallback, useLayoutEffect, useRef, useState } from 'react';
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

  const [focused, setFocused] = useState(false);
  const [caretIndex, setCaretIndex] = useState(value.length);
  const [hasSelectionRange, setHasSelectionRange] = useState(false);
  const [caretOffsetPx, setCaretOffsetPx] = useState(0);

  const syncCaretFromInput = useCallback(() => {
    const el = inputRef.current;
    if (!el) return;
    const start = el.selectionStart ?? el.value.length;
    const end = el.selectionEnd ?? start;
    setCaretIndex(start);
    setHasSelectionRange(start !== end);
  }, []);

  useLayoutEffect(() => {
    const mirror = mirrorRef.current;
    const input = inputRef.current;
    if (!mirror || !input) return;
    const rawWidth = mirror.getBoundingClientRect().width;
    const scrollLeft = input.scrollLeft || 0;
    const clamped = Math.max(0, Math.min(rawWidth - scrollLeft, Math.max(0, input.clientWidth - 4)));
    setCaretOffsetPx(clamped);
  }, [value, caretIndex, focused]);

  const useCustomBeam = focused && !hasSelectionRange && !reducedMotion && !disabled;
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
            aria-label={label}
            onChange={(e) => {
              onChange(e.target.value);
              const pos = e.target.selectionStart ?? e.target.value.length;
              setCaretIndex(pos);
              setHasSelectionRange(false);
            }}
            onFocus={() => {
              setFocused(true);
              syncCaretFromInput();
            }}
            onBlur={() => setFocused(false)}
            onClick={syncCaretFromInput}
            onKeyUp={syncCaretFromInput}
            onSelect={syncCaretFromInput}
            onScroll={syncCaretFromInput}
            className={cn(
              'w-full min-h-11 bg-transparent border-0 p-0 text-[15px] font-sans tracking-[-0.01em] text-[var(--text-primary)] focus:outline-none',
              useCustomBeam ? 'caret-transparent' : 'caret-[var(--accent-primary)]',
            )}
          />

          {useCustomBeam && (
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
