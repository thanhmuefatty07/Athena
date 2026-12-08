import React from 'react';
import { clsx, type ClassValue } from 'clsx';
import { twMerge } from 'tailwind-merge';
import { Button as BaseButton } from '@base-ui/react/button';
import { Input as BaseInput } from '@base-ui/react/input';

export function cn(...inputs: ClassValue[]): string {
  return twMerge(clsx(inputs));
}

export interface BlueprintButtonProps
  extends React.ButtonHTMLAttributes<HTMLButtonElement> {
  variant?: 'primary' | 'ember' | 'secondary' | 'ghost';
  size?: 'sm' | 'md';
}

export const BlueprintButton = React.forwardRef<HTMLButtonElement, BlueprintButtonProps>(
  ({ className, variant = 'secondary', size = 'md', type = 'button', ...props }, ref) => {
    return (
      <BaseButton
        ref={ref}
        type={type}
        className={cn(
          'studio-transition tactile-press inline-flex items-center justify-center gap-2 rounded-[4px] font-medium cursor-pointer disabled:opacity-50 disabled:cursor-not-allowed select-none',
          size === 'sm' ? 'min-h-11 sm:min-h-9 px-3 text-xs' : 'min-h-11 px-4 text-sm',
          variant === 'primary' &&
            'bg-[var(--accent-primary)] text-[var(--accent-ink)] border border-[var(--accent-primary)] hover:bg-[var(--accent-primary-hover)] font-semibold',
          variant === 'ember' &&
            'bg-[var(--accent-ember)] text-[var(--accent-ember-ink)] border border-[var(--accent-ember)] hover:opacity-92 font-semibold',
          variant === 'secondary' &&
            'bg-[var(--bg-elevated)] text-[var(--text-primary)] border border-[var(--border-hairline)] hover:border-[var(--border-strong)] hover:bg-[var(--bg-subtle)]',
          variant === 'ghost' &&
            'bg-transparent text-[var(--text-primary)] border border-transparent hover:bg-[var(--bg-subtle)]',
          className,
        )}
        {...props}
      />
    );
  },
);
BlueprintButton.displayName = 'BlueprintButton';

export interface BlueprintPanelProps {
  title?: string;
  subtitle?: string;
  coord?: string;
  actions?: React.ReactNode;
  children: React.ReactNode;
  className?: string;
}

export function BlueprintPanel({
  title,
  subtitle,
  coord,
  actions,
  children,
  className,
}: BlueprintPanelProps) {
  return (
    <section
      className={cn(
        'elevated-sheet bg-[var(--bg-elevated)] text-[var(--text-primary)] border border-[var(--border-hairline)] rounded-[4px] min-w-0',
        className,
      )}
      style={{ boxShadow: 'var(--card-shadow)' }}
    >
      {(title || actions) && (
        <div className="flex flex-wrap items-center justify-between gap-3 px-4 py-3.5 border-b border-[var(--border-hairline)]">
          <div className="min-w-0">
            <div className="flex items-center gap-2 min-w-0">
              {title && (
                <h2 className="text-[15px] font-semibold tracking-[-0.015em] text-[var(--text-primary)] m-0 leading-snug">
                  {title}
                </h2>
              )}
              {coord && (
                <span className="font-mono text-[11px] text-[var(--text-muted-mono)] shrink-0">
                  {coord}
                </span>
              )}
            </div>
            {subtitle && (
              <p className="text-xs text-[var(--text-secondary)] m-0 mt-0.5 leading-relaxed">
                {subtitle}
              </p>
            )}
          </div>
          {actions && <div className="flex items-center gap-2 shrink-0">{actions}</div>}
        </div>
      )}
      <div className="p-4">{children}</div>
    </section>
  );
}

export interface BlueprintBadgeProps {
  tone?: 'neutral' | 'pass' | 'warn' | 'error' | 'accent' | 'ember';
  children: React.ReactNode;
  className?: string;
  'data-testid'?: string;
}

export function BlueprintBadge({
  tone = 'neutral',
  children,
  className,
  'data-testid': testId,
}: BlueprintBadgeProps) {
  return (
    <span
      data-testid={testId}
      className={cn(
        'inline-flex items-center gap-1.5 rounded-[3px] px-2 py-0.5 font-mono text-xs font-medium border leading-5',
        tone === 'neutral' &&
          'bg-[var(--bg-subtle)] text-[var(--text-primary)] border-[var(--border-hairline)]',
        tone === 'pass' &&
          'bg-[var(--status-pass-bg)] text-[var(--status-pass-ink)] border-transparent',
        tone === 'warn' &&
          'bg-[var(--status-warn-bg)] text-[var(--status-warn-ink)] border-transparent',
        tone === 'error' &&
          'bg-[var(--status-err-bg)] text-[var(--status-err-ink)] border-transparent',
        tone === 'accent' &&
          'bg-[var(--accent-primary)] text-[var(--accent-ink)] border-[var(--accent-primary)] font-semibold',
        tone === 'ember' &&
          'bg-[var(--accent-ember)] text-[var(--accent-ember-ink)] border-[var(--accent-ember)] font-semibold',
        className,
      )}
    >
      {children}
    </span>
  );
}

export interface BlueprintInputProps
  extends React.InputHTMLAttributes<HTMLInputElement> {
  label: string;
  id: string;
}

export function BlueprintInput({ label, id, className, ...props }: BlueprintInputProps) {
  return (
    <div className="flex flex-col gap-1.5 min-w-0">
      <label
        htmlFor={id}
        className="text-xs font-medium tracking-[0.02em] text-[var(--text-secondary)]"
      >
        {label}
      </label>
      <BaseInput
        id={id}
        className={cn(
          'studio-transition min-h-11 sm:min-h-10 w-full rounded-[4px] border border-[var(--border-hairline)] bg-[var(--bg-input)] px-3 py-2 text-sm text-[var(--text-primary)] placeholder:text-[var(--text-muted-mono)] hover:border-[var(--border-strong)]',
          className,
        )}
        {...props}
      />
    </div>
  );
}

export interface BlueprintTextareaProps
  extends React.TextareaHTMLAttributes<HTMLTextAreaElement> {
  label: string;
  id: string;
}

export function BlueprintTextarea({
  label,
  id,
  className,
  ...props
}: BlueprintTextareaProps) {
  return (
    <div className="flex flex-col gap-1.5 min-w-0">
      <label
        htmlFor={id}
        className="text-xs font-medium tracking-[0.02em] text-[var(--text-secondary)]"
      >
        {label}
      </label>
      <textarea
        id={id}
        className={cn(
          'studio-transition w-full rounded-[4px] border border-[var(--border-hairline)] bg-[var(--bg-input)] px-3 py-2 font-mono text-xs text-[var(--text-primary)] placeholder:text-[var(--text-muted-mono)] hover:border-[var(--border-strong)]',
          className,
        )}
        {...props}
      />
    </div>
  );
}

export interface BlueprintSelectProps
  extends React.SelectHTMLAttributes<HTMLSelectElement> {
  label: string;
  id: string;
  options: Array<{ value: string; label: string }>;
}

export function BlueprintSelect({
  label,
  id,
  options,
  className,
  ...props
}: BlueprintSelectProps) {
  return (
    <div className="flex flex-col gap-1.5 min-w-0">
      <label
        htmlFor={id}
        className="text-xs font-medium tracking-[0.02em] text-[var(--text-secondary)]"
      >
        {label}
      </label>
      <select
        id={id}
        className={cn(
          'studio-transition min-h-11 sm:min-h-10 w-full rounded-[4px] border border-[var(--border-hairline)] bg-[var(--bg-input)] px-3 py-2 text-sm text-[var(--text-primary)] hover:border-[var(--border-strong)] cursor-pointer',
          className,
        )}
        {...props}
      >
        {options.map((opt) => (
          <option key={opt.value} value={opt.value}>
            {opt.label}
          </option>
        ))}
      </select>
    </div>
  );
}
