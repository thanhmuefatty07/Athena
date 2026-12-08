import React from 'react';
import { cn } from '../ui/primitives';

export interface KineticEditorialHeadingProps {
  lineOne: string;
  lineTwoPrefix: string;
  accentWord?: string;
  className?: string;
}

export function KineticEditorialHeading({
  lineOne,
  lineTwoPrefix,
  accentWord,
  className,
}: KineticEditorialHeadingProps) {
  return (
    <h1
      className={cn(
        'font-editorial font-normal text-[clamp(2.35rem,5.2vw,4.15rem)] leading-[1.03] tracking-[-0.025em] text-[var(--stage-ink)] m-0 text-balance',
        className,
      )}
    >
      <span
        className="kinetic-line block"
        style={{ '--line-idx': 0 } as React.CSSProperties}
      >
        {lineOne}
      </span>
      <span
        className="kinetic-line block"
        style={{ '--line-idx': 1 } as React.CSSProperties}
      >
        {lineTwoPrefix}
        {accentWord ? (
          <>
            {' '}
            <span className="italic text-[var(--stage-accent)]">{accentWord}</span>
          </>
        ) : null}
      </span>
    </h1>
  );
}
