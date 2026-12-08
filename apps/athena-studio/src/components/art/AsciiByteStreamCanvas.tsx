import { useEffect, useRef } from 'react';
import type { StudioTheme } from '../../lib/theme';
import { usePrefersReducedMotion } from '../craft/usePrefersReducedMotion';

const RAMP = ' .:-=+*#%@';

export interface AsciiByteStreamCanvasProps {
  theme: StudioTheme;
  className?: string;
}

function drawAsciiField(
  ctx: CanvasRenderingContext2D,
  width: number,
  height: number,
  t: number,
  theme: StudioTheme,
) {
  ctx.clearRect(0, 0, width, height);

  const cellW = 10;
  const cellH = 14;
  const cols = Math.floor(width / cellW);
  const rows = Math.floor(height / cellH);
  if (cols <= 0 || rows <= 0) return;

  ctx.font = '500 10.5px "JetBrains Mono", ui-monospace, monospace';
  ctx.textBaseline = 'top';

  const isDark = theme === 'dark';
  const baseInk = isDark ? [148, 174, 214] : [38, 38, 46];
  const emberInk = isDark ? [251, 146, 60] : [194, 65, 12];
  const cobaltInk = isDark ? [96, 165, 250] : [29, 78, 216];

  for (let r = 0; r < rows; r += 1) {
    const ny = r / Math.max(1, rows - 1);
    for (let c = 0; c < cols; c += 1) {
      const nx = c / Math.max(1, cols - 1);
      const distFromEdge = Math.min(nx, 1 - nx);

      // Keep crisp clear central stage for typography & command card
      const centerClear = Math.abs(nx - 0.5);
      const flankMask = Math.max(0, Math.min(1, (centerClear - 0.24) / 0.2));
      if (flankMask <= 0.01) continue;

      // Subtle classical architectural fluted column waves on far outer bays
      const fluteWave =
        distFromEdge < 0.14
          ? (0.5 + 0.5 * Math.sin(c * 1.15)) * (1 - distFromEdge / 0.14) * 0.58
          : 0;

      // Rising procedural byte-stream / DomArena wave field framing lower workbench flanks
      const riseFactor = Math.max(0, (ny - 0.22) / 0.78);
      const waveA = Math.sin(nx * 14.0 + ny * 6.5 - t * 1.35);
      const waveB = Math.cos(nx * 23.0 - ny * 9.0 + t * 0.9);
      const waveC = Math.sin((nx + ny) * 18.0 - t * 0.7);
      const field = (waveA * 0.45 + waveB * 0.35 + waveC * 0.2 + 1) * 0.5;

      const density = Math.min(
        1,
        flankMask * (riseFactor * field * 0.85 + fluteWave * 0.7),
      );
      if (density < 0.16) continue;

      const glyphIdx = Math.min(
        RAMP.length - 1,
        Math.max(1, Math.floor(density * RAMP.length)),
      );
      const ch = RAMP[glyphIdx];

      // Lower horizon shifts smoothly into burnt-ember / cobalt accent glyphs
      const emberZone = ny > 0.68 && centerClear < 0.41;
      const cobaltZone = ny > 0.54 && ny <= 0.68 && distFromEdge < 0.14;

      const rgb = emberZone ? emberInk : cobaltZone ? cobaltInk : baseInk;
      const alpha = emberZone
        ? Math.min(isDark ? 0.58 : 0.48, density * 0.65)
        : Math.min(isDark ? 0.28 : 0.2, density * 0.34);

      ctx.fillStyle = `rgba(${rgb[0]}, ${rgb[1]}, ${rgb[2]}, ${alpha.toFixed(3)})`;
      ctx.fillText(ch, c * cellW, r * cellH);
    }
  }
}

export function AsciiByteStreamCanvas({ theme, className }: AsciiByteStreamCanvasProps) {
  const canvasRef = useRef<HTMLCanvasElement | null>(null);
  const reducedMotion = usePrefersReducedMotion();

  useEffect(() => {
    const canvas = canvasRef.current;
    if (!canvas) return;
    const ctx = canvas.getContext('2d');
    if (!ctx) return;

    const isJsdom = typeof navigator !== 'undefined' && /jsdom/i.test(navigator.userAgent);
    let visible = true;
    let rafId = 0;
    let lastDraw = 0;

    const renderFrame = (timeSec: number) => {
      const rect = canvas.getBoundingClientRect();
      const cssW = Math.max(320, Math.floor(rect.width || 1200));
      const cssH = Math.max(240, Math.floor(rect.height || 420));
      const dpr = Math.min(window.devicePixelRatio || 1, 2);

      if (canvas.width !== Math.floor(cssW * dpr) || canvas.height !== Math.floor(cssH * dpr)) {
        canvas.width = Math.floor(cssW * dpr);
        canvas.height = Math.floor(cssH * dpr);
      }

      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
      drawAsciiField(ctx, cssW, cssH, timeSec, theme);
    };

    // Always draw crisp initial architectural frame immediately (zero blank flash)
    renderFrame(0.65);

    if (reducedMotion || isJsdom) {
      return;
    }

    const observer =
      typeof IntersectionObserver !== 'undefined'
        ? new IntersectionObserver(
            (entries) => {
              visible = entries[0]?.isIntersecting ?? true;
            },
            { threshold: 0.01 },
          )
        : null;
    observer?.observe(canvas);

    const onVisibility = () => {
      visible = document.visibilityState === 'visible';
    };
    document.addEventListener('visibilitychange', onVisibility);

    const loop = (nowMs: number) => {
      if (visible && nowMs - lastDraw >= 42) {
        lastDraw = nowMs;
        renderFrame(nowMs * 0.001);
      }
      rafId = window.requestAnimationFrame(loop);
    };
    rafId = window.requestAnimationFrame(loop);

    return () => {
      window.cancelAnimationFrame(rafId);
      observer?.disconnect();
      document.removeEventListener('visibilitychange', onVisibility);
    };
  }, [reducedMotion, theme]);

  return (
    <canvas
      ref={canvasRef}
      width={1200}
      height={420}
      aria-hidden="true"
      data-testid="ascii-bytestream-canvas"
      className={className}
    />
  );
}
