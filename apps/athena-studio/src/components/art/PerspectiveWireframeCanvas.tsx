import { useEffect, useRef } from 'react';
import { usePrefersReducedMotion } from '../craft/usePrefersReducedMotion';

interface FloatingDocSpec {
  side: -1 | 1;
  lane: number;
  baseY: number;
  depth: number;
  speed: number;
  w: number;
  h: number;
}

const FLOATING_DOCS: FloatingDocSpec[] = [
  { side: -1, lane: 0.09, baseY: 0.22, depth: 0.85, speed: 0.28, w: 30, h: 40 },
  { side: -1, lane: 0.17, baseY: 0.52, depth: 0.72, speed: 0.22, w: 26, h: 35 },
  { side: -1, lane: 0.07, baseY: 0.72, depth: 0.94, speed: 0.34, w: 34, h: 44 },
  { side: -1, lane: 0.21, baseY: 0.34, depth: 0.56, speed: 0.18, w: 22, h: 28 },
  { side: 1, lane: 0.09, baseY: 0.28, depth: 0.88, speed: 0.26, w: 30, h: 40 },
  { side: 1, lane: 0.18, baseY: 0.58, depth: 0.7, speed: 0.2, w: 26, h: 35 },
  { side: 1, lane: 0.07, baseY: 0.76, depth: 0.96, speed: 0.32, w: 34, h: 44 },
  { side: 1, lane: 0.22, baseY: 0.2, depth: 0.54, speed: 0.16, w: 22, h: 28 },
];

export interface PerspectiveWireframeCanvasProps {
  className?: string;
}

function drawPerspectiveChamber(
  ctx: CanvasRenderingContext2D,
  width: number,
  height: number,
  t: number,
) {
  ctx.clearRect(0, 0, width, height);

  const cx = width * 0.5;
  const horizonY = height * 0.66;
  const chamberW = width * 0.42;
  const chamberTop = height * 0.06;

  ctx.save();
  ctx.strokeStyle = 'rgba(255, 255, 255, 0.16)';
  ctx.lineWidth = 1;

  // Inner vanishing room frame
  const innerLeft = cx - chamberW * 0.5;
  const innerRight = cx + chamberW * 0.5;

  // Perspective corner diagonals
  ctx.beginPath();
  ctx.moveTo(0, 0);
  ctx.lineTo(innerLeft, chamberTop);
  ctx.moveTo(width, 0);
  ctx.lineTo(innerRight, chamberTop);
  ctx.moveTo(0, height);
  ctx.lineTo(innerLeft, horizonY);
  ctx.moveTo(width, height);
  ctx.lineTo(innerRight, horizonY);
  ctx.stroke();

  // Horizontal perspective floor lines
  const floorSteps = 7;
  for (let i = 0; i <= floorSteps; i += 1) {
    const k = Math.pow(i / floorSteps, 1.75);
    const y = horizonY + (height - horizonY) * k;
    ctx.strokeStyle = `rgba(255, 255, 255, ${(0.08 + k * 0.14).toFixed(3)})`;
    ctx.beginPath();
    ctx.moveTo(0, y);
    ctx.lineTo(width, y);
    ctx.stroke();
  }

  // Radiating floor perspective meridians
  const rays = 12;
  for (let i = 1; i < rays; i += 1) {
    const frac = i / rays;
    const topX = innerLeft + (innerRight - innerLeft) * frac;
    const botX = width * frac;
    ctx.strokeStyle = 'rgba(255, 255, 255, 0.12)';
    ctx.beginPath();
    ctx.moveTo(topX, horizonY);
    ctx.lineTo(botX, height);
    ctx.stroke();
  }

  // Side wall vertical perspective ribs
  const sideRibs = 5;
  for (let i = 1; i <= sideRibs; i += 1) {
    const frac = i / (sideRibs + 1);
    const lx = innerLeft * frac;
    const rx = width - innerLeft * frac;
    ctx.strokeStyle = 'rgba(255, 255, 255, 0.09)';
    ctx.beginPath();
    ctx.moveTo(lx, 0);
    ctx.lineTo(lx, height);
    ctx.moveTo(rx, 0);
    ctx.lineTo(rx, height);
    ctx.stroke();
  }

  // Drifting structured-document wireframe cards on outer walls (wide viewports only)
  if (width >= 720) for (let i = 0; i < FLOATING_DOCS.length; i += 1) {
    const doc = FLOATING_DOCS[i];
    const x = doc.side < 0 ? width * doc.lane : width * (1 - doc.lane) - doc.w;
    const driftY = Math.sin(t * doc.speed + i * 1.3) * 8;
    const y = height * doc.baseY + driftY;
    const skew = doc.side < 0 ? -0.14 : 0.14;

    ctx.save();
    ctx.translate(x + doc.w * 0.5, y + doc.h * 0.5);
    ctx.transform(1, skew, 0, 1, 0, 0);

    const alpha = 0.24 + doc.depth * 0.28;
    ctx.strokeStyle = `rgba(255, 255, 255, ${alpha.toFixed(3)})`;
    ctx.fillStyle = `rgba(255, 255, 255, ${(alpha * 0.14).toFixed(3)})`;
    ctx.lineWidth = 1;

    ctx.beginPath();
    ctx.rect(-doc.w * 0.5, -doc.h * 0.5, doc.w, doc.h);
    ctx.fill();
    ctx.stroke();

    // Internal mini text-line wireframes
    ctx.strokeStyle = `rgba(255, 255, 255, ${(alpha * 0.85).toFixed(3)})`;
    for (let line = 0; line < 4; line += 1) {
      const ly = -doc.h * 0.3 + line * (doc.h * 0.18);
      const lw = line === 0 ? doc.w * 0.45 : doc.w * (0.68 - (line % 2) * 0.16);
      ctx.beginPath();
      ctx.moveTo(-doc.w * 0.35, ly);
      ctx.lineTo(-doc.w * 0.35 + lw, ly);
      ctx.stroke();
    }
    ctx.restore();
  }

  if (typeof ctx.createRadialGradient === 'function') {
    const grad = ctx.createRadialGradient(
      cx,
      height * 0.42,
      Math.min(width, height) * 0.1,
      cx,
      height * 0.45,
      Math.max(width, height) * 0.56,
    );
    grad.addColorStop(0, 'rgba(18, 53, 184, 0.52)');
    grad.addColorStop(0.55, 'rgba(18, 53, 184, 0.18)');
    grad.addColorStop(1, 'rgba(18, 53, 184, 0)');
    ctx.fillStyle = grad;
    ctx.fillRect(0, 0, width, height);
  }

  ctx.restore();
}

export function PerspectiveWireframeCanvas({ className }: PerspectiveWireframeCanvasProps) {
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
      drawPerspectiveChamber(ctx, cssW, cssH, timeSec);
    };

    renderFrame(0.8);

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
  }, [reducedMotion]);

  return (
    <canvas
      ref={canvasRef}
      width={1200}
      height={420}
      aria-hidden="true"
      data-testid="perspective-wireframe-canvas"
      className={className}
    />
  );
}
