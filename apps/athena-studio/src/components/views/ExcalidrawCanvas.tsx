import { useEffect, useRef } from 'react';
import { Excalidraw } from '@excalidraw/excalidraw';
import '@excalidraw/excalidraw/index.css';

export interface ExcalidrawCanvasProps {
  theme: 'light' | 'dark';
}

function labelUnlabeledButtons(container: HTMLElement) {
  const buttons = container.querySelectorAll<HTMLButtonElement>('button');
  let unnamedIdx = 0;
  for (const btn of buttons) {
    const hasName =
      Boolean(btn.getAttribute('aria-label')?.trim()) ||
      Boolean(btn.getAttribute('aria-labelledby')?.trim()) ||
      Boolean(btn.getAttribute('title')?.trim()) ||
      Boolean(btn.textContent?.trim());
    if (!hasName) {
      unnamedIdx += 1;
      const testId = btn.getAttribute('data-testid');
      const fallback = testId
        ? `Sketchpad ${testId.replace(/[-_]+/g, ' ')}`
        : `Sketchpad tool control ${unnamedIdx}`;
      btn.setAttribute('aria-label', fallback);
    }
  }
}

export default function ExcalidrawCanvas({ theme }: ExcalidrawCanvasProps) {
  const hostRef = useRef<HTMLDivElement | null>(null);

  useEffect(() => {
    const host = hostRef.current;
    if (!host) return;
    labelUnlabeledButtons(host);
    const mo = new MutationObserver(() => labelUnlabeledButtons(host));
    mo.observe(host, { childList: true, subtree: true });
    return () => mo.disconnect();
  }, []);

  return (
    <div
      ref={hostRef}
      className="h-[420px] w-full rounded-[4px] border border-[var(--border-hairline)] overflow-hidden"
    >
      <Excalidraw theme={theme} />
    </div>
  );
}
