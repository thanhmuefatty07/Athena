import { Excalidraw } from '@excalidraw/excalidraw';
import '@excalidraw/excalidraw/index.css';

export interface ExcalidrawCanvasProps {
  theme: 'light' | 'dark';
}

export default function ExcalidrawCanvas({ theme }: ExcalidrawCanvasProps) {
  return (
    <div className="h-[420px] w-full rounded-sm border border-[var(--border-hairline)] overflow-hidden">
      <Excalidraw theme={theme} />
    </div>
  );
}
