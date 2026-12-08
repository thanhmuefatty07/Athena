import { useEffect, useRef, useState } from 'react';
import { Check, Copy, ChevronDown, ChevronUp } from 'lucide-react';
import { cn } from '../ui/primitives';

type SetupProtocol = 'mcp' | 'cli' | 'curl' | 'skill';

const SETUP_SNIPPETS: Record<
  SetupProtocol,
  { label: string; summary: string; code: string }
> = {
  mcp: {
    label: 'MCP',
    summary: 'Streamable HTTP MCP server',
    code: `{
  "mcpServers": {
    "athena": {
      "url": "http://127.0.0.1:8787/mcp",
      "transport": "streamable-http"
    }
  }
}`,
  },
  cli: {
    label: 'CLI',
    summary: 'Clean-room Rust extractor',
    code: `athena extract --url https://example.org/ --format toon --only-main-content`,
  },
  curl: {
    label: 'cURL',
    summary: 'Gateway /v2/scrape endpoint',
    code: `curl -sS http://127.0.0.1:8787/v2/scrape \\
  -H "Content-Type: application/json" \\
  -d '{"url":"https://example.org/","formats":["markdown","toon"],"onlyMainContent":true}'`,
  },
  skill: {
    label: 'Skill',
    summary: 'Zero-hook discovery manifest',
    code: `curl -sS http://127.0.0.1:8787/.well-known/agent-skills/index.json`,
  },
};

export interface AgentSetupBarProps {
  className?: string;
}

export function AgentSetupBar({ className }: AgentSetupBarProps) {
  const [protocol, setProtocol] = useState<SetupProtocol>('mcp');
  const [copied, setCopied] = useState(false);
  const [expanded, setExpanded] = useState(false);
  const timerRef = useRef<number | null>(null);

  const active = SETUP_SNIPPETS[protocol];

  useEffect(() => {
    return () => {
      if (timerRef.current !== null) {
        window.clearTimeout(timerRef.current);
      }
    };
  }, []);

  async function handleCopy() {
    try {
      if (navigator.clipboard && typeof navigator.clipboard.writeText === 'function') {
        await navigator.clipboard.writeText(active.code);
      }
    } catch {
      // Clipboard API may be unavailable in restricted headless contexts
    }
    setCopied(true);
    if (timerRef.current !== null) {
      window.clearTimeout(timerRef.current);
    }
    timerRef.current = window.setTimeout(() => {
      setCopied(false);
      timerRef.current = null;
    }, 1800);
  }

  return (
    <div className={cn('w-full max-w-2xl mx-auto', className)}>
      <div className="inline-flex flex-wrap items-center justify-center gap-2 rounded-[5px] border border-dashed border-[var(--stage-pill-bar-border)] bg-[var(--stage-pill-bar-bg)] px-3 py-1.5 backdrop-blur-xs">
        <span className="inline-flex items-center gap-1.5 font-mono text-xs text-[var(--stage-ink)]">
          <span
            aria-hidden="true"
            className="font-mono text-xs font-bold tracking-tight text-[var(--stage-accent)]"
          >
            &gt;_
          </span>
          <span>Setup for agents</span>
        </span>

        <div
          role="group"
          aria-label="Agent integration format"
          className="inline-flex items-center rounded-[3px] border border-[var(--stage-border)] p-0.5 gap-0.5"
        >
          {(Object.keys(SETUP_SNIPPETS) as SetupProtocol[]).map((key) => {
            const isSelected = key === protocol;
            return (
              <button
                key={key}
                type="button"
                aria-pressed={isSelected}
                onClick={() => {
                  setProtocol(key);
                  setCopied(false);
                }}
                className={cn(
                  'studio-transition min-h-11 min-w-11 sm:min-h-8 sm:min-w-0 px-2.5 rounded-[2px] font-mono text-xs sm:text-[11px] font-medium cursor-pointer border-0',
                  isSelected
                    ? 'bg-[var(--stage-pill-active-bg)] text-[var(--stage-pill-active-ink)] font-semibold'
                    : 'bg-transparent text-[var(--stage-ink-muted)] hover:text-[var(--stage-ink)]',
                )}
              >
                {SETUP_SNIPPETS[key].label}
              </button>
            );
          })}
        </div>

        <div className="inline-flex items-center gap-1.5">
          <button
            type="button"
            onClick={() => void handleCopy()}
            data-testid="agent-setup-copy-btn"
            aria-label={`Copy ${active.label} agent setup snippet`}
            className="studio-transition tactile-press inline-flex items-center justify-center gap-1.5 min-h-11 min-w-11 sm:min-h-8 sm:min-w-0 px-3 sm:px-2.5 rounded-[3px] border border-[var(--stage-border)] bg-transparent font-mono text-xs text-[var(--stage-ink)] hover:border-[var(--stage-accent)] cursor-pointer"
          >
            {copied ? (
              <>
                <Check className="w-3.5 h-3.5" aria-hidden="true" />
                <span>Copied</span>
              </>
            ) : (
              <>
                <Copy className="w-3.5 h-3.5" aria-hidden="true" />
                <span>Copy {active.label}</span>
              </>
            )}
          </button>

          <button
            type="button"
            onClick={() => setExpanded((prev) => !prev)}
            aria-expanded={expanded}
            aria-label={expanded ? 'Hide agent setup snippet' : 'Inspect agent setup snippet'}
            className="studio-transition inline-flex items-center justify-center min-h-11 min-w-11 sm:min-h-8 sm:min-w-8 rounded-[3px] border-0 bg-transparent text-[var(--stage-ink-muted)] hover:text-[var(--stage-ink)] cursor-pointer"
          >
            {expanded ? (
              <ChevronUp className="w-3.5 h-3.5" aria-hidden="true" />
            ) : (
              <ChevronDown className="w-3.5 h-3.5" aria-hidden="true" />
            )}
          </button>
        </div>
      </div>

      {expanded && (
        <div
          data-testid="agent-setup-preview"
          className="elevated-sheet mt-2 rounded-[4px] border border-[var(--border-hairline)] bg-[var(--bg-elevated)] p-3 text-left"
          style={{ boxShadow: 'var(--card-shadow)' }}
        >
          <div className="flex items-center justify-between gap-2 mb-1.5">
            <span className="font-mono text-[11px] uppercase text-[var(--text-muted-mono)]">
              {active.label} · {active.summary}
            </span>
            <span className="font-mono text-[11px] text-[var(--accent-text)]">
              127.0.0.1:8787
            </span>
          </div>
          <pre
            tabIndex={0}
            aria-label={`${active.label} agent setup command`}
            className="m-0 overflow-x-auto rounded-[3px] border border-[var(--border-hairline)] bg-[var(--bg-input)] p-2.5 font-mono text-xs text-[var(--text-primary)]"
          >
            <code>{active.code}</code>
          </pre>
        </div>
      )}
    </div>
  );
}
