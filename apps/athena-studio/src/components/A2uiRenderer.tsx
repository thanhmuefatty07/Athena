import React, { useMemo, useState } from 'react';
import { ShieldAlert, ShieldCheck } from 'lucide-react';
import { Tabs as BaseTabs } from '@base-ui/react/tabs';
import {
  resolveA2uiBinding,
  sanitizeImageSrc,
  validateA2uiSurfaceMessages,
  type A2uiComponentRecord,
  type A2uiValidationResult,
} from '../lib/a2ui';
import { BlueprintBadge, BlueprintButton } from './ui/primitives';

export interface A2uiRendererProps {
  messages: unknown;
  onAction?: (actionName: string) => void;
}

function getChildIds(props: Record<string, unknown>): string[] {
  const children = props.children as Record<string, unknown> | string[] | undefined;
  if (Array.isArray(children)) {
    return children.filter((c): c is string => typeof c === 'string');
  }
  if (children && typeof children === 'object' && Array.isArray(children.explicitList)) {
    return children.explicitList.filter((c): c is string => typeof c === 'string');
  }
  if (typeof props.child === 'string') {
    return [props.child];
  }
  return [];
}

interface NodeRenderProps {
  id: string;
  validation: A2uiValidationResult;
  visited: Set<string>;
  fieldValues: Record<string, string>;
  onFieldChange: (id: string, val: string) => void;
  onAction?: (actionName: string) => void;
}

function renderA2uiNode({
  id,
  validation,
  visited,
  fieldValues,
  onFieldChange,
  onAction,
}: NodeRenderProps): React.ReactNode {
  if (visited.has(id)) return null;
  const comp: A2uiComponentRecord | undefined = validation.components.get(id);
  if (!comp) return null;

  const nextVisited = new Set(visited);
  nextVisited.add(id);

  const renderChild = (childId: string) =>
    renderA2uiNode({
      id: childId,
      validation,
      visited: nextVisited,
      fieldValues,
      onFieldChange,
      onAction,
    });

  const { props } = comp;
  const dm = validation.dataModel;

  switch (comp.type) {
    case 'Column': {
      const childIds = getChildIds(props);
      return (
        <div key={id} className="flex flex-col gap-3 min-w-0">
          {childIds.map((cid) => renderChild(cid))}
        </div>
      );
    }
    case 'Row': {
      const childIds = getChildIds(props);
      return (
        <div key={id} className="flex flex-wrap items-center justify-between gap-3 min-w-0">
          {childIds.map((cid) => renderChild(cid))}
        </div>
      );
    }
    case 'Card': {
      const childIds = getChildIds(props);
      return (
        <div
          key={id}
          className="border border-[var(--border-hairline)] bg-[var(--bg-input)] rounded-sm p-3 min-w-0"
        >
          {childIds.map((cid) => renderChild(cid))}
        </div>
      );
    }
    case 'Text': {
      const text = resolveA2uiBinding(props.text, dm);
      const hint = String(props.usageHint || 'body');
      if (hint === 'h1' || hint === 'h2' || hint === 'h3') {
        return (
          <h3 key={id} className="text-sm font-semibold text-[var(--text-primary)] m-0">
            {text}
          </h3>
        );
      }
      if (hint === 'caption') {
        return (
          <p key={id} className="text-xs font-mono text-[var(--text-secondary)] m-0 break-words">
            {text}
          </p>
        );
      }
      return (
        <p key={id} className="text-sm text-[var(--text-primary)] m-0 break-words">
          {text}
        </p>
      );
    }
    case 'Badge': {
      const label = resolveA2uiBinding(props.text ?? props.label, dm) || 'STATUS';
      const tone = props.tone === 'pass' || props.tone === 'warn' || props.tone === 'error'
        ? props.tone
        : 'neutral';
      return (
        <BlueprintBadge key={id} tone={tone}>
          {label}
        </BlueprintBadge>
      );
    }
    case 'Code': {
      const code = resolveA2uiBinding(props.text ?? props.code, dm);
      return (
        <pre
          key={id}
          tabIndex={0}
          aria-label="A2UI code snippet"
          className="m-0 overflow-x-auto rounded-sm border border-[var(--border-hairline)] bg-[var(--bg-subtle)] px-3 py-2 font-mono text-xs text-[var(--text-primary)]"
        >
          <code>{code}</code>
        </pre>
      );
    }
    case 'Divider':
      return <hr key={id} className="border-0 border-t border-[var(--border-hairline)] my-1" />;
    case 'Button': {
      const label = resolveA2uiBinding(props.label ?? props.text, dm) || 'Action';
      const actionName =
        typeof (props.action as Record<string, unknown> | undefined)?.name === 'string'
          ? String((props.action as Record<string, unknown>).name)
          : label;
      return (
        <BlueprintButton key={id} variant="primary" size="sm" onClick={() => onAction?.(actionName)}>
          {label}
        </BlueprintButton>
      );
    }
    case 'Image': {
      const rawUrl = resolveA2uiBinding(props.url ?? props.src, dm);
      const safeSrc = sanitizeImageSrc(rawUrl);
      const alt = resolveA2uiBinding(props.alt, dm) || 'A2UI visual asset';
      if (!safeSrc) return null;
      return (
        <img
          key={id}
          src={safeSrc}
          alt={alt}
          className="max-w-full h-auto rounded-sm border border-[var(--border-hairline)]"
        />
      );
    }
    case 'List': {
      const items = Array.isArray(props.items)
        ? props.items.map((item) => resolveA2uiBinding(item, dm)).filter(Boolean)
        : [];
      const childIds = getChildIds(props);
      return (
        <ul key={id} className="m-0 pl-4 space-y-1 text-xs text-[var(--text-secondary)]">
          {items.map((txt, idx) => (
            <li key={`${id}-item-${idx}`}>{txt}</li>
          ))}
          {childIds.map((cid) => (
            <li key={cid}>{renderChild(cid)}</li>
          ))}
        </ul>
      );
    }
    case 'TextField': {
      const label = resolveA2uiBinding(props.label, dm) || `Field ${id}`;
      const value = fieldValues[id] ?? resolveA2uiBinding(props.text ?? props.value, dm);
      const inputId = `a2ui-field-${id}`;
      return (
        <div key={id} className="flex flex-col gap-1">
          <label htmlFor={inputId} className="text-xs font-medium text-[var(--text-secondary)]">
            {label}
          </label>
          <input
            id={inputId}
            type="text"
            value={value}
            onChange={(e) => onFieldChange(id, e.target.value)}
            className="min-h-10 rounded-sm border border-[var(--border-hairline)] bg-[var(--bg-elevated)] px-3 py-1.5 text-sm text-[var(--text-primary)]"
          />
        </div>
      );
    }
    case 'Tabs': {
      const tabItems = Array.isArray(props.tabItems)
        ? (props.tabItems as Array<{ title?: unknown; child?: string }>)
        : [];
      if (tabItems.length === 0) return null;
      return (
        <BaseTabs.Root key={id} defaultValue="0" className="flex flex-col gap-2">
          <BaseTabs.List className="flex flex-wrap gap-1 border-b border-[var(--border-hairline)] pb-1">
            {tabItems.map((tab, idx) => (
              <BaseTabs.Tab
                key={`${id}-tab-${idx}`}
                value={String(idx)}
                className="px-2.5 py-1.5 text-xs font-medium text-[var(--text-secondary)] data-[active]:text-[var(--text-primary)] data-[active]:border-b-2 data-[active]:border-[var(--accent-primary)] cursor-pointer"
              >
                {resolveA2uiBinding(tab.title, dm) || `Tab ${idx + 1}`}
              </BaseTabs.Tab>
            ))}
          </BaseTabs.List>
          {tabItems.map((tab, idx) => (
            <BaseTabs.Panel key={`${id}-panel-${idx}`} value={String(idx)}>
              {tab.child ? renderChild(tab.child) : null}
            </BaseTabs.Panel>
          ))}
        </BaseTabs.Root>
      );
    }
    case 'AudioPlayer': {
      const rawUrl = resolveA2uiBinding(props.url ?? props.src, dm);
      const safeUrl = /^https?:\/\//i.test(rawUrl.trim()) ? rawUrl.trim() : null;
      const label = resolveA2uiBinding(props.label ?? props.text, dm) || 'Audio clip';
      return (
        <div key={id} className="space-y-1">
          <span className="text-xs text-[var(--text-secondary)]">{label}</span>
          {safeUrl ? (
            <audio controls preload="none" src={safeUrl} className="w-full" aria-label={label} />
          ) : (
            <span className="text-xs font-mono text-[var(--text-muted-mono)]">{label}</span>
          )}
        </div>
      );
    }
    case 'Video': {
      const rawUrl = resolveA2uiBinding(props.url ?? props.src, dm);
      const safeUrl = /^https?:\/\//i.test(rawUrl.trim()) ? rawUrl.trim() : null;
      const label = resolveA2uiBinding(props.label ?? props.text, dm) || 'Video clip';
      return (
        <div key={id} className="space-y-1">
          <span className="text-xs text-[var(--text-secondary)]">{label}</span>
          {safeUrl ? (
            <video controls preload="none" src={safeUrl} className="w-full rounded-sm border border-[var(--border-hairline)]" aria-label={label} />
          ) : (
            <span className="text-xs font-mono text-[var(--text-muted-mono)]">{label}</span>
          )}
        </div>
      );
    }
    case 'CheckBox': {
      const label = resolveA2uiBinding(props.label ?? props.text, dm) || 'Option';
      const checked = Object.prototype.hasOwnProperty.call(fieldValues, id)
        ? fieldValues[id] === 'true'
        : props.checked === true || props.value === true;
      return (
        <label key={id} className="inline-flex items-center gap-2 text-sm text-[var(--text-primary)]">
          <input
            type="checkbox"
            checked={checked}
            onChange={(e) => onFieldChange(id, e.target.checked ? 'true' : 'false')}
          />
          <span>{label}</span>
        </label>
      );
    }
    case 'DateTimeInput': {
      const label = resolveA2uiBinding(props.label ?? props.text, dm) || 'Date & Time';
      const val = fieldValues[id] ?? resolveA2uiBinding(props.value, dm);
      return (
        <label key={id} className="flex flex-col gap-1 text-xs text-[var(--text-secondary)]">
          <span>{label}</span>
          <input
            type="datetime-local"
            value={val}
            onChange={(e) => onFieldChange(id, e.target.value)}
            className="rounded-sm border border-[var(--border-hairline)] bg-[var(--bg-input)] px-2.5 py-1.5 text-sm text-[var(--text-primary)]"
          />
        </label>
      );
    }
    case 'Icon': {
      const name = resolveA2uiBinding(props.name ?? props.text ?? props.label, dm) || 'icon';
      return (
        <span
          key={id}
          role="img"
          aria-label={name}
          className="inline-flex items-center justify-center rounded-sm border border-[var(--border-hairline)] px-1.5 py-0.5 font-mono text-[11px] text-[var(--text-secondary)]"
        >
          {name}
        </span>
      );
    }
    case 'Modal': {
      const title = resolveA2uiBinding(props.title ?? props.label ?? props.text, dm) || 'Details';
      const childIds = getChildIds(props);
      return (
        <div
          key={id}
          role="dialog"
          aria-label={title}
          className="rounded-sm border border-[var(--border-hairline)] bg-[var(--bg-card)] p-3 space-y-2"
        >
          <p className="m-0 text-xs font-semibold text-[var(--text-primary)]">{title}</p>
          {childIds.map((cid) => renderChild(cid))}
        </div>
      );
    }
    case 'MultipleChoice': {
      const label = resolveA2uiBinding(props.label ?? props.text, dm) || 'Select';
      const rawOpts = Array.isArray(props.options) ? props.options : [];
      const opts = rawOpts.map((o) => resolveA2uiBinding(o, dm)).filter(Boolean);
      return (
        <fieldset key={id} className="m-0 border border-[var(--border-hairline)] rounded-sm p-2 space-y-1">
          <legend className="text-xs text-[var(--text-secondary)] px-1">{label}</legend>
          {opts.map((opt, idx) => (
            <label key={`${id}-opt-${idx}`} className="flex items-center gap-2 text-xs text-[var(--text-primary)]">
              <input
                type="radio"
                name={id}
                value={opt}
                checked={(fieldValues[id] ?? '') === opt}
                onChange={() => onFieldChange(id, opt)}
              />
              <span>{opt}</span>
            </label>
          ))}
        </fieldset>
      );
    }
    case 'Slider': {
      const label = resolveA2uiBinding(props.label ?? props.text, dm) || 'Range';
      const min = typeof props.min === 'number' ? props.min : 0;
      const max = typeof props.max === 'number' ? props.max : 100;
      const val = fieldValues[id] ?? String(typeof props.value === 'number' ? props.value : min);
      return (
        <label key={id} className="flex flex-col gap-1 text-xs text-[var(--text-secondary)]">
          <span>{label}: {val}</span>
          <input
            type="range"
            min={min}
            max={max}
            value={val}
            onChange={(e) => onFieldChange(id, e.target.value)}
          />
        </label>
      );
    }
    default:
      return null;
  }
}

export function A2uiRenderer({ messages, onAction }: A2uiRendererProps) {
  const [fieldValues, setFieldValues] = useState<Record<string, string>>({});
  const validation = useMemo(() => validateA2uiSurfaceMessages(messages), [messages]);

  return (
    <div className="space-y-3" data-testid="a2ui-renderer">
      <div className="flex flex-wrap items-center justify-between gap-2 text-xs font-mono text-[var(--text-secondary)]">
        <span className="inline-flex items-center gap-1.5">
          {validation.rejections.length === 0 ? (
            <ShieldCheck className="w-4 h-4 text-[var(--status-pass-ink)]" aria-hidden="true" />
          ) : (
            <ShieldAlert className="w-4 h-4 text-[var(--status-err-ink)]" aria-hidden="true" />
          )}
          <span>Surface: {validation.surfaceId}</span>
        </span>
        <span>
          {validation.components.size} valid / {validation.rejections.length} blocked
        </span>
      </div>

      {validation.rejections.length > 0 && (
        <div
          role="alert"
          data-testid="a2ui-security-notice"
          className="rounded-sm border border-[var(--status-err-ink)] bg-[var(--status-err-bg)] p-3 text-[var(--status-err-ink)]"
        >
          <p className="text-xs font-semibold uppercase tracking-wider m-0">
            Security Notice: A2UI Payload Rejected
          </p>
          <ul className="m-0 mt-1.5 pl-4 space-y-1 font-mono text-xs">
            {validation.rejections.map((rej, idx) => (
              <li key={`${rej.code}-${idx}`}>
                [{rej.code}] {rej.message}
              </li>
            ))}
          </ul>
        </div>
      )}

      {validation.valid && (
        <div className="border border-[var(--border-hairline)] bg-[var(--bg-elevated)] rounded-sm p-3">
          {renderA2uiNode({
            id: validation.rootId,
            validation,
            visited: new Set(),
            fieldValues,
            onFieldChange: (fid, val) => setFieldValues((prev) => ({ ...prev, [fid]: val })),
            onAction,
          })}
        </div>
      )}
    </div>
  );
}
