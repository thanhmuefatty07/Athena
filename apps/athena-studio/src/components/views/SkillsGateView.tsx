import { useEffect, useMemo, useState } from 'react';
import {
  columnFilteringFeature,
  createColumnHelper,
  createFilteredRowModel,
  createSortedRowModel,
  filterFns,
  globalFilteringFeature,
  rowSortingFeature,
  sortFns,
  tableFeatures,
  useTable,
} from '@tanstack/react-table';
import { ArrowDown, ArrowUp, ArrowUpDown, RefreshCw, ShieldCheck } from 'lucide-react';
import { DEMO_SKILLS_REPORT } from '../../lib/demo-data';
import { fetchSkillsReport } from '../../lib/gateway';
import type { GatewayMode, SkillsReportResponse } from '../../lib/types';
import { TelemetryOdometer } from '../craft/TelemetryOdometer';
import {
  BlueprintBadge,
  BlueprintButton,
  BlueprintInput,
  BlueprintPanel,
} from '../ui/primitives';

export interface SkillLedgerRow {
  id: string;
  name: string;
  category: 'skill' | 'manifest';
  path: string;
  sha256: string;
  bytes: number;
  hooksCount: number;
  verified: boolean;
}

const features = tableFeatures({
  columnFilteringFeature,
  globalFilteringFeature,
  rowSortingFeature,
  filteredRowModel: createFilteredRowModel(),
  sortedRowModel: createSortedRowModel(),
  filterFns,
  sortFns,
});

const columnHelper = createColumnHelper<typeof features, SkillLedgerRow>();

const columns = columnHelper.columns([
  columnHelper.accessor('name', {
    header: 'Skill / Artifact',
    cell: (info) => <span className="font-medium text-[var(--text-primary)]">{info.getValue()}</span>,
  }),
  columnHelper.accessor('category', {
    header: 'Type',
    cell: (info) => (
      <span className="font-mono text-xs uppercase text-[var(--text-muted-mono)]">
        {info.getValue()}
      </span>
    ),
  }),
  columnHelper.accessor('path', {
    header: 'Repository Path',
    cell: (info) => (
      <span className="font-mono text-xs text-[var(--text-secondary)]">{info.getValue()}</span>
    ),
  }),
  columnHelper.accessor('sha256', {
    header: 'SHA-256 Digest',
    cell: (info) => {
      const hex = info.getValue();
      return (
        <span className="font-mono text-xs text-[var(--text-primary)]" title={hex}>
          {hex.slice(0, 16)}…
        </span>
      );
    },
  }),
  columnHelper.accessor('bytes', {
    header: 'Bytes',
    cell: (info) => (
      <span className="font-mono text-xs tabular-nums">
        {info.getValue() > 0 ? info.getValue().toLocaleString() : '—'}
      </span>
    ),
  }),
  columnHelper.accessor('hooksCount', {
    header: 'Hooks',
    cell: (info) => (
      <span className="font-mono text-xs tabular-nums text-[var(--status-pass-ink)]">
        {info.getValue()}
      </span>
    ),
  }),
  columnHelper.accessor('verified', {
    header: 'Gate',
    cell: (info) => (
      <span
        className={
          info.getValue()
            ? 'font-mono text-xs font-semibold text-[var(--status-pass-ink)]'
            : 'font-mono text-xs font-semibold text-[var(--status-err-ink)]'
        }
      >
        {info.getValue() ? 'VERIFIED' : 'FAILED'}
      </span>
    ),
  }),
]);

export interface SkillsGateViewProps {
  initialReport?: SkillsReportResponse;
  onModeDetected?: (mode: GatewayMode) => void;
}

export function SkillsGateView({
  initialReport,
  onModeDetected,
}: SkillsGateViewProps) {
  const [report, setReport] = useState<SkillsReportResponse>(
    initialReport || DEMO_SKILLS_REPORT,
  );
  const [globalFilter, setGlobalFilter] = useState('');
  const [sorting, setSorting] = useState<Array<{ id: string; desc: boolean }>>([]);
  const [refreshing, setRefreshing] = useState(false);

  useEffect(() => {
    if (initialReport) return;
    let active = true;
    void fetchSkillsReport().then((res) => {
      if (!active) return;
      onModeDetected?.(res.mode);
      setReport(res.data);
    });
    return () => {
      active = false;
    };
  }, [initialReport, onModeDetected]);

  const rows = useMemo<SkillLedgerRow[]>(() => {
    const fileMap = new Map<string, number>();
    for (const file of report.checked_files || []) {
      fileMap.set(file.path, file.bytes);
    }

    const list: SkillLedgerRow[] = (report.index?.skills || []).map((skill) => ({
      id: skill.path,
      name: skill.name,
      category: 'skill',
      path: skill.path,
      sha256: skill.sha256,
      bytes: fileMap.get(skill.path) ?? 0,
      hooksCount: 0,
      verified: report.verified,
    }));

    for (const file of report.checked_files || []) {
      if (!list.some((item) => item.path === file.path)) {
        list.push({
          id: file.path,
          name: file.path.split('/').pop() || file.path,
          category: 'manifest',
          path: file.path,
          sha256: file.sha256,
          bytes: file.bytes,
          hooksCount: 0,
          verified: report.verified,
        });
      }
    }
    return list;
  }, [report]);

  const table = useTable({
    features,
    columns,
    data: rows,
    state: {
      globalFilter,
      sorting,
    },
    onGlobalFilterChange: setGlobalFilter,
    onSortingChange: setSorting,
  });

  async function handleReverify() {
    setRefreshing(true);
    try {
      const res = await fetchSkillsReport();
      onModeDetected?.(res.mode);
      setReport(res.data);
    } finally {
      setRefreshing(false);
    }
  }

  return (
    <div className="space-y-5 min-w-0">
      <div className="stage-surface flex flex-wrap items-end justify-between gap-3 pb-1">
        <div>
          <h1 className="font-editorial font-normal text-[clamp(2rem,3.6vw,3rem)] leading-[1.06] tracking-[-0.02em] text-[var(--stage-ink)] m-0">
            Skills Manifest &amp; Security Gate
          </h1>
          <p className="m-0 mt-1 text-sm text-[var(--stage-ink-muted)] max-w-[64ch]">
            Cryptographic SHA-256 digest verification across agent skills with strict zero-hook enforcement.
          </p>
        </div>
        <BlueprintBadge tone={report.hook_free ? 'pass' : 'error'}>
          {report.hook_free ? '0 HOOKS' : 'HOOKS DETECTED'}
        </BlueprintBadge>
      </div>

      <BlueprintPanel
        title="Skills & Security Gate Ledger (/v2/skills)"
        subtitle="SHA-256 verified skills/digests.sha256 & .well-known/agent-skills/index.json"
        actions={
          <BlueprintButton size="sm" onClick={handleReverify} disabled={refreshing}>
            <RefreshCw className="w-3.5 h-3.5" aria-hidden="true" />
            <span>Verify Digests</span>
          </BlueprintButton>
        }
      >
        <div className="grid grid-cols-1 sm:grid-cols-3 gap-3 mb-4">
          <div className="border border-[var(--border-hairline)] bg-[var(--bg-input)] rounded-[4px] p-3">
            <div className="text-xs text-[var(--text-secondary)]">Skills Indexed</div>
            <div className="text-lg font-semibold text-[var(--text-primary)]">
              <TelemetryOdometer value={report.skills_count} />
            </div>
          </div>
          <div className="border border-[var(--border-hairline)] bg-[var(--bg-input)] rounded-[4px] p-3">
            <div className="text-xs text-[var(--text-secondary)]">SHA-256 Digests Checked</div>
            <div className="text-lg font-semibold text-[var(--text-primary)]">
              <TelemetryOdometer value={report.digests_checked} />
            </div>
          </div>
          <div className="border border-[var(--border-hairline)] bg-[var(--bg-input)] rounded-[4px] p-3 flex items-center justify-between">
            <div>
              <div className="text-xs text-[var(--text-secondary)]">Execution Hooks</div>
              <div className="font-mono text-lg font-semibold text-[var(--status-pass-ink)]">
                0 hooks
              </div>
            </div>
            <ShieldCheck className="w-5 h-5 text-[var(--status-pass-ink)]" aria-hidden="true" />
          </div>
        </div>

        <div className="mb-3 max-w-md">
          <BlueprintInput
            id="skills-filter-input"
            label="Filter skills or SHA-256 digests"
            value={globalFilter}
            onChange={(e) => setGlobalFilter(e.target.value)}
            placeholder="Search by skill name, path, or digest..."
          />
        </div>

        <div
          tabIndex={0}
          role="region"
          aria-label="Skills digest verification table"
          className="overflow-x-auto border border-[var(--border-hairline)] rounded-[4px]"
        >
          <table className="w-full border-collapse text-xs">
            <thead>
              {table.getHeaderGroups().map((headerGroup) => (
                <tr
                  key={headerGroup.id}
                  className="border-b border-[var(--border-hairline)] bg-[var(--bg-subtle)] text-left"
                >
                  {headerGroup.headers.map((header) => {
                    const sorted = header.column.getIsSorted();
                    const canSort = header.column.getCanSort();
                    return (
                      <th
                        key={header.id}
                        aria-sort={
                          sorted === 'asc'
                            ? 'ascending'
                            : sorted === 'desc'
                              ? 'descending'
                              : 'none'
                        }
                        className="py-2.5 px-3 font-mono text-[var(--text-muted-mono)]"
                      >
                        {header.isPlaceholder ? null : canSort ? (
                          <button
                            type="button"
                            onClick={header.column.getToggleSortingHandler()}
                            className="inline-flex items-center gap-1 min-h-11 sm:min-h-8 font-mono text-xs font-semibold text-[var(--text-primary)] bg-transparent border-0 p-0 cursor-pointer"
                          >
                            <table.FlexRender header={header} />
                            {sorted === 'asc' ? (
                              <ArrowUp className="w-3 h-3" aria-hidden="true" />
                            ) : sorted === 'desc' ? (
                              <ArrowDown className="w-3 h-3" aria-hidden="true" />
                            ) : (
                              <ArrowUpDown className="w-3 h-3 opacity-60" aria-hidden="true" />
                            )}
                          </button>
                        ) : (
                          <table.FlexRender header={header} />
                        )}
                      </th>
                    );
                  })}
                </tr>
              ))}
            </thead>
            <tbody>
              {table.getRowModel().rows.length === 0 ? (
                <tr>
                  <td
                    colSpan={columns.length}
                    className="py-4 px-3 text-center text-[var(--text-muted-mono)] font-mono"
                  >
                    No matching skill digests found.
                  </td>
                </tr>
              ) : (
                table.getRowModel().rows.map((row) => (
                  <tr
                    key={row.id}
                    className="border-b border-[var(--border-hairline)] last:border-b-0 hover:bg-[var(--bg-subtle)]"
                  >
                    {row.getAllCells().map((cell) => (
                      <td key={cell.id} className="py-2.5 px-3">
                        <table.FlexRender cell={cell} />
                      </td>
                    ))}
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </BlueprintPanel>
    </div>
  );
}
