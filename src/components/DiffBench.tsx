import { memo, useEffect, useMemo, useRef } from 'react';
import { useVirtualizer } from '@tanstack/react-virtual';
import { ArrowRight, GitCompareArrows, Upload } from 'lucide-react';
import type { DiffSessionSummary, HarDiffDetail } from '../engine/types';
import { LoadingBench } from './LoadingBench';
import { computeButterflyLayout } from './perfHelpers';

const DIFF_ROW_H = 38;
const MAX_BUTTERFLY_BARS = 96;

interface DiffBenchProps {
  summary: DiffSessionSummary | null;
  selectedId: string | null;
  detail: HarDiffDetail | null;
  ignoreVolatile: boolean;
  onToggleVolatile: () => void;
  onSelectItem: (id: string) => void;
  onLoadDiffFiles: (fileA: File, fileB: File) => void;
  onLoadDemo02: () => void;
}

export const DiffBench = memo(function DiffBench({
  summary,
  selectedId,
  detail,
  ignoreVolatile,
  onToggleVolatile,
  onSelectItem,
  onLoadDiffFiles,
  onLoadDemo02,
}: DiffBenchProps) {
  const inputRef = useRef<HTMLInputElement>(null);
  const matrixScrollRef = useRef<HTMLDivElement>(null);

  const items = summary?.items ?? [];

  const rowVirtualizer = useVirtualizer({
    count: items.length,
    getScrollElement: () => matrixScrollRef.current,
    estimateSize: () => DIFF_ROW_H,
    overscan: 12,
  });

  // Auto-scroll selected diff route into view on J/K navigation or butterfly chart click
  const selectedPos = useMemo(
    () => (selectedId ? items.findIndex((i) => i.id === selectedId) : -1),
    [items, selectedId],
  );

  useEffect(() => {
    if (selectedPos >= 0) {
      rowVirtualizer.scrollToIndex(selectedPos, { align: 'auto' });
    }
  }, [selectedPos, rowVirtualizer]);

  const butterfly = useMemo(
    () => computeButterflyLayout(items, selectedId, MAX_BUTTERFLY_BARS),
    [items, selectedId],
  );

  const changedHeaderDiffs = useMemo(
    () => (detail?.headerDiffs ?? []).filter((h) => h.state !== 'unchanged'),
    [detail?.headerDiffs],
  );

  const changedQueryDiffs = useMemo(
    () => (detail?.queryDiffs ?? []).filter((q) => q.state !== 'unchanged'),
    [detail?.queryDiffs],
  );

  const requestBodyDeltaText = useMemo(
    () => (detail?.requestBodyDelta != null ? JSON.stringify(detail.requestBodyDelta, null, 2) : null),
    [detail?.requestBodyDelta],
  );

  const responseBodyDeltaText = useMemo(
    () =>
      detail?.bodyDelta != null
        ? JSON.stringify(detail.bodyDelta, null, 2)
        : 'No structural differences under the current volatile filter.',
    [detail?.bodyDelta],
  );

  if (!summary) {
    return (
      <main className="empty-bench-folio">
        <div className="panel-card">
          <GitCompareArrows size={22} strokeWidth={1.7} color="var(--sky)" />
          <div>
            <div className="eyebrow" style={{ marginBottom: 6 }}>
              Differential bench
            </div>
            <h2>Compare two captures, route by route</h2>
            <p style={{ margin: '8px 0 0', color: 'var(--text-2)', lineHeight: 1.6 }}>
              Load two .har files to align normalized routes and diff status codes, latency,
              headers, query params, and JSON structure.
            </p>
          </div>
          <div className="panel-card__actions">
            <button type="button" className="btn btn--primary" onClick={onLoadDemo02}>
              Load demo 02 · staging vs. prod
            </button>
            <button type="button" className="btn" onClick={() => inputRef.current?.click()}>
              <Upload size={14} strokeWidth={1.8} />
              Select 2 .har files
            </button>
          </div>
          <input
            ref={inputRef}
            type="file"
            accept=".har,.json"
            multiple
            style={{ display: 'none' }}
            onChange={(e) => {
              const files = e.target.files;
              if (files && files.length >= 2) {
                onLoadDiffFiles(files[0], files[1]);
              }
            }}
          />
        </div>
      </main>
    );
  }

  return (
    <div className="diff-shell">
      <div className="butterfly-bar">
        <div className="telemetry-strip">
          <div className="telemetry-stat">
            <span className="telemetry-stat__label">Baseline → candidate</span>
            <span className="telemetry-stat__val telemetry">
              {summary.fileNameA} → {summary.fileNameB}
            </span>
          </div>
          <div className="telemetry-stat">
            <span className="telemetry-stat__label">Matched / regressions</span>
            <span className="telemetry-stat__val telemetry">
              {summary.matchedCount} matched ·{' '}
              <span
                style={{
                  color: summary.statusRegressions > 0 ? 'var(--coral)' : 'var(--mint)',
                }}
              >
                {summary.statusRegressions} regressions
              </span>
            </span>
          </div>
          <div className="telemetry-stat">
            <span className="telemetry-stat__label">Diff time</span>
            <span className="telemetry-stat__val telemetry">{summary.processingMs.toFixed(1)} ms</span>
          </div>
        </div>

        <div style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
          <svg
            className="butterfly-chart"
            width={butterfly.chartW}
            height={46}
            viewBox={`0 0 ${butterfly.chartW} 46`}
            aria-label="Latency and regression timeline"
          >
            <line x1={0} y1={23} x2={butterfly.chartW} y2={23} stroke="var(--line-2)" strokeWidth={1} />
            {butterfly.bars.map((bar) => (
              <g
                key={bar.id}
                onClick={() => onSelectItem(bar.targetId)}
                style={{ cursor: 'pointer' }}
              >
                <title>{bar.label}</title>
                <rect
                  x={bar.x}
                  y={23 - bar.hA}
                  width={butterfly.barW}
                  height={bar.hA}
                  rx={0}
                  fill={bar.isSelected ? 'var(--sky)' : 'var(--line-3)'}
                />
                <rect
                  x={bar.x}
                  y={23}
                  width={butterfly.barW}
                  height={bar.hB}
                  rx={0}
                  fill={bar.isReg ? 'var(--coral)' : bar.isSelected ? 'var(--sky)' : 'var(--mint)'}
                />
              </g>
            ))}
          </svg>

          <button
            type="button"
            className="btn"
            aria-pressed={ignoreVolatile}
            onClick={onToggleVolatile}
            title="Ignore non-deterministic keys (timestamp, createdAt, requestId, traceId, nonce, uuid)"
          >
            Ignore volatile: {ignoreVolatile ? 'on' : 'off'}
          </button>
        </div>
      </div>

      <div className="split-bench">
        <section className="bench-pane" aria-label="Diff route matrix">
          <div className="pane-subheader">
            <span className="pane-title">Route matrix · {items.length}</span>
            <span className="eyebrow">Status · Δms · AST</span>
          </div>
          <div ref={matrixScrollRef} className="pane-scroll" style={{ position: 'relative' }}>
            <div style={{ position: 'relative', width: '100%', height: rowVirtualizer.getTotalSize() }}>
              {rowVirtualizer.getVirtualItems().map((vRow) => {
                const item = items[vRow.index];
                const isReg = item.statusChanged && (item.statusB ?? 0) >= 400;
                const isSel = item.id === selectedId;
                const delta = item.latencyDeltaMs ?? 0;
                return (
                  <div
                    key={item.id}
                    role="button"
                    tabIndex={0}
                    className={`diff-matrix-row telemetry ${isSel ? 'diff-matrix-row--selected' : ''}`}
                    style={{
                      position: 'absolute',
                      top: 0,
                      left: 0,
                      width: '100%',
                      transform: `translateY(${vRow.start}px)`,
                    }}
                    onClick={() => onSelectItem(item.id)}
                    onKeyDown={(e) => {
                      if (e.key === 'Enter') onSelectItem(item.id);
                    }}
                  >
                    <span className="method-tag" data-m={item.method.toUpperCase()}>
                      {item.method}
                    </span>
                    <span className="patchbay-row__path" title={item.normalizedPath}>
                      {item.normalizedPath}
                    </span>
                    <span className={`status-code-cell ${isReg ? 'status-code-cell--regression' : ''}`}>
                      {item.statusA ?? '—'}
                      {item.statusChanged && (
                        <>
                          <ArrowRight size={9} />
                          {item.statusB ?? '—'}
                        </>
                      )}
                    </span>
                    <span
                      className={`diff-delta ${delta > 80 ? 'diff-delta--slow' : delta < -20 ? 'diff-delta--fast' : ''}`}
                    >
                      {delta > 0 ? `+${delta}ms` : `${delta}ms`}
                    </span>
                    <span
                      className="diff-ast"
                      title={`Response AST: +${item.bodyAdded} ~${item.bodyChanged} -${item.bodyRemoved}${item.queryChanges ? ` · Query: ${item.queryChanges}` : ''}${item.requestBodyChanges ? ` · Req body: ${item.requestBodyChanges}` : ''}`}
                    >
                      +{item.bodyAdded} ~{item.bodyChanged} -{item.bodyRemoved}
                      {((item.queryChanges ?? 0) > 0 || (item.requestBodyChanges ?? 0) > 0) && (
                        <span style={{ color: 'var(--sky)', marginLeft: 5 }}>
                          {(item.queryChanges ?? 0) > 0 ? `Q${item.queryChanges}` : ''}
                          {(item.queryChanges ?? 0) > 0 && (item.requestBodyChanges ?? 0) > 0 ? ' ' : ''}
                          {(item.requestBodyChanges ?? 0) > 0 ? `R${item.requestBodyChanges}` : ''}
                        </span>
                      )}
                    </span>
                  </div>
                );
              })}
            </div>
          </div>
        </section>

        <section className="bench-pane" aria-label="Diff detail inspector">
          <div className="pane-scroll">
            {!detail ? (
              selectedId ? (
                <LoadingBench
                  variant="inline"
                  title="Computing AST Diff"
                  subtitle="Aligning headers, query params, and JSON payloads…"
                  skeletonRows={4}
                />
              ) : (
                <div className="empty-note">Select a matched route to inspect header and body deltas.</div>
              )
            ) : (
              <div key={detail.id} className="diff-detail">
                <div className="diff-detail__head">
                  <strong className="telemetry" style={{ fontSize: 13 }}>
                    {detail.method} {detail.normalizedPath}
                  </strong>
                  <span className="badge">
                    Volatile keys {detail.volatileIgnored ? 'stripped' : 'included'}
                  </span>
                </div>

                <div>
                  <div className="eyebrow" style={{ marginBottom: 8 }}>
                    Header deltas
                  </div>
                  <div className="diff-table-frame">
                    <table className="kv-table telemetry">
                      <thead>
                        <tr>
                          <th style={{ width: 90 }}>State</th>
                          <th style={{ width: 170 }}>Header</th>
                          <th>Baseline → candidate</th>
                        </tr>
                      </thead>
                      <tbody>
                        {changedHeaderDiffs.map((h) => (
                          <tr key={h.name} className={`diff-row-${h.state}`}>
                            <td className="cell-strong">{h.state.toUpperCase()}</td>
                            <td>{h.name}</td>
                            <td className="cell-wrap">
                              {h.valueA ?? '∅'} → {h.valueB ?? '∅'}
                            </td>
                          </tr>
                        ))}
                        {changedHeaderDiffs.length === 0 && (
                          <tr>
                            <td colSpan={3} className="cell-muted">
                              All request and response headers are identical.
                            </td>
                          </tr>
                        )}
                      </tbody>
                    </table>
                  </div>
                </div>

                {changedQueryDiffs.length > 0 && (
                  <div>
                    <div className="eyebrow" style={{ marginBottom: 8 }}>
                      Query parameter deltas
                    </div>
                    <div className="diff-table-frame">
                      <table className="kv-table telemetry">
                        <thead>
                          <tr>
                            <th style={{ width: 90 }}>State</th>
                            <th style={{ width: 170 }}>Param</th>
                            <th>Baseline → candidate</th>
                          </tr>
                        </thead>
                        <tbody>
                          {changedQueryDiffs.map((q) => (
                            <tr key={q.name} className={`diff-row-${q.state}`}>
                              <td className="cell-strong">{q.state.toUpperCase()}</td>
                              <td>{q.name}</td>
                              <td className="cell-wrap">
                                {q.valueA ?? '∅'} → {q.valueB ?? '∅'}
                              </td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  </div>
                )}

                {requestBodyDeltaText != null && (
                  <div>
                    <div className="eyebrow" style={{ marginBottom: 8 }}>
                      Request JSON delta
                    </div>
                    <pre className="diff-code telemetry">{requestBodyDeltaText}</pre>
                  </div>
                )}

                <div>
                  <div className="eyebrow" style={{ marginBottom: 8 }}>
                    Response structural JSON delta
                  </div>
                  <pre className="diff-code telemetry">{responseBodyDeltaText}</pre>
                </div>
              </div>
            )}
          </div>
        </section>
      </div>
    </div>
  );
});
