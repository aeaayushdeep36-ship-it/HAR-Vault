import { useRef } from 'react';
import { ArrowRight, GitCompareArrows, Upload } from 'lucide-react';
import type { DiffSessionSummary, HarDiffDetail } from '../engine/types';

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

export function DiffBench({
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

  if (!summary) {
    return (
      <main className="calibration-bay">
        <div className="panel-card">
          <GitCompareArrows size={26} strokeWidth={1.6} color="var(--sky)" />
          <div>
            <div className="eyebrow" style={{ marginBottom: 6 }}>
              Differential bench
            </div>
            <h2>Compare two captures, route by route</h2>
            <p style={{ margin: '8px 0 0', color: 'var(--text-2)', lineHeight: 1.6 }}>
              Load two .har files to align normalized routes and diff status codes, latency,
              headers and JSON structure.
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

  const maxTime = Math.max(100, ...summary.items.map((i) => Math.max(i.timeA ?? 0, i.timeB ?? 0)));
  const chartW = Math.min(340, Math.max(140, summary.items.length * 16));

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
        </div>

        <div style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
          <svg
            className="butterfly-chart"
            width={chartW}
            height={46}
            aria-label="Latency and regression timeline"
          >
            <line x1={0} y1={23} x2="100%" y2={23} stroke="var(--line-3)" strokeWidth={1} />
            {summary.items.map((item, idx) => {
              const x = 8 + idx * 14;
              const hA = Math.max(2, Math.round(((item.timeA ?? 0) / maxTime) * 19));
              const hB = Math.max(2, Math.round(((item.timeB ?? 0) / maxTime) * 19));
              const isReg = item.statusChanged && (item.statusB ?? 0) >= 400;
              const isSelected = item.id === selectedId;
              return (
                <g key={item.id} onClick={() => onSelectItem(item.id)} style={{ cursor: 'pointer' }}>
                  <rect
                    x={x}
                    y={23 - hA}
                    width={8}
                    height={hA}
                    rx={2}
                    fill={isSelected ? 'var(--sky)' : 'var(--text-3)'}
                  />
                  <rect
                    x={x}
                    y={23}
                    width={8}
                    height={hB}
                    rx={2}
                    fill={isReg ? 'var(--coral)' : isSelected ? 'var(--sky)' : 'var(--mint)'}
                  />
                </g>
              );
            })}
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
        <section className="bench-pane">
          <div className="pane-subheader">
            <span className="pane-title">Route matrix · {summary.items.length}</span>
            <span className="eyebrow">Status · Δms · AST</span>
          </div>
          <div className="pane-scroll">
            {summary.items.map((item) => {
              const isReg = item.statusChanged && (item.statusB ?? 0) >= 400;
              const isSel = item.id === selectedId;
              const delta = item.latencyDeltaMs ?? 0;
              return (
                <div
                  key={item.id}
                  role="button"
                  tabIndex={0}
                  className={`diff-matrix-row telemetry ${isSel ? 'diff-matrix-row--selected' : ''}`}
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
                  <span className={`status-pill ${isReg ? 'status-pill--regression' : ''}`}>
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
                  <span className="diff-ast">
                    +{item.bodyAdded} ~{item.bodyChanged} -{item.bodyRemoved}
                  </span>
                </div>
              );
            })}
          </div>
        </section>

        <section className="bench-pane">
          <div className="pane-scroll">
            {!detail ? (
              <div className="empty-note">Select a matched route to inspect header and body deltas.</div>
            ) : (
              <div className="diff-detail">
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
                  <div style={{ border: '1px solid var(--line-1)', borderRadius: 10, overflow: 'hidden' }}>
                    <table className="kv-table telemetry">
                      <thead>
                        <tr>
                          <th style={{ width: 90 }}>State</th>
                          <th style={{ width: 170 }}>Header</th>
                          <th>Baseline → candidate</th>
                        </tr>
                      </thead>
                      <tbody>
                        {detail.headerDiffs
                          .filter((h) => h.state !== 'unchanged')
                          .map((h) => (
                            <tr key={h.name} className={`diff-row-${h.state}`}>
                              <td className="cell-strong">{h.state.toUpperCase()}</td>
                              <td>{h.name}</td>
                              <td className="cell-wrap">
                                {h.valueA ?? '∅'} → {h.valueB ?? '∅'}
                              </td>
                            </tr>
                          ))}
                        {detail.headerDiffs.every((h) => h.state === 'unchanged') && (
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

                <div>
                  <div className="eyebrow" style={{ marginBottom: 8 }}>
                    Structural JSON delta
                  </div>
                  <pre className="diff-code telemetry">
                    {detail.bodyDelta
                      ? JSON.stringify(detail.bodyDelta, null, 2)
                      : '// Zero structural differences under the current volatile filter.'}
                  </pre>
                </div>
              </div>
            )}
          </div>
        </section>
      </div>
    </div>
  );
}
