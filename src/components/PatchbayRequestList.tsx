import { useMemo, useRef } from 'react';
import { useVirtualizer } from '@tanstack/react-virtual';
import { Search, X } from 'lucide-react';
import type { EntrySummary } from '../engine/types';

interface PatchbayRequestListProps {
  entries: EntrySummary[];
  selectedIndex: number;
  onSelectIndex: (index: number) => void;
  activeToken: string | null;
  onClearToken: () => void;
  filterText: string;
  onFilterChange: (val: string) => void;
  filterInputRef: React.RefObject<HTMLInputElement>;
}

const ROW_H = 36;
const RAIL_COLORS = ['#5dadff', '#3de0a5', '#f5b83d', '#ff7ab6'];

function statusClass(status: number): string {
  if (status >= 500) return 'status--5xx';
  if (status >= 400) return 'status--4xx';
  if (status >= 300) return 'status--3xx';
  return 'status--2xx';
}

export function PatchbayRequestList({
  entries,
  selectedIndex,
  onSelectIndex,
  activeToken,
  onClearToken,
  filterText,
  onFilterChange,
  filterInputRef,
}: PatchbayRequestListProps) {
  const parentRef = useRef<HTMLDivElement>(null);

  const filteredEntries = useMemo(() => {
    const q = filterText.trim().toLowerCase();
    if (!q) return entries;
    return entries.filter((e) => {
      if (q.startsWith('status:')) {
        const code = q.slice(7).trim();
        return String(e.status).startsWith(code);
      }
      if (q === 'leaks:>0' || q === 'secrets:>0') {
        return e.secretCount > 0;
      }
      if (q.startsWith('token:')) {
        const tok = q.slice(6).trim();
        return e.tokens.some((t) => t.toLowerCase().includes(tok));
      }
      return (
        e.path.toLowerCase().includes(q) ||
        e.method.toLowerCase().includes(q) ||
        String(e.status).includes(q)
      );
    });
  }, [entries, filterText]);

  const rowVirtualizer = useVirtualizer({
    count: filteredEntries.length,
    getScrollElement: () => parentRef.current,
    estimateSize: () => ROW_H,
    overscan: 10,
  });

  // SVG patchbay sightline tracks (up to 4 top tokens, or the focused activeToken)
  const patchTracks = useMemo(() => {
    const tokenCounts = new Map<string, number>();
    for (const e of filteredEntries) {
      for (const t of e.tokens) {
        tokenCounts.set(t, (tokenCounts.get(t) ?? 0) + 1);
      }
    }
    const sorted = Array.from(tokenCounts.entries())
      .sort((a, b) => b[1] - a[1])
      .map(([t]) => t)
      .slice(0, 4);

    if (activeToken && !sorted.includes(activeToken)) {
      sorted[0] = activeToken;
    }

    return sorted.map((token, laneIdx) => {
      const rowPositions: number[] = [];
      filteredEntries.forEach((e, rowIdx) => {
        if (e.tokens.includes(token)) {
          rowPositions.push(rowIdx * ROW_H + ROW_H / 2);
        }
      });
      return {
        token,
        x: 10 + laneIdx * 10,
        color: RAIL_COLORS[laneIdx % RAIL_COLORS.length],
        rowPositions,
      };
    });
  }, [filteredEntries, activeToken]);

  const activeMatchCount = useMemo(() => {
    if (!activeToken) return 0;
    return filteredEntries.filter((e) => e.tokens.includes(activeToken)).length;
  }, [filteredEntries, activeToken]);

  const totalHeight = rowVirtualizer.getTotalSize();

  return (
    <section className="bench-pane" aria-label="Request list">
      <div className="pane-subheader">
        <div className="filter-input-wrap">
          <Search size={13} strokeWidth={1.8} color="var(--text-3)" />
          <input
            ref={filterInputRef}
            type="text"
            className="filter-input"
            value={filterText}
            onChange={(e) => onFilterChange(e.target.value)}
            placeholder="Filter path · status:500 · leaks:>0"
            aria-label="Filter requests"
          />
          {filterText ? (
            <button
              type="button"
              className="icon-btn"
              onClick={() => onFilterChange('')}
              aria-label="Clear filter"
            >
              <X size={13} />
            </button>
          ) : (
            <span className="kbd">/</span>
          )}
        </div>
        <span className="telemetry" style={{ fontSize: 11, color: 'var(--text-3)', flexShrink: 0 }}>
          {filteredEntries.length}/{entries.length}
        </span>
      </div>

      {activeToken && (
        <div className="thread-banner telemetry">
          <span>
            Sightline <strong>{activeToken}</strong> · {activeMatchCount}/{filteredEntries.length}{' '}
            requests
          </span>
          <button type="button" className="btn btn--sm" onClick={onClearToken}>
            Clear <span className="kbd">Esc</span>
          </button>
        </div>
      )}

      <div ref={parentRef} className="patchbay-viewport">
        <div className="patchbay-inner" style={{ height: totalHeight }}>
          <svg
            className="patchbay-svg-gutter"
            width={48}
            height={Math.max(totalHeight, ROW_H)}
            aria-hidden="true"
          >
            {patchTracks.map((track) => {
              const isFocused = !activeToken || activeToken === track.token;
              const opacity = isFocused ? (activeToken === track.token ? 1 : 0.65) : 0.14;
              if (track.rowPositions.length === 0) return null;
              const yMin = track.rowPositions[0];
              const yMax = track.rowPositions[track.rowPositions.length - 1];
              return (
                <g key={track.token} opacity={opacity}>
                  {track.rowPositions.length > 1 && (
                    <line
                      x1={track.x}
                      y1={yMin}
                      x2={track.x}
                      y2={yMax}
                      stroke={track.color}
                      strokeWidth={activeToken === track.token ? 2 : 1.25}
                      strokeLinecap="round"
                    />
                  )}
                  {track.rowPositions.map((cy, idx) => (
                    <circle
                      key={idx}
                      cx={track.x}
                      cy={cy}
                      r={activeToken === track.token ? 3.5 : 2.5}
                      fill={track.color}
                    />
                  ))}
                </g>
              );
            })}
          </svg>

          {rowVirtualizer.getVirtualItems().map((vRow) => {
            const entry = filteredEntries[vRow.index];
            const isSelected = entry.index === selectedIndex;
            const isDimmed = Boolean(activeToken && !entry.tokens.includes(activeToken));

            return (
              <div
                key={entry.index}
                role="button"
                tabIndex={0}
                onClick={() => onSelectIndex(entry.index)}
                onKeyDown={(e) => {
                  if (e.key === 'Enter') onSelectIndex(entry.index);
                }}
                className={`patchbay-row ${isSelected ? 'patchbay-row--selected' : ''} ${
                  isDimmed ? 'patchbay-row--dimmed' : ''
                }`}
                style={{ transform: `translateY(${vRow.start}px)` }}
                title={`${entry.method} ${entry.url}`}
              >
                <span />
                <span className="method-tag" data-m={entry.method.toUpperCase()}>
                  {entry.method}
                </span>
                <span className={`patchbay-row__status telemetry ${statusClass(entry.status)}`}>
                  {entry.status}
                </span>
                <span className="patchbay-row__path telemetry">{entry.path}</span>
                <span className="patchbay-row__dur telemetry">{entry.timeMs}ms</span>
                <span className="patchbay-row__leaks telemetry">
                  {entry.secretCount > 0 ? (
                    <span className="leak-pill">{entry.secretCount}</span>
                  ) : (
                    <span className="leak-none">–</span>
                  )}
                </span>
              </div>
            );
          })}
        </div>
      </div>
    </section>
  );
}
