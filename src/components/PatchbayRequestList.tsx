import { memo, useEffect, useMemo, useRef } from 'react';
import { useVirtualizer } from '@tanstack/react-virtual';
import { Search, X } from 'lucide-react';
import type { EntrySummary } from '../engine/types';
import { findVisibleIndexRange } from './perfHelpers';

interface PatchbayRequestListProps {
  entries: EntrySummary[];
  /** Optional pre-filtered list computed by parent to avoid duplicate filtering */
  filteredEntries?: EntrySummary[];
  selectedIndex: number;
  onSelectIndex: (index: number) => void;
  activeToken: string | null;
  onClearToken: () => void;
  filterText: string;
  onFilterChange: (val: string) => void;
  filterInputRef: React.RefObject<HTMLInputElement>;
}

const ROW_H = 36;
const RAIL_COLORS = ['#1954A6', '#0D6946', '#8F5400', '#B0254F'];

function statusClass(status: number): string {
  if (status >= 500) return 'status--5xx';
  if (status >= 400) return 'status--4xx';
  if (status >= 300) return 'status--3xx';
  return 'status--2xx';
}

export function filterEntrySummaries(
  entries: EntrySummary[],
  filterText: string,
): EntrySummary[] {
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
}

export const PatchbayRequestList = memo(function PatchbayRequestList({
  entries,
  filteredEntries: externalFilteredEntries,
  selectedIndex,
  onSelectIndex,
  activeToken,
  onClearToken,
  filterText,
  onFilterChange,
  filterInputRef,
}: PatchbayRequestListProps) {
  const parentRef = useRef<HTMLDivElement>(null);

  const computedFilteredEntries = useMemo(
    () => (externalFilteredEntries ? externalFilteredEntries : filterEntrySummaries(entries, filterText)),
    [externalFilteredEntries, entries, filterText],
  );

  const rowVirtualizer = useVirtualizer({
    count: computedFilteredEntries.length,
    getScrollElement: () => parentRef.current,
    estimateSize: () => ROW_H,
    overscan: 10,
  });

  // Keep keyboard-navigated row scrolled into view automatically
  const selectedFilteredPos = useMemo(
    () => computedFilteredEntries.findIndex((e) => e.index === selectedIndex),
    [computedFilteredEntries, selectedIndex],
  );

  useEffect(() => {
    if (selectedFilteredPos >= 0) {
      rowVirtualizer.scrollToIndex(selectedFilteredPos, { align: 'auto' });
    }
  }, [selectedFilteredPos, rowVirtualizer]);

  // SVG patchbay sightline tracks (up to 4 top tokens, or the focused activeToken)
  const patchTracks = useMemo(() => {
    const tokenCounts = new Map<string, number>();
    for (const e of computedFilteredEntries) {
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
      const rowIndices: number[] = [];
      for (let rowIdx = 0; rowIdx < computedFilteredEntries.length; rowIdx++) {
        if (computedFilteredEntries[rowIdx].tokens.includes(token)) {
          rowIndices.push(rowIdx);
        }
      }
      return {
        token,
        x: 10 + laneIdx * 10,
        color: RAIL_COLORS[laneIdx % RAIL_COLORS.length],
        rowIndices,
      };
    });
  }, [computedFilteredEntries, activeToken]);

  const activeMatchCount = useMemo(() => {
    if (!activeToken) return 0;
    let count = 0;
    for (let i = 0; i < computedFilteredEntries.length; i++) {
      if (computedFilteredEntries[i].tokens.includes(activeToken)) count++;
    }
    return count;
  }, [computedFilteredEntries, activeToken]);

  const totalHeight = rowVirtualizer.getTotalSize();
  const virtualItems = rowVirtualizer.getVirtualItems();
  const hasVirtualItems = virtualItems.length > 0;
  const visStartIdx = hasVirtualItems ? virtualItems[0].index : 0;
  const visEndIdx = hasVirtualItems ? virtualItems[virtualItems.length - 1].index : -1;
  const visStartY = hasVirtualItems ? virtualItems[0].start : 0;
  const visEndY = hasVirtualItems ? virtualItems[virtualItems.length - 1].end : ROW_H;
  const svgHeight = Math.max(ROW_H, visEndY - visStartY);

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
          {computedFilteredEntries.length}/{entries.length}
        </span>
      </div>

      {activeToken && (
        <div className="thread-banner telemetry">
          <span>
            Sightline <strong>{activeToken}</strong> · {activeMatchCount}/{computedFilteredEntries.length}{' '}
            requests
          </span>
          <button type="button" className="btn btn--sm" onClick={onClearToken}>
            Clear <span className="kbd">Esc</span>
          </button>
        </div>
      )}

      <div ref={parentRef} className="patchbay-viewport">
        <div className="patchbay-inner" style={{ height: totalHeight }}>
          {/* Viewport-windowed SVG gutter: O(viewport) GPU layer + O(log N + visible) binary-searched circles */}
          <svg
            className="patchbay-svg-gutter"
            width={48}
            height={svgHeight}
            style={{ transform: `translateY(${visStartY}px)` }}
            aria-hidden="true"
          >
            {patchTracks.map((track) => {
              const count = track.rowIndices.length;
              if (count === 0) return null;

              const yMin = track.rowIndices[0] * ROW_H + ROW_H / 2;
              const yMax = track.rowIndices[count - 1] * ROW_H + ROW_H / 2;
              // Skip entire track if its vertical span does not intersect the visible window
              if (yMax < visStartY || yMin > visEndY) return null;

              const isFocused = !activeToken || activeToken === track.token;
              const opacity = isFocused ? (activeToken === track.token ? 1 : 0.65) : 0.14;
              const [startPos, endPos] = findVisibleIndexRange(
                track.rowIndices,
                visStartIdx,
                visEndIdx,
              );

              const visibleCircles: JSX.Element[] = [];
              const radius = activeToken === track.token ? 3.5 : 2.5;
              for (let p = startPos; p < endPos; p++) {
                const rowIdx = track.rowIndices[p];
                visibleCircles.push(
                  <circle
                    key={rowIdx}
                    cx={track.x}
                    cy={rowIdx * ROW_H + ROW_H / 2 - visStartY}
                    r={radius}
                    fill={track.color}
                  />,
                );
              }

              return (
                <g key={track.token} opacity={opacity}>
                  {count > 1 && (
                    <line
                      x1={track.x}
                      y1={Math.max(0, yMin - visStartY)}
                      x2={track.x}
                      y2={Math.min(svgHeight, yMax - visStartY)}
                      stroke={track.color}
                      strokeWidth={activeToken === track.token ? 2 : 1.25}
                      strokeLinecap="round"
                    />
                  )}
                  {visibleCircles}
                </g>
              );
            })}
          </svg>

          {virtualItems.map((vRow) => {
            const entry = computedFilteredEntries[vRow.index];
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
                    <span className="leak-count">{entry.secretCount}</span>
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
});
