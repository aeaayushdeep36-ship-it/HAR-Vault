import type { EntrySummary, HarDiffSummaryItem } from '../engine/types';

export interface ButterflyBar {
  id: string;
  targetId: string;
  x: number;
  hA: number;
  hB: number;
  isReg: boolean;
  isSelected: boolean;
  count: number;
  label: string;
}

export interface ButterflyLayout {
  chartW: number;
  innerPad: number;
  stepX: number;
  barW: number;
  bars: ButterflyBar[];
  bucketed: boolean;
}

/**
 * O(log N) binary search over a sorted ascending array of row indices.
 * Returns [startPos, endPosExclusive] of all elements within [minIdx, maxIdx].
 */
export function findVisibleIndexRange(
  sortedIndices: readonly number[],
  minIdx: number,
  maxIdx: number,
): [number, number] {
  const n = sortedIndices.length;
  if (n === 0 || minIdx > maxIdx) return [0, 0];

  // Lower bound: first position where sortedIndices[pos] >= minIdx
  let lo = 0;
  let hi = n;
  while (lo < hi) {
    const mid = (lo + hi) >>> 1;
    if (sortedIndices[mid] < minIdx) {
      lo = mid + 1;
    } else {
      hi = mid;
    }
  }
  const start = lo;
  if (start >= n || sortedIndices[start] > maxIdx) {
    return [start, start];
  }

  // Upper bound: first position where sortedIndices[pos] > maxIdx
  lo = start;
  hi = n;
  while (lo < hi) {
    const mid = (lo + hi) >>> 1;
    if (sortedIndices[mid] <= maxIdx) {
      lo = mid + 1;
    } else {
      hi = mid;
    }
  }
  return [start, lo];
}

/**
 * Computes a non-clipping, non-overlapping SVG Butterfly chart layout.
 * - For <= maxBars routes: 1 bar per route with dynamic spacing & width.
 * - For > maxBars routes: buckets adjacent routes into <= maxBars buckets while
 *   preserving regression alerts and active selection so SVG DOM nodes stay O(1).
 */
export function computeButterflyLayout(
  items: readonly HarDiffSummaryItem[],
  selectedId: string | null,
  maxBars = 96,
): ButterflyLayout {
  const innerPad = 8;
  const total = items.length;
  if (total === 0) {
    return {
      chartW: 160,
      innerPad,
      stepX: 14,
      barW: 8,
      bars: [],
      bucketed: false,
    };
  }

  let maxTime = 100;
  for (let i = 0; i < total; i++) {
    const tA = items[i].timeA ?? 0;
    const tB = items[i].timeB ?? 0;
    if (tA > maxTime) maxTime = tA;
    if (tB > maxTime) maxTime = tB;
  }

  const bucketed = total > maxBars;
  const barCount = bucketed ? maxBars : total;
  const chartW = Math.min(380, Math.max(160, barCount * 14 + innerPad * 2));
  const usableW = Math.max(1, chartW - innerPad * 2);
  const stepX = Math.min(14, usableW / barCount);
  const barW = Math.max(1.5, Math.min(8, stepX * 0.72));

  // Center bars cleanly inside the chart width when barCount is small
  const totalBarsSpan = (barCount - 1) * stepX + barW;
  const startX =
    barCount * 14 + innerPad * 2 <= chartW
      ? innerPad + Math.max(0, (usableW - totalBarsSpan) / 2)
      : innerPad;

  const bars: ButterflyBar[] = new Array(barCount);

  if (!bucketed) {
    for (let i = 0; i < total; i++) {
      const item = items[i];
      const hA = Math.max(2, Math.round(((item.timeA ?? 0) / maxTime) * 19));
      const hB = Math.max(2, Math.round(((item.timeB ?? 0) / maxTime) * 19));
      const isReg = Boolean(item.statusChanged && (item.statusB ?? 0) >= 400);
      bars[i] = {
        id: item.id,
        targetId: item.id,
        x: startX + i * stepX,
        hA,
        hB,
        isReg,
        isSelected: item.id === selectedId,
        count: 1,
        label: `${item.method} ${item.normalizedPath}`,
      };
    }
  } else {
    for (let b = 0; b < barCount; b++) {
      const from = Math.floor((b * total) / barCount);
      const to = Math.max(from + 1, Math.floor(((b + 1) * total) / barCount));

      let peakA = 0;
      let peakB = 0;
      let isReg = false;
      let isSelected = false;
      let regTarget: string | null = null;
      let selectedTarget: string | null = null;
      let slowestTarget = items[from].id;
      let slowestTime = -1;

      for (let i = from; i < to; i++) {
        const item = items[i];
        const tA = item.timeA ?? 0;
        const tB = item.timeB ?? 0;
        if (tA > peakA) peakA = tA;
        if (tB > peakB) peakB = tB;
        const rowMax = Math.max(tA, tB);
        if (rowMax > slowestTime) {
          slowestTime = rowMax;
          slowestTarget = item.id;
        }
        if (item.statusChanged && (item.statusB ?? 0) >= 400) {
          isReg = true;
          if (!regTarget) regTarget = item.id;
        }
        if (item.id === selectedId) {
          isSelected = true;
          selectedTarget = item.id;
        }
      }

      const targetId = selectedTarget ?? regTarget ?? slowestTarget;
      const count = to - from;
      bars[b] = {
        id: `bucket-${b}`,
        targetId,
        x: startX + b * stepX,
        hA: Math.max(2, Math.round((peakA / maxTime) * 19)),
        hB: Math.max(2, Math.round((peakB / maxTime) * 19)),
        isReg,
        isSelected,
        count,
        label: `${count} routes (#${from + 1}–#${to})`,
      };
    }
  }

  return {
    chartW,
    innerPad,
    stepX,
    barW,
    bars,
    bucketed,
  };
}

/**
 * Steps cleanly through filtered request summaries on J/K (or ArrowDown/ArrowUp).
 * If currentSelectedIndex is filtered out, advances to the nearest entry in the
 * requested direction rather than jumping unpredictably.
 */
export function computeNextFilteredIndex(
  filteredEntries: readonly EntrySummary[],
  currentSelectedIndex: number,
  direction: 1 | -1,
): number | null {
  const n = filteredEntries.length;
  if (n === 0) return null;

  const curPos = filteredEntries.findIndex((item) => item.index === currentSelectedIndex);
  if (curPos !== -1) {
    const nextPos = Math.max(0, Math.min(n - 1, curPos + direction));
    return filteredEntries[nextPos].index;
  }

  if (direction === 1) {
    const nextAfter = filteredEntries.find((item) => item.index > currentSelectedIndex);
    return (nextAfter ?? filteredEntries[0]).index;
  }

  for (let i = n - 1; i >= 0; i--) {
    if (filteredEntries[i].index < currentSelectedIndex) {
      return filteredEntries[i].index;
    }
  }
  return filteredEntries[n - 1].index;
}

/**
 * Steps cleanly through diff route matrix items on J/K (or ArrowDown/ArrowUp).
 */
export function computeNextDiffId(
  items: readonly HarDiffSummaryItem[],
  currentSelectedId: string | null,
  direction: 1 | -1,
): string | null {
  const n = items.length;
  if (n === 0) return null;
  if (!currentSelectedId) {
    return direction === 1 ? items[0].id : items[n - 1].id;
  }
  const curPos = items.findIndex((item) => item.id === currentSelectedId);
  if (curPos === -1) {
    return direction === 1 ? items[0].id : items[n - 1].id;
  }
  const nextPos = Math.max(0, Math.min(n - 1, curPos + direction));
  return items[nextPos].id;
}
