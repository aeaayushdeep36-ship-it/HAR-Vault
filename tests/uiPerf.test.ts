import { describe, expect, it } from 'vitest';
import {
  computeButterflyLayout,
  computeNextDiffId,
  computeNextFilteredIndex,
  findVisibleIndexRange,
} from '../src/components/perfHelpers';
import { filterEntrySummaries } from '../src/components/PatchbayRequestList';
import type { EntrySummary, HarDiffSummaryItem } from '../src/engine/types';

function makeEntry(index: number, overrides: Partial<EntrySummary> = {}): EntrySummary {
  return {
    index,
    method: 'GET',
    url: `https://api.example.com/v1/items/${index}`,
    path: `/v1/items/${index}`,
    normalizedPath: `/v1/items/:id`,
    origin: 'https://api.example.com',
    status: 200,
    mimeType: 'application/json',
    size: 512,
    timeMs: 42,
    startedDateTime: '2026-01-01T00:00:00.000Z',
    secretCount: 0,
    tokens: [],
    ...overrides,
  };
}

function makeDiffItem(index: number, overrides: Partial<HarDiffSummaryItem> = {}): HarDiffSummaryItem {
  return {
    id: `diff-${index}`,
    method: 'GET',
    normalizedPath: `/v1/route/${index}`,
    matchState: 'matched',
    entryIndexA: index,
    entryIndexB: index,
    statusA: 200,
    statusB: 200,
    statusChanged: false,
    timeA: 50 + (index % 30),
    timeB: 60 + (index % 40),
    latencyDeltaMs: 10,
    headerChanges: 0,
    queryChanges: 0,
    requestBodyChanges: 0,
    bodyAdded: 0,
    bodyRemoved: 0,
    bodyChanged: 0,
    ...overrides,
  };
}

describe('Main-Thread UI Performance Helpers', () => {
  it('findVisibleIndexRange binary-searches visible SVG Patchbay circles in O(log N)', () => {
    expect(findVisibleIndexRange([], 0, 20)).toEqual([0, 0]);
    expect(findVisibleIndexRange([5, 10, 15], 20, 30)).toEqual([3, 3]);
    expect(findVisibleIndexRange([5, 10, 15], 0, 4)).toEqual([0, 0]);
    expect(findVisibleIndexRange([5, 10, 15, 20, 25], 10, 20)).toEqual([1, 4]);

    // 5,000-entry track check
    const hugeTrack = Array.from({ length: 5000 }, (_, i) => i * 2);
    const [start, end] = findVisibleIndexRange(hugeTrack, 2000, 2040);
    const visible = hugeTrack.slice(start, end);
    expect(visible.length).toBe(21);
    expect(visible[0]).toBe(2000);
    expect(visible[visible.length - 1]).toBe(2040);
  });

  it('computeButterflyLayout never clips or overlaps bars across 12, 40, and 500 routes', () => {
    for (const count of [1, 12, 24, 40, 96]) {
      const items = Array.from({ length: count }, (_, i) => makeDiffItem(i));
      const layout = computeButterflyLayout(items, items[Math.min(2, count - 1)].id, 96);
      expect(layout.bucketed).toBe(false);
      expect(layout.bars.length).toBe(count);

      for (let i = 0; i < layout.bars.length; i++) {
        const bar = layout.bars[i];
        expect(bar.x).toBeGreaterThanOrEqual(layout.innerPad - 0.01);
        expect(bar.x + layout.barW).toBeLessThanOrEqual(layout.chartW - layout.innerPad + 0.01);
        if (i > 0) {
          // Strict non-overlap between consecutive bars
          expect(bar.x).toBeGreaterThan(layout.bars[i - 1].x + layout.barW);
        }
      }
    }

    // High route count: 500 routes must bucket down to <= 96 bars while preserving regressions & selection
    const items500 = Array.from({ length: 500 }, (_, i) =>
      makeDiffItem(i, {
        statusA: 200,
        statusB: i === 273 ? 500 : 200,
        statusChanged: i === 273,
      }),
    );
    const layout500 = computeButterflyLayout(items500, 'diff-412', 96);
    expect(layout500.bucketed).toBe(true);
    expect(layout500.bars.length).toBe(96);

    const regBar = layout500.bars.find((b) => b.isReg);
    expect(regBar).toBeDefined();
    expect(regBar?.targetId).toBe('diff-273');

    const selBar = layout500.bars.find((b) => b.isSelected);
    expect(selBar).toBeDefined();
    expect(selBar?.targetId).toBe('diff-412');

    // Every bucketed bar stays strictly inside chart bounds with zero overlap
    for (let i = 0; i < layout500.bars.length; i++) {
      const bar = layout500.bars[i];
      expect(bar.x + layout500.barW).toBeLessThanOrEqual(layout500.chartW - layout500.innerPad + 0.01);
      if (i > 0) {
        expect(bar.x).toBeGreaterThan(layout500.bars[i - 1].x + layout500.barW);
      }
    }
  });

  it('computeNextFilteredIndex steps strictly through filtered entries on J/K', () => {
    const all = [
      makeEntry(0, { status: 200, secretCount: 0 }),
      makeEntry(1, { status: 500, secretCount: 2, tokens: ['<JWT_1>'] }),
      makeEntry(2, { status: 200, secretCount: 0 }),
      makeEntry(3, { status: 502, secretCount: 1, tokens: ['<JWT_1>'] }),
      makeEntry(4, { status: 200, secretCount: 0 }),
      makeEntry(5, { status: 500, secretCount: 3, tokens: ['<API_KEY_1>'] }),
    ];

    const leaked = filterEntrySummaries(all, 'leaks:>0');
    expect(leaked.map((e) => e.index)).toEqual([1, 3, 5]);

    // Step forward from 1 -> 3 -> 5 -> clamps at 5
    expect(computeNextFilteredIndex(leaked, 1, 1)).toBe(3);
    expect(computeNextFilteredIndex(leaked, 3, 1)).toBe(5);
    expect(computeNextFilteredIndex(leaked, 5, 1)).toBe(5);

    // Step backward from 5 -> 3 -> 1 -> clamps at 1
    expect(computeNextFilteredIndex(leaked, 5, -1)).toBe(3);
    expect(computeNextFilteredIndex(leaked, 3, -1)).toBe(1);
    expect(computeNextFilteredIndex(leaked, 1, -1)).toBe(1);

    // If current selection (index 2) was filtered out, J advances to next visible (3) and K steps to prev visible (1)
    expect(computeNextFilteredIndex(leaked, 2, 1)).toBe(3);
    expect(computeNextFilteredIndex(leaked, 2, -1)).toBe(1);

    // Empty filter returns null
    expect(computeNextFilteredIndex([], 0, 1)).toBeNull();
  });

  it('computeNextDiffId steps cleanly through Diff route items on J/K', () => {
    const items = [makeDiffItem(0), makeDiffItem(1), makeDiffItem(2)];
    expect(computeNextDiffId(items, null, 1)).toBe('diff-0');
    expect(computeNextDiffId(items, 'diff-0', 1)).toBe('diff-1');
    expect(computeNextDiffId(items, 'diff-1', 1)).toBe('diff-2');
    expect(computeNextDiffId(items, 'diff-2', 1)).toBe('diff-2');
    expect(computeNextDiffId(items, 'diff-2', -1)).toBe('diff-1');
    expect(computeNextDiffId(items, 'diff-0', -1)).toBe('diff-0');
    expect(computeNextDiffId([], 'diff-0', 1)).toBeNull();
  });
});
