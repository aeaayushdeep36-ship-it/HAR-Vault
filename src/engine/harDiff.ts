import diff from 'microdiff';
import { create as createDiffPatcher } from 'jsondiffpatch';
import { normalizeRoute } from './routeNormalizer';
import type {
  DiffSessionSummary,
  HarDiffDetail,
  HarDiffSummaryItem,
  HarDocument,
  HarEntry,
  HarNameValue,
  HeaderDiffRow,
} from './types';

export interface DiffPair {
  entryA: HarEntry | null;
  entryB: HarEntry | null;
  method: string;
  normalizedPath: string;
}

const VOLATILE_KEYS = new Set([
  'timestamp',
  'createdat',
  'updatedat',
  'requestid',
  'traceid',
  'nonce',
  'uuid',
  'expiresat',
  'iat',
  'exp',
]);

const diffPatcher = createDiffPatcher({
  objectHash(obj: object, index?: number): string | undefined {
    const rec = obj as Record<string, unknown>;
    if (typeof rec.id === 'string' || typeof rec.id === 'number') {
      return String(rec.id);
    }
    if (typeof rec._id === 'string' || typeof rec._id === 'number') {
      return String(rec._id);
    }
    if (typeof rec.uuid === 'string') return rec.uuid;
    if (typeof rec.key === 'string') return rec.key;
    if (typeof rec.name === 'string') return rec.name;
    return `$$index:${index ?? 0}`;
  },
});

function isVolatileKey(key: string): boolean {
  return VOLATILE_KEYS.has(key.toLowerCase().replace(/_/g, ''));
}

export function stripVolatileFields<T>(value: T): T {
  if (value === null || typeof value !== 'object') {
    return value;
  }
  if (Array.isArray(value)) {
    return value.map((item) => stripVolatileFields(item)) as unknown as T;
  }
  const out: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
    if (isVolatileKey(k)) continue;
    out[k] = stripVolatileFields(v);
  }
  return out as T;
}

function decodeBase64Utf8(base64: string): string {
  const binary = atob(base64);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }
  return new TextDecoder('utf-8').decode(bytes);
}

function parseEntryJsonBody(entry: HarEntry | null): unknown | null {
  if (!entry) return null;
  const content = entry.response?.content;
  if (!content?.text) return null;

  let rawText = content.text;
  if (content.encoding?.toLowerCase() === 'base64') {
    try {
      rawText = decodeBase64Utf8(rawText);
    } catch {
      return null;
    }
  }

  try {
    return JSON.parse(rawText);
  } catch {
    return null;
  }
}

function collectHeaderMap(
  entry: HarEntry | null,
): Map<string, { displayName: string; value: string }> {
  const map = new Map<string, { displayName: string; value: string }>();
  if (!entry) return map;

  const addHeaders = (
    headers: HarNameValue[] | undefined,
    prefixOnCollision: string | null,
  ) => {
    if (!headers) return;
    const grouped = new Map<string, { displayName: string; values: string[] }>();
    for (const h of headers) {
      const lower = h.name.toLowerCase();
      const existing = grouped.get(lower);
      if (existing) {
        existing.values.push(h.value);
      } else {
        grouped.set(lower, { displayName: h.name, values: [h.value] });
      }
    }
    for (const [lower, item] of grouped.entries()) {
      const key =
        prefixOnCollision && map.has(lower)
          ? `${prefixOnCollision}:${lower}`
          : lower;
      const displayName =
        prefixOnCollision && map.has(lower)
          ? `${prefixOnCollision}: ${item.displayName}`
          : item.displayName;
      map.set(key, { displayName, value: item.values.join(', ') });
    }
  };

  addHeaders(entry.request?.headers, null);
  addHeaders(entry.response?.headers, 'Response');
  return map;
}

function diffHeaders(
  entryA: HarEntry | null,
  entryB: HarEntry | null,
): HeaderDiffRow[] {
  const mapA = collectHeaderMap(entryA);
  const mapB = collectHeaderMap(entryB);
  const allKeys = new Set([...mapA.keys(), ...mapB.keys()]);
  const rows: HeaderDiffRow[] = [];

  for (const key of allKeys) {
    const a = mapA.get(key);
    const b = mapB.get(key);
    if (a && !b) {
      rows.push({ name: a.displayName, valueA: a.value, state: 'removed' });
    } else if (!a && b) {
      rows.push({ name: b.displayName, valueB: b.value, state: 'added' });
    } else if (a && b) {
      const state = a.value === b.value ? 'unchanged' : 'changed';
      rows.push({
        name: a.displayName,
        valueA: a.value,
        valueB: b.value,
        state,
      });
    }
  }

  return rows;
}

function isObjectOrArray(
  val: unknown,
): val is Record<string, unknown> | unknown[] {
  return val !== null && typeof val === 'object';
}

function countBodyDiffs(
  bodyA: unknown | null,
  bodyB: unknown | null,
): { added: number; removed: number; changed: number } {
  if (bodyA === null && bodyB === null) {
    return { added: 0, removed: 0, changed: 0 };
  }
  if (bodyA === null && bodyB !== null) {
    const count = isObjectOrArray(bodyB)
      ? Array.isArray(bodyB)
        ? bodyB.length
        : Object.keys(bodyB).length
      : 1;
    return { added: Math.max(1, count), removed: 0, changed: 0 };
  }
  if (bodyA !== null && bodyB === null) {
    const count = isObjectOrArray(bodyA)
      ? Array.isArray(bodyA)
        ? bodyA.length
        : Object.keys(bodyA).length
      : 1;
    return { added: 0, removed: Math.max(1, count), changed: 0 };
  }

  if (isObjectOrArray(bodyA) && isObjectOrArray(bodyB)) {
    const diffs = diff(bodyA, bodyB);
    let added = 0;
    let removed = 0;
    let changed = 0;
    for (const d of diffs) {
      if (d.type === 'CREATE') added++;
      else if (d.type === 'REMOVE') removed++;
      else if (d.type === 'CHANGE') changed++;
    }
    return { added, removed, changed };
  }

  return bodyA === bodyB
    ? { added: 0, removed: 0, changed: 0 }
    : { added: 0, removed: 0, changed: 1 };
}

interface IndexedEntry {
  index: number;
  entry: HarEntry;
  method: string;
  normalizedPath: string;
}

export function computeHarDiff(
  harA: HarDocument,
  harB: HarDocument,
  fileNameA: string,
  fileNameB: string,
  ignoreVolatile = true,
): {
  summary: DiffSessionSummary;
  pairMap: Map<string, DiffPair>;
} {
  const startedAt = performance.now();
  const entriesA = harA.log.entries ?? [];
  const entriesB = harB.log.entries ?? [];

  const bucketsA = new Map<string, IndexedEntry[]>();
  const bucketsB = new Map<string, IndexedEntry[]>();
  const keyOrder: string[] = [];
  const seenKeys = new Set<string>();

  const registerKey = (key: string) => {
    if (!seenKeys.has(key)) {
      seenKeys.add(key);
      keyOrder.push(key);
    }
  };

  entriesA.forEach((entry, index) => {
    const method = entry.request.method.toUpperCase();
    const { normalizedPath } = normalizeRoute(entry.request.url);
    const key = `${method} ${normalizedPath}`;
    registerKey(key);
    const list = bucketsA.get(key) ?? [];
    list.push({ index, entry, method, normalizedPath });
    bucketsA.set(key, list);
  });

  entriesB.forEach((entry, index) => {
    const method = entry.request.method.toUpperCase();
    const { normalizedPath } = normalizeRoute(entry.request.url);
    const key = `${method} ${normalizedPath}`;
    registerKey(key);
    const list = bucketsB.get(key) ?? [];
    list.push({ index, entry, method, normalizedPath });
    bucketsB.set(key, list);
  });

  const pairMap = new Map<string, DiffPair>();
  const items: HarDiffSummaryItem[] = [];
  let matchedCount = 0;
  let statusRegressions = 0;

  for (const key of keyOrder) {
    const listA = bucketsA.get(key) ?? [];
    const listB = bucketsB.get(key) ?? [];
    const maxLen = Math.max(listA.length, listB.length);

    for (let occ = 0; occ < maxLen; occ++) {
      const itemA = listA[occ] ?? null;
      const itemB = listB[occ] ?? null;
      const ref = (itemA ?? itemB)!;
      const id = `${ref.method} ${ref.normalizedPath}#${occ}`;

      const entryA = itemA?.entry ?? null;
      const entryB = itemB?.entry ?? null;
      const matchState: HarDiffSummaryItem['matchState'] =
        entryA && entryB ? 'matched' : entryA ? 'only-a' : 'only-b';

      if (matchState === 'matched') matchedCount++;

      const statusA = entryA ? entryA.response.status : null;
      const statusB = entryB ? entryB.response.status : null;
      const statusChanged =
        statusA !== null && statusB !== null && statusA !== statusB;

      if (
        statusA !== null &&
        statusB !== null &&
        statusA < 400 &&
        statusB >= 400
      ) {
        statusRegressions++;
      }

      const timeA = entryA ? Math.round(entryA.time) : null;
      const timeB = entryB ? Math.round(entryB.time) : null;
      const latencyDeltaMs =
        timeA !== null && timeB !== null ? timeB - timeA : null;

      const headerRows = diffHeaders(entryA, entryB);
      const headerChanges = headerRows.filter(
        (r) => r.state !== 'unchanged',
      ).length;

      let bodyA = parseEntryJsonBody(entryA);
      let bodyB = parseEntryJsonBody(entryB);
      if (ignoreVolatile) {
        bodyA = stripVolatileFields(bodyA);
        bodyB = stripVolatileFields(bodyB);
      }
      const bodyCounts = countBodyDiffs(bodyA, bodyB);

      pairMap.set(id, {
        entryA,
        entryB,
        method: ref.method,
        normalizedPath: ref.normalizedPath,
      });

      items.push({
        id,
        method: ref.method,
        normalizedPath: ref.normalizedPath,
        matchState,
        entryIndexA: itemA ? itemA.index : null,
        entryIndexB: itemB ? itemB.index : null,
        statusA,
        statusB,
        statusChanged,
        timeA,
        timeB,
        latencyDeltaMs,
        headerChanges,
        bodyAdded: bodyCounts.added,
        bodyRemoved: bodyCounts.removed,
        bodyChanged: bodyCounts.changed,
      });
    }
  }

  return {
    summary: {
      fileNameA,
      fileNameB,
      totalA: entriesA.length,
      totalB: entriesB.length,
      matchedCount,
      statusRegressions,
      items,
      processingMs: Math.round((performance.now() - startedAt) * 100) / 100,
    },
    pairMap,
  };
}

export function computeDiffDetail(
  id: string,
  pairMap: Map<string, DiffPair>,
  ignoreVolatile = true,
): HarDiffDetail {
  const pair = pairMap.get(id);
  if (!pair) {
    throw new Error(`Diff item not found: ${id}`);
  }

  const headerDiffs = diffHeaders(pair.entryA, pair.entryB);
  let bodyA = parseEntryJsonBody(pair.entryA);
  let bodyB = parseEntryJsonBody(pair.entryB);

  if (ignoreVolatile) {
    bodyA = stripVolatileFields(bodyA);
    bodyB = stripVolatileFields(bodyB);
  }

  const delta =
    bodyA !== null || bodyB !== null
      ? (diffPatcher.diff(bodyA, bodyB) ?? null)
      : null;

  return {
    id,
    method: pair.method,
    normalizedPath: pair.normalizedPath,
    entryA: pair.entryA,
    entryB: pair.entryB,
    headerDiffs,
    bodyDelta: delta,
    bodyA,
    bodyB,
    volatileIgnored: ignoreVolatile,
  };
}
