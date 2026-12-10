import { create as createDiffPatcher } from 'jsondiffpatch';
import { decodeBase64ToUtf8 } from './parseParityGate.ts';
import { normalizeRoute } from './routeNormalizer.ts';
import type {
  DiffSessionSummary,
  HarDiffDetail,
  HarDiffSummaryItem,
  HarDocument,
  HarEntry,
  HarNameValue,
  HeaderDiffRow,
  QueryDiffRow,
} from './types.ts';

export interface DiffCounts {
  added: number;
  removed: number;
  changed: number;
}

export interface DiffPair {
  id: string;
  entryIndexA: number | null;
  entryIndexB: number | null;
  entryA: HarEntry | null;
  entryB: HarEntry | null;
  method: string;
  normalizedPath: string;
  matchState: HarDiffSummaryItem['matchState'];
  statusA: number | null;
  statusB: number | null;
  statusChanged: boolean;
  timeA: number | null;
  timeB: number | null;
  latencyDeltaMs: number | null;
  headerDiffs: HeaderDiffRow[];
  headerChanges: number;
  queryDiffs: QueryDiffRow[];
  queryChanges: number;

  // Lazily parsed & cached response bodies + cached jsondiffpatch deltas per mode
  bodyParsed?: boolean;
  parsedBodyA?: unknown | null;
  parsedBodyB?: unknown | null;
  bodyStripped?: boolean;
  strippedBodyA?: unknown | null;
  strippedBodyB?: unknown | null;
  hasStrippedBodyDiff?: boolean;
  deltaStripped?: unknown | null;
  countsStripped?: DiffCounts;
  hasRawBodyDiff?: boolean;
  deltaRaw?: unknown | null;
  countsRaw?: DiffCounts;

  // Lazily parsed & cached request bodies (JSON or form-urlencoded) + cached deltas per mode
  reqBodyParsed?: boolean;
  parsedReqBodyA?: unknown | null;
  parsedReqBodyB?: unknown | null;
  reqBodyStripped?: boolean;
  strippedReqBodyA?: unknown | null;
  strippedReqBodyB?: unknown | null;
  hasStrippedReqDiff?: boolean;
  reqDeltaStripped?: unknown | null;
  reqCountsStripped?: DiffCounts;
  hasRawReqDiff?: boolean;
  reqDeltaRaw?: unknown | null;
  reqCountsRaw?: DiffCounts;
}

const ZERO_COUNTS: DiffCounts = { added: 0, removed: 0, changed: 0 };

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

function isObjectOrArray(
  val: unknown,
): val is Record<string, unknown> | unknown[] {
  return val !== null && typeof val === 'object';
}

/**
 * Counts added, removed, and changed leaf edits directly from a jsondiffpatch
 * delta tree so summary badges stay 100% consistent with the rendered delta.
 */
export function countJsondiffpatchDelta(delta: unknown): DiffCounts {
  if (delta === undefined || delta === null) {
    return { added: 0, removed: 0, changed: 0 };
  }

  let added = 0;
  let removed = 0;
  let changed = 0;

  const walk = (node: unknown) => {
    if (node === undefined || node === null) return;
    if (Array.isArray(node)) {
      if (node.length === 1) {
        added++;
      } else if (node.length === 2) {
        changed++;
      } else if (node.length === 3) {
        if (node[1] === 0 && node[2] === 0) {
          removed++;
        } else {
          // Text diff (code 2) or array move (code 3)
          changed++;
        }
      }
      return;
    }
    if (typeof node === 'object') {
      const obj = node as Record<string, unknown>;
      for (const key of Object.keys(obj)) {
        if (key === '_t') continue;
        walk(obj[key]);
      }
    }
  };

  walk(delta);
  return { added, removed, changed };
}

function countWholeBodyFallback(body: unknown): number {
  if (!isObjectOrArray(body)) return 1;
  return Math.max(1, Array.isArray(body) ? body.length : Object.keys(body).length);
}

function computeDeltaAndCounts(
  valA: unknown | null,
  valB: unknown | null,
): { delta: unknown | null; counts: DiffCounts } {
  if (valA === null && valB === null) {
    return { delta: null, counts: ZERO_COUNTS };
  }
  if (valA === null && valB !== null) {
    const delta = diffPatcher.diff(undefined, valB) ?? [valB];
    return {
      delta,
      counts: { added: countWholeBodyFallback(valB), removed: 0, changed: 0 },
    };
  }
  if (valA !== null && valB === null) {
    const delta = diffPatcher.diff(valA, undefined) ?? [valA, 0, 0];
    return {
      delta,
      counts: { added: 0, removed: countWholeBodyFallback(valA), changed: 0 },
    };
  }

  const delta = diffPatcher.diff(valA, valB) ?? null;
  if (delta === null) {
    return { delta: null, counts: ZERO_COUNTS };
  }
  return { delta, counts: countJsondiffpatchDelta(delta) };
}

function parseEntryResponseJsonBody(entry: HarEntry | null): unknown | null {
  if (!entry) return null;
  const content = entry.response?.content;
  if (!content?.text) return null;

  let rawText = content.text;
  if (content.encoding?.toLowerCase() === 'base64') {
    const decoded = decodeBase64ToUtf8(rawText);
    if (decoded === null) return null;
    rawText = decoded;
  }

  try {
    return JSON.parse(rawText);
  } catch {
    return null;
  }
}

function parseEntryRequestBody(entry: HarEntry | null): unknown | null {
  if (!entry) return null;
  const postData = entry.request?.postData;
  if (!postData) return null;

  const mime = (postData.mimeType ?? '').toLowerCase();
  if (postData.text) {
    try {
      return JSON.parse(postData.text);
    } catch {
      if (mime.includes('application/x-www-form-urlencoded')) {
        const params = new URLSearchParams(postData.text);
        const out: Record<string, string> = {};
        let hasAny = false;
        for (const [k, v] of params.entries()) {
          out[k] = v;
          hasAny = true;
        }
        return hasAny ? out : null;
      }
      return null;
    }
  }

  if (postData.params && postData.params.length > 0) {
    const out: Record<string, string> = {};
    for (const p of postData.params) {
      out[p.name] = p.value ?? '';
    }
    return out;
  }

  return null;
}

function hasIdenticalResponseContent(
  entryA: HarEntry | null,
  entryB: HarEntry | null,
): boolean {
  const cA = entryA?.response?.content;
  const cB = entryB?.response?.content;
  const textA = cA?.text ?? null;
  const textB = cB?.text ?? null;
  if (textA === null && textB === null) return true;
  if (textA === null || textB === null) return false;
  return (
    textA === textB &&
    (cA?.encoding?.toLowerCase() ?? '') === (cB?.encoding?.toLowerCase() ?? '')
  );
}

function hasIdenticalRequestBody(
  entryA: HarEntry | null,
  entryB: HarEntry | null,
): boolean {
  const pA = entryA?.request?.postData;
  const pB = entryB?.request?.postData;
  const textA = pA?.text ?? null;
  const textB = pB?.text ?? null;
  const paramsA = pA?.params;
  const paramsB = pB?.params;

  if (textA === null && textB === null && !paramsA?.length && !paramsB?.length) {
    return true;
  }
  if (textA !== null && textB !== null && textA === textB && !paramsA?.length && !paramsB?.length) {
    return true;
  }
  return false;
}

function ensureParsedBodies(pair: DiffPair): { bodyA: unknown | null; bodyB: unknown | null } {
  if (!pair.bodyParsed) {
    pair.parsedBodyA = parseEntryResponseJsonBody(pair.entryA);
    pair.parsedBodyB = parseEntryResponseJsonBody(pair.entryB);
    pair.bodyParsed = true;
  }
  return {
    bodyA: pair.parsedBodyA ?? null,
    bodyB: pair.parsedBodyB ?? null,
  };
}

function getEffectiveBodies(
  pair: DiffPair,
  ignoreVolatile: boolean,
): { bodyA: unknown | null; bodyB: unknown | null } {
  const { bodyA, bodyB } = ensureParsedBodies(pair);
  if (!ignoreVolatile) {
    return { bodyA, bodyB };
  }
  if (!pair.bodyStripped) {
    pair.strippedBodyA = stripVolatileFields(bodyA);
    pair.strippedBodyB = stripVolatileFields(bodyB);
    pair.bodyStripped = true;
  }
  return {
    bodyA: pair.strippedBodyA ?? null,
    bodyB: pair.strippedBodyB ?? null,
  };
}

function getResponseBodyDiffCached(
  pair: DiffPair,
  ignoreVolatile: boolean,
): { delta: unknown | null; counts: DiffCounts } {
  if (ignoreVolatile && pair.hasStrippedBodyDiff) {
    return {
      delta: pair.deltaStripped ?? null,
      counts: pair.countsStripped ?? ZERO_COUNTS,
    };
  }
  if (!ignoreVolatile && pair.hasRawBodyDiff) {
    return {
      delta: pair.deltaRaw ?? null,
      counts: pair.countsRaw ?? ZERO_COUNTS,
    };
  }

  // Lazy fast-path: identical raw response text needs zero JSON parsing or diffing
  if (hasIdenticalResponseContent(pair.entryA, pair.entryB)) {
    pair.hasStrippedBodyDiff = true;
    pair.deltaStripped = null;
    pair.countsStripped = ZERO_COUNTS;
    pair.hasRawBodyDiff = true;
    pair.deltaRaw = null;
    pair.countsRaw = ZERO_COUNTS;
    return { delta: null, counts: ZERO_COUNTS };
  }

  const { bodyA, bodyB } = getEffectiveBodies(pair, ignoreVolatile);
  const res = computeDeltaAndCounts(bodyA, bodyB);
  if (ignoreVolatile) {
    pair.hasStrippedBodyDiff = true;
    pair.deltaStripped = res.delta;
    pair.countsStripped = res.counts;
  } else {
    pair.hasRawBodyDiff = true;
    pair.deltaRaw = res.delta;
    pair.countsRaw = res.counts;
  }
  return res;
}

function ensureParsedRequestBodies(pair: DiffPair): {
  reqA: unknown | null;
  reqB: unknown | null;
} {
  if (!pair.reqBodyParsed) {
    pair.parsedReqBodyA = parseEntryRequestBody(pair.entryA);
    pair.parsedReqBodyB = parseEntryRequestBody(pair.entryB);
    pair.reqBodyParsed = true;
  }
  return {
    reqA: pair.parsedReqBodyA ?? null,
    reqB: pair.parsedReqBodyB ?? null,
  };
}

function getEffectiveRequestBodies(
  pair: DiffPair,
  ignoreVolatile: boolean,
): { reqA: unknown | null; reqB: unknown | null } {
  const { reqA, reqB } = ensureParsedRequestBodies(pair);
  if (!ignoreVolatile) {
    return { reqA, reqB };
  }
  if (!pair.reqBodyStripped) {
    pair.strippedReqBodyA = stripVolatileFields(reqA);
    pair.strippedReqBodyB = stripVolatileFields(reqB);
    pair.reqBodyStripped = true;
  }
  return {
    reqA: pair.strippedReqBodyA ?? null,
    reqB: pair.strippedReqBodyB ?? null,
  };
}

function getRequestBodyDiffCached(
  pair: DiffPair,
  ignoreVolatile: boolean,
): { delta: unknown | null; counts: DiffCounts } {
  if (ignoreVolatile && pair.hasStrippedReqDiff) {
    return {
      delta: pair.reqDeltaStripped ?? null,
      counts: pair.reqCountsStripped ?? ZERO_COUNTS,
    };
  }
  if (!ignoreVolatile && pair.hasRawReqDiff) {
    return {
      delta: pair.reqDeltaRaw ?? null,
      counts: pair.reqCountsRaw ?? ZERO_COUNTS,
    };
  }

  if (hasIdenticalRequestBody(pair.entryA, pair.entryB)) {
    pair.hasStrippedReqDiff = true;
    pair.reqDeltaStripped = null;
    pair.reqCountsStripped = ZERO_COUNTS;
    pair.hasRawReqDiff = true;
    pair.reqDeltaRaw = null;
    pair.reqCountsRaw = ZERO_COUNTS;
    return { delta: null, counts: ZERO_COUNTS };
  }

  const { reqA, reqB } = getEffectiveRequestBodies(pair, ignoreVolatile);
  const res = computeDeltaAndCounts(reqA, reqB);
  if (ignoreVolatile) {
    pair.hasStrippedReqDiff = true;
    pair.reqDeltaStripped = res.delta;
    pair.reqCountsStripped = res.counts;
  } else {
    pair.hasRawReqDiff = true;
    pair.reqDeltaRaw = res.delta;
    pair.reqCountsRaw = res.counts;
  }
  return res;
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

function collectQueryMap(entry: HarEntry | null): Map<string, string> {
  const map = new Map<string, string>();
  if (!entry) return map;
  if (entry.request.queryString && entry.request.queryString.length > 0) {
    for (const q of entry.request.queryString) {
      map.set(q.name, q.value);
    }
    return map;
  }
  try {
    const parsed = new URL(entry.request.url);
    for (const [k, v] of parsed.searchParams.entries()) {
      map.set(k, v);
    }
  } catch {
    // Ignore invalid URL
  }
  return map;
}

function diffQueryParams(
  entryA: HarEntry | null,
  entryB: HarEntry | null,
): QueryDiffRow[] {
  const mapA = collectQueryMap(entryA);
  const mapB = collectQueryMap(entryB);
  if (mapA.size === 0 && mapB.size === 0) return [];
  const allKeys = new Set([...mapA.keys(), ...mapB.keys()]);
  const rows: QueryDiffRow[] = [];

  for (const key of allKeys) {
    const hasA = mapA.has(key);
    const hasB = mapB.has(key);
    const valA = mapA.get(key);
    const valB = mapB.get(key);
    if (hasA && !hasB) {
      rows.push({ name: key, valueA: valA, state: 'removed' });
    } else if (!hasA && hasB) {
      rows.push({ name: key, valueB: valB, state: 'added' });
    } else if (hasA && hasB) {
      rows.push({
        name: key,
        valueA: valA,
        valueB: valB,
        state: valA === valB ? 'unchanged' : 'changed',
      });
    }
  }
  return rows;
}

interface IndexedEntry {
  index: number;
  entry: HarEntry;
  method: string;
  normalizedPath: string;
}

function buildSummaryItemFromPair(
  pair: DiffPair,
  ignoreVolatile: boolean,
): HarDiffSummaryItem {
  const { counts: bodyCounts } = getResponseBodyDiffCached(pair, ignoreVolatile);
  const { counts: reqCounts } = getRequestBodyDiffCached(pair, ignoreVolatile);
  const requestBodyChanges = reqCounts.added + reqCounts.removed + reqCounts.changed;

  return {
    id: pair.id,
    method: pair.method,
    normalizedPath: pair.normalizedPath,
    matchState: pair.matchState,
    entryIndexA: pair.entryIndexA,
    entryIndexB: pair.entryIndexB,
    statusA: pair.statusA,
    statusB: pair.statusB,
    statusChanged: pair.statusChanged,
    timeA: pair.timeA,
    timeB: pair.timeB,
    latencyDeltaMs: pair.latencyDeltaMs,
    headerChanges: pair.headerChanges,
    queryChanges: pair.queryChanges,
    requestBodyChanges,
    bodyAdded: bodyCounts.added,
    bodyRemoved: bodyCounts.removed,
    bodyChanged: bodyCounts.changed,
  };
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
    let list = bucketsA.get(key);
    if (!list) {
      list = [];
      bucketsA.set(key, list);
    }
    list.push({ index, entry, method, normalizedPath });
  });

  entriesB.forEach((entry, index) => {
    const method = entry.request.method.toUpperCase();
    const { normalizedPath } = normalizeRoute(entry.request.url);
    const key = `${method} ${normalizedPath}`;
    registerKey(key);
    let list = bucketsB.get(key);
    if (!list) {
      list = [];
      bucketsB.set(key, list);
    }
    list.push({ index, entry, method, normalizedPath });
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

      const queryRows = diffQueryParams(entryA, entryB);
      const queryChanges = queryRows.filter(
        (r) => r.state !== 'unchanged',
      ).length;

      const pair: DiffPair = {
        id,
        entryIndexA: itemA ? itemA.index : null,
        entryIndexB: itemB ? itemB.index : null,
        entryA,
        entryB,
        method: ref.method,
        normalizedPath: ref.normalizedPath,
        matchState,
        statusA,
        statusB,
        statusChanged,
        timeA,
        timeB,
        latencyDeltaMs,
        headerDiffs: headerRows,
        headerChanges,
        queryDiffs: queryRows,
        queryChanges,
      };

      pairMap.set(id, pair);
      items.push(buildSummaryItemFromPair(pair, ignoreVolatile));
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

/**
 * Fast volatile-toggle recomputation reusing already-aligned pairs,
 * cached header/query diffs, and cached per-mode jsondiffpatch deltas.
 */
export function recomputeDiffFromPairs(
  pairMap: Map<string, DiffPair>,
  meta: {
    fileNameA: string;
    fileNameB: string;
    totalA: number;
    totalB: number;
    matchedCount: number;
    statusRegressions: number;
  },
  ignoreVolatile: boolean,
): DiffSessionSummary {
  const startedAt = performance.now();
  const items: HarDiffSummaryItem[] = [];
  for (const pair of pairMap.values()) {
    items.push(buildSummaryItemFromPair(pair, ignoreVolatile));
  }
  return {
    ...meta,
    items,
    processingMs: Math.round((performance.now() - startedAt) * 100) / 100,
  };
}

export function computeDiffDetail(
  id: string,
  pairMap: Map<string, DiffPair>,
  ignoreVolatile = true,
  leanTransfer = false,
): HarDiffDetail {
  const pair = pairMap.get(id);
  if (!pair) {
    throw new Error(`Diff item not found: ${id}`);
  }

  const { delta } = getResponseBodyDiffCached(pair, ignoreVolatile);
  const { delta: requestBodyDelta } = getRequestBodyDiffCached(pair, ignoreVolatile);

  let bodyA: unknown | null = null;
  let bodyB: unknown | null = null;
  if (!leanTransfer) {
    const eff = getEffectiveBodies(pair, ignoreVolatile);
    bodyA = eff.bodyA;
    bodyB = eff.bodyB;
  }

  return {
    id,
    method: pair.method,
    normalizedPath: pair.normalizedPath,
    entryA: leanTransfer ? null : pair.entryA,
    entryB: leanTransfer ? null : pair.entryB,
    headerDiffs: pair.headerDiffs,
    queryDiffs: pair.queryDiffs,
    requestBodyDelta,
    bodyDelta: delta,
    bodyA,
    bodyB,
    volatileIgnored: ignoreVolatile,
  };
}
