import * as Comlink from 'comlink';
import {
  applyAndVerifyShard,
  assembleShardedSanitizeResult,
  discoverSecretsInShard,
  mergeShardDiscoveries,
  sanitizeHarDocument,
} from '../engine/astSanitizer';
import {
  computeDiffDetail,
  computeHarDiff,
  recomputeDiffFromPairs,
  type DiffPair,
} from '../engine/harDiff';
import { normalizeRoute } from '../engine/routeNormalizer';
import type {
  DecodedShardPlan,
  DiffSessionSummary,
  EntryDetail,
  EntrySummary,
  FormattedEntryBodyResult,
  HarDiffDetail,
  HarDocument,
  HarEntry,
  HarWorkerApi,
  RedactionSpan,
  SanitizeOptions,
  SanitizeSessionSummary,
  ShardApplyResult,
  ShardDiscoveryRecord,
  ShardSeedSpec,
  TortureCaseResult,
  WorkerProgress,
} from '../engine/types';
import { runTortureSuite as executeTortureSuite } from '../fixtures/tortureCorpus';
import { formatEntryPayloadInWorker, trimEntryBodyForIpc } from './ipcHelpers';

const utf8Decoder = new TextDecoder('utf-8');

interface DiffMetaCache {
  fileNameA: string;
  fileNameB: string;
  totalA: number;
  totalB: number;
  matchedCount: number;
  statusRegressions: number;
}

let rawHar: HarDocument | null = null;
let sanitizedHar: HarDocument | null = null;
let spansByEntry: Map<number, RedactionSpan[]> = new Map();
let currentFileName = '';
let currentByteSize = 0;

let diffPairMap: Map<string, DiffPair> = new Map();
let diffMeta: DiffMetaCache | null = null;
let diffDocA: HarDocument | null = null;
let diffDocB: HarDocument | null = null;

// Transient helper-worker shard buffer (cleared immediately after Pass 2 or clearSession)
let helperShardEntries: HarEntry[] | null = null;
let helperShardStartIndex = 0;

function decodeHarBuffer(buffer: ArrayBuffer): HarDocument {
  const jsonText = utf8Decoder.decode(buffer);
  const parsed = JSON.parse(jsonText) as Partial<HarDocument>;
  if (
    !parsed ||
    typeof parsed !== 'object' ||
    !parsed.log ||
    !Array.isArray(parsed.log.entries)
  ) {
    throw new Error('Invalid HAR document: missing log.entries array');
  }
  return parsed as HarDocument;
}

function projectEntrySummaries(
  entries: HarEntry[],
  spansMap: Map<number, RedactionSpan[]>,
): EntrySummary[] {
  return entries.map((entry, index) => {
    const { origin, path, normalizedPath } = normalizeRoute(entry.request.url);
    const spans = spansMap.get(index) ?? [];
    const tokens = Array.from(new Set(spans.map((s) => s.token)));

    return {
      index,
      method: entry.request.method.toUpperCase(),
      url: entry.request.url,
      path,
      normalizedPath,
      origin,
      status: entry.response.status,
      mimeType: entry.response.content?.mimeType ?? '',
      size:
        entry.response.content?.size ??
        (entry.response.bodySize > 0 ? entry.response.bodySize : 0),
      timeMs: Math.round(entry.time),
      startedDateTime: entry.startedDateTime,
      secretCount: spans.length,
      tokens,
    };
  });
}

function buildShardPlanFromRaw(
  workerCount: number,
  shardThreshold: number,
): DecodedShardPlan {
  if (!rawHar) {
    throw new Error('No HAR loaded in worker');
  }
  const entries = rawHar.log.entries;
  const total = entries.length;
  const effectiveWorkers = Math.max(1, Math.min(workerCount, total));

  if (effectiveWorkers <= 1 || total < shardThreshold) {
    return {
      entryCount: total,
      primaryEndIndex: total,
      helperSlices: [],
    };
  }

  const chunkSize = Math.ceil(total / effectiveWorkers);
  const primaryEndIndex = Math.min(total, chunkSize);
  const helperSlices: Array<{ startIndex: number; entries: HarEntry[] }> = [];

  for (let start = primaryEndIndex; start < total; start += chunkSize) {
    helperSlices.push({
      startIndex: start,
      entries: entries.slice(start, Math.min(total, start + chunkSize)),
    });
  }

  return {
    entryCount: total,
    primaryEndIndex,
    helperSlices,
  };
}

function serializeHarToBlob(doc: HarDocument, pretty: boolean): Blob {
  const entries = doc.log.entries;
  const shouldPretty = pretty && entries.length <= 500;
  const indent = shouldPretty ? 2 : undefined;

  const { entries: _omitted, ...logMeta } = doc.log;
  const parts: BlobPart[] = [];

  parts.push(shouldPretty ? '{\n  "log": {\n' : '{"log":{');

  const metaKeys = Object.keys(logMeta) as Array<keyof typeof logMeta>;
  for (const key of metaKeys) {
    const value = logMeta[key];
    if (value === undefined) continue;
    if (shouldPretty) {
      parts.push(
        `    ${JSON.stringify(key)}: ${JSON.stringify(value, null, 2).replace(/\n/g, '\n    ')},\n`,
      );
    } else {
      parts.push(`${JSON.stringify(key)}:${JSON.stringify(value)},`);
    }
  }

  parts.push(shouldPretty ? '    "entries": [\n' : '"entries":[');

  for (let i = 0; i < entries.length; i++) {
    const serializedEntry = JSON.stringify(entries[i], null, indent);
    if (shouldPretty) {
      const indented = serializedEntry.replace(/^/gm, '      ');
      parts.push(i < entries.length - 1 ? `${indented},\n` : `${indented}\n`);
    } else {
      parts.push(i < entries.length - 1 ? `${serializedEntry},` : serializedEntry);
    }
  }

  parts.push(shouldPretty ? '    ]\n  }\n}\n' : ']}}');

  return new Blob(parts, { type: 'application/json' });
}

async function maybeCompressBlob(blob: Blob, compressGzip: boolean): Promise<Blob> {
  if (!compressGzip || typeof CompressionStream === 'undefined') {
    return blob;
  }
  const stream = blob.stream().pipeThrough(new CompressionStream('gzip'));
  return new Response(stream, {
    headers: { 'Content-Type': 'application/gzip' },
  }).blob();
}

function receiveHarFromPort(port: MessagePort): Promise<HarDocument> {
  return new Promise((resolve, reject) => {
    port.onmessage = (event: MessageEvent<{ ok: boolean; doc?: HarDocument; error?: string }>) => {
      port.onmessage = null;
      port.close();
      const payload = event.data;
      if (payload?.ok && payload.doc) {
        resolve(payload.doc);
      } else {
        reject(new Error(payload?.error || 'Failed to receive candidate HAR from worker port'));
      }
    };
    port.onmessageerror = () => {
      port.close();
      reject(new Error('MessagePort transfer error between diff workers'));
    };
    port.start();
  });
}

const api: HarWorkerApi = {
  async ingestAndSanitize(
    buffer: ArrayBuffer,
    fileName: string,
    options?: Partial<SanitizeOptions>,
    onProgress?: (progress: WorkerProgress) => void,
  ): Promise<SanitizeSessionSummary> {
    onProgress?.({ stage: 'Decoding HAR JSON', percent: 2 });
    rawHar = decodeHarBuffer(buffer);
    currentFileName = fileName;
    currentByteSize = buffer.byteLength;

    const result = sanitizeHarDocument(rawHar, options, onProgress);
    sanitizedHar = result.sanitized;
    spansByEntry = result.spansByEntry;

    return {
      fileName: currentFileName,
      byteSize: currentByteSize,
      entryCount: sanitizedHar.log.entries.length,
      entries: projectEntrySummaries(sanitizedHar.log.entries, spansByEntry),
      ledger: result.ledger,
      audit: result.audit,
    };
  },

  async reSanitize(
    options: Partial<SanitizeOptions>,
    onProgress?: (progress: WorkerProgress) => void,
  ): Promise<SanitizeSessionSummary> {
    if (!rawHar) {
      throw new Error('No HAR loaded in worker; call ingestAndSanitize first');
    }

    const result = sanitizeHarDocument(rawHar, options, onProgress);
    sanitizedHar = result.sanitized;
    spansByEntry = result.spansByEntry;

    return {
      fileName: currentFileName,
      byteSize: currentByteSize,
      entryCount: sanitizedHar.log.entries.length,
      entries: projectEntrySummaries(sanitizedHar.log.entries, spansByEntry),
      ledger: result.ledger,
      audit: result.audit,
    };
  },

  async decodeForShardedSanitize(
    buffer: ArrayBuffer,
    fileName: string,
    workerCount: number,
    shardThreshold: number,
  ): Promise<DecodedShardPlan> {
    rawHar = decodeHarBuffer(buffer);
    currentFileName = fileName;
    currentByteSize = buffer.byteLength;
    return buildShardPlanFromRaw(workerCount, shardThreshold);
  },

  async prepareReSanitizeShardPlan(
    workerCount: number,
    shardThreshold: number,
  ): Promise<DecodedShardPlan> {
    if (!rawHar) {
      throw new Error('No HAR loaded in worker; call ingestAndSanitize first');
    }
    return buildShardPlanFromRaw(workerCount, shardThreshold);
  },

  async runPrimaryShardPass1(
    endIndex: number,
    options?: Partial<SanitizeOptions>,
  ): Promise<ShardDiscoveryRecord[]> {
    if (!rawHar) {
      throw new Error('No HAR loaded in primary worker');
    }
    const slice = rawHar.log.entries.slice(0, endIndex);
    return discoverSecretsInShard(slice, 0, options);
  },

  async runHelperShardPass1(
    entries: HarEntry[],
    startIndex: number,
    options?: Partial<SanitizeOptions>,
  ): Promise<ShardDiscoveryRecord[]> {
    helperShardEntries = entries;
    helperShardStartIndex = startIndex;
    return discoverSecretsInShard(entries, startIndex, options);
  },

  async buildShardSeedSpec(
    shardDiscoveries: ShardDiscoveryRecord[][],
    options?: Partial<SanitizeOptions>,
  ): Promise<ShardSeedSpec> {
    return mergeShardDiscoveries(shardDiscoveries, rawHar?.log.pages, options);
  },

  async runPrimaryShardPass2(
    endIndex: number,
    seedSpec: ShardSeedSpec,
    options?: Partial<SanitizeOptions>,
  ): Promise<ShardApplyResult> {
    if (!rawHar) {
      throw new Error('No HAR loaded in primary worker');
    }
    const slice = rawHar.log.entries.slice(0, endIndex);
    return applyAndVerifyShard(slice, 0, seedSpec, options);
  },

  async runHelperShardPass2(
    seedSpec: ShardSeedSpec,
    options?: Partial<SanitizeOptions>,
  ): Promise<ShardApplyResult> {
    if (!helperShardEntries) {
      throw new Error('Helper shard entries missing; runHelperShardPass1 must run first');
    }
    try {
      return applyAndVerifyShard(
        helperShardEntries,
        helperShardStartIndex,
        seedSpec,
        options,
      );
    } finally {
      // Immediately drop transient shard reference so helper workers retain zero HAR memory
      helperShardEntries = null;
      helperShardStartIndex = 0;
    }
  },

  async assembleShardedSession(
    seedSpec: ShardSeedSpec,
    shardResults: ShardApplyResult[],
    options: Partial<SanitizeOptions> | undefined,
    elapsedMs: number,
  ): Promise<SanitizeSessionSummary> {
    if (!rawHar) {
      throw new Error('No HAR loaded in primary worker');
    }
    const result = assembleShardedSanitizeResult(
      rawHar,
      seedSpec,
      shardResults,
      options,
      elapsedMs,
    );
    sanitizedHar = result.sanitized;
    spansByEntry = result.spansByEntry;

    return {
      fileName: currentFileName,
      byteSize: currentByteSize,
      entryCount: sanitizedHar.log.entries.length,
      entries: projectEntrySummaries(sanitizedHar.log.entries, spansByEntry),
      ledger: result.ledger,
      audit: result.audit,
    };
  },

  async getEntryDetail(index: number, includeFullBody = false): Promise<EntryDetail> {
    if (!rawHar || !sanitizedHar) {
      throw new Error('No HAR loaded in worker; call ingestAndSanitize first');
    }
    if (index < 0 || index >= rawHar.log.entries.length) {
      throw new RangeError(`Entry index out of range: ${index}`);
    }

    const rawEntry = rawHar.log.entries[index];
    const sanitizedEntry = sanitizedHar.log.entries[index];
    const formatted = formatEntryPayloadInWorker(sanitizedEntry, includeFullBody);

    return {
      index,
      raw: trimEntryBodyForIpc(rawEntry),
      sanitized: trimEntryBodyForIpc(sanitizedEntry),
      spans: spansByEntry.get(index) ?? [],
      formattedSanitizedBody: formatted.text,
      bodyTruncated: formatted.truncated,
      fullBodyChars: formatted.totalChars,
    };
  },

  async getFormattedEntryBody(
    index: number,
    raw: boolean,
    includeFullBody = false,
  ): Promise<FormattedEntryBodyResult> {
    if (!rawHar || !sanitizedHar) {
      throw new Error('No HAR loaded in worker; call ingestAndSanitize first');
    }
    if (index < 0 || index >= rawHar.log.entries.length) {
      throw new RangeError(`Entry index out of range: ${index}`);
    }
    const entry = raw ? rawHar.log.entries[index] : sanitizedHar.log.entries[index];
    return formatEntryPayloadInWorker(entry, includeFullBody);
  },

  async exportSanitizedHar(pretty = false, compressGzip = false): Promise<Blob> {
    if (!sanitizedHar) {
      throw new Error('No sanitized HAR available for export');
    }
    const blob = serializeHarToBlob(sanitizedHar, pretty);
    return maybeCompressBlob(blob, compressGzip);
  },

  async sanitizeBufferForDiff(
    buffer: ArrayBuffer,
    useSanitized: boolean,
    options?: Partial<SanitizeOptions>,
  ): Promise<HarDocument> {
    const parsed = decodeHarBuffer(buffer);
    return useSanitized ? sanitizeHarDocument(parsed, options).sanitized : parsed;
  },

  async prepareDiffBaseline(
    bufferA: ArrayBuffer,
    useSanitized: boolean,
    options?: Partial<SanitizeOptions>,
    onProgress?: (progress: WorkerProgress) => void,
  ): Promise<{ entryCount: number }> {
    const parsed = decodeHarBuffer(bufferA);
    diffDocA = useSanitized
      ? sanitizeHarDocument(parsed, options, onProgress).sanitized
      : parsed;
    return { entryCount: diffDocA.log.entries.length };
  },

  async sanitizeBufferAndPostToPort(
    bufferB: ArrayBuffer,
    useSanitized: boolean,
    options: Partial<SanitizeOptions> | undefined,
    port: MessagePort,
  ): Promise<void> {
    try {
      const parsed = decodeHarBuffer(bufferB);
      const doc = useSanitized ? sanitizeHarDocument(parsed, options).sanitized : parsed;
      port.postMessage({ ok: true, doc });
    } catch (err) {
      port.postMessage({
        ok: false,
        error: err instanceof Error ? err.message : 'Candidate sanitization failed',
      });
    } finally {
      port.close();
    }
  },

  async completeDiffFromPort(
    fileNameA: string,
    fileNameB: string,
    ignoreVolatile: boolean,
    port: MessagePort,
  ): Promise<DiffSessionSummary> {
    if (!diffDocA) {
      port.close();
      throw new Error('Baseline HAR missing in primary worker');
    }
    const docB = await receiveHarFromPort(port);
    return api.ingestPreSanitizedDiff(diffDocA, fileNameA, docB, fileNameB, ignoreVolatile);
  },

  async ingestDiff(
    bufferA: ArrayBuffer,
    fileNameA: string,
    bufferB: ArrayBuffer,
    fileNameB: string,
    useSanitized = true,
    ignoreVolatile = true,
    options?: Partial<SanitizeOptions>,
    onProgress?: (progress: WorkerProgress) => void,
  ): Promise<DiffSessionSummary> {
    onProgress?.({ stage: 'Decoding & sanitizing baseline', percent: 15 });
    const parsedA = decodeHarBuffer(bufferA);
    const docA = useSanitized ? sanitizeHarDocument(parsedA, options).sanitized : parsedA;

    onProgress?.({ stage: 'Decoding & sanitizing candidate', percent: 55 });
    const parsedB = decodeHarBuffer(bufferB);
    const docB = useSanitized ? sanitizeHarDocument(parsedB, options).sanitized : parsedB;

    onProgress?.({ stage: 'Aligning routes & diffing ASTs', percent: 85 });
    return api.ingestPreSanitizedDiff(docA, fileNameA, docB, fileNameB, ignoreVolatile);
  },

  async ingestPreSanitizedDiff(
    docA: HarDocument,
    fileNameA: string,
    docB: HarDocument,
    fileNameB: string,
    ignoreVolatile = true,
  ): Promise<DiffSessionSummary> {
    diffDocA = docA;
    diffDocB = docB;

    const { summary, pairMap } = computeHarDiff(
      docA,
      docB,
      fileNameA,
      fileNameB,
      ignoreVolatile,
    );
    diffPairMap = pairMap;
    diffMeta = {
      fileNameA: summary.fileNameA,
      fileNameB: summary.fileNameB,
      totalA: summary.totalA,
      totalB: summary.totalB,
      matchedCount: summary.matchedCount,
      statusRegressions: summary.statusRegressions,
    };
    return summary;
  },

  async reDiff(ignoreVolatile: boolean): Promise<DiffSessionSummary> {
    if (!diffDocA || !diffDocB || !diffMeta) {
      throw new Error('No diff captures loaded in worker');
    }
    return recomputeDiffFromPairs(diffPairMap, diffMeta, ignoreVolatile);
  },

  async getDiffDetail(
    itemId: string,
    ignoreVolatile = true,
  ): Promise<HarDiffDetail> {
    return computeDiffDetail(itemId, diffPairMap, ignoreVolatile, true);
  },

  async runTortureSuite(): Promise<TortureCaseResult[]> {
    return executeTortureSuite();
  },

  async clearSession(): Promise<void> {
    rawHar = null;
    sanitizedHar = null;
    spansByEntry = new Map();
    currentFileName = '';
    currentByteSize = 0;
    diffPairMap = new Map();
    diffMeta = null;
    diffDocA = null;
    diffDocB = null;
    helperShardEntries = null;
    helperShardStartIndex = 0;
  },
};

Comlink.expose(api);
