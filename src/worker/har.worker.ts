import * as Comlink from 'comlink';
import { sanitizeHarDocument } from '../engine/astSanitizer';
import {
  computeDiffDetail,
  computeHarDiff,
  type DiffPair,
} from '../engine/harDiff';
import { normalizeRoute } from '../engine/routeNormalizer';
import type {
  DiffSessionSummary,
  EntryDetail,
  EntrySummary,
  HarDiffDetail,
  HarDocument,
  HarEntry,
  HarWorkerApi,
  RedactionSpan,
  SanitizeOptions,
  SanitizeSessionSummary,
  TortureCaseResult,
} from '../engine/types';
import { runTortureSuite as executeTortureSuite } from '../fixtures/tortureCorpus';

const utf8Decoder = new TextDecoder('utf-8');

let rawHar: HarDocument | null = null;
let sanitizedHar: HarDocument | null = null;
let spansByEntry: Map<number, RedactionSpan[]> = new Map();
let currentFileName = '';
let currentByteSize = 0;
let diffPairMap: Map<string, DiffPair> = new Map();
let diffDocA: HarDocument | null = null;
let diffDocB: HarDocument | null = null;
let diffNameA = '';
let diffNameB = '';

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

const api: HarWorkerApi = {
  async ingestAndSanitize(
    buffer: ArrayBuffer,
    fileName: string,
    options?: Partial<SanitizeOptions>,
  ): Promise<SanitizeSessionSummary> {
    rawHar = decodeHarBuffer(buffer);
    currentFileName = fileName;
    currentByteSize = buffer.byteLength;

    const result = sanitizeHarDocument(rawHar, options);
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
  ): Promise<SanitizeSessionSummary> {
    if (!rawHar) {
      throw new Error('No HAR loaded in worker; call ingestAndSanitize first');
    }

    const result = sanitizeHarDocument(rawHar, options);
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

  async getEntryDetail(index: number): Promise<EntryDetail> {
    if (!rawHar || !sanitizedHar) {
      throw new Error('No HAR loaded in worker; call ingestAndSanitize first');
    }
    if (index < 0 || index >= rawHar.log.entries.length) {
      throw new RangeError(`Entry index out of range: ${index}`);
    }

    return {
      index,
      raw: rawHar.log.entries[index],
      sanitized: sanitizedHar.log.entries[index],
      spans: spansByEntry.get(index) ?? [],
    };
  },

  async exportSanitizedHar(pretty = false): Promise<Blob> {
    if (!sanitizedHar) {
      throw new Error('No sanitized HAR available for export');
    }
    return serializeHarToBlob(sanitizedHar, pretty);
  },

  async ingestDiff(
    bufferA: ArrayBuffer,
    fileNameA: string,
    bufferB: ArrayBuffer,
    fileNameB: string,
    useSanitized = true,
    ignoreVolatile = true,
  ): Promise<DiffSessionSummary> {
    const parsedA = decodeHarBuffer(bufferA);
    const parsedB = decodeHarBuffer(bufferB);

    const docA = useSanitized ? sanitizeHarDocument(parsedA).sanitized : parsedA;
    const docB = useSanitized ? sanitizeHarDocument(parsedB).sanitized : parsedB;
    diffDocA = docA;
    diffDocB = docB;
    diffNameA = fileNameA;
    diffNameB = fileNameB;

    const { summary, pairMap } = computeHarDiff(
      docA,
      docB,
      fileNameA,
      fileNameB,
      ignoreVolatile,
    );
    diffPairMap = pairMap;
    return summary;
  },

  async reDiff(ignoreVolatile: boolean): Promise<DiffSessionSummary> {
    if (!diffDocA || !diffDocB) {
      throw new Error('No diff captures loaded in worker');
    }
    const { summary, pairMap } = computeHarDiff(
      diffDocA,
      diffDocB,
      diffNameA,
      diffNameB,
      ignoreVolatile,
    );
    diffPairMap = pairMap;
    return summary;
  },

  async getDiffDetail(
    itemId: string,
    ignoreVolatile = true,
  ): Promise<HarDiffDetail> {
    return computeDiffDetail(itemId, diffPairMap, ignoreVolatile);
  },

  async runTortureSuite(): Promise<TortureCaseResult[]> {
    return executeTortureSuite();
  },
};

Comlink.expose(api);
