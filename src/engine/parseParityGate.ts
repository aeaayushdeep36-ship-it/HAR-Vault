import { AhoCorasick } from '@monyone/aho-corasick';
import type {
  HarDocument,
  HarEntry,
  LeakGateReport,
  ParseParityReport,
} from './types.ts';

export interface BodyParityRecord {
  entryIndex: number;
  location: string;
  mode: 'json' | 'ndjson' | 'sse';
  isBase64: boolean;
  validBefore: boolean;
}

const utf8Decoder = new TextDecoder('utf-8');
const utf8Encoder = new TextEncoder();

export function decodeBase64ToUtf8(base64: string): string | null {
  try {
    const clean = base64.replace(/\s+/g, '');
    const binary = atob(clean);
    const bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i++) {
      bytes[i] = binary.charCodeAt(i);
    }
    return utf8Decoder.decode(bytes);
  } catch {
    return null;
  }
}

export function encodeUtf8ToBase64(text: string): string {
  const bytes = utf8Encoder.encode(text);
  let binary = '';
  const chunkSize = 0x8000;
  for (let i = 0; i < bytes.length; i += chunkSize) {
    binary += String.fromCharCode(...bytes.subarray(i, i + chunkSize));
  }
  return btoa(binary);
}

export function getMimeEssence(mimeType?: string): string {
  if (!mimeType) return '';
  const semi = mimeType.indexOf(';');
  return (semi === -1 ? mimeType : mimeType.slice(0, semi)).trim().toLowerCase();
}

export function classifyStructuredBody(
  mimeType?: string,
  text?: string,
): 'json' | 'ndjson' | 'sse' | null {
  const essence = getMimeEssence(mimeType);
  if (essence === 'application/json' || essence.endsWith('+json')) {
    return 'json';
  }
  if (essence === 'application/x-ndjson' || essence === 'application/jsonl') {
    return 'ndjson';
  }
  if (essence === 'text/event-stream') {
    return 'sse';
  }
  if (text) {
    const trimmed = text.trim();
    if (
      (trimmed.startsWith('{') && trimmed.endsWith('}')) ||
      (trimmed.startsWith('[') && trimmed.endsWith(']'))
    ) {
      return 'json';
    }
  }
  return null;
}

export function validateStructuredText(
  text: string,
  mode: 'json' | 'ndjson' | 'sse',
): { ok: boolean; error?: string } {
  try {
    if (mode === 'json') {
      JSON.parse(text);
      return { ok: true };
    }
    if (mode === 'ndjson') {
      const lines = text.split(/\r?\n/).filter((l) => l.trim().length > 0);
      for (const line of lines) {
        JSON.parse(line);
      }
      return { ok: true };
    }
    if (mode === 'sse') {
      const lines = text.split(/\r?\n/);
      for (const line of lines) {
        if (line.startsWith('data:')) {
          const payload = line.slice(5).trim();
          if (
            payload &&
            payload !== '[DONE]' &&
            (payload.startsWith('{') || payload.startsWith('[') || payload.startsWith('"'))
          ) {
            JSON.parse(payload);
          }
        }
      }
      return { ok: true };
    }
    return { ok: true };
  } catch (err) {
    return {
      ok: false,
      error: err instanceof Error ? err.message : String(err),
    };
  }
}

export function captureJsonParitySnapshot(har: HarDocument): BodyParityRecord[] {
  const records: BodyParityRecord[] = [];
  const entries = har.log.entries ?? [];

  entries.forEach((entry, entryIndex) => {
    const reqText = entry.request.postData?.text;
    const reqMime = entry.request.postData?.mimeType;
    if (reqText) {
      const mode = classifyStructuredBody(reqMime, reqText);
      if (mode) {
        const res = validateStructuredText(reqText, mode);
        records.push({
          entryIndex,
          location: 'request.postData.text',
          mode,
          isBase64: false,
          validBefore: res.ok,
        });
      }
    }

    const respContent = entry.response.content;
    if (respContent?.text) {
      const isBase64 = respContent.encoding?.toLowerCase() === 'base64';
      const decoded = isBase64
        ? decodeBase64ToUtf8(respContent.text)
        : respContent.text;
      if (decoded !== null) {
        const mode = classifyStructuredBody(respContent.mimeType, decoded);
        if (mode) {
          const res = validateStructuredText(decoded, mode);
          records.push({
            entryIndex,
            location: 'response.content.text',
            mode,
            isBase64,
            validBefore: res.ok,
          });
        }
      }
    }
  });

  return records;
}

export function validateDevToolsCompatibility(har: HarDocument): string[] {
  const issues: string[] = [];
  if (!har?.log || !Array.isArray(har.log.entries)) {
    issues.push('Missing root log.entries array');
    return issues;
  }

  har.log.entries.forEach((entry: HarEntry, idx: number) => {
    const checkNum = (val: unknown, field: string) => {
      if (typeof val !== 'number' || Number.isNaN(val)) {
        issues.push(`entry[${idx}].${field} is non-numeric (${String(val)})`);
      }
    };
    checkNum(entry.time, 'time');
    checkNum(entry.request.headersSize, 'request.headersSize');
    checkNum(entry.request.bodySize, 'request.bodySize');
    checkNum(entry.response.status, 'response.status');
    checkNum(entry.response.headersSize, 'response.headersSize');
    checkNum(entry.response.bodySize, 'response.bodySize');
    checkNum(entry.response.content.size, 'response.content.size');
    checkNum(entry.timings.send, 'timings.send');
    checkNum(entry.timings.wait, 'timings.wait');
    checkNum(entry.timings.receive, 'timings.receive');
    try {
      new URL(entry.request.url);
    } catch {
      issues.push(`entry[${idx}].request.url is not a valid absolute URL`);
    }
  });

  return issues;
}

interface StringLeaf {
  entryIndex: number;
  location: string;
  text: string;
  isBase64?: boolean;
  decodedText?: string;
}

function collectNestedObjectStrings(
  node: unknown,
  entryIndex: number,
  path: string,
  out: StringLeaf[],
): void {
  if (typeof node === 'string') {
    if (node.length > 0) {
      out.push({ entryIndex, location: path, text: node });
    }
    return;
  }
  if (Array.isArray(node)) {
    for (let i = 0; i < node.length; i++) {
      collectNestedObjectStrings(node[i], entryIndex, `${path}[${i}]`, out);
    }
    return;
  }
  if (node !== null && typeof node === 'object') {
    for (const [k, v] of Object.entries(node as Record<string, unknown>)) {
      collectNestedObjectStrings(v, entryIndex, `${path}.${k}`, out);
    }
  }
}

function collectStringLeaves(
  entry: HarEntry,
  entryIndex: number,
  out: StringLeaf[],
  decodedResponseMap?: Map<number, string>,
): void {
  const push = (location: string, text?: string, isBase64 = false, decodedText?: string) => {
    if (text && text.length > 0) {
      out.push({ entryIndex, location, text, isBase64, decodedText });
    }
  };

  push('request.url', entry.request.url);
  entry.request.headers.forEach((h, i) => push(`request.headers[${i}](${h.name})`, h.value));
  entry.request.cookies.forEach((c, i) => push(`request.cookies[${i}](${c.name})`, c.value));
  entry.request.queryString.forEach((q, i) => push(`request.queryString[${i}](${q.name})`, q.value));
  if (entry.request.postData?.text) push('request.postData.text', entry.request.postData.text);
  entry.request.postData?.params?.forEach((p, i) => push(`request.postData.params[${i}](${p.name})`, p.value));

  push('response.redirectURL', entry.response.redirectURL);
  entry.response.headers.forEach((h, i) => push(`response.headers[${i}](${h.name})`, h.value));
  entry.response.cookies.forEach((c, i) => push(`response.cookies[${i}](${c.name})`, c.value));
  if (entry.response.content?.text) {
    const isB64 = entry.response.content.encoding?.toLowerCase() === 'base64';
    push(
      'response.content.text',
      entry.response.content.text,
      isB64,
      isB64 ? decodedResponseMap?.get(entryIndex) : undefined,
    );
  }
  if (entry._webSocketMessages) {
    entry._webSocketMessages.forEach((ws, i) => push(`_webSocketMessages[${i}].data`, ws.data));
  }
  if (entry._initiator) {
    collectNestedObjectStrings(entry._initiator, entryIndex, '_initiator', out);
  }
}

export interface ParityGatePerfContext {
  prebuiltAc?: AhoCorasick | null;
  modifiedBodyKeys?: Set<string>;
  decodedResponseMap?: Map<number, string>;
}

export function verifyParseParityAndLeaks(
  snapshot: BodyParityRecord[],
  sanitizedHar: HarDocument,
  secretRawToToken: Record<string, string>,
  perfContext?: ParityGatePerfContext,
): { parseParity: ParseParityReport; leakGate: LeakGateReport } {
  const brokenEntries: ParseParityReport['brokenEntries'] = [];
  let validBefore = 0;
  let validAfter = 0;

  const modifiedBodyKeys = perfContext?.modifiedBodyKeys;
  const decodedResponseMap = perfContext?.decodedResponseMap;

  for (const rec of snapshot) {
    if (!rec.validBefore) continue;
    validBefore++;
    const entry = sanitizedHar.log.entries[rec.entryIndex];
    if (!entry) {
      brokenEntries.push({
        entryIndex: rec.entryIndex,
        location: rec.location,
        error: 'Entry missing after sanitization',
      });
      continue;
    }

    // Fast path: unmodified bodies that were already validated before sanitization remain valid
    if (modifiedBodyKeys && !modifiedBodyKeys.has(`${rec.entryIndex}:${rec.location}`)) {
      validAfter++;
      continue;
    }

    const rawText =
      rec.location === 'request.postData.text'
        ? entry.request.postData?.text
        : entry.response.content?.text;

    if (rawText === undefined) {
      validAfter++;
      continue;
    }

    const cachedDecoded =
      rec.isBase64 && rec.location === 'response.content.text'
        ? decodedResponseMap?.get(rec.entryIndex)
        : undefined;
    const textToValidate = rec.isBase64
      ? (cachedDecoded ?? decodeBase64ToUtf8(rawText))
      : rawText;

    if (textToValidate === null) {
      brokenEntries.push({
        entryIndex: rec.entryIndex,
        location: rec.location,
        error: 'Base64 decode failed after sanitization',
      });
      continue;
    }

    const check = validateStructuredText(textToValidate, rec.mode);
    if (check.ok) {
      validAfter++;
    } else {
      brokenEntries.push({
        entryIndex: rec.entryIndex,
        location: rec.location,
        error: check.error ?? 'Invalid structured syntax',
      });
    }
  }

  const parityPercent =
    validBefore === 0
      ? 100
      : Math.round((validAfter / validBefore) * 1000) / 10;

  const devToolsIssues = validateDevToolsCompatibility(sanitizedHar);

  const parseParity: ParseParityReport = {
    totalJsonBodies: snapshot.length,
    validBefore,
    validAfter,
    parityPercent,
    brokenEntries,
    devToolsCompatible: devToolsIssues.length === 0,
    devToolsIssues,
  };

  // Residual Leak Gate using Aho-Corasick across raw, URL-decoded, and base64-decoded views
  const residualLeaks: LeakGateReport['residualLeaks'] = [];
  const patterns = Object.keys(secretRawToToken).filter((k) => k.length >= 8);

  if (patterns.length > 0) {
    const ac = perfContext?.prebuiltAc ?? new AhoCorasick(patterns);
    const leaves: StringLeaf[] = [];
    sanitizedHar.log.entries.forEach((entry, idx) =>
      collectStringLeaves(entry, idx, leaves, decodedResponseMap),
    );
    if (sanitizedHar.log.pages) {
      sanitizedHar.log.pages.forEach((page, idx) => {
        if (page.title) {
          leaves.push({
            entryIndex: 0,
            location: `log.pages[${idx}].title`,
            text: page.title,
          });
        }
      });
    }

    const seenLeakKey = new Set<string>();
    const scanText = (
      entryIndex: number,
      location: string,
      text: string,
      encoding: 'raw' | 'url-decoded' | 'base64-decoded',
    ) => {
      const matches = ac.matchInText(text);
      for (const m of matches) {
        const matchedToken = secretRawToToken[m.keyword] ?? '<UNKNOWN>';
        const key = `${entryIndex}:${location}:${matchedToken}:${encoding}`;
        if (seenLeakKey.has(key)) continue;
        seenLeakKey.add(key);
        residualLeaks.push({ entryIndex, location, matchedToken, encoding });
      }
    };

    for (const leaf of leaves) {
      scanText(leaf.entryIndex, leaf.location, leaf.text, 'raw');

      if (leaf.text.includes('%')) {
        try {
          const decodedUrl = decodeURIComponent(leaf.text);
          if (decodedUrl !== leaf.text) {
            scanText(leaf.entryIndex, leaf.location, decodedUrl, 'url-decoded');
          }
        } catch {
          // Malformed percent-encoding; skip url-decoded pass
        }
      }

      if (leaf.isBase64) {
        const decodedB64 = leaf.decodedText ?? decodeBase64ToUtf8(leaf.text);
        if (decodedB64) {
          scanText(leaf.entryIndex, leaf.location, decodedB64, 'base64-decoded');
        }
      }
    }
  }

  return {
    parseParity,
    leakGate: {
      residualLeaks,
      passed: residualLeaks.length === 0,
    },
  };
}

export interface ShardParityLeakSummary {
  totalJsonBodies: number;
  validBefore: number;
  validAfter: number;
  brokenEntries: ParseParityReport['brokenEntries'];
  residualLeaks: LeakGateReport['residualLeaks'];
}

export function verifyShardParityAndLeaks(
  snapshot: BodyParityRecord[],
  entriesSlice: HarEntry[],
  startIndex: number,
  secretRawToToken: Record<string, string>,
  perfContext?: ParityGatePerfContext,
): ShardParityLeakSummary {
  const brokenEntries: ParseParityReport['brokenEntries'] = [];
  let validBefore = 0;
  let validAfter = 0;

  const modifiedBodyKeys = perfContext?.modifiedBodyKeys;
  const decodedResponseMap = perfContext?.decodedResponseMap;

  for (const rec of snapshot) {
    if (!rec.validBefore) continue;
    validBefore++;
    const localIdx = rec.entryIndex - startIndex;
    const entry = entriesSlice[localIdx];
    if (!entry) {
      brokenEntries.push({
        entryIndex: rec.entryIndex,
        location: rec.location,
        error: 'Entry missing after sanitization',
      });
      continue;
    }

    if (modifiedBodyKeys && !modifiedBodyKeys.has(`${rec.entryIndex}:${rec.location}`)) {
      validAfter++;
      continue;
    }

    const rawText =
      rec.location === 'request.postData.text'
        ? entry.request.postData?.text
        : entry.response.content?.text;

    if (rawText === undefined) {
      validAfter++;
      continue;
    }

    const cachedDecoded =
      rec.isBase64 && rec.location === 'response.content.text'
        ? decodedResponseMap?.get(rec.entryIndex)
        : undefined;
    const textToValidate = rec.isBase64
      ? (cachedDecoded ?? decodeBase64ToUtf8(rawText))
      : rawText;

    if (textToValidate === null) {
      brokenEntries.push({
        entryIndex: rec.entryIndex,
        location: rec.location,
        error: 'Base64 decode failed after sanitization',
      });
      continue;
    }

    const check = validateStructuredText(textToValidate, rec.mode);
    if (check.ok) {
      validAfter++;
    } else {
      brokenEntries.push({
        entryIndex: rec.entryIndex,
        location: rec.location,
        error: check.error ?? 'Invalid structured syntax',
      });
    }
  }

  const residualLeaks: LeakGateReport['residualLeaks'] = [];
  const patterns = Object.keys(secretRawToToken).filter((k) => k.length >= 8);

  if (patterns.length > 0) {
    const ac = perfContext?.prebuiltAc ?? new AhoCorasick(patterns);
    const leaves: StringLeaf[] = [];
    for (let i = 0; i < entriesSlice.length; i++) {
      collectStringLeaves(entriesSlice[i], startIndex + i, leaves, decodedResponseMap);
    }

    const seenLeakKey = new Set<string>();
    const scanText = (
      entryIndex: number,
      location: string,
      text: string,
      encoding: 'raw' | 'url-decoded' | 'base64-decoded',
    ) => {
      const matches = ac.matchInText(text);
      for (const m of matches) {
        const matchedToken = secretRawToToken[m.keyword] ?? '<UNKNOWN>';
        const key = `${entryIndex}:${location}:${matchedToken}:${encoding}`;
        if (seenLeakKey.has(key)) continue;
        seenLeakKey.add(key);
        residualLeaks.push({ entryIndex, location, matchedToken, encoding });
      }
    };

    for (const leaf of leaves) {
      scanText(leaf.entryIndex, leaf.location, leaf.text, 'raw');

      if (leaf.text.includes('%')) {
        try {
          const decodedUrl = decodeURIComponent(leaf.text);
          if (decodedUrl !== leaf.text) {
            scanText(leaf.entryIndex, leaf.location, decodedUrl, 'url-decoded');
          }
        } catch {
          // Malformed percent-encoding; skip url-decoded pass
        }
      }

      if (leaf.isBase64) {
        const decodedB64 = leaf.decodedText ?? decodeBase64ToUtf8(leaf.text);
        if (decodedB64) {
          scanText(leaf.entryIndex, leaf.location, decodedB64, 'base64-decoded');
        }
      }
    }
  }

  return {
    totalJsonBodies: snapshot.length,
    validBefore,
    validAfter,
    brokenEntries,
    residualLeaks,
  };
}

export function scanPageTitlesForLeaks(
  pages: HarDocument['log']['pages'],
  secretRawToToken: Record<string, string>,
  prebuiltAc?: AhoCorasick | null,
): LeakGateReport['residualLeaks'] {
  const residualLeaks: LeakGateReport['residualLeaks'] = [];
  if (!pages || pages.length === 0) return residualLeaks;
  const patterns = Object.keys(secretRawToToken).filter((k) => k.length >= 8);
  if (patterns.length === 0) return residualLeaks;

  const ac = prebuiltAc ?? new AhoCorasick(patterns);
  const seenLeakKey = new Set<string>();

  for (let idx = 0; idx < pages.length; idx++) {
    const title = pages[idx].title;
    if (!title) continue;
    const location = `log.pages[${idx}].title`;
    const scan = (text: string, encoding: 'raw' | 'url-decoded') => {
      for (const m of ac.matchInText(text)) {
        const matchedToken = secretRawToToken[m.keyword] ?? '<UNKNOWN>';
        const key = `0:${location}:${matchedToken}:${encoding}`;
        if (seenLeakKey.has(key)) continue;
        seenLeakKey.add(key);
        residualLeaks.push({ entryIndex: 0, location, matchedToken, encoding });
      }
    };
    scan(title, 'raw');
    if (title.includes('%')) {
      try {
        const decoded = decodeURIComponent(title);
        if (decoded !== title) scan(decoded, 'url-decoded');
      } catch {
        // Ignore malformed percent sequence
      }
    }
  }

  return residualLeaks;
}
