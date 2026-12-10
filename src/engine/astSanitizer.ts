import { AhoCorasick } from '@monyone/aho-corasick';
import {
  parseCookieHeader,
  parseSetCookieHeader,
  serializeCookieHeader,
  serializeSetCookieHeader,
  stripOuterDquotes,
} from './cookieParser.ts';
import {
  buildNormalizedHeaderSet,
  detectDeterministicSecrets,
  isAllowlistedValue,
  isSensitiveHeaderName,
  isSensitiveKeyName,
  isUnlabeledHighEntropyCandidate,
  maskSecretPreview,
  shannonEntropy,
} from './detectors.ts';
import {
  classifyStructuredBody,
  decodeBase64ToUtf8,
  encodeUtf8ToBase64,
  getMimeEssence,
  scanPageTitlesForLeaks,
  validateDevToolsCompatibility,
  verifyParseParityAndLeaks,
  verifyShardParityAndLeaks,
  type BodyParityRecord,
} from './parseParityGate.ts';
import {
  DEFAULT_SANITIZE_OPTIONS,
  type AuditReport,
  type HarCookie,
  type HarDocument,
  type HarEntry,
  type HarNameValue,
  type HarPostParam,
  type HarWebSocketMessage,
  type RedactionSpan,
  type SanitizeOptions,
  type SecretCategory,
  type SecretLedgerEntry,
  type ShardApplyResult,
  type ShardDiscoveryRecord,
  type ShardSeedSecret,
  type ShardSeedSpec,
  type WorkerProgress,
} from './types.ts';

export class SanitizeCancelledError extends Error {
  constructor(message = 'Sanitization cancelled') {
    super(message);
    this.name = 'SanitizeCancelledError';
  }
}

export interface SanitizeEngineResult {
  sanitized: HarDocument;
  ledger: SecretLedgerEntry[];
  spansByEntry: Map<number, RedactionSpan[]>;
  audit: AuditReport;
  secretRawToToken: Record<string, string>;
}

const BINARY_MIME_PREFIXES = ['image/', 'font/', 'audio/', 'video/'];
const BINARY_EXACT_MIMES = new Set([
  'application/octet-stream',
  'application/pdf',
  'application/wasm',
  'application/zip',
  'application/gzip',
  'application/x-gzip',
  'application/x-tar',
]);
const LARGE_STATIC_ASSET_MIMES = new Set([
  'text/javascript',
  'application/javascript',
  'application/x-javascript',
  'text/css',
  'text/html',
]);
const LARGE_STATIC_ASSET_BYTE_LIMIT = 512_000;

function isSkippableBody(mimeType?: string, textLength = 0): boolean {
  const essence = getMimeEssence(mimeType);
  if (!essence) return false;
  if (BINARY_EXACT_MIMES.has(essence)) return true;
  if (BINARY_MIME_PREFIXES.some((p) => essence.startsWith(p))) return true;
  if (
    textLength > LARGE_STATIC_ASSET_BYTE_LIMIT &&
    LARGE_STATIC_ASSET_MIMES.has(essence)
  ) {
    return true;
  }
  return false;
}

function tokenPrefixForCategory(category: SecretCategory): string {
  switch (category) {
    case 'JWT':
      return 'JWT';
    case 'COOKIE':
      return 'COOKIE';
    case 'BEARER':
      return 'BEARER';
    case 'API_KEY':
      return 'API_KEY';
    case 'QUERY_SECRET':
      return 'QUERY_SECRET';
    case 'JSON_SECRET':
      return 'JSON_SECRET';
    case 'ENTROPY':
      return 'ENTROPY';
    case 'URL_USERINFO':
      return 'USERINFO';
    case 'CUSTOM':
      return 'CUSTOM';
  }
}

class SecretVault {
  private readonly rawToToken = new Map<string, string>();
  private readonly tokenMeta = new Map<
    string,
    {
      category: SecretCategory;
      rawSample: string;
      occurrences: number;
      entryIndices: Set<number>;
      firstSeenField: string;
    }
  >();
  private readonly categoryCounters = new Map<SecretCategory, number>();
  private readonly disabledTokens: Set<string>;
  private readonly spansByEntry = new Map<number, RedactionSpan[]>();
  private readonly discoveryOrder: ShardDiscoveryRecord[] = [];

  constructor(
    disabledTokens: string[] = [],
    seededSecrets: ShardSeedSecret[] = [],
  ) {
    this.disabledTokens = new Set(disabledTokens);
    for (const seed of seededSecrets) {
      if (this.rawToToken.has(seed.raw)) continue;
      this.rawToToken.set(seed.raw, seed.token);
      this.tokenMeta.set(seed.token, {
        category: seed.category,
        rawSample: seed.raw,
        occurrences: 0,
        entryIndices: new Set<number>(),
        firstSeenField: seed.firstSeenField,
      });
      const numMatch = /_(\d+)>$/.exec(seed.token);
      if (numMatch) {
        const parsedNum = Number(numMatch[1]);
        const prev = this.categoryCounters.get(seed.category) ?? 0;
        if (parsedNum > prev) {
          this.categoryCounters.set(seed.category, parsedNum);
        }
      }
    }
  }

  register(
    raw: string,
    category: SecretCategory,
    entryIndex: number,
    location: string,
  ): string {
    const cleaned = stripOuterDquotes(raw);
    if (!cleaned || isAllowlistedValue(cleaned)) {
      return raw;
    }

    let token = this.rawToToken.get(cleaned);
    if (!token) {
      const nextNum = (this.categoryCounters.get(category) ?? 0) + 1;
      this.categoryCounters.set(category, nextNum);
      token = `<${tokenPrefixForCategory(category)}_${nextNum}>`;
      this.rawToToken.set(cleaned, token);
      this.tokenMeta.set(token, {
        category,
        rawSample: cleaned,
        occurrences: 0,
        entryIndices: new Set<number>(),
        firstSeenField: location,
      });
      this.discoveryOrder.push({
        raw: cleaned,
        category,
        firstSeenField: location,
        firstEntryIndex: entryIndex,
      });
    }

    if (this.disabledTokens.has(token)) {
      return raw;
    }

    const meta = this.tokenMeta.get(token)!;
    meta.occurrences++;
    meta.entryIndices.add(entryIndex);

    let spans = this.spansByEntry.get(entryIndex);
    if (!spans) {
      spans = [];
      this.spansByEntry.set(entryIndex, spans);
    }
    spans.push({ entryIndex, location, token, category: meta.category });

    return token;
  }

  getDiscoveryRecords(): ShardDiscoveryRecord[] {
    return this.discoveryOrder;
  }

  getSeededSecrets(): ShardSeedSecret[] {
    const seeded: ShardSeedSecret[] = [];
    for (const [raw, token] of this.rawToToken.entries()) {
      const meta = this.tokenMeta.get(token);
      if (!meta) continue;
      seeded.push({
        raw,
        token,
        category: meta.category,
        firstSeenField: meta.firstSeenField,
      });
    }
    return seeded;
  }

  getTokenStats(): Array<{ token: string; occurrences: number; entryIndices: number[] }> {
    const stats: Array<{ token: string; occurrences: number; entryIndices: number[] }> = [];
    for (const [token, meta] of this.tokenMeta.entries()) {
      if (this.disabledTokens.has(token) || meta.occurrences === 0) continue;
      stats.push({
        token,
        occurrences: meta.occurrences,
        entryIndices: Array.from(meta.entryIndices).sort((a, b) => a - b),
      });
    }
    return stats;
  }

  recordSweepHit(token: string, entryIndex: number, location: string): void {
    const meta = this.tokenMeta.get(token);
    if (!meta) return;
    meta.occurrences++;
    meta.entryIndices.add(entryIndex);
    let spans = this.spansByEntry.get(entryIndex);
    if (!spans) {
      spans = [];
      this.spansByEntry.set(entryIndex, spans);
    }
    spans.push({ entryIndex, location, token, category: meta.category });
  }

  buildSweepDictionary(): Record<string, string> {
    const dict: Record<string, string> = {};
    for (const [raw, token] of this.rawToToken.entries()) {
      if (this.disabledTokens.has(token)) continue;
      if (raw.length < 8) continue;
      dict[raw] = token;
      try {
        const encoded = encodeURIComponent(raw);
        if (encoded !== raw && encoded.length >= 8) {
          dict[encoded] = token;
        }
      } catch {
        // Ignore encoding error
      }
      if (raw.includes('%')) {
        try {
          const decoded = decodeURIComponent(raw);
          if (decoded !== raw && decoded.length >= 8) {
            dict[decoded] = token;
          }
        } catch {
          // Ignore malformed percent sequence
        }
      }
    }
    return dict;
  }

  getLedger(): SecretLedgerEntry[] {
    const ledger: SecretLedgerEntry[] = [];
    for (const [token, meta] of this.tokenMeta.entries()) {
      if (this.disabledTokens.has(token)) continue;
      ledger.push({
        token,
        category: meta.category,
        maskedPreview: maskSecretPreview(meta.rawSample),
        occurrences: meta.occurrences,
        entryIndices: Array.from(meta.entryIndices).sort((a, b) => a - b),
        firstSeenField: meta.firstSeenField,
        rawLength: meta.rawSample.length,
      });
    }
    return ledger;
  }

  getSpansByEntry(): Map<number, RedactionSpan[]> {
    return this.spansByEntry;
  }

  getTotalRedactions(): number {
    let total = 0;
    for (const [token, meta] of this.tokenMeta.entries()) {
      if (!this.disabledTokens.has(token)) {
        total += meta.occurrences;
      }
    }
    return total;
  }
}

/**
 * Copy-on-write wrapper around a single HarEntry so rawHar is never mutated
 * while untouched entries and sub-arrays share references with zero cloning.
 */
class CowEntry {
  entry: HarEntry;
  private clonedEntry = false;
  private clonedRequest = false;
  private clonedResponse = false;
  private clonedPostData = false;
  private clonedContent = false;
  private clonedReqHeaders = false;
  private clonedReqCookies = false;
  private clonedQueryString = false;
  private clonedPostParams = false;
  private clonedResHeaders = false;
  private clonedResCookies = false;
  private clonedWs = false;

  constructor(rawEntry: HarEntry) {
    this.entry = rawEntry;
  }

  private ensureEntry(): HarEntry {
    if (!this.clonedEntry) {
      this.entry = { ...this.entry };
      this.clonedEntry = true;
    }
    return this.entry;
  }

  private ensureRequest() {
    const e = this.ensureEntry();
    if (!this.clonedRequest) {
      e.request = { ...e.request };
      this.clonedRequest = true;
    }
    return e.request;
  }

  private ensureResponse() {
    const e = this.ensureEntry();
    if (!this.clonedResponse) {
      e.response = { ...e.response };
      this.clonedResponse = true;
    }
    return e.response;
  }

  setRequestUrl(next: string): void {
    if (next === this.entry.request.url) return;
    this.ensureRequest().url = next;
  }

  setQueryParamValue(idx: number, next: string): void {
    const list = this.entry.request.queryString;
    if (next === list[idx].value) return;
    const req = this.ensureRequest();
    if (!this.clonedQueryString) {
      req.queryString = req.queryString.slice();
      this.clonedQueryString = true;
    }
    req.queryString[idx] = { ...req.queryString[idx], value: next };
  }

  setRequestCookieValue(idx: number, next: string): void {
    const list = this.entry.request.cookies;
    if (next === list[idx].value) return;
    const req = this.ensureRequest();
    if (!this.clonedReqCookies) {
      req.cookies = req.cookies.slice();
      this.clonedReqCookies = true;
    }
    req.cookies[idx] = { ...req.cookies[idx], value: next } as HarCookie;
  }

  setRequestHeaderValue(idx: number, next: string): void {
    const list = this.entry.request.headers;
    if (next === list[idx].value) return;
    const req = this.ensureRequest();
    if (!this.clonedReqHeaders) {
      req.headers = req.headers.slice();
      this.clonedReqHeaders = true;
    }
    req.headers[idx] = { ...req.headers[idx], value: next } as HarNameValue;
  }

  setPostDataText(next: string): void {
    if (!this.entry.request.postData || next === this.entry.request.postData.text) return;
    const req = this.ensureRequest();
    if (!this.clonedPostData) {
      req.postData = { ...req.postData! };
      this.clonedPostData = true;
    }
    req.postData!.text = next;
  }

  setPostParamValue(idx: number, next: string): void {
    const params = this.entry.request.postData?.params;
    if (!params || next === params[idx].value) return;
    const req = this.ensureRequest();
    if (!this.clonedPostData) {
      req.postData = { ...req.postData! };
      this.clonedPostData = true;
    }
    if (!this.clonedPostParams) {
      req.postData!.params = req.postData!.params!.slice();
      this.clonedPostParams = true;
    }
    req.postData!.params![idx] = { ...req.postData!.params![idx], value: next } as HarPostParam;
  }

  setResponseCookieValue(idx: number, next: string): void {
    const list = this.entry.response.cookies;
    if (next === list[idx].value) return;
    const res = this.ensureResponse();
    if (!this.clonedResCookies) {
      res.cookies = res.cookies.slice();
      this.clonedResCookies = true;
    }
    res.cookies[idx] = { ...res.cookies[idx], value: next } as HarCookie;
  }

  setResponseHeaderValue(idx: number, next: string): void {
    const list = this.entry.response.headers;
    if (next === list[idx].value) return;
    const res = this.ensureResponse();
    if (!this.clonedResHeaders) {
      res.headers = res.headers.slice();
      this.clonedResHeaders = true;
    }
    res.headers[idx] = { ...res.headers[idx], value: next } as HarNameValue;
  }

  setRedirectUrl(next: string): void {
    if (next === this.entry.response.redirectURL) return;
    this.ensureResponse().redirectURL = next;
  }

  setResponseContentText(next: string): void {
    if (!this.entry.response.content || next === this.entry.response.content.text) return;
    const res = this.ensureResponse();
    if (!this.clonedContent) {
      res.content = { ...res.content };
      this.clonedContent = true;
    }
    res.content.text = next;
  }

  setWebSocketMessageData(idx: number, next: string): void {
    const ws = this.entry._webSocketMessages;
    if (!ws || next === ws[idx].data) return;
    const e = this.ensureEntry();
    if (!this.clonedWs) {
      e._webSocketMessages = e._webSocketMessages!.slice();
      this.clonedWs = true;
    }
    e._webSocketMessages![idx] = { ...e._webSocketMessages![idx], data: next } as HarWebSocketMessage;
  }

  setInitiator(next: Record<string, unknown>): void {
    if (next === this.entry._initiator) return;
    this.ensureEntry()._initiator = next;
  }
}

type StringTransform = (val: string, path: string, keyHint?: string) => string;

interface NdjsonLineItem {
  raw: string;
  isJson: boolean;
  parsed?: unknown;
}

interface SseLineItem {
  raw: string;
  isData: boolean;
  isJson: boolean;
  payload?: string;
  parsed?: unknown;
}

interface CachedBodyWorkItem {
  entryIndex: number;
  target: 'request' | 'response';
  location: 'request.postData.text' | 'response.content.text';
  kind: 'json' | 'ndjson' | 'sse' | 'form' | 'text';
  isBase64: boolean;
  rawText: string;
  parsed?: unknown;
  ndjsonLines?: NdjsonLineItem[];
  sseLines?: SseLineItem[];
  formParams?: URLSearchParams;
  changed: boolean;
}

function walkJsonAstCow(
  node: unknown,
  transformString: StringTransform,
  path: string,
  keyHint?: string,
): { value: unknown; changed: boolean } {
  if (typeof node === 'string') {
    const next = transformString(node, path, keyHint);
    return next === node ? { value: node, changed: false } : { value: next, changed: true };
  }
  if (Array.isArray(node)) {
    let changed = false;
    let out: unknown[] | null = null;
    for (let i = 0; i < node.length; i++) {
      const item = node[i];
      const res = walkJsonAstCow(item, transformString, `${path}[${i}]`, keyHint);
      if (res.changed) {
        if (!out) {
          out = node.slice();
        }
        out[i] = res.value;
        changed = true;
      }
    }
    return changed ? { value: out!, changed: true } : { value: node, changed: false };
  }
  if (node !== null && typeof node === 'object') {
    const obj = node as Record<string, unknown>;
    let changed = false;
    let out: Record<string, unknown> | null = null;
    for (const [k, v] of Object.entries(obj)) {
      const res = walkJsonAstCow(v, transformString, `${path}.${k}`, k);
      if (res.changed) {
        if (!out) {
          out = { ...obj };
        }
        out[k] = res.value;
        changed = true;
      }
    }
    return changed ? { value: out!, changed: true } : { value: node, changed: false };
  }
  return { value: node, changed: false };
}

function parseBodyOnce(
  entryIndex: number,
  target: 'request' | 'response',
  rawText: string,
  mimeType: string | undefined,
  isBase64: boolean,
  parityRecords: BodyParityRecord[],
): CachedBodyWorkItem {
  const location = target === 'request' ? 'request.postData.text' : 'response.content.text';
  const mode = classifyStructuredBody(mimeType, rawText);

  if (mode === 'json') {
    try {
      const parsed: unknown = JSON.parse(rawText);
      parityRecords.push({
        entryIndex,
        location,
        mode: 'json',
        isBase64,
        validBefore: true,
      });
      return {
        entryIndex,
        target,
        location,
        kind: 'json',
        isBase64,
        rawText,
        parsed,
        changed: false,
      };
    } catch {
      parityRecords.push({
        entryIndex,
        location,
        mode: 'json',
        isBase64,
        validBefore: false,
      });
      return {
        entryIndex,
        target,
        location,
        kind: 'text',
        isBase64,
        rawText,
        changed: false,
      };
    }
  }

  if (mode === 'ndjson') {
    const rawLines = rawText.split(/\r?\n/);
    let allValid = true;
    const ndjsonLines: NdjsonLineItem[] = rawLines.map((line) => {
      if (!line.trim()) {
        return { raw: line, isJson: false };
      }
      try {
        return { raw: line, isJson: true, parsed: JSON.parse(line) };
      } catch {
        allValid = false;
        return { raw: line, isJson: false };
      }
    });
    parityRecords.push({
      entryIndex,
      location,
      mode: 'ndjson',
      isBase64,
      validBefore: allValid,
    });
    return {
      entryIndex,
      target,
      location,
      kind: 'ndjson',
      isBase64,
      rawText,
      ndjsonLines,
      changed: false,
    };
  }

  if (mode === 'sse') {
    const rawLines = rawText.split(/\r?\n/);
    let allValid = true;
    const sseLines: SseLineItem[] = rawLines.map((line) => {
      if (!line.startsWith('data:')) {
        return { raw: line, isData: false, isJson: false };
      }
      const payload = line.slice(5).trim();
      if (!payload || payload === '[DONE]') {
        return { raw: line, isData: false, isJson: false };
      }
      const looksJson =
        payload.startsWith('{') || payload.startsWith('[') || payload.startsWith('"');
      try {
        return {
          raw: line,
          isData: true,
          isJson: true,
          payload,
          parsed: JSON.parse(payload),
        };
      } catch {
        if (looksJson) allValid = false;
        return { raw: line, isData: true, isJson: false, payload };
      }
    });
    parityRecords.push({
      entryIndex,
      location,
      mode: 'sse',
      isBase64,
      validBefore: allValid,
    });
    return {
      entryIndex,
      target,
      location,
      kind: 'sse',
      isBase64,
      rawText,
      sseLines,
      changed: false,
    };
  }

  const essence = getMimeEssence(mimeType);
  if (essence === 'application/x-www-form-urlencoded') {
    return {
      entryIndex,
      target,
      location,
      kind: 'form',
      isBase64,
      rawText,
      formParams: new URLSearchParams(rawText),
      changed: false,
    };
  }

  return {
    entryIndex,
    target,
    location,
    kind: 'text',
    isBase64,
    rawText,
    changed: false,
  };
}

function transformCachedBody(
  item: CachedBodyWorkItem,
  transformString: StringTransform,
  basePath: string,
): void {
  if (item.kind === 'json') {
    const res = walkJsonAstCow(item.parsed, transformString, basePath);
    if (res.changed) {
      item.parsed = res.value;
      item.changed = true;
    }
    return;
  }

  if (item.kind === 'ndjson' && item.ndjsonLines) {
    for (let i = 0; i < item.ndjsonLines.length; i++) {
      const line = item.ndjsonLines[i];
      if (!line.raw.trim()) continue;
      const linePath = `${basePath}[line:${i}]`;
      if (line.isJson) {
        const res = walkJsonAstCow(line.parsed, transformString, linePath);
        if (res.changed) {
          line.parsed = res.value;
          item.changed = true;
        }
      } else {
        const next = transformString(line.raw, linePath);
        if (next !== line.raw) {
          line.raw = next;
          item.changed = true;
        }
      }
    }
    return;
  }

  if (item.kind === 'sse' && item.sseLines) {
    for (let i = 0; i < item.sseLines.length; i++) {
      const line = item.sseLines[i];
      if (!line.isData) continue;
      const ssePath = `${basePath}[sse:${i}]`;
      if (line.isJson) {
        const res = walkJsonAstCow(line.parsed, transformString, ssePath);
        if (res.changed) {
          line.parsed = res.value;
          item.changed = true;
        }
      } else if (line.payload !== undefined) {
        const next = transformString(line.payload, ssePath);
        if (next !== line.payload) {
          line.payload = next;
          item.changed = true;
        }
      }
    }
    return;
  }

  if (item.kind === 'form' && item.formParams) {
    for (const [k, v] of Array.from(item.formParams.entries())) {
      const next = transformString(v, `${basePath}.${k}`, k);
      if (next !== v) {
        item.formParams.set(k, next);
        item.changed = true;
      }
    }
    return;
  }

  const next = transformString(item.rawText, basePath);
  if (next !== item.rawText) {
    item.rawText = next;
    item.changed = true;
  }
}

function serializeCachedBody(item: CachedBodyWorkItem): string {
  if (item.kind === 'json') {
    return JSON.stringify(item.parsed);
  }
  if (item.kind === 'ndjson' && item.ndjsonLines) {
    return item.ndjsonLines
      .map((l) => (l.isJson ? JSON.stringify(l.parsed) : l.raw))
      .join('\n');
  }
  if (item.kind === 'sse' && item.sseLines) {
    return item.sseLines
      .map((l) => {
        if (!l.isData) return l.raw;
        return l.isJson ? `data: ${JSON.stringify(l.parsed)}` : `data: ${l.payload ?? ''}`;
      })
      .join('\n');
  }
  if (item.kind === 'form' && item.formParams) {
    return item.formParams.toString();
  }
  return item.rawText;
}

function transformWebSocketFrame(
  text: string,
  transformString: StringTransform,
  basePath: string,
): string {
  const trimmed = text.trim();
  if (
    (trimmed.startsWith('{') && trimmed.endsWith('}')) ||
    (trimmed.startsWith('[') && trimmed.endsWith(']'))
  ) {
    try {
      const parsed: unknown = JSON.parse(text);
      const res = walkJsonAstCow(parsed, transformString, basePath);
      return res.changed ? JSON.stringify(res.value) : text;
    } catch {
      // Fallback to string leaf transform
    }
  }
  return transformString(text, basePath);
}

function replaceWithAhoCorasick(
  text: string,
  ac: AhoCorasick,
  dict: Record<string, string>,
  onMatch?: (token: string) => void,
): string {
  if (!text) return text;
  const matches = ac.matchInText(text);
  if (matches.length === 0) return text;

  // Resolve overlaps via leftmost-longest selection
  const intervals = matches
    .map((m) => ({
      start: m.begin,
      end: m.end,
      keyword: m.keyword,
      length: m.end - m.begin,
    }))
    .sort((a, b) => a.start - b.start || b.length - a.length);

  const chosen: typeof intervals = [];
  let cursor = 0;
  for (const iv of intervals) {
    if (iv.start < cursor) continue;
    chosen.push(iv);
    cursor = iv.end;
  }

  let result = '';
  let last = 0;
  for (const iv of chosen) {
    result += text.slice(last, iv.start);
    const replacement = dict[iv.keyword];
    result += replacement;
    if (onMatch) onMatch(replacement);
    last = iv.end;
  }
  result += text.slice(last);
  return result;
}

function sanitizeStringLeafPass1(
  text: string,
  vault: SecretVault,
  options: SanitizeOptions,
  entryIndex: number,
  location: string,
  keyHint?: string,
): string {
  if (!text || isAllowlistedValue(text, options.allowlistValues)) return text;

  // 1. Deterministic patterns (JWT, Bearer, API keys, URL userinfo)
  const detected = detectDeterministicSecrets(text, options);
  if (detected.length > 0) {
    const sorted = [...detected].sort(
      (a, b) => a.start - b.start || b.end - b.start - (a.end - a.start),
    );
    let out = '';
    let cursor = 0;
    for (const d of sorted) {
      if (d.start < cursor) continue;
      out += text.slice(cursor, d.start);
      out += vault.register(d.raw, d.category, entryIndex, location);
      cursor = d.end;
    }
    out += text.slice(cursor);
    text = out;
  }

  // 2. Embedded URLs inside string values (fixes cloudflare#44: query params inside JSON strings)
  if (
    options.enabledCategories.QUERY_SECRET &&
    (text.startsWith('http://') || text.startsWith('https://')) &&
    text.includes('?')
  ) {
    text = sanitizeUrlString(text, vault, options, entryIndex, location);
  }

  const keyIsSensitive = Boolean(keyHint && isSensitiveKeyName(keyHint));

  // 3. Key-hinted sensitive JSON/query/form fields
  if (keyIsSensitive && !isAllowlistedValue(text, options.allowlistValues) && !text.startsWith('<')) {
    const cat: SecretCategory =
      location.includes('queryString') || location.includes('.url')
        ? 'QUERY_SECRET'
        : 'JSON_SECRET';
    if (options.enabledCategories[cat]) {
      return vault.register(text, cat, entryIndex, location);
    }
  }

  // 4. High-entropy secret detection:
  //    a) Sensitive-key fallback when JSON_SECRET/QUERY_SECRET is toggled off
  //    b) Standalone unlabeled high-entropy token candidates (strict multi-class filter)
  if (options.enabledCategories.ENTROPY && !text.startsWith('<')) {
    if (
      keyIsSensitive &&
      text.length >= 16 &&
      !text.includes(' ') &&
      !isAllowlistedValue(text, options.allowlistValues) &&
      shannonEntropy(text) >= options.entropyThreshold
    ) {
      return vault.register(text, 'ENTROPY', entryIndex, location);
    }
    if (!keyIsSensitive && isUnlabeledHighEntropyCandidate(text, options.entropyThreshold)) {
      return vault.register(text, 'ENTROPY', entryIndex, location);
    }
  }

  return text;
}

function sanitizeUrlString(
  rawUrl: string,
  vault: SecretVault,
  options: SanitizeOptions,
  entryIndex: number,
  location: string,
): string {
  try {
    const url = new URL(rawUrl);
    let changed = false;

    if (
      options.enabledCategories.URL_USERINFO &&
      (url.username || url.password)
    ) {
      const pair = `${url.username}:${url.password}`;
      const token = vault.register(pair, 'URL_USERINFO', entryIndex, `${location}.userinfo`);
      url.username = token;
      url.password = '';
      changed = true;
    }

    if (options.enabledCategories.QUERY_SECRET || options.enabledCategories.ENTROPY) {
      for (const [key, val] of Array.from(url.searchParams.entries())) {
        if (!val || isAllowlistedValue(val)) continue;
        if (options.enabledCategories.QUERY_SECRET && isSensitiveKeyName(key)) {
          const tok = vault.register(val, 'QUERY_SECRET', entryIndex, `${location}?${key}`);
          url.searchParams.set(key, tok);
          changed = true;
        } else {
          const next = sanitizeStringLeafPass1(
            val,
            vault,
            options,
            entryIndex,
            `${location}?${key}`,
          );
          if (next !== val) {
            url.searchParams.set(key, next);
            changed = true;
          }
        }
      }
    }

    return changed ? url.toString() : rawUrl;
  } catch {
    return rawUrl;
  }
}

function sanitizePageTitlePass1(
  title: string,
  vault: SecretVault,
  options: SanitizeOptions,
  location: string,
): string {
  const afterUrl = sanitizeUrlString(title, vault, options, 0, location);
  return sanitizeStringLeafPass1(afterUrl, vault, options, 0, location);
}

function sanitizeEntryPass1(
  cow: CowEntry,
  entryIndex: number,
  vault: SecretVault,
  options: SanitizeOptions,
  customHeaderSet: Set<string>,
  parityRecords: BodyParityRecord[],
  bodyCache: Map<string, CachedBodyWorkItem>,
): void {
  const entry = cow.entry;
  const strPass: StringTransform = (val, loc, keyHint) =>
    sanitizeStringLeafPass1(val, vault, options, entryIndex, loc, keyHint);

  // Request URL & Query String
  cow.setRequestUrl(
    sanitizeUrlString(entry.request.url, vault, options, entryIndex, 'request.url'),
  );
  for (let i = 0; i < entry.request.queryString.length; i++) {
    const q = entry.request.queryString[i];
    cow.setQueryParamValue(i, strPass(q.value, `request.queryString.${q.name}`, q.name));
  }

  // Request Cookies array
  if (options.enabledCategories.COOKIE) {
    for (let i = 0; i < entry.request.cookies.length; i++) {
      const c = entry.request.cookies[i];
      if (c.value && !isAllowlistedValue(c.value)) {
        const inner = stripOuterDquotes(c.value);
        const wasQuoted =
          c.value.startsWith('"') && c.value.endsWith('"') && c.value.length >= 2;
        const tok = vault.register(inner, 'COOKIE', entryIndex, `request.cookies.${c.name}`);
        cow.setRequestCookieValue(i, wasQuoted ? `"${tok}"` : tok);
      }
    }
  }

  // Request Headers
  for (let i = 0; i < entry.request.headers.length; i++) {
    const h = entry.request.headers[i];
    const lower = h.name.toLowerCase();
    if (lower === 'cookie' && options.enabledCategories.COOKIE) {
      const pairs = parseCookieHeader(h.value);
      const nextPairs = pairs.map((p) => ({
        ...p,
        value:
          p.value && !isAllowlistedValue(p.value)
            ? vault.register(p.value, 'COOKIE', entryIndex, `request.headers.Cookie.${p.name}`)
            : p.value,
      }));
      cow.setRequestHeaderValue(i, serializeCookieHeader(nextPairs));
      continue;
    }

    if (isSensitiveHeaderName(h.name, customHeaderSet)) {
      const det = detectDeterministicSecrets(h.value, options);
      if (det.length > 0) {
        cow.setRequestHeaderValue(i, strPass(h.value, `request.headers.${h.name}`));
      } else if (h.value && !isAllowlistedValue(h.value)) {
        const cat: SecretCategory = customHeaderSet.has(lower)
          ? 'CUSTOM'
          : lower.includes('auth')
            ? 'BEARER'
            : 'API_KEY';
        if (options.enabledCategories[cat]) {
          cow.setRequestHeaderValue(
            i,
            vault.register(h.value, cat, entryIndex, `request.headers.${h.name}`),
          );
        }
      }
      continue;
    }

    cow.setRequestHeaderValue(i, strPass(h.value, `request.headers.${h.name}`));
  }

  // Request PostData (parsed once and cached across Passes 1 & 2)
  if (entry.request.postData) {
    if (entry.request.postData.text) {
      const reqItem = parseBodyOnce(
        entryIndex,
        'request',
        entry.request.postData.text,
        entry.request.postData.mimeType,
        false,
        parityRecords,
      );
      transformCachedBody(reqItem, strPass, 'request.postData.text');
      bodyCache.set(`${entryIndex}:req`, reqItem);
    }
    const params = entry.request.postData.params;
    if (params) {
      for (let i = 0; i < params.length; i++) {
        const p = params[i];
        if (p.value) {
          cow.setPostParamValue(i, strPass(p.value, `request.postData.params.${p.name}`, p.name));
        }
      }
    }
  }

  // Response Cookies array
  if (options.enabledCategories.COOKIE) {
    for (let i = 0; i < entry.response.cookies.length; i++) {
      const c = entry.response.cookies[i];
      if (c.value && !isAllowlistedValue(c.value)) {
        const inner = stripOuterDquotes(c.value);
        const wasQuoted =
          c.value.startsWith('"') && c.value.endsWith('"') && c.value.length >= 2;
        const tok = vault.register(inner, 'COOKIE', entryIndex, `response.cookies.${c.name}`);
        cow.setResponseCookieValue(i, wasQuoted ? `"${tok}"` : tok);
      }
    }
  }

  // Response Headers
  for (let i = 0; i < entry.response.headers.length; i++) {
    const h = entry.response.headers[i];
    const lower = h.name.toLowerCase();
    if (lower === 'set-cookie' && options.enabledCategories.COOKIE) {
      const parsed = parseSetCookieHeader(h.value);
      if (parsed && parsed.value && !isAllowlistedValue(parsed.value)) {
        parsed.value = vault.register(
          parsed.value,
          'COOKIE',
          entryIndex,
          `response.headers.Set-Cookie.${parsed.name}`,
        );
        cow.setResponseHeaderValue(i, serializeSetCookieHeader(parsed));
      }
      continue;
    }

    if (lower === 'location') {
      cow.setResponseHeaderValue(
        i,
        sanitizeUrlString(h.value, vault, options, entryIndex, 'response.headers.Location'),
      );
      continue;
    }

    if (isSensitiveHeaderName(h.name, customHeaderSet)) {
      const det = detectDeterministicSecrets(h.value, options);
      if (det.length > 0) {
        cow.setResponseHeaderValue(i, strPass(h.value, `response.headers.${h.name}`));
      } else if (h.value && !isAllowlistedValue(h.value)) {
        const cat: SecretCategory = customHeaderSet.has(lower) ? 'CUSTOM' : 'API_KEY';
        if (options.enabledCategories[cat]) {
          cow.setResponseHeaderValue(
            i,
            vault.register(h.value, cat, entryIndex, `response.headers.${h.name}`),
          );
        }
      }
      continue;
    }

    cow.setResponseHeaderValue(i, strPass(h.value, `response.headers.${h.name}`));
  }

  // Response RedirectURL
  if (entry.response.redirectURL) {
    cow.setRedirectUrl(
      sanitizeUrlString(
        entry.response.redirectURL,
        vault,
        options,
        entryIndex,
        'response.redirectURL',
      ),
    );
  }

  // Response Content (decoded & parsed once, cached across Passes 1 & 2)
  const content = entry.response.content;
  if (content?.text && !isSkippableBody(content.mimeType, content.text.length)) {
    const isB64 = content.encoding?.toLowerCase() === 'base64';
    const decoded = isB64 ? decodeBase64ToUtf8(content.text) : content.text;
    if (decoded !== null) {
      const resItem = parseBodyOnce(
        entryIndex,
        'response',
        decoded,
        content.mimeType,
        isB64,
        parityRecords,
      );
      transformCachedBody(
        resItem,
        strPass,
        isB64 ? 'response.content.text(base64)' : 'response.content.text',
      );
      bodyCache.set(`${entryIndex}:res`, resItem);
    }
  }

  // Chromium _webSocketMessages & _initiator
  if (entry._webSocketMessages) {
    for (let i = 0; i < entry._webSocketMessages.length; i++) {
      const ws = entry._webSocketMessages[i];
      cow.setWebSocketMessageData(
        i,
        transformWebSocketFrame(ws.data, strPass, `_webSocketMessages[${i}].data`),
      );
    }
  }
  if (entry._initiator) {
    const res = walkJsonAstCow(entry._initiator, strPass, '_initiator');
    if (res.changed) {
      cow.setInitiator(res.value as Record<string, unknown>);
    }
  }
}

function sanitizeEntryPass2Sweep(
  cow: CowEntry,
  entryIndex: number,
  ac: AhoCorasick,
  dict: Record<string, string>,
  vault: SecretVault,
  bodyCache: Map<string, CachedBodyWorkItem>,
): void {
  const entry = cow.entry;
  const sweepLeaf: StringTransform = (val, loc) =>
    replaceWithAhoCorasick(val, ac, dict, (tok) =>
      vault.recordSweepHit(tok, entryIndex, loc),
    );

  cow.setRequestUrl(sweepLeaf(entry.request.url, 'request.url'));
  for (let i = 0; i < entry.request.queryString.length; i++) {
    const q = entry.request.queryString[i];
    cow.setQueryParamValue(i, sweepLeaf(q.value, `request.queryString.${q.name}`));
  }
  for (let i = 0; i < entry.request.cookies.length; i++) {
    const c = entry.request.cookies[i];
    cow.setRequestCookieValue(i, sweepLeaf(c.value, `request.cookies.${c.name}`));
  }
  for (let i = 0; i < entry.request.headers.length; i++) {
    const h = entry.request.headers[i];
    cow.setRequestHeaderValue(i, sweepLeaf(h.value, `request.headers.${h.name}`));
  }

  // Sweep already-parsed request body AST in cache (zero re-parse)
  const reqBodyItem = bodyCache.get(`${entryIndex}:req`);
  if (reqBodyItem) {
    transformCachedBody(reqBodyItem, sweepLeaf, 'request.postData.text');
  }
  const params = entry.request.postData?.params;
  if (params) {
    for (let i = 0; i < params.length; i++) {
      const p = params[i];
      if (p.value) {
        cow.setPostParamValue(i, sweepLeaf(p.value, `request.postData.params.${p.name}`));
      }
    }
  }

  cow.setRedirectUrl(sweepLeaf(entry.response.redirectURL, 'response.redirectURL'));
  for (let i = 0; i < entry.response.cookies.length; i++) {
    const c = entry.response.cookies[i];
    cow.setResponseCookieValue(i, sweepLeaf(c.value, `response.cookies.${c.name}`));
  }
  for (let i = 0; i < entry.response.headers.length; i++) {
    const h = entry.response.headers[i];
    cow.setResponseHeaderValue(i, sweepLeaf(h.value, `response.headers.${h.name}`));
  }

  // Sweep already-parsed response body AST in cache (zero re-parse & zero base64 re-decode)
  const resBodyItem = bodyCache.get(`${entryIndex}:res`);
  if (resBodyItem) {
    transformCachedBody(
      resBodyItem,
      sweepLeaf,
      resBodyItem.isBase64 ? 'response.content.text(base64)' : 'response.content.text',
    );
  }

  if (entry._webSocketMessages) {
    for (let i = 0; i < entry._webSocketMessages.length; i++) {
      const ws = entry._webSocketMessages[i];
      cow.setWebSocketMessageData(
        i,
        transformWebSocketFrame(ws.data, sweepLeaf, `_webSocketMessages[${i}].data`),
      );
    }
  }

  // Also sweep Chromium _initiator in Pass 2 so cross-entry secrets echoed in stack frames are scrubbed
  if (entry._initiator) {
    const res = walkJsonAstCow(entry._initiator, sweepLeaf, '_initiator');
    if (res.changed) {
      cow.setInitiator(res.value as Record<string, unknown>);
    }
  }
}

function detectChromePreSanitized(rawHar: HarDocument): boolean {
  const entries = rawHar.log.entries ?? [];
  if (entries.length < 3) return false;
  for (const e of entries) {
    if (e.request.cookies.length > 0 || e.response.cookies.length > 0) {
      return false;
    }
    for (const h of e.request.headers) {
      const lower = h.name.toLowerCase();
      if (
        (lower === 'cookie' || lower === 'authorization') &&
        h.value.trim().length > 0
      ) {
        return false;
      }
    }
    for (const h of e.response.headers) {
      if (h.name.toLowerCase() === 'set-cookie' && h.value.trim().length > 0) {
        return false;
      }
    }
  }
  return true;
}

function resolveSanitizeOptions(partialOptions?: Partial<SanitizeOptions>): SanitizeOptions {
  return {
    ...DEFAULT_SANITIZE_OPTIONS,
    ...partialOptions,
    enabledCategories: {
      ...DEFAULT_SANITIZE_OPTIONS.enabledCategories,
      ...(partialOptions?.enabledCategories ?? {}),
    },
    customHeaderNames:
      partialOptions?.customHeaderNames ?? DEFAULT_SANITIZE_OPTIONS.customHeaderNames,
    disabledTokens:
      partialOptions?.disabledTokens ?? DEFAULT_SANITIZE_OPTIONS.disabledTokens,
    customRegexPatterns:
      partialOptions?.customRegexPatterns ?? DEFAULT_SANITIZE_OPTIONS.customRegexPatterns,
    allowlistValues:
      partialOptions?.allowlistValues ?? DEFAULT_SANITIZE_OPTIONS.allowlistValues,
  };
}

export function sanitizeHarDocument(
  rawHar: HarDocument,
  partialOptions?: Partial<SanitizeOptions>,
  onProgress?: (progress: WorkerProgress) => void,
  shouldCancel?: () => boolean,
): SanitizeEngineResult {
  const startedAt = performance.now();
  const options = resolveSanitizeOptions(partialOptions);

  onProgress?.({ stage: 'Preparing AST pass', percent: 5 });

  const chromePreSanitizedWarning = detectChromePreSanitized(rawHar);
  const customHeaderSet = buildNormalizedHeaderSet(options.customHeaderNames);
  const vault = new SecretVault(options.disabledTokens);

  const rawEntries = rawHar.log.entries ?? [];
  const cowEntries = rawEntries.map((entry) => new CowEntry(entry));
  const parityRecords: BodyParityRecord[] = [];
  const bodyCache = new Map<string, CachedBodyWorkItem>();

  // Pass 1: Full-capture AST harvest & structural redaction (single-parse)
  const progressStride = Math.max(1, Math.floor(cowEntries.length / 8));
  for (let idx = 0; idx < cowEntries.length; idx++) {
    if (shouldCancel?.()) {
      throw new SanitizeCancelledError();
    }
    sanitizeEntryPass1(
      cowEntries[idx],
      idx,
      vault,
      options,
      customHeaderSet,
      parityRecords,
      bodyCache,
    );
    if (onProgress && idx > 0 && idx % progressStride === 0) {
      onProgress({
        stage: `Pass 1 · AST harvest (${idx}/${cowEntries.length})`,
        percent: 10 + Math.round((idx / cowEntries.length) * 40),
      });
    }
  }

  // Copy-on-write log.pages[] sanitization
  let sanitizedPages = rawHar.log.pages;
  if (rawHar.log.pages) {
    let pagesCloned = false;
    for (let i = 0; i < rawHar.log.pages.length; i++) {
      const p = rawHar.log.pages[i];
      if (p.title) {
        const nextTitle = sanitizePageTitlePass1(p.title, vault, options, `log.pages[${i}].title`);
        if (nextTitle !== p.title) {
          if (!pagesCloned) {
            sanitizedPages = rawHar.log.pages.slice();
            pagesCloned = true;
          }
          sanitizedPages![i] = { ...p, title: nextTitle };
        }
      }
    }
  }

  if (shouldCancel?.()) {
    throw new SanitizeCancelledError();
  }

  // Pass 2: Global cross-entry Aho-Corasick sweep across AST string leaves & cached parsed bodies
  onProgress?.({ stage: 'Pass 2 · Aho-Corasick sweep', percent: 55 });
  const sweepDict = vault.buildSweepDictionary();
  const sweepKeywords = Object.keys(sweepDict);
  let ac: AhoCorasick | null = null;

  if (sweepKeywords.length > 0) {
    ac = new AhoCorasick(sweepKeywords);
    for (let idx = 0; idx < cowEntries.length; idx++) {
      if (shouldCancel?.()) {
        throw new SanitizeCancelledError();
      }
      sanitizeEntryPass2Sweep(cowEntries[idx], idx, ac, sweepDict, vault, bodyCache);
      if (onProgress && idx > 0 && idx % progressStride === 0) {
        onProgress({
          stage: `Pass 2 · AC sweep (${idx}/${cowEntries.length})`,
          percent: 55 + Math.round((idx / cowEntries.length) * 25),
        });
      }
    }

    // Sweep log.pages[].title in Pass 2 as well
    if (sanitizedPages) {
      let pagesCloned = sanitizedPages !== rawHar.log.pages;
      for (let i = 0; i < sanitizedPages.length; i++) {
        const p = sanitizedPages[i];
        if (!p.title) continue;
        const nextTitle = replaceWithAhoCorasick(p.title, ac, sweepDict, (tok) =>
          vault.recordSweepHit(tok, 0, `log.pages[${i}].title`),
        );
        if (nextTitle !== p.title) {
          if (!pagesCloned) {
            sanitizedPages = sanitizedPages.slice();
            pagesCloned = true;
          }
          sanitizedPages[i] = { ...p, title: nextTitle };
        }
      }
    }
  }

  if (shouldCancel?.()) {
    throw new SanitizeCancelledError();
  }

  // Materialize only mutated structured bodies (zero serialization cost for untouched entries)
  const modifiedBodyKeys = new Set<string>();
  const decodedResponseMap = new Map<number, string>();

  for (const item of bodyCache.values()) {
    if (item.changed) {
      const serialized = serializeCachedBody(item);
      modifiedBodyKeys.add(`${item.entryIndex}:${item.location}`);
      if (item.target === 'request') {
        cowEntries[item.entryIndex].setPostDataText(serialized);
      } else {
        if (item.isBase64) {
          decodedResponseMap.set(item.entryIndex, serialized);
          cowEntries[item.entryIndex].setResponseContentText(encodeUtf8ToBase64(serialized));
        } else {
          cowEntries[item.entryIndex].setResponseContentText(serialized);
        }
      }
    } else if (item.target === 'response' && item.isBase64) {
      // Cache already-decoded text for Pass 3 Leak Gate
      decodedResponseMap.set(item.entryIndex, item.rawText);
    }
  }

  const sanitized: HarDocument = {
    ...rawHar,
    log: {
      ...rawHar.log,
      ...(sanitizedPages !== undefined ? { pages: sanitizedPages } : {}),
      entries: cowEntries.map((c) => c.entry),
    },
  };

  // Pass 3: Parse-Parity & Residual Leak Gate (reuses Pass 2 AC automaton & caches)
  onProgress?.({ stage: 'Pass 3 · Parity & leak gate', percent: 85 });
  const { parseParity, leakGate } = verifyParseParityAndLeaks(
    parityRecords,
    sanitized,
    sweepDict,
    {
      prebuiltAc: ac,
      modifiedBodyKeys,
      decodedResponseMap,
    },
  );

  onProgress?.({ stage: 'Verified', percent: 100 });

  const ledger = vault.getLedger();
  const audit: AuditReport = {
    parseParity,
    leakGate,
    totalSecretsRedacted: vault.getTotalRedactions(),
    uniqueSecrets: ledger.length,
    processingMs: Math.round((performance.now() - startedAt) * 100) / 100,
    chromePreSanitizedWarning,
  };

  return {
    sanitized,
    ledger,
    spansByEntry: vault.getSpansByEntry(),
    audit,
    secretRawToToken: sweepDict,
  };
}

/**
 * Parallel Shard Phase 1: Harvests ordered unique secret discoveries across a
 * slice of entries without mutating the input entries.
 */
export function discoverSecretsInShard(
  entriesSlice: HarEntry[],
  startIndex: number,
  partialOptions?: Partial<SanitizeOptions>,
  shouldCancel?: () => boolean,
): ShardDiscoveryRecord[] {
  const options = resolveSanitizeOptions(partialOptions);
  const customHeaderSet = buildNormalizedHeaderSet(options.customHeaderNames);
  const vault = new SecretVault(options.disabledTokens);
  const parityRecords: BodyParityRecord[] = [];
  const bodyCache = new Map<string, CachedBodyWorkItem>();

  for (let i = 0; i < entriesSlice.length; i++) {
    if (shouldCancel?.()) {
      throw new SanitizeCancelledError();
    }
    sanitizeEntryPass1(
      new CowEntry(entriesSlice[i]),
      startIndex + i,
      vault,
      options,
      customHeaderSet,
      parityRecords,
      bodyCache,
    );
  }

  return vault.getDiscoveryRecords();
}

/**
 * Merges ordered shard discoveries (plus optional log.pages titles) into a
 * single canonical SecretVault seed spec so parallel workers assign bit-for-bit
 * identical deterministic pseudonyms (<JWT_1>, <COOKIE_1>, ...) as single-threaded execution.
 */
export function mergeShardDiscoveries(
  shardDiscoveries: ShardDiscoveryRecord[][],
  pages: HarDocument['log']['pages'],
  partialOptions?: Partial<SanitizeOptions>,
): ShardSeedSpec {
  const options = resolveSanitizeOptions(partialOptions);
  const vault = new SecretVault(options.disabledTokens);

  for (const shard of shardDiscoveries) {
    for (const rec of shard) {
      vault.register(rec.raw, rec.category, rec.firstEntryIndex, rec.firstSeenField);
    }
  }

  if (pages) {
    for (let i = 0; i < pages.length; i++) {
      const p = pages[i];
      if (p.title) {
        sanitizePageTitlePass1(p.title, vault, options, `log.pages[${i}].title`);
      }
    }
  }

  return {
    seededSecrets: vault.getSeededSecrets(),
    sweepDict: vault.buildSweepDictionary(),
  };
}

/**
 * Parallel Shard Phase 2 + 3: Applies canonical token redaction (Pass 1),
 * sweeps cross-entry echoes using the complete global dictionary (Pass 2),
 * and verifies parse parity + residual leaks on this entry slice (Pass 3).
 */
export function applyAndVerifyShard(
  entriesSlice: HarEntry[],
  startIndex: number,
  seedSpec: ShardSeedSpec,
  partialOptions?: Partial<SanitizeOptions>,
  shouldCancel?: () => boolean,
): ShardApplyResult {
  const options = resolveSanitizeOptions(partialOptions);
  const customHeaderSet = buildNormalizedHeaderSet(options.customHeaderNames);
  const vault = new SecretVault(options.disabledTokens, seedSpec.seededSecrets);
  const cowEntries = entriesSlice.map((entry) => new CowEntry(entry));
  const parityRecords: BodyParityRecord[] = [];
  const bodyCache = new Map<string, CachedBodyWorkItem>();

  for (let i = 0; i < cowEntries.length; i++) {
    if (shouldCancel?.()) {
      throw new SanitizeCancelledError();
    }
    sanitizeEntryPass1(
      cowEntries[i],
      startIndex + i,
      vault,
      options,
      customHeaderSet,
      parityRecords,
      bodyCache,
    );
  }

  const sweepKeywords = Object.keys(seedSpec.sweepDict);
  let ac: AhoCorasick | null = null;
  if (sweepKeywords.length > 0) {
    ac = new AhoCorasick(sweepKeywords);
    for (let i = 0; i < cowEntries.length; i++) {
      if (shouldCancel?.()) {
        throw new SanitizeCancelledError();
      }
      sanitizeEntryPass2Sweep(
        cowEntries[i],
        startIndex + i,
        ac,
        seedSpec.sweepDict,
        vault,
        bodyCache,
      );
    }
  }

  const modifiedBodyKeys = new Set<string>();
  const decodedResponseMap = new Map<number, string>();

  for (const item of bodyCache.values()) {
    const localIdx = item.entryIndex - startIndex;
    if (item.changed) {
      const serialized = serializeCachedBody(item);
      modifiedBodyKeys.add(`${item.entryIndex}:${item.location}`);
      if (item.target === 'request') {
        cowEntries[localIdx].setPostDataText(serialized);
      } else {
        if (item.isBase64) {
          decodedResponseMap.set(item.entryIndex, serialized);
          cowEntries[localIdx].setResponseContentText(encodeUtf8ToBase64(serialized));
        } else {
          cowEntries[localIdx].setResponseContentText(serialized);
        }
      }
    } else if (item.target === 'response' && item.isBase64) {
      decodedResponseMap.set(item.entryIndex, item.rawText);
    }
  }

  const sanitizedEntries = cowEntries.map((c) => c.entry);
  const shardAudit = verifyShardParityAndLeaks(
    parityRecords,
    sanitizedEntries,
    startIndex,
    seedSpec.sweepDict,
    {
      prebuiltAc: ac,
      modifiedBodyKeys,
      decodedResponseMap,
    },
  );

  return {
    startIndex,
    sanitizedEntries,
    spansByEntryEntries: Array.from(vault.getSpansByEntry().entries()),
    tokenStats: vault.getTokenStats(),
    totalJsonBodies: shardAudit.totalJsonBodies,
    validBefore: shardAudit.validBefore,
    validAfter: shardAudit.validAfter,
    brokenEntries: shardAudit.brokenEntries,
    residualLeaks: shardAudit.residualLeaks,
  };
}

/**
 * Coordinator assembly step: combines parallel shard outputs, sanitizes/sweeps
 * log.pages[], checks DevTools compatibility, and produces the final SanitizeEngineResult.
 */
export function assembleShardedSanitizeResult(
  rawHar: HarDocument,
  seedSpec: ShardSeedSpec,
  shardResults: ShardApplyResult[],
  partialOptions?: Partial<SanitizeOptions>,
  elapsedMsOverride?: number,
): SanitizeEngineResult {
  const localStart = performance.now();
  const options = resolveSanitizeOptions(partialOptions);
  const chromePreSanitizedWarning = detectChromePreSanitized(rawHar);
  const sortedShards = [...shardResults].sort((a, b) => a.startIndex - b.startIndex);

  const mergedEntries: HarEntry[] = [];
  const spansByEntry = new Map<number, RedactionSpan[]>();
  let totalJsonBodies = 0;
  let validBefore = 0;
  let validAfter = 0;
  const brokenEntries: AuditReport['parseParity']['brokenEntries'] = [];
  const residualLeaks: AuditReport['leakGate']['residualLeaks'] = [];

  const tokenAgg = new Map<string, { occurrences: number; entryIndices: Set<number> }>();

  for (const shard of sortedShards) {
    for (const entry of shard.sanitizedEntries) {
      mergedEntries.push(entry);
    }
    for (const [entryIdx, spans] of shard.spansByEntryEntries) {
      const existing = spansByEntry.get(entryIdx);
      if (existing) {
        existing.push(...spans);
      } else {
        spansByEntry.set(entryIdx, spans.slice());
      }
    }
    for (const stat of shard.tokenStats) {
      let agg = tokenAgg.get(stat.token);
      if (!agg) {
        agg = { occurrences: 0, entryIndices: new Set<number>() };
        tokenAgg.set(stat.token, agg);
      }
      agg.occurrences += stat.occurrences;
      for (const idx of stat.entryIndices) {
        agg.entryIndices.add(idx);
      }
    }
    totalJsonBodies += shard.totalJsonBodies;
    validBefore += shard.validBefore;
    validAfter += shard.validAfter;
    brokenEntries.push(...shard.brokenEntries);
    residualLeaks.push(...shard.residualLeaks);
  }

  // Sanitize & Pass 2 sweep log.pages[] cleanly using canonical vault
  let sanitizedPages = rawHar.log.pages;
  const pageVault = new SecretVault(options.disabledTokens, seedSpec.seededSecrets);
  if (rawHar.log.pages && rawHar.log.pages.length > 0) {
    let pagesCloned = false;
    for (let i = 0; i < rawHar.log.pages.length; i++) {
      const p = rawHar.log.pages[i];
      if (!p.title) continue;
      const nextTitle = sanitizePageTitlePass1(p.title, pageVault, options, `log.pages[${i}].title`);
      if (nextTitle !== p.title) {
        if (!pagesCloned) {
          sanitizedPages = rawHar.log.pages.slice();
          pagesCloned = true;
        }
        sanitizedPages![i] = { ...p, title: nextTitle };
      }
    }

    const sweepKeywords = Object.keys(seedSpec.sweepDict);
    if (sweepKeywords.length > 0 && sanitizedPages) {
      const ac = new AhoCorasick(sweepKeywords);
      for (let i = 0; i < sanitizedPages.length; i++) {
        const p = sanitizedPages[i];
        if (!p.title) continue;
        const nextTitle = replaceWithAhoCorasick(p.title, ac, seedSpec.sweepDict, (tok) =>
          pageVault.recordSweepHit(tok, 0, `log.pages[${i}].title`),
        );
        if (nextTitle !== p.title) {
          if (!pagesCloned) {
            sanitizedPages = sanitizedPages.slice();
            pagesCloned = true;
          }
          sanitizedPages[i] = { ...p, title: nextTitle };
        }
      }
      residualLeaks.push(...scanPageTitlesForLeaks(sanitizedPages, seedSpec.sweepDict, ac));
    }

    // Merge any page-level stats/spans
    for (const [entryIdx, spans] of pageVault.getSpansByEntry().entries()) {
      const existing = spansByEntry.get(entryIdx);
      if (existing) existing.push(...spans);
      else spansByEntry.set(entryIdx, spans.slice());
    }
    for (const stat of pageVault.getTokenStats()) {
      let agg = tokenAgg.get(stat.token);
      if (!agg) {
        agg = { occurrences: 0, entryIndices: new Set<number>() };
        tokenAgg.set(stat.token, agg);
      }
      agg.occurrences += stat.occurrences;
      for (const idx of stat.entryIndices) {
        agg.entryIndices.add(idx);
      }
    }
  }

  const sanitized: HarDocument = {
    ...rawHar,
    log: {
      ...rawHar.log,
      ...(sanitizedPages !== undefined ? { pages: sanitizedPages } : {}),
      entries: mergedEntries,
    },
  };

  const disabledSet = new Set(options.disabledTokens);
  const ledger: SecretLedgerEntry[] = [];
  let totalSecretsRedacted = 0;

  for (const seed of seedSpec.seededSecrets) {
    if (disabledSet.has(seed.token)) continue;
    const agg = tokenAgg.get(seed.token);
    if (!agg || agg.occurrences === 0) continue;
    totalSecretsRedacted += agg.occurrences;
    ledger.push({
      token: seed.token,
      category: seed.category,
      maskedPreview: maskSecretPreview(seed.raw),
      occurrences: agg.occurrences,
      entryIndices: Array.from(agg.entryIndices).sort((a, b) => a - b),
      firstSeenField: seed.firstSeenField,
      rawLength: seed.raw.length,
    });
  }

  const devToolsIssues = validateDevToolsCompatibility(sanitized);
  const parityPercent =
    validBefore === 0
      ? 100
      : Math.round((validAfter / validBefore) * 1000) / 10;

  const finalElapsedMs =
    elapsedMsOverride !== undefined
      ? Math.max(0, elapsedMsOverride)
      : Math.max(0, performance.now() - localStart);

  const audit: AuditReport = {
    parseParity: {
      totalJsonBodies,
      validBefore,
      validAfter,
      parityPercent,
      brokenEntries,
      devToolsCompatible: devToolsIssues.length === 0,
      devToolsIssues,
    },
    leakGate: {
      residualLeaks,
      passed: residualLeaks.length === 0,
    },
    totalSecretsRedacted,
    uniqueSecrets: ledger.length,
    processingMs: Math.round(finalElapsedMs * 100) / 100,
    chromePreSanitizedWarning,
  };

  return {
    sanitized,
    ledger,
    spansByEntry,
    audit,
    secretRawToToken: seedSpec.sweepDict,
  };
}
