import { AhoCorasick } from '@monyone/aho-corasick';
import {
  parseCookieHeader,
  parseSetCookieHeader,
  serializeCookieHeader,
  serializeSetCookieHeader,
  stripOuterDquotes,
} from './cookieParser';
import {
  detectDeterministicSecrets,
  isAllowlistedValue,
  isSensitiveHeaderName,
  isSensitiveKeyName,
  maskSecretPreview,
  shannonEntropy,
} from './detectors';
import {
  captureJsonParitySnapshot,
  classifyStructuredBody,
  decodeBase64ToUtf8,
  encodeUtf8ToBase64,
  getMimeEssence,
  verifyParseParityAndLeaks,
} from './parseParityGate';
import {
  DEFAULT_SANITIZE_OPTIONS,
  type AuditReport,
  type HarDocument,
  type HarEntry,
  type RedactionSpan,
  type SanitizeOptions,
  type SecretCategory,
  type SecretLedgerEntry,
} from './types';

export interface SanitizeEngineResult {
  sanitized: HarDocument;
  ledger: SecretLedgerEntry[];
  spansByEntry: Map<number, RedactionSpan[]>;
  audit: AuditReport;
  secretRawToToken: Record<string, string>;
}

const BINARY_MIME_PREFIXES = ['image/', 'font/', 'audio/', 'video/'];

function isBinaryMime(mimeType?: string): boolean {
  const essence = getMimeEssence(mimeType);
  if (!essence) return false;
  if (essence === 'application/octet-stream' || essence === 'application/pdf') {
    return true;
  }
  return BINARY_MIME_PREFIXES.some((p) => essence.startsWith(p));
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

  constructor(disabledTokens: string[] = []) {
    this.disabledTokens = new Set(disabledTokens);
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
    }

    if (this.disabledTokens.has(token)) {
      return raw;
    }

    const meta = this.tokenMeta.get(token)!;
    meta.occurrences++;
    meta.entryIndices.add(entryIndex);

    const spans = this.spansByEntry.get(entryIndex) ?? [];
    spans.push({ entryIndex, location, token, category: meta.category });
    this.spansByEntry.set(entryIndex, spans);

    return token;
  }

  recordSweepHit(token: string, entryIndex: number, location: string): void {
    const meta = this.tokenMeta.get(token);
    if (!meta) return;
    meta.occurrences++;
    meta.entryIndices.add(entryIndex);
    const spans = this.spansByEntry.get(entryIndex) ?? [];
    spans.push({ entryIndex, location, token, category: meta.category });
    this.spansByEntry.set(entryIndex, spans);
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
  if (!text || isAllowlistedValue(text)) return text;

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

  // 3. Key-hinted sensitive JSON/query/form fields
  if (
    keyHint &&
    isSensitiveKeyName(keyHint) &&
    !isAllowlistedValue(text) &&
    !text.startsWith('<')
  ) {
    const cat: SecretCategory = location.includes('queryString') || location.includes('.url')
      ? 'QUERY_SECRET'
      : 'JSON_SECRET';
    if (options.enabledCategories[cat]) {
      return vault.register(text, cat, entryIndex, location);
    }
  }

  // 4. Context-gated high entropy (only when keyHint is sensitive OR standalone long high-entropy token)
  if (
    options.enabledCategories.ENTROPY &&
    keyHint &&
    isSensitiveKeyName(keyHint) &&
    text.length >= 16 &&
    !text.includes(' ') &&
    !isAllowlistedValue(text) &&
    shannonEntropy(text) >= options.entropyThreshold
  ) {
    return vault.register(text, 'ENTROPY', entryIndex, location);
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

    if (options.enabledCategories.QUERY_SECRET) {
      for (const [key, val] of Array.from(url.searchParams.entries())) {
        if (!val || isAllowlistedValue(val)) continue;
        if (isSensitiveKeyName(key)) {
          const tok = vault.register(val, 'QUERY_SECRET', entryIndex, `${location}?${key}`);
          url.searchParams.set(key, tok);
          changed = true;
        } else {
          const det = detectDeterministicSecrets(val, options);
          if (det.length > 0) {
            const next = sanitizeStringLeafPass1(val, vault, options, entryIndex, `${location}?${key}`);
            if (next !== val) {
              url.searchParams.set(key, next);
              changed = true;
            }
          }
        }
      }
    }

    return changed ? url.toString() : rawUrl;
  } catch {
    return rawUrl;
  }
}

function walkJsonAst(
  node: unknown,
  transformString: (val: string, path: string, keyHint?: string) => string,
  path: string,
  keyHint?: string,
): unknown {
  if (typeof node === 'string') {
    return transformString(node, path, keyHint);
  }
  if (Array.isArray(node)) {
    return node.map((item, i) =>
      walkJsonAst(item, transformString, `${path}[${i}]`, keyHint),
    );
  }
  if (node !== null && typeof node === 'object') {
    const obj = node as Record<string, unknown>;
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(obj)) {
      out[k] = walkJsonAst(v, transformString, `${path}.${k}`, k);
    }
    return out;
  }
  return node;
}

function transformStructuredBody(
  text: string,
  mimeType: string | undefined,
  transformString: (val: string, path: string, keyHint?: string) => string,
  basePath: string,
): string {
  const mode = classifyStructuredBody(mimeType, text);
  if (mode === 'json') {
    try {
      const parsed: unknown = JSON.parse(text);
      const next = walkJsonAst(parsed, transformString, basePath);
      return JSON.stringify(next);
    } catch {
      return transformString(text, basePath);
    }
  }

  if (mode === 'ndjson') {
    return text
      .split(/\r?\n/)
      .map((line, i) => {
        if (!line.trim()) return line;
        try {
          const parsed: unknown = JSON.parse(line);
          const next = walkJsonAst(parsed, transformString, `${basePath}[line:${i}]`);
          return JSON.stringify(next);
        } catch {
          return transformString(line, `${basePath}[line:${i}]`);
        }
      })
      .join('\n');
  }

  if (mode === 'sse') {
    return text
      .split(/\r?\n/)
      .map((line, i) => {
        if (!line.startsWith('data:')) return line;
        const payload = line.slice(5).trim();
        if (!payload || payload === '[DONE]') return line;
        try {
          const parsed: unknown = JSON.parse(payload);
          const next = walkJsonAst(parsed, transformString, `${basePath}[sse:${i}]`);
          return `data: ${JSON.stringify(next)}`;
        } catch {
          return `data: ${transformString(payload, `${basePath}[sse:${i}]`)}`;
        }
      })
      .join('\n');
  }

  const essence = getMimeEssence(mimeType);
  if (essence === 'application/x-www-form-urlencoded') {
    const params = new URLSearchParams(text);
    let mutated = false;
    for (const [k, v] of Array.from(params.entries())) {
      const next = transformString(v, `${basePath}.${k}`, k);
      if (next !== v) {
        params.set(k, next);
        mutated = true;
      }
    }
    return mutated ? params.toString() : text;
  }

  return transformString(text, basePath);
}

function sanitizeEntryPass1(
  entry: HarEntry,
  entryIndex: number,
  vault: SecretVault,
  options: SanitizeOptions,
): void {
  const strPass = (val: string, loc: string, keyHint?: string) =>
    sanitizeStringLeafPass1(val, vault, options, entryIndex, loc, keyHint);

  // Request URL & Query String
  entry.request.url = sanitizeUrlString(
    entry.request.url,
    vault,
    options,
    entryIndex,
    'request.url',
  );
  entry.request.queryString.forEach((q) => {
    q.value = strPass(q.value, `request.queryString.${q.name}`, q.name);
  });

  // Request Cookies array
  if (options.enabledCategories.COOKIE) {
    entry.request.cookies.forEach((c) => {
      if (c.value && !isAllowlistedValue(c.value)) {
        const inner = stripOuterDquotes(c.value);
        const wasQuoted = c.value.startsWith('"') && c.value.endsWith('"') && c.value.length >= 2;
        const tok = vault.register(inner, 'COOKIE', entryIndex, `request.cookies.${c.name}`);
        c.value = wasQuoted ? `"${tok}"` : tok;
      }
    });
  }

  // Request Headers
  entry.request.headers.forEach((h) => {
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
      h.value = serializeCookieHeader(nextPairs);
      return;
    }

    if (isSensitiveHeaderName(h.name, options.customHeaderNames)) {
      const det = detectDeterministicSecrets(h.value, options);
      if (det.length > 0) {
        h.value = strPass(h.value, `request.headers.${h.name}`);
      } else if (h.value && !isAllowlistedValue(h.value)) {
        const cat: SecretCategory = options.customHeaderNames.some(
          (c) => c.toLowerCase() === lower,
        )
          ? 'CUSTOM'
          : lower.includes('auth')
            ? 'BEARER'
            : 'API_KEY';
        if (options.enabledCategories[cat]) {
          h.value = vault.register(h.value, cat, entryIndex, `request.headers.${h.name}`);
        }
      }
      return;
    }

    h.value = strPass(h.value, `request.headers.${h.name}`);
  });

  // Request PostData
  if (entry.request.postData) {
    if (entry.request.postData.text) {
      entry.request.postData.text = transformStructuredBody(
        entry.request.postData.text,
        entry.request.postData.mimeType,
        strPass,
        'request.postData.text',
      );
    }
    entry.request.postData.params?.forEach((p) => {
      if (p.value) {
        p.value = strPass(p.value, `request.postData.params.${p.name}`, p.name);
      }
    });
  }

  // Response Cookies array
  if (options.enabledCategories.COOKIE) {
    entry.response.cookies.forEach((c) => {
      if (c.value && !isAllowlistedValue(c.value)) {
        const inner = stripOuterDquotes(c.value);
        const wasQuoted = c.value.startsWith('"') && c.value.endsWith('"') && c.value.length >= 2;
        const tok = vault.register(inner, 'COOKIE', entryIndex, `response.cookies.${c.name}`);
        c.value = wasQuoted ? `"${tok}"` : tok;
      }
    });
  }

  // Response Headers
  entry.response.headers.forEach((h) => {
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
        h.value = serializeSetCookieHeader(parsed);
      }
      return;
    }

    if (lower === 'location') {
      h.value = sanitizeUrlString(h.value, vault, options, entryIndex, 'response.headers.Location');
      return;
    }

    if (isSensitiveHeaderName(h.name, options.customHeaderNames)) {
      const det = detectDeterministicSecrets(h.value, options);
      if (det.length > 0) {
        h.value = strPass(h.value, `response.headers.${h.name}`);
      } else if (h.value && !isAllowlistedValue(h.value)) {
        h.value = vault.register(h.value, 'API_KEY', entryIndex, `response.headers.${h.name}`);
      }
      return;
    }

    h.value = strPass(h.value, `response.headers.${h.name}`);
  });

  // Response RedirectURL
  if (entry.response.redirectURL) {
    entry.response.redirectURL = sanitizeUrlString(
      entry.response.redirectURL,
      vault,
      options,
      entryIndex,
      'response.redirectURL',
    );
  }

  // Response Content (handles base64-encoded JSON/text safely)
  const content = entry.response.content;
  if (content?.text && !isBinaryMime(content.mimeType)) {
    const isB64 = content.encoding?.toLowerCase() === 'base64';
    if (isB64) {
      const decoded = decodeBase64ToUtf8(content.text);
      if (decoded !== null) {
        const sanitizedDecoded = transformStructuredBody(
          decoded,
          content.mimeType,
          strPass,
          'response.content.text(base64)',
        );
        if (sanitizedDecoded !== decoded) {
          content.text = encodeUtf8ToBase64(sanitizedDecoded);
        }
      }
    } else {
      content.text = transformStructuredBody(
        content.text,
        content.mimeType,
        strPass,
        'response.content.text',
      );
    }
  }

  // Chromium _webSocketMessages & _initiator
  if (entry._webSocketMessages) {
    entry._webSocketMessages.forEach((ws, i) => {
      ws.data = transformStructuredBody(
        ws.data,
        'application/json',
        strPass,
        `_webSocketMessages[${i}].data`,
      );
    });
  }
  if (entry._initiator) {
    entry._initiator = walkJsonAst(
      entry._initiator,
      strPass,
      '_initiator',
    ) as Record<string, unknown>;
  }
}

function sanitizeEntryPass2Sweep(
  entry: HarEntry,
  entryIndex: number,
  ac: AhoCorasick,
  dict: Record<string, string>,
  vault: SecretVault,
): void {
  const sweepLeaf = (val: string, loc: string) =>
    replaceWithAhoCorasick(val, ac, dict, (tok) =>
      vault.recordSweepHit(tok, entryIndex, loc),
    );

  entry.request.url = sweepLeaf(entry.request.url, 'request.url');
  entry.request.queryString.forEach((q) => {
    q.value = sweepLeaf(q.value, `request.queryString.${q.name}`);
  });
  entry.request.cookies.forEach((c) => {
    c.value = sweepLeaf(c.value, `request.cookies.${c.name}`);
  });
  entry.request.headers.forEach((h) => {
    h.value = sweepLeaf(h.value, `request.headers.${h.name}`);
  });
  if (entry.request.postData?.text) {
    entry.request.postData.text = transformStructuredBody(
      entry.request.postData.text,
      entry.request.postData.mimeType,
      sweepLeaf,
      'request.postData.text',
    );
  }
  entry.request.postData?.params?.forEach((p) => {
    if (p.value) p.value = sweepLeaf(p.value, `request.postData.params.${p.name}`);
  });

  entry.response.redirectURL = sweepLeaf(entry.response.redirectURL, 'response.redirectURL');
  entry.response.cookies.forEach((c) => {
    c.value = sweepLeaf(c.value, `response.cookies.${c.name}`);
  });
  entry.response.headers.forEach((h) => {
    h.value = sweepLeaf(h.value, `response.headers.${h.name}`);
  });

  const content = entry.response.content;
  if (content?.text && !isBinaryMime(content.mimeType)) {
    const isB64 = content.encoding?.toLowerCase() === 'base64';
    if (isB64) {
      const decoded = decodeBase64ToUtf8(content.text);
      if (decoded !== null) {
        const swept = transformStructuredBody(
          decoded,
          content.mimeType,
          sweepLeaf,
          'response.content.text(base64)',
        );
        if (swept !== decoded) {
          content.text = encodeUtf8ToBase64(swept);
        }
      }
    } else {
      content.text = transformStructuredBody(
        content.text,
        content.mimeType,
        sweepLeaf,
        'response.content.text',
      );
    }
  }

  if (entry._webSocketMessages) {
    entry._webSocketMessages.forEach((ws, i) => {
      ws.data = transformStructuredBody(
        ws.data,
        'application/json',
        sweepLeaf,
        `_webSocketMessages[${i}].data`,
      );
    });
  }
}

function detectChromePreSanitized(rawHar: HarDocument): boolean {
  const entries = rawHar.log.entries ?? [];
  if (entries.length < 3) return false;
  let hasAnyAuthOrCookie = false;
  for (const e of entries) {
    if (e.request.cookies.length > 0 || e.response.cookies.length > 0) {
      hasAnyAuthOrCookie = true;
      break;
    }
    for (const h of [...e.request.headers, ...e.response.headers]) {
      const lower = h.name.toLowerCase();
      if (
        (lower === 'cookie' || lower === 'set-cookie' || lower === 'authorization') &&
        h.value.trim().length > 0
      ) {
        hasAnyAuthOrCookie = true;
        break;
      }
    }
    if (hasAnyAuthOrCookie) break;
  }
  return !hasAnyAuthOrCookie;
}

export function sanitizeHarDocument(
  rawHar: HarDocument,
  partialOptions?: Partial<SanitizeOptions>,
): SanitizeEngineResult {
  const startedAt = performance.now();
  const options: SanitizeOptions = {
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
  };

  // Pre-sanitization JSON/NDJSON/SSE parity snapshot
  const paritySnapshot = captureJsonParitySnapshot(rawHar);
  const chromePreSanitizedWarning = detectChromePreSanitized(rawHar);

  // Deep clone so rawHar stays pristine for Hold-Space Declassification Shutter
  const sanitized: HarDocument = structuredClone(rawHar);
  const vault = new SecretVault(options.disabledTokens);

  // Pass 1: Full-capture AST harvest & structural redaction
  sanitized.log.entries.forEach((entry, idx) =>
    sanitizeEntryPass1(entry, idx, vault, options),
  );

  // Also sanitize log.pages[].title if present
  if (sanitized.log.pages) {
    sanitized.log.pages.forEach((p, i) => {
      if (p.title) {
        p.title = sanitizeUrlString(p.title, vault, options, 0, `log.pages[${i}].title`);
      }
    });
  }

  // Pass 2: Global cross-entry Aho-Corasick sweep across AST string leaves
  const sweepDict = vault.buildSweepDictionary();
  const sweepKeywords = Object.keys(sweepDict);
  if (sweepKeywords.length > 0) {
    const ac = new AhoCorasick(sweepKeywords);
    sanitized.log.entries.forEach((entry, idx) =>
      sanitizeEntryPass2Sweep(entry, idx, ac, sweepDict, vault),
    );
  }

  // Pass 3: Parse-Parity & Residual Leak Gate
  const { parseParity, leakGate } = verifyParseParityAndLeaks(
    paritySnapshot,
    sanitized,
    sweepDict,
  );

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
