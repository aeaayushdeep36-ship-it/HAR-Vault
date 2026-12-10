import type { SanitizeOptions, SecretCategory } from './types.ts';

export interface DetectedSecret {
  raw: string;
  category: SecretCategory;
  start: number;
  end: number;
}

const UUID_RE =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const SRI_HASH_RE = /^sha(?:256|384|512)-[A-Za-z0-9+/=]{32,}$/;
const DATA_IMAGE_RE = /^data:(?:image|font|audio|video)\/[a-z0-9.+-]+;base64,/i;
const STATIC_ASSET_HASH_RE =
  /(?:^|\/)[A-Za-z0-9_-]+[.-][0-9a-fA-F]{8,32}\.(?:js|mjs|cjs|css|map|png|jpe?g|gif|webp|svg|ico|woff2?|ttf|eot)$/i;
const W3C_TRACEPARENT_RE =
  /^[0-9a-f]{2}-[0-9a-f]{32}-[0-9a-f]{16}-[0-9a-f]{2}$/i;
const PEM_PUBLIC_RE =
  /^-----BEGIN (?:PUBLIC KEY|CERTIFICATE|RSA PUBLIC KEY|EC PUBLIC KEY)-----/;
const PEM_MII_CERT_RE = /^MII[A-Za-z0-9+/=\r\n]{32,}$/;
const REDACTED_TOKEN_RE = /^(?:(?:Bearer|Basic|Token)\s+)?(?:"?<[A-Z_]+_\d+>"?|\[REDACTED\])$/i;

const SENSITIVE_KEY_SEGMENTS = new Set([
  'token',
  'accesstoken',
  'refreshtoken',
  'idtoken',
  'authtoken',
  'csrftoken',
  'xsrftoken',
  'secret',
  'clientsecret',
  'apikey',
  'password',
  'passwd',
  'pwd',
  'passphrase',
  'authorization',
  'bearer',
  'credential',
  'credentials',
  'privatekey',
  'secretkey',
  'session',
  'sessionid',
  'sid',
  'jwt',
  'csrf',
  'xsrf',
  'signature',
  'xamzsignature',
  'oauth',
  'cookie',
  'setcookie',
]);

const SENSITIVE_HEADERS = new Set([
  'authorization',
  'proxy-authorization',
  'cookie',
  'set-cookie',
  'x-api-key',
  'api-key',
  'x-auth-token',
  'x-access-token',
  'x-refresh-token',
  'x-csrf-token',
  'x-xsrf-token',
  'x-session-token',
  'x-session-id',
  'x-secret',
  'x-secret-key',
  'x-amz-security-token',
  'x-goog-api-key',
  'x-functions-key',
  'x-supabase-auth',
]);

const JWT_RE = /eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{10,}/g;
const BEARER_RE = /\bBearer\s+([A-Za-z0-9._~+/=-]{12,})/gi;
const BASIC_RE = /\bBasic\s+([A-Za-z0-9+/=]{12,})/gi;
const URL_USERINFO_RE = /\bhttps?:\/\/([^:@/\s"']+):([^@/\s"']+)@/gi;

const API_KEY_PATTERNS: RegExp[] = [
  /\bsk-(?:proj-|ant-|live-|test-)?[A-Za-z0-9_-]{16,}\b/g,
  /\bsk_(?:live|test)_[A-Za-z0-9]{16,}\b/g,
  /\brk_(?:live|test)_[A-Za-z0-9]{16,}\b/g,
  /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g,
  /\bgh[pousr]_[A-Za-z0-9]{20,}\b/g,
  /\bgithub_pat_[A-Za-z0-9_]{22,}\b/g,
  /\bxox[baprs]-[A-Za-z0-9-]{10,}\b/g,
  /\bAIza[0-9A-Za-z_-]{35}\b/g,
];

export function escapeRegExp(str: string): string {
  return str.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

export function shannonEntropy(str: string): number {
  if (!str || str.length === 0) return 0;
  const counts = new Map<string, number>();
  for (let i = 0; i < str.length; i++) {
    const ch = str[i];
    counts.set(ch, (counts.get(ch) ?? 0) + 1);
  }
  let entropy = 0;
  const len = str.length;
  for (const count of counts.values()) {
    const p = count / len;
    entropy -= p * Math.log2(p);
  }
  return entropy;
}

// Guard against catastrophic backtracking patterns in user-supplied custom regexes
const UNSAFE_NESTED_QUANTIFIER_RE = /\([^)]*(?:[+*]|\{\d+,)[^)]*\)(?:[+*?]|\{\d+)/;
const UNSAFE_QUANTIFIED_ALT_RE = /\([^)]*\|[^)]*\)(?:[+*]|\{\d+,)/;
const UNSAFE_BACKREF_RE = /\\[1-9]/;
const UNSAFE_MULTI_WILDCARD_RE = /(?:\.\*|\.\+).*?(?:\.\*|\.\+)/;
const customRegexCache = new Map<string, RegExp | null>();

function hasExcessiveParenNesting(pattern: string, maxDepth = 3): boolean {
  let depth = 0;
  let escaped = false;
  for (let i = 0; i < pattern.length; i++) {
    const ch = pattern[i];
    if (escaped) {
      escaped = false;
      continue;
    }
    if (ch === '\\') {
      escaped = true;
      continue;
    }
    if (ch === '(') {
      depth++;
      if (depth > maxDepth) return true;
    } else if (ch === ')') {
      depth = Math.max(0, depth - 1);
    }
  }
  return false;
}

function isSafeCustomRegexPattern(raw: string): boolean {
  if (!raw || raw.length > 200) return false;
  if (UNSAFE_NESTED_QUANTIFIER_RE.test(raw)) return false;
  if (UNSAFE_QUANTIFIED_ALT_RE.test(raw)) return false;
  if (UNSAFE_BACKREF_RE.test(raw)) return false;
  if (UNSAFE_MULTI_WILDCARD_RE.test(raw)) return false;
  if (hasExcessiveParenNesting(raw)) return false;
  return true;
}

export function compileSafeCustomRegexes(patterns?: string[]): RegExp[] {
  if (!patterns || patterns.length === 0) return [];
  const compiled: RegExp[] = [];
  const cap = Math.min(patterns.length, 20);
  for (let i = 0; i < cap; i++) {
    const raw = patterns[i]?.trim();
    if (!raw || !isSafeCustomRegexPattern(raw)) continue;
    let re = customRegexCache.get(raw);
    if (re === undefined) {
      try {
        re = new RegExp(raw, 'g');
      } catch {
        re = null;
      }
      if (customRegexCache.size >= 256) customRegexCache.clear();
      customRegexCache.set(raw, re);
    }
    if (re) compiled.push(re);
  }
  return compiled;
}

export function isAllowlistedValue(
  value: string,
  extraAllowlist?: string[] | Set<string>,
): boolean {
  const trimmed = value.trim();
  if (!trimmed) return true;
  if (extraAllowlist) {
    if (extraAllowlist instanceof Set) {
      if (extraAllowlist.has(trimmed)) return true;
    } else if (extraAllowlist.length > 0 && extraAllowlist.includes(trimmed)) {
      return true;
    }
  }
  if (REDACTED_TOKEN_RE.test(trimmed)) return true;
  if (UUID_RE.test(trimmed)) return true;
  if (SRI_HASH_RE.test(trimmed)) return true;
  if (DATA_IMAGE_RE.test(trimmed)) return true;
  if (STATIC_ASSET_HASH_RE.test(trimmed)) return true;
  if (W3C_TRACEPARENT_RE.test(trimmed)) return true;
  if (PEM_PUBLIC_RE.test(trimmed)) return true;
  if (PEM_MII_CERT_RE.test(trimmed)) return true;
  return false;
}

const SENSITIVE_KEY_CACHE_LIMIT = 4096;
const sensitiveKeyCache = new Map<string, boolean>();

const UNLABELED_IGNORE_RE =
  /^(?:https?:\/\/|\/[^\s]*|\d{4}-\d{2}-\d{2}[T\s]\d{2}:\d{2}|[a-z]+\/[a-z0-9.+-]+$)/i;

export function isUnlabeledHighEntropyCandidate(
  value: string,
  threshold: number,
): boolean {
  if (value.length < 24 || value.length > 256) return false;
  if (/\s/.test(value)) return false;
  if (value.includes('/') && !value.includes('=')) return false;
  if (UNLABELED_IGNORE_RE.test(value)) return false;
  if (isAllowlistedValue(value)) return false;

  let hasLower = false;
  let hasUpper = false;
  let hasDigit = false;
  let hasSpecial = false;
  for (let i = 0; i < value.length; i++) {
    const code = value.charCodeAt(i);
    if (code >= 97 && code <= 122) hasLower = true;
    else if (code >= 65 && code <= 90) hasUpper = true;
    else if (code >= 48 && code <= 57) hasDigit = true;
    else hasSpecial = true;
  }
  const classes =
    Number(hasLower) + Number(hasUpper) + Number(hasDigit) + Number(hasSpecial);
  if (classes < 3) return false;

  const effectiveThreshold = Math.max(threshold + 0.5, 4.1);
  return shannonEntropy(value) >= effectiveThreshold;
}

export function isSensitiveKeyName(name: string): boolean {
  if (!name) return false;
  const cached = sensitiveKeyCache.get(name);
  if (cached !== undefined) return cached;

  const result = computeIsSensitiveKeyName(name);
  if (sensitiveKeyCache.size >= SENSITIVE_KEY_CACHE_LIMIT) {
    sensitiveKeyCache.clear();
  }
  sensitiveKeyCache.set(name, result);
  return result;
}

function computeIsSensitiveKeyName(name: string): boolean {
  const normalizedFull = name.toLowerCase().replace(/[^a-z0-9]/g, '');
  if (SENSITIVE_KEY_SEGMENTS.has(normalizedFull)) {
    return true;
  }

  const tokens = name
    .replace(/([a-z0-9])([A-Z])/g, '$1_$2')
    .toLowerCase()
    .split(/[^a-z0-9]+/)
    .filter(Boolean);

  if (tokens.length === 0) return false;

  const last = tokens[tokens.length - 1];
  if (
    last === 'type' ||
    last === 'count' ||
    last === 'length' ||
    last === 'expires' ||
    last === 'expiry' ||
    last === 'ttl' ||
    last === 'scope' ||
    last === 'header' ||
    last === 'name'
  ) {
    return false;
  }

  for (const tok of tokens) {
    if (
      tok === 'token' ||
      tok === 'secret' ||
      tok === 'password' ||
      tok === 'passwd' ||
      tok === 'pwd' ||
      tok === 'apikey' ||
      tok === 'jwt' ||
      tok === 'bearer' ||
      tok === 'csrf' ||
      tok === 'xsrf' ||
      tok === 'credential' ||
      tok === 'credentials' ||
      tok === 'authorization' ||
      tok === 'sessionid' ||
      tok === 'signature'
    ) {
      return true;
    }
  }

  for (let i = 0; i < tokens.length - 1; i++) {
    if (
      tokens[i + 1] === 'key' &&
      (tokens[i] === 'api' ||
        tokens[i] === 'private' ||
        tokens[i] === 'secret' ||
        tokens[i] === 'access' ||
        tokens[i] === 'auth' ||
        tokens[i] === 'session' ||
        tokens[i] === 'signing' ||
        tokens[i] === 'client')
    ) {
      return true;
    }
  }

  return false;
}

export function buildNormalizedHeaderSet(customHeaderNames: string[] = []): Set<string> {
  const set = new Set<string>();
  for (const custom of customHeaderNames) {
    const lower = custom.trim().toLowerCase();
    if (lower) set.add(lower);
  }
  return set;
}

export function isSensitiveHeaderName(
  name: string,
  customHeaderNames: string[] | Set<string> = [],
): boolean {
  const lower = name.trim().toLowerCase();
  if (!lower) return false;
  if (SENSITIVE_HEADERS.has(lower)) return true;
  if (customHeaderNames instanceof Set) {
    return customHeaderNames.has(lower);
  }
  for (const custom of customHeaderNames) {
    if (custom.trim().toLowerCase() === lower) {
      return true;
    }
  }
  return false;
}

export function maskSecretPreview(raw: string): string {
  if (!raw) return '****';
  if (raw.length <= 8) return '****';
  if (raw.length <= 14) {
    return `${raw.slice(0, 2)}…${raw.slice(-2)}`;
  }
  return `${raw.slice(0, 4)}…${raw.slice(-4)}`;
}

export function detectDeterministicSecrets(
  text: string,
  options?: Partial<
    Pick<
      SanitizeOptions,
      'fullJwtRedaction' | 'enabledCategories' | 'customRegexPatterns' | 'allowlistValues'
    >
  >,
): DetectedSecret[] {
  const allowlist = options?.allowlistValues;
  if (!text || text.length < 8 || isAllowlistedValue(text, allowlist)) {
    return [];
  }

  const enabled = options?.enabledCategories;
  const isEnabled = (cat: SecretCategory): boolean =>
    enabled ? enabled[cat] !== false : true;
  const fullJwt = options?.fullJwtRedaction ?? true;

  const found: DetectedSecret[] = [];
  const seenRanges = new Set<string>();

  const pushMatch = (raw: string, category: SecretCategory, start: number, end: number) => {
    if (!raw || raw.length < 6 || isAllowlistedValue(raw, allowlist)) return;
    const key = `${start}:${end}:${category}`;
    if (seenRanges.has(key)) return;
    seenRanges.add(key);
    found.push({ raw, category, start, end });
  };

  if (isEnabled('JWT')) {
    JWT_RE.lastIndex = 0;
    let m: RegExpExecArray | null;
    while ((m = JWT_RE.exec(text)) !== null) {
      const jwt = m[0];
      if (fullJwt) {
        pushMatch(jwt, 'JWT', m.index, m.index + jwt.length);
      } else {
        const lastDot = jwt.lastIndexOf('.');
        const sig = jwt.slice(lastDot + 1);
        pushMatch(sig, 'JWT', m.index + lastDot + 1, m.index + jwt.length);
      }
    }
  }

  if (isEnabled('BEARER')) {
    BEARER_RE.lastIndex = 0;
    let m: RegExpExecArray | null;
    while ((m = BEARER_RE.exec(text)) !== null) {
      const token = m[1];
      const tokenStart = m.index + m[0].indexOf(token);
      JWT_RE.lastIndex = 0;
      const isJwt = JWT_RE.test(token);
      if (isJwt && isEnabled('JWT')) {
        continue;
      }
      pushMatch(token, 'BEARER', tokenStart, tokenStart + token.length);
    }

    BASIC_RE.lastIndex = 0;
    while ((m = BASIC_RE.exec(text)) !== null) {
      const token = m[1];
      const tokenStart = m.index + m[0].indexOf(token);
      pushMatch(token, 'BEARER', tokenStart, tokenStart + token.length);
    }
  }

  if (isEnabled('API_KEY')) {
    for (const pattern of API_KEY_PATTERNS) {
      pattern.lastIndex = 0;
      let m: RegExpExecArray | null;
      while ((m = pattern.exec(text)) !== null) {
        pushMatch(m[0], 'API_KEY', m.index, m.index + m[0].length);
      }
    }
  }

  if (isEnabled('URL_USERINFO')) {
    URL_USERINFO_RE.lastIndex = 0;
    let m: RegExpExecArray | null;
    while ((m = URL_USERINFO_RE.exec(text)) !== null) {
      const user = m[1];
      const pass = m[2];
      const userinfo = `${user}:${pass}`;
      const start = m.index + m[0].indexOf(userinfo);
      pushMatch(userinfo, 'URL_USERINFO', start, start + userinfo.length);
    }
  }

  if (isEnabled('CUSTOM') && options?.customRegexPatterns && options.customRegexPatterns.length > 0) {
    const customRegexes = compileSafeCustomRegexes(options.customRegexPatterns);
    for (const pattern of customRegexes) {
      pattern.lastIndex = 0;
      let m: RegExpExecArray | null;
      let safetySteps = 0;
      while ((m = pattern.exec(text)) !== null && safetySteps < 500) {
        safetySteps++;
        if (m[0].length === 0) {
          pattern.lastIndex++;
          continue;
        }
        pushMatch(m[0], 'CUSTOM', m.index, m.index + m[0].length);
      }
    }
  }

  return found;
}
