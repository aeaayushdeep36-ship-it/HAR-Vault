import type { SanitizeOptions, SecretCategory } from './types';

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
const REDACTED_TOKEN_RE = /^(?:<[A-Z_]+_\d+>|\[REDACTED\])$/;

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

export function isAllowlistedValue(value: string): boolean {
  const trimmed = value.trim();
  if (!trimmed) return true;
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

export function isSensitiveKeyName(name: string): boolean {
  if (!name) return false;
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

export function isSensitiveHeaderName(
  name: string,
  customHeaderNames: string[] = [],
): boolean {
  const lower = name.trim().toLowerCase();
  if (!lower) return false;
  if (SENSITIVE_HEADERS.has(lower)) return true;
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
  options?: Partial<Pick<SanitizeOptions, 'fullJwtRedaction' | 'enabledCategories'>>,
): DetectedSecret[] {
  if (!text || text.length < 8 || isAllowlistedValue(text)) {
    return [];
  }

  const enabled = options?.enabledCategories;
  const isEnabled = (cat: SecretCategory): boolean =>
    enabled ? enabled[cat] !== false : true;
  const fullJwt = options?.fullJwtRedaction ?? true;

  const found: DetectedSecret[] = [];
  const seenRanges = new Set<string>();

  const pushMatch = (raw: string, category: SecretCategory, start: number, end: number) => {
    if (!raw || raw.length < 6 || isAllowlistedValue(raw)) return;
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

  return found;
}
