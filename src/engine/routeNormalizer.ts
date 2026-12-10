const UUID_RE =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const OBJECT_ID_RE = /^[0-9a-f]{24}$/i;
const INTEGER_RE = /^\d+$/;
const PREFIXED_ID_RE =
  /^(?:usr|ord|inv|cus|pi|ch|req|evt|cs)_[A-Za-z0-9_-]{3,}$/;
const LOWERCASE_WORD_SLUG_RE = /^[a-z]+(?:-[a-z]+)*$/;
const LONG_HEX_RE = /^[0-9a-f]{16,}$/i;

function shannonEntropy(input: string): number {
  if (input.length === 0) return 0;
  const freq = new Map<string, number>();
  for (let i = 0; i < input.length; i++) {
    const ch = input[i];
    freq.set(ch, (freq.get(ch) ?? 0) + 1);
  }
  let entropy = 0;
  for (const count of freq.values()) {
    const p = count / input.length;
    entropy -= p * Math.log2(p);
  }
  return entropy;
}

function isHighEntropySlug(segment: string): boolean {
  if (segment.length < 12) return false;
  if (LOWERCASE_WORD_SLUG_RE.test(segment)) return false;
  if (LONG_HEX_RE.test(segment)) return true;

  const hasDigit = /\d/.test(segment);
  const hasUpper = /[A-Z]/.test(segment);
  const hasLower = /[a-z]/.test(segment);
  const classCount = Number(hasDigit) + Number(hasUpper) + Number(hasLower);

  return classCount >= 2 && shannonEntropy(segment) >= 3.3;
}

function normalizeSegment(segment: string): string {
  if (!segment) return segment;
  if (UUID_RE.test(segment)) return ':uuid';
  if (OBJECT_ID_RE.test(segment)) return ':objectId';
  if (INTEGER_RE.test(segment)) return ':id';
  if (PREFIXED_ID_RE.test(segment)) return ':prefixedId';
  if (isHighEntropySlug(segment)) return ':slug';
  return segment;
}

export function normalizeRoute(rawUrl: string): {
  origin: string;
  path: string;
  normalizedPath: string;
} {
  let origin = '';
  let path = '/';

  try {
    const parsed = new URL(rawUrl);
    origin = parsed.origin === 'null' ? '' : parsed.origin;
    path = parsed.pathname || '/';
  } catch {
    const cleaned = rawUrl.split(/[?#]/)[0] || '/';
    path = cleaned.startsWith('/') ? cleaned : `/${cleaned}`;
  }

  const normalizedPath =
    path === '/'
      ? '/'
      : path
          .split('/')
          .map((seg, idx) => (idx === 0 && seg === '' ? '' : normalizeSegment(seg)))
          .join('/');

  return { origin, path, normalizedPath };
}
