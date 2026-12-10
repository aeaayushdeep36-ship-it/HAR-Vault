import crypto from 'node:crypto';
import express, { type NextFunction, type Request, type Response, type Router } from 'express';
import {
  DEFAULT_SANITIZE_OPTIONS,
  verifyAlreadySanitizedHar,
  verifySanitizedDiffPayload,
  type HarDocument,
  type SanitizeOptions,
} from '../src/engine/index.ts';

// Keep attestation signing key strictly in server memory (process.env or ephemeral CSPRNG fallback).
// Derive a fixed-length 256-bit key via SHA-256 so any user-provided passphrase produces full HMAC strength.
const EPHEMERAL_FALLBACK_KEY = crypto.randomBytes(32);

const HEX_64_RE = /^[0-9a-f]{64}$/i;
const RATE_LIMIT_MAP_CAP = 2000;

export interface VaultRouterOptions {
  /** Max requests per IP per window on /api/vault/* (default: 60). */
  rateLimitMax?: number;
  /** Sliding window duration in milliseconds (default: 60_000). */
  rateLimitWindowMs?: number;
}

function getAttestationKey(): { key: Buffer; configured: boolean } {
  const raw = process.env.HARVAULT_ATTESTATION_SECRET?.trim();
  if (raw && raw.length > 0) {
    return {
      key: crypto.createHash('sha256').update(raw, 'utf8').digest(),
      configured: true,
    };
  }
  return {
    key: EPHEMERAL_FALLBACK_KEY,
    configured: false,
  };
}

function signAttestation(domain: string, sha256: string): string {
  const { key } = getAttestationKey();
  return crypto
    .createHmac('sha256', key)
    .update(`${domain}:${sha256}`)
    .digest('hex');
}

function computeDigestAndAttestation(domain: string, canonicalPayload: string): {
  sha256: string;
  attestation: string;
} {
  const sha256 = crypto.createHash('sha256').update(canonicalPayload).digest('hex');
  const attestation = signAttestation(domain, sha256);
  return { sha256, attestation };
}

function timingSafeHexEqual(a: string, b: string): boolean {
  if (!HEX_64_RE.test(a) || !HEX_64_RE.test(b)) {
    return false;
  }
  const bufA = Buffer.from(a, 'hex');
  const bufB = Buffer.from(b, 'hex');
  if (bufA.length !== bufB.length) return false;
  return crypto.timingSafeEqual(bufA, bufB);
}

/**
 * Prevents clients from weakening mandatory server-side secret verification.
 * All built-in secret categories and full JWT redaction remain forcibly enabled,
 * disabledTokens and allowlistValues are stripped so raw secrets cannot bypass
 * attestation, and only bounded custom headers/regexes are honored additively.
 */
function enforceServerVerificationOptions(
  untrusted?: Partial<SanitizeOptions>,
): Partial<SanitizeOptions> {
  const rawHeaders = Array.isArray(untrusted?.customHeaderNames)
    ? untrusted.customHeaderNames
    : [];
  const customHeaderNames = rawHeaders
    .filter((v): v is string => typeof v === 'string')
    .map((v) => v.trim().slice(0, 80))
    .filter(Boolean)
    .slice(0, 30);

  const rawRegexes = Array.isArray(untrusted?.customRegexPatterns)
    ? untrusted.customRegexPatterns
    : [];
  const customRegexPatterns = rawRegexes
    .filter((v): v is string => typeof v === 'string')
    .map((v) => v.trim().slice(0, 200))
    .filter(Boolean)
    .slice(0, 20);

  const rawThreshold = Number(untrusted?.entropyThreshold);
  // Allow tightening (lower threshold >= 2.0) but never weakening above default 3.5
  const entropyThreshold = Number.isFinite(rawThreshold)
    ? Math.max(2.0, Math.min(DEFAULT_SANITIZE_OPTIONS.entropyThreshold, rawThreshold))
    : DEFAULT_SANITIZE_OPTIONS.entropyThreshold;

  return {
    fullJwtRedaction: true,
    entropyThreshold,
    customHeaderNames,
    customRegexPatterns,
    disabledTokens: [],
    allowlistValues: [],
    enabledCategories: {
      JWT: true,
      COOKIE: true,
      BEARER: true,
      API_KEY: true,
      QUERY_SECRET: true,
      JSON_SECRET: true,
      ENTROPY: true,
      URL_USERINFO: true,
      CUSTOM: true,
    },
  };
}

function createVaultRateLimiter(maxRequests: number, windowMs: number) {
  const buckets = new Map<string, { count: number; resetAt: number }>();

  return (req: Request, res: Response, next: NextFunction) => {
    const now = Date.now();
    const key = req.ip || req.socket.remoteAddress || 'unknown';

    if (buckets.size >= RATE_LIMIT_MAP_CAP) {
      for (const [k, entry] of buckets.entries()) {
        if (entry.resetAt <= now) buckets.delete(k);
      }
      if (buckets.size >= RATE_LIMIT_MAP_CAP) {
        buckets.clear();
      }
    }

    const existing = buckets.get(key);
    if (!existing || existing.resetAt <= now) {
      buckets.set(key, { count: 1, resetAt: now + windowMs });
      next();
      return;
    }

    if (existing.count >= maxRequests) {
      const retryAfterSec = Math.max(1, Math.ceil((existing.resetAt - now) / 1000));
      res.setHeader('Retry-After', String(retryAfterSec));
      res.status(429).json({
        verified: false,
        reasons: [`Rate limit exceeded. Try again in ${retryAfterSec}s.`],
      });
      return;
    }

    existing.count += 1;
    next();
  };
}

export function createVaultRouter(routerOpts?: VaultRouterOptions): Router {
  const router = express.Router();
  const rateLimitMax = routerOpts?.rateLimitMax ?? 60;
  const rateLimitWindowMs = routerOpts?.rateLimitWindowMs ?? 60_000;

  // Never cache verification or attestation responses
  router.use((_req, res, next) => {
    res.setHeader('Cache-Control', 'no-store');
    next();
  });

  // Strict payload cap to prevent memory exhaustion
  router.use(express.json({ limit: '4mb' }));

  // Sliding-window rate limit on CPU-intensive verification endpoints
  router.use('/vault', createVaultRateLimiter(rateLimitMax, rateLimitWindowMs));

  router.get('/health', (_req, res) => {
    const { configured } = getAttestationKey();
    res.json({
      ok: true,
      engine: '@harvault/engine',
      zeroRawRetention: true,
      attestationKeyConfigured: configured,
      timestamp: new Date().toISOString(),
    });
  });

  router.post('/vault/verify-har', (req, res) => {
    const body = req.body as {
      fileName?: unknown;
      har?: unknown;
      options?: Partial<SanitizeOptions>;
    };

    if (typeof body?.fileName !== 'string' || body.fileName.trim().length === 0 || body.fileName.length > 200) {
      res.status(400).json({ verified: false, reasons: ['Invalid or missing fileName (1–200 chars).'] });
      return;
    }

    if (!body.har || typeof body.har !== 'object') {
      res.status(400).json({ verified: false, reasons: ['Missing sanitized HAR document object.'] });
      return;
    }

    const harDoc = body.har as HarDocument;
    const strictOptions = enforceServerVerificationOptions(body.options);
    const verification = verifyAlreadySanitizedHar(harDoc, strictOptions);

    if (!verification.ok) {
      res.status(422).json({
        verified: false,
        reasons: verification.reasons,
        residualSecretsFound: verification.residualSecretsFound,
        parseParityPercent: verification.parseParityPercent,
        devToolsCompatible: verification.devToolsCompatible,
      });
      return;
    }

    // Cover the full sanitized HAR artifact in the tamper-evident SHA-256 digest
    const canonical = JSON.stringify({
      fileName: body.fileName.trim(),
      har: harDoc,
    });
    const { sha256, attestation } = computeDigestAndAttestation('har-v1', canonical);

    res.json({
      verified: true,
      entryCount: verification.entryCount,
      parseParityPercent: 100,
      residualLeaks: 0,
      sha256,
      attestation,
      verifiedAt: new Date().toISOString(),
    });
  });

  router.post('/vault/verify-diff', (req, res) => {
    const body = req.body as {
      fileNameA?: unknown;
      fileNameB?: unknown;
      releaseTag?: unknown;
      matchedCount?: unknown;
      statusRegressions?: unknown;
      itemsPreview?: unknown;
    };

    if (
      typeof body?.fileNameA !== 'string' ||
      body.fileNameA.trim().length === 0 ||
      body.fileNameA.length > 200 ||
      typeof body?.fileNameB !== 'string' ||
      body.fileNameB.trim().length === 0 ||
      body.fileNameB.length > 200
    ) {
      res.status(400).json({ verified: false, reasons: ['Invalid or missing fileNameA / fileNameB.'] });
      return;
    }

    if (!Array.isArray(body.itemsPreview) || body.itemsPreview.length > 100) {
      res.status(400).json({ verified: false, reasons: ['itemsPreview must be an array of at most 100 items.'] });
      return;
    }

    const releaseTag = typeof body.releaseTag === 'string' ? body.releaseTag.slice(0, 100) : '';
    const safeItems = body.itemsPreview.map((item) => ({
      method: typeof (item as { method?: unknown })?.method === 'string' ? (item as { method: string }).method.slice(0, 16) : 'GET',
      normalizedPath:
        typeof (item as { normalizedPath?: unknown })?.normalizedPath === 'string'
          ? (item as { normalizedPath: string }).normalizedPath.slice(0, 240)
          : '/',
    }));

    const verification = verifySanitizedDiffPayload({
      fileNameA: body.fileNameA,
      fileNameB: body.fileNameB,
      releaseTag,
      itemsPreview: safeItems,
    });

    if (!verification.ok) {
      res.status(422).json({
        verified: false,
        reasons: verification.reasons,
      });
      return;
    }

    const canonical = JSON.stringify({
      fileNameA: body.fileNameA.trim(),
      fileNameB: body.fileNameB.trim(),
      releaseTag,
      items: safeItems,
    });
    const { sha256, attestation } = computeDigestAndAttestation('diff-v1', canonical);

    res.json({
      verified: true,
      sha256,
      attestation,
      verifiedAt: new Date().toISOString(),
    });
  });

  router.post('/vault/verify-attestation', (req, res) => {
    const body = req.body as {
      domain?: unknown;
      sha256?: unknown;
      attestation?: unknown;
    };

    if (
      (body?.domain !== 'har-v1' && body?.domain !== 'diff-v1') ||
      typeof body?.sha256 !== 'string' ||
      typeof body?.attestation !== 'string' ||
      !HEX_64_RE.test(body.sha256) ||
      !HEX_64_RE.test(body.attestation)
    ) {
      res.status(400).json({
        valid: false,
        reasons: ['Expected domain ("har-v1" | "diff-v1"), 64-char hex sha256, and 64-char hex attestation.'],
      });
      return;
    }

    const expected = signAttestation(body.domain, body.sha256.toLowerCase());
    const valid = timingSafeHexEqual(expected, body.attestation);
    res.json({
      valid,
      domain: body.domain,
      attestationKeyConfigured: getAttestationKey().configured,
    });
  });

  // Clean JSON 404 for unknown /api/* routes (prevents falling through to SPA HTML)
  router.use((_req, res) => {
    res.status(404).json({ ok: false, error: 'API endpoint not found.' });
  });

  // Clean JSON error handler for malformed JSON (400) or oversized payloads (413)
  router.use((err: { status?: number; type?: string; message?: string }, _req: Request, res: Response, _next: NextFunction) => {
    const status = typeof err?.status === 'number' ? err.status : 500;
    if (err?.type === 'entity.too.large' || status === 413) {
      res.status(413).json({ verified: false, reasons: ['Payload exceeds the 4 MB server verification limit.'] });
      return;
    }
    if (status === 400) {
      res.status(400).json({ verified: false, reasons: ['Malformed JSON request body.'] });
      return;
    }
    res.status(500).json({ verified: false, reasons: ['Internal verification error.'] });
  });

  return router;
}
