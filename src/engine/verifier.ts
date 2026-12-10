import { sanitizeHarDocument } from './astSanitizer.ts';
import { detectDeterministicSecrets } from './detectors.ts';
import type { HarDocument, SanitizeOptions } from './types.ts';

export interface ServerHarVerificationResult {
  ok: boolean;
  reasons: string[];
  entryCount: number;
  residualSecretsFound: number;
  parseParityPercent: number;
  devToolsCompatible: boolean;
}

export interface DiffPayloadToVerify {
  fileNameA: string;
  fileNameB: string;
  releaseTag?: string;
  itemsPreview: Array<{
    method: string;
    normalizedPath: string;
  }>;
}

export interface ServerDiffVerificationResult {
  ok: boolean;
  reasons: string[];
}

/**
 * Re-runs the full 3-pass AST sanitizer and Parse Parity / Leak Gate on an
 * already-sanitized HAR payload. Rejects any document that still contains raw
 * secrets, broken JSON parity, or DevTools incompatibility.
 */
export function verifyAlreadySanitizedHar(
  doc: HarDocument,
  options?: Partial<SanitizeOptions>,
): ServerHarVerificationResult {
  const reasons: string[] = [];

  if (!doc || typeof doc !== 'object' || !doc.log || !Array.isArray(doc.log.entries)) {
    return {
      ok: false,
      reasons: ['Invalid HAR 1.2 payload: missing log.entries array.'],
      entryCount: 0,
      residualSecretsFound: 0,
      parseParityPercent: 0,
      devToolsCompatible: false,
    };
  }

  const recheck = sanitizeHarDocument(doc, options);
  const residualSecretsFound = recheck.audit.totalSecretsRedacted;
  const parseParityPercent = recheck.audit.parseParity.parityPercent;
  const devToolsCompatible = recheck.audit.parseParity.devToolsCompatible;

  if (residualSecretsFound > 0) {
    reasons.push(
      `Server-side leak gate rejected payload: detected ${residualSecretsFound} unredacted secret(s) (${recheck.audit.uniqueSecrets} unique).`,
    );
  }
  if (parseParityPercent < 100) {
    reasons.push(
      `Server-side parity gate rejected payload: JSON parse parity is ${parseParityPercent.toFixed(1)}% (must be 100%).`,
    );
  }
  if (!devToolsCompatible) {
    reasons.push(
      `DevTools compatibility check failed: ${recheck.audit.parseParity.devToolsIssues.join('; ') || 'invalid HAR structure'}.`,
    );
  }
  if (!recheck.audit.leakGate.passed) {
    reasons.push(
      `Pass 3 residual leak scan failed (${recheck.audit.leakGate.residualLeaks.length} residual leak(s)).`,
    );
  }

  return {
    ok: reasons.length === 0,
    reasons,
    entryCount: doc.log.entries.length,
    residualSecretsFound,
    parseParityPercent,
    devToolsCompatible,
  };
}

/**
 * Verifies that a diff summary payload contains no raw secrets in filenames,
 * release tags, or normalized route paths before persisting to the Vault.
 */
export function verifySanitizedDiffPayload(
  payload: DiffPayloadToVerify,
): ServerDiffVerificationResult {
  const reasons: string[] = [];
  const candidates: Array<[string, string]> = [
    ['fileNameA', payload.fileNameA],
    ['fileNameB', payload.fileNameB],
  ];
  if (payload.releaseTag) {
    candidates.push(['releaseTag', payload.releaseTag]);
  }
  for (let i = 0; i < Math.min(payload.itemsPreview.length, 100); i++) {
    const item = payload.itemsPreview[i];
    candidates.push([`itemsPreview[${i}].normalizedPath`, item.normalizedPath]);
  }

  for (const [field, value] of candidates) {
    if (typeof value !== 'string') continue;
    const hits = detectDeterministicSecrets(value);
    if (hits.length > 0) {
      reasons.push(
        `Raw secret pattern (${hits[0].category}) detected in ${field}; sanitize before publishing.`,
      );
    }
  }

  return {
    ok: reasons.length === 0,
    reasons,
  };
}
