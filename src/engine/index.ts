/**
 * @harvault/engine — Pure TypeScript, zero-DOM HAR AST sanitization,
 * differential analysis, route normalization, and zero-knowledge verification engine.
 */
export {
  sanitizeHarDocument,
  sanitizeHarDocument as sanitizeHar,
  discoverSecretsInShard,
  mergeShardDiscoveries,
  applyAndVerifyShard,
  assembleShardedSanitizeResult,
  SanitizeCancelledError,
  type SanitizeEngineResult,
} from './astSanitizer.ts';
export {
  computeHarDiff,
  recomputeDiffFromPairs,
  computeDiffDetail,
  stripVolatileFields,
  countJsondiffpatchDelta,
  type DiffCounts,
  type DiffPair,
} from './harDiff.ts';
export {
  detectDeterministicSecrets,
  isAllowlistedValue,
  isSensitiveHeaderName,
  isSensitiveKeyName,
  shannonEntropy,
  compileSafeCustomRegexes,
} from './detectors.ts';
export {
  captureJsonParitySnapshot,
  verifyParseParityAndLeaks,
  validateDevToolsCompatibility,
  decodeBase64ToUtf8,
  encodeUtf8ToBase64,
  type BodyParityRecord,
} from './parseParityGate.ts';
export { normalizeRoute } from './routeNormalizer.ts';
export {
  verifyAlreadySanitizedHar,
  verifySanitizedDiffPayload,
  type ServerHarVerificationResult,
  type ServerDiffVerificationResult,
  type DiffPayloadToVerify,
} from './verifier.ts';
export * from './types.ts';
