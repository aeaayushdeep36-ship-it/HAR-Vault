import { describe, expect, it } from 'vitest';
import { sanitizeHarDocument } from '../src/engine/astSanitizer';
import { computeDiffDetail, computeHarDiff } from '../src/engine/harDiff';
import { normalizeRoute } from '../src/engine/routeNormalizer';
import {
  buildDemoCartridge01,
  buildDemoCartridge02,
  DEMO_CARTRIDGE_02_NAMES,
  harToArrayBuffer,
} from '../src/fixtures/bundledDemo';

describe('HarVault Route Normalizer, Diff Engine & Demo Cartridges', () => {
  it('normalizes UUIDs, ObjectIds, integers, prefixed IDs, and high-entropy slugs', () => {
    expect(
      normalizeRoute('https://api.acme.dev/v1/orders/84921/items/550e8400-e29b-41d4-a716-446655440000')
        .normalizedPath,
    ).toBe('/v1/orders/:id/items/:uuid');
    expect(
      normalizeRoute('https://api.acme.dev/v1/checkout/sessions/cs_live_a1b2c3d4e5f6/confirm')
        .normalizedPath,
    ).toBe('/v1/checkout/sessions/:prefixedId/confirm');
    expect(
      normalizeRoute('https://api.acme.dev/v1/docs/507f1f77bcf86cd799439011')
        .normalizedPath,
    ).toBe('/v1/docs/:objectId');
  });

  it('sanitizes Demo Cartridge 01 with 100% parse parity, 0 residual leaks, and cross-request JWT correlation', () => {
    const doc = buildDemoCartridge01();
    expect(doc.log.entries).toHaveLength(16);
    const res = sanitizeHarDocument(doc);
    expect(res.audit.parseParity.parityPercent).toBe(100);
    expect(res.audit.parseParity.devToolsCompatible).toBe(true);
    expect(res.audit.leakGate.passed).toBe(true);
    expect(res.audit.uniqueSecrets).toBeGreaterThanOrEqual(4);

    const jwtLedger = res.ledger.find((l) => l.category === 'JWT');
    expect(jwtLedger).toBeDefined();
    expect(jwtLedger!.entryIndices.length).toBeGreaterThanOrEqual(6);
  });

  it('aligns Demo Cartridge 02 routes, flags 2 status regressions, and filters volatile fields', () => {
    const { a, b } = buildDemoCartridge02();
    const { summary, pairMap } = computeHarDiff(
      a,
      b,
      DEMO_CARTRIDGE_02_NAMES.a,
      DEMO_CARTRIDGE_02_NAMES.b,
      true,
    );

    expect(summary.totalA).toBe(12);
    expect(summary.totalB).toBe(12);
    expect(summary.matchedCount).toBe(12);
    expect(summary.statusRegressions).toBe(2);

    const healthItem = summary.items.find((i) => i.normalizedPath === '/v1/health');
    expect(healthItem).toBeDefined();
    expect(healthItem!.bodyChanged).toBe(0);

    const healthWithVolatile = computeDiffDetail(healthItem!.id, pairMap, false);
    expect(healthWithVolatile.bodyDelta).not.toBeNull();
    const healthWithoutVolatile = computeDiffDetail(healthItem!.id, pairMap, true);
    expect(healthWithoutVolatile.bodyDelta).toBeNull();

    const confirmItem = summary.items.find(
      (i) => i.normalizedPath === '/v1/checkout/sessions/:prefixedId/confirm',
    );
    expect(confirmItem?.statusA).toBe(200);
    expect(confirmItem?.statusB).toBe(500);
    expect(confirmItem?.latencyDeltaMs).toBe(340);

    const buf = harToArrayBuffer(a);
    expect(buf.byteLength).toBeGreaterThan(500);
  });
});
