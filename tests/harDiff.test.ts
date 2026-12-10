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
    expect(confirmItem?.queryChanges).toBe(2);
    expect(confirmItem?.requestBodyChanges).toBe(2);

    // Unchanged identical response text skips JSON parsing via lazy fast-path
    const telemetryItem = summary.items.find((i) => i.normalizedPath === '/v1/telemetry');
    const telemetryPair = pairMap.get(telemetryItem!.id);
    expect(telemetryPair?.bodyParsed).toBeUndefined();
    expect(telemetryPair?.hasStrippedBodyDiff).toBe(true);
    expect(telemetryItem?.bodyAdded).toBe(0);
    expect(telemetryItem?.bodyChanged).toBe(0);
    expect(telemetryItem?.bodyRemoved).toBe(0);

    // Rendered jsondiffpatch delta counts match summary item counts 100%
    const confirmDetail = computeDiffDetail(confirmItem!.id, pairMap, true, true);
    expect(confirmDetail.bodyDelta).not.toBeNull();
    expect(confirmDetail.requestBodyDelta).not.toBeNull();
    expect(confirmDetail.queryDiffs?.filter((q) => q.state !== 'unchanged')).toHaveLength(2);

    const buf = harToArrayBuffer(a);
    expect(buf.byteLength).toBeGreaterThan(500);
  });

  it('diffs form-urlencoded request bodies and caches volatile/raw deltas consistently', () => {
    const mkDoc = (formBody: string, query: string) => ({
      log: {
        version: '1.2',
        creator: { name: 'Test', version: '1.0' },
        entries: [
          {
            startedDateTime: '2026-03-01T10:00:00.000Z',
            time: 30,
            request: {
              method: 'POST',
              url: `https://api.acme.dev/v1/submit?${query}`,
              httpVersion: 'HTTP/2.0',
              cookies: [],
              headers: [{ name: 'Content-Type', value: 'application/x-www-form-urlencoded' }],
              queryString: [],
              postData: {
                mimeType: 'application/x-www-form-urlencoded',
                text: formBody,
              },
              headersSize: -1,
              bodySize: formBody.length,
            },
            response: {
              status: 200,
              statusText: 'OK',
              httpVersion: 'HTTP/2.0',
              cookies: [],
              headers: [{ name: 'Content-Type', value: 'application/json' }],
              content: {
                size: 16,
                mimeType: 'application/json',
                text: '{"ok":true}',
              },
              redirectURL: '',
              headersSize: -1,
              bodySize: 16,
            },
            cache: {},
            timings: { send: 1, wait: 25, receive: 4 },
          },
        ],
      },
    });

    const { summary, pairMap } = computeHarDiff(
      mkDoc('plan=starter&seats=3', 'env=staging&dryRun=1'),
      mkDoc('plan=pro&seats=3&coupon=SAVE20', 'env=prod'),
      'a.har',
      'b.har',
      true,
    );

    expect(summary.items[0].queryChanges).toBe(2);
    expect(summary.items[0].requestBodyChanges).toBe(2);
    const detail = computeDiffDetail(summary.items[0].id, pairMap, true, true);
    expect(JSON.stringify(detail.requestBodyDelta)).toContain('SAVE20');
    expect(detail.queryDiffs?.find((q) => q.name === 'dryRun')?.state).toBe('removed');
    expect(detail.queryDiffs?.find((q) => q.name === 'env')?.state).toBe('changed');
  });

  it('sanitizes standalone non-URL secrets in log.pages[].title and respects ENTROPY fallback when JSON_SECRET is disabled', () => {
    const standaloneKey = ['sk', 'live', '51PageTitleSecret9988776655443322'].join('_');
    const sensitiveEntropyVal = '9aK3mP7vQ2nR8tW4yB6cF1hJ0zL5xD';
    const doc = {
      log: {
        version: '1.2',
        creator: { name: 'Test', version: '1.0' },
        pages: [
          {
            startedDateTime: '2026-03-01T10:00:00.000Z',
            id: 'page_1',
            title: `Billing Console — Key ${standaloneKey}`,
            pageTimings: {},
          },
        ],
        entries: [
          {
            startedDateTime: '2026-03-01T10:00:00.000Z',
            time: 18,
            request: {
              method: 'POST',
              url: 'https://api.acme.dev/v1/cfg?opaque=xK9mP2vQ7nR4tW8yB5cF1hJ6kL3zN0!@',
              httpVersion: 'HTTP/2.0',
              cookies: [],
              headers: [],
              queryString: [],
              headersSize: -1,
              bodySize: 0,
            },
            response: {
              status: 200,
              statusText: 'OK',
              httpVersion: 'HTTP/2.0',
              cookies: [],
              headers: [{ name: 'Content-Type', value: 'application/json' }],
              content: {
                size: 64,
                mimeType: 'application/json',
                text: JSON.stringify({ api_secret: sensitiveEntropyVal }),
              },
              redirectURL: '',
              headersSize: -1,
              bodySize: 64,
            },
            cache: {},
            timings: { send: 1, wait: 15, receive: 2 },
          },
        ],
      },
    };

    const res = sanitizeHarDocument(doc, {
      enabledCategories: {
        JWT: true,
        COOKIE: true,
        BEARER: true,
        API_KEY: true,
        QUERY_SECRET: true,
        JSON_SECRET: false,
        ENTROPY: true,
        URL_USERINFO: true,
        CUSTOM: true,
      },
    });

    expect(res.sanitized.log.pages?.[0].title).not.toContain(standaloneKey);
    expect(res.sanitized.log.pages?.[0].title).toContain('<API_KEY_1>');
    expect(decodeURIComponent(res.sanitized.log.entries[0].request.url)).toContain('<ENTROPY_');
    expect(res.sanitized.log.entries[0].response.content.text).toContain('<ENTROPY_');
    expect(res.audit.leakGate.passed).toBe(true);
    expect(res.audit.parseParity.parityPercent).toBe(100);
  });
});
