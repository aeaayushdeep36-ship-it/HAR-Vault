import { describe, expect, it } from 'vitest';
import { sanitizeHarDocument } from '../src/engine/astSanitizer';
import { isSensitiveKeyName } from '../src/engine/detectors';
import {
  computeDiffDetail,
  computeHarDiff,
  recomputeDiffFromPairs,
} from '../src/engine/harDiff';
import { normalizeRoute } from '../src/engine/routeNormalizer';
import {
  DEFAULT_SANITIZE_OPTIONS,
  type HarDocument,
  type HarEntry,
  type WorkerProgress,
} from '../src/engine/types';

function makeEntry(overrides: Partial<HarEntry> = {}): HarEntry {
  return {
    startedDateTime: '2026-03-01T10:00:00.000Z',
    time: 42,
    request: {
      method: 'GET',
      url: 'https://api.example.test/v1/items',
      httpVersion: 'HTTP/2.0',
      cookies: [],
      headers: [{ name: 'Accept', value: 'application/json' }],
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
        size: 16,
        mimeType: 'application/json',
        text: '{"status":"ok"}',
      },
      redirectURL: '',
      headersSize: -1,
      bodySize: 16,
    },
    cache: {},
    timings: { send: 1, wait: 35, receive: 6 },
    ...overrides,
  };
}

function makeDoc(entries: HarEntry[], pages?: HarDocument['log']['pages']): HarDocument {
  return {
    log: {
      version: '1.2',
      creator: { name: 'HarVaultTest', version: '1.0' },
      ...(pages ? { pages } : {}),
      entries,
    },
  };
}

describe('HarVault Engine & Worker Overhaul', () => {
  it('preserves rawHar immutability and shares reference identity for untouched entries (copy-on-write)', () => {
    const cleanEntry = makeEntry({
      request: {
        method: 'GET',
        url: 'https://api.example.test/v1/health',
        httpVersion: 'HTTP/2.0',
        cookies: [],
        headers: [{ name: 'Accept', value: 'application/json' }],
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
          size: 15,
          mimeType: 'application/json',
          text: '{"healthy":true}',
        },
        redirectURL: '',
        headersSize: -1,
        bodySize: 15,
      },
    });

    const dirtyEntry = makeEntry({
      request: {
        method: 'POST',
        url: 'https://api.example.test/v1/charge',
        httpVersion: 'HTTP/2.0',
        cookies: [],
        headers: [
          {
            name: 'Authorization',
            value: `Bearer ${['sk', 'live', '51Nx9Q2K8mP4vR7tW3yB6cF1hJ0zL9'].join('_')}`,
          },
        ],
        queryString: [],
        headersSize: -1,
        bodySize: 0,
      },
    });

    const rawHar = makeDoc([cleanEntry, dirtyEntry]);
    const rawSnapshot = JSON.stringify(rawHar);

    const res = sanitizeHarDocument(rawHar, DEFAULT_SANITIZE_OPTIONS);

    // Raw HAR must never be mutated
    expect(JSON.stringify(rawHar)).toBe(rawSnapshot);
    // Clean entry shares exact object identity (copy-on-write)
    expect(res.sanitized.log.entries[0]).toBe(rawHar.log.entries[0]);
    // Dirty entry is cloned and redacted
    expect(res.sanitized.log.entries[1]).not.toBe(rawHar.log.entries[1]);
    expect(res.sanitized.log.entries[1].request.headers[0].value).toBe('Bearer <BEARER_1>');
    expect(res.audit.leakGate.residualLeaks).toHaveLength(0);
    expect(res.audit.parseParity.parityPercent).toBe(100);
  });

  it('sweeps Pass 2 echoes and verifies Pass 3 Leak Gate in _initiator stack frames and log.pages titles', () => {
    const leakedBearer = 'live_session_secret_9f8e7d6c5b4a3210fedcba987654';
    const entry0 = makeEntry({
      request: {
        method: 'GET',
        url: 'https://api.example.test/v1/me',
        httpVersion: 'HTTP/2.0',
        cookies: [],
        headers: [{ name: 'Authorization', value: `Bearer ${leakedBearer}` }],
        queryString: [],
        headersSize: -1,
        bodySize: 0,
      },
    });

    const entry1 = makeEntry({
      _initiator: {
        type: 'script',
        url: `https://app.example.test/assets/boot.js?ref=${leakedBearer}`,
        stack: {
          callFrames: [
            {
              functionName: 'bootCheckout',
              url: `https://app.example.test/checkout/${leakedBearer}/main.js`,
              lineNumber: 42,
            },
          ],
        },
      },
    });

    const doc = makeDoc([entry0, entry1], [
      {
        startedDateTime: '2026-03-01T10:00:00.000Z',
        id: 'page_1',
        title: `Dashboard — session ${leakedBearer}`,
        pageTimings: {},
      },
    ]);

    const res = sanitizeHarDocument(doc, DEFAULT_SANITIZE_OPTIONS);
    const outStr = JSON.stringify(res.sanitized);

    expect(outStr).not.toContain(leakedBearer);
    expect(res.sanitized.log.pages?.[0].title).toContain('<BEARER_1>');
    expect(decodeURIComponent(String(res.sanitized.log.entries[1]._initiator?.url ?? ''))).toContain('<BEARER_1>');
    const initiatorStack = res.sanitized.log.entries[1]._initiator?.stack as
      | { callFrames?: Array<{ url?: string }> }
      | undefined;
    expect(initiatorStack?.callFrames?.[0].url).toContain('<BEARER_1>');
    expect(res.audit.leakGate.residualLeaks).toHaveLength(0);
    expect(res.audit.parseParity.parityPercent).toBe(100);
  });

  it('detects unlabeled high-entropy secrets as ENTROPY while preserving UUIDs, SRI hashes, and URLs', () => {
    const unlabeledSecret = 'xK9mP2vQ7nR4tW8yB5cF1hJ6kL3zN0!@aB';
    const payload = {
      note: unlabeledSecret,
      correlationUuid: '550e8400-e29b-41d4-a716-446655440000',
      integrity: 'sha384-oqVuAfXRKap7fdgcCY5uykM6+R9GqQ8K/uxy9rx7HNQlGYl1kPzQho1wx4JwY8wC',
      timestamp: '2026-03-01T10:00:00.000Z',
      docsUrl: 'https://docs.example.test/guides/getting-started/v2',
    };

    const entry = makeEntry({
      response: {
        status: 200,
        statusText: 'OK',
        httpVersion: 'HTTP/2.0',
        cookies: [],
        headers: [{ name: 'Content-Type', value: 'application/json' }],
        content: {
          size: JSON.stringify(payload).length,
          mimeType: 'application/json',
          text: JSON.stringify(payload),
        },
        redirectURL: '',
        headersSize: -1,
        bodySize: JSON.stringify(payload).length,
      },
    });

    const res = sanitizeHarDocument(makeDoc([entry]), DEFAULT_SANITIZE_OPTIONS);
    const parsed = JSON.parse(res.sanitized.log.entries[0].response.content.text ?? '{}');

    expect(parsed.note).toBe('<ENTROPY_1>');
    expect(parsed.correlationUuid).toBe(payload.correlationUuid);
    expect(parsed.integrity).toBe(payload.integrity);
    expect(parsed.timestamp).toBe(payload.timestamp);
    expect(parsed.docsUrl).toBe(payload.docsUrl);
    expect(res.audit.leakGate.residualLeaks).toHaveLength(0);
  });

  it('skips binary and oversized static JS/CSS/HTML bodies safely without corrupting parity', () => {
    const bigJs = `/* bundle */\n${'const x = 1234567890;\n'.repeat(28_000)}`;
    const jsEntry = makeEntry({
      request: {
        method: 'GET',
        url: 'https://cdn.example.test/app.bundle.js',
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
        headers: [{ name: 'Content-Type', value: 'application/javascript' }],
        content: {
          size: bigJs.length,
          mimeType: 'application/javascript',
          text: bigJs,
        },
        redirectURL: '',
        headersSize: -1,
        bodySize: bigJs.length,
      },
    });

    const res = sanitizeHarDocument(makeDoc([jsEntry]), DEFAULT_SANITIZE_OPTIONS);
    expect(res.sanitized.log.entries[0]).toBe(jsEntry);
    expect(res.audit.parseParity.parityPercent).toBe(100);
    expect(res.audit.leakGate.residualLeaks).toHaveLength(0);
  });

  it('diffs query parameters and request JSON payloads, caches volatile recomputation, and supports leanTransfer', () => {
    const reqA = makeEntry({
      request: {
        method: 'POST',
        url: 'https://api.example.test/v1/orders/42?expand=items&mode=v1',
        httpVersion: 'HTTP/2.0',
        cookies: [],
        headers: [{ name: 'Content-Type', value: 'application/json' }],
        queryString: [
          { name: 'expand', value: 'items' },
          { name: 'mode', value: 'v1' },
        ],
        postData: {
          mimeType: 'application/json',
          text: JSON.stringify({
            currency: 'USD',
            amount: 1000,
            requestId: 'req-aaa-111',
          }),
        },
        headersSize: -1,
        bodySize: 64,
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
          text: JSON.stringify({ ok: true, timestamp: '2026-03-01T10:00:00Z' }),
        },
        redirectURL: '',
        headersSize: -1,
        bodySize: 64,
      },
    });

    const reqB = makeEntry({
      request: {
        method: 'POST',
        url: 'https://api.example.test/v1/orders/99?expand=items&mode=v2&dryRun=true',
        httpVersion: 'HTTP/2.0',
        cookies: [],
        headers: [{ name: 'Content-Type', value: 'application/json' }],
        queryString: [
          { name: 'expand', value: 'items' },
          { name: 'mode', value: 'v2' },
          { name: 'dryRun', value: 'true' },
        ],
        postData: {
          mimeType: 'application/json',
          text: JSON.stringify({
            currency: 'USD',
            amount: 2500,
            requestId: 'req-bbb-222',
          }),
        },
        headersSize: -1,
        bodySize: 64,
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
          text: JSON.stringify({ ok: true, timestamp: '2026-03-01T10:05:00Z' }),
        },
        redirectURL: '',
        headersSize: -1,
        bodySize: 64,
      },
    });

    const { summary, pairMap } = computeHarDiff(
      makeDoc([reqA]),
      makeDoc([reqB]),
      'baseline.har',
      'candidate.har',
      true,
    );

    expect(summary.matchedCount).toBe(1);
    expect(summary.items[0].normalizedPath).toBe('/v1/orders/:id');
    // Volatile timestamp ignored -> 0 response body changes
    expect(summary.items[0].bodyChanged).toBe(0);

    // Cached volatile toggle -> timestamp diff appears
    const withVolatile = recomputeDiffFromPairs(
      pairMap,
      {
        fileNameA: summary.fileNameA,
        fileNameB: summary.fileNameB,
        totalA: summary.totalA,
        totalB: summary.totalB,
        matchedCount: summary.matchedCount,
        statusRegressions: summary.statusRegressions,
      },
      false,
    );
    expect(withVolatile.items[0].bodyChanged).toBe(1);

    // Lean transfer omits entryA/entryB/bodyA/bodyB while preserving query & request JSON deltas
    const detail = computeDiffDetail(summary.items[0].id, pairMap, true, true);
    expect(detail.entryA).toBeNull();
    expect(detail.entryB).toBeNull();
    expect(detail.bodyA).toBeNull();
    expect(detail.bodyB).toBeNull();
    expect(detail.queryDiffs?.find((q) => q.name === 'mode')?.state).toBe('changed');
    expect(detail.queryDiffs?.find((q) => q.name === 'dryRun')?.state).toBe('added');
    expect(detail.requestBodyDelta).toBeTruthy();
    expect(JSON.stringify(detail.requestBodyDelta)).toContain('2500');
    expect(JSON.stringify(detail.requestBodyDelta)).not.toContain('req-bbb-222');
  });

  it('memoizes sensitive key checks and route normalization accurately', () => {
    expect(isSensitiveKeyName('access_token')).toBe(true);
    expect(isSensitiveKeyName('access_token')).toBe(true);
    expect(isSensitiveKeyName('displayName')).toBe(false);
    expect(isSensitiveKeyName('displayName')).toBe(false);

    const r1 = normalizeRoute('https://api.example.test/users/550e8400-e29b-41d4-a716-446655440000/orders/12345');
    const r2 = normalizeRoute('https://api.example.test/users/550e8400-e29b-41d4-a716-446655440000/orders/12345');
    expect(r1).toEqual(r2);
    expect(r1.normalizedPath).toBe('/users/:uuid/orders/:id');
  });

  it('sanitizes a 500-entry synthetic HAR with 100% parse parity, 0 leaks, and progress callbacks', () => {
    const sharedJwt =
      'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJ1c3JfNTAwIiwicm9sZSI6ImFkbWluIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c';
    const entries: HarEntry[] = [];
    for (let i = 0; i < 500; i++) {
      const hasSecret = i % 5 === 0;
      entries.push(
        makeEntry({
          request: {
            method: i % 2 === 0 ? 'GET' : 'POST',
            url: `https://api.example.test/v1/resources/${1000 + i}`,
            httpVersion: 'HTTP/2.0',
            cookies: [],
            headers: hasSecret
              ? [{ name: 'Authorization', value: `Bearer ${sharedJwt}` }]
              : [{ name: 'Accept', value: 'application/json' }],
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
              text: JSON.stringify({
                id: 1000 + i,
                ok: true,
                ...(hasSecret ? { echo: sharedJwt } : {}),
              }),
            },
            redirectURL: '',
            headersSize: -1,
            bodySize: 64,
          },
        }),
      );
    }

    const stages: WorkerProgress[] = [];
    const startedAt = performance.now();
    const res = sanitizeHarDocument(
      makeDoc(entries),
      DEFAULT_SANITIZE_OPTIONS,
      (p) => stages.push(p),
    );
    const elapsedMs = performance.now() - startedAt;

    expect(res.audit.parseParity.parityPercent).toBe(100);
    expect(res.audit.parseParity.devToolsCompatible).toBe(true);
    expect(res.audit.leakGate.residualLeaks).toHaveLength(0);
    expect(res.ledger.length).toBeGreaterThanOrEqual(1);
    expect(stages.length).toBeGreaterThanOrEqual(4);
    expect(stages[stages.length - 1]?.stage).toBe('Verified');
    expect(stages[stages.length - 1]?.percent).toBe(100);
    // 400 untouched entries share reference identity
    expect(res.sanitized.log.entries[1]).toBe(entries[1]);
    expect(res.sanitized.log.entries[0]).not.toBe(entries[0]);
    expect(elapsedMs).toBeLessThan(2500);
  });
});
