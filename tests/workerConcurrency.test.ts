import { describe, expect, it } from 'vitest';
import {
  applyAndVerifyShard,
  assembleShardedSanitizeResult,
  discoverSecretsInShard,
  mergeShardDiscoveries,
  SanitizeCancelledError,
  sanitizeHarDocument,
} from '../src/engine/astSanitizer';
import {
  DEFAULT_SANITIZE_OPTIONS,
  type HarDocument,
  type HarEntry,
  type ShardApplyResult,
  type ShardDiscoveryRecord,
} from '../src/engine/types';
import { buildDemoCartridge01 } from '../src/fixtures/bundledDemo';
import {
  DEFAULT_PREVIEW_CHAR_LIMIT,
  formatEntryPayloadInWorker,
  LatestWinsCoalescer,
  trimEntryBodyForIpc,
} from '../src/worker/ipcHelpers';

function runShardedPipelineInMemory(doc: HarDocument, shardCount: number) {
  const entries = doc.log.entries;
  const chunkSize = Math.ceil(entries.length / shardCount);
  const slices: Array<{ startIndex: number; entries: HarEntry[] }> = [];
  for (let start = 0; start < entries.length; start += chunkSize) {
    slices.push({
      startIndex: start,
      entries: entries.slice(start, Math.min(entries.length, start + chunkSize)),
    });
  }

  const discoveries: ShardDiscoveryRecord[][] = slices.map((s) =>
    discoverSecretsInShard(s.entries, s.startIndex, DEFAULT_SANITIZE_OPTIONS),
  );

  const seedSpec = mergeShardDiscoveries(
    discoveries,
    doc.log.pages,
    DEFAULT_SANITIZE_OPTIONS,
  );

  const shardResults: ShardApplyResult[] = slices.map((s) =>
    applyAndVerifyShard(s.entries, s.startIndex, seedSpec, DEFAULT_SANITIZE_OPTIONS),
  );

  return assembleShardedSanitizeResult(
    doc,
    seedSpec,
    shardResults,
    DEFAULT_SANITIZE_OPTIONS,
  );
}

describe('Worker Concurrency, Sharding, Cancellation & IPC Optimization', () => {
  it('produces bit-for-bit identical sanitized output and deterministic ledger across 4 parallel shards on Demo 01', () => {
    const demo = buildDemoCartridge01();
    const single = sanitizeHarDocument(demo, DEFAULT_SANITIZE_OPTIONS);
    const sharded = runShardedPipelineInMemory(demo, 4);

    expect(sharded.sanitized).toEqual(single.sanitized);
    expect(sharded.ledger).toEqual(single.ledger);
    expect(sharded.audit.parseParity.parityPercent).toBe(100);
    expect(sharded.audit.parseParity.devToolsCompatible).toBe(true);
    expect(sharded.audit.leakGate.passed).toBe(true);
    expect(sharded.audit.leakGate.residualLeaks).toHaveLength(0);
    expect(sharded.audit.totalSecretsRedacted).toBe(single.audit.totalSecretsRedacted);
  });

  it('catches cross-shard echoes from shard 0 inside shard 3 and page titles across 320 entries', () => {
    const crossShardSecret = 'cross_shard_bearer_99887766554433221100aabbcc';
    const entries: HarEntry[] = [];
    for (let i = 0; i < 320; i++) {
      const isOrigin = i === 0;
      const isEchoInLastShard = i === 305;
      entries.push({
        startedDateTime: '2026-03-01T10:00:00.000Z',
        time: 25,
        request: {
          method: 'GET',
          url: `https://api.example.test/v1/items/${i}`,
          httpVersion: 'HTTP/2.0',
          cookies: [],
          headers: isOrigin
            ? [{ name: 'Authorization', value: `Bearer ${crossShardSecret}` }]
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
              idx: i,
              ...(isEchoInLastShard
                ? { debugContext: `request trace echoed ${crossShardSecret} in footer` }
                : {}),
            }),
          },
          redirectURL: '',
          headersSize: -1,
          bodySize: 64,
        },
        cache: {},
        timings: { send: 1, wait: 20, receive: 4 },
      });
    }

    const doc: HarDocument = {
      log: {
        version: '1.2',
        creator: { name: 'HarVaultTest', version: '1.0' },
        pages: [
          {
            startedDateTime: '2026-03-01T10:00:00.000Z',
            id: 'p1',
            title: `Session ${crossShardSecret}`,
            pageTimings: {},
          },
        ],
        entries,
      },
    };

    const single = sanitizeHarDocument(doc, DEFAULT_SANITIZE_OPTIONS);
    const sharded = runShardedPipelineInMemory(doc, 4);

    expect(JSON.stringify(sharded.sanitized)).not.toContain(crossShardSecret);
    expect(sharded.sanitized.log.entries[305].response.content.text).toContain('<BEARER_1>');
    expect(sharded.sanitized.log.pages?.[0].title).toContain('<BEARER_1>');
    expect(sharded.sanitized).toEqual(single.sanitized);
    expect(sharded.ledger).toEqual(single.ledger);
    expect(sharded.audit.leakGate.passed).toBe(true);
    expect(sharded.audit.parseParity.parityPercent).toBe(100);
  });

  it('aborts sanitization cooperatively when shouldCancel triggers mid-pass', () => {
    const demo = buildDemoCartridge01();
    let checks = 0;
    expect(() =>
      sanitizeHarDocument(demo, DEFAULT_SANITIZE_OPTIONS, undefined, () => {
        checks++;
        return checks >= 3;
      }),
    ).toThrow(SanitizeCancelledError);
  });

  it('unconditionally trims request/response body text for IPC while preserving metadata and truncating huge previews', () => {
    const bigPayload = JSON.stringify({ blob: 'A'.repeat(DEFAULT_PREVIEW_CHAR_LIMIT + 50_000) });
    const entry: HarEntry = {
      startedDateTime: '2026-03-01T10:00:00.000Z',
      time: 33,
      request: {
        method: 'POST',
        url: 'https://api.example.test/v1/upload',
        httpVersion: 'HTTP/2.0',
        cookies: [{ name: 'sid', value: '<COOKIE_1>' }],
        headers: [{ name: 'Content-Type', value: 'application/json' }],
        queryString: [],
        postData: { mimeType: 'application/json', text: '{"hello":"world"}' },
        headersSize: -1,
        bodySize: 17,
      },
      response: {
        status: 200,
        statusText: 'OK',
        httpVersion: 'HTTP/2.0',
        cookies: [],
        headers: [{ name: 'Content-Type', value: 'application/json' }],
        content: {
          size: bigPayload.length,
          mimeType: 'application/json',
          text: bigPayload,
        },
        redirectURL: '',
        headersSize: -1,
        bodySize: bigPayload.length,
      },
      cache: {},
      timings: { send: 1, wait: 25, receive: 7 },
    };

    const trimmed = trimEntryBodyForIpc(entry);
    // Original entry is untouched
    expect(entry.request.postData?.text).toBe('{"hello":"world"}');
    expect(entry.response.content.text).toBe(bigPayload);
    // IPC entry has empty body strings but retains headers, cookies, mimeType, and sizes
    expect(trimmed.request.postData?.text).toBe('');
    expect(trimmed.response.content.text).toBe('');
    expect(trimmed.request.headers).toEqual(entry.request.headers);
    expect(trimmed.request.cookies).toEqual(entry.request.cookies);
    expect(trimmed.response.content.size).toBe(bigPayload.length);

    // Worker-side formatting truncates preview by default and returns full body on demand
    const preview = formatEntryPayloadInWorker(entry, false);
    expect(preview.truncated).toBe(true);
    expect(preview.text.length).toBe(DEFAULT_PREVIEW_CHAR_LIMIT);
    expect(preview.totalChars).toBeGreaterThan(DEFAULT_PREVIEW_CHAR_LIMIT);

    const full = formatEntryPayloadInWorker(entry, true);
    expect(full.truncated).toBe(false);
    expect(full.text.length).toBe(full.totalChars);
    expect(full.text).toContain('"hello": "world"');
  });

  it('coalesces bursts of rapid overlapping reSanitize calls to latest-wins', async () => {
    const executed: number[] = [];
    const coalescer = new LatestWinsCoalescer<number, string>(async (n) => {
      executed.push(n);
      await new Promise((r) => setTimeout(r, 15));
      return `done-${n}`;
    });

    const p1 = coalescer.enqueue(1);
    const p2 = coalescer.enqueue(2);
    const p3 = coalescer.enqueue(3);
    const p4 = coalescer.enqueue(4);
    const p5 = coalescer.enqueue(5);

    const [r1, r2, r3, r4, r5] = await Promise.all([p1, p2, p3, p4, p5]);

    // Only call 1 (already running) and call 5 (latest) should actually run
    expect(executed).toEqual([1, 5]);
    expect(r1.coalesced).toBe(true);
    expect(r2.coalesced).toBe(true);
    expect(r3.coalesced).toBe(true);
    expect(r4.coalesced).toBe(true);
    expect(r5).toEqual({ coalesced: false, result: 'done-5' });
  });
});
