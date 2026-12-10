import * as Comlink from 'comlink';
import type {
  DecodedShardPlan,
  DiffSessionSummary,
  EntryDetail,
  FormattedEntryBodyResult,
  HarDiffDetail,
  HarWorkerApi,
  SanitizeOptions,
  SanitizeSessionSummary,
  TortureCaseResult,
  WorkerProgress,
} from '../engine/types';
import { LatestWinsCoalescer } from './ipcHelpers';

export const SHARD_ENTRY_THRESHOLD = 160;

interface ManagedWorker {
  raw: Worker;
  proxy: Comlink.Remote<HarWorkerApi>;
}

function spawnHarWorker(): ManagedWorker {
  const raw = new Worker(new URL('./har.worker.ts', import.meta.url), {
    type: 'module',
  });
  return { raw, proxy: Comlink.wrap<HarWorkerApi>(raw) };
}

function computePoolSize(): number {
  const cores =
    typeof navigator !== 'undefined' && typeof navigator.hardwareConcurrency === 'number'
      ? navigator.hardwareConcurrency
      : 2;
  return Math.max(2, Math.min(4, cores));
}

export class WorkerAbortedError extends Error {
  constructor(message = 'Worker operation cancelled') {
    super(message);
    this.name = 'WorkerAbortedError';
  }
}

/**
 * Manages a reusable pool of HarVault Web Workers:
 * - Parallelizes Diff (baseline + candidate) with direct worker-to-worker MessageChannel transfer
 * - Shards large single-file captures (>= 160 entries) across multiple workers for Pass 1 & Pass 2+3
 * - Coalesces rapid overlapping reSanitize option toggles (latest-wins)
 * - Supports monotonic stale-response guards and immediate cancellation via worker respawn
 * - Releases all retained HAR buffers across every worker on clearSession()
 */
export class HarWorkerClient {
  private primary: ManagedWorker;
  private helpers: ManagedWorker[] = [];
  private readonly maxPoolSize: number;

  private sanitizeSeq = 0;
  private detailSeq = 0;
  private diffSeq = 0;
  private diffDetailSeq = 0;
  private activeLongOps = 0;

  private reSanitizeCoalescer: LatestWinsCoalescer<
    {
      options: Partial<SanitizeOptions>;
      onProgress?: (progress: WorkerProgress) => void;
    },
    SanitizeSessionSummary
  >;

  constructor() {
    this.maxPoolSize = computePoolSize();
    this.primary = spawnHarWorker();
    this.reSanitizeCoalescer = new LatestWinsCoalescer(({ options, onProgress }) =>
      this.executeReSanitize(options, onProgress),
    );
  }

  private ensureHelperWorkers(neededHelpers: number): ManagedWorker[] {
    const target = Math.min(this.maxPoolSize - 1, Math.max(0, neededHelpers));
    while (this.helpers.length < target) {
      this.helpers.push(spawnHarWorker());
    }
    return this.helpers.slice(0, target);
  }

  private async runShardedPipeline(
    plan: DecodedShardPlan,
    options: Partial<SanitizeOptions>,
    onProgress?: (progress: WorkerProgress) => void,
    seqGuard?: () => boolean,
  ): Promise<SanitizeSessionSummary> {
    const startedAt = performance.now();
    const helpers = this.ensureHelperWorkers(plan.helperSlices.length);
    const totalWorkers = 1 + helpers.length;

    onProgress?.({
      stage: `Pass 1 · Parallel AST harvest (${totalWorkers} workers)`,
      percent: 18,
    });

    const pass1Promises = [
      this.primary.proxy.runPrimaryShardPass1(plan.primaryEndIndex, options),
      ...plan.helperSlices.map((slice, idx) =>
        helpers[idx].proxy.runHelperShardPass1(slice.entries, slice.startIndex, options),
      ),
    ];

    const shardDiscoveries = await Promise.all(pass1Promises);
    if (seqGuard?.()) throw new WorkerAbortedError();

    onProgress?.({
      stage: 'Merging canonical secret vault',
      percent: 48,
    });

    const seedSpec = await this.primary.proxy.buildShardSeedSpec(shardDiscoveries, options);
    if (seqGuard?.()) throw new WorkerAbortedError();

    onProgress?.({
      stage: `Pass 2 & 3 · Parallel AC sweep + parity (${totalWorkers} workers)`,
      percent: 62,
    });

    const pass2Promises = [
      this.primary.proxy.runPrimaryShardPass2(plan.primaryEndIndex, seedSpec, options),
      ...plan.helperSlices.map((_slice, idx) =>
        helpers[idx].proxy.runHelperShardPass2(seedSpec, options),
      ),
    ];

    const shardResults = await Promise.all(pass2Promises);
    if (seqGuard?.()) throw new WorkerAbortedError();

    onProgress?.({
      stage: 'Assembling verified HAR',
      percent: 92,
    });

    const summary = await this.primary.proxy.assembleShardedSession(
      seedSpec,
      shardResults,
      options,
      Math.max(0, performance.now() - startedAt),
    );
    onProgress?.({ stage: 'Verified', percent: 100 });
    return summary;
  }

  async ingestAndSanitize(
    buffer: ArrayBuffer,
    fileName: string,
    options: Partial<SanitizeOptions>,
    onProgress?: (progress: WorkerProgress) => void,
  ): Promise<{ summary: SanitizeSessionSummary; stale: boolean }> {
    const seq = ++this.sanitizeSeq;
    this.reSanitizeCoalescer.cancelAll();
    this.activeLongOps++;

    try {
      onProgress?.({ stage: 'Decoding HAR JSON', percent: 5 });
      const plan = await this.primary.proxy.decodeForShardedSanitize(
        Comlink.transfer(buffer, [buffer]),
        fileName,
        this.maxPoolSize,
        SHARD_ENTRY_THRESHOLD,
      );

      if (seq !== this.sanitizeSeq) {
        return { summary: null as unknown as SanitizeSessionSummary, stale: true };
      }

      if (plan.helperSlices.length > 0) {
        const summary = await this.runShardedPipeline(
          plan,
          options,
          onProgress,
          () => seq !== this.sanitizeSeq,
        );
        return { summary, stale: seq !== this.sanitizeSeq };
      }

      const progressProxy = onProgress ? Comlink.proxy(onProgress) : undefined;
      const summary = await this.primary.proxy.reSanitize(options, progressProxy);
      return { summary, stale: seq !== this.sanitizeSeq };
    } finally {
      this.activeLongOps = Math.max(0, this.activeLongOps - 1);
    }
  }

  private async executeReSanitize(
    options: Partial<SanitizeOptions>,
    onProgress?: (progress: WorkerProgress) => void,
  ): Promise<SanitizeSessionSummary> {
    const seq = ++this.sanitizeSeq;
    this.activeLongOps++;
    try {
      const plan = await this.primary.proxy.prepareReSanitizeShardPlan(
        this.maxPoolSize,
        SHARD_ENTRY_THRESHOLD,
      );
      if (seq !== this.sanitizeSeq) {
        throw new WorkerAbortedError();
      }
      if (plan.helperSlices.length > 0) {
        return await this.runShardedPipeline(
          plan,
          options,
          onProgress,
          () => seq !== this.sanitizeSeq,
        );
      }
      const progressProxy = onProgress ? Comlink.proxy(onProgress) : undefined;
      return await this.primary.proxy.reSanitize(options, progressProxy);
    } finally {
      this.activeLongOps = Math.max(0, this.activeLongOps - 1);
    }
  }

  async reSanitize(
    options: Partial<SanitizeOptions>,
    onProgress?: (progress: WorkerProgress) => void,
  ): Promise<{ summary: SanitizeSessionSummary | null; stale: boolean }> {
    const outcome = await this.reSanitizeCoalescer.enqueue({ options, onProgress });
    if (outcome.coalesced) {
      return { summary: null, stale: true };
    }
    return { summary: outcome.result, stale: false };
  }

  async getEntryDetail(
    index: number,
    includeFullBody = false,
  ): Promise<{ detail: EntryDetail; stale: boolean }> {
    const seq = ++this.detailSeq;
    const detail = await this.primary.proxy.getEntryDetail(index, includeFullBody);
    return { detail, stale: seq !== this.detailSeq };
  }

  async getFormattedEntryBody(
    index: number,
    raw: boolean,
    includeFullBody = false,
  ): Promise<FormattedEntryBodyResult> {
    return this.primary.proxy.getFormattedEntryBody(index, raw, includeFullBody);
  }

  async exportSanitizedHar(pretty = false, compressGzip = false): Promise<Blob> {
    return this.primary.proxy.exportSanitizedHar(pretty, compressGzip);
  }

  async ingestDiffParallel(
    bufA: ArrayBuffer,
    nameA: string,
    bufB: ArrayBuffer,
    nameB: string,
    useSanitized: boolean,
    ignoreVolatile: boolean,
    options: Partial<SanitizeOptions>,
    onProgress?: (progress: WorkerProgress) => void,
  ): Promise<{ summary: DiffSessionSummary; stale: boolean }> {
    const seq = ++this.diffSeq;
    this.activeLongOps++;

    try {
      const [helper] = this.ensureHelperWorkers(1);
      onProgress?.({ stage: 'Parallel worker sanitize (A + B)', percent: 20 });

      const baselineProgress = onProgress
        ? Comlink.proxy((p: WorkerProgress) => {
            onProgress({
              stage: `Parallel sanitize · ${p.stage}`,
              percent: Math.min(75, 15 + Math.round(p.percent * 0.6)),
            });
          })
        : undefined;

      if (typeof MessageChannel !== 'undefined') {
        // Zero-main-thread-copy path: Worker B streams sanitized candidate directly to Worker A
        const channel = new MessageChannel();

        const [baselineResult] = await Promise.all([
          this.primary.proxy.prepareDiffBaseline(
            Comlink.transfer(bufA, [bufA]),
            useSanitized,
            options,
            baselineProgress,
          ),
          helper.proxy.sanitizeBufferAndPostToPort(
            Comlink.transfer(bufB, [bufB]),
            useSanitized,
            options,
            Comlink.transfer(channel.port2, [channel.port2]),
          ),
        ]);

        if (seq !== this.diffSeq || !baselineResult) {
          channel.port1.close();
          return { summary: null as unknown as DiffSessionSummary, stale: true };
        }

        onProgress?.({ stage: 'Aligning routes & diffing ASTs', percent: 84 });
        const summary = await this.primary.proxy.completeDiffFromPort(
          nameA,
          nameB,
          ignoreVolatile,
          Comlink.transfer(channel.port1, [channel.port1]),
        );
        onProgress?.({ stage: 'Diff ready', percent: 100 });
        return { summary, stale: seq !== this.diffSeq };
      }

      // Fallback when MessageChannel is unavailable
      const [docA, docB] = await Promise.all([
        this.primary.proxy.sanitizeBufferForDiff(
          Comlink.transfer(bufA, [bufA]),
          useSanitized,
          options,
        ),
        helper.proxy.sanitizeBufferForDiff(
          Comlink.transfer(bufB, [bufB]),
          useSanitized,
          options,
        ),
      ]);

      onProgress?.({ stage: 'Aligning routes & diffing ASTs', percent: 84 });
      const summary = await this.primary.proxy.ingestPreSanitizedDiff(
        docA,
        nameA,
        docB,
        nameB,
        ignoreVolatile,
      );
      onProgress?.({ stage: 'Diff ready', percent: 100 });
      return { summary, stale: seq !== this.diffSeq };
    } finally {
      this.activeLongOps = Math.max(0, this.activeLongOps - 1);
    }
  }

  async reDiff(
    ignoreVolatile: boolean,
  ): Promise<{ summary: DiffSessionSummary; stale: boolean }> {
    const seq = ++this.diffSeq;
    const summary = await this.primary.proxy.reDiff(ignoreVolatile);
    return { summary, stale: seq !== this.diffSeq };
  }

  async getDiffDetail(
    itemId: string,
    ignoreVolatile: boolean,
  ): Promise<{ detail: HarDiffDetail; stale: boolean }> {
    const seq = ++this.diffDetailSeq;
    const detail = await this.primary.proxy.getDiffDetail(itemId, ignoreVolatile);
    return { detail, stale: seq !== this.diffDetailSeq };
  }

  async runTortureSuite(): Promise<TortureCaseResult[]> {
    return this.primary.proxy.runTortureSuite();
  }

  /**
   * Immediately aborts any in-flight heavy worker job by invalidating all
   * monotonic request sequences and respawning busy workers so blocked CPU
   * work terminates instantly without freezing subsequent interactions.
   */
  cancelActiveWork(): void {
    this.sanitizeSeq++;
    this.detailSeq++;
    this.diffSeq++;
    this.diffDetailSeq++;
    this.reSanitizeCoalescer.cancelAll();

    if (this.activeLongOps > 0) {
      this.primary.raw.terminate();
      this.primary = spawnHarWorker();
      for (const h of this.helpers) {
        h.raw.terminate();
      }
      this.helpers = [];
      this.activeLongOps = 0;
    }
  }

  async clearSession(): Promise<void> {
    this.cancelActiveWork();
    await Promise.all([
      this.primary.proxy.clearSession(),
      ...this.helpers.map((h) => h.proxy.clearSession()),
    ]);
  }

  dispose(): void {
    this.reSanitizeCoalescer.cancelAll();
    this.primary.raw.terminate();
    for (const h of this.helpers) {
      h.raw.terminate();
    }
    this.helpers = [];
  }
}
