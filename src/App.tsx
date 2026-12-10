import { lazy, Suspense, useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { CalibrationBay } from './components/CalibrationBay';
import { DeclassificationDeck } from './components/DeclassificationDeck';
import { InstrumentHeader, type BenchMode } from './components/InstrumentHeader';
import {
  filterEntrySummaries,
  PatchbayRequestList,
} from './components/PatchbayRequestList';
import { computeNextDiffId, computeNextFilteredIndex } from './components/perfHelpers';
import { VaultErrorBoundary } from './components/VaultErrorBoundary';
import { exportSanitizedHarFile, type HarExportFormat } from './utils/exportHar';
import type { DiffReportRecord, VaultSnapshotRecord } from './vault/vaultService';
import {
  DEFAULT_SANITIZE_OPTIONS,
  type DiffSessionSummary,
  type EntryDetail,
  type FormattedEntryBodyResult,
  type HarDiffDetail,
  type HarDocument,
  type SanitizeOptions,
  type SanitizeSessionSummary,
  type SecretCategory,
  type TortureCaseResult,
  type WorkerProgress,
} from './engine/types';
import {
  buildDemoCartridge01,
  buildDemoCartridge02,
  DEMO_CARTRIDGE_01_NAME,
  DEMO_CARTRIDGE_02_NAMES,
  harToArrayBuffer,
} from './fixtures/bundledDemo';
import { HarWorkerClient, WorkerAbortedError } from './worker/workerClient';

const DiffBench = lazy(() =>
  import('./components/DiffBench').then((m) => ({ default: m.DiffBench })),
);
const TortureRunnerModal = lazy(() =>
  import('./components/TortureRunnerModal').then((m) => ({ default: m.TortureRunnerModal })),
);
const VaultBench = lazy(() =>
  import('./components/VaultBench').then((m) => ({ default: m.VaultBench })),
);

export default function App() {
  const clientRef = useRef<HarWorkerClient | null>(null);
  const filterInputRef = useRef<HTMLInputElement>(null);

  const [mode, setMode] = useState<BenchMode>('sanitize');
  const [isBusy, setIsBusy] = useState(false);
  const [progress, setProgress] = useState<WorkerProgress | null>(null);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  // Sanitize state
  const [options, setOptions] = useState<SanitizeOptions>(DEFAULT_SANITIZE_OPTIONS);
  const [session, setSession] = useState<SanitizeSessionSummary | null>(null);
  const [selectedIndex, setSelectedIndex] = useState(0);
  const [entryDetail, setEntryDetail] = useState<EntryDetail | null>(null);
  const [activeToken, setActiveToken] = useState<string | null>(null);
  const [filterText, setFilterText] = useState('');
  const [spaceHeld, setSpaceHeld] = useState(false);

  // Diff state
  const [diffSummary, setDiffSummary] = useState<DiffSessionSummary | null>(null);
  const [diffSelectedId, setDiffSelectedId] = useState<string | null>(null);
  const [diffDetail, setDiffDetail] = useState<HarDiffDetail | null>(null);
  const [ignoreVolatile, setIgnoreVolatile] = useState(true);

  // Torture suite state
  const [tortureResults, setTortureResults] = useState<TortureCaseResult[] | null>(null);
  const [tortureRunning, setTortureRunning] = useState(false);

  // Optional Zero-Knowledge Cloud Vault state (Firebase loads lazily only when needed)
  const [sharedSnapshot, setSharedSnapshot] = useState<VaultSnapshotRecord | null>(null);
  const [sharedDiff, setSharedDiff] = useState<DiffReportRecord | null>(null);

  // Load shared team link (?vault=<id> or ?diff=<id>) lazily if present
  useEffect(() => {
    const params = new URLSearchParams(window.location.search);
    const vaultId = params.get('vault');
    const diffId = params.get('diff');
    if (vaultId && /^[a-zA-Z0-9_-]{1,128}$/.test(vaultId)) {
      void import('./vault/vaultService')
        .then(({ getSharedVaultSnapshot }) => getSharedVaultSnapshot(vaultId))
        .then((snap) => {
          if (snap) {
            setSharedSnapshot(snap);
            setMode('vault');
          }
        })
        .catch(() => {
          // Non-fatal: private or missing share link
        });
    } else if (diffId && /^[a-zA-Z0-9_-]{1,128}$/.test(diffId)) {
      void import('./vault/vaultService')
        .then(({ getSharedDiffReport }) => getSharedDiffReport(diffId))
        .then((rep) => {
          if (rep) {
            setSharedDiff(rep);
            setMode('vault');
          }
        })
        .catch(() => {
          // Non-fatal
        });
    }
  }, []);

  useEffect(() => {
    const client = new HarWorkerClient();
    clientRef.current = client;
    return () => {
      client.dispose();
      clientRef.current = null;
    };
  }, []);

  const loadEntryDetail = useCallback(async (idx: number) => {
    if (!clientRef.current) return;
    try {
      const { detail, stale } = await clientRef.current.getEntryDetail(idx);
      if (!stale) {
        setEntryDetail(detail);
      }
    } catch {
      setEntryDetail(null);
    }
  }, []);

  const handleRequestFormattedBody = useCallback(
    async (
      index: number,
      raw: boolean,
      includeFullBody = false,
    ): Promise<FormattedEntryBodyResult | null> => {
      if (!clientRef.current) return null;
      try {
        return await clientRef.current.getFormattedEntryBody(index, raw, includeFullBody);
      } catch {
        return null;
      }
    },
    [],
  );

  const handleCancelWork = useCallback(() => {
    clientRef.current?.cancelActiveWork();
    setIsBusy(false);
    setProgress(null);
  }, []);

  const ingestSingleBuffer = useCallback(
    async (buffer: ArrayBuffer, fileName: string) => {
      if (!clientRef.current) return;
      setIsBusy(true);
      setProgress({ stage: 'Transferring buffer', percent: 0 });
      setErrorMsg(null);
      try {
        const { summary, stale } = await clientRef.current.ingestAndSanitize(
          buffer,
          fileName,
          options,
          (p) => setProgress(p),
        );
        if (stale) return;
        setSession(summary);
        setActiveToken(null);
        setFilterText('');
        // Auto-select highest-secret entry for immediate payoff
        const hottest = [...summary.entries].sort((a, b) => b.secretCount - a.secretCount)[0];
        const nextIdx = hottest ? hottest.index : 0;
        setSelectedIndex(nextIdx);
        await loadEntryDetail(nextIdx);
        setMode('sanitize');
      } catch (err) {
        if (err instanceof WorkerAbortedError) return;
        setErrorMsg(err instanceof Error ? err.message : 'Failed to parse HAR file');
      } finally {
        setIsBusy(false);
        setProgress(null);
      }
    },
    [options, loadEntryDetail],
  );

  const handleLoadSingleFile = useCallback(
    async (file: File) => {
      const buf = await file.arrayBuffer();
      await ingestSingleBuffer(buf, file.name);
    },
    [ingestSingleBuffer],
  );

  const ingestDiffBuffers = useCallback(
    async (bufA: ArrayBuffer, nameA: string, bufB: ArrayBuffer, nameB: string) => {
      if (!clientRef.current) return;
      setIsBusy(true);
      setProgress({ stage: 'Launching parallel diff workers', percent: 10 });
      setErrorMsg(null);
      try {
        const { summary, stale } = await clientRef.current.ingestDiffParallel(
          bufA,
          nameA,
          bufB,
          nameB,
          true,
          ignoreVolatile,
          options,
          (p) => setProgress(p),
        );
        if (stale) return;
        setDiffSummary(summary);
        const firstRegression =
          summary.items.find((i) => i.statusChanged && (i.statusB ?? 0) >= 400) ??
          summary.items[0];
        if (firstRegression) {
          setDiffSelectedId(firstRegression.id);
          const { detail, stale: detailStale } = await clientRef.current.getDiffDetail(
            firstRegression.id,
            ignoreVolatile,
          );
          if (!detailStale) {
            setDiffDetail(detail);
          }
        }
        setMode('diff');
      } catch (err) {
        if (err instanceof WorkerAbortedError) return;
        setErrorMsg(err instanceof Error ? err.message : 'Failed to diff HAR files');
      } finally {
        setIsBusy(false);
        setProgress(null);
      }
    },
    [ignoreVolatile, options],
  );

  const handleLoadDiffFiles = useCallback(
    async (fileA: File, fileB: File) => {
      const [bufA, bufB] = await Promise.all([fileA.arrayBuffer(), fileB.arrayBuffer()]);
      await ingestDiffBuffers(bufA, fileA.name, bufB, fileB.name);
    },
    [ingestDiffBuffers],
  );

  const handleLoadDemo01 = useCallback(async () => {
    const doc = buildDemoCartridge01();
    await ingestSingleBuffer(harToArrayBuffer(doc), DEMO_CARTRIDGE_01_NAME);
  }, [ingestSingleBuffer]);

  const handleLoadDemo02 = useCallback(async () => {
    const { a, b } = buildDemoCartridge02();
    await ingestDiffBuffers(
      harToArrayBuffer(a),
      DEMO_CARTRIDGE_02_NAMES.a,
      harToArrayBuffer(b),
      DEMO_CARTRIDGE_02_NAMES.b,
    );
  }, [ingestDiffBuffers]);

  const handleRunTorture = useCallback(async () => {
    if (!clientRef.current) return;
    setTortureRunning(true);
    try {
      const res = await clientRef.current.runTortureSuite();
      setTortureResults(res);
    } finally {
      setTortureRunning(false);
    }
  }, []);

  const handleModeChange = useCallback(
    (nextMode: BenchMode) => {
      setMode(nextMode);
      if (nextMode === 'torture' && !tortureResults) {
        void handleRunTorture();
      }
    },
    [tortureResults, handleRunTorture],
  );

  const handleSelectEntry = useCallback(
    (idx: number) => {
      setSelectedIndex(idx);
      void loadEntryDetail(idx);
    },
    [loadEntryDetail],
  );

  const handleToggleCategory = useCallback(
    async (category: SecretCategory) => {
      if (!clientRef.current || !session) return;
      const nextOptions: SanitizeOptions = {
        ...options,
        enabledCategories: {
          ...options.enabledCategories,
          [category]: !options.enabledCategories[category],
        },
      };
      setOptions(nextOptions);
      setIsBusy(true);
      setProgress({ stage: 'Re-sanitizing with updated rules', percent: 12 });
      try {
        const { summary: updated, stale } = await clientRef.current.reSanitize(
          nextOptions,
          (p) => setProgress(p),
        );
        if (stale || !updated) return;
        setSession(updated);
        await loadEntryDetail(selectedIndex);
      } catch (err) {
        if (err instanceof WorkerAbortedError) return;
        setErrorMsg(err instanceof Error ? err.message : 'Failed to re-sanitize HAR');
      } finally {
        setIsBusy(false);
        setProgress(null);
      }
    },
    [options, session, selectedIndex, loadEntryDetail],
  );

  const handleApplyOptions = useCallback(
    async (nextOptions: SanitizeOptions) => {
      setOptions(nextOptions);
      if (!clientRef.current || !session) return;
      setIsBusy(true);
      setProgress({ stage: 'Re-sanitizing with updated profile', percent: 12 });
      try {
        const { summary: updated, stale } = await clientRef.current.reSanitize(
          nextOptions,
          (p) => setProgress(p),
        );
        if (stale || !updated) return;
        setSession(updated);
        await loadEntryDetail(selectedIndex);
      } catch (err) {
        if (err instanceof WorkerAbortedError) return;
        setErrorMsg(err instanceof Error ? err.message : 'Failed to apply rule profile');
      } finally {
        setIsBusy(false);
        setProgress(null);
      }
    },
    [session, selectedIndex, loadEntryDetail],
  );

  const handleGetSanitizedHarForVerify = useCallback(async (): Promise<HarDocument | null> => {
    if (!clientRef.current || !session) return null;
    const blob = await clientRef.current.exportSanitizedHar(false, false);
    const text = await blob.text();
    return JSON.parse(text) as HarDocument;
  }, [session]);

  const handleExport = useCallback(
    async (format: HarExportFormat = 'har') => {
      if (!clientRef.current || !session) return;
      const exportUnlocked =
        session.audit.parseParity.parityPercent === 100 &&
        session.audit.parseParity.devToolsCompatible &&
        session.audit.leakGate.passed;
      if (!exportUnlocked) return;
      const blob = await clientRef.current.exportSanitizedHar(true, false);
      await exportSanitizedHarFile(blob, session.fileName, format);
    },
    [session],
  );

  const handleSelectDiffItem = useCallback(
    async (id: string) => {
      if (!clientRef.current) return;
      setDiffSelectedId(id);
      try {
        const { detail, stale } = await clientRef.current.getDiffDetail(id, ignoreVolatile);
        if (!stale) {
          setDiffDetail(detail);
        }
      } catch (err) {
        if (err instanceof WorkerAbortedError) return;
        setErrorMsg(err instanceof Error ? err.message : 'Failed to load diff detail');
      }
    },
    [ignoreVolatile],
  );

  const handleToggleVolatile = useCallback(async () => {
    const next = !ignoreVolatile;
    setIgnoreVolatile(next);
    if (clientRef.current && diffSummary) {
      try {
        const { summary: updatedSummary, stale } = await clientRef.current.reDiff(next);
        if (stale) return;
        setDiffSummary(updatedSummary);
        if (diffSelectedId) {
          const { detail, stale: detailStale } = await clientRef.current.getDiffDetail(
            diffSelectedId,
            next,
          );
          if (!detailStale) {
            setDiffDetail(detail);
          }
        }
      } catch (err) {
        if (err instanceof WorkerAbortedError) return;
        setErrorMsg(err instanceof Error ? err.message : 'Failed to recompute diff');
      }
    }
  }, [ignoreVolatile, diffSummary, diffSelectedId]);

  const handleClearToken = useCallback(() => setActiveToken(null), []);
  const handleToggleToken = useCallback(
    (tok: string) => setActiveToken((prev) => (prev === tok ? null : tok)),
    [],
  );
  const handleToggleCategoryClick = useCallback(
    (cat: SecretCategory) => {
      void handleToggleCategory(cat);
    },
    [handleToggleCategory],
  );
  const handleExportClick = useCallback(
    (format: HarExportFormat = 'har') => {
      void handleExport(format);
    },
    [handleExport],
  );
  const handleApplyOptionsClick = useCallback(
    (nextOptions: SanitizeOptions) => {
      void handleApplyOptions(nextOptions);
    },
    [handleApplyOptions],
  );
  const handleClearSharedView = useCallback(() => {
    setSharedSnapshot(null);
    setSharedDiff(null);
    if (window.location.search) {
      window.history.replaceState({}, '', window.location.pathname);
    }
  }, []);
  const handleToggleVolatileClick = useCallback(() => {
    void handleToggleVolatile();
  }, [handleToggleVolatile]);
  const handleSelectDiffItemClick = useCallback(
    (id: string) => {
      void handleSelectDiffItem(id);
    },
    [handleSelectDiffItem],
  );
  const handleLoadSingleFileClick = useCallback(
    (file: File) => {
      void handleLoadSingleFile(file);
    },
    [handleLoadSingleFile],
  );
  const handleLoadDiffFilesClick = useCallback(
    (a: File, b: File) => {
      void handleLoadDiffFiles(a, b);
    },
    [handleLoadDiffFiles],
  );
  const handleLoadDemo01Click = useCallback(() => {
    void handleLoadDemo01();
  }, [handleLoadDemo01]);
  const handleLoadDemo02Click = useCallback(() => {
    void handleLoadDemo02();
  }, [handleLoadDemo02]);
  const handleOpenTorture = useCallback(() => {
    handleModeChange('torture');
  }, [handleModeChange]);
  const handleOpenVault = useCallback(() => {
    handleModeChange('vault');
  }, [handleModeChange]);
  const handleResetHome = useCallback(() => {
    setIsBusy(false);
    setProgress(null);
    setSession(null);
    setEntryDetail(null);
    setActiveToken(null);
    setDiffSummary(null);
    setDiffSelectedId(null);
    setDiffDetail(null);
    setMode('sanitize');
    void clientRef.current?.clearSession();
  }, []);

  const filteredEntries = useMemo(
    () => (session ? filterEntrySummaries(session.entries, filterText) : []),
    [session, filterText],
  );

  // Keep latest state in a ref so global keyboard listeners mount once and never thrash
  const keyStateRef = useRef({
    mode,
    session,
    selectedIndex,
    filteredEntries,
    diffSummary,
    diffSelectedId,
    handleExport,
    handleLoadDemo01,
    handleLoadDemo02,
    handleModeChange,
    handleSelectEntry,
    handleSelectDiffItem,
  });
  keyStateRef.current = {
    mode,
    session,
    selectedIndex,
    filteredEntries,
    diffSummary,
    diffSelectedId,
    handleExport,
    handleLoadDemo01,
    handleLoadDemo02,
    handleModeChange,
    handleSelectEntry,
    handleSelectDiffItem,
  };

  // Global keyboard ergonomics: J/K, Hold Space, T, /, D, 1/2, Cmd/Ctrl+E, Esc
  useEffect(() => {
    const isTyping = (target: EventTarget | null) =>
      target instanceof HTMLInputElement || target instanceof HTMLTextAreaElement;

    const onKeyDown = (e: KeyboardEvent) => {
      const s = keyStateRef.current;
      if (isTyping(e.target)) {
        if (e.key === 'Escape') (e.target as HTMLElement).blur();
        return;
      }

      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'e') {
        e.preventDefault();
        void s.handleExport();
        return;
      }

      if (e.code === 'Space' && s.mode === 'sanitize' && s.session) {
        e.preventDefault();
        setSpaceHeld(true);
        return;
      }

      if (e.key === '/' && s.mode === 'sanitize' && s.session) {
        e.preventDefault();
        filterInputRef.current?.focus();
        return;
      }

      if (e.key === 'Escape') {
        setActiveToken(null);
        return;
      }

      if (e.key === '1') {
        void s.handleLoadDemo01();
        return;
      }

      if (e.key === '2') {
        void s.handleLoadDemo02();
        return;
      }

      if (e.key.toLowerCase() === 'd') {
        s.handleModeChange(s.mode === 'diff' ? 'sanitize' : 'diff');
        return;
      }

      if (s.mode === 'sanitize' && s.session && s.filteredEntries.length > 0) {
        if (e.key.toLowerCase() === 'j' || e.key === 'ArrowDown') {
          e.preventDefault();
          const nextIdx = computeNextFilteredIndex(s.filteredEntries, s.selectedIndex, 1);
          if (nextIdx !== null && nextIdx !== s.selectedIndex) {
            s.handleSelectEntry(nextIdx);
          }
        } else if (e.key.toLowerCase() === 'k' || e.key === 'ArrowUp') {
          e.preventDefault();
          const prevIdx = computeNextFilteredIndex(s.filteredEntries, s.selectedIndex, -1);
          if (prevIdx !== null && prevIdx !== s.selectedIndex) {
            s.handleSelectEntry(prevIdx);
          }
        } else if (e.key.toLowerCase() === 't') {
          const current = s.session.entries[s.selectedIndex];
          if (current?.tokens[0]) {
            setActiveToken((prev) => (prev === current.tokens[0] ? null : current.tokens[0]));
          }
        }
        return;
      }

      if (s.mode === 'diff' && s.diffSummary && s.diffSummary.items.length > 0) {
        if (e.key.toLowerCase() === 'j' || e.key === 'ArrowDown') {
          e.preventDefault();
          const nextId = computeNextDiffId(s.diffSummary.items, s.diffSelectedId, 1);
          if (nextId && nextId !== s.diffSelectedId) {
            void s.handleSelectDiffItem(nextId);
          }
        } else if (e.key.toLowerCase() === 'k' || e.key === 'ArrowUp') {
          e.preventDefault();
          const prevId = computeNextDiffId(s.diffSummary.items, s.diffSelectedId, -1);
          if (prevId && prevId !== s.diffSelectedId) {
            void s.handleSelectDiffItem(prevId);
          }
        }
      }
    };

    const onKeyUp = (e: KeyboardEvent) => {
      if (e.code === 'Space') {
        setSpaceHeld(false);
      }
    };

    const onWindowBlur = () => {
      setSpaceHeld(false);
    };

    window.addEventListener('keydown', onKeyDown);
    window.addEventListener('keyup', onKeyUp);
    window.addEventListener('blur', onWindowBlur);
    return () => {
      window.removeEventListener('keydown', onKeyDown);
      window.removeEventListener('keyup', onKeyUp);
      window.removeEventListener('blur', onWindowBlur);
    };
  }, []);

  const showSanitizeBench = mode === 'sanitize' && session !== null;
  const isWebsiteLanding = mode === 'sanitize' && session === null;

  return (
    <div
      className={
        isWebsiteLanding
          ? 'site-shell'
          : `workbench-shell ${showSanitizeBench ? '' : 'workbench-shell--empty'}`
      }
      onDragOver={(e) => e.preventDefault()}
      onDrop={(e) => {
        e.preventDefault();
        const files = e.dataTransfer.files;
        if (!files || files.length === 0) return;
        if (files.length >= 2) {
          void handleLoadDiffFiles(files[0], files[1]);
        } else {
          void handleLoadSingleFile(files[0]);
        }
      }}
    >
      <InstrumentHeader
        mode={mode}
        onModeChange={handleModeChange}
        audit={session?.audit ?? null}
        hasSession={Boolean(session)}
        isWorkbench={!isWebsiteLanding}
        onTryDemo={handleLoadDemo01Click}
        onExport={handleExportClick}
        onResetHome={handleResetHome}
      />

      {showSanitizeBench && (
        <div className="telemetry-bar">
          <div className="telemetry-strip">
            <div className="telemetry-stat">
              <span className="telemetry-stat__label">Capture</span>
              <span className="telemetry-stat__val telemetry">{session.fileName}</span>
            </div>
            <div className="telemetry-stat">
              <span className="telemetry-stat__label">Requests · secrets</span>
              <span className="telemetry-stat__val telemetry">
                {session.entryCount} req · <em>{session.audit.totalSecretsRedacted} redacted</em> ({session.audit.uniqueSecrets} unique)
              </span>
            </div>
            <div className="telemetry-stat">
              <span className="telemetry-stat__label">Worker time</span>
              <span className="telemetry-stat__val telemetry">
                {session.audit.processingMs.toFixed(1)} ms
              </span>
            </div>
            {isBusy && progress && (
              <div className="telemetry-stat" style={{ flexDirection: 'row', alignItems: 'center', gap: 10 }}>
                <span className="telemetry" style={{ color: 'var(--mint)', fontSize: 12 }}>
                  {progress.stage} ({progress.percent}%)
                </span>
                <button type="button" className="btn btn--sm" onClick={handleCancelWork}>
                  Cancel
                </button>
              </div>
            )}
          </div>

          <div className="token-pill-bar" aria-label="Quick Token Sightlines">
            {session.ledger.slice(0, 5).map((item) => (
              <button
                key={item.token}
                type="button"
                className={`token-stamp ${activeToken === item.token ? 'token-stamp--active' : ''}`}
                onClick={() => handleToggleToken(item.token)}
              >
                {item.token} ({item.entryIndices.length})
              </button>
            ))}
          </div>
        </div>
      )}

      {mode === 'sanitize' && !session && (
        <CalibrationBay
          onLoadSingleFile={handleLoadSingleFileClick}
          onLoadDiffFiles={handleLoadDiffFilesClick}
          onLoadDemo01={handleLoadDemo01Click}
          onLoadDemo02={handleLoadDemo02Click}
          onOpenTorture={handleOpenTorture}
          onOpenVault={handleOpenVault}
          isBusy={isBusy}
          progress={progress}
          onCancelWork={handleCancelWork}
          errorMessage={errorMsg}
        />
      )}

      {showSanitizeBench && (
        <main className="split-bench">
          <PatchbayRequestList
            entries={session.entries}
            filteredEntries={filteredEntries}
            selectedIndex={selectedIndex}
            onSelectIndex={handleSelectEntry}
            activeToken={activeToken}
            onClearToken={handleClearToken}
            filterText={filterText}
            onFilterChange={setFilterText}
            filterInputRef={filterInputRef}
          />
          <DeclassificationDeck
            detail={entryDetail}
            ledger={session.ledger}
            audit={session.audit}
            options={options}
            onToggleCategory={handleToggleCategoryClick}
            activeToken={activeToken}
            onSelectToken={handleToggleToken}
            spaceHeld={spaceHeld}
            onRequestFormattedBody={handleRequestFormattedBody}
          />
        </main>
      )}

      {mode === 'diff' && (
        <Suspense fallback={<div className="empty-note telemetry">Loading diff workbench…</div>}>
          <DiffBench
            summary={diffSummary}
            selectedId={diffSelectedId}
            detail={diffDetail}
            ignoreVolatile={ignoreVolatile}
            onToggleVolatile={handleToggleVolatileClick}
            onSelectItem={handleSelectDiffItemClick}
            onLoadDiffFiles={handleLoadDiffFilesClick}
            onLoadDemo02={handleLoadDemo02Click}
          />
        </Suspense>
      )}

      {mode === 'vault' && (
        <VaultErrorBoundary>
          <Suspense fallback={<div className="empty-note telemetry">Loading cloud vault…</div>}>
            <VaultBench
              session={session}
              diffSummary={diffSummary}
              ignoreVolatile={ignoreVolatile}
              options={options}
              onApplyOptions={handleApplyOptionsClick}
              onGetSanitizedHarForVerify={handleGetSanitizedHarForVerify}
              sharedSnapshot={sharedSnapshot}
              sharedDiff={sharedDiff}
              onClearSharedView={handleClearSharedView}
            />
          </Suspense>
        </VaultErrorBoundary>
      )}

      {mode === 'torture' && (
        <Suspense fallback={<div className="empty-note telemetry">Loading torture suite…</div>}>
          <TortureRunnerModal
            results={tortureResults}
            isRunning={tortureRunning}
            onRun={() => void handleRunTorture()}
          />
        </Suspense>
      )}

      {!isWebsiteLanding && (
        <footer className="keyboard-footer telemetry">
          <div className="footer-hints">
            <span className="footer-hint">
              <kbd className="kbd">J</kbd><kbd className="kbd">K</kbd> Step
            </span>
            <span className="footer-hint">
              <kbd className="kbd">Space</kbd> Peek raw
            </span>
            <span className="footer-hint">
              <kbd className="kbd">T</kbd> Sightline
            </span>
            <span className="footer-hint">
              <kbd className="kbd">/</kbd> Filter
            </span>
            <span className="footer-hint">
              <kbd className="kbd">D</kbd> Diff
            </span>
            <span className="footer-hint">
              <kbd className="kbd">1</kbd><kbd className="kbd">2</kbd> Demos
            </span>
            <span className="footer-hint">
              <kbd className="kbd">Ctrl E</kbd> Export
            </span>
          </div>
          <span>HarVault · HAR 1.2</span>
        </footer>
      )}
    </div>
  );
}
