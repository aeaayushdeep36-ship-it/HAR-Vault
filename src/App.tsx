import { useCallback, useEffect, useRef, useState } from 'react';
import * as Comlink from 'comlink';
import { CalibrationBay } from './components/CalibrationBay';
import { DeclassificationDeck } from './components/DeclassificationDeck';
import { DiffBench } from './components/DiffBench';
import { InstrumentHeader, type BenchMode } from './components/InstrumentHeader';
import { PatchbayRequestList } from './components/PatchbayRequestList';
import { TortureRunnerModal } from './components/TortureRunnerModal';
import {
  DEFAULT_SANITIZE_OPTIONS,
  type DiffSessionSummary,
  type EntryDetail,
  type HarDiffDetail,
  type HarWorkerApi,
  type SanitizeOptions,
  type SanitizeSessionSummary,
  type SecretCategory,
  type TortureCaseResult,
} from './engine/types';
import {
  buildDemoCartridge01,
  buildDemoCartridge02,
  DEMO_CARTRIDGE_01_NAME,
  DEMO_CARTRIDGE_02_NAMES,
  harToArrayBuffer,
} from './fixtures/bundledDemo';

function withViewTransition(fn: () => void) {
  const doc = document as Document & {
    startViewTransition?: (cb: () => void) => void;
  };
  if (typeof doc.startViewTransition === 'function') {
    doc.startViewTransition(fn);
  } else {
    fn();
  }
}

export default function App() {
  const workerRef = useRef<Comlink.Remote<HarWorkerApi> | null>(null);
  const filterInputRef = useRef<HTMLInputElement>(null);

  const [mode, setMode] = useState<BenchMode>('sanitize');
  const [isBusy, setIsBusy] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [scanlineKey, setScanlineKey] = useState(0);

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

  useEffect(() => {
    const rawWorker = new Worker(new URL('./worker/har.worker.ts', import.meta.url), {
      type: 'module',
    });
    const proxy = Comlink.wrap<HarWorkerApi>(rawWorker);
    workerRef.current = proxy;
    return () => {
      rawWorker.terminate();
      workerRef.current = null;
    };
  }, []);

  const triggerScanline = () => setScanlineKey((k) => k + 1);

  const loadEntryDetail = useCallback(async (idx: number) => {
    if (!workerRef.current) return;
    try {
      const detail = await workerRef.current.getEntryDetail(idx);
      setEntryDetail(detail);
    } catch {
      setEntryDetail(null);
    }
  }, []);

  const ingestSingleBuffer = useCallback(
    async (buffer: ArrayBuffer, fileName: string) => {
      if (!workerRef.current) return;
      setIsBusy(true);
      setErrorMsg(null);
      try {
        const summary = await workerRef.current.ingestAndSanitize(
          Comlink.transfer(buffer, [buffer]),
          fileName,
          options,
        );
        setSession(summary);
        setActiveToken(null);
        setFilterText('');
        // Auto-select highest-secret entry for immediate payoff
        const hottest = [...summary.entries].sort((a, b) => b.secretCount - a.secretCount)[0];
        const nextIdx = hottest ? hottest.index : 0;
        setSelectedIndex(nextIdx);
        await loadEntryDetail(nextIdx);
        withViewTransition(() => setMode('sanitize'));
        triggerScanline();
      } catch (err) {
        setErrorMsg(err instanceof Error ? err.message : 'Failed to parse HAR file');
      } finally {
        setIsBusy(false);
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
      if (!workerRef.current) return;
      setIsBusy(true);
      setErrorMsg(null);
      try {
        const summary = await workerRef.current.ingestDiff(
          Comlink.transfer(bufA, [bufA]),
          nameA,
          Comlink.transfer(bufB, [bufB]),
          nameB,
          true,
          ignoreVolatile,
        );
        setDiffSummary(summary);
        const firstRegression =
          summary.items.find((i) => i.statusChanged && (i.statusB ?? 0) >= 400) ??
          summary.items[0];
        if (firstRegression) {
          setDiffSelectedId(firstRegression.id);
          const detail = await workerRef.current.getDiffDetail(
            firstRegression.id,
            ignoreVolatile,
          );
          setDiffDetail(detail);
        }
        withViewTransition(() => setMode('diff'));
        triggerScanline();
      } catch (err) {
        setErrorMsg(err instanceof Error ? err.message : 'Failed to diff HAR files');
      } finally {
        setIsBusy(false);
      }
    },
    [ignoreVolatile],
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
    if (!workerRef.current) return;
    setTortureRunning(true);
    try {
      const res = await workerRef.current.runTortureSuite();
      setTortureResults(res);
    } finally {
      setTortureRunning(false);
    }
  }, []);

  const handleModeChange = useCallback(
    (nextMode: BenchMode) => {
      withViewTransition(() => setMode(nextMode));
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
      if (!workerRef.current || !session) return;
      const nextOptions: SanitizeOptions = {
        ...options,
        enabledCategories: {
          ...options.enabledCategories,
          [category]: !options.enabledCategories[category],
        },
      };
      setOptions(nextOptions);
      const updated = await workerRef.current.reSanitize(nextOptions);
      setSession(updated);
      await loadEntryDetail(selectedIndex);
    },
    [options, session, selectedIndex, loadEntryDetail],
  );

  const handleExport = useCallback(async () => {
    if (!workerRef.current || !session) return;
    const exportUnlocked =
      session.audit.parseParity.parityPercent === 100 &&
      session.audit.parseParity.devToolsCompatible &&
      session.audit.leakGate.passed;
    if (!exportUnlocked) return;
    const blob = await workerRef.current.exportSanitizedHar(true);
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = session.fileName.replace(/\.har$/i, '') + '.sanitized.har';
    a.click();
    URL.revokeObjectURL(url);
  }, [session]);

  const handleSelectDiffItem = useCallback(
    async (id: string) => {
      if (!workerRef.current) return;
      setDiffSelectedId(id);
      const detail = await workerRef.current.getDiffDetail(id, ignoreVolatile);
      setDiffDetail(detail);
    },
    [ignoreVolatile],
  );

  const handleToggleVolatile = useCallback(async () => {
    const next = !ignoreVolatile;
    setIgnoreVolatile(next);
    if (workerRef.current && diffSummary) {
      const updatedSummary = await workerRef.current.reDiff(next);
      setDiffSummary(updatedSummary);
      if (diffSelectedId) {
        const detail = await workerRef.current.getDiffDetail(diffSelectedId, next);
        setDiffDetail(detail);
      }
    }
  }, [ignoreVolatile, diffSummary, diffSelectedId]);

  // Global keyboard ergonomics: J/K, Hold Space, T, /, D, 1/2, Cmd/Ctrl+E, Esc
  useEffect(() => {
    const isTyping = (target: EventTarget | null) =>
      target instanceof HTMLInputElement || target instanceof HTMLTextAreaElement;

    const onKeyDown = (e: KeyboardEvent) => {
      if (isTyping(e.target)) {
        if (e.key === 'Escape') (e.target as HTMLElement).blur();
        return;
      }

      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'e') {
        e.preventDefault();
        void handleExport();
        return;
      }

      if (e.code === 'Space' && mode === 'sanitize' && session) {
        e.preventDefault();
        setSpaceHeld(true);
        return;
      }

      if (e.key === '/' && mode === 'sanitize' && session) {
        e.preventDefault();
        filterInputRef.current?.focus();
        return;
      }

      if (e.key === 'Escape') {
        setActiveToken(null);
        return;
      }

      if (e.key === '1') {
        void handleLoadDemo01();
        return;
      }

      if (e.key === '2') {
        void handleLoadDemo02();
        return;
      }

      if (e.key.toLowerCase() === 'd') {
        handleModeChange(mode === 'diff' ? 'sanitize' : 'diff');
        return;
      }

      if (mode === 'sanitize' && session) {
        if (e.key.toLowerCase() === 'j' || e.key === 'ArrowDown') {
          e.preventDefault();
          const next = Math.min(session.entries.length - 1, selectedIndex + 1);
          handleSelectEntry(next);
        } else if (e.key.toLowerCase() === 'k' || e.key === 'ArrowUp') {
          e.preventDefault();
          const prev = Math.max(0, selectedIndex - 1);
          handleSelectEntry(prev);
        } else if (e.key.toLowerCase() === 't') {
          const current = session.entries[selectedIndex];
          if (current?.tokens[0]) {
            setActiveToken((prev) => (prev === current.tokens[0] ? null : current.tokens[0]));
          }
        }
      }
    };

    const onKeyUp = (e: KeyboardEvent) => {
      if (e.code === 'Space') {
        setSpaceHeld(false);
      }
    };

    window.addEventListener('keydown', onKeyDown);
    window.addEventListener('keyup', onKeyUp);
    return () => {
      window.removeEventListener('keydown', onKeyDown);
      window.removeEventListener('keyup', onKeyUp);
    };
  }, [
    mode,
    session,
    selectedIndex,
    handleExport,
    handleLoadDemo01,
    handleLoadDemo02,
    handleModeChange,
    handleSelectEntry,
  ]);

  const showSanitizeBench = mode === 'sanitize' && session !== null;

  return (
    <div
      className={`workbench-shell ${showSanitizeBench ? '' : 'workbench-shell--empty'}`}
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
      {scanlineKey > 0 && <div key={scanlineKey} className="scanline-sweep" />}

      <InstrumentHeader
        mode={mode}
        onModeChange={handleModeChange}
        audit={session?.audit ?? null}
        hasSession={Boolean(session)}
        onExport={() => void handleExport()}
        onResetHome={() => {
          setSession(null);
          setEntryDetail(null);
          setActiveToken(null);
          setMode('sanitize');
        }}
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
          </div>

          <div className="token-pill-bar" aria-label="Quick Token Sightlines">
            {session.ledger.slice(0, 5).map((item) => (
              <button
                key={item.token}
                type="button"
                className={`token-stamp ${activeToken === item.token ? 'token-stamp--active' : ''}`}
                onClick={() =>
                  setActiveToken((prev) => (prev === item.token ? null : item.token))
                }
              >
                {item.token} ({item.entryIndices.length})
              </button>
            ))}
          </div>
        </div>
      )}

      {mode === 'sanitize' && !session && (
        <CalibrationBay
          onLoadSingleFile={(f) => void handleLoadSingleFile(f)}
          onLoadDiffFiles={(a, b) => void handleLoadDiffFiles(a, b)}
          onLoadDemo01={() => void handleLoadDemo01()}
          onLoadDemo02={() => void handleLoadDemo02()}
          onOpenTorture={() => handleModeChange('torture')}
          isBusy={isBusy}
          errorMessage={errorMsg}
        />
      )}

      {showSanitizeBench && (
        <main className="split-bench">
          <PatchbayRequestList
            entries={session.entries}
            selectedIndex={selectedIndex}
            onSelectIndex={handleSelectEntry}
            activeToken={activeToken}
            onClearToken={() => setActiveToken(null)}
            filterText={filterText}
            onFilterChange={setFilterText}
            filterInputRef={filterInputRef}
          />
          <DeclassificationDeck
            detail={entryDetail}
            ledger={session.ledger}
            audit={session.audit}
            options={options}
            onToggleCategory={(c) => void handleToggleCategory(c)}
            activeToken={activeToken}
            onSelectToken={(tok) =>
              setActiveToken((prev) => (prev === tok ? null : tok))
            }
            spaceHeld={spaceHeld}
          />
        </main>
      )}

      {mode === 'diff' && (
        <DiffBench
          summary={diffSummary}
          selectedId={diffSelectedId}
          detail={diffDetail}
          ignoreVolatile={ignoreVolatile}
          onToggleVolatile={() => void handleToggleVolatile()}
          onSelectItem={(id) => void handleSelectDiffItem(id)}
          onLoadDiffFiles={(a, b) => void handleLoadDiffFiles(a, b)}
          onLoadDemo02={() => void handleLoadDemo02()}
        />
      )}

      {mode === 'torture' && (
        <TortureRunnerModal
          results={tortureResults}
          isRunning={tortureRunning}
          onRun={() => void handleRunTorture()}
        />
      )}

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
        <span>Runs 100% locally in a Web Worker</span>
      </footer>
    </div>
  );
}
