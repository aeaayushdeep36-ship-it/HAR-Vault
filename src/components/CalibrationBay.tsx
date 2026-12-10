import { useRef, useState } from 'react';
import {
  Cpu,
  FileUp,
  FlaskConical,
  GitCompareArrows,
  ShieldCheck,
  WifiOff,
  Zap,
} from 'lucide-react';

interface CalibrationBayProps {
  onLoadSingleFile: (file: File) => void;
  onLoadDiffFiles: (fileA: File, fileB: File) => void;
  onLoadDemo01: () => void;
  onLoadDemo02: () => void;
  onOpenTorture: () => void;
  isBusy: boolean;
  errorMessage: string | null;
}

export function CalibrationBay({
  onLoadSingleFile,
  onLoadDiffFiles,
  onLoadDemo01,
  onLoadDemo02,
  onOpenTorture,
  isBusy,
  errorMessage,
}: CalibrationBayProps) {
  const [dragActive, setDragActive] = useState(false);
  const singleInputRef = useRef<HTMLInputElement>(null);
  const diffInputRef = useRef<HTMLInputElement>(null);

  const handleFiles = (files: FileList | null) => {
    if (!files || files.length === 0) return;
    if (files.length >= 2) {
      onLoadDiffFiles(files[0], files[1]);
    } else {
      onLoadSingleFile(files[0]);
    }
  };

  return (
    <main className="calibration-bay">
      <div className="landing">
        <div className="landing__copy">
          <span className="landing__chip telemetry">
            <WifiOff size={12} strokeWidth={2} />
            100% local · zero network egress
          </span>

          <h1 className="landing__title">
            Scrub secrets from HAR files. <span>Nothing leaves your browser.</span>
          </h1>

          <p className="landing__sub">
            An AST-aware sanitizer and diff bench for network captures. Tokens, cookies and keys
            are replaced with consistent pseudonyms, verified leak-free, and exported as a clean
            HAR that still re-imports into DevTools.
          </p>

          <div>
            <div className="eyebrow" style={{ marginBottom: 8 }}>
              Try a demo · press 1 or 2
            </div>
            <div className="cartridge-grid">
              <button
                type="button"
                className="cartridge-card"
                disabled={isBusy}
                onClick={onLoadDemo01}
              >
                <div className="cartridge-card__head">
                  <span className="cartridge-card__tag telemetry">01 · SANITIZE</span>
                  <ShieldCheck size={15} strokeWidth={1.8} color="var(--mint)" />
                </div>
                <strong>OAuth + Stripe checkout leak</strong>
                <span className="cartridge-card__meta">
                  16 requests · shared JWT ×6 · DQUOTE cookie in JSON · base64 bodies
                </span>
              </button>

              <button
                type="button"
                className="cartridge-card"
                disabled={isBusy}
                onClick={onLoadDemo02}
              >
                <div className="cartridge-card__head">
                  <span className="cartridge-card__tag cartridge-card__tag--diff telemetry">
                    02 · DIFF
                  </span>
                  <GitCompareArrows size={15} strokeWidth={1.8} color="var(--sky)" />
                </div>
                <strong>Staging vs. prod regression</strong>
                <span className="cartridge-card__meta">
                  12 matched routes · 200→500 &amp; 200→403 · +340ms latency delta
                </span>
              </button>
            </div>
          </div>

          <div className="landing__facts telemetry">
            <span>
              <Cpu size={13} strokeWidth={1.6} /> 3-pass AST engine
            </span>
            <span>
              <Zap size={13} strokeWidth={1.6} /> Aho-Corasick sweep
            </span>
            <button
              type="button"
              className="btn btn--ghost btn--sm"
              onClick={onOpenTorture}
              style={{ marginLeft: -4 }}
            >
              <FlaskConical size={13} strokeWidth={1.8} />
              Run 15-case torture suite
            </button>
          </div>
        </div>

        <div
          className={`dropzone-plate ${dragActive ? 'dropzone-plate--active' : ''}`}
          onDragOver={(e) => {
            e.preventDefault();
            setDragActive(true);
          }}
          onDragLeave={() => setDragActive(false)}
          onDrop={(e) => {
            e.preventDefault();
            setDragActive(false);
            handleFiles(e.dataTransfer.files);
          }}
        >
          <span className="crosshair crosshair--tl" />
          <span className="crosshair crosshair--tr" />
          <span className="crosshair crosshair--bl" />
          <span className="crosshair crosshair--br" />

          <div className="dropzone__icon">
            <svg width="76" height="76" viewBox="0 0 76 76" fill="none" aria-hidden="true">
              <circle cx="38" cy="38" r="35" stroke="var(--line-3)" strokeWidth="1.5" strokeDasharray="3 6" />
              <circle cx="38" cy="38" r="25" fill="var(--bg-3)" stroke="var(--mint-line)" strokeWidth="1.5" />
              <path d="M30 26v24M46 26v24M30 38h16" stroke="var(--text-1)" strokeWidth="3.2" strokeLinecap="round" />
              <rect x="35" y="34.5" width="6" height="7" rx="1.5" fill="var(--mint)" />
            </svg>
          </div>

          <div className="dropzone__title">
            {isBusy ? 'Processing in worker…' : 'Drop a .har file'}
          </div>
          <div className="dropzone__sub">
            {isBusy
              ? 'Parsing and sanitizing in an isolated thread.'
              : 'Drop one capture to sanitize it, or two captures to diff them. Parsed in a Web Worker — your data never touches a server.'}
          </div>

          <div className="dropzone__actions">
            <button
              type="button"
              className="btn btn--primary"
              disabled={isBusy}
              onClick={() => singleInputRef.current?.click()}
            >
              <FileUp size={14} strokeWidth={2} />
              Select .har file
            </button>
            <button
              type="button"
              className="btn"
              disabled={isBusy}
              onClick={() => diffInputRef.current?.click()}
            >
              <GitCompareArrows size={14} strokeWidth={1.8} />
              Select 2 files to diff
            </button>
          </div>

          {errorMessage && (
            <div className="error-banner telemetry" style={{ marginTop: 6 }}>
              {errorMessage}
            </div>
          )}

          <input
            ref={singleInputRef}
            type="file"
            accept=".har,.json"
            style={{ display: 'none' }}
            onChange={(e) => handleFiles(e.target.files)}
          />
          <input
            ref={diffInputRef}
            type="file"
            accept=".har,.json"
            multiple
            style={{ display: 'none' }}
            onChange={(e) => handleFiles(e.target.files)}
          />
        </div>
      </div>
    </main>
  );
}
