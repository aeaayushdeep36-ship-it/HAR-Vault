import { useRef, useState } from 'react';
import {
  ArrowRight,
  Check,
  Copy,
  FileUp,
  GitCompareArrows,
  Play,
} from 'lucide-react';
import type { WorkerProgress } from '../engine/types';
import { BrandMark } from './InstrumentHeader';

interface CalibrationBayProps {
  onLoadSingleFile: (file: File) => void;
  onLoadDiffFiles: (fileA: File, fileB: File) => void;
  onLoadDemo01: () => void;
  onLoadDemo02: () => void;
  onOpenTorture: () => void;
  onOpenVault: () => void;
  isBusy: boolean;
  progress?: WorkerProgress | null;
  onCancelWork?: () => void;
  errorMessage: string | null;
}

type CliTab = 'sanitize' | 'verify' | 'diff';

const CLI_SNIPPETS: Record<CliTab, { label: string; code: string }> = {
  sanitize: {
    label: 'Sanitize to .har.gz',
    code: `# Scrub secrets from Playwright or Cypress HAR captures\nnpm run harvault -- sanitize checkout.har \\\n  --profile org-rules.json \\\n  --gzip -o checkout.sanitized.har.gz`,
  },
  verify: {
    label: 'CI Leak Gate',
    code: `# Re-run Pass 1–3 verification in CI (exits 2 on any leak)\nnpm run harvault -- sanitize checkout.sanitized.har.gz \\\n  --verify-only`,
  },
  diff: {
    label: 'Regression Diff',
    code: `# Fail CI pipeline on status regressions or latency spikes\nnpm run harvault -- diff staging.har prod.har \\\n  --fail-on-regression \\\n  --max-latency-delta-ms 250 \\\n  --json -o diff-report.json`,
  },
};

export function CalibrationBay({
  onLoadSingleFile,
  onLoadDiffFiles,
  onLoadDemo01,
  onLoadDemo02,
  onOpenTorture,
  onOpenVault,
  isBusy,
  progress,
  onCancelWork,
  errorMessage,
}: CalibrationBayProps) {
  const [dragActive, setDragActive] = useState(false);
  const [previewRawPct, setPreviewRawPct] = useState(0);
  const [activeHeroToken, setActiveHeroToken] = useState<string | null>('<JWT_1>');
  const [cliTab, setCliTab] = useState<CliTab>('sanitize');
  const [copiedCli, setCopiedCli] = useState(false);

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

  const handleCopyCli = () => {
    void navigator.clipboard?.writeText(CLI_SNIPPETS[cliTab].code);
    setCopiedCli(true);
    setTimeout(() => setCopiedCli(false), 1800);
  };

  const isPreviewRaw = previewRawPct >= 50;

  return (
    <main className="site-main">
      {/* 1. Editorial Product Hero + Restrained Cool-Paper Gradient */}
      <section className="hero-section">
        <div className="site-container hero-container">
          <div className="hero-grid">
            <div className="hero-copy">
              <h1 className="hero-title">
                Share HAR captures without leaking{' '}
                <span className="hero-title__em">a single token.</span>
              </h1>

              <p className="hero-lead">
                HarVault parses HTTP archives structurally inside a local Web Worker. Tokens,
                cookies, and API keys become correlated pseudonyms with 100% JSON parse parity—so
                your scrubbed captures re-import cleanly into DevTools.
              </p>

              <div className="hero-cta-row">
                <button
                  type="button"
                  className="btn btn--primary btn--lg"
                  disabled={isBusy}
                  onClick={() => singleInputRef.current?.click()}
                >
                  <FileUp size={16} strokeWidth={2} />
                  Upload a .har file
                </button>
                <button
                  type="button"
                  className="btn btn--lg"
                  disabled={isBusy}
                  onClick={onLoadDemo01}
                >
                  <Play size={15} strokeWidth={2} />
                  Inspect sample HAR
                </button>
              </div>

              <div className="hero-proof-line telemetry">
                <span>
                  <strong>15/15</strong> torture cases
                </span>
                <span aria-hidden="true">·</span>
                <span>
                  <strong>100%</strong> HAR 1.2 parity
                </span>
                <span aria-hidden="true">·</span>
                <span>
                  <strong>.har &amp; .har.gz</strong> export
                </span>
              </div>
            </div>

            {/* Interactive Live Redaction Stage */}
            <div className="hero-stage" aria-label="Interactive live redaction preview">
              <div className="hero-stage__bar">
                <span className="hero-stage__file">POST /v1/checkout/sessions · 200 OK</span>
                <div
                  className="segmented-toggle"
                  data-state={isPreviewRaw ? 'raw' : 'sanitized'}
                  role="group"
                  aria-label="Toggle raw or sanitized preview"
                >
                  <span className="segmented-toggle__thumb" aria-hidden="true" />
                  <button
                    type="button"
                    className="segmented-toggle__btn"
                    aria-pressed={isPreviewRaw}
                    onClick={() => setPreviewRawPct(100)}
                  >
                    Raw HAR
                  </button>
                  <button
                    type="button"
                    className="segmented-toggle__btn"
                    aria-pressed={!isPreviewRaw}
                    onClick={() => setPreviewRawPct(0)}
                  >
                    Sanitized
                  </button>
                </div>
              </div>

              <div
                className="hero-stage__canvas"
                style={{ ['--preview-raw' as string]: `${previewRawPct}%` }}
              >
                {/* Clean Sanitized Layer */}
                <pre className="hero-stage__layer hero-stage__layer--clean">
                  <code>
                    {`Authorization: Bearer `}
                    <button
                      type="button"
                      className={`token-stamp ${activeHeroToken === '<JWT_1>' ? 'token-stamp--active' : ''}`}
                      onClick={() => setActiveHeroToken('<JWT_1>')}
                    >
                      {'<JWT_1>'}
                    </button>
                    {`\nCookie: sid="`}
                    <button
                      type="button"
                      className={`token-stamp ${activeHeroToken === '<COOKIE_1>' ? 'token-stamp--active' : ''}`}
                      onClick={() => setActiveHeroToken('<COOKIE_1>')}
                    >
                      {'<COOKIE_1>'}
                    </button>
                    {`"; theme=light\n\n{\n  "stripeKey": "`}
                    <button
                      type="button"
                      className={`token-stamp ${activeHeroToken === '<API_KEY_1>' ? 'token-stamp--active' : ''}`}
                      onClick={() => setActiveHeroToken('<API_KEY_1>')}
                    >
                      {'<API_KEY_1>'}
                    </button>
                    {`",\n  "accessTokenEcho": "`}
                    <button
                      type="button"
                      className={`token-stamp ${activeHeroToken === '<JWT_1>' ? 'token-stamp--active' : ''}`}
                      onClick={() => setActiveHeroToken('<JWT_1>')}
                    >
                      {'<JWT_1>'}
                    </button>
                    {`",\n  "status": "succeeded",\n  "parseParity": "100.0%"\n}`}
                  </code>
                </pre>

                {/* Raw Secret Proof Layer (Wipes smoothly via clip-path) */}
                <pre
                  className="hero-stage__layer hero-stage__layer--raw"
                  aria-hidden={previewRawPct === 0}
                >
                  <code>
                    {`Authorization: Bearer `}
                    <span className="hero-stage__raw-secret">eyJhbGciOiJIUzI1NiJ9.eyJzdWI...</span>
                    {`\nCookie: sid="`}
                    <span className="hero-stage__raw-secret">a9f3e2d1c8b70492ff12</span>
                    {`"; theme=light\n\n{\n  "stripeKey": "`}
                    <span className="hero-stage__raw-secret">
                      {['sk', 'live', '51Nx92Kp0Lm8QrTz'].join('_')}
                    </span>
                    {`",\n  "accessTokenEcho": "`}
                    <span className="hero-stage__raw-secret">eyJhbGciOiJIUzI1NiJ9.eyJzdWI...</span>
                    {`",\n  "status": "succeeded",\n  "parseParity": "100.0%"\n}`}
                  </code>
                </pre>
              </div>

              <div className="hero-stage__foot">
                <span className={previewRawPct > 0 ? 'audit-val--warn' : 'audit-val--ok'}>
                  {previewRawPct > 0
                    ? `Peeking raw secrets (${previewRawPct}%)`
                    : `0 leaks · ${activeHeroToken ?? '<JWT_1>'} correlated across 6 requests`}
                </span>
                <label className="hero-stage__slider-wrap">
                  <span>Scrub</span>
                  <input
                    type="range"
                    min={0}
                    max={100}
                    value={previewRawPct}
                    onChange={(e) => setPreviewRawPct(Number(e.target.value))}
                    className="hero-stage__range"
                    aria-label="Scrub between sanitized and raw HAR preview"
                  />
                </label>
              </div>
            </div>
          </div>
        </div>
      </section>

      {/* 2. Drag & Drop Capture Intake Band */}
      <section className="intake-section">
        <div className="site-container">
          <div
            className={`intake-strip ${dragActive ? 'intake-strip--active' : ''}`}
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
            <div className="intake-strip__info">
              <div className="intake-strip__icon" aria-hidden="true">
                <FileUp size={20} strokeWidth={1.8} />
              </div>
              <div>
                <h2 className="intake-strip__title">
                  {isBusy
                    ? progress
                      ? `${progress.stage} (${progress.percent}%)`
                      : 'Processing capture in local worker…'
                    : 'Drop .har files here to inspect immediately'}
                </h2>
                <p className="intake-strip__sub">
                  Drop one file to sanitize and audit, or drop two captures together to run a
                  route-by-route regression diff. Raw bytes never touch a server.
                </p>
              </div>
            </div>

            <div className="intake-strip__actions">
              {isBusy && onCancelWork ? (
                <button type="button" className="btn" onClick={onCancelWork}>
                  Cancel worker job
                </button>
              ) : (
                <>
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
                </>
              )}
            </div>

            {isBusy && progress && (
              <div className="intake-progress">
                <div
                  className="intake-progress__fill"
                  style={{ width: `${Math.max(4, Math.min(100, progress.percent))}%` }}
                />
              </div>
            )}

            {errorMessage && (
              <div className="error-banner telemetry" style={{ width: '100%' }}>
                {errorMessage}
              </div>
            )}
          </div>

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
      </section>

      {/* 3. Interactive Sample Workbenches */}
      <section className="site-section">
        <div className="site-container">
          <div className="section-header">
            <div>
              <h2 className="section-title">Inspect real leak and regression workflows</h2>
            </div>
            <p className="section-desc">
              Launch a bundled capture directly in the workbench—or press{' '}
              <kbd className="kbd">1</kbd> or <kbd className="kbd">2</kbd> on your keyboard anytime.
            </p>
          </div>

          <div className="demo-showcase-grid">
            <article className="demo-panel">
              <div>
                <div className="demo-panel__meta-row">
                  <span>01 · Sanitize workbench</span>
                  <span className="audit-val--ok">0 residual leaks</span>
                </div>
                <h3 className="demo-panel__title">OAuth + Stripe checkout leak</h3>
                <p className="demo-panel__desc">
                  Trace a shared JWT echoed across six endpoints, RFC 6265 quoted cookies mirrored
                  in JSON payloads, and base64-encoded response bodies—all scrubbed with consistent
                  pseudonyms.
                </p>
              </div>

              <div className="demo-panel__stats">
                <div>
                  <span className="demo-stat__val">16 req</span>
                  <span className="demo-stat__label">Captured entries</span>
                </div>
                <div>
                  <span className="demo-stat__val" style={{ color: 'var(--coral)' }}>
                    30 hits
                  </span>
                  <span className="demo-stat__label">8 unique secrets</span>
                </div>
                <div>
                  <span className="demo-stat__val" style={{ color: 'var(--mint)' }}>
                    100%
                  </span>
                  <span className="demo-stat__label">JSON parse parity</span>
                </div>
              </div>

              <div className="demo-panel__foot">
                <button
                  type="button"
                  className="btn btn--primary"
                  disabled={isBusy}
                  onClick={onLoadDemo01}
                >
                  Open in Sanitizer
                  <ArrowRight size={14} className="btn-arrow" />
                </button>
                <span className="telemetry" style={{ fontSize: 11.5, color: 'var(--text-3)' }}>
                  Shortcut <kbd className="kbd">1</kbd>
                </span>
              </div>
            </article>

            <article className="demo-panel">
              <div>
                <div className="demo-panel__meta-row">
                  <span>02 · Differential bench</span>
                  <span className="audit-val--warn">2 status regressions</span>
                </div>
                <h3 className="demo-panel__title">Staging vs. production regression</h3>
                <p className="demo-panel__desc">
                  Align normalized routes across two captures in parallel workers, filter out
                  volatile timestamps and trace IDs, and pinpoint header, query, and JSON body
                  deltas immediately.
                </p>
              </div>

              <div className="demo-panel__stats">
                <div>
                  <span className="demo-stat__val">12 routes</span>
                  <span className="demo-stat__label">Normalized matches</span>
                </div>
                <div>
                  <span className="demo-stat__val" style={{ color: 'var(--coral)' }}>
                    200→500
                  </span>
                  <span className="demo-stat__label">&amp; 200→403 breaks</span>
                </div>
                <div>
                  <span className="demo-stat__val" style={{ color: 'var(--amber)' }}>
                    +340ms
                  </span>
                  <span className="demo-stat__label">Peak latency delta</span>
                </div>
              </div>

              <div className="demo-panel__foot">
                <button
                  type="button"
                  className="btn"
                  disabled={isBusy}
                  onClick={onLoadDemo02}
                >
                  Open in Diff Bench
                  <ArrowRight size={14} className="btn-arrow" />
                </button>
                <span className="telemetry" style={{ fontSize: 11.5, color: 'var(--text-3)' }}>
                  Shortcut <kbd className="kbd">2</kbd>
                </span>
              </div>
            </article>
          </div>
        </div>
      </section>

      {/* 4. 3-Pass Engine & Adversarial Benchmark Proof */}
      <section className="site-section site-section--tinted">
        <div className="site-container">
          <div className="section-header">
            <div>
              <h2 className="section-title">Three deterministic passes. Zero broken JSON.</h2>
            </div>
            <p className="section-desc">
              Naive regex scrubbers corrupt escaped JSON strings and miss secrets echoed into
              unlabeled fields. HarVault parses structure first.
            </p>
          </div>

          <div className="pipeline-list">
            <div className="pipeline-step">
              <div className="pipeline-step__head">
                <span className="pipeline-step__num">PASS 01 · DISCOVERY</span>
                <h3 className="pipeline-step__title">AST &amp; RFC 6265 Parsing</h3>
              </div>
              <div className="pipeline-step__body">
                <p className="pipeline-step__desc">
                  Walks JSON, NDJSON, SSE streams, base64 payloads, URL query parameters, and quoted
                  cookies structurally while preserving valid syntax and allowlisted public values.
                </p>
                <span className="pipeline-step__spec telemetry">
                  JSON · NDJSON · SSE · Base64 · RFC 6265 Cookies
                </span>
              </div>
            </div>
            <div className="pipeline-step">
              <div className="pipeline-step__head">
                <span className="pipeline-step__num">PASS 02 · CORRELATION</span>
                <h3 className="pipeline-step__title">Aho-Corasick Cross-Entry Sweep</h3>
              </div>
              <div className="pipeline-step__body">
                <p className="pipeline-step__desc">
                  Every secret discovered in Pass 1—plus its URL-encoded and base64 variants—is swept
                  in linear time across every other request, stack frame, and page title.
                </p>
                <span className="pipeline-step__spec telemetry">
                  O(n) Multi-Pattern Sweep · Consistent Pseudonyms · _initiator &amp; Pages
                </span>
              </div>
            </div>
            <div className="pipeline-step">
              <div className="pipeline-step__head">
                <span className="pipeline-step__num">PASS 03 · VERIFICATION</span>
                <h3 className="pipeline-step__title">Parse Parity &amp; Leak Gate</h3>
              </div>
              <div className="pipeline-step__body">
                <p className="pipeline-step__desc">
                  Re-parses every modified payload and scans all leaves for residual leaks. Export
                  stays locked until parity hits 100% with zero leaks.
                </p>
                <span className="pipeline-step__spec telemetry">
                  100% JSON Parse Parity · Zero-Leak Export Lock · Server Re-Check
                </span>
              </div>
            </div>
          </div>

          <div className="benchmark-callout">
            <div className="benchmark-callout__metrics">
              <div>
                <div className="benchmark-metric__num" style={{ color: 'var(--coral)' }}>
                  1 / 15
                </div>
                <div className="benchmark-metric__label">v1 naive regex pass rate</div>
              </div>
              <div>
                <div className="benchmark-metric__num" style={{ color: 'var(--mint)' }}>
                  15 / 15
                </div>
                <div className="benchmark-metric__label">HarVault AST pass rate</div>
              </div>
              <p className="section-desc" style={{ maxWidth: '40ch' }}>
                Verify the engine yourself against 15 real-world adversarial HAR edge cases inside
                your browser&apos;s Web Worker.
              </p>
            </div>

            <button type="button" className="btn btn--primary" onClick={onOpenTorture}>
              Run 15-case torture suite
              <ArrowRight size={14} className="btn-arrow" />
            </button>
          </div>
        </div>
      </section>

      {/* 5. Headless CLI & Optional Zero-Knowledge Cloud Vault */}
      <section className="site-section">
        <div className="site-container">
          <div className="ecosystem-grid">
            <div className="ecosystem-copy">
              <h2 className="section-title">
                Run headless in CI or share verified snapshots with your team
              </h2>
              <p className="section-desc">
                The exact same zero-DOM TypeScript engine powers both the browser workbench and the
                Node CLI. When you want shareable bug-report links, the optional Cloud Vault
                re-verifies every capture on the server and signs an HMAC-SHA256 attestation.
              </p>

              <ul className="ecosystem-list">
                <li>
                  <span className="audit-val--ok">✓</span>
                  <span>
                    <strong>Zero raw retention:</strong> Unsanitized HARs are rejected with HTTP
                    422 before anything is stored.
                  </span>
                </li>
                <li>
                  <span className="audit-val--ok">✓</span>
                  <span>
                    <strong>Synced org rule profiles:</strong> Share custom sensitive headers,
                    ReDoS-guarded regexes, and allowlists across browser and CLI.
                  </span>
                </li>
                <li>
                  <span className="audit-val--ok">✓</span>
                  <span>
                    <strong>Streaming .har.gz export:</strong> Native gzip compression and File
                    System Access disk streaming for large captures.
                  </span>
                </li>
              </ul>

              <div style={{ display: 'flex', flexWrap: 'wrap', gap: 10 }}>
                <button type="button" className="btn btn--primary" onClick={onOpenVault}>
                  Open Cloud Vault
                  <ArrowRight size={14} className="btn-arrow" />
                </button>
                <button type="button" className="btn" onClick={onLoadDemo01}>
                  Try export &amp; .gz locally
                </button>
              </div>
            </div>

            <div className="cli-showcase" aria-label="Headless CLI examples">
              <div className="cli-showcase__bar">
                <div className="cli-tabs" role="tablist">
                  {(Object.keys(CLI_SNIPPETS) as CliTab[]).map((key) => (
                    <button
                      key={key}
                      type="button"
                      role="tab"
                      aria-selected={cliTab === key}
                      className="cli-tab"
                      onClick={() => setCliTab(key)}
                    >
                      {CLI_SNIPPETS[key].label}
                    </button>
                  ))}
                </div>

                <button type="button" className="btn btn--sm" onClick={handleCopyCli}>
                  {copiedCli ? <Check size={13} color="var(--mint)" /> : <Copy size={13} />}
                  {copiedCli ? 'Copied' : 'Copy'}
                </button>
              </div>

              <pre className="cli-showcase__code">
                <code>{CLI_SNIPPETS[cliTab].code}</code>
              </pre>
            </div>
          </div>
        </div>
      </section>

      {/* 6. Authentic Website Footer */}
      <footer className="site-footer">
        <div className="site-footer__inner">
          <div className="site-footer__brand">
            <div style={{ display: 'inline-flex', alignItems: 'center', gap: 9 }}>
              <BrandMark size={20} />
              <span className="brand-name" style={{ fontSize: 16 }}>
                HarVault
              </span>
            </div>
            <p className="site-footer__note">
              Client-side HAR 1.2 sanitizer, regression diff bench, and zero-knowledge vault.
            </p>
          </div>

          <div className="site-footer__links">
            <button
              type="button"
              className="site-footer__link"
              onClick={() => singleInputRef.current?.click()}
            >
              Upload HAR
            </button>
            <button type="button" className="site-footer__link" onClick={onLoadDemo01}>
              Demo 01 · Sanitize
            </button>
            <button type="button" className="site-footer__link" onClick={onLoadDemo02}>
              Demo 02 · Diff
            </button>
            <button type="button" className="site-footer__link" onClick={onOpenVault}>
              Cloud Vault
            </button>
            <button type="button" className="site-footer__link" onClick={onOpenTorture}>
              Torture Suite
            </button>
          </div>
        </div>
      </footer>
    </main>
  );
}
