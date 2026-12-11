import { useRef, useState } from 'react';
import {
  Archive,
  ArrowRight,
  Check,
  ChevronDown,
  ChevronUp,
  Copy,
  FileUp,
  GitCompareArrows,
  KeyRound,
  Play,
  ShieldCheck,
  Terminal,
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

const QUICK_CLI_CMD =
  'npm run harvault -- sanitize capture.har --gzip -o capture.sanitized.har.gz';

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
  const [copiedQuickCli, setCopiedQuickCli] = useState(false);
  const [showGuarantees, setShowGuarantees] = useState(false);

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

  const handleCopyQuickCli = () => {
    void navigator.clipboard?.writeText(QUICK_CLI_CMD);
    setCopiedQuickCli(true);
    setTimeout(() => setCopiedQuickCli(false), 1800);
  };

  const isPreviewRaw = previewRawPct >= 50;

  return (
    <main className="site-main">
      <div className="editorial-layout">
        {/* LEFT STICKY RAIL: Visual Specimen Poster + Primary Conversion / Drop Card */}
        <aside className="sticky-rail" aria-label="Interactive preview and capture upload">
          {/* 1. Signature Editorial Specimen Poster (Single curated pop of visual depth) */}
          <div className="poster-card" aria-label="Interactive live redaction preview">
            <div className="poster-card__art">
              <div className="poster-card__art-top">
                <span className="poster-card__route telemetry">POST /v1/checkout · 200</span>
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
                    Raw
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

              <div className="poster-card__headline">
                <span className="poster-card__kicker">Live HAR 1.2 Specimen</span>
                <span className="poster-card__sub">
                  Click any pseudonym token or scrub to compare raw vs. redacted bytes.
                </span>
              </div>
            </div>

            <div
              className="poster-stage__canvas"
              style={{ ['--preview-raw' as string]: `${previewRawPct}%` }}
            >
              {/* Clean Sanitized Layer */}
              <pre className="poster-stage__layer poster-stage__layer--clean">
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
                  {`"; theme=dark\n\n{\n  "stripeKey": "`}
                  <button
                    type="button"
                    className={`token-stamp ${activeHeroToken === '<API_KEY_1>' ? 'token-stamp--active' : ''}`}
                    onClick={() => setActiveHeroToken('<API_KEY_1>')}
                  >
                    {'<API_KEY_1>'}
                  </button>
                  {`",\n  "tokenEcho": "`}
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
                className="poster-stage__layer poster-stage__layer--raw"
                aria-hidden={previewRawPct === 0}
              >
                <code>
                  {`Authorization: Bearer `}
                  <span className="poster-stage__raw-secret">eyJhbGciOiJIUzI1NiJ9.eyJzdWI...</span>
                  {`\nCookie: sid="`}
                  <span className="poster-stage__raw-secret">a9f3e2d1c8b70492ff12</span>
                  {`"; theme=dark\n\n{\n  "stripeKey": "`}
                  <span className="poster-stage__raw-secret">
                    {['sk', 'live', '51Nx92Kp0Lm8QrTz'].join('_')}
                  </span>
                  {`",\n  "tokenEcho": "`}
                  <span className="poster-stage__raw-secret">eyJhbGciOiJIUzI1NiJ9.eyJzdWI...</span>
                  {`",\n  "status": "succeeded",\n  "parseParity": "100.0%"\n}`}
                </code>
              </pre>
            </div>

            <div className="poster-stage__foot">
              <span
                className={`poster-stage__status ${previewRawPct > 0 ? 'audit-val--warn' : 'audit-val--ok'}`}
              >
                {previewRawPct > 0
                  ? `Peeking raw (${previewRawPct}%)`
                  : `0 leaks · ${activeHeroToken ?? '<JWT_1>'}`}
              </span>
              <label className="poster-stage__slider-wrap">
                <span>Scrub</span>
                <input
                  type="range"
                  min={0}
                  max={100}
                  value={previewRawPct}
                  onChange={(e) => setPreviewRawPct(Number(e.target.value))}
                  className="poster-stage__range"
                  aria-label="Scrub between sanitized and raw HAR preview"
                />
              </label>
            </div>
          </div>

          {/* 2. Primary Conversion & Drop Capture Card */}
          <div
            className={`capture-card ${dragActive ? 'capture-card--active' : ''}`}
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
            <div className="capture-card__head">
              <div className="capture-card__title">
                {isBusy
                  ? progress
                    ? `${progress.stage} (${progress.percent}%)`
                    : 'Processing capture in worker…'
                  : 'Local-First Capture Drop'}
              </div>
              <p className="capture-card__desc">
                Drop one .har file to sanitize and audit, or drop two captures together to diff
                regressions. Raw bytes never leave your browser.
              </p>
            </div>

            {isBusy && onCancelWork ? (
              <button type="button" className="btn btn--full" onClick={onCancelWork}>
                Cancel worker job
              </button>
            ) : (
              <div className="capture-card__actions">
                <button
                  type="button"
                  className="btn btn--primary btn--lg btn--full"
                  disabled={isBusy}
                  onClick={() => singleInputRef.current?.click()}
                >
                  <FileUp size={16} strokeWidth={2} />
                  Upload a .har file
                </button>
                <div className="capture-card__sub-actions">
                  <button
                    type="button"
                    className="btn btn--full"
                    disabled={isBusy}
                    onClick={onLoadDemo01}
                  >
                    <Play size={14} strokeWidth={2} />
                    Inspect sample
                  </button>
                  <button
                    type="button"
                    className="btn btn--full"
                    disabled={isBusy}
                    onClick={() => diffInputRef.current?.click()}
                  >
                    <GitCompareArrows size={14} strokeWidth={1.8} />
                    Diff 2 files
                  </button>
                </div>
              </div>
            )}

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

          {/* 3. Compact Compatibility Attribution Strip */}
          <div className="rail-partner-strip">
            <span className="rail-partner-strip__label">Compatible with captures from</span>
            <div className="rail-partner-strip__list telemetry">
              <span>Chrome DevTools</span>
              <span aria-hidden="true">·</span>
              <span>Playwright</span>
              <span aria-hidden="true">·</span>
              <span>Cypress</span>
              <span aria-hidden="true">·</span>
              <span>HAR 1.2</span>
            </div>
          </div>
        </aside>

        {/* RIGHT SCROLLABLE EDITORIAL COLUMN */}
        <div className="editorial-col">
          {/* 1. Editorial Hero Header & Hook */}
          <section className="editorial-hero">
            <div className="editorial-meta-line">
              <span>Local-first HAR 1.2 sanitizer</span>
              <span aria-hidden="true">·</span>
              <span>Differential bench</span>
              <span aria-hidden="true">·</span>
              <span>Zero-knowledge vault</span>
            </div>

            <h1 className="hero-title">
              Share HAR captures without leaking a single token.
            </h1>

            <p className="hero-lead">
              HarVault parses HTTP archives structurally inside a local Web Worker. Tokens, cookies,
              and API keys become correlated pseudonyms with 100% JSON parse parity—so your scrubbed
              captures re-import cleanly into DevTools without breaking syntax.
            </p>
          </section>

          {/* 2. Structured 2x2 Utility Metadata Strip */}
          <section className="utility-grid" aria-label="Core engine specifications">
            <div className="utility-card">
              <div className="utility-tile telemetry">
                <span className="utility-tile__top">EGRESS</span>
                <span className="utility-tile__val">0 B</span>
              </div>
              <div className="utility-card__body">
                <div className="utility-card__title">Isolated Web Worker</div>
                <div className="utility-card__sub">Local browser memory only</div>
              </div>
            </div>

            <div className="utility-card">
              <div className="utility-tile utility-tile--mint telemetry">
                <span className="utility-tile__top">PARITY</span>
                <span className="utility-tile__val">100%</span>
              </div>
              <div className="utility-card__body">
                <div className="utility-card__title">DevTools Parse Parity</div>
                <div className="utility-card__sub">Locked until 0 leaks verify</div>
              </div>
            </div>

            <button
              type="button"
              className="utility-card utility-card--interactive"
              onClick={onOpenTorture}
            >
              <div className="utility-tile utility-tile--sky telemetry">
                <span className="utility-tile__top">CORPUS</span>
                <span className="utility-tile__val">15/15</span>
              </div>
              <div className="utility-card__body">
                <div className="utility-card__title">
                  Adversarial Torture Suite
                  <ArrowRight size={13} className="utility-card__arrow" />
                </div>
                <div className="utility-card__sub">15/15 AST vs. 1/15 naive regex</div>
              </div>
            </button>

            <button
              type="button"
              className="utility-card utility-card--interactive"
              onClick={handleCopyQuickCli}
            >
              <div className="utility-tile telemetry">
                {copiedQuickCli ? (
                  <Check size={17} color="var(--mint)" />
                ) : (
                  <Copy size={16} color="var(--text-1)" />
                )}
              </div>
              <div className="utility-card__body">
                <div className="utility-card__title">
                  {copiedQuickCli ? 'CLI command copied' : 'Copy Headless CLI'}
                </div>
                <div className="utility-card__sub telemetry">harvault sanitize --gzip</div>
              </div>
            </button>
          </section>

          {/* 3. Interactive Sample Workbenches */}
          <section className="editorial-section">
            <div className="editorial-section__head">
              <div>
                <h2 className="section-title">Inspect live leak and regression captures</h2>
                <p className="section-desc">
                  Launch a bundled capture directly in the workbench, or press{' '}
                  <kbd className="kbd">1</kbd> or <kbd className="kbd">2</kbd> anytime.
                </p>
              </div>
            </div>

            <div className="demo-showcase-grid">
              <article className="demo-panel">
                <div>
                  <div className="demo-panel__meta-row telemetry">
                    <span>01 · Sanitize</span>
                    <span className="audit-val--ok">0 leaks</span>
                  </div>
                  <h3 className="demo-panel__title">OAuth + Stripe checkout leak</h3>
                  <p className="demo-panel__desc">
                    Trace a shared JWT echoed across six endpoints, RFC 6265 quoted cookies mirrored
                    in JSON payloads, and base64 response bodies—scrubbed with correlated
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
                    className="btn"
                    disabled={isBusy}
                    onClick={onLoadDemo01}
                  >
                    Open in Sanitizer
                    <ArrowRight size={14} className="btn-arrow" />
                  </button>
                  <span className="telemetry" style={{ fontSize: 11.5, color: 'var(--text-3)' }}>
                    Key <kbd className="kbd">1</kbd>
                  </span>
                </div>
              </article>

              <article className="demo-panel">
                <div>
                  <div className="demo-panel__meta-row telemetry">
                    <span>02 · Diff bench</span>
                    <span className="audit-val--warn">2 regressions</span>
                  </div>
                  <h3 className="demo-panel__title">Staging vs. production regression</h3>
                  <p className="demo-panel__desc">
                    Align normalized routes across two captures in parallel workers, strip volatile
                    timestamps and trace IDs, and pinpoint header, query, and JSON body deltas.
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
                    Key <kbd className="kbd">2</kbd>
                  </span>
                </div>
              </article>
            </div>
          </section>

          {/* 4. Three Deterministic Passes (Numbered Scannable Editorial Tracks) */}
          <section className="editorial-section">
            <div className="editorial-section__head">
              <div>
                <h2 className="section-title">Three deterministic passes. Zero broken JSON.</h2>
                <p className="section-desc">
                  Naive regex scrubbers corrupt escaped JSON strings and miss secrets echoed into
                  unlabeled fields. HarVault parses structure first.
                </p>
              </div>
            </div>

            <ol className="track-list">
              <li className="track-item">
                <span className="track-item__index telemetry">01.</span>
                <div className="track-item__content">
                  <h3 className="track-item__title">AST &amp; RFC 6265 Discovery</h3>
                  <p className="track-item__desc">
                    Walks JSON, NDJSON, SSE streams, base64 payloads, URL query parameters, and
                    quoted cookies structurally while preserving valid syntax and allowlisted public
                    values.
                  </p>
                  <div className="track-item__meta telemetry">
                    JSON · NDJSON · SSE · Base64 · RFC 6265 Cookies
                  </div>
                </div>
              </li>

              <li className="track-item">
                <span className="track-item__index telemetry">02.</span>
                <div className="track-item__content">
                  <h3 className="track-item__title">Aho-Corasick Cross-Entry Correlation</h3>
                  <p className="track-item__desc">
                    Every secret discovered in Pass 1—plus its URL-encoded and base64 variants—is
                    swept in linear O(n) time across every other request, stack frame, and page
                    title with consistent pseudonyms.
                  </p>
                  <div className="track-item__meta telemetry">
                    O(n) Multi-Pattern Sweep · Consistent Pseudonyms · _initiator &amp; Pages
                  </div>
                </div>
              </li>

              <li className="track-item">
                <span className="track-item__index telemetry">03.</span>
                <div className="track-item__content">
                  <h3 className="track-item__title">Parse Parity &amp; Zero-Leak Gate</h3>
                  <p className="track-item__desc">
                    Re-parses every modified payload and scans all leaves for residual leaks. Export
                    and cloud publishing stay locked until parse parity reaches 100% with zero
                    leaks.
                  </p>
                  <div className="track-item__meta telemetry">
                    100% JSON Parse Parity · Zero-Leak Export Lock · Server Re-Check
                  </div>
                </div>
              </li>
            </ol>
          </section>

          {/* 5. Architecture Guarantees ("Things to Know") + Collapsible Deep-Dive */}
          <section className="editorial-section">
            <div className="editorial-section__head">
              <div>
                <h2 className="section-title">Security &amp; export guarantees</h2>
                <p className="section-desc">
                  Privacy-preserving by default, with optional zero-knowledge team sharing when you
                  need signed bug-report links.
                </p>
              </div>
            </div>

            <div className="things-grid">
              <div className="thing-card">
                <ShieldCheck size={18} strokeWidth={1.8} color="var(--mint)" />
                <h3 className="thing-card__title">Zero raw retention</h3>
                <p className="thing-card__desc">
                  Unsanitized HAR uploads are rejected with HTTP 422 before anything is stored.
                </p>
              </div>

              <div className="thing-card">
                <Archive size={18} strokeWidth={1.8} color="var(--sky)" />
                <h3 className="thing-card__title">Native .har.gz export</h3>
                <p className="thing-card__desc">
                  Streaming gzip compression and File System Access disk writes for large captures.
                </p>
              </div>

              <div className="thing-card">
                <KeyRound size={18} strokeWidth={1.8} color="var(--amber)" />
                <h3 className="thing-card__title">HMAC-SHA256 attestation</h3>
                <p className="thing-card__desc">
                  Cloud Vault re-verifies every capture server-side with enforced detector defaults.
                </p>
              </div>
            </div>

            <div className="disclosure-block">
              <button
                type="button"
                className="disclosure-trigger"
                aria-expanded={showGuarantees}
                onClick={() => setShowGuarantees((prev) => !prev)}
              >
                <span>
                  {showGuarantees
                    ? 'Hide full detector & verification coverage'
                    : 'Read full detector & verification coverage'}
                </span>
                {showGuarantees ? <ChevronUp size={15} /> : <ChevronDown size={15} />}
              </button>

              {showGuarantees && (
                <div className="disclosure-body">
                  <div className="spec-row">
                    <span className="spec-row__key">9 Secret Categories</span>
                    <span className="spec-row__val">
                      JWTs, Authorization/Bearer tokens, API keys (Stripe, AWS, GitHub, GCP,
                      OpenAI), session cookies, OAuth client secrets, private PEM keys, PII
                      credentials, custom sensitive headers, and high-entropy tokens.
                    </span>
                  </div>
                  <div className="spec-row">
                    <span className="spec-row__key">ReDoS &amp; Gzip Guardrails</span>
                    <span className="spec-row__val">
                      Custom organization regex rules are statically checked against catastrophic
                      backtracking, and CLI gzip decompression is capped to protect CI runners.
                    </span>
                  </div>
                  <div className="spec-row">
                    <span className="spec-row__key">Server-Enforced Vault Gate</span>
                    <span className="spec-row__val">
                      The Cloud Vault ignores client-supplied detector bypasses, enforces all 9
                      categories during server verification, and binds Firestore write rules to the
                      signed HMAC-SHA256 attestation.
                    </span>
                  </div>
                </div>
              )}
            </div>
          </section>

          {/* 6. Headless CLI & Optional Cloud Vault */}
          <section className="editorial-section">
            <div className="editorial-section__head">
              <div>
                <h2 className="section-title">Run headless in CI or share verified snapshots</h2>
                <p className="section-desc">
                  The same zero-DOM TypeScript engine powers the browser workbench and the Node CLI.
                  Sync organization rule profiles across both via the optional Cloud Vault.
                </p>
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

            <div className="vault-cta-strip">
              <div className="vault-cta-strip__copy">
                <div className="vault-cta-strip__title">
                  <Terminal size={15} color="var(--text-2)" />
                  Zero-Knowledge Cloud Vault
                </div>
                <p className="vault-cta-strip__desc">
                  Publish shareable sanitized snapshots, track release regression diffs, and export
                  synced org rule profiles for CI.
                </p>
              </div>
              <button type="button" className="btn btn--primary" onClick={onOpenVault}>
                Open Cloud Vault
                <ArrowRight size={14} className="btn-arrow" />
              </button>
            </div>
          </section>
        </div>
      </div>

      {/* 7. Quiet Editorial Footer */}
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
              Client-side HAR 1.2 sanitizer, differential regression workbench, and zero-knowledge
              vault.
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
