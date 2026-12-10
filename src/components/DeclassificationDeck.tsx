import { memo, useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { AlertTriangle, Eye, MousePointerClick } from 'lucide-react';
import { decodeBase64ToUtf8 } from '../engine/parseParityGate';
import type {
  AuditReport,
  EntryDetail,
  FormattedEntryBodyResult,
  HarEntry,
  SanitizeOptions,
  SecretCategory,
  SecretLedgerEntry,
} from '../engine/types';

type DeckTab = 'body' | 'headers' | 'cookies' | 'ledger';

interface DeclassificationDeckProps {
  detail: EntryDetail | null;
  ledger: SecretLedgerEntry[];
  audit: AuditReport;
  options: SanitizeOptions;
  onToggleCategory: (category: SecretCategory) => void;
  activeToken: string | null;
  onSelectToken: (token: string) => void;
  spaceHeld: boolean;
  onRequestFormattedBody?: (
    index: number,
    raw: boolean,
    includeFullBody?: boolean,
  ) => Promise<FormattedEntryBodyResult | null>;
}

const TOKEN_SPLIT_RE = /(<[A-Z_]+_\d+>)/g;
const TOKEN_EXACT_RE = /^<[A-Z_]+_\d+>$/;

function formatEntryPayloadFallback(entry: HarEntry): string {
  const sections: string[] = [];

  if (entry.request.postData?.text) {
    let reqBody = entry.request.postData.text;
    try {
      reqBody = JSON.stringify(JSON.parse(reqBody), null, 2);
    } catch {
      // Keep non-JSON text verbatim
    }
    sections.push(`// REQUEST BODY (${entry.request.postData.mimeType || 'text/plain'})\n${reqBody}`);
  }

  const content = entry.response.content;
  if (content?.text) {
    let respText = content.text;
    let label = content.mimeType || 'text/plain';
    if (content.encoding?.toLowerCase() === 'base64') {
      const decoded = decodeBase64ToUtf8(respText);
      if (decoded !== null) {
        respText = decoded;
        label = `${label} · base64-decoded preview`;
      }
    }
    try {
      respText = JSON.stringify(JSON.parse(respText), null, 2);
    } catch {
      // Keep NDJSON / SSE / plain text verbatim
    }
    sections.push(`// RESPONSE BODY (${label})\n${respText}`);
  }

  return sections.length > 0
    ? sections.join('\n\n')
    : '// No text or JSON body captured for this entry.';
}

export const DeclassificationDeck = memo(function DeclassificationDeck({
  detail,
  ledger,
  audit,
  options,
  onToggleCategory,
  activeToken,
  onSelectToken,
  spaceHeld,
  onRequestFormattedBody,
}: DeclassificationDeckProps) {
  const [tab, setTab] = useState<DeckTab>('body');
  const [dragPct, setDragPct] = useState<number | null>(null);
  const [fullSanitizedOverride, setFullSanitizedOverride] = useState<{
    index: number;
    text: string;
  } | null>(null);
  const [rawBodyCache, setRawBodyCache] = useState<{
    index: number;
    full: boolean;
    text: string;
  } | null>(null);
  const [loadingFullBody, setLoadingFullBody] = useState(false);
  const stageRef = useRef<HTMLDivElement>(null);
  const dragCleanupRef = useRef<(() => void) | null>(null);

  const effectiveShutterPct = spaceHeld ? 100 : (dragPct ?? 0);
  const isRawOpen = effectiveShutterPct > 0;
  const detailIndex = detail?.index ?? -1;

  // Clean up any active pointer drag listeners / rAF on unmount
  useEffect(() => {
    return () => {
      dragCleanupRef.current?.();
      dragCleanupRef.current = null;
    };
  }, []);

  // Reset full-body overrides when switching entries or after re-sanitization
  useEffect(() => {
    setFullSanitizedOverride(null);
    setRawBodyCache((prev) => (prev && prev.index === detailIndex ? prev : null));
  }, [detailIndex, detail?.formattedSanitizedBody]);

  const isFullLoaded = Boolean(
    fullSanitizedOverride && fullSanitizedOverride.index === detailIndex,
  );

  // Lazy-fetch raw formatted body inside the worker ONLY when shutter opens (> 0%)
  useEffect(() => {
    if (!isRawOpen || !detail) return;
    if (rawBodyCache && rawBodyCache.index === detail.index && rawBodyCache.full === isFullLoaded) {
      return;
    }
    let cancelled = false;
    if (onRequestFormattedBody) {
      void onRequestFormattedBody(detail.index, true, isFullLoaded).then((res) => {
        if (!cancelled && res) {
          setRawBodyCache({ index: detail.index, full: isFullLoaded, text: res.text });
        }
      });
    } else {
      setRawBodyCache({
        index: detail.index,
        full: isFullLoaded,
        text: formatEntryPayloadFallback(detail.raw),
      });
    }
    return () => {
      cancelled = true;
    };
  }, [isRawOpen, detail, isFullLoaded, rawBodyCache, onRequestFormattedBody]);

  const sanitizedText = useMemo(() => {
    if (!detail) return '';
    if (fullSanitizedOverride && fullSanitizedOverride.index === detail.index) {
      return fullSanitizedOverride.text;
    }
    if (detail.formattedSanitizedBody !== undefined) {
      return detail.formattedSanitizedBody;
    }
    return formatEntryPayloadFallback(detail.sanitized);
  }, [detail, fullSanitizedOverride]);

  const rawText = useMemo(() => {
    if (!isRawOpen || !detail) return '';
    if (rawBodyCache && rawBodyCache.index === detail.index) {
      return rawBodyCache.text;
    }
    if (onRequestFormattedBody) {
      return '// Loading raw body from worker…';
    }
    return formatEntryPayloadFallback(detail.raw);
  }, [isRawOpen, detail, rawBodyCache, onRequestFormattedBody]);

  const renderWithTokenStamps = useCallback(
    (text: string) => {
      const parts = text.split(TOKEN_SPLIT_RE);
      return parts.map((part, idx) => {
        if (part.length > 4 && part.charCodeAt(0) === 60 && TOKEN_EXACT_RE.test(part)) {
          const isActive = activeToken === part;
          return (
            <button
              key={idx}
              type="button"
              className={`token-stamp ${isActive ? 'token-stamp--active' : ''}`}
              onClick={() => onSelectToken(part)}
              title="Click to light up this token across requests"
            >
              {part}
            </button>
          );
        }
        return <span key={idx}>{part}</span>;
      });
    },
    [activeToken, onSelectToken],
  );

  // Memoize token-stamped body layer so scrubbing the raw shutter or holding Space never re-splits huge strings
  const memoizedSanitizedBodyNodes = useMemo(
    () => renderWithTokenStamps(sanitizedText),
    [sanitizedText, renderWithTokenStamps],
  );

  const handleLoadFullBody = useCallback(async () => {
    if (!detail || !onRequestFormattedBody || loadingFullBody) return;
    setLoadingFullBody(true);
    try {
      const res = await onRequestFormattedBody(detail.index, false, true);
      if (res) {
        setFullSanitizedOverride({ index: detail.index, text: res.text });
      }
    } finally {
      setLoadingFullBody(false);
    }
  }, [detail, onRequestFormattedBody, loadingFullBody]);

  // Coalesce high-frequency pointermove events to animation frames and skip duplicate integer percentages
  const handleScrubberPointerDown = useCallback((e: React.PointerEvent<HTMLDivElement>) => {
    e.preventDefault();
    const stage = stageRef.current;
    if (!stage) return;

    dragCleanupRef.current?.();

    let rafId: number | null = null;
    let pendingClientX = e.clientX;
    const rect = stage.getBoundingClientRect();
    const rectLeft = rect.left;
    const rectWidth = Math.max(1, rect.width);

    const commitPct = (clientX: number) => {
      const pct = Math.round(
        Math.max(0, Math.min(100, ((clientX - rectLeft) / rectWidth) * 100)),
      );
      setDragPct((prev) => (prev === pct ? prev : pct));
    };

    commitPct(e.clientX);

    const onMove = (ev: PointerEvent) => {
      pendingClientX = ev.clientX;
      if (rafId !== null) return;
      rafId = window.requestAnimationFrame(() => {
        rafId = null;
        commitPct(pendingClientX);
      });
    };

    const cleanup = () => {
      if (rafId !== null) {
        window.cancelAnimationFrame(rafId);
        rafId = null;
      }
      window.removeEventListener('pointermove', onMove);
      window.removeEventListener('pointerup', onUp);
      window.removeEventListener('pointercancel', onUp);
      dragCleanupRef.current = null;
    };

    const onUp = () => {
      cleanup();
      setDragPct(null);
    };

    dragCleanupRef.current = cleanup;
    window.addEventListener('pointermove', onMove);
    window.addEventListener('pointerup', onUp);
    window.addEventListener('pointercancel', onUp);
  }, []);

  if (!detail) {
    return (
      <section className="bench-pane pane-empty">
        <MousePointerClick size={22} strokeWidth={1.5} />
        <span style={{ marginTop: 8 }}>Select a request to inspect it</span>
      </section>
    );
  }

  const categories = Object.keys(options.enabledCategories) as SecretCategory[];
  const headerCount = detail.sanitized.request.headers.length + detail.sanitized.response.headers.length;
  const cookieCount = detail.sanitized.request.cookies.length + detail.sanitized.response.cookies.length;
  const showTruncatedBanner = Boolean(detail.bodyTruncated && !isFullLoaded);

  return (
    <section className="bench-pane" aria-label="Inspector">
      <div className="pane-subheader">
        <div className="deck-subtabs" role="tablist">
          {(
            [
              ['body', 'Body'],
              ['headers', `Headers · ${headerCount}`],
              ['cookies', `Cookies · ${cookieCount}`],
              ['ledger', `Redaction ledger · ${ledger.length}`],
            ] as Array<[DeckTab, string]>
          ).map(([id, label]) => (
            <button
              key={id}
              type="button"
              role="tab"
              aria-selected={tab === id}
              className="deck-subtab"
              onClick={() => setTab(id)}
            >
              {label}
            </button>
          ))}
        </div>

        <span className={`peek-hint ${effectiveShutterPct > 0 ? 'peek-hint--live' : ''}`}>
          <Eye size={13} strokeWidth={1.8} />
          {effectiveShutterPct > 0 ? (
            <span className="telemetry">Raw peek {effectiveShutterPct}%</span>
          ) : (
            <>
              Hold <span className="kbd">Space</span> to peek raw
            </>
          )}
        </span>
      </div>

      {audit.chromePreSanitizedWarning && (
        <div className="chrome-warning-banner">
          <AlertTriangle size={15} strokeWidth={1.8} color="var(--amber)" />
          <span>
            <strong>Pre-sanitized Chrome capture detected:</strong> no Cookie or Authorization
            headers were present in the input HAR.
          </span>
        </div>
      )}

      {tab === 'body' && showTruncatedBanner && (
        <div className="chrome-warning-banner" style={{ justifyContent: 'space-between' }}>
          <span>
            Large body preview truncated to 180 KB ({Math.round((detail.fullBodyChars ?? 0) / 1024)} KB total) to keep inspection instant.
          </span>
          <button
            type="button"
            className="btn btn--sm"
            disabled={loadingFullBody}
            onClick={() => void handleLoadFullBody()}
          >
            {loadingFullBody ? 'Loading…' : 'Load full body'}
          </button>
        </div>
      )}

      {tab === 'body' && (
        <div
          ref={stageRef}
          className="shutter-stage"
          style={{
            flex: 1,
            minHeight: 0,
            ['--shutter-pct' as string]: `${effectiveShutterPct}%`,
          }}
        >
          <pre className="shutter-sanitized-layer">{memoizedSanitizedBodyNodes}</pre>
          <pre
            className={`shutter-raw-layer ${effectiveShutterPct === 0 ? 'shutter-raw-layer--hidden' : ''}`}
            aria-hidden={effectiveShutterPct === 0}
          >
            {rawText}
          </pre>
          <div
            className="shutter-scrubber-handle"
            onPointerDown={handleScrubberPointerDown}
            title="Drag right to peek raw bytes; release to snap shut"
          >
            <span className="shutter-scrubber-tab">RAW</span>
          </div>
        </div>
      )}

      {tab === 'headers' && (
        <div className="pane-scroll">
          <table className="kv-table telemetry">
            <thead>
              <tr>
                <th style={{ width: 60 }}>Dir</th>
                <th style={{ width: 190 }}>Header</th>
                <th>{spaceHeld ? 'Raw value (space held)' : 'Sanitized value'}</th>
              </tr>
            </thead>
            <tbody>
              {(spaceHeld ? detail.raw.request.headers : detail.sanitized.request.headers).map((h, i) => (
                <tr key={`req-${i}`}>
                  <td className="dir-req">REQ</td>
                  <td className="cell-strong">{h.name}</td>
                  <td className="cell-wrap">{spaceHeld ? h.value : renderWithTokenStamps(h.value)}</td>
                </tr>
              ))}
              {(spaceHeld ? detail.raw.response.headers : detail.sanitized.response.headers).map((h, i) => (
                <tr key={`res-${i}`}>
                  <td className="dir-res">RES</td>
                  <td className="cell-strong">{h.name}</td>
                  <td className="cell-wrap">{spaceHeld ? h.value : renderWithTokenStamps(h.value)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      {tab === 'cookies' && (
        <div className="pane-scroll">
          <table className="kv-table telemetry">
            <thead>
              <tr>
                <th style={{ width: 60 }}>Dir</th>
                <th style={{ width: 170 }}>Cookie</th>
                <th>{spaceHeld ? 'Raw value (space held)' : 'Sanitized value'}</th>
              </tr>
            </thead>
            <tbody>
              {(spaceHeld ? detail.raw.request.cookies : detail.sanitized.request.cookies).map((c, i) => (
                <tr key={`rc-${i}`}>
                  <td className="dir-req">REQ</td>
                  <td className="cell-strong">{c.name}</td>
                  <td className="cell-wrap">{spaceHeld ? c.value : renderWithTokenStamps(c.value)}</td>
                </tr>
              ))}
              {(spaceHeld ? detail.raw.response.cookies : detail.sanitized.response.cookies).map((c, i) => (
                <tr key={`sc-${i}`}>
                  <td className="dir-res">RES</td>
                  <td className="cell-strong">{c.name}</td>
                  <td className="cell-wrap">{spaceHeld ? c.value : renderWithTokenStamps(c.value)}</td>
                </tr>
              ))}
              {cookieCount === 0 && (
                <tr>
                  <td colSpan={3} className="cell-muted">
                    No cookies on this entry.
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      )}

      {tab === 'ledger' && (
        <div className="pane-scroll" style={{ display: 'flex', flexDirection: 'column' }}>
          <div className="detector-bar">
            <span className="eyebrow" style={{ marginRight: 4 }}>
              Detectors
            </span>
            {categories.map((cat) => (
              <button
                key={cat}
                type="button"
                aria-pressed={options.enabledCategories[cat]}
                className="btn btn--sm"
                onClick={() => onToggleCategory(cat)}
              >
                {cat}
              </button>
            ))}
          </div>
          <table className="kv-table telemetry">
            <thead>
              <tr>
                <th>Pseudonym</th>
                <th>Category</th>
                <th>Masked</th>
                <th>Hits</th>
                <th>First seen</th>
              </tr>
            </thead>
            <tbody>
              {ledger.map((item) => (
                <tr key={item.token}>
                  <td>
                    <button
                      type="button"
                      className={`token-stamp ${activeToken === item.token ? 'token-stamp--active' : ''}`}
                      onClick={() => onSelectToken(item.token)}
                    >
                      {item.token}
                    </button>
                  </td>
                  <td>{item.category}</td>
                  <td className="cell-muted">{item.maskedPreview}</td>
                  <td>
                    {item.occurrences} ({item.entryIndices.length} req)
                  </td>
                  <td className="cell-muted">{item.firstSeenField}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </section>
  );
});
