import { useMemo, useRef, useState } from 'react';
import { AlertTriangle, Eye, MousePointerClick } from 'lucide-react';
import { decodeBase64ToUtf8 } from '../engine/parseParityGate';
import type {
  AuditReport,
  EntryDetail,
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
}

const TOKEN_SPLIT_RE = /(<[A-Z_]+_\d+>)/g;

function formatEntryPayload(entry: HarEntry): string {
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

export function DeclassificationDeck({
  detail,
  ledger,
  audit,
  options,
  onToggleCategory,
  activeToken,
  onSelectToken,
  spaceHeld,
}: DeclassificationDeckProps) {
  const [tab, setTab] = useState<DeckTab>('body');
  const [dragPct, setDragPct] = useState<number | null>(null);
  const stageRef = useRef<HTMLDivElement>(null);

  const effectiveShutterPct = spaceHeld ? 100 : (dragPct ?? 0);

  const sanitizedText = useMemo(
    () => (detail ? formatEntryPayload(detail.sanitized) : ''),
    [detail],
  );
  const rawText = useMemo(() => (detail ? formatEntryPayload(detail.raw) : ''), [detail]);

  const renderWithTokenStamps = (text: string) => {
    const parts = text.split(TOKEN_SPLIT_RE);
    return parts.map((part, idx) => {
      if (part.startsWith('<') && part.endsWith('>') && /^<[A-Z_]+_\d+>$/.test(part)) {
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
  };

  const handleScrubberPointerDown = (e: React.PointerEvent<HTMLDivElement>) => {
    e.preventDefault();
    const stage = stageRef.current;
    if (!stage) return;

    const update = (clientX: number) => {
      const rect = stage.getBoundingClientRect();
      const pct = Math.max(0, Math.min(100, ((clientX - rect.left) / rect.width) * 100));
      setDragPct(Math.round(pct));
    };

    update(e.clientX);
    const onMove = (ev: PointerEvent) => update(ev.clientX);
    const onUp = () => {
      window.removeEventListener('pointermove', onMove);
      window.removeEventListener('pointerup', onUp);
      setDragPct(null);
    };
    window.addEventListener('pointermove', onMove);
    window.addEventListener('pointerup', onUp);
  };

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
          <pre className="shutter-sanitized-layer">{renderWithTokenStamps(sanitizedText)}</pre>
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
}
