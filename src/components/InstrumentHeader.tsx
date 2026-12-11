import { useEffect, useState } from 'react';
import { Archive, ArrowRight, Download, Lock } from 'lucide-react';
import type { AuditReport } from '../engine/types';
import type { HarExportFormat } from '../utils/exportHar';

export type BenchMode = 'sanitize' | 'diff' | 'vault' | 'torture';

interface InstrumentHeaderProps {
  mode: BenchMode;
  onModeChange: (mode: BenchMode) => void;
  audit: AuditReport | null;
  hasSession: boolean;
  isWorkbench: boolean;
  onTryDemo: () => void;
  onExport: (format?: HarExportFormat) => void;
  onResetHome: () => void;
}

export function BrandLockup({ size = 'header' }: { size?: 'header' | 'workbench' | 'footer' }) {
  const [markFailed, setMarkFailed] = useState(false);
  const [wordmarkFailed, setWordmarkFailed] = useState(false);

  if (markFailed && wordmarkFailed) {
    return <span className="brand-name">HAR Vault</span>;
  }

  return (
    <span className={`brand-lockup-group brand-lockup-group--${size}`}>
      {!markFailed && (
        <img
          src="/assets/aistudio/image_10fd930e.png"
          alt=""
          aria-hidden="true"
          referrerPolicy="no-referrer"
          className="brand-mark-img"
          onError={() => setMarkFailed(true)}
        />
      )}
      {!wordmarkFailed ? (
        <img
          src="/assets/aistudio/image_42e3b2b5.png"
          alt="HAR Vault"
          referrerPolicy="no-referrer"
          className="brand-wordmark-img"
          onError={() => setWordmarkFailed(true)}
        />
      ) : (
        <span className="brand-name">HAR Vault</span>
      )}
    </span>
  );
}

function isVerifiedVaultEndpoint(url: string): boolean {
  try {
    const parsed = new URL(url, window.location.origin);
    if (parsed.origin === window.location.origin && parsed.pathname.startsWith('/api/')) {
      return true;
    }
    const host = parsed.hostname.toLowerCase();
    return (
      host.endsWith('firestore.googleapis.com') ||
      host.endsWith('identitytoolkit.googleapis.com') ||
      host.endsWith('securetoken.googleapis.com')
    );
  } catch {
    return false;
  }
}

export function InstrumentHeader({
  mode,
  onModeChange,
  audit,
  hasSession,
  isWorkbench,
  onTryDemo,
  onExport,
  onResetHome,
}: InstrumentHeaderProps) {
  const [untrustedBytes, setUntrustedBytes] = useState(0);
  const [vaultBytes, setVaultBytes] = useState(0);

  useEffect(() => {
    if (typeof PerformanceObserver === 'undefined') return;
    try {
      const obs = new PerformanceObserver((list) => {
        for (const entry of list.getEntries()) {
          const res = entry as PerformanceResourceTiming;
          if (res.initiatorType === 'fetch' || res.initiatorType === 'xmlhttprequest') {
            const bytes = res.transferSize || 0;
            if (isVerifiedVaultEndpoint(res.name)) {
              setVaultBytes((prev) => prev + bytes);
            } else {
              setUntrustedBytes((prev) => prev + bytes);
            }
          }
        }
      });
      obs.observe({ type: 'resource', buffered: false });
      return () => obs.disconnect();
    } catch {
      return undefined;
    }
  }, []);

  const parityOk = audit
    ? audit.parseParity.parityPercent === 100 && audit.parseParity.devToolsCompatible
    : false;
  const leaksOk = audit ? audit.leakGate.passed : false;
  const exportUnlocked = Boolean(hasSession && audit && parityOk && leaksOk);

  return (
    <header className={`site-header ${isWorkbench ? 'site-header--workbench' : ''}`}>
      <div className="site-header__inner">
        <button
          type="button"
          className="brand-plate"
          onClick={onResetHome}
          aria-label="HarVault home"
          title="Back to HAR Vault home"
        >
          <BrandLockup size={isWorkbench ? 'workbench' : 'header'} />
        </button>

        <nav className="mode-switch" role="tablist" aria-label="Workbench mode">
          <button
            type="button"
            role="tab"
            aria-selected={mode === 'sanitize'}
            className="mode-switch__btn"
            onClick={() => onModeChange('sanitize')}
          >
            Sanitize
          </button>
          <button
            type="button"
            role="tab"
            aria-selected={mode === 'diff'}
            className="mode-switch__btn"
            onClick={() => onModeChange('diff')}
          >
            Diff
          </button>
          <button
            type="button"
            role="tab"
            aria-selected={mode === 'vault'}
            className="mode-switch__btn"
            onClick={() => onModeChange('vault')}
          >
            Vault
          </button>
          <button
            type="button"
            role="tab"
            aria-selected={mode === 'torture'}
            className="mode-switch__btn"
            onClick={() => onModeChange('torture')}
          >
            Torture suite
          </button>
        </nav>

        <div className="header-actions" aria-label={isWorkbench ? 'Audit status and export' : 'Get started'}>
          {!isWorkbench ? (
            <button
              type="button"
              className="btn btn--primary"
              onClick={onTryDemo}
            >
              Try live demo
              <ArrowRight size={14} strokeWidth={2} className="btn-arrow" />
            </button>
          ) : (
            <>
              <div
                className="header-audit-inline telemetry"
                title={
                  vaultBytes > 0
                    ? `Live PerformanceObserver: 0 B raw/untrusted egress (${vaultBytes} B sanitized vault traffic)`
                    : 'Live PerformanceObserver counting outbound fetch/XHR transfer bytes'
                }
              >
                <span className={untrustedBytes > 0 ? 'audit-val--warn' : 'audit-val--ok'}>
                  {untrustedBytes > 0
                    ? `Egress alert: ${untrustedBytes} B`
                    : vaultBytes > 0
                      ? '0 B raw egress'
                      : '0 B egress'}
                </span>

                {audit && (
                  <>
                    <span className="header-audit-sep" aria-hidden="true">·</span>
                    <span className={parityOk ? 'audit-val--ok' : 'audit-val--warn'}>
                      Parity {audit.parseParity.parityPercent.toFixed(1)}%
                    </span>
                    <span className="header-audit-sep" aria-hidden="true">·</span>
                    <span className={leaksOk ? 'audit-val--ok' : 'audit-val--warn'}>
                      {leaksOk ? '0 leaks' : `${audit.leakGate.residualLeaks.length} leaks`}
                    </span>
                  </>
                )}
              </div>

              <span className="header-rule-v" aria-hidden="true" />

              <div className="audit-export-group">
                <button
                  type="button"
                  disabled={!exportUnlocked}
                  onClick={() => onExport('har')}
                  className={`btn audit-export-btn ${exportUnlocked ? 'btn--primary' : 'btn--locked'}`}
                  title={
                    exportUnlocked
                      ? 'Export verified sanitized .har (streams via File System Access API when available)'
                      : 'Locked until a HAR is loaded with 100% parse parity and 0 leaks'
                  }
                >
                  {exportUnlocked ? (
                    <>
                      <Download size={14} strokeWidth={2} />
                      Export HAR
                    </>
                  ) : (
                    <>
                      <Lock size={13} strokeWidth={2} />
                      {hasSession ? 'Export locked' : 'No capture'}
                    </>
                  )}
                </button>

                {exportUnlocked && (
                  <button
                    type="button"
                    onClick={() => onExport('har.gz')}
                    className="btn audit-export-gz-btn telemetry"
                    title="Stream-compress and save as .har.gz using native CompressionStream('gzip')"
                  >
                    <Archive size={13} strokeWidth={1.8} />
                    .gz
                  </button>
                )}
              </div>
            </>
          )}
        </div>
      </div>
    </header>
  );
}
