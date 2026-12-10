import { useEffect, useState } from 'react';
import { Download, FlaskConical, GitCompareArrows, Lock, ShieldCheck } from 'lucide-react';
import type { AuditReport } from '../engine/types';

export type BenchMode = 'sanitize' | 'diff' | 'torture';

interface InstrumentHeaderProps {
  mode: BenchMode;
  onModeChange: (mode: BenchMode) => void;
  audit: AuditReport | null;
  hasSession: boolean;
  onExport: () => void;
  onResetHome: () => void;
}

export function BrandMark({ size = 30 }: { size?: number }) {
  return (
    <svg
      className="brand-mark"
      width={size}
      height={size}
      viewBox="0 0 32 32"
      aria-hidden="true"
    >
      <rect width="32" height="32" rx="9" fill="#0c1015" />
      <rect x="1" y="1" width="30" height="30" rx="8" fill="none" stroke="#3de0a5" strokeOpacity="0.55" strokeWidth="1.5" />
      <path d="M10 10v12M22 10v12M10 16h12" stroke="#eaeef4" strokeWidth="2.6" strokeLinecap="round" />
      <rect x="14" y="13.5" width="4" height="5" rx="1" fill="#3de0a5" />
    </svg>
  );
}

export function InstrumentHeader({
  mode,
  onModeChange,
  audit,
  hasSession,
  onExport,
  onResetHome,
}: InstrumentHeaderProps) {
  const [egressBytes, setEgressBytes] = useState(0);

  useEffect(() => {
    if (typeof PerformanceObserver === 'undefined') return;
    try {
      const obs = new PerformanceObserver((list) => {
        for (const entry of list.getEntries()) {
          const res = entry as PerformanceResourceTiming;
          if (res.initiatorType === 'fetch' || res.initiatorType === 'xmlhttprequest') {
            setEgressBytes((prev) => prev + (res.transferSize || 0));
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
    <header className="instrument-header">
      <div
        className="brand-plate"
        onClick={onResetHome}
        role="button"
        tabIndex={0}
        onKeyDown={(e) => {
          if (e.key === 'Enter' || e.key === ' ') onResetHome();
        }}
        title="Back to start"
      >
        <BrandMark />
        <span className="brand-name">HarVault</span>
        <span className="brand-rev telemetry">v2.0</span>
      </div>

      <nav className="mode-switch" role="tablist" aria-label="Workbench mode">
        <button
          type="button"
          role="tab"
          aria-selected={mode === 'sanitize'}
          className="mode-switch__btn"
          onClick={() => onModeChange('sanitize')}
        >
          <ShieldCheck size={14} strokeWidth={1.8} />
          Sanitize
        </button>
        <button
          type="button"
          role="tab"
          aria-selected={mode === 'diff'}
          className="mode-switch__btn"
          onClick={() => onModeChange('diff')}
        >
          <GitCompareArrows size={14} strokeWidth={1.8} />
          Diff
        </button>
        <button
          type="button"
          role="tab"
          aria-selected={mode === 'torture'}
          className="mode-switch__btn"
          onClick={() => onModeChange('torture')}
        >
          <FlaskConical size={14} strokeWidth={1.8} />
          Torture suite
        </button>
      </nav>

      <div
        className={`airgap-sentinel telemetry ${egressBytes > 0 ? 'airgap-sentinel--alert' : ''}`}
        title="Live PerformanceObserver counting outbound fetch/XHR transfer bytes"
      >
        <span className="airgap-led" />
        <span>Airgap active · {egressBytes} B egress</span>
      </div>

      <div className="audit-gate" aria-label="Cryptographic audit gate">
        <div className="audit-cell">
          <span className="audit-cell__label">PARSE PARITY</span>
          <span
            className={`audit-cell__value telemetry ${
              !audit ? '' : parityOk ? 'audit-cell__value--ok' : 'audit-cell__value--warn'
            }`}
          >
            {audit ? `${audit.parseParity.parityPercent.toFixed(1)}%` : '—'}
          </span>
        </div>

        <div className="audit-cell">
          <span className="audit-cell__label">LEAK SCAN</span>
          <span
            className={`audit-cell__value telemetry ${
              !audit ? '' : leaksOk ? 'audit-cell__value--ok' : 'audit-cell__value--warn'
            }`}
          >
            {audit
              ? leaksOk
                ? '0 leaks'
                : `${audit.leakGate.residualLeaks.length} leaks`
              : '—'}
          </span>
        </div>

        <button
          type="button"
          disabled={!exportUnlocked}
          onClick={onExport}
          className={`btn audit-export-btn ${exportUnlocked ? 'btn--primary' : 'btn--locked'}`}
          title={
            exportUnlocked
              ? 'Export verified sanitized HAR (Ctrl/Cmd+E)'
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
              {hasSession ? 'Locked' : 'Standby'}
            </>
          )}
        </button>
      </div>
    </header>
  );
}
