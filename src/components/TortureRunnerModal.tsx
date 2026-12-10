import { CheckCircle2, Play, XCircle } from 'lucide-react';
import type { TortureCaseResult } from '../engine/types';

interface TortureRunnerModalProps {
  results: TortureCaseResult[] | null;
  isRunning: boolean;
  onRun: () => void;
}

export function TortureRunnerModal({ results, isRunning, onRun }: TortureRunnerModalProps) {
  const v1PassCount = results ? results.filter((r) => r.v1Passed).length : 0;
  const v2PassCount = results ? results.filter((r) => r.v2Passed).length : 0;

  return (
    <main className="torture-bench">
      <div className="telemetry-bar">
        <div className="telemetry-strip">
          <div className="telemetry-stat">
            <span className="telemetry-stat__label">Adversarial regression corpus</span>
            <span className="telemetry-stat__val telemetry" style={{ maxWidth: 'none' }}>
              15 real-world edge cases · Multiplex #165/#181/#183 · cloudflare #49/#44/#34
            </span>
          </div>
          {results && (
            <>
              <div className="telemetry-stat">
                <span className="telemetry-stat__label">v1 naive regex</span>
                <span className="score score--bad">
                  {v1PassCount}/{results.length}
                </span>
              </div>
              <div className="telemetry-stat">
                <span className="telemetry-stat__label">v2 HarVault AST</span>
                <span className="score score--ok">
                  {v2PassCount}/{results.length}
                </span>
              </div>
            </>
          )}
        </div>

        <button type="button" className="btn btn--primary" disabled={isRunning} onClick={onRun}>
          <Play size={13} strokeWidth={2} />
          {isRunning ? 'Running…' : 'Re-run all 15 cases'}
        </button>
      </div>

      <div className="torture-body">
        <div className="bench-pane" style={{ flex: 1 }}>
          <div className="torture-scroll">
            <table className="kv-table telemetry">
              <thead>
                <tr>
                  <th style={{ width: 84 }}>Case</th>
                  <th style={{ width: 132 }}>Issue</th>
                  <th>Adversarial scenario</th>
                  <th style={{ width: 240 }}>v1 naive regex</th>
                  <th style={{ width: 170 }}>v2 HarVault AST</th>
                  <th style={{ width: 84 }}>Time</th>
                </tr>
              </thead>
              <tbody>
                {!results ? (
                  <tr>
                    <td colSpan={6} className="empty-note">
                      Running the torture suite in an isolated Web Worker…
                    </td>
                  </tr>
                ) : (
                  results.map((r) => (
                    <tr key={r.id}>
                      <td className="cell-strong" style={{ whiteSpace: 'nowrap' }}>{r.id}</td>
                      <td style={{ color: 'var(--sky)', fontWeight: 600 }}>{r.issueRef}</td>
                      <td>
                        <div className="case-name">{r.name}</div>
                        <div className="case-desc">{r.description}</div>
                      </td>
                      <td>
                        {r.v1Passed ? (
                          <span className="badge badge--ok">
                            <CheckCircle2 size={11} /> Pass
                          </span>
                        ) : (
                          <div style={{ display: 'flex', flexDirection: 'column', gap: 4 }}>
                            <span className="badge badge--bad" style={{ width: 'fit-content' }}>
                              <XCircle size={11} /> Fail
                            </span>
                            <span style={{ fontSize: 10, color: 'var(--coral)' }}>
                              {r.v1FailureReason}
                            </span>
                          </div>
                        )}
                      </td>
                      <td>
                        {r.v2Passed ? (
                          <span className="badge badge--ok">
                            <CheckCircle2 size={11} /> Pass · 0 leaks
                          </span>
                        ) : (
                          <span className="badge badge--bad">
                            <XCircle size={11} /> {r.v2FailureReason}
                          </span>
                        )}
                      </td>
                      <td className="cell-muted">{r.durationMs.toFixed(1)}ms</td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>
        </div>
      </div>
    </main>
  );
}
