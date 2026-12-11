import { Loader2 } from 'lucide-react';
import type { WorkerProgress } from '../engine/types';

interface LoadingBenchProps {
  title: string;
  subtitle?: string;
  progress?: WorkerProgress | null;
  onCancel?: () => void;
  variant?: 'page' | 'overlay' | 'inline';
  skeletonRows?: number;
}

export function LoadingBench({
  title,
  subtitle,
  progress,
  onCancel,
  variant = 'page',
  skeletonRows = 4,
}: LoadingBenchProps) {
  const pct = progress ? Math.max(4, Math.min(100, progress.percent)) : null;

  return (
    <div
      className={`loading-bench loading-bench--${variant}`}
      role="status"
      aria-live="polite"
      aria-busy="true"
    >
      <div className="loading-bench__card">
        <div className="loading-bench__header">
          <span className="loading-bench__spinner" aria-hidden="true">
            <Loader2 size={18} strokeWidth={2} className="hv-spin" />
          </span>
          <div className="loading-bench__titles">
            <div className="loading-bench__title">{title}</div>
            {(progress?.stage || subtitle) && (
              <div className="loading-bench__subtitle telemetry">
                {progress ? `${progress.stage} (${progress.percent}%)` : subtitle}
              </div>
            )}
          </div>
          {onCancel && (
            <button type="button" className="btn btn--sm" onClick={onCancel}>
              Cancel
            </button>
          )}
        </div>

        <div className="loading-bench__bar" aria-hidden="true">
          {pct !== null ? (
            <div className="loading-bench__bar-fill" style={{ width: `${pct}%` }} />
          ) : (
            <div className="loading-bench__bar-indeterminate" />
          )}
        </div>

        {skeletonRows > 0 && (
          <div className="loading-bench__skeletons" aria-hidden="true">
            {Array.from({ length: skeletonRows }, (_, idx) => (
              <div
                key={idx}
                className="loading-skeleton-line"
                style={{ width: `${92 - idx * 11}%`, animationDelay: `${idx * 70}ms` }}
              />
            ))}
          </div>
        )}
      </div>
    </div>
  );
}
