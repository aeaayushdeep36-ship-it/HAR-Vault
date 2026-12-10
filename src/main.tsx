import React from 'react';
import ReactDOM from 'react-dom/client';
import App from './App';
import './styles/tokens.css';
import './styles/workbench.css';

interface ErrorBoundaryState {
  hasError: boolean;
  message: string;
}

class BenchErrorBoundary extends React.Component<
  { children: React.ReactNode },
  ErrorBoundaryState
> {
  constructor(props: { children: React.ReactNode }) {
    super(props);
    this.state = { hasError: false, message: '' };
  }

  static getDerivedStateFromError(error: Error): ErrorBoundaryState {
    return { hasError: true, message: error.message || 'Unexpected workbench error' };
  }

  render() {
    if (this.state.hasError) {
      return (
        <div className="calibration-bay">
          <div className="panel-card">
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 12 }}>
              <h2>Something went wrong</h2>
              <button
                type="button"
                className="btn btn--primary"
                onClick={() => window.location.reload()}
              >
                Reset workbench
              </button>
            </div>
            <pre className="error-banner telemetry" style={{ margin: 0, whiteSpace: 'pre-wrap' }}>
              {this.state.message}
            </pre>
          </div>
        </div>
      );
    }
    return this.props.children;
  }
}

ReactDOM.createRoot(document.getElementById('root')!).render(
  <React.StrictMode>
    <BenchErrorBoundary>
      <App />
    </BenchErrorBoundary>
  </React.StrictMode>,
);
