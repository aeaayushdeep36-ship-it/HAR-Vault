import { Component, type ErrorInfo, type ReactNode } from 'react';

interface Props {
  children: ReactNode;
}

interface State {
  errorMessage: string | null;
}

export class VaultErrorBoundary extends Component<Props, State> {
  state: State = { errorMessage: null };

  static getDerivedStateFromError(error: Error): State {
    return { errorMessage: error.message || 'Unexpected Vault error' };
  }

  componentDidCatch(error: Error, info: ErrorInfo): void {
    console.error('VaultErrorBoundary caught:', error, info.componentStack);
  }

  render() {
    if (this.state.errorMessage) {
      return (
        <section className="bench-pane" style={{ padding: 24, gap: 12 }}>
          <h3 style={{ margin: 0 }}>Vault service encountered an error</h3>
          <p className="telemetry" style={{ color: 'var(--coral)', fontSize: 12, margin: 0 }}>
            {this.state.errorMessage}
          </p>
          <button
            type="button"
            className="btn"
            style={{ alignSelf: 'flex-start' }}
            onClick={() => this.setState({ errorMessage: null })}
          >
            Dismiss &amp; retry
          </button>
        </section>
      );
    }
    return this.props.children;
  }
}
