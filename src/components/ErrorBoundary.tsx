import React, { ErrorInfo } from 'react';

interface Props {
  children: React.ReactNode;
}

interface State {
  hasError: boolean;
  error: Error | null;
}

export class ErrorBoundary extends React.Component<Props, State> {
  public state: State = { hasError: false, error: null };
  public props: Props;

  constructor(props: Props) {
    super(props);
    this.props = props;
  }

  static getDerivedStateFromError(error: Error): State {
    return { hasError: true, error };
  }

  componentDidCatch(error: Error, errorInfo: ErrorInfo) {
    console.error('Uncaught error:', error, errorInfo);
  }

  render() {
    if (this.state.hasError) {
      return (
        <div className="min-h-screen bg-black flex items-center justify-center p-4 font-mono text-green-400">
          <div className="max-w-2xl bg-gray-900 border border-red-500 rounded-md p-8 shadow-2xl">
            <h1 className="text-3xl font-bold text-red-500 mb-4">[FATAL ERROR]</h1>
            <p className="mb-4">
              The application encountered an unexpected error and needs to be restarted.
            </p>
            <pre className="bg-black p-4 rounded text-sm text-red-300 overflow-auto mb-6 whitespace-pre-wrap">
              {this.state.error?.message}
            </pre>
            <button
              onClick={() => window.location.reload()}
              className="px-6 py-2 bg-red-900/50 border border-red-500 text-red-300 rounded hover:bg-red-800/50 transition-colors"
            >
              REBOOT SYSTEM
            </button>
          </div>
        </div>
      );
    }

    return this.props.children;
  }
}
