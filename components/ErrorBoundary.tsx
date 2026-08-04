import { Component, ErrorInfo, ReactNode } from 'react';

interface ErrorBoundaryProps {
  children: ReactNode;
}

interface ErrorBoundaryState {
  hasError: boolean;
}

/**
 * ErrorBoundary global : évite un écran blanc en cas d'erreur de rendu.
 */
class ErrorBoundary extends Component<ErrorBoundaryProps, ErrorBoundaryState> {
  constructor(props: ErrorBoundaryProps) {
    super(props);
    this.state = { hasError: false };
  }

  static getDerivedStateFromError(): ErrorBoundaryState {
    return { hasError: true };
  }

  componentDidCatch(error: Error, info: ErrorInfo): void {
    console.error('[ErrorBoundary] Uncaught render error:', error, info.componentStack);
  }

  handleReload = (): void => {
    window.location.reload();
  };

  render(): ReactNode {
    if (this.state.hasError) {
      return (
        <div className="min-h-screen bg-black text-green-400 font-mono flex flex-col items-center justify-center p-8 text-center">
          <h1 className="text-2xl font-bold text-red-500 mb-4">&gt;_ [SYSTEM FAILURE]</h1>
          <p className="text-gray-400 mb-6">
            Une erreur inattendue a interrompu l'application.
            <br />
            An unexpected error interrupted the application.
          </p>
          <button
            onClick={this.handleReload}
            className="px-6 py-2 bg-green-700 text-white border border-green-500 rounded-sm font-bold hover:bg-green-600 transition-colors animate-press-down"
          >
            REBOOT / Recharger
          </button>
        </div>
      );
    }
    return this.props.children;
  }
}

export default ErrorBoundary;
