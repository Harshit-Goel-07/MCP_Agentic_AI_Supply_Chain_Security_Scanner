import React from "react";

interface State {
  hasError: boolean;
  message: string;
}

export class ErrorBoundary extends React.Component<{ children: React.ReactNode }, State> {
  constructor(props: { children: React.ReactNode }) {
    super(props);
    this.state = { hasError: false, message: "" };
  }

  static getDerivedStateFromError(error: Error): State {
    return { hasError: true, message: error.message || "Unexpected rendering error." };
  }

  render() {
    if (this.state.hasError) {
      return (
        <div className="app-content">
          <div role="alert" className="alert alert-error">
            <strong>Something went wrong:</strong> {this.state.message}
          </div>
          <button
            type="button"
            className="btn btn-primary"
            onClick={() => this.setState({ hasError: false, message: "" })}
          >
            Reload View
          </button>
        </div>
      );
    }
    return this.props.children;
  }
}
