import React from 'react';
import { createRoot } from 'react-dom/client';
import App from './App.tsx';
import { StaticDemoAuthProvider } from './auth/staticDemoAuth';
import './index.css';

interface BoundaryState { error: Error | null; }

class AppErrorBoundary extends React.Component<{ children: React.ReactNode }, BoundaryState> {
  state: BoundaryState = { error: null };
  static getDerivedStateFromError(error: Error): BoundaryState { return { error }; }
  render() {
    if (this.state.error) {
      return <div className='min-h-screen bg-[#0B0E14] text-rose-200 p-6 font-mono text-xs'><div className='font-bold text-sm text-rose-400 mb-2'>Render Error Caught</div><pre className='whitespace-pre-wrap break-all'>{this.state.error.stack || this.state.error.message}</pre></div>;
    }
    return this.props.children;
  }
}

createRoot(document.getElementById('root')!).render(<AppErrorBoundary><StaticDemoAuthProvider><App /></StaticDemoAuthProvider></AppErrorBoundary>);
