import { createRoot } from 'react-dom/client';
import App from './App.tsx';
import { StaticDemoAuthProvider } from './auth/staticDemoAuth';
import './index.css';

createRoot(document.getElementById('root')!).render(
  <StaticDemoAuthProvider>
    <App />
  </StaticDemoAuthProvider>,
);
