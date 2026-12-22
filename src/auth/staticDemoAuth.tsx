import React, { createContext, useContext, useEffect, useMemo, useState } from 'react';

export type DemoRole = 'admin' | 'analyst' | 'viewer';

export interface DemoUser {
  id: string;
  username: string;
  displayName: string;
  role: DemoRole;
  isStaticDemo: true;
}

interface DemoAuthContextValue {
  user: DemoUser;
  isStaticMode: boolean;
  setRole: (role: DemoRole) => void;
  resetDemoSession: () => void;
}

const STORAGE_KEY = 'sentinelx_static_demo_role';
const VALID_ROLES: DemoRole[] = ['admin', 'analyst', 'viewer'];

export function detectStaticDemoMode(): boolean {
  if (import.meta.env.VITE_STATIC_DEMO === 'true') return true;
  if (typeof window === 'undefined') return false;
  const host = window.location.hostname;
  return host.endsWith('.github.io') || (!import.meta.env.VITE_API_BASE_URL && import.meta.env.PROD);
}

function resolveInitialRole(): DemoRole {
  if (typeof window !== 'undefined') {
    const saved = window.sessionStorage.getItem(STORAGE_KEY) as DemoRole | null;
    if (saved && VALID_ROLES.includes(saved)) return saved;
  }
  const envRole = import.meta.env.VITE_DEMO_ROLE as DemoRole | undefined;
  return envRole && VALID_ROLES.includes(envRole) ? envRole : 'admin';
}

function buildDemoUser(role: DemoRole): DemoUser {
  return {
    id: `demo-${role}`,
    username: `demo.${role}@sentinelx.local`,
    displayName: `Demo ${role.toUpperCase()}`,
    role,
    isStaticDemo: true,
  };
}

const DemoAuthContext = createContext<DemoAuthContextValue | null>(null);

export const StaticDemoAuthProvider: React.FC<{ children: React.ReactNode }> = ({ children }) => {
  const isStaticMode = useMemo(() => detectStaticDemoMode(), []);
  const [role, setRoleState] = useState<DemoRole>(() => resolveInitialRole());

  useEffect(() => {
    if (typeof window !== 'undefined') {
      window.sessionStorage.setItem(STORAGE_KEY, role);
    }
  }, [role]);

  const resetDemoSession = () => {
    const defaultRole = resolveInitialRole();
    if (typeof window !== 'undefined') {
      window.sessionStorage.removeItem(STORAGE_KEY);
    }
    setRoleState(defaultRole);
  };

  const value = useMemo<DemoAuthContextValue>(
    () => ({
      user: buildDemoUser(role),
      isStaticMode,
      setRole: (nextRole) => setRoleState(nextRole),
      resetDemoSession,
    }),
    [role, isStaticMode]
  );

  return <DemoAuthContext.Provider value={value}>{children}</DemoAuthContext.Provider>;
};

export function useDemoAuth(): DemoAuthContextValue {
  const ctx = useContext(DemoAuthContext);
  if (!ctx) {
    throw new Error('useDemoAuth must be used inside StaticDemoAuthProvider');
  }
  return ctx;
}

export const RoleSwitcherBar: React.FC = () => {
  const { user, isStaticMode, setRole, resetDemoSession } = useDemoAuth();
  if (!isStaticMode) return null;

  return (
    <div className="flex flex-wrap items-center justify-between gap-2 border-b border-amber-500/30 bg-amber-950/40 px-4 py-2 text-xs text-amber-100">
      <div className="flex items-center gap-2">
        <span className="rounded bg-amber-500/20 px-2 py-0.5 font-semibold text-amber-300">
          STATIC DEMO
        </span>
        <span>
          Signed in as <strong>{user.displayName}</strong> ({user.username})
        </span>
      </div>

      <div className="flex items-center gap-1.5">
        <span className="mr-1 text-amber-200/80">Role:</span>
        {VALID_ROLES.map((item) => {
          const active = user.role === item;
          return (
            <button
              key={item}
              type="button"
              onClick={() => setRole(item)}
              className={`rounded px-2.5 py-1 font-medium transition ${
                active
                  ? 'bg-amber-400 text-slate-950'
                  : 'bg-slate-900/70 text-amber-100 hover:bg-slate-800'
              }`}
            >
              {item}
            </button>
          );
        })}
        <button
          type="button"
          onClick={resetDemoSession}
          className="ml-1 rounded border border-amber-400/40 px-2 py-1 text-amber-200 hover:bg-amber-900/50"
        >
          Reset
        </button>
      </div>
    </div>
  );
};
