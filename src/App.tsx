import { useCallback, useEffect, useMemo, useState } from 'react';
import type {
  AuthStatusResponse,
  AuthUser,
  SecurityIncident,
  SecurityState,
} from './types/security';
import { TopNav, type NavSection } from './components/TopNav';
import { OverviewView } from './components/OverviewView';
import { FirewallView } from './components/FirewallView';
import { EdrView } from './components/EdrView';
import { IncidentsView } from './components/IncidentsView';
import { AiAssistantView } from './components/AiAssistantView';
import { ArchitectureView } from './components/ArchitectureView';
import { ConfirmDialog } from './components/ConfirmDialog';
import { AuthGate } from './components/AuthGate';
import { SecurityAccessModal } from './components/SecurityAccessModal';
import { RoleSwitcherBar, useDemoAuth } from './auth/staticDemoAuth';
import { authFetch, setAuthToken, setUnauthorizedHandler } from './utils/apiClient';

function createStaticDemoState(): SecurityState {
  const now = new Date().toISOString();
  return {
    endpoints: [
      {
        id: 'ep-01',
        hostname: 'WS-FIN-014.corp.local',
        ipAddress: '10.20.14.114',
        os: 'Windows 11 Pro 24H2',
        status: 'online',
        riskLevel: 'high',
        agentVersion: '0.2.1-sim',
        lastSeen: now,
        user: 'somwang.r',
          riskScore: 76,
          cpuPercent: 68,
          memoryPercent: 74,
        processes: [],
          connections: [],
          persistence: [],
      },
      {
        id: 'ep-02',
        hostname: 'SRV-APP-003.corp.local',
        ipAddress: '10.20.8.43',
        os: 'Windows Server 2022',
        status: 'online',
        riskLevel: 'critical',
        agentVersion: '0.2.1-sim',
        lastSeen: now,
        user: 'svc-app-runner',
          riskScore: 84,
          cpuPercent: 72,
          memoryPercent: 81,
        processes: [],
          connections: [],
          persistence: [],
      },
      {
        id: 'ep-03',
        hostname: 'WS-HR-009.corp.local',
        ipAddress: '10.20.22.89',
        os: 'Windows 11 Enterprise',
        status: 'isolated',
        riskLevel: 'medium',
        agentVersion: '0.2.1-sim',
        lastSeen: now,
        user: 'hr.ops02',
          riskScore: 45,
          cpuPercent: 52,
          memoryPercent: 61,
        processes: [],
          connections: [],
          persistence: [],
      },
    ],
    firewallRules: [
      {
        id: 'fw-101',
        name: 'Block Outbound SMB / RPC Lateral Movement',
        direction: 'outbound',
        protocol: 'TCP',
        port: '445,135,139',
        sourceIp: '10.20.0.0/16',
        destinationIp: '0.0.0.0/0',
        action: 'block',
        enabled: true,
        hitCount: 148,
      },
      {
        id: 'fw-102',
        name: 'Allow HTTPS Telemetry & AI Triage API',
        direction: 'outbound',
        protocol: 'TCP',
        port: '443',
        sourceIp: '10.20.0.0/16',
        destinationIp: '0.0.0.0/0',
        action: 'allow',
        enabled: true,
        hitCount: 4920,
      },
    ],
    incidents: [
      {
        id: 'INC-2026-084',
        title: 'Suspicious PowerShell Encoded Command & C2 Beacon',
        severity: 'critical',
        status: 'open',
        sourceIp: '10.20.14.114',
        targetHostname: 'WS-FIN-014.corp.local',
        detectedAt: now,
        summary: 'Detected encoded PowerShell execution and suspicious external beacon.',
      },
      {
        id: 'INC-2026-085',
        title: 'Repeated Port Scan on Internal Subnet',
        severity: 'high',
        status: 'investigating',
        sourceIp: '10.20.8.43',
        targetHostname: 'SRV-APP-003.corp.local',
        detectedAt: now,
        summary: 'Repeated internal port scan detected across subnet.',
      },
    ],
      trafficLogs: [
        {
          id: 'log-01',
          timestamp: now,
          direction: 'outbound',
          protocol: 'TCP',
          sourceIp: '10.20.14.114',
          destinationIp: '198.51.100.42',
          port: 4444,
          action: 'block',
          matchedRuleId: 'fw-101',
          endpointHostname: 'WS-FIN-014.corp.local',
          threatTag: 'C2-Beacon',
        },
        {
          id: 'log-02',
          timestamp: now,
          direction: 'outbound',
          protocol: 'TCP',
          sourceIp: '10.20.8.43',
          destinationIp: '93.184.216.34',
          port: 443,
          action: 'allow',
          matchedRuleId: 'fw-102',
          endpointHostname: 'SRV-APP-003.corp.local',
        },
      ],
      trafficSeries: [
        { label: '02:00', allowed: 1120, blocked: 14, suspicious: 3 },
        { label: '03:00', allowed: 1185, blocked: 19, suspicious: 4 },
        { label: '04:00', allowed: 1240, blocked: 22, suspicious: 5 },
        { label: '05:00', allowed: 1310, blocked: 27, suspicious: 6 },
        { label: '06:00', allowed: 1420, blocked: 31, suspicious: 8 },
        { label: '07:00', allowed: 1495, blocked: 26, suspicious: 5 },
        { label: '08:00', allowed: 1560, blocked: 34, suspicious: 7 },
      ],
      auditLog: [
        {
          id: 'aud-01',
          seq: 1,
          timestamp: now,
          actor: 'demo.admin@sentinelx.local',
          actorRole: 'admin',
          result: 'success',
          mode: 'simulation',
          action: 'STATIC_DEMO_INIT',
          target: 'SentinelX-AI',
          category: 'Security',
        },
      ],
  } as unknown as SecurityState;
}

export default function App() {
  const { user: demoUser, isStaticMode, resetDemoSession } = useDemoAuth();

  const [authStatus, setAuthStatus] = useState<AuthStatusResponse | null>(null);
  const [authUser, setAuthUser] = useState<AuthUser | null>(null);
  const [authChecked, setAuthChecked] = useState(false);

  const [section, setSection] = useState<NavSection>('overview');
  const [state, setState] = useState<SecurityState | null>(() =>
    isStaticMode ? createStaticDemoState() : null,
  );
  const [loading, setLoading] = useState(false);
  const [loadError, setLoadError] = useState<string | null>(null);

  const [globalSearch, setGlobalSearch] = useState('');
  const [scanning, setScanning] = useState(false);

  // Cross-module navigation handoffs
  const [targetEndpointId, setTargetEndpointId] = useState<string | null>(null);
  const [targetIncidentId, setTargetIncidentId] = useState<string | null>(null);
  const [aiIncidentId, setAiIncidentId] = useState<string | null>(null);

  const [toast, setToast] = useState<{ message: string; tone: 'info' | 'error' } | null>(null);
  const [resetOpen, setResetOpen] = useState(false);
  const [resetting, setResetting] = useState(false);
  const [securityModalOpen, setSecurityModalOpen] = useState(false);

  const effectiveUser = useMemo<AuthUser | null>(() => {
    if (isStaticMode) {
      return {
        username: demoUser.username,
        role: demoUser.role,
      } as AuthUser;
    }
    return authUser;
  }, [isStaticMode, demoUser, authUser]);

  const effectiveAuthStatus = useMemo<AuthStatusResponse | null>(() => {
    if (isStaticMode && effectiveUser) {
      return {
        initialized: true,
        setupRequired: false,
        envPasscodeEnabled: false,
        sessionUser: effectiveUser,
      } as AuthStatusResponse;
    }
    return authStatus;
  }, [isStaticMode, effectiveUser, authStatus]);

  const notify = useCallback((message: string, tone: 'info' | 'error' = 'info') => {
    setToast({ message, tone });
  }, []);

  useEffect(() => {
    if (!toast) return;
    const timer = setTimeout(() => setToast(null), 4200);
    return () => clearTimeout(timer);
  }, [toast]);

  const checkAuthStatus = useCallback(async () => {
    if (isStaticMode) {
      setAuthChecked(true);
      setLoadError(null);
      return;
    }
    try {
      const res = await authFetch('/api/auth/status');
      if (res.ok) {
        const status = (await res.json()) as AuthStatusResponse;
        setAuthStatus(status);
        setAuthUser(status.sessionUser);
      }
    } catch {
      setLoadError('Auth server unreachable');
    } finally {
      setAuthChecked(true);
    }
  }, [isStaticMode]);

  useEffect(() => {
    if (isStaticMode) {
      setAuthChecked(true);
      setLoadError(null);
      setState((prev) => prev ?? createStaticDemoState());
      return;
    }

    setUnauthorizedHandler(() => {
      setAuthToken(null);
      setAuthUser(null);
      setState(null);
      notify('Session expired or revoked. Please sign in again.', 'error');
      void checkAuthStatus();
    });
    void checkAuthStatus();
    return () => setUnauthorizedHandler(null);
  }, [isStaticMode, checkAuthStatus, notify]);

  const fetchState = useCallback(
    async (silent = false) => {
      if (isStaticMode) {
        setLoadError(null);
        setState((prev) => prev ?? createStaticDemoState());
        return;
      }

      if (!silent) setLoading(true);
      setLoadError(null);
      try {
        const res = await authFetch('/api/state');
        if (res.status === 401) return;
        if (!res.ok) throw new Error('Failed to load security state');
        const data = (await res.json()) as SecurityState;
        setState(data);
      } catch (err) {
        setLoadError(err instanceof Error ? err.message : 'Failed to connect to server');
      } finally {
        if (!silent) setLoading(false);
      }
    },
    [isStaticMode],
  );

  useEffect(() => {
    if (effectiveUser) {
      void fetchState();
    }
  }, [effectiveUser, fetchState]);

  const handleAuthenticated = (token: string, user: AuthUser) => {
    setAuthToken(token);
    setAuthUser(user);
    setAuthStatus((prev) =>
      prev
        ? { ...prev, initialized: true, setupRequired: false, sessionUser: user }
        : { initialized: true, setupRequired: false, envPasscodeEnabled: false, sessionUser: user },
    );
    notify(`Signed in as ${user.role.toUpperCase()} (${user.username})`);
  };

  const handleLogout = async () => {
    if (isStaticMode) {
      resetDemoSession();
      setState(createStaticDemoState());
      setSecurityModalOpen(false);
      notify('Static Demo session reset to defaults');
      return;
    }

    try {
      await authFetch('/api/auth/logout', { method: 'POST' });
    } catch {
      // Clear local session regardless of network response
    }
    setAuthToken(null);
    setAuthUser(null);
    setState(null);
    setSecurityModalOpen(false);
    void checkAuthStatus();
  };

  const handleGlobalSearchSubmit = (q: string) => {
    const query = q.trim().toLowerCase();
    if (!query || !state) return;
    const matchedEp = state.endpoints.find(
      (e) =>
        e.hostname.toLowerCase().includes(query) ||
        e.ipAddress.toLowerCase().includes(query),
    );
    if (matchedEp) {
      setTargetEndpointId(matchedEp.id);
      setSection('edr');
      return;
    }
    const matchedInc = state.incidents.find(
      (i) =>
        i.id.toLowerCase().includes(query) ||
        i.title.toLowerCase().includes(query) ||
        i.sourceIp.toLowerCase().includes(query),
    );
    if (matchedInc) {
      setTargetIncidentId(matchedInc.id);
      setSection('incidents');
      return;
    }
    setSection('firewall');
  };

  const handleDeepScan = async () => {
    setScanning(true);
    await fetchState(true);
    setTimeout(() => {
      setScanning(false);
      if (state) {
        const highRisk = state.endpoints.filter(
          (e) => (e.riskLevel === 'critical' || e.riskLevel === 'high') && e.status !== 'isolated',
        ).length;
        const openCrit = state.incidents.filter(
          (i) => i.severity === 'critical' && i.status === 'open',
        ).length;
        notify(
          `[Simulation] Deep Scan complete: ${highRisk} high-risk hosts, ${openCrit} critical incidents`,
        );
      }
    }, 650);
  };

  const handleSync = async () => {
    await fetchState(true);
    notify('Synced latest simulated telemetry');
  };

  const handleResetDemo = async () => {
    setResetting(true);
    try {
      if (isStaticMode) {
        setState(createStaticDemoState());
        setResetOpen(false);
        notify('Restored default Static Demo dataset');
        return;
      }

      const res = await authFetch('/api/state/reset', { method: 'POST' });
      const data = await res.json();
      if (!res.ok) {
        notify(data.error || 'Failed to reset state', 'error');
        return;
      }
      setState(data as SecurityState);
      setResetOpen(false);
      notify('Restored default demo dataset');
    } catch {
      notify('Error occurred while resetting state', 'error');
    } finally {
      setResetting(false);
    }
  };

  const handleInspectIncident = (incident: SecurityIncident) => {
    setTargetIncidentId(incident.id);
    setSection('incidents');
  };

  const handleAnalyzeWithAi = (incident: SecurityIncident) => {
    setAiIncidentId(incident.id);
    setSection('ai');
  };

  const handleInspectEndpoint = (endpointId: string) => {
    setTargetEndpointId(endpointId);
    setSection('edr');
  };

  if (!authChecked) {
    return (
      <div className="min-h-screen bg-[#0B0E14] text-slate-400 flex items-center justify-center text-sm">
        Checking SentinelX AI security state...
      </div>
    );
  }

  if (!effectiveUser || !effectiveAuthStatus) {
    return (
      <AuthGate
        status={
          authStatus ?? {
            initialized: false,
            setupRequired: true,
            envPasscodeEnabled: false,
            sessionUser: null,
          }
        }
        onAuthenticated={handleAuthenticated}
      />
    );
  }

  const canMutate = effectiveUser.role === 'admin' || effectiveUser.role === 'analyst';

  return (
    <div className="min-h-screen bg-[#0B0E14] text-slate-100 flex flex-col">
      <RoleSwitcherBar />

      <TopNav
        activeSection={section}
        onSelect={setSection}
        searchQuery={globalSearch}
        onSearchChange={setGlobalSearch}
        onSearchSubmit={handleGlobalSearchSubmit}
        onDeepScan={() => void handleDeepScan()}
        onOpenReset={() => setResetOpen(true)}
        onOpenSecurity={() => setSecurityModalOpen(true)}
        authUser={effectiveUser}
        scanning={scanning}
      />

      {/* Transparent R0.2.1 Mode Strip */}
      <div className="border-b border-[#1A2231] bg-[#0D1119]">
        <div className="mx-auto flex max-w-[1480px] flex-wrap items-center justify-between gap-2 px-4 py-1.5 text-[11px] sm:px-6">
          <p className="text-slate-400">
            <span className="font-mono font-semibold text-amber-300">R0.2.1 Simulation Mode</span>
            {' · '}
            {isStaticMode
              ? 'GitHub Pages Static Demo (Auto Demo Login + Client Mock State — no Auth Server required)'
              : 'Auth/RBAC/Trusted Proxy/Prompt Guard/Append-Only Audit Checkpoint active on server — Firewall WFP & Windows EDR simulated'}
          </p>
          <button
            type="button"
            onClick={() => setSecurityModalOpen(true)}
            className="font-mono text-blue-400 hover:text-blue-300 whitespace-nowrap"
          >
            @{effectiveUser.username} ({effectiveUser.role}) · Audit &amp; Access →
          </button>
        </div>
      </div>

      <main className="flex-1 mx-auto w-full max-w-[1480px] px-4 py-5 sm:px-6 sm:py-6">
        {loading ? (
          <div className="space-y-5" aria-label="Loading state">
            <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 xl:grid-cols-4">
              {[1, 2, 3, 4].map((n) => (
                <div
                  key={n}
                  className="h-28 rounded-xl border border-[#1E2636] bg-[#121722] p-5 animate-pulse"
                />
              ))}
            </div>
            <div className="grid grid-cols-1 gap-4 xl:grid-cols-3">
              {[1, 2, 3].map((n) => (
                <div
                  key={n}
                  className="h-80 rounded-xl border border-[#1E2636] bg-[#121722] animate-pulse"
                />
              ))}
            </div>
          </div>
        ) : loadError || !state ? (
          <div className="rounded-xl border border-rose-500/35 bg-rose-500/10 p-6 text-sm text-rose-200">
            <p className="font-semibold">Failed to load SentinelX AI state</p>
            <p className="mt-1">{loadError}</p>
            <button
              type="button"
              onClick={() => void fetchState()}
              className="mt-4 rounded-md bg-rose-600 px-4 py-2 text-xs font-semibold text-white hover:bg-rose-500"
            >
              Retry
            </button>
          </div>
        ) : (
          <>
            {section === 'overview' && (
              <OverviewView
                state={state}
                onNavigate={setSection}
                onInspectIncident={handleInspectIncident}
                onAnalyzeIncidentWithAi={handleAnalyzeWithAi}
                onInspectEndpoint={handleInspectEndpoint}
                onSync={() => void handleSync()}
                onOpenAudit={() => setSecurityModalOpen(true)}
              />
            )}
            {section === 'firewall' && (
              <FirewallView
                state={state}
                initialSearch={globalSearch}
                canEdit={canMutate}
                onStateChange={setState}
                onNotify={notify}
              />
            )}
            {section === 'edr' && (
              <EdrView
                state={state}
                initialSelectedEndpointId={targetEndpointId}
                onClearInitialSelection={() => setTargetEndpointId(null)}
                canRespond={canMutate}
                onStateChange={setState}
                onNotify={notify}
              />
            )}
            {section === 'incidents' && (
              <IncidentsView
                state={state}
                initialSelectedIncidentId={targetIncidentId}
                onClearInitialSelection={() => setTargetIncidentId(null)}
                canEdit={canMutate}
                onStateChange={setState}
                onAnalyzeWithAi={handleAnalyzeWithAi}
                onJumpToEndpoint={handleInspectEndpoint}
                onNotify={notify}
              />
            )}
            {section === 'ai' && (
              <AiAssistantView
                state={state}
                initialIncidentId={aiIncidentId}
                onClearInitialIncident={() => setAiIncidentId(null)}
                canAnalyze={canMutate}
                onStateChange={setState}
                onNotify={notify}
              />
            )}
            {section === 'architecture' && <ArchitectureView />}
          </>
        )}
      </main>

      {toast && (
        <div
          role="status"
          aria-live="polite"
          className={`fixed bottom-5 right-5 z-50 rounded-lg border px-4 py-3 text-sm font-medium shadow-2xl max-w-sm ${
            toast.tone === 'error'
              ? 'border-rose-500/40 bg-rose-950/95 text-rose-100'
              : 'border-blue-500/40 bg-[#131A2B]/95 text-slate-100'
          }`}
        >
          {toast.message}
        </div>
      )}

      <SecurityAccessModal
        open={securityModalOpen}
        user={effectiveUser}
        onClose={() => setSecurityModalOpen(false)}
        onLogout={() => void handleLogout()}
        onNotify={notify}
      />

      <ConfirmDialog
        open={resetOpen}
        title="Reset Demo State"
        description="Firewall rules, endpoint isolation/process actions, and incident updates will be restored to the default demo dataset."
        confirmLabel="Confirm Reset"
        tone="primary"
        busy={resetting}
        onConfirm={handleResetDemo}
        onCancel={() => setResetOpen(false)}
      />
    </div>
  );
}
