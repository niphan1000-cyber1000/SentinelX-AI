import { useCallback, useEffect, useState } from 'react';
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
import { authFetch, setAuthToken, setUnauthorizedHandler } from './utils/apiClient';

export default function App() {
  const [authStatus, setAuthStatus] = useState<AuthStatusResponse | null>(null);
  const [authUser, setAuthUser] = useState<AuthUser | null>(null);
  const [authChecked, setAuthChecked] = useState(false);

  const [section, setSection] = useState<NavSection>('overview');
  const [state, setState] = useState<SecurityState | null>(null);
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

  const notify = useCallback((message: string, tone: 'info' | 'error' = 'info') => {
    setToast({ message, tone });
  }, []);

  useEffect(() => {
    if (!toast) return;
    const timer = setTimeout(() => setToast(null), 4200);
    return () => clearTimeout(timer);
  }, [toast]);

  const checkAuthStatus = useCallback(async () => {
    try {
      const res = await authFetch('/api/auth/status');
      if (res.ok) {
        const status = (await res.json()) as AuthStatusResponse;
        setAuthStatus(status);
        setAuthUser(status.sessionUser);
      }
    } catch {
      setLoadError('ไม่สามารถเชื่อมต่อเซิร์ฟเวอร์ยืนยันตัวตนได้');
    } finally {
      setAuthChecked(true);
    }
  }, []);

  useEffect(() => {
    setUnauthorizedHandler(() => {
      setAuthToken(null);
      setAuthUser(null);
      setState(null);
      notify('Session หมดอายุหรือถูกยกเลิก กรุณาเข้าสู่ระบบใหม่อีกครั้ง', 'error');
      void checkAuthStatus();
    });
    void checkAuthStatus();
    return () => setUnauthorizedHandler(null);
  }, [checkAuthStatus, notify]);

  const fetchState = useCallback(async (silent = false) => {
    if (!silent) setLoading(true);
    setLoadError(null);
    try {
      const res = await authFetch('/api/state');
      if (res.status === 401) return;
      if (!res.ok) throw new Error('ไม่สามารถโหลดข้อมูลสถานะระบบได้');
      const data = (await res.json()) as SecurityState;
      setState(data);
    } catch (err) {
      setLoadError(
        err instanceof Error ? err.message : 'เกิดข้อผิดพลาดในการเชื่อมต่อเซิร์ฟเวอร์',
      );
    } finally {
      if (!silent) setLoading(false);
    }
  }, []);

  useEffect(() => {
    if (authUser) {
      void fetchState();
    }
  }, [authUser, fetchState]);

  const handleAuthenticated = (token: string, user: AuthUser) => {
    setAuthToken(token);
    setAuthUser(user);
    setAuthStatus((prev) =>
      prev
        ? { ...prev, initialized: true, setupRequired: false, sessionUser: user }
        : { initialized: true, setupRequired: false, envPasscodeEnabled: false, sessionUser: user },
    );
    notify(`เข้าสู่ระบบสำเร็จในสิทธิ์ ${user.role.toUpperCase()} (${user.username})`);
  };

  const handleLogout = async () => {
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
          `[Simulation] Deep Scan เสร็จสิ้น: พบ ${highRisk} เครื่องความเสี่ยงสูง และ ${openCrit} Incident ระดับ Critical`,
        );
      }
    }, 650);
  };

  const handleSync = async () => {
    await fetchState(true);
    notify('ซิงค์ข้อมูล Telemetry จำลองล่าสุดแล้ว');
  };

  const handleResetDemo = async () => {
    setResetting(true);
    try {
      const res = await authFetch('/api/state/reset', { method: 'POST' });
      const data = await res.json();
      if (!res.ok) {
        notify(data.error || 'ไม่สามารถรีเซ็ตข้อมูลได้', 'error');
        return;
      }
      setState(data as SecurityState);
      setResetOpen(false);
      notify('คืนค่าข้อมูลตัวอย่างเริ่มต้นเรียบร้อยแล้ว');
    } catch {
      notify('เกิดข้อผิดพลาดระหว่างรีเซ็ตข้อมูล', 'error');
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
        กำลังตรวจสอบสถานะความปลอดภัยของ SentinelX AI...
      </div>
    );
  }

  if (!authUser || !authStatus) {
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

  const canMutate = authUser.role === 'admin' || authUser.role === 'analyst';

  return (
    <div className="min-h-screen bg-[#0B0E14] text-slate-100 flex flex-col">
      <TopNav
        activeSection={section}
        onSelect={setSection}
        searchQuery={globalSearch}
        onSearchChange={setGlobalSearch}
        onSearchSubmit={handleGlobalSearchSubmit}
        onDeepScan={() => void handleDeepScan()}
        onOpenReset={() => setResetOpen(true)}
        onOpenSecurity={() => setSecurityModalOpen(true)}
        authUser={authUser}
        scanning={scanning}
      />

      {/* Transparent R0.2.1 Mode Strip */}
      <div className="border-b border-[#1A2231] bg-[#0D1119]">
        <div className="mx-auto flex max-w-[1480px] flex-wrap items-center justify-between gap-2 px-4 py-1.5 text-[11px] sm:px-6">
          <p className="text-slate-400">
            <span className="font-mono font-semibold text-amber-300">R0.2.1 Simulation Mode</span>
            {' · '}
            Auth/RBAC/Trusted Proxy/Prompt Guard/Append-Only Audit Checkpoint ทำงานจริงบนเซิร์ฟเวอร์ — Firewall WFP และ Windows EDR ยังเป็นข้อมูลจำลอง
          </p>
          <button
            type="button"
            onClick={() => setSecurityModalOpen(true)}
            className="font-mono text-blue-400 hover:text-blue-300 whitespace-nowrap"
          >
            @{authUser.username} ({authUser.role}) · Audit &amp; Access →
          </button>
        </div>
      </div>

      <main className="flex-1 mx-auto w-full max-w-[1480px] px-4 py-5 sm:px-6 sm:py-6">
        {loading ? (
          <div className="space-y-5" aria-label="กำลังโหลดข้อมูล">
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
            <p className="font-semibold">ไม่สามารถโหลดข้อมูล SentinelX AI ได้</p>
            <p className="mt-1">{loadError}</p>
            <button
              type="button"
              onClick={() => void fetchState()}
              className="mt-4 rounded-md bg-rose-600 px-4 py-2 text-xs font-semibold text-white hover:bg-rose-500"
            >
              ลองใหม่อีกครั้ง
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
        user={authUser}
        onClose={() => setSecurityModalOpen(false)}
        onLogout={() => void handleLogout()}
        onNotify={notify}
      />

      <ConfirmDialog
        open={resetOpen}
        title="รีเซ็ตข้อมูลกลับสู่ค่าเริ่มต้น"
        description="กฎ Firewall, สถานะ Isolate/Kill Process และบันทึกเหตุการณ์ที่แก้ไขไว้จะถูกคืนค่าเป็นชุดข้อมูลตัวอย่างเริ่มต้นทั้งหมด"
        confirmLabel="ยืนยันรีเซ็ต"
        tone="primary"
        busy={resetting}
        onConfirm={handleResetDemo}
        onCancel={() => setResetOpen(false)}
      />
    </div>
  );
}
