import { useState } from 'react';
import { AlertCircle, KeyRound, Lock, ShieldCheck, UserPlus } from 'lucide-react';
import type { AuthStatusResponse, AuthUser } from '../types/security';

interface AuthGateProps {
  status: AuthStatusResponse;
  onAuthenticated: (token: string, user: AuthUser) => void;
}

export function AuthGate({ status, onAuthenticated }: AuthGateProps) {
  const isProdLocked = status.productionSetupLocked === true;
  const isSetup = !isProdLocked && status.setupRequired;
  const [username, setUsername] = useState(isSetup ? 'admin' : status.envPasscodeEnabled ? 'admin' : '');
  const [displayName, setDisplayName] = useState('SOC Administrator');
  const [password, setPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (isProdLocked) return;
    setError(null);

    if (isSetup) {
      if (password.length < 8) {
        setError('รหัสผ่านต้องมีความยาวอย่างน้อย 8 ตัวอักษร');
        return;
      }
      if (password !== confirmPassword) {
        setError('รหัสผ่านและการยืนยันรหัสผ่านไม่ตรงกัน');
        return;
      }
    }

    setBusy(true);
    try {
      const endpoint = isSetup ? '/api/auth/setup' : '/api/auth/login';
      const body = isSetup
        ? { username, displayName, password }
        : { username, password };

      const res = await fetch(endpoint, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(body),
      });
      const data = await res.json();
      if (!res.ok) {
        setError(data.error || 'ไม่สามารถเข้าสู่ระบบได้ กรุณาตรวจสอบข้อมูล');
        return;
      }
      onAuthenticated(data.token as string, data.user as AuthUser);
    } catch {
      setError('ไม่สามารถเชื่อมต่อเซิร์ฟเวอร์ยืนยันตัวตนได้');
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="min-h-screen bg-[#0B0E14] text-slate-100 flex items-center justify-center px-4 py-10">
      <div className="w-full max-w-md space-y-6">
        <div className="text-center space-y-2">
          <div className="mx-auto flex h-12 w-12 items-center justify-center rounded-xl border border-blue-500/35 bg-blue-600/15 text-blue-400">
            <ShieldCheck className="h-6 w-6" strokeWidth={2.2} />
          </div>
          <h1 className="font-display text-2xl font-bold tracking-tight text-white">
            SentinelX <span className="text-blue-400">AI</span>
          </h1>
          <p className="text-xs text-slate-400">
            Unified AI Security Platform · R0.2.1 Security Hardening
          </p>
        </div>

        {isProdLocked ? (
          <div
            role="alert"
            className="rounded-xl border border-amber-500/40 bg-[#121722] p-6 shadow-2xl space-y-3"
          >
            <div className="flex items-start gap-3">
              <div className="mt-0.5 flex h-8 w-8 shrink-0 items-center justify-center rounded-lg bg-amber-500/15 text-amber-300 border border-amber-500/30">
                <Lock className="h-4 w-4" />
              </div>
              <div>
                <h2 className="text-sm font-semibold text-white">
                  ปิดการตั้งค่า Admin ครั้งแรกในโหมด Production
                </h2>
                <p className="mt-1 text-xs text-slate-300 leading-relaxed">
                  เพื่อป้องกันบุคคลภายนอกสร้างบัญชีผู้ดูแลก่อนเจ้าของระบบ ระบบจึงล็อกหน้า First-Run Setup อัตโนมัติในโหมด Production
                </p>
              </div>
            </div>
            <div className="rounded-lg border border-[#232B3A] bg-[#0B0E14] p-3.5 text-xs text-slate-300 leading-relaxed space-y-1.5">
              <p className="font-medium text-amber-300">ขั้นตอนสำหรับผู้ดูแลระบบ:</p>
              <p>
                กำหนดค่า <span className="font-mono text-white">ADMIN_BOOTSTRAP_PASSCODE</span> และ{' '}
                <span className="font-mono text-white">SESSION_SECRET</span> (≥ 32 ตัวอักษร) ใน{' '}
                <strong>Settings &gt; Secrets</strong> หรือ Server Environment แล้วรีสตาร์ตเซิร์ฟเวอร์
              </p>
            </div>
          </div>
        ) : (
          <form
            onSubmit={handleSubmit}
            className="rounded-xl border border-[#1E2636] bg-[#121722] p-6 shadow-2xl space-y-4"
          >
            <div className="flex items-start gap-3 border-b border-[#1E2636] pb-4">
              <div className="mt-0.5 flex h-8 w-8 shrink-0 items-center justify-center rounded-lg bg-indigo-500/15 text-indigo-300 border border-indigo-500/30">
                {isSetup ? <UserPlus className="h-4 w-4" /> : <Lock className="h-4 w-4" />}
              </div>
              <div>
                <h2 className="text-sm font-semibold text-white">
                  {isSetup ? 'ตั้งค่าบัญชี Admin เริ่มต้น (ครั้งแรก)' : 'เข้าสู่ระบบคอนโซลความปลอดภัย'}
                </h2>
                <p className="mt-0.5 text-xs text-slate-400 leading-relaxed">
                  {isSetup
                    ? 'กำหนดรหัสผ่านผู้ดูแลระบบสูงสุด ระบบจะล็อกหน้าตั้งค่านี้ทันทีเมื่อสร้างบัญชีสำเร็จ (ปิดอัตโนมัติใน Production หากไม่กำหนด Bootstrap Secret)'
                    : status.envPasscodeEnabled
                      ? 'ใช้บัญชี admin กับ ADMIN_BOOTSTRAP_PASSCODE หรือบัญชี SOC ที่สร้างไว้'
                      : 'กรอกชื่อผู้ใช้และรหัสผ่านเพื่อรับ Session Token (RBAC)'}
                </p>
              </div>
            </div>

            {error && (
              <div
                role="alert"
                className="flex items-start gap-2 rounded-lg border border-rose-500/35 bg-rose-500/10 p-3 text-xs text-rose-200"
              >
                <AlertCircle className="h-4 w-4 shrink-0 mt-0.5 text-rose-400" />
                <span>{error}</span>
              </div>
            )}

            <div>
              <label htmlFor="auth-username" className="block text-xs font-medium text-slate-300">
                ชื่อผู้ใช้ (Username)
              </label>
              <input
                id="auth-username"
                type="text"
                required
                autoComplete="username"
                value={username}
                onChange={(e) => setUsername(e.target.value)}
                placeholder="admin"
                className="mt-1 w-full rounded-md border border-[#232B3A] bg-[#0B0E14] px-3 py-2 text-sm text-slate-100 placeholder:text-slate-500 focus:border-blue-500 focus:outline-none"
              />
            </div>

            {isSetup && (
              <div>
                <label htmlFor="auth-display" className="block text-xs font-medium text-slate-300">
                  ชื่อที่แสดง (Display Name)
                </label>
                <input
                  id="auth-display"
                  type="text"
                  required
                  value={displayName}
                  onChange={(e) => setDisplayName(e.target.value)}
                  placeholder="SOC Administrator"
                  className="mt-1 w-full rounded-md border border-[#232B3A] bg-[#0B0E14] px-3 py-2 text-sm text-slate-100 placeholder:text-slate-500 focus:border-blue-500 focus:outline-none"
                />
              </div>
            )}

            <div>
              <label htmlFor="auth-password" className="block text-xs font-medium text-slate-300">
                รหัสผ่าน (Password)
              </label>
              <input
                id="auth-password"
                type="password"
                required
                autoComplete={isSetup ? 'new-password' : 'current-password'}
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                placeholder={isSetup ? 'อย่างน้อย 8 ตัวอักษร' : '••••••••'}
                className="mt-1 w-full rounded-md border border-[#232B3A] bg-[#0B0E14] px-3 py-2 text-sm text-slate-100 placeholder:text-slate-500 focus:border-blue-500 focus:outline-none"
              />
            </div>

            {isSetup && (
              <div>
                <label htmlFor="auth-confirm" className="block text-xs font-medium text-slate-300">
                  ยืนยันรหัสผ่าน
                </label>
                <input
                  id="auth-confirm"
                  type="password"
                  required
                  autoComplete="new-password"
                  value={confirmPassword}
                  onChange={(e) => setConfirmPassword(e.target.value)}
                  placeholder="กรอกรหัสผ่านอีกครั้ง"
                  className="mt-1 w-full rounded-md border border-[#232B3A] bg-[#0B0E14] px-3 py-2 text-sm text-slate-100 placeholder:text-slate-500 focus:border-blue-500 focus:outline-none"
                />
              </div>
            )}

            <button
              type="submit"
              disabled={busy}
              className="inline-flex w-full items-center justify-center gap-2 rounded-md bg-blue-600 px-4 py-2.5 text-sm font-semibold text-white transition-colors hover:bg-blue-500 disabled:opacity-60"
            >
              <KeyRound className="h-4 w-4" />
              {busy
                ? 'กำลังดำเนินการ...'
                : isSetup
                  ? 'สร้างบัญชี Admin และเข้าสู่ระบบ'
                  : 'เข้าสู่ระบบ'}
            </button>
          </form>
        )}

        <div className="rounded-lg border border-amber-500/25 bg-amber-500/5 px-4 py-3 text-[11px] leading-relaxed text-amber-200/90">
          <strong className="font-semibold text-amber-300">R0.2.1 Simulation Mode:</strong>{' '}
          ระบบยืนยันตัวตน (scrypt), RBAC, Trusted Proxy Rate Limit, Input Validation, AI Prompt Guard และ Append-Only Audit Ledger (Checkpoint Anchor) ทำงานจริงบนเซิร์ฟเวอร์แล้ว ส่วน Firewall WFP และ Windows EDR Response ยังทำงานในโหมดจำลองจนกว่าจะเชื่อม Agent ใน R0.3–R0.5
        </div>
      </div>
    </div>
  );
}
