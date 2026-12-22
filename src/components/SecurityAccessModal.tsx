import { useEffect, useState } from 'react';
import {
  AlertTriangle,
  CheckCircle2,
  LogOut,
  RefreshCw,
  Shield,
  UserPlus,
  Users,
  X,
} from 'lucide-react';
import type {
  AuditVerificationResponse,
  AuthUser,
  UserRole,
} from '../types/security';
import { authFetch } from '../utils/apiClient';

interface SecurityAccessModalProps {
  open: boolean;
  user: AuthUser;
  onClose: () => void;
  onLogout: () => void;
  onNotify: (message: string, tone?: 'info' | 'error') => void;
}

const ROLE_LABELS: Record<UserRole, { label: string; desc: string }> = {
  admin: { label: 'Admin', desc: 'จัดการผู้ใช้ รีเซ็ตระบบ และสั่งการทุกโมดูล' },
  analyst: { label: 'SOC Analyst', desc: 'จัดการ Firewall, EDR (Simulation), Incidents และ AI Triage' },
  viewer: { label: 'Viewer (Auditor)', desc: 'ดูข้อมูล ทดสอบ Simulator และตรวจสอบ Audit Log เท่านั้น' },
};

export function SecurityAccessModal({
  open,
  user,
  onClose,
  onLogout,
  onNotify,
}: SecurityAccessModalProps) {
  const [tab, setTab] = useState<'session' | 'audit' | 'users'>('session');
  const [audit, setAudit] = useState<AuditVerificationResponse | null>(null);
  const [auditLoading, setAuditLoading] = useState(false);

  const [users, setUsers] = useState<AuthUser[]>([]);
  const [usersLoading, setUsersLoading] = useState(false);
  const [newUsername, setNewUsername] = useState('');
  const [newDisplay, setNewDisplay] = useState('');
  const [newPassword, setNewPassword] = useState('');
  const [newRole, setNewRole] = useState<UserRole>('analyst');
  const [creatingUser, setCreatingUser] = useState(false);

  const isAdmin = user.role === 'admin';

  const loadAudit = async () => {
    setAuditLoading(true);
    try {
      const res = await authFetch('/api/audit');
      if (res.ok) {
        setAudit((await res.json()) as AuditVerificationResponse);
      }
    } finally {
      setAuditLoading(false);
    }
  };

  const loadUsers = async () => {
    if (!isAdmin) return;
    setUsersLoading(true);
    try {
      const res = await authFetch('/api/auth/users');
      if (res.ok) {
        const data = (await res.json()) as { users: AuthUser[] };
        setUsers(data.users);
      }
    } finally {
      setUsersLoading(false);
    }
  };

  useEffect(() => {
    if (!open) return;
    if (tab === 'audit') void loadAudit();
    if (tab === 'users' && isAdmin) void loadUsers();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [open, tab]);

  if (!open) return null;

  const handleCreateUser = async (e: React.FormEvent) => {
    e.preventDefault();
    setCreatingUser(true);
    try {
      const res = await authFetch('/api/auth/users', {
        method: 'POST',
        body: JSON.stringify({
          username: newUsername,
          displayName: newDisplay,
          password: newPassword,
          role: newRole,
        }),
      });
      const data = await res.json();
      if (!res.ok) {
        onNotify(data.error || 'ไม่สามารถสร้างบัญชีผู้ใช้ได้', 'error');
        return;
      }
      setNewUsername('');
      setNewDisplay('');
      setNewPassword('');
      setNewRole('analyst');
      await loadUsers();
      onNotify(`สร้างบัญชี "${data.user.username}" (${data.user.role}) สำเร็จ`);
    } catch {
      onNotify('เกิดข้อผิดพลาดในการสร้างบัญชีผู้ใช้', 'error');
    } finally {
      setCreatingUser(false);
    }
  };

  const handleUpdateUser = async (target: AuthUser, updates: { role?: UserRole; disabled?: boolean }) => {
    try {
      const res = await authFetch(`/api/auth/users/${target.id}`, {
        method: 'PATCH',
        body: JSON.stringify(updates),
      });
      const data = await res.json();
      if (!res.ok) {
        onNotify(data.error || 'ไม่สามารถอัปเดตสิทธิ์ผู้ใช้ได้', 'error');
        return;
      }
      await loadUsers();
      onNotify(`อัปเดตสิทธิ์ "${target.username}" เรียบร้อยแล้ว`);
    } catch {
      onNotify('เกิดข้อผิดพลาดในการเชื่อมต่อเซิร์ฟเวอร์', 'error');
    }
  };

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-black/75 px-4 py-6 overflow-y-auto backdrop-blur-xs"
      role="dialog"
      aria-modal="true"
      aria-labelledby="sec-modal-title"
    >
      <div className="w-full max-w-3xl rounded-xl border border-[#263042] bg-[#121722] shadow-2xl overflow-hidden">
        <div className="flex items-center justify-between border-b border-[#1E2636] px-6 py-4">
          <div className="flex items-center gap-2.5">
            <Shield className="h-4 w-4 text-blue-400" />
            <h2 id="sec-modal-title" className="text-sm font-semibold text-white">
              Security & Access Control (R0.2.1)
            </h2>
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label="ปิดหน้าต่างจัดการสิทธิ์"
            className="rounded-md p-1 text-slate-400 hover:bg-white/10 hover:text-white"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        <div className="flex items-center gap-1 border-b border-[#1E2636] bg-[#0E131D] px-6 py-2 text-xs">
          <button
            type="button"
            onClick={() => setTab('session')}
            className={`rounded-md px-3 py-1.5 font-medium transition-colors ${
              tab === 'session' ? 'bg-blue-600 text-white' : 'text-slate-400 hover:text-white'
            }`}
          >
            Session & RBAC
          </button>
          <button
            type="button"
            onClick={() => setTab('audit')}
            className={`rounded-md px-3 py-1.5 font-medium transition-colors ${
              tab === 'audit' ? 'bg-blue-600 text-white' : 'text-slate-400 hover:text-white'
            }`}
          >
            Audit Integrity
          </button>
          {isAdmin && (
            <button
              type="button"
              onClick={() => setTab('users')}
              className={`inline-flex items-center gap-1.5 rounded-md px-3 py-1.5 font-medium transition-colors ${
                tab === 'users' ? 'bg-blue-600 text-white' : 'text-slate-400 hover:text-white'
              }`}
            >
              <Users className="h-3.5 w-3.5" />
              จัดการผู้ใช้
            </button>
          )}
        </div>

        <div className="p-6 max-h-[70vh] overflow-y-auto space-y-5">
          {tab === 'session' && (
            <div className="space-y-4">
              <div className="flex flex-wrap items-center justify-between gap-4 rounded-lg border border-[#1E2636] bg-[#0B0E14] p-4">
                <div>
                  <p className="text-sm font-semibold text-white">{user.displayName}</p>
                  <p className="mt-0.5 font-mono text-xs text-slate-400">
                    @{user.username} · Role: <span className="text-blue-400 uppercase">{user.role}</span>
                  </p>
                </div>
                <button
                  type="button"
                  onClick={onLogout}
                  className="inline-flex items-center gap-2 rounded-md border border-rose-500/40 bg-rose-500/10 px-3.5 py-2 text-xs font-semibold text-rose-300 hover:bg-rose-500/20"
                >
                  <LogOut className="h-3.5 w-3.5" />
                  ออกจากระบบ
                </button>
              </div>

              <div className="grid grid-cols-1 gap-3 sm:grid-cols-3 text-xs">
                {(['admin', 'analyst', 'viewer'] as const).map((r) => (
                  <div
                    key={r}
                    className={`rounded-lg border p-3.5 ${
                      user.role === r
                        ? 'border-blue-500/45 bg-blue-500/10'
                        : 'border-[#1E2636] bg-[#0F131D]'
                    }`}
                  >
                    <p className="font-semibold text-white">{ROLE_LABELS[r].label}</p>
                    <p className="mt-1 text-slate-400 leading-relaxed">{ROLE_LABELS[r].desc}</p>
                  </div>
                ))}
              </div>

              <div className="rounded-lg border border-amber-500/25 bg-amber-500/5 p-3.5 text-xs text-amber-200/90 leading-relaxed">
                Session Token ถูกเก็บในหน่วยความจำของแอปเท่านั้น (ไม่บันทึกลง localStorage) และตรวจสอบสิทธิ์ฝั่งเซิร์ฟเวอร์ทุกครั้งที่เรียกใช้งาน API
              </div>
            </div>
          )}

          {tab === 'audit' && (
            <div className="space-y-4">
              <div className="flex flex-wrap items-center justify-between gap-3">
                <div className="flex items-center gap-2 text-xs">
                  {audit?.chainValid ? (
                    <span className="inline-flex items-center gap-1.5 text-emerald-400 font-medium">
                      <CheckCircle2 className="h-4 w-4" />
                      Append-Only NDJSON Hash Chain สมบูรณ์ ({audit.totalEntries} รายการทั้งหมด)
                    </span>
                  ) : audit ? (
                    <span className="inline-flex items-center gap-1.5 text-rose-400 font-medium">
                      <AlertTriangle className="h-4 w-4" />
                      พบความผิดปกติของ Audit Ledger ที่ {audit.brokenAtId}
                    </span>
                  ) : (
                    <span className="text-slate-400">กำลังตรวจสอบ...</span>
                  )}
                </div>
                <button
                  type="button"
                  onClick={() => void loadAudit()}
                  disabled={auditLoading}
                  className="inline-flex items-center gap-1.5 rounded-md border border-[#2A3447] bg-[#1A202E] px-2.5 py-1 text-xs text-slate-200 hover:bg-[#232B3D]"
                >
                  <RefreshCw className={`h-3 w-3 ${auditLoading ? 'animate-spin' : ''}`} />
                  ตรวจซ้ำ
                </button>
              </div>

              {audit && (
                <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-3 text-xs">
                  <div className="rounded-lg border border-[#1E2636] bg-[#0B0E14] px-3.5 py-2.5">
                    <p className="text-[10px] uppercase tracking-wider text-slate-500">
                      Ledger Entries
                    </p>
                    <p className="mt-1 font-mono text-sm font-semibold text-white tabular-nums">
                      {audit.totalEntries} <span className="text-[11px] font-normal text-slate-400">(verified {audit.verifiedCount})</span>
                    </p>
                  </div>
                  <div className="rounded-lg border border-[#1E2636] bg-[#0B0E14] px-3.5 py-2.5">
                    <p className="text-[10px] uppercase tracking-wider text-slate-500">
                      Checkpoint Anchor
                    </p>
                    <p
                      className={`mt-1 font-mono text-xs font-semibold ${
                        audit.checkpointMatched ? 'text-emerald-400' : 'text-rose-400'
                      }`}
                    >
                      {audit.checkpoint
                        ? `seq #${audit.checkpoint.seq} · ${audit.checkpoint.lastHash.slice(0, 10)}…`
                        : 'No checkpoint'}
                    </p>
                  </div>
                  <div className="rounded-lg border border-[#1E2636] bg-[#0B0E14] px-3.5 py-2.5">
                    <p className="text-[10px] uppercase tracking-wider text-slate-500">
                      External Anchor
                    </p>
                    <p
                      className={`mt-1 font-mono text-xs font-semibold ${
                        audit.checkpoint?.externalAnchorConfigured
                          ? 'text-cyan-400'
                          : 'text-slate-400'
                      }`}
                    >
                      {audit.checkpoint?.externalAnchorConfigured
                        ? 'HTTPS Webhook Active'
                        : 'Local File Only'}
                    </p>
                  </div>
                </div>
              )}

              <div className="overflow-x-auto rounded-lg border border-[#1E2636]">
                <table className="w-full text-left border-collapse text-xs">
                  <thead>
                    <tr className="border-b border-[#1E2636] bg-[#0F131D] text-[11px] text-slate-400">
                      <th className="px-3 py-2 whitespace-nowrap">เวลา</th>
                      <th className="px-3 py-2 whitespace-nowrap">ผู้กระทำ (Role)</th>
                      <th className="px-3 py-2">การกระทำ</th>
                      <th className="px-3 py-2 whitespace-nowrap">ผล / โหมด</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-[#1A2231]">
                    {(audit?.entries ?? []).slice(0, 30).map((entry) => (
                      <tr key={entry.id} className="hover:bg-white/[0.02]">
                        <td className="px-3 py-2.5 font-mono text-slate-400 whitespace-nowrap align-top">
                          {entry.timestamp}
                        </td>
                        <td className="px-3 py-2.5 whitespace-nowrap align-top">
                          <p className="text-slate-200 font-medium">{entry.actor}</p>
                          <p className="font-mono text-[10px] text-slate-500">
                            {entry.actorRole ?? 'seed'} {entry.ipAddress ? `· ${entry.ipAddress}` : ''}
                          </p>
                        </td>
                        <td className="px-3 py-2.5 align-top">
                          <p className="text-slate-100">{entry.action}</p>
                          <p className="font-mono text-[10px] text-slate-500 break-all">
                            {entry.target}
                          </p>
                        </td>
                        <td className="px-3 py-2.5 whitespace-nowrap align-top font-mono text-[10px]">
                          <p
                            className={
                              entry.result === 'denied' || entry.result === 'error'
                                ? 'text-rose-400 font-semibold'
                                : 'text-emerald-400'
                            }
                          >
                            {entry.result ?? 'success'}
                          </p>
                          <p className="text-slate-500">{entry.mode ?? 'legacy'}</p>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          )}

          {tab === 'users' && isAdmin && (
            <div className="space-y-5">
              <form
                onSubmit={handleCreateUser}
                className="rounded-lg border border-[#1E2636] bg-[#0B0E14] p-4 space-y-3"
              >
                <div className="flex items-center gap-2 text-xs font-semibold text-white">
                  <UserPlus className="h-3.5 w-3.5 text-blue-400" />
                  เพิ่มบัญชี SOC ผู้ใช้งานใหม่
                </div>
                <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                  <input
                    type="text"
                    required
                    value={newUsername}
                    onChange={(e) => setNewUsername(e.target.value)}
                    placeholder="username (เช่น analyst01)"
                    className="rounded-md border border-[#232B3A] bg-[#121722] px-3 py-1.5 text-xs text-slate-100 placeholder:text-slate-500 focus:border-blue-500 focus:outline-none"
                  />
                  <input
                    type="text"
                    required
                    value={newDisplay}
                    onChange={(e) => setNewDisplay(e.target.value)}
                    placeholder="ชื่อที่แสดง"
                    className="rounded-md border border-[#232B3A] bg-[#121722] px-3 py-1.5 text-xs text-slate-100 placeholder:text-slate-500 focus:border-blue-500 focus:outline-none"
                  />
                  <input
                    type="password"
                    required
                    value={newPassword}
                    onChange={(e) => setNewPassword(e.target.value)}
                    placeholder="รหัสผ่าน (≥ 8 ตัวอักษร)"
                    className="rounded-md border border-[#232B3A] bg-[#121722] px-3 py-1.5 text-xs text-slate-100 placeholder:text-slate-500 focus:border-blue-500 focus:outline-none"
                  />
                  <div className="flex gap-2">
                    <select
                      value={newRole}
                      onChange={(e) => setNewRole(e.target.value as UserRole)}
                      className="flex-1 rounded-md border border-[#232B3A] bg-[#121722] px-2.5 py-1.5 text-xs text-slate-100 focus:border-blue-500 focus:outline-none"
                    >
                      <option value="analyst">analyst</option>
                      <option value="viewer">viewer</option>
                      <option value="admin">admin</option>
                    </select>
                    <button
                      type="submit"
                      disabled={creatingUser}
                      className="rounded-md bg-blue-600 px-3 py-1.5 text-xs font-semibold text-white hover:bg-blue-500 disabled:opacity-60 whitespace-nowrap"
                    >
                      สร้างบัญชี
                    </button>
                  </div>
                </div>
              </form>

              <div className="overflow-x-auto rounded-lg border border-[#1E2636]">
                <table className="w-full text-left border-collapse text-xs">
                  <thead>
                    <tr className="border-b border-[#1E2636] bg-[#0F131D] text-[11px] text-slate-400">
                      <th className="px-4 py-2.5">ผู้ใช้</th>
                      <th className="px-4 py-2.5">Role</th>
                      <th className="px-4 py-2.5 text-right">สถานะ</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-[#1A2231]">
                    {usersLoading ? (
                      <tr>
                        <td colSpan={3} className="px-4 py-6 text-center text-slate-400">
                          กำลังโหลดรายชื่อ...
                        </td>
                      </tr>
                    ) : (users ?? []).length === 0 ? (
                      <tr>
                        <td colSpan={3} className="px-4 py-6 text-center text-slate-400">
                          ยังไม่มีบัญชีที่จัดเก็บในฐานข้อมูลผู้ใช้ (กำลังใช้งานผ่าน Env Admin)
                        </td>
                      </tr>
                    ) : (
                      (users ?? []).map((u) => (
                        <tr key={u.id}>
                          <td className="px-4 py-2.5">
                            <p className="font-medium text-slate-100">{u.displayName}</p>
                            <p className="font-mono text-[10px] text-slate-500">@{u.username}</p>
                          </td>
                          <td className="px-4 py-2.5">
                            <select
                              value={u.role}
                              disabled={u.id === user.id}
                              onChange={(e) =>
                                void handleUpdateUser(u, { role: e.target.value as UserRole })
                              }
                              className="rounded border border-[#232B3A] bg-[#0B0E14] px-2 py-1 text-xs text-slate-100 disabled:opacity-50"
                            >
                              <option value="admin">admin</option>
                              <option value="analyst">analyst</option>
                              <option value="viewer">viewer</option>
                            </select>
                          </td>
                          <td className="px-4 py-2.5 text-right">
                            <button
                              type="button"
                              disabled={u.id === user.id}
                              onClick={() => void handleUpdateUser(u, { disabled: !u.disabled })}
                              className={`rounded px-2.5 py-1 text-[11px] font-medium disabled:opacity-40 ${
                                u.disabled
                                  ? 'bg-emerald-500/15 text-emerald-300'
                                  : 'bg-rose-500/15 text-rose-300'
                              }`}
                            >
                              {u.disabled ? 'เปิดใช้งาน' : 'ปิดใช้งาน'}
                            </button>
                          </td>
                        </tr>
                      ))
                    )}
                  </tbody>
                </table>
              </div>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
