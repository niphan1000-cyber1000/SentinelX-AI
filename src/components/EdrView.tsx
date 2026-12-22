import { useEffect, useMemo, useState } from 'react';
import {
  Ban,
  Search,
  ShieldAlert,
  ShieldCheck,
  Terminal,
  X,
} from 'lucide-react';
import type { Endpoint, EndpointProcess, SecurityState } from '../types/security';
import { authFetch } from '../utils/apiClient';
import { ConfirmDialog } from './ConfirmDialog';

interface EdrViewProps {
  state: SecurityState;
  initialSelectedEndpointId?: string | null;
  onClearInitialSelection?: () => void;
  canRespond?: boolean;
  onStateChange: (nextState: SecurityState) => void;
  onNotify: (message: string, tone?: 'info' | 'error') => void;
}

export function EdrView({
  state,
  initialSelectedEndpointId,
  onClearInitialSelection,
  canRespond = true,
  onStateChange,
  onNotify,
}: EdrViewProps) {
  const [search, setSearch] = useState('');
  const [statusFilter, setStatusFilter] = useState<'all' | 'online' | 'isolated' | 'risk'>('all');
  const [selectedId, setSelectedId] = useState<string | null>(
    initialSelectedEndpointId ?? state.endpoints[0]?.id ?? null,
  );
  const [detailTab, setDetailTab] = useState<'processes' | 'connections' | 'persistence'>(
    'processes',
  );
  const [busyKey, setBusyKey] = useState<string | null>(null);
  const [pendingIsolate, setPendingIsolate] = useState<{
    endpoint: Endpoint;
    isolate: boolean;
  } | null>(null);
  const [pendingKill, setPendingKill] = useState<{
    endpoint: Endpoint;
    process: EndpointProcess;
  } | null>(null);

  useEffect(() => {
    if (initialSelectedEndpointId) {
      setSelectedId(initialSelectedEndpointId);
      onClearInitialSelection?.();
    }
  }, [initialSelectedEndpointId, onClearInitialSelection]);

  const filteredEndpoints = useMemo(() => {
    const q = search.trim().toLowerCase();
    return state.endpoints.filter((ep) => {
      if (statusFilter === 'online' && ep.status !== 'online') return false;
      if (statusFilter === 'isolated' && ep.status !== 'isolated') return false;
      if (statusFilter === 'risk' && ep.riskLevel !== 'high' && ep.riskLevel !== 'critical') {
        return false;
      }
      if (!q) return true;
      return (
        ep.hostname.toLowerCase().includes(q) ||
        ep.ipAddress.toLowerCase().includes(q) ||
        ep.os.toLowerCase().includes(q) ||
        ep.department.toLowerCase().includes(q)
      );
    });
  }, [state.endpoints, search, statusFilter]);

  const selectedEndpoint = state.endpoints.find((e) => e.id === selectedId) ?? null;

  const handleConfirmIsolate = async () => {
    if (!pendingIsolate) return;
    setBusyKey(`isolate-${pendingIsolate.endpoint.id}`);
    try {
      const res = await authFetch(`/api/endpoints/${pendingIsolate.endpoint.id}/isolate`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ isolate: pendingIsolate.isolate }),
      });
      const data = await res.json();
      if (!res.ok) {
        onNotify(data.error || 'ไม่สามารถสั่งการ Isolate ได้', 'error');
        return;
      }
      onStateChange(data.state);
      onNotify(
        pendingIsolate.isolate
          ? `Isolate เครื่อง ${pendingIsolate.endpoint.hostname} ออกจากเครือข่ายแล้ว`
          : `ปลด Isolate เครื่อง ${pendingIsolate.endpoint.hostname} เรียบร้อยแล้ว`,
      );
      setPendingIsolate(null);
    } catch {
      onNotify('เกิดข้อผิดพลาดในการเชื่อมต่อ Agent', 'error');
    } finally {
      setBusyKey(null);
    }
  };

  const handleConfirmKill = async () => {
    if (!pendingKill) return;
    setBusyKey(`kill-${pendingKill.process.pid}`);
    try {
      const res = await authFetch(
        `/api/endpoints/${pendingKill.endpoint.id}/processes/${pendingKill.process.pid}/kill`,
        { method: 'POST' },
      );
      const data = await res.json();
      if (!res.ok) {
        onNotify(data.error || 'ไม่สามารถยุติโปรเซสได้', 'error');
        return;
      }
      onStateChange(data.state);
      onNotify(
        `ยุติโปรเซส ${pendingKill.process.name} (PID ${pendingKill.process.pid}) บน ${pendingKill.endpoint.hostname} แล้ว`,
      );
      setPendingKill(null);
    } catch {
      onNotify('เกิดข้อผิดพลาดในการสั่ง Kill Process', 'error');
    } finally {
      setBusyKey(null);
    }
  };

  const handleQuickBlockIp = async (ip: string, direction: 'inbound' | 'outbound') => {
    setBusyKey(`block-${ip}`);
    try {
      const res = await authFetch('/api/firewall/quick-block', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          ip,
          direction,
          reason: `บล็อกอัตโนมัติจากการตรวจสอบ EDR (${selectedEndpoint?.hostname ?? ''})`,
        }),
      });
      const data = await res.json();
      if (!res.ok) {
        onNotify(data.error || 'ไม่สามารถสร้างกฎบล็อก IP ได้', 'error');
        return;
      }
      onStateChange(data.state);
      onNotify(`เพิ่มกฎ Firewall บล็อก IP ${ip} (${direction}) เรียบร้อยแล้ว`);
    } catch {
      onNotify('เกิดข้อผิดพลาดในการบล็อก IP', 'error');
    } finally {
      setBusyKey(null);
    }
  };

  const riskTextClass = (
    risk: 'low' | 'medium' | 'high' | 'critical' | 'normal' | 'suspicious' | 'malicious',
  ) => {
    if (risk === 'critical' || risk === 'malicious') return 'text-rose-400 font-semibold';
    if (risk === 'high' || risk === 'suspicious') return 'text-orange-400 font-medium';
    if (risk === 'medium') return 'text-amber-400 font-medium';
    return 'text-slate-400';
  };

  return (
    <div className="space-y-4">
      <p className="rounded-lg border border-amber-500/20 bg-amber-500/5 px-4 py-2 text-xs text-amber-200/90">
        <strong>Simulation Notice:</strong> คำสั่ง Isolate และ Kill Process บันทึกสถานะและ Audit Chain จริงบนเซิร์ฟเวอร์ แต่ยังไม่ได้ส่งคำสั่งไปยัง Windows Agent/Process API จริง (แผน R0.3–R0.6)
        {!canRespond && ' · บัญชีของคุณอยู่ในโหมด Read-Only (viewer)'}
      </p>
      <div className="grid grid-cols-1 gap-5 xl:grid-cols-12 items-start">
      {/* Left: Device Inventory */}
      <div className="xl:col-span-5 rounded-xl border border-[#1E2636] bg-[#121722] overflow-hidden">
        <div className="border-b border-[#1E2636] p-4 space-y-3">
          <div className="relative">
            <Search className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-slate-500" />
            <input
              type="text"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder="ค้นหา Hostname, IP, OS หรือแผนก"
              aria-label="ค้นหาเครื่อง Endpoint"
              className="w-full rounded-md border border-[#232B3A] bg-[#0B0E14] py-2 pl-9 pr-3 text-xs text-slate-100 placeholder:text-slate-500 focus:border-blue-500 focus:outline-none"
            />
          </div>
          <div className="flex flex-wrap items-center gap-1 rounded-md border border-[#232B3A] bg-[#0B0E14] p-0.5 text-xs">
            {(
              [
                ['all', 'ทั้งหมด'],
                ['risk', 'เสี่ยงสูง'],
                ['isolated', 'Isolated'],
                ['online', 'Online'],
              ] as const
            ).map(([val, label]) => (
              <button
                key={val}
                type="button"
                onClick={() => setStatusFilter(val)}
                className={`rounded px-2.5 py-1 font-medium transition-colors whitespace-nowrap ${
                  statusFilter === val
                    ? 'bg-[#1F2737] text-white'
                    : 'text-slate-400 hover:text-white'
                }`}
              >
                {label}
              </button>
            ))}
          </div>
        </div>

        <ul className="divide-y divide-[#1A2231]" aria-label="รายการเครื่อง Endpoint">
          {filteredEndpoints.length === 0 ? (
            <li className="px-6 py-10 text-center text-sm text-slate-400">
              ไม่พบอุปกรณ์ที่ตรงกับเงื่อนไข
            </li>
          ) : (
            (filteredEndpoints ?? []).map((ep) => {
              const selected = ep.id === selectedId;
              return (
                <li key={ep.id}>
                  <button
                    type="button"
                    onClick={() => setSelectedId(ep.id)}
                    className={`flex w-full items-start justify-between gap-3 px-5 py-4 text-left transition-colors ${
                      selected ? 'bg-blue-500/10' : 'hover:bg-white/[0.03]'
                    }`}
                  >
                    <div className="min-w-0">
                      <div className="flex items-center gap-2">
                        <span className="font-mono text-sm font-semibold text-white truncate">
                          {ep.hostname}
                        </span>
                        <span
                          className={`text-xs font-medium ${
                            ep.status === 'isolated'
                              ? 'text-purple-400'
                              : ep.status === 'online'
                                ? 'text-emerald-400'
                                : 'text-slate-500'
                          }`}
                        >
                          · {ep.status === 'isolated' ? 'Isolated' : ep.status === 'online' ? 'Online' : 'Offline'}
                        </span>
                      </div>
                      <p className="mt-1 text-xs text-slate-400 truncate">
                        {ep.os} · {ep.department}
                      </p>
                      <p className="mt-0.5 font-mono text-[11px] text-slate-500">
                        {ep.ipAddress} · Agent {ep.agentVersion}
                      </p>
                    </div>
                    <div className="text-right shrink-0">
                      <p className={`font-mono text-sm tabular-nums ${riskTextClass(ep.riskLevel)}`}>
                        {ep.riskScore}
                      </p>
                      <p className="text-[11px] text-slate-500 capitalize">{ep.riskLevel}</p>
                    </div>
                  </button>
                </li>
              );
            })
          )}
        </ul>
      </div>

      {/* Right: Deep Endpoint Inspection Panel */}
      <div className="xl:col-span-7 rounded-xl border border-[#1E2636] bg-[#121722] overflow-hidden">
        {selectedEndpoint ? (
          <>
            <div className="flex flex-wrap items-start justify-between gap-4 border-b border-[#1E2636] px-6 py-5">
              <div className="min-w-0">
                <div className="flex flex-wrap items-center gap-x-2.5 gap-y-1">
                  <h2 className="font-mono text-lg font-bold text-white">
                    {selectedEndpoint.hostname}
                  </h2>
                  <span className={`text-xs font-semibold ${riskTextClass(selectedEndpoint.riskLevel)}`}>
                    Risk {selectedEndpoint.riskScore}/100 ({selectedEndpoint.riskLevel})
                  </span>
                </div>
                <p className="mt-1 text-xs text-slate-400 font-mono">
                  {selectedEndpoint.ipAddress} · {selectedEndpoint.os} · Policy: {selectedEndpoint.policyGroup}
                </p>
                <p className="mt-1 text-xs text-slate-500 tabular-nums">
                  CPU {selectedEndpoint.cpuPercent}% · RAM {selectedEndpoint.memoryPercent}% · {selectedEndpoint.lastSeen}
                </p>
              </div>

              <div className="flex items-center gap-2 shrink-0">
                {selectedEndpoint.status === 'isolated' ? (
                  <button
                    type="button"
                    disabled={!canRespond}
                    onClick={() =>
                      setPendingIsolate({ endpoint: selectedEndpoint, isolate: false })
                    }
                    className="inline-flex items-center gap-2 rounded-md border border-emerald-500/40 bg-emerald-500/15 px-3.5 py-2 text-xs font-semibold text-emerald-300 transition-colors hover:bg-emerald-500/25 disabled:opacity-40 whitespace-nowrap"
                  >
                    <ShieldCheck className="h-4 w-4" />
                    ปลด Isolate (Sim)
                  </button>
                ) : (
                  <button
                    type="button"
                    disabled={!canRespond}
                    onClick={() =>
                      setPendingIsolate({ endpoint: selectedEndpoint, isolate: true })
                    }
                    className="inline-flex items-center gap-2 rounded-md bg-rose-600 px-3.5 py-2 text-xs font-semibold text-white transition-colors hover:bg-rose-500 disabled:opacity-40 whitespace-nowrap"
                  >
                    <ShieldAlert className="h-4 w-4" />
                    Isolate เครื่อง (Sim)
                  </button>
                )}
                <button
                  type="button"
                  onClick={() => setSelectedId(null)}
                  aria-label="ปิดแผงรายละเอียดเครื่อง"
                  className="rounded-md p-2 text-slate-400 hover:bg-white/10 hover:text-white xl:hidden"
                >
                  <X className="h-4 w-4" />
                </button>
              </div>
            </div>

            {selectedEndpoint.status === 'isolated' && (
              <div className="border-b border-purple-500/30 bg-purple-500/10 px-6 py-3 text-xs font-medium text-purple-200">
                เครื่องนี้ถูกแยกออกจากเครือข่ายองค์กรชั่วคราว (Quarantine Group) อนุญาตเฉพาะการสื่อสารกับ SentinelX Management Console เท่านั้น
              </div>
            )}

            <div className="flex items-center gap-6 border-b border-[#1E2636] px-6 text-xs">
              {(
                [
                  ['processes', `Processes (${(selectedEndpoint.processes ?? []).length})`],
                  ['connections', `Connections (${(selectedEndpoint.connections ?? []).length})`],
                  ['persistence', `Persistence (${(selectedEndpoint.persistence ?? []).length})`],
                ] as const
              ).map(([tab, label]) => (
                <button
                  key={tab}
                  type="button"
                  onClick={() => setDetailTab(tab)}
                  className={`border-b-2 py-3 font-medium transition-colors whitespace-nowrap ${
                    detailTab === tab
                      ? 'border-blue-500 text-blue-400'
                      : 'border-transparent text-slate-400 hover:text-slate-200'
                  }`}
                >
                  {label}
                </button>
              ))}
            </div>

            {detailTab === 'processes' && (
              <div className="overflow-x-auto">
                <table className="w-full text-left border-collapse">
                  <thead>
                    <tr className="border-b border-[#1E2636] bg-[#0F131D] text-[11px] font-medium text-slate-400">
                      <th className="px-6 py-3 whitespace-nowrap">PID</th>
                      <th className="px-4 py-3">Process & Command</th>
                      <th className="px-4 py-3 whitespace-nowrap">Risk</th>
                      <th className="px-4 py-3 text-right whitespace-nowrap">CPU</th>
                      <th className="px-6 py-3 text-right whitespace-nowrap">Action</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-[#1A2231] text-sm">
                    {(selectedEndpoint.processes ?? []).map((proc) => (
                      <tr
                        key={proc.pid}
                        className={proc.status === 'terminated' ? 'opacity-45' : 'hover:bg-white/[0.03]'}
                      >
                        <td className="px-6 py-3 font-mono text-xs text-slate-400 tabular-nums whitespace-nowrap align-top">
                          {proc.pid}
                        </td>
                        <td className="px-4 py-3 max-w-[300px] align-top">
                          <div className="flex items-center gap-2">
                            <Terminal className="h-3.5 w-3.5 text-cyan-400 shrink-0" />
                            <span className="font-mono text-xs font-semibold text-white">
                              {proc.name}
                            </span>
                            <span className="text-[11px] text-slate-500">
                              ← {proc.parentName}
                            </span>
                          </div>
                          <p className="mt-1 font-mono text-[11px] text-slate-400 break-all">
                            {proc.commandLine}
                          </p>
                          <p className="mt-0.5 text-[11px] text-slate-500">
                            User: {proc.user} · Started {proc.startedAt}
                          </p>
                        </td>
                        <td className={`px-4 py-3 text-xs capitalize whitespace-nowrap align-top ${riskTextClass(proc.risk)}`}>
                          {proc.risk}
                        </td>
                        <td className="px-4 py-3 text-right font-mono text-xs text-slate-300 tabular-nums whitespace-nowrap align-top">
                          {proc.cpuPercent.toFixed(1)}%
                        </td>
                        <td className="px-6 py-3 text-right whitespace-nowrap align-top">
                          {proc.status === 'terminated' ? (
                            <span className="text-xs font-medium text-slate-500">Terminated</span>
                          ) : (
                            <button
                              type="button"
                              disabled={!canRespond}
                              onClick={() =>
                                setPendingKill({ endpoint: selectedEndpoint, process: proc })
                              }
                              aria-label={`ยุติโปรเซส ${proc.name} PID ${proc.pid}`}
                              className={`rounded-md border px-2.5 py-1 text-xs font-medium transition-colors disabled:opacity-35 ${
                                proc.risk === 'normal'
                                  ? 'border-[#2A3447] text-slate-300 hover:border-rose-500/40 hover:text-rose-300'
                                  : 'border-rose-500/40 bg-rose-500/15 text-rose-300 hover:bg-rose-500/25'
                              }`}
                            >
                              Kill (Sim)
                            </button>
                          )}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}

            {detailTab === 'connections' && (
              <div className="overflow-x-auto">
                {(selectedEndpoint.connections ?? []).length === 0 ? (
                  <p className="px-6 py-10 text-center text-sm text-slate-400">
                    ไม่พบการเชื่อมต่อเครือข่ายที่เปิดอยู่หรือต้องสงสัยบนเครื่องนี้
                  </p>
                ) : (
                  <table className="w-full text-left border-collapse">
                    <thead>
                      <tr className="border-b border-[#1E2636] bg-[#0F131D] text-[11px] font-medium text-slate-400">
                        <th className="px-6 py-3 whitespace-nowrap">Remote IP</th>
                        <th className="px-4 py-3 whitespace-nowrap">Port / Dir</th>
                        <th className="px-4 py-3 whitespace-nowrap">Process</th>
                        <th className="px-4 py-3 whitespace-nowrap">State</th>
                        <th className="px-6 py-3 text-right whitespace-nowrap">Firewall</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-[#1A2231] text-sm">
                      {(selectedEndpoint.connections ?? []).map((conn) => (
                        <tr key={conn.id} className="hover:bg-white/[0.03]">
                          <td className="px-6 py-3 font-mono text-xs text-slate-100 whitespace-nowrap">
                            {conn.remoteIp}
                            <span className="ml-2 text-slate-500">({conn.country})</span>
                          </td>
                          <td className="px-4 py-3 font-mono text-xs text-cyan-300 whitespace-nowrap">
                            {conn.remotePort}/{conn.protocol} · {conn.direction}
                          </td>
                          <td className="px-4 py-3 font-mono text-xs text-slate-300 whitespace-nowrap">
                            {conn.processName} ({conn.pid})
                          </td>
                          <td
                            className={`px-4 py-3 font-mono text-xs whitespace-nowrap ${
                              conn.state === 'BLOCKED'
                                ? 'text-rose-400 font-semibold'
                                : riskTextClass(conn.risk)
                            }`}
                          >
                            {conn.state}
                          </td>
                          <td className="px-6 py-3 text-right whitespace-nowrap">
                            {conn.state === 'BLOCKED' ? (
                              <span className="text-xs text-slate-500">Blocked</span>
                            ) : (
                              <button
                                type="button"
                                disabled={!canRespond || busyKey === `block-${conn.remoteIp}`}
                                onClick={() => handleQuickBlockIp(conn.remoteIp, conn.direction)}
                                className="inline-flex items-center gap-1 rounded-md border border-rose-500/40 bg-rose-500/15 px-2.5 py-1 text-xs font-medium text-rose-300 hover:bg-rose-500/25 disabled:opacity-35"
                              >
                                <Ban className="h-3 w-3" />
                                Block IP
                              </button>
                            )}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                )}
              </div>
            )}

            {detailTab === 'persistence' && (
              <div className="divide-y divide-[#1A2231]">
                {(selectedEndpoint.persistence ?? []).length === 0 ? (
                  <p className="px-6 py-10 text-center text-sm text-slate-400">
                    ไม่พบรายการ Persistence ที่ผิดปกติบนเครื่องนี้
                  </p>
                ) : (
                  (selectedEndpoint.persistence ?? []).map((item) => (
                    <div key={item.id} className="px-6 py-4 flex items-start justify-between gap-4">
                      <div className="min-w-0">
                        <p className="text-sm font-medium text-white">
                          {item.name} <span className="text-xs font-normal text-slate-400">· {item.type}</span>
                        </p>
                        <p className="mt-1 font-mono text-xs text-slate-300 break-all">
                          {item.target}
                        </p>
                        <p className="mt-0.5 text-[11px] text-slate-500">
                          ตรวจพบเวลา {item.detectedAt}
                        </p>
                      </div>
                      <span className={`text-xs capitalize shrink-0 ${riskTextClass(item.risk)}`}>
                        {item.risk}
                      </span>
                    </div>
                  ))
                )}
              </div>
            )}
          </>
        ) : (
          <div className="px-6 py-16 text-center text-sm text-slate-400">
            เลือกเครื่อง Endpoint จากรายการทางซ้ายเพื่อตรวจสอบ Process, การเชื่อมต่อ และสั่งการตอบสนอง
          </div>
        )}
      </div>

      <ConfirmDialog
        open={pendingIsolate !== null}
        title={
          pendingIsolate?.isolate
            ? `ยืนยันการ Isolate เครื่อง ${pendingIsolate.endpoint.hostname}`
            : `ยืนยันการปลด Isolate เครื่อง ${pendingIsolate?.endpoint.hostname}`
        }
        description={
          pendingIsolate?.isolate
            ? 'เครื่องจะถูกตัดการเชื่อมต่อเครือข่ายทั้งหมดทันที เหลือเพียงช่องทางจัดการกับ SentinelX Console เพื่อป้องกันการแพร่กระจายของภัยคุกคาม'
            : 'เครื่องจะกลับมาเชื่อมต่อเครือข่ายองค์กรตามนโยบายเดิม กรุณาตรวจสอบให้แน่ใจว่ากำจัดไฟล์/โปรเซสอันตรายเรียบร้อยแล้ว'
        }
        confirmLabel={pendingIsolate?.isolate ? 'ยืนยัน Isolate' : 'ปลด Isolate'}
        tone={pendingIsolate?.isolate ? 'danger' : 'primary'}
        busy={busyKey !== null}
        onConfirm={handleConfirmIsolate}
        onCancel={() => setPendingIsolate(null)}
      />

      <ConfirmDialog
        open={pendingKill !== null}
        title="ยืนยันการยุติโปรเซส (Kill Process)"
        description={
          pendingKill
            ? `ต้องการยุติโปรเซส ${pendingKill.process.name} (PID ${pendingKill.process.pid}) บนเครื่อง ${pendingKill.endpoint.hostname} และบล็อกการเชื่อมต่อที่เกี่ยวข้องทันทีใช่หรือไม่?`
            : ''
        }
        confirmLabel="ยุติโปรเซส"
        busy={busyKey !== null}
        onConfirm={handleConfirmKill}
        onCancel={() => setPendingKill(null)}
      />
      </div>
    </div>
  );
}
