import { useEffect, useMemo, useState } from 'react';
import { Ban, Bot, Cpu, Send, ShieldAlert } from 'lucide-react';
import type {
  IncidentSeverity,
  IncidentStatus,
  SecurityIncident,
  SecurityState,
} from '../types/security';
import { authFetch } from '../utils/apiClient';

interface IncidentsViewProps {
  state: SecurityState;
  initialSelectedIncidentId?: string | null;
  onClearInitialSelection?: () => void;
  canEdit?: boolean;
  onStateChange: (nextState: SecurityState) => void;
  onAnalyzeWithAi: (incident: SecurityIncident) => void;
  onJumpToEndpoint: (endpointId: string) => void;
  onNotify: (message: string, tone?: 'info' | 'error') => void;
}

const SEVERITY_STYLE: Record<IncidentSeverity, { label: string; color: string }> = {
  critical: { label: 'Critical', color: 'text-rose-400' },
  high: { label: 'High', color: 'text-orange-400' },
  medium: { label: 'Medium', color: 'text-amber-400' },
  low: { label: 'Low', color: 'text-slate-400' },
};

const STATUS_LABEL: Record<IncidentStatus, string> = {
  open: 'Open',
  investigating: 'Investigating',
  contained: 'Contained',
  resolved: 'Resolved',
};

export function IncidentsView({
  state,
  initialSelectedIncidentId,
  onClearInitialSelection,
  canEdit = true,
  onStateChange,
  onAnalyzeWithAi,
  onJumpToEndpoint,
  onNotify,
}: IncidentsViewProps) {
  const [severityFilter, setSeverityFilter] = useState<'all' | IncidentSeverity>('all');
  const [selectedId, setSelectedId] = useState<string | null>(
    initialSelectedIncidentId ?? state.incidents[0]?.id ?? null,
  );
  const [noteInput, setNoteInput] = useState('');
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    if (initialSelectedIncidentId) {
      setSelectedId(initialSelectedIncidentId);
      onClearInitialSelection?.();
    }
  }, [initialSelectedIncidentId, onClearInitialSelection]);

  const filteredIncidents = useMemo(() => {
    return state.incidents.filter((inc) =>
      severityFilter === 'all' ? true : inc.severity === severityFilter,
    );
  }, [state.incidents, severityFilter]);

  const selected = state.incidents.find((i) => i.id === selectedId) ?? null;
  const targetEndpoint = selected
    ? state.endpoints.find((e) => e.id === selected.targetEndpointId)
    : undefined;

  const handleStatusChange = async (status: IncidentStatus) => {
    if (!selected) return;
    setBusy(true);
    try {
      const res = await authFetch(`/api/incidents/${selected.id}`, {
        method: 'PATCH',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ status }),
      });
      const data = await res.json();
      if (!res.ok) {
        onNotify(data.error || 'ไม่สามารถเปลี่ยนสถานะ Incident ได้', 'error');
        return;
      }
      onStateChange(data.state);
      onNotify(`เปลี่ยนสถานะ ${selected.id} เป็น ${STATUS_LABEL[status]} แล้ว`);
    } catch {
      onNotify('เกิดข้อผิดพลาดในการเชื่อมต่อเซิร์ฟเวอร์', 'error');
    } finally {
      setBusy(false);
    }
  };

  const handleAddNote = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!selected || !noteInput.trim()) return;
    setBusy(true);
    try {
      const res = await authFetch(`/api/incidents/${selected.id}`, {
        method: 'PATCH',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ note: noteInput.trim() }),
      });
      const data = await res.json();
      if (!res.ok) {
        onNotify(data.error || 'ไม่สามารถบันทึกหมายเหตุได้', 'error');
        return;
      }
      onStateChange(data.state);
      setNoteInput('');
      onNotify('บันทึกผลการตรวจสอบลง Timeline แล้ว');
    } catch {
      onNotify('เกิดข้อผิดพลาดในการเชื่อมต่อเซิร์ฟเวอร์', 'error');
    } finally {
      setBusy(false);
    }
  };

  const handleBlockSourceIp = async () => {
    if (!selected) return;
    setBusy(true);
    try {
      const res = await authFetch('/api/firewall/quick-block', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          ip: selected.sourceIp,
          direction: selected.sourceIp.startsWith('10.') ? 'outbound' : 'inbound',
          reason: `บล็อกจากเหตุการณ์ ${selected.id}: ${selected.title}`,
        }),
      });
      const data = await res.json();
      if (!res.ok) {
        onNotify(data.error || 'ไม่สามารถบล็อก IP ได้', 'error');
        return;
      }
      onStateChange(data.state);
      onNotify(`เพิ่มกฎ Firewall บล็อก ${selected.sourceIp} เรียบร้อยแล้ว`);
    } catch {
      onNotify('เกิดข้อผิดพลาดในการเชื่อมต่อเซิร์ฟเวอร์', 'error');
    } finally {
      setBusy(false);
    }
  };

  const handleIsolateTarget = async () => {
    if (!targetEndpoint) return;
    setBusy(true);
    try {
      const res = await authFetch(`/api/endpoints/${targetEndpoint.id}/isolate`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ isolate: true }),
      });
      const data = await res.json();
      if (!res.ok) {
        onNotify(data.error || 'ไม่สามารถ Isolate เครื่องได้', 'error');
        return;
      }
      onStateChange(data.state);
      onNotify(`Isolate เครื่อง ${targetEndpoint.hostname} เรียบร้อยแล้ว`);
    } catch {
      onNotify('เกิดข้อผิดพลาดในการเชื่อมต่อเซิร์ฟเวอร์', 'error');
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="grid grid-cols-1 gap-5 xl:grid-cols-12 items-start">
      <div className="xl:col-span-5 rounded-xl border border-[#1E2636] bg-[#121722] overflow-hidden">
        <div className="border-b border-[#1E2636] px-5 py-4 flex flex-wrap items-center justify-between gap-2">
          <h2 className="text-sm font-semibold text-white">รายการเหตุการณ์ (Incidents)</h2>
          <div className="flex items-center gap-1 rounded-md border border-[#232B3A] bg-[#0B0E14] p-0.5 text-xs">
            {(['all', 'critical', 'high', 'medium'] as const).map((sev) => (
              <button
                key={sev}
                type="button"
                onClick={() => setSeverityFilter(sev)}
                className={`rounded px-2 py-1 font-medium capitalize transition-colors ${
                  severityFilter === sev
                    ? 'bg-[#1F2737] text-white'
                    : 'text-slate-400 hover:text-white'
                }`}
              >
                {sev === 'all' ? 'ทั้งหมด' : sev}
              </button>
            ))}
          </div>
        </div>

        <ul className="divide-y divide-[#1A2231]">
          {(filteredIncidents ?? []).map((inc) => (
            <li key={inc.id}>
              <button
                type="button"
                onClick={() => setSelectedId(inc.id)}
                className={`w-full px-5 py-4 text-left transition-colors ${
                  inc.id === selectedId ? 'bg-blue-500/10' : 'hover:bg-white/[0.03]'
                }`}
              >
                <div className="flex items-center justify-between gap-2 text-xs">
                  <span className="font-mono text-slate-400">{inc.id}</span>
                  <span className={`font-semibold ${SEVERITY_STYLE[inc.severity].color}`}>
                    {SEVERITY_STYLE[inc.severity].label}
                  </span>
                </div>
                <p className="mt-1.5 text-sm font-medium text-slate-100 leading-snug">
                  {inc.title}
                </p>
                <p className="mt-1.5 text-xs text-slate-500 font-mono">
                  {inc.targetHostname} · {inc.category} · {STATUS_LABEL[inc.status]}
                </p>
              </button>
            </li>
          ))}
        </ul>
      </div>

      <div className="xl:col-span-7 rounded-xl border border-[#1E2636] bg-[#121722] overflow-hidden">
        {selected ? (
          <div className="divide-y divide-[#1A2231]">
            <div className="p-6 space-y-4">
              <div className="flex flex-wrap items-start justify-between gap-4">
                <div>
                  <div className="flex flex-wrap items-center gap-2 text-xs">
                    <span className="font-mono text-slate-400">{selected.id}</span>
                    <span aria-hidden="true" className="text-slate-600">·</span>
                    <span className={`font-semibold ${SEVERITY_STYLE[selected.severity].color}`}>
                      {SEVERITY_STYLE[selected.severity].label}
                    </span>
                    <span aria-hidden="true" className="text-slate-600">·</span>
                    <span className="font-mono text-cyan-300">{selected.mitreTechnique}</span>
                  </div>
                  <h2 className="mt-2 text-lg font-semibold text-white leading-snug">
                    {selected.title}
                  </h2>
                </div>

                <button
                  type="button"
                  onClick={() => onAnalyzeWithAi(selected)}
                  className="inline-flex items-center gap-2 rounded-md bg-gradient-to-r from-[#5B4BDB] to-[#7C3AED] px-3.5 py-2 text-xs font-semibold text-white hover:opacity-95 whitespace-nowrap shrink-0"
                >
                  <Bot className="h-4 w-4" />
                  วิเคราะห์ด้วย AI
                </button>
              </div>

              <p className="text-sm text-slate-300 leading-relaxed">{selected.summary}</p>

              <div className="flex flex-wrap items-center justify-between gap-3 pt-2">
                <div className="flex items-center gap-2">
                  <label htmlFor="inc-status" className="text-xs font-medium text-slate-400">
                    สถานะ:
                  </label>
                  <select
                    id="inc-status"
                    disabled={!canEdit || busy}
                    value={selected.status}
                    onChange={(e) => handleStatusChange(e.target.value as IncidentStatus)}
                    className="rounded-md border border-[#232B3A] bg-[#0B0E14] px-3 py-1.5 text-xs font-medium text-slate-100 focus:border-blue-500 focus:outline-none disabled:opacity-45"
                  >
                    <option value="open">Open</option>
                    <option value="investigating">Investigating</option>
                    <option value="contained">Contained</option>
                    <option value="resolved">Resolved</option>
                  </select>
                </div>

                <div className="flex flex-wrap items-center gap-2">
                  <button
                    type="button"
                    disabled={!canEdit || busy}
                    onClick={handleBlockSourceIp}
                    className="inline-flex items-center gap-1.5 rounded-md border border-[#2A3447] bg-[#1A202E] px-3 py-1.5 text-xs font-medium text-slate-200 hover:border-rose-500/40 hover:text-rose-300 disabled:opacity-40"
                  >
                    <Ban className="h-3.5 w-3.5" />
                    บล็อก IP {selected.sourceIp}
                  </button>
                  {targetEndpoint && targetEndpoint.status !== 'isolated' && (
                    <button
                      type="button"
                      disabled={!canEdit || busy}
                      onClick={handleIsolateTarget}
                      className="inline-flex items-center gap-1.5 rounded-md border border-rose-500/40 bg-rose-500/15 px-3 py-1.5 text-xs font-medium text-rose-300 hover:bg-rose-500/25 disabled:opacity-40"
                    >
                      <ShieldAlert className="h-3.5 w-3.5" />
                      Isolate {targetEndpoint.hostname}
                    </button>
                  )}
                  <button
                    type="button"
                    onClick={() => onJumpToEndpoint(selected.targetEndpointId)}
                    className="inline-flex items-center gap-1.5 rounded-md border border-[#2A3447] bg-[#1A202E] px-3 py-1.5 text-xs font-medium text-slate-200 hover:bg-[#232B3D]"
                  >
                    <Cpu className="h-3.5 w-3.5" />
                    ตรวจเครื่องใน EDR
                  </button>
                </div>
              </div>
            </div>

            <div className="p-6 space-y-2">
              <h3 className="text-xs font-semibold text-slate-400">
                หลักฐานทางเทคนิค (Correlated Firewall & EDR Logs)
              </h3>
              <pre className="overflow-x-auto rounded-lg border border-[#1E2636] bg-[#080B10] p-4 font-mono text-xs leading-relaxed text-cyan-100/90">
                {selected.rawEvidence}
              </pre>
            </div>

            <div className="p-6 space-y-4">
              <h3 className="text-xs font-semibold text-slate-400">ไทม์ไลน์เหตุการณ์</h3>
              <ol className="space-y-3">
                {(selected?.timeline ?? []).map((evt) => (
                  <li key={evt.id} className="flex items-start gap-3 text-sm">
                    <span className="font-mono text-xs text-slate-500 tabular-nums shrink-0 mt-0.5 w-16">
                      {evt.timestamp}
                    </span>
                    <div className="min-w-0 flex-1">
                      <span className="font-medium text-white">{evt.source}</span>
                      <span className="text-slate-300"> — {evt.summary}</span>
                    </div>
                  </li>
                ))}
              </ol>

              <form onSubmit={handleAddNote} className="flex gap-2 pt-2">
                <input
                  type="text"
                  disabled={!canEdit}
                  value={noteInput}
                  onChange={(e) => setNoteInput(e.target.value)}
                  placeholder={canEdit ? 'เพิ่มบันทึกการสืบสวนของ SOC Analyst...' : 'โหมด Read-Only ไม่สามารถบันทึกหมายเหตุได้'}
                  aria-label="เพิ่มบันทึกการสืบสวน"
                  className="flex-1 rounded-md border border-[#232B3A] bg-[#0B0E14] px-3 py-2 text-sm text-slate-100 placeholder:text-slate-500 focus:border-blue-500 focus:outline-none disabled:opacity-45"
                />
                <button
                  type="submit"
                  disabled={!canEdit || busy || !noteInput.trim()}
                  className="inline-flex items-center gap-1.5 rounded-md bg-blue-600 px-3.5 py-2 text-xs font-semibold text-white hover:bg-blue-500 disabled:opacity-50 whitespace-nowrap"
                >
                  <Send className="h-3.5 w-3.5" />
                  บันทึก
                </button>
              </form>
            </div>
          </div>
        ) : (
          <div className="px-6 py-16 text-center text-sm text-slate-400">
            เลือก Incident จากรายการทางซ้ายเพื่อดูหลักฐานและดำเนินการตอบสนอง
          </div>
        )}
      </div>
    </div>
  );
}
