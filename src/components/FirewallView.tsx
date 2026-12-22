import { useMemo, useState } from 'react';
import {
  ArrowDown,
  ArrowUp,
  Pencil,
  Play,
  Plus,
  Search,
  Trash2,
  X,
} from 'lucide-react';
import type {
  FirewallAction,
  FirewallDirection,
  FirewallProtocol,
  FirewallRule,
  SecurityState,
  TrafficSimulationResult,
} from '../types/security';
import { validateFirewallRuleInput } from '../utils/firewallEngine';
import { authFetch } from '../utils/apiClient';
import { ConfirmDialog } from './ConfirmDialog';

interface FirewallViewProps {
  state: SecurityState;
  initialSearch?: string;
  canEdit?: boolean;
  onStateChange: (nextState: SecurityState) => void;
  onNotify: (message: string, tone?: 'info' | 'error') => void;
}

interface RuleFormState {
  name: string;
  action: FirewallAction;
  direction: FirewallDirection;
  sourceIp: string;
  destinationIp: string;
  port: string;
  protocol: FirewallProtocol;
  policyGroup: string;
  description: string;
  topPriority: boolean;
}

const EMPTY_FORM: RuleFormState = {
  name: '',
  action: 'block',
  direction: 'inbound',
  sourceIp: '',
  destinationIp: 'any',
  port: '',
  protocol: 'TCP',
  policyGroup: 'Zero-Trust Perimeter',
  description: '',
  topPriority: true,
};

const POLICY_GROUPS = [
  'Enterprise Default',
  'Zero-Trust Perimeter',
  'Threat Intel Blocklist',
  'Server Segmentation',
  'SentinelX Core',
  'Temporary Exceptions',
];

export function FirewallView({
  state,
  initialSearch = '',
  canEdit = true,
  onStateChange,
  onNotify,
}: FirewallViewProps) {
  const [search, setSearch] = useState(initialSearch);
  const [actionFilter, setActionFilter] = useState<'all' | FirewallAction>('all');
  const [directionFilter, setDirectionFilter] = useState<'all' | FirewallDirection>('all');
  const [activeTab, setActiveTab] = useState<'rules' | 'logs' | 'simulator'>('rules');

  const [modalOpen, setModalOpen] = useState(false);
  const [editingRuleId, setEditingRuleId] = useState<string | null>(null);
  const [form, setForm] = useState<RuleFormState>(EMPTY_FORM);
  const [formErrors, setFormErrors] = useState<Record<string, string>>({});
  const [submitting, setSubmitting] = useState(false);

  const [pendingDelete, setPendingDelete] = useState<FirewallRule | null>(null);
  const [deleting, setDeleting] = useState(false);

  const [simDirection, setSimDirection] = useState<FirewallDirection>('inbound');
  const [simSourceIp, setSimSourceIp] = useState('203.0.113.45');
  const [simDestIp, setSimDestIp] = useState('10.10.10.12');
  const [simPort, setSimPort] = useState('3389');
  const [simProtocol, setSimProtocol] = useState<'TCP' | 'UDP' | 'ICMP'>('TCP');
  const [simResult, setSimResult] = useState<TrafficSimulationResult | null>(null);
  const [simBusy, setSimBusy] = useState(false);

  const filteredRules = useMemo(() => {
    const q = search.trim().toLowerCase();
    return [...state.firewallRules]
      .sort((a, b) => a.priority - b.priority)
      .filter((r) => {
        if (actionFilter !== 'all' && r.action !== actionFilter) return false;
        if (directionFilter !== 'all' && r.direction !== directionFilter) return false;
        if (!q) return true;
        return (
          r.name.toLowerCase().includes(q) ||
          r.sourceIp.toLowerCase().includes(q) ||
          r.destinationIp.toLowerCase().includes(q) ||
          r.port.toLowerCase().includes(q) ||
          r.policyGroup.toLowerCase().includes(q)
        );
      });
  }, [state.firewallRules, search, actionFilter, directionFilter]);

  const openCreateModal = () => {
    setEditingRuleId(null);
    setForm(EMPTY_FORM);
    setFormErrors({});
    setModalOpen(true);
  };

  const openEditModal = (rule: FirewallRule) => {
    setEditingRuleId(rule.id);
    setForm({
      name: rule.name,
      action: rule.action,
      direction: rule.direction,
      sourceIp: rule.sourceIp,
      destinationIp: rule.destinationIp,
      port: rule.port,
      protocol: rule.protocol,
      policyGroup: rule.policyGroup,
      description: rule.description ?? '',
      topPriority: false,
    });
    setFormErrors({});
    setModalOpen(true);
  };

  const handleSaveRule = async (e: React.FormEvent) => {
    e.preventDefault();
    const validation = validateFirewallRuleInput(form);
    if (!validation.valid) {
      setFormErrors(validation.errors);
      return;
    }

    setSubmitting(true);
    try {
      const url = editingRuleId
        ? `/api/firewall/rules/${editingRuleId}`
        : '/api/firewall/rules';
      const method = editingRuleId ? 'PATCH' : 'POST';
      const res = await authFetch(url, {
        method,
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(form),
      });
      const data = await res.json();
      if (!res.ok) {
        if (data.errors) setFormErrors(data.errors);
        onNotify(data.error || 'ไม่สามารถบันทึกกฎ Firewall ได้', 'error');
        return;
      }
      onStateChange(data.state);
      setModalOpen(false);
      onNotify(
        editingRuleId
          ? `บันทึกการแก้ไขกฎ "${form.name}" แล้ว`
          : `เพิ่มกฎ Firewall "${form.name}" สำเร็จ`,
      );
    } catch {
      onNotify('เกิดข้อผิดพลาดในการเชื่อมต่อเซิร์ฟเวอร์', 'error');
    } finally {
      setSubmitting(false);
    }
  };

  const handleToggleRule = async (rule: FirewallRule) => {
    try {
      const res = await authFetch(`/api/firewall/rules/${rule.id}`, {
        method: 'PATCH',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ enabled: !rule.enabled }),
      });
      const data = await res.json();
      if (!res.ok) {
        onNotify(data.error || 'ไม่สามารถเปลี่ยนสถานะกฎได้', 'error');
        return;
      }
      onStateChange(data.state);
      onNotify(`${!rule.enabled ? 'เปิดใช้งาน' : 'ปิดใช้งาน'}กฎ "${rule.name}" แล้ว`);
    } catch {
      onNotify('เกิดข้อผิดพลาดในการเชื่อมต่อเซิร์ฟเวอร์', 'error');
    }
  };

  const handleMoveRule = async (ruleId: string, direction: 'up' | 'down') => {
    try {
      const res = await authFetch(`/api/firewall/rules/${ruleId}/move`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ direction }),
      });
      const data = await res.json();
      if (res.ok) onStateChange(data.state);
    } catch {
      onNotify('ไม่สามารถสลับลำดับความสำคัญได้', 'error');
    }
  };

  const handleConfirmDelete = async () => {
    if (!pendingDelete) return;
    setDeleting(true);
    try {
      const res = await authFetch(`/api/firewall/rules/${pendingDelete.id}`, {
        method: 'DELETE',
      });
      const data = await res.json();
      if (!res.ok) {
        onNotify(data.error || 'ไม่สามารถลบกฎได้', 'error');
        return;
      }
      onStateChange(data.state);
      onNotify(`ลบกฎ "${pendingDelete.name}" เรียบร้อยแล้ว`);
      setPendingDelete(null);
    } catch {
      onNotify('เกิดข้อผิดพลาดในการลบกฎ', 'error');
    } finally {
      setDeleting(false);
    }
  };

  const handleSimulate = async (e: React.FormEvent) => {
    e.preventDefault();
    setSimBusy(true);
    try {
      const res = await authFetch('/api/firewall/simulate', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          direction: simDirection,
          sourceIp: simSourceIp,
          destinationIp: simDestIp,
          port: Number(simPort),
          protocol: simProtocol,
        }),
      });
      const data = (await res.json()) as TrafficSimulationResult;
      setSimResult(data);
    } catch {
      onNotify('ไม่สามารถจำลองทราฟฟิกได้', 'error');
    } finally {
      setSimBusy(false);
    }
  };

  const enabledCount = (state.firewallRules ?? []).filter((r) => r.enabled).length;
  const blockCount = (state.firewallRules ?? []).filter((r) => r.action === 'block').length;

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div
          className="flex items-center gap-1 rounded-lg border border-[#1E2636] bg-[#121722] p-1"
          role="tablist"
          aria-label="มุมมองจัดการ Firewall"
        >
          {(
            [
              ['rules', `กฎนโยบาย (${(state.firewallRules ?? []).length})`],
              ['simulator', 'ทดสอบกฎ (Simulator)'],
              ['logs', `Network Traffic (${(state.trafficLogs ?? []).length})`],
            ] as const
          ).map(([id, label]) => (
            <button
              key={id}
              type="button"
              role="tab"
              aria-selected={activeTab === id}
              onClick={() => setActiveTab(id)}
              className={`rounded-md px-3.5 py-1.5 text-xs font-medium transition-colors whitespace-nowrap shrink-0 ${
                activeTab === id
                  ? 'bg-blue-600 text-white'
                  : 'text-slate-400 hover:text-white'
              }`}
            >
              {label}
            </button>
          ))}
        </div>

        <button
          type="button"
          onClick={openCreateModal}
          disabled={!canEdit}
          title={!canEdit ? 'สิทธิ์ viewer ไม่สามารถแก้ไขกฎ Firewall ได้' : undefined}
          className="inline-flex items-center gap-2 rounded-md bg-blue-600 px-4 py-2 text-xs font-semibold text-white transition-colors hover:bg-blue-500 disabled:opacity-45 whitespace-nowrap shrink-0"
        >
          <Plus className="h-4 w-4" />
          สร้างกฎ Firewall
        </button>
      </div>

      <p className="rounded-lg border border-amber-500/20 bg-amber-500/5 px-4 py-2 text-xs text-amber-200/90">
        <strong>Simulation Notice:</strong> Policy Engine และ Simulator ทำงานจริงบนเซิร์ฟเวอร์ แต่ยังไม่ได้บังคับใช้กฎลง Windows Filtering Platform (WFP) บนเครื่อง Client จริง (แผน R0.4)
        {!canEdit && ' · บัญชีของคุณอยู่ในโหมด Read-Only (viewer)'}
      </p>

      {activeTab === 'rules' && (
        <div className="rounded-xl border border-[#1E2636] bg-[#121722] overflow-hidden">
          <div className="flex flex-wrap items-center justify-between gap-4 border-b border-[#1E2636] px-5 py-4">
            <div className="relative flex-1 min-w-[220px] max-w-sm">
              <Search className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-slate-500" />
              <input
                type="text"
                value={search}
                onChange={(e) => setSearch(e.target.value)}
                placeholder="ค้นหาชื่อกฎ, IP, พอร์ต หรือ Policy Group"
                aria-label="ค้นหากฎ Firewall"
                className="w-full rounded-md border border-[#232B3A] bg-[#0B0E14] py-2 pl-9 pr-3 text-xs text-slate-100 placeholder:text-slate-500 focus:border-blue-500 focus:outline-none"
              />
            </div>

            <div className="flex flex-wrap items-center gap-3 text-xs">
              <div className="flex items-center gap-1 rounded-md border border-[#232B3A] bg-[#0B0E14] p-0.5">
                {(['all', 'block', 'allow'] as const).map((val) => (
                  <button
                    key={val}
                    type="button"
                    onClick={() => setActionFilter(val)}
                    className={`rounded px-2.5 py-1 font-medium transition-colors whitespace-nowrap ${
                      actionFilter === val
                        ? 'bg-[#1F2737] text-white'
                        : 'text-slate-400 hover:text-white'
                    }`}
                  >
                    {val === 'all' ? 'ทั้งหมด' : val === 'block' ? 'Block' : 'Allow'}
                  </button>
                ))}
              </div>
              <div className="flex items-center gap-1 rounded-md border border-[#232B3A] bg-[#0B0E14] p-0.5">
                {(['all', 'inbound', 'outbound'] as const).map((val) => (
                  <button
                    key={val}
                    type="button"
                    onClick={() => setDirectionFilter(val)}
                    className={`rounded px-2.5 py-1 font-medium transition-colors whitespace-nowrap ${
                      directionFilter === val
                        ? 'bg-[#1F2737] text-white'
                        : 'text-slate-400 hover:text-white'
                    }`}
                  >
                    {val === 'all' ? 'ทุกทิศทาง' : val === 'inbound' ? 'Inbound' : 'Outbound'}
                  </button>
                ))}
              </div>
              <span className="text-slate-400 tabular-nums whitespace-nowrap">
                เปิดใช้งาน {enabledCount} · Block {blockCount}
              </span>
            </div>
          </div>

          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className="border-b border-[#1E2636] bg-[#0F131D] text-[11px] font-medium text-slate-400">
                  <th className="px-4 py-3 whitespace-nowrap">#</th>
                  <th className="px-4 py-3">ชื่อกฎ & นโยบาย</th>
                  <th className="px-4 py-3 whitespace-nowrap">Action</th>
                  <th className="px-4 py-3 whitespace-nowrap">Direction</th>
                  <th className="px-4 py-3 whitespace-nowrap">Source IP</th>
                  <th className="px-4 py-3 whitespace-nowrap">Dest IP</th>
                  <th className="px-4 py-3 whitespace-nowrap">Port / Proto</th>
                  <th className="px-4 py-3 text-right whitespace-nowrap">Hits</th>
                  <th className="px-4 py-3 text-center whitespace-nowrap">สถานะ</th>
                  <th className="px-4 py-3 text-right whitespace-nowrap">จัดการ</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#1A2231] text-sm">
                {filteredRules.length === 0 ? (
                  <tr>
                    <td colSpan={10} className="px-6 py-12 text-center">
                      <p className="text-sm font-medium text-slate-300">
                        ไม่พบกฎ Firewall ที่ตรงกับเงื่อนไขการค้นหา
                      </p>
                      <button
                        type="button"
                        onClick={() => {
                          setSearch('');
                          setActionFilter('all');
                          setDirectionFilter('all');
                        }}
                        className="mt-3 text-xs font-medium text-blue-400 hover:text-blue-300"
                      >
                        ล้างตัวกรองทั้งหมด
                      </button>
                    </td>
                  </tr>
                ) : (
                  (filteredRules ?? []).map((rule, index) => (
                    <tr
                      key={rule.id}
                      className={`transition-colors hover:bg-white/[0.03] ${
                        !rule.enabled ? 'opacity-45' : ''
                      }`}
                    >
                      <td className="px-4 py-3 font-mono text-xs text-slate-400 tabular-nums whitespace-nowrap">
                        <div className="flex items-center gap-1">
                          <span className="w-4">{rule.priority}</span>
                          {canEdit && search === '' && actionFilter === 'all' && directionFilter === 'all' && (
                            <div className="flex flex-col">
                              <button
                                type="button"
                                onClick={() => handleMoveRule(rule.id, 'up')}
                                disabled={index === 0}
                                aria-label={`เลื่อนกฎ ${rule.name} ขึ้น`}
                                className="text-slate-500 hover:text-white disabled:opacity-25"
                              >
                                <ArrowUp className="h-3 w-3" />
                              </button>
                              <button
                                type="button"
                                onClick={() => handleMoveRule(rule.id, 'down')}
                                disabled={index === filteredRules.length - 1}
                                aria-label={`เลื่อนกฎ ${rule.name} ลง`}
                                className="text-slate-500 hover:text-white disabled:opacity-25"
                              >
                                <ArrowDown className="h-3 w-3" />
                              </button>
                            </div>
                          )}
                        </div>
                      </td>
                      <td className="px-4 py-3 max-w-[260px]">
                        <p className="text-[13px] font-medium text-slate-100 truncate">{rule.name}</p>
                        <p className="text-[11px] text-slate-500 truncate">{rule.policyGroup}</p>
                      </td>
                      <td className="px-4 py-3 whitespace-nowrap">
                        <span
                          className={`font-mono text-xs font-semibold ${
                            rule.action === 'block' ? 'text-rose-400' : 'text-emerald-400'
                          }`}
                        >
                          {rule.action === 'block' ? 'BLOCK' : 'ALLOW'}
                        </span>
                      </td>
                      <td className="px-4 py-3 text-xs text-slate-400 capitalize whitespace-nowrap">
                        {rule.direction}
                      </td>
                      <td className="px-4 py-3 font-mono text-xs text-slate-200 whitespace-nowrap">
                        {rule.sourceIp}
                      </td>
                      <td className="px-4 py-3 font-mono text-xs text-slate-200 whitespace-nowrap">
                        {rule.destinationIp}
                      </td>
                      <td className="px-4 py-3 font-mono text-xs text-cyan-300 whitespace-nowrap">
                        {rule.port} / {rule.protocol}
                      </td>
                      <td className="px-4 py-3 text-right font-mono text-xs text-slate-300 tabular-nums whitespace-nowrap">
                        {rule.hitCount.toLocaleString()}
                      </td>
                      <td className="px-4 py-3 text-center whitespace-nowrap">
                        <button
                          type="button"
                          disabled={!canEdit}
                          onClick={() => handleToggleRule(rule)}
                          aria-label={`${rule.enabled ? 'ปิด' : 'เปิด'}ใช้งานกฎ ${rule.name}`}
                          className={`text-xs font-medium transition-colors disabled:opacity-50 ${
                            rule.enabled
                              ? 'text-emerald-400 hover:text-emerald-300'
                              : 'text-slate-500 hover:text-slate-300'
                          }`}
                        >
                          {rule.enabled ? 'Enabled' : 'Disabled'}
                        </button>
                      </td>
                      <td className="px-4 py-3 text-right whitespace-nowrap">
                        <div className="inline-flex items-center gap-1">
                          <button
                            type="button"
                            disabled={!canEdit}
                            onClick={() => openEditModal(rule)}
                            aria-label={`แก้ไขกฎ ${rule.name}`}
                            className="rounded p-1.5 text-slate-400 transition-colors hover:bg-white/10 hover:text-white disabled:opacity-35"
                          >
                            <Pencil className="h-3.5 w-3.5" />
                          </button>
                          <button
                            type="button"
                            disabled={!canEdit}
                            onClick={() => setPendingDelete(rule)}
                            aria-label={`ลบกฎ ${rule.name}`}
                            className="rounded p-1.5 text-slate-400 transition-colors hover:bg-rose-500/15 hover:text-rose-400 disabled:opacity-35"
                          >
                            <Trash2 className="h-3.5 w-3.5" />
                          </button>
                        </div>
                      </td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {activeTab === 'simulator' && (
        <div className="grid grid-cols-1 gap-5 lg:grid-cols-2">
          <form
            onSubmit={handleSimulate}
            className="rounded-xl border border-[#1E2636] bg-[#121722] p-6 space-y-4"
          >
            <div>
              <h2 className="text-base font-semibold text-white">
                จำลองทราฟฟิกเพื่อทดสอบนโยบาย Firewall
              </h2>
              <p className="mt-1 text-xs text-slate-400">
                ระบบจะตรวจสอบกฎที่เปิดใช้งานตามลำดับ Priority (First-Match Wins)
              </p>
            </div>

            <div className="grid grid-cols-2 gap-4">
              <div>
                <label htmlFor="sim-dir" className="block text-xs font-medium text-slate-300">
                  Direction
                </label>
                <select
                  id="sim-dir"
                  value={simDirection}
                  onChange={(e) => setSimDirection(e.target.value as FirewallDirection)}
                  className="mt-1 w-full rounded-md border border-[#232B3A] bg-[#0B0E14] px-3 py-2 text-sm text-slate-100 focus:border-blue-500 focus:outline-none"
                >
                  <option value="inbound">Inbound</option>
                  <option value="outbound">Outbound</option>
                </select>
              </div>
              <div>
                <label htmlFor="sim-proto" className="block text-xs font-medium text-slate-300">
                  Protocol
                </label>
                <select
                  id="sim-proto"
                  value={simProtocol}
                  onChange={(e) => setSimProtocol(e.target.value as 'TCP' | 'UDP' | 'ICMP')}
                  className="mt-1 w-full rounded-md border border-[#232B3A] bg-[#0B0E14] px-3 py-2 text-sm text-slate-100 focus:border-blue-500 focus:outline-none"
                >
                  <option value="TCP">TCP</option>
                  <option value="UDP">UDP</option>
                  <option value="ICMP">ICMP</option>
                </select>
              </div>
            </div>

            <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
              <div>
                <label htmlFor="sim-src" className="block text-xs font-medium text-slate-300">
                  Source IP
                </label>
                <input
                  id="sim-src"
                  type="text"
                  value={simSourceIp}
                  onChange={(e) => setSimSourceIp(e.target.value)}
                  className="mt-1 w-full rounded-md border border-[#232B3A] bg-[#0B0E14] px-3 py-2 font-mono text-sm text-slate-100 focus:border-blue-500 focus:outline-none"
                />
              </div>
              <div>
                <label htmlFor="sim-dst" className="block text-xs font-medium text-slate-300">
                  Destination IP
                </label>
                <input
                  id="sim-dst"
                  type="text"
                  value={simDestIp}
                  onChange={(e) => setSimDestIp(e.target.value)}
                  className="mt-1 w-full rounded-md border border-[#232B3A] bg-[#0B0E14] px-3 py-2 font-mono text-sm text-slate-100 focus:border-blue-500 focus:outline-none"
                />
              </div>
            </div>

            <div>
              <label htmlFor="sim-port" className="block text-xs font-medium text-slate-300">
                Destination Port
              </label>
              <input
                id="sim-port"
                type="number"
                min={1}
                max={65535}
                value={simPort}
                onChange={(e) => setSimPort(e.target.value)}
                className="mt-1 w-full rounded-md border border-[#232B3A] bg-[#0B0E14] px-3 py-2 font-mono text-sm text-slate-100 focus:border-blue-500 focus:outline-none"
              />
            </div>

            <button
              type="submit"
              disabled={simBusy}
              className="inline-flex w-full items-center justify-center gap-2 rounded-md bg-blue-600 px-4 py-2.5 text-sm font-semibold text-white transition-colors hover:bg-blue-500 disabled:opacity-60"
            >
              <Play className="h-4 w-4" />
              {simBusy ? 'กำลังประเมินผล...' : 'ทดสอบการจับคู่กฎ'}
            </button>
          </form>

          <div className="rounded-xl border border-[#1E2636] bg-[#121722] p-6 flex flex-col justify-center">
            {simResult ? (
              <div className="space-y-4">
                <p className="text-xs font-medium text-slate-400">ผลการประเมินจาก Firewall Engine</p>
                <p
                  className={`font-display text-4xl font-bold tracking-tight ${
                    simResult.action === 'block' ? 'text-rose-400' : 'text-emerald-400'
                  }`}
                >
                  {simResult.action === 'block' ? 'BLOCKED' : 'ALLOWED'}
                </p>
                <p className="text-sm text-slate-200 leading-relaxed">{simResult.reason}</p>
                <div className="border-t border-[#1E2636] pt-4 text-xs text-slate-400 space-y-1 font-mono tabular-nums">
                  <p>จำนวนกฎที่ตรวจสอบ: {simResult.evaluatedCount} ข้อ</p>
                  {simResult.matchedRule && (
                    <p>
                      Matched Rule ID: {simResult.matchedRule.id} ({simResult.matchedRule.policyGroup})
                    </p>
                  )}
                </div>
              </div>
            ) : (
              <div className="text-center py-8">
                <p className="text-sm font-medium text-slate-200">
                  กรอกข้อมูลแพ็กเก็ตด้านซ้ายแล้วกดทดสอบ
                </p>
                <p className="mt-1 text-xs text-slate-400">
                  ตรวจสอบว่ากฎที่คุณสร้างใหม่ทำงานก่อนกฎ Allow เดิมหรือไม่
                </p>
              </div>
            )}
          </div>
        </div>
      )}

      {activeTab === 'logs' && (
        <div className="rounded-xl border border-[#1E2636] bg-[#121722] overflow-hidden">
          <div className="border-b border-[#1E2636] px-5 py-4">
            <h2 className="text-sm font-semibold text-white">Network Traffic Log ล่าสุด</h2>
            <p className="mt-0.5 text-xs text-slate-400">
              บันทึกแพ็กเก็ต Inbound / Outbound พร้อมชื่อกฎที่ตรงเงื่อนไข
            </p>
          </div>
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className="border-b border-[#1E2636] bg-[#0F131D] text-[11px] font-medium text-slate-400">
                  <th className="px-5 py-3 whitespace-nowrap">เวลา</th>
                  <th className="px-4 py-3 whitespace-nowrap">Action</th>
                  <th className="px-4 py-3 whitespace-nowrap">Source IP</th>
                  <th className="px-4 py-3 whitespace-nowrap">Destination</th>
                  <th className="px-4 py-3 whitespace-nowrap">Endpoint</th>
                  <th className="px-4 py-3">Matched Rule</th>
                  <th className="px-5 py-3 text-right whitespace-nowrap">Bytes</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#1A2231] text-sm">
                {(state.trafficLogs ?? []).map((log) => (
                  <tr key={log.id} className="hover:bg-white/[0.03]">
                    <td className="px-5 py-3 font-mono text-xs text-slate-400 tabular-nums whitespace-nowrap">
                      {log.timestamp}
                    </td>
                    <td className="px-4 py-3 font-mono text-xs font-semibold whitespace-nowrap">
                      <span className={log.action === 'block' ? 'text-rose-400' : 'text-emerald-400'}>
                        {log.action.toUpperCase()}
                      </span>
                    </td>
                    <td className="px-4 py-3 font-mono text-xs text-slate-200 whitespace-nowrap">
                      {log.sourceIp}
                    </td>
                    <td className="px-4 py-3 font-mono text-xs text-cyan-300 whitespace-nowrap">
                      {log.destinationIp}:{log.port}/{log.protocol}
                    </td>
                    <td className="px-4 py-3 font-mono text-xs text-slate-300 whitespace-nowrap">
                      {log.endpointHostname}
                    </td>
                    <td className="px-4 py-3 text-xs text-slate-300">
                      <span>{log.matchedRuleName}</span>
                      {log.threatTag && (
                        <span className="ml-2 text-rose-400 font-medium">· {log.threatTag}</span>
                      )}
                    </td>
                    <td className="px-5 py-3 text-right font-mono text-xs text-slate-400 tabular-nums whitespace-nowrap">
                      {log.bytes.toLocaleString()}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {modalOpen && (
        <div
          className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 px-4 py-6 overflow-y-auto backdrop-blur-xs"
          role="dialog"
          aria-modal="true"
          aria-labelledby="fw-modal-title"
        >
          <div className="w-full max-w-lg rounded-xl border border-[#263042] bg-[#131823] p-6 shadow-2xl">
            <div className="flex items-center justify-between">
              <h3 id="fw-modal-title" className="text-base font-semibold text-white">
                {editingRuleId ? 'แก้ไขกฎ Firewall' : 'สร้างกฎ Firewall ใหม่'}
              </h3>
              <button
                type="button"
                onClick={() => setModalOpen(false)}
                aria-label="ปิดหน้าต่างสร้างกฎ Firewall"
                className="rounded-md p-1 text-slate-400 hover:bg-white/10 hover:text-white"
              >
                <X className="h-4 w-4" />
              </button>
            </div>

            <form onSubmit={handleSaveRule} className="mt-5 space-y-4">
              <div>
                <label htmlFor="fw-name" className="block text-xs font-medium text-slate-300">
                  ชื่อกฎ (Rule Name)
                </label>
                <input
                  id="fw-name"
                  type="text"
                  value={form.name}
                  onChange={(e) => setForm({ ...form, name: e.target.value })}
                  placeholder="เช่น Block Suspicious SMB Source"
                  className="mt-1 w-full rounded-md border border-[#232B3A] bg-[#0B0E14] px-3 py-2 text-sm text-slate-100 placeholder:text-slate-500 focus:border-blue-500 focus:outline-none"
                />
                {formErrors.name && (
                  <p className="mt-1 text-xs text-rose-400">{formErrors.name}</p>
                )}
              </div>

              <div className="grid grid-cols-2 gap-4">
                <div>
                  <label htmlFor="fw-action" className="block text-xs font-medium text-slate-300">
                    Action
                  </label>
                  <select
                    id="fw-action"
                    value={form.action}
                    onChange={(e) =>
                      setForm({ ...form, action: e.target.value as FirewallAction })
                    }
                    className="mt-1 w-full rounded-md border border-[#232B3A] bg-[#0B0E14] px-3 py-2 text-sm text-slate-100 focus:border-blue-500 focus:outline-none"
                  >
                    <option value="block">Block (ปฏิเสธ)</option>
                    <option value="allow">Allow (อนุญาต)</option>
                  </select>
                </div>
                <div>
                  <label htmlFor="fw-direction" className="block text-xs font-medium text-slate-300">
                    Direction
                  </label>
                  <select
                    id="fw-direction"
                    value={form.direction}
                    onChange={(e) =>
                      setForm({ ...form, direction: e.target.value as FirewallDirection })
                    }
                    className="mt-1 w-full rounded-md border border-[#232B3A] bg-[#0B0E14] px-3 py-2 text-sm text-slate-100 focus:border-blue-500 focus:outline-none"
                  >
                    <option value="inbound">Inbound (ขาเข้า)</option>
                    <option value="outbound">Outbound (ขาออก)</option>
                  </select>
                </div>
              </div>

              <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
                <div>
                  <label htmlFor="fw-src" className="block text-xs font-medium text-slate-300">
                    Source IP / CIDR
                  </label>
                  <input
                    id="fw-src"
                    type="text"
                    value={form.sourceIp}
                    onChange={(e) => setForm({ ...form, sourceIp: e.target.value })}
                    placeholder="203.0.113.45 หรือ any"
                    className="mt-1 w-full rounded-md border border-[#232B3A] bg-[#0B0E14] px-3 py-2 font-mono text-sm text-slate-100 placeholder:text-slate-500 focus:border-blue-500 focus:outline-none"
                  />
                  {formErrors.sourceIp && (
                    <p className="mt-1 text-xs text-rose-400">{formErrors.sourceIp}</p>
                  )}
                </div>
                <div>
                  <label htmlFor="fw-dst" className="block text-xs font-medium text-slate-300">
                    Destination IP / CIDR
                  </label>
                  <input
                    id="fw-dst"
                    type="text"
                    value={form.destinationIp}
                    onChange={(e) => setForm({ ...form, destinationIp: e.target.value })}
                    placeholder="10.10.0.0/16 หรือ any"
                    className="mt-1 w-full rounded-md border border-[#232B3A] bg-[#0B0E14] px-3 py-2 font-mono text-sm text-slate-100 placeholder:text-slate-500 focus:border-blue-500 focus:outline-none"
                  />
                  {formErrors.destinationIp && (
                    <p className="mt-1 text-xs text-rose-400">{formErrors.destinationIp}</p>
                  )}
                </div>
              </div>

              <div className="grid grid-cols-2 gap-4">
                <div>
                  <label htmlFor="fw-port" className="block text-xs font-medium text-slate-300">
                    Port / Range
                  </label>
                  <input
                    id="fw-port"
                    type="text"
                    value={form.port}
                    onChange={(e) => setForm({ ...form, port: e.target.value })}
                    placeholder="445 หรือ 8000-8080 หรือ any"
                    className="mt-1 w-full rounded-md border border-[#232B3A] bg-[#0B0E14] px-3 py-2 font-mono text-sm text-slate-100 placeholder:text-slate-500 focus:border-blue-500 focus:outline-none"
                  />
                  {formErrors.port && (
                    <p className="mt-1 text-xs text-rose-400">{formErrors.port}</p>
                  )}
                </div>
                <div>
                  <label htmlFor="fw-proto" className="block text-xs font-medium text-slate-300">
                    Protocol
                  </label>
                  <select
                    id="fw-proto"
                    value={form.protocol}
                    onChange={(e) =>
                      setForm({ ...form, protocol: e.target.value as FirewallProtocol })
                    }
                    className="mt-1 w-full rounded-md border border-[#232B3A] bg-[#0B0E14] px-3 py-2 text-sm text-slate-100 focus:border-blue-500 focus:outline-none"
                  >
                    <option value="TCP">TCP</option>
                    <option value="UDP">UDP</option>
                    <option value="ICMP">ICMP</option>
                    <option value="ANY">ANY</option>
                  </select>
                </div>
              </div>

              <div>
                <label htmlFor="fw-policy" className="block text-xs font-medium text-slate-300">
                  Policy Group
                </label>
                <select
                  id="fw-policy"
                  value={form.policyGroup}
                  onChange={(e) => setForm({ ...form, policyGroup: e.target.value })}
                  className="mt-1 w-full rounded-md border border-[#232B3A] bg-[#0B0E14] px-3 py-2 text-sm text-slate-100 focus:border-blue-500 focus:outline-none"
                >
                  {POLICY_GROUPS.map((g) => (
                    <option key={g} value={g}>
                      {g}
                    </option>
                  ))}
                </select>
              </div>

              {!editingRuleId && (
                <label className="flex items-center gap-2 text-xs text-slate-300">
                  <input
                    type="checkbox"
                    checked={form.topPriority}
                    onChange={(e) => setForm({ ...form, topPriority: e.target.checked })}
                    className="rounded border-slate-600 bg-[#0B0E14] text-blue-600"
                  />
                  จัดให้อยู่ลำดับความสำคัญสูงสุด (Priority #1)
                </label>
              )}

              <div className="flex items-center justify-end gap-3 border-t border-[#1E2636] pt-4">
                <button
                  type="button"
                  onClick={() => setModalOpen(false)}
                  className="rounded-md border border-[#2A3447] bg-[#1A202E] px-4 py-2 text-sm font-medium text-slate-200 hover:bg-[#232B3D]"
                >
                  ยกเลิก
                </button>
                <button
                  type="submit"
                  disabled={submitting}
                  className="rounded-md bg-blue-600 px-4 py-2 text-sm font-semibold text-white hover:bg-blue-500 disabled:opacity-60"
                >
                  {submitting
                    ? 'กำลังบันทึก...'
                    : editingRuleId
                      ? 'บันทึกการแก้ไข'
                      : 'บันทึกกฎ Firewall'}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}

      <ConfirmDialog
        open={pendingDelete !== null}
        title="ยืนยันการลบกฎ Firewall"
        description={
          pendingDelete
            ? `ต้องการลบกฎ "${pendingDelete.name}" (${pendingDelete.sourceIp} → ${pendingDelete.destinationIp}:${pendingDelete.port}) ออกจากนโยบายส่วนกลางใช่หรือไม่?`
            : ''
        }
        confirmLabel="ลบกฎ"
        busy={deleting}
        onConfirm={handleConfirmDelete}
        onCancel={() => setPendingDelete(null)}
      />
    </div>
  );
}
