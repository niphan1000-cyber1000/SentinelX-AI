import { useEffect, useState } from 'react';
import { Check } from 'lucide-react';
import type {
  ArchitectureSelection,
  DeploymentModel,
  OsSupport,
  PlatformScope,
  ProductTier,
} from '../types/security';
import { buildArchitecturePlan } from '../utils/architectureConfig';

const STORAGE_KEY = 'sentinelx-phase0-config';

const DEFAULT_SELECTION: ArchitectureSelection = {
  scope: 'unified',
  osSupport: 'windows',
  deployment: 'hybrid',
  tier: 'enterprise',
};

function loadSelection(): ArchitectureSelection {
  try {
    const raw = localStorage.getItem(STORAGE_KEY);
    if (!raw) return DEFAULT_SELECTION;
    const parsed = JSON.parse(raw) as Partial<ArchitectureSelection>;
    return {
      scope: ['unified', 'firewall', 'edr'].includes(parsed.scope ?? '')
        ? (parsed.scope as PlatformScope)
        : 'unified',
      osSupport: ['windows', 'cross-platform', 'windows-linux-network'].includes(
        parsed.osSupport ?? '',
      )
        ? (parsed.osSupport as OsSupport)
        : 'windows',
      deployment: ['hybrid', 'on-premise', 'cloud'].includes(parsed.deployment ?? '')
        ? (parsed.deployment as DeploymentModel)
        : 'hybrid',
      tier: ['enterprise', 'advanced', 'mvp'].includes(parsed.tier ?? '')
        ? (parsed.tier as ProductTier)
        : 'enterprise',
    };
  } catch {
    return DEFAULT_SELECTION;
  }
}

export function ArchitectureView() {
  const [selection, setSelection] = useState<ArchitectureSelection>(loadSelection);
  const [savedFlag, setSavedFlag] = useState(false);

  useEffect(() => {
    try {
      localStorage.setItem(STORAGE_KEY, JSON.stringify(selection));
    } catch {
      // ignore storage errors
    }
  }, [selection]);

  const plan = buildArchitecturePlan(selection);

  const handleConfirm = () => {
    setSavedFlag(true);
    setTimeout(() => setSavedFlag(false), 2600);
  };

  return (
    <div className="space-y-5">
      <section className="rounded-xl border border-[#1E2636] bg-[#121722] p-6 space-y-6">
        <div className="flex flex-wrap items-start justify-between gap-4">
          <div>
            <h2 className="text-base font-semibold text-white">
              กำหนดทิศทางสถาปัตยกรรม (Phase 0 Configuration)
            </h2>
            <p className="mt-1 text-xs text-slate-400">
              ปรับเลือกขอบเขต ระบบปฏิบัติการ รูปแบบการติดตั้ง และระดับผลิตภัณฑ์เพื่อคำนวณ Stack และแผนพัฒนาอัตโนมัติ
            </p>
          </div>
          <button
            type="button"
            onClick={handleConfirm}
            className="inline-flex items-center gap-2 rounded-md bg-blue-600 px-4 py-2 text-xs font-semibold text-white hover:bg-blue-500 whitespace-nowrap shrink-0"
          >
            {savedFlag && <Check className="h-4 w-4" />}
            {savedFlag ? 'บันทึก Configuration แล้ว' : 'ยืนยัน Configuration'}
          </button>
        </div>

        <div className="grid grid-cols-1 gap-5 md:grid-cols-2 xl:grid-cols-4">
          <div className="space-y-2">
            <p className="text-xs font-semibold text-slate-300">1. ขอบเขตแพลตฟอร์ม</p>
            {(
              [
                ['unified', 'Unified Platform (แนะนำ)', 'Firewall + EDR + AI ในระบบเดียว'],
                ['firewall', 'Firewall Management', 'เน้นจัดการนโยบายและ Traffic'],
                ['edr', 'EDR Platform', 'เน้นตรวจจับและตอบสนอง Endpoint'],
              ] as const
            ).map(([val, title, desc]) => (
              <button
                key={val}
                type="button"
                onClick={() => setSelection({ ...selection, scope: val })}
                className={`w-full rounded-lg border p-3 text-left transition-colors ${
                  selection.scope === val
                    ? 'border-blue-500 bg-blue-500/15'
                    : 'border-[#232B3A] bg-[#0B0E14] hover:border-slate-600'
                }`}
              >
                <p className="text-xs font-semibold text-white">{title}</p>
                <p className="mt-0.5 text-[11px] text-slate-400">{desc}</p>
              </button>
            ))}
          </div>

          <div className="space-y-2">
            <p className="text-xs font-semibold text-slate-300">2. ระบบปฏิบัติการที่รองรับ</p>
            {(
              [
                ['windows', 'Windows 10 / 11 / Server', 'WFP + ETW Native APIs'],
                ['cross-platform', 'Windows + Linux + macOS', 'WFP + nftables + eBPF'],
                ['windows-linux-network', 'OS + Network Devices', 'เพิ่มรองรับ FortiOS / PAN-OS'],
              ] as const
            ).map(([val, title, desc]) => (
              <button
                key={val}
                type="button"
                onClick={() => setSelection({ ...selection, osSupport: val })}
                className={`w-full rounded-lg border p-3 text-left transition-colors ${
                  selection.osSupport === val
                    ? 'border-blue-500 bg-blue-500/15'
                    : 'border-[#232B3A] bg-[#0B0E14] hover:border-slate-600'
                }`}
              >
                <p className="text-xs font-semibold text-white">{title}</p>
                <p className="mt-0.5 text-[11px] text-slate-400">{desc}</p>
              </button>
            ))}
          </div>

          <div className="space-y-2">
            <p className="text-xs font-semibold text-slate-300">3. รูปแบบการติดตั้ง</p>
            {(
              [
                ['hybrid', 'Hybrid (แนะนำ)', 'Cloud Console + On-prem Agent'],
                ['on-premise', 'On-premise ทั้งหมด', 'ติดตั้งภายในองค์กร (Air-gapped)'],
                ['cloud', 'Cloud-native', 'บริหารจัดการผ่าน Cloud ทั้งหมด'],
              ] as const
            ).map(([val, title, desc]) => (
              <button
                key={val}
                type="button"
                onClick={() => setSelection({ ...selection, deployment: val })}
                className={`w-full rounded-lg border p-3 text-left transition-colors ${
                  selection.deployment === val
                    ? 'border-blue-500 bg-blue-500/15'
                    : 'border-[#232B3A] bg-[#0B0E14] hover:border-slate-600'
                }`}
              >
                <p className="text-xs font-semibold text-white">{title}</p>
                <p className="mt-0.5 text-[11px] text-slate-400">{desc}</p>
              </button>
            ))}
          </div>

          <div className="space-y-2">
            <p className="text-xs font-semibold text-slate-300">4. ระดับของผลิตภัณฑ์</p>
            {(
              [
                ['enterprise', 'Enterprise', 'RBAC, Entra ID, HA, Compliance'],
                ['advanced', 'Advanced', 'ฟีเจอร์ครบสำหรับทีม IT / SOC'],
                ['mvp', 'MVP Prototype', 'เน้นต้นแบบเร็วเพื่อทดสอบจริง'],
              ] as const
            ).map(([val, title, desc]) => (
              <button
                key={val}
                type="button"
                onClick={() => setSelection({ ...selection, tier: val })}
                className={`w-full rounded-lg border p-3 text-left transition-colors ${
                  selection.tier === val
                    ? 'border-blue-500 bg-blue-500/15'
                    : 'border-[#232B3A] bg-[#0B0E14] hover:border-slate-600'
                }`}
              >
                <p className="text-xs font-semibold text-white">{title}</p>
                <p className="mt-0.5 text-[11px] text-slate-400">{desc}</p>
              </button>
            ))}
          </div>
        </div>

        <div className="grid grid-cols-1 gap-4 border-t border-[#1E2636] pt-5 sm:grid-cols-3">
          <div>
            <p className="text-xs text-slate-400">ระดับความซับซ้อน</p>
            <p className="mt-1 text-sm font-semibold text-white">{plan.complexityLabel}</p>
          </div>
          <div>
            <p className="text-xs text-slate-400">ระยะเวลาพัฒนาโดยประมาณ</p>
            <p className="mt-1 text-sm font-semibold text-cyan-300 tabular-nums">
              {plan.estimatedMonths}
            </p>
          </div>
          <div>
            <p className="text-xs text-slate-400">ขนาดทีมที่แนะนำ</p>
            <p className="mt-1 text-sm font-semibold text-white tabular-nums">
              {plan.recommendedTeamSize}
            </p>
          </div>
        </div>

        <p className="rounded-lg border border-indigo-500/25 bg-[#151A2C] p-4 text-xs leading-relaxed text-slate-300">
          {plan.architectureNote}
        </p>
      </section>

      <section className="rounded-xl border border-[#1E2636] bg-[#121722] p-6">
        <h2 className="text-sm font-semibold text-white">Agent-based Reference Architecture</h2>
        <p className="mt-0.5 text-xs text-slate-400">
          โครงสร้างการสื่อสารเข้ารหัส (mTLS) ระหว่าง Management Platform, Policy/Detection Engines และ Endpoint Agents
        </p>

        <div className="mt-5 overflow-x-auto rounded-lg border border-[#1A2130] bg-[#0B0F17] p-4">
          <svg
            viewBox="0 0 860 280"
            className="w-full h-auto min-w-[680px]"
            role="img"
            aria-label="แผนภาพสถาปัตยกรรม SentinelX Security Platform"
          >
            <rect x="200" y="18" width="460" height="68" rx="8" fill="#172554" stroke="#3B82F6" strokeWidth="1.4" />
            <text x="430" y="47" textAnchor="middle" fill="#FFFFFF" fontSize="14" fontWeight="600">
              Central Security Management Platform ({selection.deployment.toUpperCase()})
            </text>
            <text x="430" y="68" textAnchor="middle" fill="#BFDBFE" fontSize="11.5">
              Web Console · API · {selection.tier === 'enterprise' ? 'Entra ID RBAC · Audit · ' : ''}AI Security Assistant (Gemini)
            </text>

            <line x1="310" y1="86" x2="215" y2="122" stroke="#475569" strokeWidth="1.5" />
            <line x1="550" y1="86" x2="645" y2="122" stroke="#475569" strokeWidth="1.5" />
            <line x1="430" y1="86" x2="430" y2="122" stroke="#22D3EE" strokeWidth="1.5" strokeDasharray="4 3" />

            <rect
              x="70"
              y="122"
              width="250"
              height="62"
              rx="6"
              fill={selection.scope !== 'edr' ? '#132038' : '#121722'}
              stroke={selection.scope !== 'edr' ? '#3B82F6' : '#334155'}
              strokeWidth="1.5"
            />
            <text x="195" y="148" textAnchor="middle" fill="#FFFFFF" fontSize="13" fontWeight="600">
              Firewall Policy Engine
            </text>
            <text x="195" y="168" textAnchor="middle" fill="#93C5FD" fontSize="11">
              {selection.osSupport === 'windows' ? 'Windows Filtering Platform (WFP)' : 'WFP + nftables / PF'}
            </text>

            <rect x="345" y="122" width="170" height="62" rx="6" fill="#121722" stroke="#22D3EE" strokeOpacity="0.6" strokeWidth="1.4" />
            <text x="430" y="148" textAnchor="middle" fill="#FFFFFF" fontSize="12.5" fontWeight="600">
              Event Pipeline
            </text>
            <text x="430" y="168" textAnchor="middle" fill="#67E8F9" fontSize="11">
              {selection.tier === 'enterprise' ? 'NATS + ClickHouse' : 'Redis Streams / PG'}
            </text>

            <rect
              x="540"
              y="122"
              width="250"
              height="62"
              rx="6"
              fill={selection.scope !== 'firewall' ? '#1C1635' : '#121722'}
              stroke={selection.scope !== 'firewall' ? '#8B5CF6' : '#334155'}
              strokeWidth="1.5"
            />
            <text x="665" y="148" textAnchor="middle" fill="#FFFFFF" fontSize="13" fontWeight="600">
              EDR Detection & Response
            </text>
            <text x="665" y="168" textAnchor="middle" fill="#C4B5FD" fontSize="11">
              {selection.osSupport === 'windows' ? 'ETW + Security Events' : 'ETW + eBPF + EndpointSecurity'}
            </text>

            <line x1="195" y1="184" x2="195" y2="212" stroke="#475569" strokeWidth="1.5" />
            <line x1="430" y1="184" x2="430" y2="212" stroke="#475569" strokeWidth="1.5" />
            <line x1="665" y1="184" x2="665" y2="212" stroke="#475569" strokeWidth="1.5" />

            <rect x="70" y="212" width="215" height="50" rx="6" fill="#121722" stroke="#334155" strokeWidth="1.2" />
            <text x="177" y="242" textAnchor="middle" fill="#E2E8F0" fontSize="12" fontWeight="500">
              Windows 10 / 11 Endpoints
            </text>

            <rect x="322" y="212" width="215" height="50" rx="6" fill="#121722" stroke="#334155" strokeWidth="1.2" />
            <text x="430" y="242" textAnchor="middle" fill="#E2E8F0" fontSize="12" fontWeight="500">
              Windows Server & DC
            </text>

            <rect x="575" y="212" width="215" height="50" rx="6" fill="#121722" stroke="#334155" strokeWidth="1.2" />
            <text x="682" y="242" textAnchor="middle" fill="#E2E8F0" fontSize="12" fontWeight="500">
              {selection.osSupport === 'windows'
                ? 'Future Linux / macOS'
                : selection.osSupport === 'cross-platform'
                  ? 'Linux & macOS Agents'
                  : 'Linux + Network Appliances'}
            </text>
          </svg>
        </div>
      </section>

      <div className="grid grid-cols-1 gap-5 xl:grid-cols-2">
        <section className="rounded-xl border border-[#1E2636] bg-[#121722] overflow-hidden">
          <div className="border-b border-[#1E2636] px-6 py-4">
            <h2 className="text-sm font-semibold text-white">Technology Stack ที่แนะนำ</h2>
          </div>
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className="border-b border-[#1E2636] bg-[#0F131D] text-[11px] font-medium text-slate-400">
                  <th className="px-6 py-3 whitespace-nowrap">ส่วนประกอบ</th>
                  <th className="px-4 py-3">เทคโนโลยี</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#1A2231] text-sm">
                {(plan?.stack ?? []).map((item) => (
                  <tr key={item.layer}>
                    <td className="px-6 py-3 font-medium text-slate-200 align-top whitespace-nowrap">
                      {item.layer}
                    </td>
                    <td className="px-4 py-3">
                      <p className="font-mono text-xs font-semibold text-cyan-300">
                        {item.technology}
                      </p>
                      <p className="mt-0.5 text-xs text-slate-400">{item.reason}</p>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>

        <section className="rounded-xl border border-[#1E2636] bg-[#121722] overflow-hidden">
          <div className="border-b border-[#1E2636] px-6 py-4">
            <h2 className="text-sm font-semibold text-white">Roadmap การพัฒนา (Phase 0 – 6)</h2>
          </div>
          <div className="divide-y divide-[#1A2231]">
            {(plan?.roadmap ?? []).map((item) => (
              <div key={item.phase} className="px-6 py-3.5 flex items-start justify-between gap-4">
                <div className="min-w-0">
                  <p className="text-sm font-medium text-white">
                    <span className="font-mono text-xs text-indigo-400 mr-2">{item.phase}</span>
                    {item.title}
                  </p>
                  <p className="mt-0.5 text-xs text-slate-400">{item.deliverables}</p>
                </div>
                <span className="font-mono text-xs text-slate-300 tabular-nums whitespace-nowrap shrink-0">
                  {item.durationWeeks}
                </span>
              </div>
            ))}
          </div>
        </section>
      </div>

      <section className="rounded-xl border border-[#1E2636] bg-[#121722] p-6">
        <h2 className="text-sm font-semibold text-white">มาตรฐานอ้างอิงระดับ Enterprise</h2>
        <div className="mt-4 grid grid-cols-1 gap-4 md:grid-cols-3">
          <div className="border-t border-[#232B3A] pt-3">
            <p className="text-sm font-semibold text-white">Microsoft Defender for Endpoint</p>
            <p className="mt-1 text-xs text-slate-400">
              Benchmark ด้าน Endpoint Protection, ETW Telemetry และการผสานรวมกับ Microsoft Entra ID
            </p>
          </div>
          <div className="border-t border-[#232B3A] pt-3">
            <p className="text-sm font-semibold text-white">CrowdStrike Falcon</p>
            <p className="mt-1 text-xs text-slate-400">
              Benchmark ด้าน Threat Graph, Process Tree Investigation และความรวดเร็วในการ Isolate เครื่อง
            </p>
          </div>
          <div className="border-t border-[#232B3A] pt-3">
            <p className="text-sm font-semibold text-white">Fortinet FortiGate</p>
            <p className="mt-1 text-xs text-slate-400">
              Benchmark ด้าน Centralized Firewall Policy, Segmentation และ Traffic Inspection Logs
            </p>
          </div>
        </div>
      </section>
    </div>
  );
}
