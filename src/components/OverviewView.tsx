import { useState } from 'react';
import {
  Activity,
  AlertTriangle,
  Bot,
  Laptop,
  Network,
  RefreshCw,
  Server,
  ShieldAlert,
  ShieldCheck,
  TrendingUp,
} from 'lucide-react';
import type { SecurityIncident, SecurityState } from '../types/security';
import {
  computeDashboardMetrics,
  computeGlobalThreatLevel,
  computeSystemIntegrity,
  formatCompactNumber,
} from '../utils/securityMetrics';
import type { NavSection } from './TopNav';

interface OverviewViewProps {
  state: SecurityState;
  onNavigate: (section: NavSection) => void;
  onInspectIncident: (incident: SecurityIncident) => void;
  onAnalyzeIncidentWithAi: (incident: SecurityIncident) => void;
  onInspectEndpoint: (endpointId: string) => void;
  onSync: () => void;
  onOpenAudit?: () => void;
}

const SEVERITY_TEXT: Record<SecurityIncident['severity'], { label: string; color: string }> = {
  critical: { label: 'Critical', color: 'text-red-400' },
  high: { label: 'High', color: 'text-orange-400' },
  medium: { label: 'Medium', color: 'text-amber-400' },
  low: { label: 'Low', color: 'text-slate-400' },
};

const TOPO_POSITIONS = [
  { x: 100, y: 108 },
  { x: 262, y: 92 },
  { x: 158, y: 186 },
  { x: 308, y: 162 },
  { x: 96, y: 212 },
  { x: 256, y: 204 },
];

export function OverviewView({
  state,
  onNavigate,
  onInspectIncident,
  onAnalyzeIncidentWithAi,
  onInspectEndpoint,
  onSync,
  onOpenAudit,
}: OverviewViewProps) {
  const [topoRange, setTopoRange] = useState<'ALL' | '1H' | '24H' | '7D'>('24H');
  const [hoveredIdx, setHoveredIdx] = useState<number>(Math.max((state.trafficSeries ?? []).length - 3, 0));

  const metrics = computeDashboardMetrics(state.endpoints, state.firewallRules, state.incidents);
  const threat = computeGlobalThreatLevel(state.incidents, state.endpoints);
  const integrity = computeSystemIntegrity(state.endpoints, state.firewallRules, state.incidents);

  const series = Array.isArray(state.trafficSeries) ? state.trafficSeries : [];
  const totalBlocked = series.reduce((s, b) => s + b.blocked, 0);
  const totalAllowed = series.reduce((s, b) => s + b.allowed, 0);

  // Derived predicted baseline series for smooth dual-line comparison
  const chartPoints = series.slice(-7).map((bucket, idx, arr) => {
    const actual = bucket.blocked;
    const prev = arr[Math.max(0, idx - 1)].blocked;
    const predicted = Math.round((actual * 0.72 + prev * 0.28) * 0.92);
    const deviationPct = predicted > 0 ? Math.round(((actual - predicted) / predicted) * 100) : 0;
    return { label: bucket.label, actual, predicted, deviationPct };
  });

  const activePtIdx = Math.min(Math.max(hoveredIdx, 0), chartPoints.length - 1);
  const activePt = chartPoints[activePtIdx];

  // Gauge SVG math (180-degree semi-circular arc)
  const gaugeRadius = 64;
  const gaugeCircumference = Math.PI * gaugeRadius;
  const gaugeDashOffset = gaugeCircumference * (1 - integrity.score / 100);

  // Predictive SVG line chart math
  const cw = 390;
  const ch = 150;
  const cPadX = 18;
  const cPadTop = 26;
  const cPadBottom = 20;
  const maxVal = Math.max(...(chartPoints ?? []).map((p) => Math.max(p.actual, p.predicted)), 100) * 1.15;
  const xAt = (i: number) =>
    chartPoints.length > 1
      ? cPadX + (i / (chartPoints.length - 1)) * (cw - cPadX * 2)
      : cw / 2;
  const yAt = (v: number) => cPadTop + (ch - cPadTop - cPadBottom) * (1 - v / maxVal);

  const actualLine = chartPoints
    .map((p, i) => `${i === 0 ? 'M' : 'L'} ${xAt(i)} ${yAt(p.actual)}`)
    .join(' ');
  const actualArea = `${actualLine} L ${xAt(chartPoints.length - 1)} ${ch - cPadBottom} L ${xAt(0)} ${ch - cPadBottom} Z`;
  const predictedLine = chartPoints
    .map((p, i) => `${i === 0 ? 'M' : 'L'} ${xAt(i)} ${yAt(p.predicted)}`)
    .join(' ');

  const topIncident =
    [...(Array.isArray(state.incidents) ? state.incidents : [])].sort((a, b) => {
      const rank = { critical: 0, high: 1, medium: 2, low: 3 };
      return rank[a.severity] - rank[b.severity];
    })[0] ?? null;

  const visibleEndpoints =
    topoRange === '1H'
      ? state.endpoints.filter((e) => e.riskLevel === 'critical' || e.riskLevel === 'high' || e.status === 'isolated')
      : state.endpoints;

  const priorityIncidents = [...state.incidents]
    .sort((a, b) => {
      const rank = { critical: 0, high: 1, medium: 2, low: 3 };
      return rank[a.severity] - rank[b.severity];
    })
    .slice(0, 4);

  return (
    <div className="space-y-5">
      {/* Row 1: 4-Column KPI Strip */}
      <section aria-label="สรุปสถานะความปลอดภัย" className="grid grid-cols-1 gap-4 sm:grid-cols-2 xl:grid-cols-4">
        {/* Global Threat Level (subtle warm amber obsidian tint like reference) */}
        <button
          type="button"
          onClick={() => onNavigate('incidents')}
          className={`flex flex-col justify-between rounded-xl border p-5 text-left transition-colors ${
            threat.tone === 'critical'
              ? 'border-red-500/30 bg-gradient-to-br from-[#231419] to-[#131720] hover:border-red-400/50'
              : threat.tone === 'elevated'
                ? 'border-amber-500/30 bg-gradient-to-br from-[#241B12] to-[#131720] hover:border-amber-400/50'
                : 'border-emerald-500/30 bg-gradient-to-br from-[#10211C] to-[#131720] hover:border-emerald-400/50'
          }`}
        >
          <div className="flex items-start justify-between gap-2 w-full">
            <span className="text-xs font-medium text-slate-400">Global Threat Level</span>
            <AlertTriangle
              className={`h-4 w-4 shrink-0 ${
                threat.tone === 'critical'
                  ? 'text-red-400'
                  : threat.tone === 'elevated'
                    ? 'text-amber-400'
                    : 'text-emerald-400'
              }`}
            />
          </div>
          <p
            className={`mt-2.5 font-display text-2xl font-bold tracking-tight ${
              threat.tone === 'critical'
                ? 'text-red-400'
                : threat.tone === 'elevated'
                  ? 'text-amber-400'
                  : 'text-emerald-400'
            }`}
          >
            {threat.label}
          </p>
          <p className="mt-1.5 text-[11px] font-medium text-amber-300/80">
            {threat.sublabel} · Critical {metrics.criticalIncidents}
          </p>
        </button>

        {/* Active Incidents */}
        <button
          type="button"
          onClick={() => onNavigate('incidents')}
          className="flex flex-col justify-between rounded-xl border border-[#1E2636] bg-[#121722] p-5 text-left transition-colors hover:border-[#2F3A52]"
        >
          <div className="flex items-start justify-between gap-2 w-full">
            <span className="text-xs font-medium text-slate-400">Active Incidents</span>
            <ShieldAlert className="h-4 w-4 text-rose-400 shrink-0" />
          </div>
          <p className="mt-2.5 font-display text-2xl font-bold tracking-tight text-white tabular-nums">
            {metrics.openIncidents}
          </p>
          <p className="mt-1.5 flex items-center gap-1 text-[11px] font-medium text-rose-400 tabular-nums">
            <TrendingUp className="h-3 w-3" />
            Critical {metrics.criticalIncidents} · Total {Array.isArray(state.incidents) ? state.incidents.length : 0} incidents
          </p>
        </button>

        {/* Systems Online */}
        <button
          type="button"
          onClick={() => onNavigate('edr')}
          className="flex flex-col justify-between rounded-xl border border-[#1E2636] bg-[#121722] p-5 text-left transition-colors hover:border-[#2F3A52]"
        >
          <div className="flex items-start justify-between gap-2 w-full">
            <span className="text-xs font-medium text-slate-400">Systems Online</span>
            <Server className="h-4 w-4 text-emerald-400 shrink-0" />
          </div>
          <p className="mt-2.5 font-display text-2xl font-bold tracking-tight text-white tabular-nums">
            {metrics.onlineEndpoints}/{metrics.totalEndpoints}
          </p>
          <p className="mt-1.5 text-[11px] font-medium text-emerald-400 tabular-nums">
            Isolated {metrics.isolatedEndpoints} · ความเสี่ยงสูง {metrics.highRiskEndpoints} เครื่อง
          </p>
        </button>

        {/* Network Traffic */}
        <button
          type="button"
          onClick={() => onNavigate('firewall')}
          className="flex flex-col justify-between rounded-xl border border-[#1E2636] bg-[#121722] p-5 text-left transition-colors hover:border-[#2F3A52]"
        >
          <div className="flex items-start justify-between gap-2 w-full">
            <span className="text-xs font-medium text-slate-400">Network Traffic (24h)</span>
            <Activity className="h-4 w-4 text-cyan-400 shrink-0" />
          </div>
          <p className="mt-2.5 font-display text-2xl font-bold tracking-tight text-white tabular-nums">
            {formatCompactNumber(totalAllowed + totalBlocked)}
          </p>
          <p className="mt-1.5 text-[11px] font-medium text-cyan-400 tabular-nums">
            Blocked {totalBlocked.toLocaleString()} · Active Rules {metrics.activeFirewallRules}
          </p>
        </button>
      </section>

      {/* Row 2: Signature 3-Column Bento Grid matching Dribbble Reference */}
      <section className="grid grid-cols-1 gap-4 xl:grid-cols-12 items-stretch">
        {/* Column 1: System Integrity Gauge */}
        <div className="xl:col-span-4 flex flex-col justify-between rounded-xl border border-[#1E2636] bg-[#121722] p-5">
          <div>
            <div className="flex items-center justify-between gap-3">
              <div className="flex items-center gap-2">
                <Activity className="h-4 w-4 text-blue-400" />
                <h2 className="text-sm font-semibold text-white">System Integrity</h2>
              </div>
              <button
                type="button"
                onClick={() => onNavigate('edr')}
                className="rounded-md bg-blue-600/90 px-2.5 py-1 text-[11px] font-semibold text-white transition-colors hover:bg-blue-500 whitespace-nowrap"
              >
                Diagnostics
              </button>
            </div>

            {/* 3 resource metrics */}
            <div className="mt-5 grid grid-cols-3 gap-2 text-center">
              <div>
                <p className="font-display text-lg font-bold text-cyan-400 tabular-nums">
                  {integrity.avgMemory}%
                </p>
                <p className="mt-0.5 text-[10px] font-medium tracking-wider text-slate-400">
                  MEMORY
                </p>
              </div>
              <div>
                <p className="font-display text-lg font-bold text-indigo-400 tabular-nums">
                  {integrity.avgCpu}%
                </p>
                <p className="mt-0.5 text-[10px] font-medium tracking-wider text-slate-400">
                  PROCESSOR
                </p>
              </div>
              <div>
                <p className="font-display text-lg font-bold text-amber-400 tabular-nums">
                  {integrity.storageUsage}%
                </p>
                <p className="mt-0.5 text-[10px] font-medium tracking-wider text-slate-400">
                  STORAGE
                </p>
              </div>
            </div>

            {/* Semi-circular Purple/Indigo Arc Gauge */}
            <div className="mt-5 flex flex-col items-center">
              <div className="relative h-[106px] w-[190px]">
                <svg viewBox="0 0 180 100" className="h-full w-full" aria-label={`Overall Integrity Score ${integrity.score}%`}>
                  <defs>
                    <linearGradient id="sxGaugeGrad" x1="0%" y1="0%" x2="100%" y2="0%">
                      <stop offset="0%" stopColor="#6366F1" />
                      <stop offset="55%" stopColor="#8B5CF6" />
                      <stop offset="100%" stopColor="#A855F7" />
                    </linearGradient>
                  </defs>
                  {/* Track */}
                  <path
                    d="M 26 88 A 64 64 0 0 1 154 88"
                    fill="none"
                    stroke="#222A3A"
                    strokeWidth="12"
                    strokeLinecap="round"
                  />
                  {/* Active progress arc */}
                  <path
                    d="M 26 88 A 64 64 0 0 1 154 88"
                    fill="none"
                    stroke="url(#sxGaugeGrad)"
                    strokeWidth="12"
                    strokeLinecap="round"
                    strokeDasharray={gaugeCircumference}
                    strokeDashoffset={gaugeDashOffset}
                  />
                </svg>
                <div className="absolute inset-x-0 bottom-3 text-center">
                  <p className="font-display text-3xl font-bold tracking-tight text-white tabular-nums leading-none">
                    {integrity.score}%
                  </p>
                </div>
              </div>
              <p className="mt-1 text-[11px] font-medium text-slate-400">Overall Integrity Score</p>
            </div>
          </div>

          {/* 2x3 Security Controls Status Grid (clearly labelled simulation for non-live controls) */}
          <div className="mt-5 grid grid-cols-2 gap-x-6 gap-y-2.5 border-t border-[#1E2636] pt-4 text-xs">
            <div className="flex items-center justify-between">
              <span className="text-slate-500">WFP Policy</span>
              <span className="font-medium text-amber-400">Sim · {integrity.wafStatus}</span>
            </div>
            <div className="flex items-center justify-between">
              <span className="text-slate-500">EDR Agent</span>
              <span className="font-medium text-amber-400">Sim · {integrity.edrStatus}</span>
            </div>
            <div className="flex items-center justify-between">
              <span className="text-slate-500">Console Auth</span>
              <span className="font-medium text-emerald-400">RBAC Active</span>
            </div>
            <div className="flex items-center justify-between">
              <span className="text-slate-500">Audit Chain</span>
              <span className="font-medium text-emerald-400">NDJSON SHA</span>
            </div>
            <div className="flex items-center justify-between">
              <span className="text-slate-500">AI Guard</span>
              <span className="font-medium text-cyan-400">Enabled</span>
            </div>
            <div className="flex items-center justify-between">
              <span className="text-slate-500">Storage</span>
              <span className="font-medium text-slate-400">JSON (R0.2.1)</span>
            </div>
          </div>
        </div>

        {/* Column 2: Predictive Threat Modeling + AI Analyst Insight */}
        <div className="xl:col-span-4 flex flex-col justify-between rounded-xl border border-[#1E2636] bg-[#121722] p-5">
          <div>
            <div className="flex items-center justify-between gap-3">
              <div className="flex items-center gap-2 min-w-0">
                <TrendingUp className="h-4 w-4 text-cyan-400 shrink-0" />
                <h2 className="text-sm font-semibold text-white truncate">
                  Predictive Threat Modeling
                </h2>
              </div>
              <button
                type="button"
                onClick={onSync}
                className="inline-flex items-center gap-1 rounded-md bg-blue-600/90 px-2.5 py-1 text-[11px] font-semibold text-white transition-colors hover:bg-blue-500 whitespace-nowrap shrink-0"
              >
                <RefreshCw className="h-3 w-3" />
                Sync
              </button>
            </div>

            {/* Chart + Interactive Tooltip */}
            <div className="relative mt-4">
              <div className="mb-2 flex items-center justify-between text-[11px]">
                <div className="flex items-center gap-3">
                  <span className="flex items-center gap-1.5 text-slate-300">
                    <span className="h-2 w-2 rounded-full bg-cyan-400" aria-hidden="true" />
                    Actual
                  </span>
                  <span className="flex items-center gap-1.5 text-slate-400">
                    <span className="h-0.5 w-3 bg-indigo-400" aria-hidden="true" />
                    Baseline
                  </span>
                </div>
                {activePt && (
                  <div className="rounded-md border border-[#2C364B] bg-[#0B0F18]/95 px-2.5 py-1 font-mono text-[10px] tabular-nums">
                    <span className="text-slate-400">{activePt.label}</span>
                    <span className="mx-1.5 text-slate-600">·</span>
                    <span className="text-cyan-400">{activePt.actual}</span>
                    <span className="mx-1.5 text-slate-600">/</span>
                    <span className={activePt.deviationPct >= 0 ? 'text-rose-400' : 'text-emerald-400'}>
                      {activePt.deviationPct >= 0 ? '+' : ''}
                      {activePt.deviationPct}%
                    </span>
                  </div>
                )}
              </div>

              <svg
                viewBox={`0 0 ${cw} ${ch}`}
                className="w-full h-auto"
                role="img"
                aria-label="กราฟเปรียบเทียบภัยคุกคามจริงกับค่าคาดการณ์"
              >
                <defs>
                  <linearGradient id="sxActualArea" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="0%" stopColor="#06B6D4" stopOpacity="0.28" />
                    <stop offset="100%" stopColor="#06B6D4" stopOpacity="0" />
                  </linearGradient>
                </defs>

                {[0.25, 0.5, 0.75].map((f) => {
                  const y = cPadTop + (ch - cPadTop - cPadBottom) * f;
                  return (
                    <line
                      key={f}
                      x1={cPadX}
                      y1={y}
                      x2={cw - cPadX}
                      y2={y}
                      stroke="#1F2737"
                      strokeDasharray="3 4"
                      strokeWidth="1"
                    />
                  );
                })}

                <path d={actualArea} fill="url(#sxActualArea)" />
                <path
                  d={predictedLine}
                  fill="none"
                  stroke="#818CF8"
                  strokeWidth="1.75"
                  strokeDasharray="4 4"
                />
                <path d={actualLine} fill="none" stroke="#22D3EE" strokeWidth="2.2" />

                {activePt && (
                  <line
                    x1={xAt(activePtIdx)}
                    y1={cPadTop - 6}
                    x2={xAt(activePtIdx)}
                    y2={ch - cPadBottom}
                    stroke="#334155"
                    strokeDasharray="3 3"
                  />
                )}

                {(chartPoints ?? []).map((p, i) => (
                  <g
                    key={p.label}
                    onMouseEnter={() => setHoveredIdx(i)}
                    className="cursor-pointer"
                  >
                    <rect
                      x={xAt(i) - 22}
                      y={0}
                      width={44}
                      height={ch}
                      fill="transparent"
                    />
                    <circle
                      cx={xAt(i)}
                      cy={yAt(p.actual)}
                      r={activePtIdx === i ? 5 : 3}
                      fill={activePtIdx === i ? '#22D3EE' : '#0B0E14'}
                      stroke="#22D3EE"
                      strokeWidth="2"
                    />
                    <text
                      x={xAt(i)}
                      y={ch - 4}
                      textAnchor="middle"
                      fill={activePtIdx === i ? '#E2E8F0' : '#64748B'}
                      fontSize="9.5"
                      fontFamily="JetBrains Mono, monospace"
                    >
                      {p.label}
                    </text>
                  </g>
                ))}
              </svg>
            </div>
          </div>

          {/* Embedded AI Analyst Insight Box (matches reference!) */}
          <div className="mt-4 rounded-lg border border-indigo-500/30 bg-gradient-to-br from-[#181C33] to-[#111524] p-3.5">
            <div className="flex items-start gap-2.5">
              <div className="flex h-6 w-6 shrink-0 items-center justify-center rounded-md bg-indigo-500/20 text-indigo-300 mt-0.5">
                <Bot className="h-3.5 w-3.5" />
              </div>
              <div className="min-w-0 flex-1">
                <p className="text-xs leading-relaxed text-slate-300">
                  <span className="font-semibold text-indigo-300">AI Analyst:</span>{' '}
                  {topIncident ? (
                    <>
                      ตรวจพบความเสี่ยงระดับสูงบน{' '}
                      <span className="font-mono text-cyan-300">{topIncident.targetHostname}</span>{' '}
                      ({topIncident.category}) แนะนำให้เปิดกฎบล็อก IP{' '}
                      <span className="font-mono text-amber-300">{topIncident.sourceIp}</span>{' '}
                      และสั่ง Isolate เครื่องที่ได้รับผลกระทบ
                    </>
                  ) : (
                    'ระบบอยู่ในภาวะปกติ ไม่พบความผิดปกติที่ต้องเร่งดำเนินการ'
                  )}
                </p>
                {topIncident && (
                  <button
                    type="button"
                    onClick={() => onAnalyzeIncidentWithAi(topIncident)}
                    className="mt-2 text-[11px] font-semibold text-indigo-300 hover:text-indigo-200 transition-colors"
                  >
                    วิเคราะห์เชิงลึกด้วย AI →
                  </button>
                )}
              </div>
            </div>
          </div>
        </div>

        {/* Column 3: Live Topography Map */}
        <div className="xl:col-span-4 flex flex-col justify-between rounded-xl border border-[#1E2636] bg-[#121722] p-5">
          <div className="flex items-center justify-between gap-2">
            <div className="flex items-center gap-2 min-w-0">
              <Network className="h-4 w-4 text-emerald-400 shrink-0" />
              <h2 className="text-sm font-semibold text-white truncate">Live Topography</h2>
            </div>
            <div className="flex items-center gap-0.5 rounded-md bg-[#0B0E14] p-0.5 text-[10px]">
              {(['ALL', '1H', '24H', '7D'] as const).map((range) => (
                <button
                  key={range}
                  type="button"
                  onClick={() => setTopoRange(range)}
                  className={`rounded px-2 py-0.5 font-mono font-medium transition-colors ${
                    topoRange === range
                      ? 'bg-blue-600 text-white'
                      : 'text-slate-400 hover:text-white'
                  }`}
                >
                  {range}
                </button>
              ))}
            </div>
          </div>

          {/* Orbital Network Topology SVG */}
          <div className="relative mt-3 flex-1 flex items-center justify-center rounded-lg border border-[#1A2130] bg-[#0B0F17] overflow-hidden min-h-[252px]">
            <svg
              viewBox="0 0 400 280"
              className="w-full h-full max-h-[268px]"
              role="img"
              aria-label="แผนผังเครือข่าย Live Topography ของเครื่อง Endpoint"
            >
              {/* Concentric radar rings */}
              <circle cx="200" cy="148" r="118" fill="none" stroke="#1E293B" strokeDasharray="3 5" />
              <circle cx="200" cy="148" r="82" fill="none" stroke="#1E293B" strokeDasharray="2 4" />
              <circle cx="200" cy="148" r="46" fill="#0F1D36" fillOpacity="0.45" stroke="#2563EB" strokeOpacity="0.45" />

              {/* Links from central hub to real endpoint nodes */}
              {(visibleEndpoints ?? []).map((ep, idx) => {
                const pos = TOPO_POSITIONS[idx % TOPO_POSITIONS.length];
                const stroke =
                  ep.status === 'isolated'
                    ? '#A855F7'
                    : ep.riskLevel === 'critical'
                      ? '#EF4444'
                      : ep.riskLevel === 'high'
                        ? '#F59E0B'
                        : '#06B6D4';
                return (
                  <line
                    key={`link-${ep.id}`}
                    x1="200"
                    y1="148"
                    x2={pos.x}
                    y2={pos.y}
                    stroke={stroke}
                    strokeWidth={ep.riskLevel === 'critical' ? '1.8' : '1.15'}
                    strokeOpacity="0.7"
                    strokeDasharray={ep.status === 'isolated' || ep.riskLevel === 'critical' ? '4 3' : undefined}
                  />
                );
              })}

              {/* Central SentinelX Shield Core */}
              <g onClick={() => onNavigate('firewall')} className="cursor-pointer">
                <circle cx="200" cy="148" r="24" fill="#172554" stroke="#3B82F6" strokeWidth="1.8" />
                <path
                  d="M200 137L209 140.5V147C209 152.5 205.1 157.4 200 159C194.9 157.4 191 152.5 191 147V140.5L200 137Z"
                  fill="none"
                  stroke="#93C5FD"
                  strokeWidth="1.6"
                  strokeLinejoin="round"
                />
              </g>

              {/* Clickable Endpoint Nodes */}
              {(visibleEndpoints ?? []).map((ep, idx) => {
                const pos = TOPO_POSITIONS[idx % TOPO_POSITIONS.length];
                const color =
                  ep.status === 'isolated'
                    ? '#A855F7'
                    : ep.riskLevel === 'critical'
                      ? '#EF4444'
                      : ep.riskLevel === 'high'
                        ? '#F59E0B'
                        : '#22D3EE';
                return (
                  <g
                    key={ep.id}
                    onClick={() => onInspectEndpoint(ep.id)}
                    className="cursor-pointer"
                  >
                    <circle
                      cx={pos.x}
                      cy={pos.y}
                      r="14"
                      fill="#121826"
                      stroke={color}
                      strokeWidth="1.75"
                    />
                    <circle cx={pos.x} cy={pos.y} r="4.5" fill={color} />
                    <text
                      x={pos.x}
                      y={pos.y + 26}
                      textAnchor="middle"
                      fill="#CBD5E1"
                      fontSize="9.5"
                      fontFamily="JetBrains Mono, monospace"
                    >
                      {ep.hostname}
                    </text>
                  </g>
                );
              })}
            </svg>

            {/* Bottom Alert Callout (like reference) */}
            {topIncident && (
              <button
                type="button"
                onClick={() => onInspectIncident(topIncident)}
                className="absolute bottom-2.5 right-2.5 left-2.5 sm:left-auto flex items-center gap-2 rounded-md border border-rose-500/35 bg-[#1D1218]/92 px-3 py-1.5 text-left text-[11px] text-rose-200 backdrop-blur-sm transition-colors hover:border-rose-400"
              >
                <ShieldAlert className="h-3.5 w-3.5 text-rose-400 shrink-0" />
                <span className="truncate">
                  {topIncident.category} on {topIncident.targetHostname}
                </span>
              </button>
            )}
          </div>
        </div>
      </section>

      {/* Row 3: Priority Incidents + Recent SOC Actions */}
      <section className="grid grid-cols-1 gap-4 xl:grid-cols-12">
        <div className="xl:col-span-8 rounded-xl border border-[#1E2636] bg-[#121722] overflow-hidden">
          <div className="flex items-center justify-between border-b border-[#1E2636] px-5 py-4">
            <div>
              <h2 className="text-sm font-semibold text-white">เหตุการณ์ภัยคุกคามที่สำคัญ</h2>
              <p className="mt-0.5 text-xs text-slate-400">
                รวมสัญญาณจาก Firewall และ EDR เพื่อเร่งเวลาตอบสนอง (MTTR)
              </p>
            </div>
            <button
              type="button"
              onClick={() => onNavigate('incidents')}
              className="text-xs font-medium text-blue-400 hover:text-blue-300 whitespace-nowrap"
            >
              ดูทั้งหมด →
            </button>
          </div>

          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className="border-b border-[#1E2636] bg-[#0F131D] text-[11px] font-medium text-slate-400">
                  <th className="px-5 py-2.5">เหตุการณ์</th>
                  <th className="px-4 py-2.5 whitespace-nowrap">ระดับ</th>
                  <th className="px-4 py-2.5 whitespace-nowrap">เป้าหมาย</th>
                  <th className="px-4 py-2.5 whitespace-nowrap">สถานะ</th>
                  <th className="px-5 py-2.5 text-right whitespace-nowrap">การดำเนินการ</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#1A2231] text-sm">
                {(priorityIncidents ?? []).map((inc) => (
                  <tr key={inc.id} className="hover:bg-white/[0.03] transition-colors">
                    <td className="px-5 py-3 w-[38%] max-w-[280px]">
                      <button
                        type="button"
                        onClick={() => onInspectIncident(inc)}
                        className="block w-full min-w-0 overflow-hidden text-left group"
                      >
                        <p className="text-[13px] font-medium text-slate-100 group-hover:text-blue-300 truncate">
                          {inc.title}
                        </p>
                        <p className="mt-0.5 font-mono text-[11px] text-slate-500 truncate">
                          {inc.id} · {inc.category} · {inc.mitreTechnique}
                        </p>
                      </button>
                    </td>
                    <td className="px-4 py-3 whitespace-nowrap">
                      <span className={`text-xs font-semibold ${SEVERITY_TEXT[inc.severity].color}`}>
                        {SEVERITY_TEXT[inc.severity].label}
                      </span>
                    </td>
                    <td className="px-4 py-3 font-mono text-xs text-slate-300 whitespace-nowrap">
                      {inc.targetHostname}
                    </td>
                    <td className="px-4 py-3 text-xs capitalize text-slate-400 whitespace-nowrap">
                      {inc.status}
                    </td>
                    <td className="px-5 py-3 text-right whitespace-nowrap">
                      <button
                        type="button"
                        onClick={() => onAnalyzeIncidentWithAi(inc)}
                        className="inline-flex items-center gap-1.5 rounded-md border border-indigo-500/35 bg-indigo-500/10 px-2.5 py-1 text-xs font-medium text-indigo-300 transition-colors hover:bg-indigo-500/20"
                      >
                        <Bot className="h-3 w-3" />
                        วิเคราะห์ AI
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>

        {/* Audit Trail */}
        <div className="xl:col-span-4 rounded-xl border border-[#1E2636] bg-[#121722] p-5">
          <div className="flex items-center justify-between">
            <h2 className="text-sm font-semibold text-white">ประวัติการตอบสนองล่าสุด</h2>
            {onOpenAudit ? (
              <button
                type="button"
                onClick={onOpenAudit}
                className="text-[11px] font-medium text-blue-400 hover:text-blue-300"
              >
                ตรวจ Hash Chain →
              </button>
            ) : (
              <Laptop className="h-4 w-4 text-slate-500" />
            )}
          </div>
          <p className="mt-0.5 text-xs text-slate-400">Audit trail แบบ SHA-256 hash-chained</p>

          <ul className="mt-4 divide-y divide-[#1A2231]">
            {(state.auditLog ?? []).slice(0, 5).map((item) => (
              <li key={item.id} className="py-3 flex items-start gap-3">
                <ShieldCheck
                  className={`h-4 w-4 mt-0.5 shrink-0 ${
                    item.result === 'denied' ? 'text-rose-400' : 'text-cyan-400/80'
                  }`}
                />
                <div className="min-w-0 flex-1">
                  <p className="text-xs font-medium text-slate-200 leading-snug">{item.action}</p>
                  <p className="mt-0.5 font-mono text-[11px] text-slate-500 truncate">
                    {item.actor} ({item.actorRole ?? 'seed'}) · {item.timestamp}
                  </p>
                </div>
              </li>
            ))}
          </ul>
        </div>
      </section>
    </div>
  );
}
