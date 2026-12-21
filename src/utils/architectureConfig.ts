import type { ArchitectureSelection } from '../types/security';

export interface StackRecommendation {
  layer: string;
  technology: string;
  reason: string;
}

export interface RoadmapPhase {
  phase: string;
  title: string;
  deliverables: string;
  durationWeeks: string;
  priority: 'Core' | 'High' | 'Scale';
}

export interface ArchitecturePlanSummary {
  complexityLabel: string;
  estimatedMonths: string;
  recommendedTeamSize: string;
  coreModules: string[];
  stack: StackRecommendation[];
  roadmap: RoadmapPhase[];
  architectureNote: string;
}

export function buildArchitecturePlan(
  selection: ArchitectureSelection,
): ArchitecturePlanSummary {
  let complexityScore = 0;
  if (selection.scope === 'unified') complexityScore += 3;
  else complexityScore += 2;

  if (selection.osSupport === 'windows-linux-network') complexityScore += 3;
  else if (selection.osSupport === 'cross-platform') complexityScore += 2;
  else complexityScore += 1;

  if (selection.deployment === 'hybrid') complexityScore += 2;
  else complexityScore += 1;

  if (selection.tier === 'enterprise') complexityScore += 3;
  else if (selection.tier === 'advanced') complexityScore += 2;
  else complexityScore += 1;

  const complexityLabel =
    complexityScore >= 10
      ? 'สูงมาก (Enterprise Grade)'
      : complexityScore >= 7
        ? 'ปานกลาง-สูง (Production Ready)'
        : 'เหมาะสมสำหรับต้นแบบ (Focused MVP)';

  const estimatedMonths =
    complexityScore >= 10
      ? '9 – 14 เดือน'
      : complexityScore >= 7
        ? '5 – 8 เดือน'
        : '2 – 4 เดือน';

  const recommendedTeamSize =
    complexityScore >= 10
      ? '6 – 10 วิศวกร'
      : complexityScore >= 7
        ? '3 – 5 วิศวกร'
        : '1 – 2 วิศวกร';

  const coreModules: string[] = ['Central Console & Device Inventory'];
  if (selection.scope === 'unified' || selection.scope === 'firewall') {
    coreModules.push('Firewall Policy Engine & Traffic Monitor');
  }
  if (selection.scope === 'unified' || selection.scope === 'edr') {
    coreModules.push('EDR Telemetry, Process Control & Host Isolation');
  }
  if (selection.scope === 'unified') {
    coreModules.push('Cross-Signal Correlation & Incident Response');
  }
  coreModules.push('AI Security Assistant (Event Triage & Summary)');

  const firewallTech =
    selection.osSupport === 'windows'
      ? 'Windows Filtering Platform (WFP)'
      : selection.osSupport === 'cross-platform'
        ? 'WFP (Windows) + nftables (Linux) + PF (macOS)'
        : 'WFP + nftables + FortiOS / PAN-OS REST API';

  const edrTech =
    selection.osSupport === 'windows'
      ? 'ETW + Windows Security Events'
      : 'ETW (Win) + eBPF / auditd (Linux) + EndpointSecurity (macOS)';

  const deploymentTech =
    selection.deployment === 'hybrid'
      ? 'Azure / Cloud Control Plane + On-Premise Agent Gateway (mTLS)'
      : selection.deployment === 'on-premise'
        ? 'Docker / Kubernetes On-Premise + Air-gapped Threat Feed'
        : 'Cloud-native Multi-tenant Kubernetes + Zero-Trust mTLS Agents';

  const stack: StackRecommendation[] = [
    {
      layer: 'Management Console',
      technology: 'React + TypeScript + Tailwind CSS',
      reason: 'แยกโมดูล Firewall, EDR และ AI Triage ชัดเจน รองรับ High-Density Data Grids',
    },
    {
      layer: 'Core Backend & API',
      technology: selection.tier === 'mvp' ? 'Node.js / Express หรือ Go Fiber' : 'Go (gRPC + REST)',
      reason: 'จัดการการเชื่อมต่อ Agent พร้อมกันจำนวนมากและ throughput สูง',
    },
    {
      layer: 'Endpoint Security Agent',
      technology: 'Go + OS Native Security APIs',
      reason: 'หลีกเลี่ยงการเขียน Kernel Driver เองในเฟสแรก ลดความเสี่ยง BSOD และเร่งเวลาออกสู่ตลาด',
    },
    {
      layer: 'Firewall Enforcement',
      technology: firewallTech,
      reason: 'บังคับใช้นโยบาย Inbound/Outbound และบล็อก IP/Port จากส่วนกลางได้ทันที',
    },
    {
      layer: 'EDR Telemetry',
      technology: edrTech,
      reason: 'เก็บข้อมูล Process, Network Connection, File Hash และ Persistence อย่างละเอียด',
    },
    {
      layer: 'Data & Event Pipeline',
      technology:
        selection.tier === 'enterprise'
          ? 'PostgreSQL + ClickHouse + NATS JetStream'
          : selection.tier === 'advanced'
            ? 'PostgreSQL + Redis Streams'
            : 'PostgreSQL + In-process Queue',
      reason: 'แยก Policy State ออกจาก High-Volume Security Logs',
    },
    {
      layer: 'Authentication & RBAC',
      technology:
        selection.tier === 'enterprise'
          ? 'Microsoft Entra ID (OIDC/SAML) + Fine-grained RBAC'
          : 'OIDC SSO + Role-based Access Control',
      reason: 'แยกสิทธิ์ระหว่าง SOC Analyst, Firewall Admin และ Auditor',
    },
    {
      layer: 'Deployment Topology',
      technology: deploymentTech,
      reason: 'สื่อสารแบบเข้ารหัส mTLS และยืนยันตัวตนด้วย Device Certificate ทุกเครื่อง',
    },
    {
      layer: 'AI Security Assistant',
      technology: 'Gemini API (Server-side Proxy)',
      reason: 'วิเคราะห์ Log, ประเมินความเสี่ยง, สรุป Incident และแนะนำ Firewall Rule อัตโนมัติ',
    },
  ];

  const roadmap: RoadmapPhase[] = [
    {
      phase: 'Phase 0',
      title: 'Architecture, PRD & ADR',
      deliverables: 'Security Design, Threat Model, Agent Protocol (mTLS), Schema',
      durationWeeks: selection.tier === 'mvp' ? '1–2 สัปดาห์' : '2–3 สัปดาห์',
      priority: 'Core',
    },
    {
      phase: 'Phase 1',
      title: 'Dashboard & Device Inventory',
      deliverables: 'Central UI, Heartbeat Registration, OS Posture Overview',
      durationWeeks: '3–4 สัปดาห์',
      priority: 'Core',
    },
    {
      phase: 'Phase 2',
      title:
        selection.scope === 'edr'
          ? 'EDR Telemetry Agent'
          : 'Firewall Policy Management',
      deliverables:
        selection.scope === 'edr'
          ? 'Process Tree, Network Connections, Persistence Events'
          : 'Rule CRUD, Policy Groups, Inbound/Outbound & Hit Logs',
      durationWeeks: selection.tier === 'mvp' ? '3–4 สัปดาห์' : '4–6 สัปดาห์',
      priority: 'Core',
    },
    {
      phase: 'Phase 3',
      title:
        selection.scope === 'firewall'
          ? 'Deep Traffic Analytics'
          : 'Endpoint Agent & Response',
      deliverables:
        selection.scope === 'firewall'
          ? 'Anomaly Detection, Geo-blocking, Automated Rule Suggestions'
          : 'Kill Process, Host Isolation, File Quarantine Actions',
      durationWeeks: selection.tier === 'enterprise' ? '6–8 สัปดาห์' : '4–6 สัปดาห์',
      priority: 'High',
    },
    {
      phase: 'Phase 4',
      title: 'Threat Detection & Incidents',
      deliverables: 'Correlation Rules, Brute Force / C2 Alerts, Case Workflow',
      durationWeeks: '4–5 สัปดาห์',
      priority: 'High',
    },
    {
      phase: 'Phase 5',
      title: 'AI Security Triage & Assistant',
      deliverables: 'Automated Incident Summary, Root-Cause & Remediation Rules',
      durationWeeks: '2–4 สัปดาห์',
      priority: 'High',
    },
    {
      phase: 'Phase 6',
      title: 'Enterprise RBAC, Audit & HA',
      deliverables: 'Entra ID SSO, Immutable Audit Log, Compliance Reports, Multi-region',
      durationWeeks: selection.tier === 'enterprise' ? '6–10 สัปดาห์' : '3–5 สัปดาห์',
      priority: 'Scale',
    },
  ];

  const architectureNote =
    selection.scope === 'unified' && selection.tier === 'enterprise'
      ? 'แนะนำให้เริ่มจาก Windows Agent ด้วย WFP + ETW และออกแบบ Event Schema กลางตั้งแต่ Phase 0 เพื่อให้ Firewall และ EDR correlate เหตุการณ์ร่วมกับ AI SOC Triage ได้ทันที'
      : selection.tier === 'mvp'
        ? 'เน้นส่งมอบ End-to-End Loop ตั้งแต่ Agent ส่ง Telemetry → Dashboard แสดงผล → กด Isolate/Block → AI ช่วยวิเคราะห์ ให้ใช้งานได้จริงก่อนขยายสเกล'
        : 'ออกแบบ Agent แบบ Stateless Policy Sync เพื่อให้สามารถเพิ่ม OS และขยายโมดูล Security Policy ได้โดยไม่ต้องรื้อโครงสร้าง Backend';

  return {
    complexityLabel,
    estimatedMonths,
    recommendedTeamSize,
    coreModules,
    stack,
    roadmap,
    architectureNote,
  };
}
