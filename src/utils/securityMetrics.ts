import type {
  Endpoint,
  FirewallRule,
  SecurityIncident,
} from '../types/security';

export interface DashboardMetrics {
  totalEndpoints: number;
  onlineEndpoints: number;
  isolatedEndpoints: number;
  highRiskEndpoints: number;
  activeFirewallRules: number;
  blockRulesCount: number;
  totalRuleHits: number;
  openIncidents: number;
  criticalIncidents: number;
}

export function computeDashboardMetrics(
  endpoints: Endpoint[],
  rules: FirewallRule[],
  incidents: SecurityIncident[],
): DashboardMetrics {
  let onlineEndpoints = 0;
  let isolatedEndpoints = 0;
  let highRiskEndpoints = 0;

  for (const ep of endpoints) {
    if (ep.status === 'online') onlineEndpoints += 1;
    if (ep.status === 'isolated') isolatedEndpoints += 1;
    if (ep.riskLevel === 'high' || ep.riskLevel === 'critical') {
      highRiskEndpoints += 1;
    }
  }

  let activeFirewallRules = 0;
  let blockRulesCount = 0;
  let totalRuleHits = 0;

  for (const rule of rules) {
    if (rule.enabled) activeFirewallRules += 1;
    if (rule.action === 'block') blockRulesCount += 1;
    totalRuleHits += rule.hitCount;
  }

  let openIncidents = 0;
  let criticalIncidents = 0;

  for (const inc of incidents) {
    if (inc.status === 'open' || inc.status === 'investigating') {
      openIncidents += 1;
      if (inc.severity === 'critical') {
        criticalIncidents += 1;
      }
    }
  }

  return {
    totalEndpoints: endpoints.length,
    onlineEndpoints,
    isolatedEndpoints,
    highRiskEndpoints,
    activeFirewallRules,
    blockRulesCount,
    totalRuleHits,
    openIncidents,
    criticalIncidents,
  };
}

export function riskLevelFromScore(score: number): Endpoint['riskLevel'] {
  if (score >= 80) return 'critical';
  if (score >= 55) return 'high';
  if (score >= 30) return 'medium';
  return 'low';
}

export function recalculateEndpointRisk(endpoint: Endpoint): {
  riskScore: number;
  riskLevel: Endpoint['riskLevel'];
} {
  let score = 8;

  for (const proc of endpoint.processes) {
    if (proc.status === 'running') {
      if (proc.risk === 'malicious') score += 38;
      if (proc.risk === 'suspicious') score += 18;
    }
  }

  for (const conn of endpoint.connections) {
    if (conn.state !== 'BLOCKED') {
      if (conn.risk === 'malicious') score += 26;
      if (conn.risk === 'suspicious') score += 12;
    }
  }

  for (const item of endpoint.persistence) {
    if (item.risk === 'malicious') score += 20;
    if (item.risk === 'suspicious') score += 10;
  }

  if (endpoint.status === 'isolated') {
    score = Math.max(15, Math.round(score * 0.55));
  }

  const clamped = Math.min(100, Math.max(0, Math.round(score)));
  return {
    riskScore: clamped,
    riskLevel: riskLevelFromScore(clamped),
  };
}

export function formatCompactNumber(value: number): string {
  if (value >= 1_000_000) return `${(value / 1_000_000).toFixed(1)}M`;
  if (value >= 1_000) return `${(value / 1_000).toFixed(1)}K`;
  return String(value);
}

export interface SystemIntegritySummary {
  score: number;
  avgCpu: number;
  avgMemory: number;
  storageUsage: number;
  wafStatus: string;
  edrStatus: string;
  ipsStatus: string;
}

export function computeSystemIntegrity(
  endpoints: Endpoint[],
  rules: FirewallRule[],
  incidents: SecurityIncident[],
): SystemIntegritySummary {
  const count = endpoints.length || 1;
  const avgCpu = Math.round(endpoints.reduce((s, e) => s + e.cpuPercent, 0) / count);
  const avgMemory = Math.round(endpoints.reduce((s, e) => s + e.memoryPercent, 0) / count);
  const avgRisk = endpoints.reduce((s, e) => s + e.riskScore, 0) / count;
  const openCritical = incidents.filter(
    (i) => i.severity === 'critical' && (i.status === 'open' || i.status === 'investigating'),
  ).length;
  const activeBlockRules = rules.filter((r) => r.enabled && r.action === 'block').length;

  const baseIntegrity = 100 - avgRisk * 0.45 - openCritical * 4 + Math.min(activeBlockRules, 6) * 2;
  const score = Math.min(99, Math.max(42, Math.round(baseIntegrity)));

  return {
    score,
    avgCpu,
    avgMemory,
    storageUsage: 64,
    wafStatus: activeBlockRules > 0 ? 'Active' : 'Monitor',
    edrStatus: endpoints.some((e) => e.status === 'online') ? 'Connected' : 'Offline',
    ipsStatus: rules.some((r) => r.enabled) ? 'Enabled' : 'Disabled',
  };
}

export function computeGlobalThreatLevel(
  incidents: SecurityIncident[],
  endpoints: Endpoint[],
): { label: string; sublabel: string; tone: 'critical' | 'elevated' | 'guarded' } {
  const activeCrit = incidents.filter(
    (i) => i.severity === 'critical' && (i.status === 'open' || i.status === 'investigating'),
  ).length;
  const activeHigh = incidents.filter(
    (i) => i.severity === 'high' && (i.status === 'open' || i.status === 'investigating'),
  ).length;
  const criticalHosts = endpoints.filter((e) => e.riskLevel === 'critical' && e.status !== 'isolated').length;

  if (activeCrit >= 2 || (activeCrit >= 1 && criticalHosts >= 2)) {
    return {
      label: 'Critical',
      sublabel: 'DEFCON 2 equivalent',
      tone: 'critical',
    };
  }
  if (activeCrit >= 1 || activeHigh >= 1) {
    return {
      label: 'Elevated',
      sublabel: 'DEFCON 3 equivalent',
      tone: 'elevated',
    };
  }
  return {
    label: 'Guarded',
    sublabel: 'DEFCON 4 equivalent',
    tone: 'guarded',
  };
}
