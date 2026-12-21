export type FirewallAction = 'allow' | 'block';
export type FirewallDirection = 'inbound' | 'outbound';
export type FirewallProtocol = 'TCP' | 'UDP' | 'ICMP' | 'ANY';

export type UserRole = 'admin' | 'analyst' | 'viewer';

export interface AuthUser {
  id: string;
  username: string;
  displayName: string;
  role: UserRole;
  createdAt: string;
  disabled: boolean;
}

export interface AuthStatusResponse {
  initialized: boolean;
  setupRequired: boolean;
  productionSetupLocked?: boolean;
  envPasscodeEnabled: boolean;
  sessionUser: AuthUser | null;
}

export interface FirewallRule {
  id: string;
  name: string;
  action: FirewallAction;
  direction: FirewallDirection;
  sourceIp: string;
  destinationIp: string;
  port: string;
  protocol: FirewallProtocol;
  policyGroup: string;
  priority: number;
  enabled: boolean;
  hitCount: number;
  updatedAt: string;
  description?: string;
}

export interface TrafficLogEntry {
  id: string;
  timestamp: string;
  sourceIp: string;
  destinationIp: string;
  port: number;
  protocol: Exclude<FirewallProtocol, 'ANY'>;
  direction: FirewallDirection;
  action: FirewallAction;
  matchedRuleId: string | null;
  matchedRuleName: string;
  bytes: number;
  endpointHostname: string;
  threatTag?: string;
}

export interface EndpointProcess {
  pid: number;
  name: string;
  parentName: string;
  commandLine: string;
  user: string;
  cpuPercent: number;
  memoryMb: number;
  risk: 'normal' | 'suspicious' | 'malicious';
  status: 'running' | 'terminated';
  sha256: string;
  startedAt: string;
}

export interface EndpointConnection {
  id: string;
  remoteIp: string;
  remotePort: number;
  localPort: number;
  protocol: 'TCP' | 'UDP';
  processName: string;
  pid: number;
  direction: FirewallDirection;
  state: 'ESTABLISHED' | 'LISTENING' | 'SYN_SENT' | 'BLOCKED';
  risk: 'normal' | 'suspicious' | 'malicious';
  country: string;
}

export interface PersistenceItem {
  id: string;
  type: 'Registry Run' | 'Scheduled Task' | 'Service' | 'Startup Folder';
  name: string;
  target: string;
  risk: 'normal' | 'suspicious' | 'malicious';
  detectedAt: string;
}

export interface Endpoint {
  id: string;
  hostname: string;
  ipAddress: string;
  os: string;
  osFamily: 'Windows' | 'Linux' | 'macOS';
  department: string;
  agentVersion: string;
  status: 'online' | 'offline' | 'isolated';
  riskScore: number;
  riskLevel: 'low' | 'medium' | 'high' | 'critical';
  cpuPercent: number;
  memoryPercent: number;
  lastSeen: string;
  policyGroup: string;
  processes: EndpointProcess[];
  connections: EndpointConnection[];
  persistence: PersistenceItem[];
}

export type IncidentSeverity = 'critical' | 'high' | 'medium' | 'low';
export type IncidentStatus = 'open' | 'investigating' | 'contained' | 'resolved';

export interface IncidentTimelineEvent {
  id: string;
  timestamp: string;
  source: 'Firewall' | 'EDR' | 'Threat Intel' | 'SOC Analyst' | 'AI Assistant';
  summary: string;
}

export interface SecurityIncident {
  id: string;
  title: string;
  category:
    | 'Brute Force'
    | 'Command & Control'
    | 'Suspicious PowerShell'
    | 'Lateral Movement'
    | 'Malware Indicator'
    | 'Port Scan';
  severity: IncidentSeverity;
  status: IncidentStatus;
  sourceIp: string;
  targetHostname: string;
  targetEndpointId: string;
  mitreTechnique: string;
  detectedAt: string;
  updatedAt: string;
  summary: string;
  rawEvidence: string;
  recommendedAction: string;
  timeline: IncidentTimelineEvent[];
}

export interface TrafficTimeBucket {
  label: string;
  allowed: number;
  blocked: number;
  suspicious: number;
}

export type AuditCategory = 'Firewall' | 'EDR' | 'Incident' | 'AI' | 'Auth' | 'Security';

export interface AuditAction {
  id: string;
  seq?: number;
  timestamp: string;
  recordedAt?: string;
  actor: string;
  actorId?: string;
  actorRole?: UserRole | 'system';
  ipAddress?: string;
  result?: 'success' | 'denied' | 'error';
  mode?: 'simulation' | 'console' | 'ai' | 'security';
  action: string;
  target: string;
  details?: string;
  category: AuditCategory;
  prevHash?: string;
  hash?: string;
}

export interface AuditCheckpoint {
  seq: number;
  lastId: string;
  lastHash: string;
  updatedAt: string;
  externalAnchorConfigured: boolean;
}

export interface AuditVerificationResponse {
  entries: AuditAction[];
  chainValid: boolean;
  verifiedCount: number;
  totalEntries: number;
  checkpointMatched: boolean;
  checkpoint: AuditCheckpoint | null;
  brokenAtId: string | null;
}

export interface SecurityState {
  firewallRules: FirewallRule[];
  trafficLogs: TrafficLogEntry[];
  trafficSeries: TrafficTimeBucket[];
  endpoints: Endpoint[];
  incidents: SecurityIncident[];
  auditLog: AuditAction[];
  platformMode?: {
    release: string;
    firewallEnforcement: 'simulation';
    edrResponse: 'simulation';
    persistence: 'json-file';
    auditStorage?: 'append-only-ndjson';
    auth: 'session-rbac';
    aiSafety: 'prompt-injection-guarded';
  };
}

export interface TrafficSimulationInput {
  direction: FirewallDirection;
  sourceIp: string;
  destinationIp: string;
  port: number;
  protocol: Exclude<FirewallProtocol, 'ANY'>;
}

export interface TrafficSimulationResult {
  action: FirewallAction;
  matchedRule: FirewallRule | null;
  reason: string;
  evaluatedCount: number;
}

export interface AiTriageResponse {
  riskLevel: IncidentSeverity;
  confidence: 'high' | 'medium' | 'low';
  threatCategory: string;
  executiveSummary: string;
  rootCauseAnalysis: string;
  remediationSteps: string[];
  suggestedFirewallRule: {
    name: string;
    action: FirewallAction;
    direction: FirewallDirection;
    sourceIp: string;
    destinationIp: string;
    port: string;
    protocol: FirewallProtocol;
    reason: string;
  } | null;
  securityWarnings?: string[];
  requiresHumanApproval?: boolean;
}

export interface AiChatMessage {
  id: string;
  role: 'user' | 'assistant';
  content: string;
  timestamp: string;
}

export type PlatformScope = 'unified' | 'firewall' | 'edr';
export type OsSupport = 'windows' | 'cross-platform' | 'windows-linux-network';
export type DeploymentModel = 'hybrid' | 'on-premise' | 'cloud';
export type ProductTier = 'enterprise' | 'advanced' | 'mvp';

export interface ArchitectureSelection {
  scope: PlatformScope;
  osSupport: OsSupport;
  deployment: DeploymentModel;
  tier: ProductTier;
}
