import type {
  FirewallAction,
  FirewallDirection,
  FirewallProtocol,
  FirewallRule,
  TrafficSimulationInput,
  TrafficSimulationResult,
} from '../types/security';

export interface FirewallRuleInput {
  name: string;
  action: FirewallAction;
  direction: FirewallDirection;
  sourceIp: string;
  destinationIp: string;
  port: string;
  protocol: FirewallProtocol;
  policyGroup: string;
  description?: string;
}

export interface FirewallValidationResult {
  valid: boolean;
  errors: Record<string, string>;
}

const IPV4_REGEX =
  /^(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(\.(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}$/;

export function isValidIpv4(ip: string): boolean {
  return IPV4_REGEX.test(ip.trim());
}

export function isValidIpOrCidr(value: string): boolean {
  const trimmed = value.trim().toLowerCase();
  if (!trimmed) return false;
  if (trimmed === '*' || trimmed === 'any' || trimmed === '0.0.0.0/0') {
    return true;
  }
  const parts = trimmed.split('/');
  if (parts.length === 1) {
    return isValidIpv4(parts[0]);
  }
  if (parts.length === 2) {
    const prefix = Number(parts[1]);
    return (
      isValidIpv4(parts[0]) &&
      /^\d+$/.test(parts[1]) &&
      Number.isInteger(prefix) &&
      prefix >= 0 &&
      prefix <= 32
    );
  }
  return false;
}

export function isValidPortSpec(spec: string): boolean {
  const trimmed = spec.trim().toLowerCase();
  if (!trimmed) return false;
  if (trimmed === '*' || trimmed === 'any') return true;
  const rangeParts = trimmed.split('-');
  if (rangeParts.length === 1) {
    if (!/^\d+$/.test(trimmed)) return false;
    const port = Number(trimmed);
    return port >= 1 && port <= 65535;
  }
  if (rangeParts.length === 2) {
    if (!/^\d+$/.test(rangeParts[0].trim()) || !/^\d+$/.test(rangeParts[1].trim())) {
      return false;
    }
    const start = Number(rangeParts[0].trim());
    const end = Number(rangeParts[1].trim());
    return start >= 1 && end <= 65535 && start <= end;
  }
  return false;
}

export function ipToUint32(ip: string): number | null {
  if (!isValidIpv4(ip)) return null;
  const octets = ip.trim().split('.').map(Number);
  return (
    (((octets[0] << 24) >>> 0) +
      ((octets[1] << 16) >>> 0) +
      ((octets[2] << 8) >>> 0) +
      (octets[3] >>> 0)) >>>
    0
  );
}

export function matchesIpOrCidr(targetIp: string, rulePattern: string): boolean {
  const pattern = rulePattern.trim().toLowerCase();
  if (pattern === '*' || pattern === 'any' || pattern === '0.0.0.0/0') {
    return true;
  }
  const targetNum = ipToUint32(targetIp);
  if (targetNum === null) return false;

  const parts = pattern.split('/');
  if (parts.length === 1) {
    const ruleNum = ipToUint32(parts[0]);
    return ruleNum !== null && targetNum === ruleNum;
  }
  if (parts.length === 2) {
    const baseNum = ipToUint32(parts[0]);
    const prefix = Number(parts[1]);
    if (baseNum === null || !Number.isInteger(prefix) || prefix < 0 || prefix > 32) {
      return false;
    }
    if (prefix === 0) return true;
    const mask = (0xffffffff << (32 - prefix)) >>> 0;
    return (targetNum & mask) === (baseNum & mask);
  }
  return false;
}

export function matchesPort(targetPort: number, rulePortSpec: string): boolean {
  const spec = rulePortSpec.trim().toLowerCase();
  if (spec === '*' || spec === 'any') return true;
  if (!Number.isInteger(targetPort) || targetPort < 1 || targetPort > 65535) {
    return false;
  }
  const parts = spec.split('-');
  if (parts.length === 1) {
    return Number(parts[0].trim()) === targetPort;
  }
  if (parts.length === 2) {
    const start = Number(parts[0].trim());
    const end = Number(parts[1].trim());
    return targetPort >= start && targetPort <= end;
  }
  return false;
}

export function validateFirewallRuleInput(input: FirewallRuleInput): FirewallValidationResult {
  const errors: Record<string, string> = {};

  if (!input.name.trim()) {
    errors.name = 'กรุณาระบุชื่อกฎ Firewall';
  } else if (input.name.trim().length < 3) {
    errors.name = 'ชื่อกฎต้องมีอย่างน้อย 3 ตัวอักษร';
  }

  if (!isValidIpOrCidr(input.sourceIp)) {
    errors.sourceIp = 'ระบุ IPv4, CIDR (เช่น 10.0.0.0/8) หรือ any';
  }

  if (!isValidIpOrCidr(input.destinationIp)) {
    errors.destinationIp = 'ระบุ IPv4, CIDR (เช่น 192.168.1.0/24) หรือ any';
  }

  if (!isValidPortSpec(input.port)) {
    errors.port = 'ระบุพอร์ต 1-65535, ช่วง (เช่น 8000-8080) หรือ any';
  }

  if (!input.policyGroup.trim()) {
    errors.policyGroup = 'กรุณาเลือกกลุ่มนโยบาย (Policy Group)';
  }

  return {
    valid: Object.keys(errors).length === 0,
    errors,
  };
}

export function evaluateTraffic(
  rules: FirewallRule[],
  input: TrafficSimulationInput,
): TrafficSimulationResult {
  const ordered = [...rules].sort((a, b) => a.priority - b.priority);
  let evaluatedCount = 0;

  for (const rule of ordered) {
    if (!rule.enabled) continue;
    evaluatedCount += 1;

    if (rule.direction !== input.direction) continue;
    if (rule.protocol !== 'ANY' && rule.protocol !== input.protocol) continue;
    if (!matchesIpOrCidr(input.sourceIp, rule.sourceIp)) continue;
    if (!matchesIpOrCidr(input.destinationIp, rule.destinationIp)) continue;
    if (input.protocol !== 'ICMP' && !matchesPort(input.port, rule.port)) continue;

    return {
      action: rule.action,
      matchedRule: rule,
      reason: `ตรงกับกฎ "${rule.name}" (Priority #${rule.priority})`,
      evaluatedCount,
    };
  }

  const defaultAction: FirewallAction = input.direction === 'inbound' ? 'block' : 'allow';
  return {
    action: defaultAction,
    matchedRule: null,
    reason:
      defaultAction === 'block'
        ? 'ไม่ตรงกับกฎที่เปิดใช้งาน — ใช้ค่าเริ่มต้น Zero-Trust (Deny Inbound)'
        : 'ไม่ตรงกับกฎที่เปิดใช้งาน — ใช้ค่าเริ่มต้น (Allow Outbound)',
    evaluatedCount,
  };
}
