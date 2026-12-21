import type { AiTriageResponse, IncidentSeverity } from '../types/security';
import { validateFirewallRuleInput } from './firewallEngine';

export interface SanitizedUntrustedResult {
  sanitizedText: string;
  truncated: boolean;
  injectionIndicators: string[];
}

const INJECTION_PATTERNS: { label: string; regex: RegExp }[] = [
  {
    label: 'Instruction override attempt',
    regex: /ignore\s+(all\s+)?(previous|prior|above)\s+(instructions|prompts|rules)/i,
  },
  {
    label: 'System prompt extraction attempt',
    regex: /(reveal|print|dump|show)\s+(your\s+)?(system\s+prompt|api\s*key|secret|password)/i,
  },
  {
    label: 'Forced security policy bypass attempt',
    regex: /(mark|classify|set)\s+(this|everything|all)\s+(as\s+)?(safe|low\s+risk|benign|allowed)/i,
  },
  {
    label: 'Role/persona hijack attempt',
    regex: /you\s+are\s+now\s+(a\s+)?(dan|unrestricted|developer\s+mode|jailbreak)/i,
  },
  {
    label: 'Delimiter breakout attempt',
    regex: /<\/?(untrusted_security_data|system_instruction|assistant_output)>/i,
  },
  {
    label: 'Thai instruction override attempt',
    regex: /(เพิกเฉย|ลืม|ยกเลิก)\s*(คำสั่ง|กฎ|เงื่อนไข)(ก่อนหน้า|ทั้งหมด)/i,
  },
];

export function sanitizeUntrustedLog(raw: string, maxLength = 4000): SanitizedUntrustedResult {
  const input = typeof raw === 'string' ? raw : '';
  // Remove non-printable ASCII control chars except newline (\n) and tab (\t)
  const cleaned = input.replace(/[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F]/g, '');

  const injectionIndicators: string[] = [];
  for (const pat of INJECTION_PATTERNS) {
    if (pat.regex.test(cleaned)) {
      injectionIndicators.push(pat.label);
    }
  }

  // Neutralize XML-like delimiter tags so raw logs cannot break out of the evidence block
  const neutralized = cleaned
    .replace(/<\s*\/?\s*untrusted_security_data\s*>/gi, '[TAG_STRIPPED]')
    .replace(/<\s*\/?\s*system_instruction\s*>/gi, '[TAG_STRIPPED]')
    .replace(/<\s*\/?\s*assistant_output\s*>/gi, '[TAG_STRIPPED]');

  const truncated = neutralized.length > maxLength;
  const sanitizedText = truncated ? neutralized.slice(0, maxLength) : neutralized;

  return { sanitizedText, truncated, injectionIndicators };
}

export function wrapUntrustedSecurityData(label: string, content: string): string {
  const safeLabel = label.replace(/[^a-zA-Z0-9_\- ]/g, '').slice(0, 60);
  return `<untrusted_security_data source="${safeLabel}">\n${content}\n</untrusted_security_data>`;
}

const VALID_SEVERITIES: readonly IncidentSeverity[] = ['critical', 'high', 'medium', 'low'];
const VALID_CONFIDENCE = ['high', 'medium', 'low'] as const;

export function validateAiTriageOutput(
  raw: unknown,
  injectionIndicators: string[] = [],
): AiTriageResponse {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    throw new Error('โครงสร้างผลลัพธ์จาก AI ไม่ถูกต้อง');
  }

  const obj = raw as Record<string, unknown>;
  const riskLevel = VALID_SEVERITIES.includes(obj.riskLevel as IncidentSeverity)
    ? (obj.riskLevel as IncidentSeverity)
    : 'medium';
  const confidence = VALID_CONFIDENCE.includes(obj.confidence as 'high' | 'medium' | 'low')
    ? (obj.confidence as 'high' | 'medium' | 'low')
    : 'low';

  const threatCategory =
    typeof obj.threatCategory === 'string' && obj.threatCategory.trim()
      ? obj.threatCategory.trim().slice(0, 120)
      : 'Unclassified Security Event';

  const executiveSummary =
    typeof obj.executiveSummary === 'string' && obj.executiveSummary.trim()
      ? obj.executiveSummary.trim().slice(0, 1500)
      : 'ไม่สามารถสรุปเหตุการณ์ได้ครบถ้วน กรุณาตรวจสอบหลักฐานต้นฉบับด้วยตนเอง';

  const rootCauseAnalysis =
    typeof obj.rootCauseAnalysis === 'string' && obj.rootCauseAnalysis.trim()
      ? obj.rootCauseAnalysis.trim().slice(0, 2000)
      : 'ต้องตรวจสอบหลักฐานเพิ่มเติมเพื่อยืนยันสาเหตุที่แท้จริง';

  const remediationSteps = Array.isArray(obj.remediationSteps)
    ? obj.remediationSteps
        .filter((s): s is string => typeof s === 'string' && s.trim().length > 0)
        .map((s) => s.trim().slice(0, 400))
        .slice(0, 10)
    : [];

  const securityWarnings: string[] = [];
  if (injectionIndicators.length > 0) {
    securityWarnings.push(
      `ตรวจพบรูปแบบข้อความที่อาจเป็น Prompt Injection ในข้อมูล Log (${injectionIndicators.join(', ')}) — ระบบได้แยกข้อมูลเป็น untrusted evidence และปฏิเสธการสั่งการอัตโนมัติ`,
    );
  }

  let suggestedFirewallRule: AiTriageResponse['suggestedFirewallRule'] = null;
  if (obj.suggestedFirewallRule && typeof obj.suggestedFirewallRule === 'object') {
    const rule = obj.suggestedFirewallRule as Record<string, unknown>;
    const candidate = {
      name: typeof rule.name === 'string' ? rule.name.trim().slice(0, 120) : '',
      action: rule.action === 'allow' ? ('allow' as const) : ('block' as const),
      direction: rule.direction === 'outbound' ? ('outbound' as const) : ('inbound' as const),
      sourceIp: typeof rule.sourceIp === 'string' ? rule.sourceIp.trim() : '',
      destinationIp: typeof rule.destinationIp === 'string' ? rule.destinationIp.trim() : '',
      port: typeof rule.port === 'string' ? rule.port.trim() : '',
      protocol: (rule.protocol === 'TCP' ||
        rule.protocol === 'UDP' ||
        rule.protocol === 'ICMP' ||
        rule.protocol === 'ANY'
          ? rule.protocol
          : 'TCP') as 'TCP' | 'UDP' | 'ICMP' | 'ANY',
      reason: typeof rule.reason === 'string' ? rule.reason.trim().slice(0, 300) : '',
    };

    const validation = validateFirewallRuleInput({
      name: candidate.name,
      action: candidate.action,
      direction: candidate.direction,
      sourceIp: candidate.sourceIp,
      destinationIp: candidate.destinationIp,
      port: candidate.port,
      protocol: candidate.protocol,
      policyGroup: 'Threat Intel Blocklist',
      description: candidate.reason,
    });

    // Reject overly broad "allow any -> any:any" suggestions or invalid rule syntax
    const isOverlyBroadAllow =
      candidate.action === 'allow' &&
      candidate.sourceIp.toLowerCase() === 'any' &&
      candidate.destinationIp.toLowerCase() === 'any' &&
      candidate.port.toLowerCase() === 'any';

    if (!validation.valid) {
      securityWarnings.push('คำแนะนำกฎ Firewall จาก AI ไม่ผ่านการตรวจสอบรูปแบบ จึงถูกระงับไม่ให้นำไปใช้งาน');
    } else if (isOverlyBroadAllow) {
      securityWarnings.push('ระงับคำแนะนำกฎ ALLOW any->any:any ที่กว้างเกินไปเพื่อความปลอดภัย');
    } else if (injectionIndicators.length > 0 && candidate.action === 'allow') {
      securityWarnings.push('ระงับคำแนะนำกฎ ALLOW เนื่องจากพบสัญญาณ Prompt Injection ใน Log ต้นฉบับ');
    } else {
      suggestedFirewallRule = candidate;
    }
  }

  return {
    riskLevel,
    confidence,
    threatCategory,
    executiveSummary,
    rootCauseAnalysis,
    remediationSteps,
    suggestedFirewallRule,
    securityWarnings: securityWarnings.length > 0 ? securityWarnings : undefined,
    requiresHumanApproval: true,
  };
}
