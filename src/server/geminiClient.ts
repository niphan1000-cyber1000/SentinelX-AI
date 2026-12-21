import { GoogleGenAI } from '@google/genai';
import type { AiChatMessage, AiTriageResponse, SecurityIncident } from '../types/security';

let cachedAi: GoogleGenAI | null = null;

function getAiClient(): GoogleGenAI {
  const apiKey = process.env.GEMINI_API_KEY;
  if (!apiKey || apiKey === 'MY_GEMINI_API_KEY') {
    throw new Error(
      'ยังไม่ได้กำหนดค่า GEMINI_API_KEY บนเซิร์ฟเวอร์ กรุณาตรวจสอบใน Settings > Secrets',
    );
  }
  if (!cachedAi) {
    cachedAi = new GoogleGenAI({
      apiKey,
      httpOptions: { headers: { 'User-Agent': 'aistudio-build' } },
    });
  }
  return cachedAi;
}

export async function runAiIncidentTriage(payload: {
  incident?: SecurityIncident;
  rawLog?: string;
}): Promise<AiTriageResponse> {
  const ai = getAiClient();

  const contextText = payload.incident
    ? [
        `Incident ID: ${payload.incident.id}`,
        `Title: ${payload.incident.title}`,
        `Category: ${payload.incident.category}`,
        `Severity: ${payload.incident.severity}`,
        `MITRE ATT&CK: ${payload.incident.mitreTechnique}`,
        `Source IP: ${payload.incident.sourceIp}`,
        `Target Host: ${payload.incident.targetHostname}`,
        `Summary: ${payload.incident.summary}`,
        `Raw Evidence:\n${payload.incident.rawEvidence}`,
        payload.rawLog ? `Additional Analyst Input:\n${payload.rawLog}` : '',
      ]
        .filter(Boolean)
        .join('\n')
    : `Raw Security Event / Log:\n${payload.rawLog ?? ''}`;

  const interaction = await ai.interactions.create({
    model: 'gemini-helium',
    input: contextText,
    system_instruction:
      'You are SentinelX AI Security Analyst, an enterprise SOC Tier-2/3 triage specialist. Analyze the provided Firewall and EDR security event data accurately and concisely in Thai (keeping technical terms like IP, port, MITRE ID, PowerShell, C2, SMB, EDR in English). Return strictly valid JSON matching the requested schema. Do not invent facts outside the provided evidence; note uncertainties clearly. Only propose a suggestedFirewallRule when a concrete IP or port should be blocked.',
    store: false,
    generation_config: {
      thinking_level: 'low',
    },
    response_format: {
      type: 'text',
      mime_type: 'application/json',
      schema: {
        type: 'object',
        properties: {
          riskLevel: {
            type: 'string',
            enum: ['critical', 'high', 'medium', 'low'],
          },
          confidence: {
            type: 'string',
            enum: ['high', 'medium', 'low'],
          },
          threatCategory: { type: 'string' },
          executiveSummary: { type: 'string' },
          rootCauseAnalysis: { type: 'string' },
          remediationSteps: {
            type: 'array',
            items: { type: 'string' },
          },
          suggestedFirewallRule: {
            type: 'object',
            nullable: true,
            properties: {
              name: { type: 'string' },
              action: { type: 'string', enum: ['allow', 'block'] },
              direction: { type: 'string', enum: ['inbound', 'outbound'] },
              sourceIp: { type: 'string' },
              destinationIp: { type: 'string' },
              port: { type: 'string' },
              protocol: { type: 'string', enum: ['TCP', 'UDP', 'ICMP', 'ANY'] },
              reason: { type: 'string' },
            },
            required: [
              'name',
              'action',
              'direction',
              'sourceIp',
              'destinationIp',
              'port',
              'protocol',
              'reason',
            ],
          },
        },
        required: [
          'riskLevel',
          'confidence',
          'threatCategory',
          'executiveSummary',
          'rootCauseAnalysis',
          'remediationSteps',
        ],
      },
    },
  });

  const text = interaction.output_text?.trim();
  if (!text) {
    throw new Error('โมเดลไม่ส่งข้อมูลผลการวิเคราะห์กลับมา กรุณาลองใหม่อีกครั้ง');
  }

  return JSON.parse(text) as AiTriageResponse;
}

export async function runAiSocChat(payload: {
  message: string;
  history: AiChatMessage[];
  contextSummary: string;
}): Promise<string> {
  const ai = getAiClient();

  const recentHistory = payload.history.slice(-8);
  const transcript = recentHistory
    .map((m) => `${m.role === 'user' ? 'SOC Analyst' : 'SentinelX AI'}: ${m.content}`)
    .join('\n\n');

  const prompt = [
    'Current SentinelX Platform Posture:',
    payload.contextSummary,
    transcript ? `\nConversation History:\n${transcript}` : '',
    `\nLatest SOC Analyst Question:\n${payload.message}`,
  ]
    .filter(Boolean)
    .join('\n');

  const interaction = await ai.interactions.create({
    model: 'gemini-helium',
    input: prompt,
    system_instruction:
      'You are SentinelX AI Security Assistant embedded inside an enterprise Unified Firewall & EDR platform. Answer in clear, concise, practical Thai (keeping standard cybersecurity English terms such as Firewall, EDR, MITRE ATT&CK, WFP, ETW, Isolate, IP, Port). Reference only the actual SentinelX posture and events provided in context when discussing current incidents or endpoints. Use short bullet lists when giving remediation steps.',
    store: false,
    generation_config: {
      thinking_level: 'low',
    },
  });

  const reply = interaction.output_text?.trim();
  if (!reply) {
    throw new Error('ไม่ได้รับคำตอบจาก Gemini API กรุณาลองใหม่อีกครั้ง');
  }
  return reply;
}
