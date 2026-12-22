import { useEffect, useState } from 'react';
import { AlertCircle, Bot, Loader2, Plus, Send } from 'lucide-react';
import type {
  AiChatMessage,
  AiTriageResponse,
  SecurityState,
} from '../types/security';
import { authFetch } from '../utils/apiClient';

interface AiAssistantViewProps {
  state: SecurityState;
  initialIncidentId?: string | null;
  onClearInitialIncident?: () => void;
  canAnalyze?: boolean;
  onStateChange: (nextState: SecurityState) => void;
  onNotify: (message: string, tone?: 'info' | 'error') => void;
}

const SAMPLE_PROMPTS = [
  'สรุปภัยคุกคามที่รุนแรงที่สุดตอนนี้ และลำดับการแก้ไขสำหรับ SOC',
  'วิเคราะห์ความเชื่อมโยงระหว่าง INC-2026-084 กับเครื่อง WKS-FIN-04',
  'ควรเพิ่ม Firewall Policy อะไรเพื่อป้องกัน Lateral Movement?',
];

export function AiAssistantView({
  state,
  initialIncidentId,
  onClearInitialIncident,
  canAnalyze = true,
  onStateChange,
  onNotify,
}: AiAssistantViewProps) {
  const [selectedIncidentId, setSelectedIncidentId] = useState<string>(
    initialIncidentId ?? state.incidents[0]?.id ?? '',
  );
  const [rawLogInput, setRawLogInput] = useState('');
  const [triageResult, setTriageResult] = useState<AiTriageResponse | null>(null);
  const [triageError, setTriageError] = useState<string | null>(null);
  const [triageBusy, setTriageBusy] = useState(false);
  const [applyingRule, setApplyingRule] = useState(false);

  const [messages, setMessages] = useState<AiChatMessage[]>([
    {
      id: 'welcome',
      role: 'assistant',
      content:
        'สวัสดีครับ ผมคือผู้ช่วยวิเคราะห์ความปลอดภัยของ SentinelX AI สามารถช่วยสรุป Incident, วิเคราะห์พฤติกรรม Process/Network ที่ผิดปกติ และแนะนำการตั้งค่า Firewall Policy จากข้อมูลจริงในระบบตอนนี้ได้ครับ',
      timestamp: 'พร้อมใช้งาน',
    },
  ]);
  const [chatInput, setChatInput] = useState('');
  const [chatBusy, setChatBusy] = useState(false);
  const [chatError, setChatError] = useState<string | null>(null);

  useEffect(() => {
    if (initialIncidentId) {
      setSelectedIncidentId(initialIncidentId);
      onClearInitialIncident?.();
      void runTriage(initialIncidentId, '');
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [initialIncidentId]);

  const runTriage = async (incidentId: string, rawLog: string) => {
    setTriageBusy(true);
    setTriageError(null);
    setTriageResult(null);
    try {
      const res = await authFetch('/api/ai/triage', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          incidentId: incidentId || undefined,
          rawLog: rawLog.trim() || undefined,
        }),
      });
      const data = await res.json();
      if (!res.ok) {
        setTriageError(data.error || 'ไม่สามารถวิเคราะห์เหตุการณ์ด้วย Gemini AI ได้');
        return;
      }
      setTriageResult(data.result as AiTriageResponse);
      if (data.state) onStateChange(data.state);
    } catch {
      setTriageError('ไม่สามารถเชื่อมต่อกับเซิร์ฟเวอร์ AI ได้ กรุณาลองใหม่อีกครั้ง');
    } finally {
      setTriageBusy(false);
    }
  };

  const handleApplySuggestedRule = async () => {
    if (!triageResult?.suggestedFirewallRule) return;
    const rule = triageResult.suggestedFirewallRule;
    setApplyingRule(true);
    try {
      const res = await authFetch('/api/firewall/rules', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          name: rule.name,
          action: rule.action,
          direction: rule.direction,
          sourceIp: rule.sourceIp,
          destinationIp: rule.destinationIp,
          port: rule.port,
          protocol: rule.protocol,
          policyGroup: 'Threat Intel Blocklist',
          description: rule.reason,
          topPriority: true,
        }),
      });
      const data = await res.json();
      if (!res.ok) {
        onNotify(data.error || 'ไม่สามารถเพิ่มกฎ Firewall ที่แนะนำได้', 'error');
        return;
      }
      onStateChange(data.state);
      onNotify(`เพิ่มกฎ Firewall "${rule.name}" จากคำแนะนำ AI เรียบร้อยแล้ว`);
    } catch {
      onNotify('เกิดข้อผิดพลาดระหว่างเพิ่มกฎ Firewall', 'error');
    } finally {
      setApplyingRule(false);
    }
  };

  const handleSendChat = async (textOverride?: string) => {
    const message = (textOverride ?? chatInput).trim();
    if (!message || chatBusy) return;

    const now = new Date();
    const ts = `${String(now.getHours()).padStart(2, '0')}:${String(now.getMinutes()).padStart(2, '0')}`;
    const userMsg: AiChatMessage = {
      id: `u-${Date.now()}`,
      role: 'user',
      content: message,
      timestamp: ts,
    };

    setMessages((prev) => [...prev, userMsg]);
    if (!textOverride) setChatInput('');
    setChatBusy(true);
    setChatError(null);

    try {
      const res = await authFetch('/api/ai/chat', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          message,
          history: messages.filter((m) => m.id !== 'welcome'),
        }),
      });
      const data = await res.json();
      if (!res.ok) {
        setChatError(data.error || 'ไม่สามารถรับคำตอบจาก AI Security Assistant ได้');
        return;
      }
      setMessages((prev) => [
        ...prev,
        {
          id: `a-${Date.now()}`,
          role: 'assistant',
          content: data.reply,
          timestamp: ts,
        },
      ]);
    } catch {
      setChatError('เกิดข้อผิดพลาดในการเชื่อมต่อเซิร์ฟเวอร์ AI');
    } finally {
      setChatBusy(false);
    }
  };

  return (
    <div className="grid grid-cols-1 gap-5 xl:grid-cols-12 items-start">
      <section className="xl:col-span-6 rounded-xl border border-[#1E2636] bg-[#121722] overflow-hidden">
        <div className="border-b border-[#1E2636] px-6 py-4">
          <h2 className="text-sm font-semibold text-white">
            วิเคราะห์เหตุการณ์อัตโนมัติ (AI Triage)
          </h2>
          <p className="mt-0.5 text-xs text-slate-400">
            เลือก Incident จากระบบ หรือวาง Security Log เพื่อประเมินความเสี่ยงและรับคำแนะนำ Firewall Rule
          </p>
        </div>

        <div className="p-6 space-y-4">
          <div>
            <label htmlFor="ai-incident" className="block text-xs font-medium text-slate-300">
              เลือก Incident ในระบบ (Optional)
            </label>
            <select
              id="ai-incident"
              value={selectedIncidentId}
              onChange={(e) => setSelectedIncidentId(e.target.value)}
              className="mt-1 w-full rounded-md border border-[#232B3A] bg-[#0B0E14] px-3 py-2 text-sm text-slate-100 focus:border-indigo-500 focus:outline-none"
            >
              <option value="">-- วิเคราะห์เฉพาะ Log ที่วางด้านล่าง --</option>
              {(state.incidents ?? []).map((inc) => (
                <option key={inc.id} value={inc.id}>
                  {inc.id} · [{inc.severity.toUpperCase()}] {inc.title}
                </option>
              ))}
            </select>
          </div>

          {selectedIncidentId && (() => {
            const inc = state.incidents.find((i) => i.id === selectedIncidentId);
            if (!inc) return null;
            return (
              <div className="rounded-lg border border-indigo-500/25 bg-[#151A2C] p-3.5 text-xs space-y-1.5">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <span className="font-mono font-semibold text-cyan-300">
                    {inc.id} · {inc.targetHostname}
                  </span>
                  <span className="font-mono text-indigo-300">{inc.mitreTechnique}</span>
                </div>
                <p className="text-slate-300 leading-relaxed">{inc.summary}</p>
                <p className="font-mono text-[11px] text-slate-400">
                  Source IP: {inc.sourceIp} · Category: {inc.category}
                </p>
              </div>
            );
          })()}

          <div>
            <label htmlFor="ai-rawlog" className="block text-xs font-medium text-slate-300">
              Security Event / Log เพิ่มเติม (Optional)
            </label>
            <textarea
              id="ai-rawlog"
              rows={4}
              value={rawLogInput}
              onChange={(e) => setRawLogInput(e.target.value)}
              placeholder="วาง Windows Event 4688, Firewall log หรือ Syslog ที่ต้องการวิเคราะห์..."
              className="mt-1 w-full rounded-md border border-[#232B3A] bg-[#0B0E14] px-3 py-2 font-mono text-xs text-slate-100 placeholder:text-slate-500 focus:border-indigo-500 focus:outline-none"
            />
          </div>

          <button
            type="button"
            disabled={!canAnalyze || triageBusy || (!selectedIncidentId && !rawLogInput.trim())}
            onClick={() => runTriage(selectedIncidentId, rawLogInput)}
            className="inline-flex w-full items-center justify-center gap-2 rounded-md bg-gradient-to-r from-[#5B4BDB] to-[#7C3AED] px-4 py-2.5 text-sm font-semibold text-white transition-opacity hover:opacity-95 disabled:opacity-50"
          >
            {triageBusy ? (
              <>
                <Loader2 className="h-4 w-4 animate-spin" />
                กำลังวิเคราะห์ด้วย AI...
              </>
            ) : (
              <>
                <Bot className="h-4 w-4" />
                วิเคราะห์เหตุการณ์และประเมินความเสี่ยง
              </>
            )}
          </button>

          {triageError && (
            <div className="flex items-start gap-2.5 rounded-md border border-rose-500/35 bg-rose-500/10 p-4 text-sm text-rose-200">
              <AlertCircle className="h-4 w-4 mt-0.5 shrink-0 text-rose-400" />
              <p>{triageError}</p>
            </div>
          )}

          {triageResult && (
            <div className="mt-4 space-y-4 border-t border-[#1E2636] pt-5">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <span className="text-sm font-semibold text-white">
                  {triageResult.threatCategory}
                </span>
                <span
                  className={`font-mono text-xs font-semibold uppercase ${
                    triageResult.riskLevel === 'critical'
                      ? 'text-rose-400'
                      : triageResult.riskLevel === 'high'
                        ? 'text-orange-400'
                        : triageResult.riskLevel === 'medium'
                          ? 'text-amber-400'
                          : 'text-emerald-400'
                  }`}
                >
                  Risk: {triageResult.riskLevel} · Confidence: {triageResult.confidence}
                </span>
              </div>

              <div>
                <h3 className="text-xs font-semibold text-slate-400">สรุปเหตุการณ์</h3>
                <p className="mt-1 text-sm text-slate-200 leading-relaxed">
                  {triageResult.executiveSummary}
                </p>
              </div>

              <div>
                <h3 className="text-xs font-semibold text-slate-400">การวิเคราะห์สาเหตุ (Root Cause)</h3>
                <p className="mt-1 text-sm text-slate-300 leading-relaxed">
                  {triageResult.rootCauseAnalysis}
                </p>
              </div>

              <div>
                <h3 className="text-xs font-semibold text-slate-400">ขั้นตอนแก้ไขที่แนะนำ</h3>
                <ol className="mt-1.5 list-decimal space-y-1.5 pl-5 text-sm text-slate-300">
                  {(triageResult?.remediationSteps ?? []).map((step, i) => (
                    <li key={i}>{step}</li>
                  ))}
                </ol>
              </div>

              {triageResult.securityWarnings && triageResult.securityWarnings.length > 0 && (
                <div className="space-y-1.5 rounded-lg border border-amber-500/35 bg-amber-500/10 p-3.5 text-xs text-amber-200">
                  <p className="font-semibold text-amber-300">คำเตือนความปลอดภัย (Prompt Guard):</p>
                  {(triageResult?.securityWarnings ?? []).map((w, i) => (
                    <p key={i}>{w}</p>
                  ))}
                </div>
              )}

              {triageResult.suggestedFirewallRule && (
                <div className="rounded-lg border border-indigo-500/30 bg-[#151A2C] p-4 space-y-3">
                  <div>
                    <p className="text-xs font-semibold text-white">
                      กฎ Firewall ที่แนะนำ (Human Approval Required): {triageResult.suggestedFirewallRule.name}
                    </p>
                    <p className="mt-1 font-mono text-xs text-cyan-300">
                      {triageResult.suggestedFirewallRule.action.toUpperCase()} ·{' '}
                      {triageResult.suggestedFirewallRule.direction} ·{' '}
                      {triageResult.suggestedFirewallRule.sourceIp} →{' '}
                      {triageResult.suggestedFirewallRule.destinationIp}:
                      {triageResult.suggestedFirewallRule.port}/
                      {triageResult.suggestedFirewallRule.protocol}
                    </p>
                    <p className="mt-1 text-xs text-slate-400">
                      {triageResult.suggestedFirewallRule.reason}
                    </p>
                  </div>
                  <button
                    type="button"
                    disabled={!canAnalyze || applyingRule}
                    onClick={handleApplySuggestedRule}
                    className="inline-flex items-center gap-1.5 rounded-md bg-blue-600 px-3 py-1.5 text-xs font-semibold text-white hover:bg-blue-500 disabled:opacity-60"
                  >
                    <Plus className="h-3.5 w-3.5" />
                    {applyingRule ? 'กำลังเพิ่มกฎ...' : 'อนุมัติและเพิ่มกฎลง Policy (Sim)'}
                  </button>
                </div>
              )}
            </div>
          )}
        </div>
      </section>

      <section className="xl:col-span-6 flex flex-col rounded-xl border border-[#1E2636] bg-[#121722] overflow-hidden h-[660px]">
        <div className="border-b border-[#1E2636] px-6 py-4">
          <h2 className="text-sm font-semibold text-white">SOC Analyst AI Chat</h2>
          <p className="mt-0.5 text-xs text-slate-400">
            สนทนาวิเคราะห์ภัยคุกคามโดยอ้างอิงสถานะ Firewall, Endpoints และ Incidents ล่าสุดแบบเรียลไทม์
          </p>
        </div>

        <div className="flex-1 overflow-y-auto p-6 space-y-4">
          {(messages ?? []).map((msg) => (
            <div
              key={msg.id}
              className={`flex flex-col ${msg.role === 'user' ? 'items-end' : 'items-start'}`}
            >
              <div
                className={`max-w-[88%] rounded-lg px-4 py-3 text-sm leading-relaxed whitespace-pre-wrap ${
                  msg.role === 'user'
                    ? 'bg-blue-600 text-white'
                    : 'border border-[#263042] bg-[#171D2B] text-slate-200'
                }`}
              >
                {msg.content}
              </div>
              <span className="mt-1 font-mono text-[11px] text-slate-500">{msg.timestamp}</span>
            </div>
          ))}

          {chatBusy && (
            <div className="flex items-center gap-2 text-xs text-slate-400">
              <Loader2 className="h-3.5 w-3.5 animate-spin text-indigo-400" />
              กำลังประมวลผลข้อมูล SOC...
            </div>
          )}

          {chatError && (
            <div className="flex items-start gap-2 rounded-md border border-rose-500/35 bg-rose-500/10 p-3 text-xs text-rose-200">
              <AlertCircle className="h-4 w-4 shrink-0 mt-0.5 text-rose-400" />
              <p>{chatError}</p>
            </div>
          )}
        </div>

        <div className="border-t border-[#1E2636] p-4 space-y-3 bg-[#0E131D]">
          <div className="flex flex-wrap gap-1.5">
            {SAMPLE_PROMPTS.map((sample) => (
              <button
                key={sample}
                type="button"
                onClick={() => void handleSendChat(sample)}
                disabled={chatBusy}
                className="rounded-md border border-[#252E40] bg-[#141A26] px-2.5 py-1 text-[11px] text-slate-300 transition-colors hover:border-indigo-500/50 hover:text-indigo-200 text-left"
              >
                {sample}
              </button>
            ))}
          </div>

          <form
            onSubmit={(e) => {
              e.preventDefault();
              void handleSendChat();
            }}
            className="flex gap-2"
          >
            <input
              type="text"
              disabled={!canAnalyze}
              value={chatInput}
              onChange={(e) => setChatInput(e.target.value)}
              placeholder={canAnalyze ? 'สอบถามเกี่ยวกับ Incident, Endpoint หรือการป้องกัน...' : 'บัญชี viewer ไม่สามารถเรียกใช้ AI Chat ได้'}
              aria-label="พิมพ์คำถามถึง AI Security Assistant"
              className="flex-1 rounded-md border border-[#232B3A] bg-[#0B0E14] px-3 py-2 text-sm text-slate-100 placeholder:text-slate-500 focus:border-blue-500 focus:outline-none disabled:opacity-45"
            />
            <button
              type="submit"
              disabled={!canAnalyze || chatBusy || !chatInput.trim()}
              aria-label="ส่งข้อความ"
              className="inline-flex items-center gap-1.5 rounded-md bg-blue-600 px-4 py-2 text-sm font-semibold text-white hover:bg-blue-500 disabled:opacity-50 whitespace-nowrap"
            >
              <Send className="h-4 w-4" />
              ส่ง
            </button>
          </form>
        </div>
      </section>
    </div>
  );
}
