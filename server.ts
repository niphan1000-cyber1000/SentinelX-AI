import express from 'express';
import fs from 'fs';
import path from 'path';
import dotenv from 'dotenv';
import { createServer as createViteServer } from 'vite';
import { createInitialSecurityState } from './src/data/seedData.ts';
import { evaluateTraffic, validateFirewallRuleInput } from './src/utils/firewallEngine.ts';
import { recalculateEndpointRisk } from './src/utils/securityMetrics.ts';
import { runAiIncidentTriage, runAiSocChat } from './src/server/geminiClient.ts';
import type {
  AiChatMessage,
  FirewallAction,
  FirewallDirection,
  FirewallProtocol,
  FirewallRule,
  IncidentStatus,
  SecurityState,
  TrafficSimulationInput,
} from './src/types/security.ts';

dotenv.config();

const PORT = Number(process.env.PORT) || 3000;
const DATA_DIR = path.resolve(process.cwd(), 'data');
const STATE_FILE = path.join(DATA_DIR, 'sentinelx-state.json');

function nowTimeStr(): string {
  const d = new Date();
  const hh = String(d.getHours()).padStart(2, '0');
  const mm = String(d.getMinutes()).padStart(2, '0');
  const ss = String(d.getSeconds()).padStart(2, '0');
  return `${hh}:${mm}:${ss}`;
}

function nowDateTimeStr(): string {
  const d = new Date();
  const yyyy = d.getFullYear();
  const mo = String(d.getMonth() + 1).padStart(2, '0');
  const dd = String(d.getDate()).padStart(2, '0');
  const hh = String(d.getHours()).padStart(2, '0');
  const mm = String(d.getMinutes()).padStart(2, '0');
  return `${yyyy}-${mo}-${dd} ${hh}:${mm}`;
}

function loadState(): SecurityState {
  try {
    if (fs.existsSync(STATE_FILE)) {
      const raw = fs.readFileSync(STATE_FILE, 'utf-8');
      const parsed = JSON.parse(raw) as SecurityState;
      if (
        Array.isArray(parsed.firewallRules) &&
        Array.isArray(parsed.endpoints) &&
        Array.isArray(parsed.incidents)
      ) {
        return parsed;
      }
    }
  } catch (err) {
    console.warn('Failed to load persisted state, using seed data:', err);
  }
  return createInitialSecurityState();
}

function saveState(state: SecurityState): void {
  try {
    if (!fs.existsSync(DATA_DIR)) {
      fs.mkdirSync(DATA_DIR, { recursive: true });
    }
    fs.writeFileSync(STATE_FILE, JSON.stringify(state, null, 2), 'utf-8');
  } catch (err) {
    console.warn('Failed to save state file:', err);
  }
}

function appendAudit(
  state: SecurityState,
  category: 'Firewall' | 'EDR' | 'Incident' | 'AI',
  action: string,
  target: string,
): void {
  state.auditLog.unshift({
    id: `aud-${Date.now()}-${Math.floor(Math.random() * 1000)}`,
    timestamp: nowTimeStr(),
    actor: 'SOC Analyst',
    action,
    target,
    category,
  });
  state.auditLog = state.auditLog.slice(0, 40);
}

let state: SecurityState = loadState();
saveState(state);

async function startServer() {
  const app = express();
  app.use(express.json({ limit: '1mb' }));

  // Full state fetch
  app.get('/api/state', (_req, res) => {
    res.json(state);
  });

  // Reset demo state cleanly
  app.post('/api/state/reset', (_req, res) => {
    state = createInitialSecurityState();
    saveState(state);
    res.json(state);
  });

  // Firewall rule create
  app.post('/api/firewall/rules', (req, res) => {
    const body = req.body ?? {};
    const input = {
      name: String(body.name ?? '').trim(),
      action: (body.action === 'allow' ? 'allow' : 'block') as FirewallAction,
      direction: (body.direction === 'outbound' ? 'outbound' : 'inbound') as FirewallDirection,
      sourceIp: String(body.sourceIp ?? '').trim(),
      destinationIp: String(body.destinationIp ?? '').trim(),
      port: String(body.port ?? '').trim(),
      protocol: (['TCP', 'UDP', 'ICMP', 'ANY'].includes(body.protocol)
        ? body.protocol
        : 'TCP') as FirewallProtocol,
      policyGroup: String(body.policyGroup ?? 'Enterprise Default').trim(),
      description: body.description ? String(body.description).trim() : '',
    };

    const validation = validateFirewallRuleInput(input);
    if (!validation.valid) {
      res.status(400).json({ error: 'ข้อมูลกฎ Firewall ไม่ถูกต้อง', errors: validation.errors });
      return;
    }

    const nextPriority =
      body.topPriority === true
        ? 1
        : state.firewallRules.reduce((max, r) => Math.max(max, r.priority), 0) + 1;

    if (body.topPriority === true) {
      state.firewallRules = state.firewallRules.map((r) => ({ ...r, priority: r.priority + 1 }));
    }

    const newRule: FirewallRule = {
      id: `fw-${Date.now().toString().slice(-5)}`,
      ...input,
      priority: nextPriority,
      enabled: body.enabled !== false,
      hitCount: 0,
      updatedAt: nowDateTimeStr(),
    };

    state.firewallRules.push(newRule);
    state.firewallRules.sort((a, b) => a.priority - b.priority);
    appendAudit(
      state,
      'Firewall',
      `สร้างกฎ ${newRule.action.toUpperCase()} (${newRule.direction})`,
      `${newRule.name} (${newRule.sourceIp} -> ${newRule.destinationIp}:${newRule.port})`,
    );
    saveState(state);
    res.status(201).json({ rule: newRule, state });
  });

  // Firewall rule update / toggle
  app.patch('/api/firewall/rules/:id', (req, res) => {
    const idx = state.firewallRules.findIndex((r) => r.id === req.params.id);
    if (idx === -1) {
      res.status(404).json({ error: 'ไม่พบกฎ Firewall ที่ระบุ' });
      return;
    }
    const existing = state.firewallRules[idx];
    const body = req.body ?? {};
    const updatedCandidate = {
      name: body.name !== undefined ? String(body.name).trim() : existing.name,
      action: (body.action === 'allow' || body.action === 'block'
        ? body.action
        : existing.action) as FirewallAction,
      direction: (body.direction === 'inbound' || body.direction === 'outbound'
        ? body.direction
        : existing.direction) as FirewallDirection,
      sourceIp: body.sourceIp !== undefined ? String(body.sourceIp).trim() : existing.sourceIp,
      destinationIp:
        body.destinationIp !== undefined
          ? String(body.destinationIp).trim()
          : existing.destinationIp,
      port: body.port !== undefined ? String(body.port).trim() : existing.port,
      protocol: (['TCP', 'UDP', 'ICMP', 'ANY'].includes(body.protocol)
        ? body.protocol
        : existing.protocol) as FirewallProtocol,
      policyGroup:
        body.policyGroup !== undefined ? String(body.policyGroup).trim() : existing.policyGroup,
      description:
        body.description !== undefined ? String(body.description).trim() : existing.description,
    };

    const validation = validateFirewallRuleInput(updatedCandidate);
    if (!validation.valid) {
      res.status(400).json({ error: 'ข้อมูลกฎ Firewall ไม่ถูกต้อง', errors: validation.errors });
      return;
    }

    const enabled = typeof body.enabled === 'boolean' ? body.enabled : existing.enabled;
    state.firewallRules[idx] = {
      ...existing,
      ...updatedCandidate,
      enabled,
      updatedAt: nowDateTimeStr(),
    };

    appendAudit(
      state,
      'Firewall',
      enabled !== existing.enabled
        ? `${enabled ? 'เปิดใช้งาน' : 'ปิดใช้งาน'}กฎ Firewall`
        : 'แก้ไขกฎ Firewall',
      state.firewallRules[idx].name,
    );
    saveState(state);
    res.json({ rule: state.firewallRules[idx], state });
  });

  // Reorder rule priority up/down
  app.post('/api/firewall/rules/:id/move', (req, res) => {
    const dir = req.body?.direction;
    if (dir !== 'up' && dir !== 'down') {
      res.status(400).json({ error: 'ระบุ direction เป็น up หรือ down' });
      return;
    }
    state.firewallRules.sort((a, b) => a.priority - b.priority);
    const idx = state.firewallRules.findIndex((r) => r.id === req.params.id);
    if (idx === -1) {
      res.status(404).json({ error: 'ไม่พบกฎ Firewall ที่ระบุ' });
      return;
    }
    const swapIdx = dir === 'up' ? idx - 1 : idx + 1;
    if (swapIdx >= 0 && swapIdx < state.firewallRules.length) {
      const temp = state.firewallRules[idx];
      state.firewallRules[idx] = state.firewallRules[swapIdx];
      state.firewallRules[swapIdx] = temp;
      state.firewallRules.forEach((r, i) => {
        r.priority = i + 1;
      });
      saveState(state);
    }
    res.json({ state });
  });

  // Delete rule
  app.delete('/api/firewall/rules/:id', (req, res) => {
    const rule = state.firewallRules.find((r) => r.id === req.params.id);
    if (!rule) {
      res.status(404).json({ error: 'ไม่พบกฎ Firewall ที่ระบุ' });
      return;
    }
    state.firewallRules = state.firewallRules.filter((r) => r.id !== req.params.id);
    state.firewallRules
      .sort((a, b) => a.priority - b.priority)
      .forEach((r, i) => {
        r.priority = i + 1;
      });
    appendAudit(state, 'Firewall', 'ลบกฎ Firewall', rule.name);
    saveState(state);
    res.json({ state });
  });

  // Traffic Simulator evaluation endpoint
  app.post('/api/firewall/simulate', (req, res) => {
    const body = req.body ?? {};
    const portNum = Number(body.port ?? 443);
    const simInput: TrafficSimulationInput = {
      direction: body.direction === 'outbound' ? 'outbound' : 'inbound',
      sourceIp: String(body.sourceIp ?? '').trim(),
      destinationIp: String(body.destinationIp ?? '').trim(),
      port: Number.isFinite(portNum) ? portNum : 0,
      protocol: ['TCP', 'UDP', 'ICMP'].includes(body.protocol) ? body.protocol : 'TCP',
    };

    const result = evaluateTraffic(state.firewallRules, simInput);
    res.json(result);
  });

  // Endpoint Isolate / Release
  app.post('/api/endpoints/:id/isolate', (req, res) => {
    const ep = state.endpoints.find((e) => e.id === req.params.id);
    if (!ep) {
      res.status(404).json({ error: 'ไม่พบเครื่อง Endpoint ที่ระบุ' });
      return;
    }
    const isolate = Boolean(req.body?.isolate);
    ep.status = isolate ? 'isolated' : 'online';
    ep.policyGroup = isolate ? 'Quarantine Group' : 'Enterprise Default';
    const nextRisk = recalculateEndpointRisk(ep);
    ep.riskScore = nextRisk.riskScore;
    ep.riskLevel = nextRisk.riskLevel;

    // Add timeline event to any matching incident
    state.incidents.forEach((inc) => {
      if (inc.targetEndpointId === ep.id) {
        inc.timeline.push({
          id: `tl-${Date.now()}-${Math.floor(Math.random() * 1000)}`,
          timestamp: nowTimeStr(),
          source: 'EDR',
          summary: isolate
            ? `ตัดการเชื่อมต่อเครือข่าย (Isolate) เครื่อง ${ep.hostname} สำเร็จ`
            : `ยกเลิก Isolate และนำเครื่อง ${ep.hostname} กลับสู่เครือข่ายปกติ`,
        });
        if (isolate && inc.status !== 'resolved') {
          inc.status = 'contained';
        }
        inc.updatedAt = nowDateTimeStr();
      }
    });

    appendAudit(
      state,
      'EDR',
      isolate ? 'Isolate Endpoint ออกจากเครือข่าย' : 'ปลด Isolate Endpoint',
      ep.hostname,
    );
    saveState(state);
    res.json({ endpoint: ep, state });
  });

  // EDR Kill Process
  app.post('/api/endpoints/:id/processes/:pid/kill', (req, res) => {
    const ep = state.endpoints.find((e) => e.id === req.params.id);
    if (!ep) {
      res.status(404).json({ error: 'ไม่พบเครื่อง Endpoint ที่ระบุ' });
      return;
    }
    const pid = Number(req.params.pid);
    const proc = ep.processes.find((p) => p.pid === pid);
    if (!proc) {
      res.status(404).json({ error: `ไม่พบ Process PID ${pid}` });
      return;
    }
    proc.status = 'terminated';
    proc.cpuPercent = 0;

    // Block connections belonging to that PID
    ep.connections.forEach((conn) => {
      if (conn.pid === pid && conn.state !== 'BLOCKED') {
        conn.state = 'BLOCKED';
      }
    });

    const nextRisk = recalculateEndpointRisk(ep);
    ep.riskScore = nextRisk.riskScore;
    ep.riskLevel = nextRisk.riskLevel;

    state.incidents.forEach((inc) => {
      if (inc.targetEndpointId === ep.id) {
        inc.timeline.push({
          id: `tl-${Date.now()}-${Math.floor(Math.random() * 1000)}`,
          timestamp: nowTimeStr(),
          source: 'EDR',
          summary: `ยุติโปรเซส ${proc.name} (PID ${proc.pid}) บนเครื่อง ${ep.hostname}`,
        });
        inc.updatedAt = nowDateTimeStr();
      }
    });

    appendAudit(state, 'EDR', 'Kill Process', `${proc.name} (PID ${proc.pid}) บน ${ep.hostname}`);
    saveState(state);
    res.json({ endpoint: ep, state });
  });

  // Quick Block Remote IP from EDR / Incident
  app.post('/api/firewall/quick-block', (req, res) => {
    const ip = String(req.body?.ip ?? '').trim();
    const port = String(req.body?.port ?? 'any').trim() || 'any';
    const direction: FirewallDirection =
      req.body?.direction === 'inbound' ? 'inbound' : 'outbound';
    const reason = String(req.body?.reason ?? 'บล็อก IP ต้องสงสัยจาก SOC').trim();

    const validation = validateFirewallRuleInput({
      name: `Block ${ip}`,
      action: 'block',
      direction,
      sourceIp: direction === 'inbound' ? ip : 'any',
      destinationIp: direction === 'outbound' ? ip : 'any',
      port,
      protocol: 'ANY',
      policyGroup: 'Threat Intel Blocklist',
      description: reason,
    });
    if (!validation.valid) {
      res.status(400).json({ error: 'IP หรือ Port ไม่ถูกต้อง', errors: validation.errors });
      return;
    }

    const existing = state.firewallRules.find(
      (r) =>
        r.action === 'block' &&
        ((direction === 'outbound' && r.destinationIp === ip) ||
          (direction === 'inbound' && r.sourceIp === ip)),
    );

    if (existing) {
      existing.enabled = true;
      existing.updatedAt = nowDateTimeStr();
    } else {
      state.firewallRules = state.firewallRules.map((r) => ({ ...r, priority: r.priority + 1 }));
      state.firewallRules.unshift({
        id: `fw-${Date.now().toString().slice(-5)}`,
        name: `Block ${ip} (${direction === 'outbound' ? 'C2/Outbound' : 'Inbound'})`,
        action: 'block',
        direction,
        sourceIp: direction === 'inbound' ? ip : 'any',
        destinationIp: direction === 'outbound' ? ip : 'any',
        port,
        protocol: 'ANY',
        policyGroup: 'Threat Intel Blocklist',
        priority: 1,
        enabled: true,
        hitCount: 0,
        updatedAt: nowDateTimeStr(),
        description: reason,
      });
    }

    // Update endpoint connection state to BLOCKED
    state.endpoints.forEach((ep) => {
      ep.connections.forEach((conn) => {
        if (conn.remoteIp === ip) {
          conn.state = 'BLOCKED';
        }
      });
      const r = recalculateEndpointRisk(ep);
      ep.riskScore = r.riskScore;
      ep.riskLevel = r.riskLevel;
    });

    appendAudit(state, 'Firewall', `Quick Block IP (${direction})`, ip);
    saveState(state);
    res.json({ state });
  });

  // Update Incident status or append analyst note
  app.patch('/api/incidents/:id', (req, res) => {
    const inc = state.incidents.find((i) => i.id === req.params.id);
    if (!inc) {
      res.status(404).json({ error: 'ไม่พบ Incident ที่ระบุ' });
      return;
    }
    const status = req.body?.status as IncidentStatus | undefined;
    const note = typeof req.body?.note === 'string' ? req.body.note.trim() : '';

    if (status && ['open', 'investigating', 'contained', 'resolved'].includes(status)) {
      inc.status = status;
      inc.timeline.push({
        id: `tl-${Date.now()}-${Math.floor(Math.random() * 1000)}`,
        timestamp: nowTimeStr(),
        source: 'SOC Analyst',
        summary: `เปลี่ยนสถานะ Incident เป็น ${status.toUpperCase()}`,
      });
      appendAudit(state, 'Incident', `เปลี่ยนสถานะเป็น ${status.toUpperCase()}`, inc.id);
    }
    if (note) {
      inc.timeline.push({
        id: `tl-${Date.now()}-${Math.floor(Math.random() * 1000)}`,
        timestamp: nowTimeStr(),
        source: 'SOC Analyst',
        summary: note,
      });
      appendAudit(state, 'Incident', 'เพิ่มบันทึกการวิเคราะห์', inc.id);
    }
    inc.updatedAt = nowDateTimeStr();
    saveState(state);
    res.json({ incident: inc, state });
  });

  // AI Security Assistant: Incident / Raw Log Automated Triage
  app.post('/api/ai/triage', async (req, res) => {
    try {
      const incidentId =
        typeof req.body?.incidentId === 'string' ? req.body.incidentId : undefined;
      const rawLog = typeof req.body?.rawLog === 'string' ? req.body.rawLog.trim() : '';
      const incident = incidentId
        ? state.incidents.find((i) => i.id === incidentId)
        : undefined;

      if (!incident && !rawLog) {
        res.status(400).json({ error: 'กรุณาเลือก Incident หรือวาง Security Log เพื่อวิเคราะห์' });
        return;
      }

      const result = await runAiIncidentTriage({ incident, rawLog });

      if (incident) {
        incident.timeline.push({
          id: `tl-${Date.now()}-${Math.floor(Math.random() * 1000)}`,
          timestamp: nowTimeStr(),
          source: 'AI Assistant',
          summary: `วิเคราะห์อัตโนมัติ: ความเสี่ยง ${result.riskLevel.toUpperCase()} — ${result.threatCategory}`,
        });
        incident.updatedAt = nowDateTimeStr();
      }
      appendAudit(
        state,
        'AI',
        'วิเคราะห์ภัยคุกคามอัตโนมัติ (AI Triage)',
        incident ? incident.id : 'Custom Log',
      );
      saveState(state);

      res.json({ result, state });
    } catch (err: unknown) {
      const message =
        err instanceof Error ? err.message : 'เกิดข้อผิดพลาดระหว่างเรียกใช้ AI Security Assistant';
      console.error('AI Triage error:', err);
      res.status(502).json({ error: message });
    }
  });

  // AI Security Assistant: SOC Analyst Multi-Turn Chat
  app.post('/api/ai/chat', async (req, res) => {
    try {
      const message = typeof req.body?.message === 'string' ? req.body.message.trim() : '';
      const history = Array.isArray(req.body?.history)
        ? (req.body.history as AiChatMessage[])
        : [];
      if (!message) {
        res.status(400).json({ error: 'กรุณาพิมพ์คำถามสำหรับ SOC Assistant' });
        return;
      }

      const contextSummary = [
        `Active Firewall Rules: ${state.firewallRules.filter((r) => r.enabled).length}/${state.firewallRules.length}`,
        `Endpoints: ${state.endpoints.map((e) => `${e.hostname} (${e.osFamily}, ${e.status}, risk ${e.riskScore})`).join(', ')}`,
        `Incidents: ${state.incidents.map((i) => `${i.id} [${i.severity}/${i.status}] ${i.title} (src ${i.sourceIp} -> ${i.targetHostname})`).join(' | ')}`,
      ].join('\n');

      const reply = await runAiSocChat({ message, history, contextSummary });
      res.json({ reply });
    } catch (err: unknown) {
      const message =
        err instanceof Error ? err.message : 'เกิดข้อผิดพลาดในการเชื่อมต่อ Gemini API';
      console.error('AI Chat error:', err);
      res.status(502).json({ error: message });
    }
  });

  // Vite dev middleware or static dist serving
  const isProd = process.env.NODE_ENV === 'production';
  if (!isProd) {
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distPath = path.resolve(process.cwd(), 'dist');
    app.use(express.static(distPath));
    app.get('*', (_req, res) => {
      res.sendFile(path.join(distPath, 'index.html'));
    });
  }

  app.listen(PORT, '0.0.0.0', () => {
    console.log(`SentinelX server listening on http://localhost:${PORT}`);
  });
}

startServer().catch((err) => {
  console.error('Server boot error:', err);
  process.exit(1);
});
