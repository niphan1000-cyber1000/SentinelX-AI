import express, { type NextFunction, type Request, type Response } from 'express';
import fs from 'fs';
import path from 'path';
import { createInitialSecurityState } from '../fixtures/seedData.ts';
import { evaluateTraffic, validateFirewallRuleInput } from '../utils/firewallEngine.ts';
import { recalculateEndpointRisk } from '../utils/securityMetrics.ts';
import { runAiIncidentTriage, runAiSocChat } from './geminiClient.ts';
import { AuthStore } from './authStore.ts';
import { AuditLedger } from './auditLedger.ts';
import {
  hasPermission,
  sanitizeSingleLine,
  SlidingWindowRateLimiter,
  type Permission,
} from './securityGuard.ts';
import type {
  AiChatMessage,
  AuditCategory,
  AuthUser,
  FirewallAction,
  FirewallDirection,
  FirewallProtocol,
  FirewallRule,
  IncidentStatus,
  SecurityState,
  TrafficSimulationInput,
  UserRole,
} from '../types/security.ts';

interface AuthenticatedRequest extends Request {
  authUser?: AuthUser;
  authSessionId?: string;
}

export interface CreateAppOptions {
  dataDir?: string;
  sessionSecret?: string;
  isProduction?: boolean;
  enforceProductionConfig?: boolean;
  trustProxy?: boolean | number | string | string[];
  externalAuditAnchorUrl?: string;
  authRateLimitMax?: number;
  apiRateLimitMax?: number;
  aiRateLimitMax?: number;
}

const PLATFORM_MODE: NonNullable<SecurityState['platformMode']> = {
  release: 'R0.2.1-security-hardening',
  firewallEnforcement: 'simulation',
  edrResponse: 'simulation',
  persistence: 'json-file',
  auditStorage: 'append-only-ndjson',
  auth: 'session-rbac',
  aiSafety: 'prompt-injection-guarded',
};

export function parseTrustProxySetting(raw: string | undefined): boolean | number | string {
  if (!raw || !raw.trim()) return false;
  const trimmed = raw.trim();
  const lower = trimmed.toLowerCase();
  if (lower === 'false' || lower === '0' || lower === 'off') return false;
  if (lower === 'true') return true;
  if (/^\d+$/.test(trimmed)) return Number(trimmed);
  return trimmed;
}

function nowTimeStr(): string {
  const d = new Date();
  return [d.getHours(), d.getMinutes(), d.getSeconds()]
    .map((n) => String(n).padStart(2, '0'))
    .join(':');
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

function clientIp(req: Request): string {
  const raw = req.ip || req.socket?.remoteAddress || 'unknown';
  return raw.replace(/^::ffff:/, '').slice(0, 64);
}

function loadState(stateFile: string): SecurityState {
  try {
    if (fs.existsSync(stateFile)) {
      const raw = fs.readFileSync(stateFile, 'utf-8');
      const parsed = JSON.parse(raw) as SecurityState;
      if (
        Array.isArray(parsed.firewallRules) &&
        Array.isArray(parsed.endpoints) &&
        Array.isArray(parsed.incidents) &&
        Array.isArray(parsed.auditLog)
      ) {
        return { ...parsed, platformMode: PLATFORM_MODE };
      }
    }
  } catch (err) {
    console.warn('Failed to load persisted state, using seed data:', err);
  }
  return { ...createInitialSecurityState(), platformMode: PLATFORM_MODE };
}

function saveState(dataDir: string, stateFile: string, state: SecurityState): void {
  try {
    if (!fs.existsSync(dataDir)) {
      fs.mkdirSync(dataDir, { recursive: true });
    }
    const tmpFile = `${stateFile}.tmp`;
    fs.writeFileSync(tmpFile, JSON.stringify(state, null, 2), 'utf-8');
    fs.renameSync(tmpFile, stateFile);
  } catch (err) {
    console.warn('Failed to save state file:', err);
  }
}

export function createSentinelXApp(options: CreateAppOptions = {}) {
  const dataDir = options.dataDir ?? path.resolve(process.cwd(), 'data');
  const stateFile = path.join(dataDir, 'sentinelx-state.json');
  const isProduction = options.isProduction ?? process.env.NODE_ENV === 'production';
  const trustProxySetting =
    options.trustProxy !== undefined
      ? options.trustProxy
      : parseTrustProxySetting(process.env.TRUST_PROXY);

  const authStore = new AuthStore(dataDir, {
    sessionSecret: options.sessionSecret,
    isProduction,
  });

  if (isProduction && options.enforceProductionConfig !== false) {
    authStore.assertProductionConfig();
  }

  const auditLedger = new AuditLedger(dataDir, options.externalAuditAnchorUrl);
  let state: SecurityState = loadState(stateFile);
  saveState(dataDir, stateFile, state);

  const authLimiter = new SlidingWindowRateLimiter(options.authRateLimitMax ?? 10, 60_000);
  const apiLimiter = new SlidingWindowRateLimiter(options.apiRateLimitMax ?? 120, 60_000);
  const aiLimiter = new SlidingWindowRateLimiter(options.aiRateLimitMax ?? 15, 60_000);

  function appendAudit(params: {
    req?: AuthenticatedRequest;
    actor?: string;
    actorId?: string;
    actorRole?: UserRole | 'system';
    category: AuditCategory;
    action: string;
    target: string;
    details?: string;
    result?: 'success' | 'denied' | 'error';
    mode?: 'simulation' | 'console' | 'ai' | 'security';
  }): void {
    const user = params.req?.authUser;
    const entry = auditLedger.append({
      timestamp: nowTimeStr(),
      actor: params.actor ?? user?.displayName ?? user?.username ?? 'System',
      actorId: params.actorId ?? user?.id,
      actorRole: params.actorRole ?? user?.role ?? 'system',
      ipAddress: params.req ? clientIp(params.req) : undefined,
      result: params.result ?? 'success',
      mode: params.mode ?? 'console',
      category: params.category,
      action: params.action,
      target: params.target,
      details: params.details,
    });
    // Keep recent snapshot inside state for fast Overview rendering; full immutable history stays in NDJSON ledger
    state.auditLog.unshift(entry);
    state.auditLog = state.auditLog.slice(0, 100);
  }

  function applyRateLimit(
    limiter: SlidingWindowRateLimiter,
    key: string,
    req: AuthenticatedRequest,
    res: Response,
    label: string,
  ): boolean {
    const check = limiter.check(key);
    res.setHeader('X-RateLimit-Remaining', String(check.remaining));
    if (!check.allowed) {
      res.setHeader('Retry-After', String(check.retryAfterSeconds));
      appendAudit({
        req,
        category: 'Security',
        action: `Rate Limit ถูกจำกัด (${label})`,
        target: req.path,
        result: 'denied',
        mode: 'security',
      });
      saveState(dataDir, stateFile, state);
      res.status(429).json({
        error: `คำขอเกินอัตราที่กำหนด (${label}) กรุณารอ ${check.retryAfterSeconds} วินาทีแล้วลองใหม่อีกครั้ง`,
      });
      return false;
    }
    return true;
  }

  function requireAuth(req: AuthenticatedRequest, res: Response, next: NextFunction): void {
    const verified = authStore.verifyBearerToken(req.headers.authorization);
    if (!verified) {
      res.status(401).json({ error: 'กรุณาเข้าสู่ระบบก่อนใช้งาน API นี้ (Unauthorized)' });
      return;
    }
    req.authUser = verified.user;
    req.authSessionId = verified.sid;
    if (!applyRateLimit(apiLimiter, `api:${verified.user.id}`, req, res, 'API')) {
      return;
    }
    next();
  }

  function requirePermission(permission: Permission) {
    return (req: AuthenticatedRequest, res: Response, next: NextFunction): void => {
      const user = req.authUser;
      if (!user) {
        res.status(401).json({ error: 'กรุณาเข้าสู่ระบบก่อนใช้งาน' });
        return;
      }
      if (!hasPermission(user.role, permission)) {
        appendAudit({
          req,
          category: 'Security',
          action: `ปฏิเสธสิทธิ์การเข้าถึง (${permission})`,
          target: `${req.method} ${req.path}`,
          details: `Role ${user.role} ไม่มีสิทธิ์ ${permission}`,
          result: 'denied',
          mode: 'security',
        });
        saveState(dataDir, stateFile, state);
        res.status(403).json({
          error: `บัญชีสิทธิ์ "${user.role}" ไม่มีสิทธิ์ดำเนินการนี้ (${permission})`,
        });
        return;
      }
      next();
    };
  }

  const app = express();
  app.set('trust proxy', trustProxySetting);
  app.disable('x-powered-by');

  // Security headers (omits X-Frame-Options for AI Studio iframe preview compatibility)
  app.use((req, res, next) => {
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('Referrer-Policy', 'no-referrer');
    res.setHeader('Permissions-Policy', 'camera=(), microphone=(), geolocation=()');
    if (req.path.startsWith('/api/')) {
      res.setHeader('Cache-Control', 'no-store');
    }
    next();
  });

  app.use(express.json({ limit: '256kb' }));

  // Malformed JSON error handler
  app.use((err: Error & { type?: string }, _req: Request, res: Response, next: NextFunction) => {
    if (err && err.type === 'entity.parse.failed') {
      res.status(400).json({ error: 'รูปแบบข้อมูล JSON ไม่ถูกต้อง' });
      return;
    }
    if (err && err.type === 'entity.too.large') {
      res.status(413).json({ error: 'ขนาดข้อมูลเกินขีดจำกัด (สูงสุด 256KB)' });
      return;
    }
    next(err);
  });

  // Public health check (no secrets exposed)
  app.get('/api/health', (_req, res) => {
    res.json({
      ok: true,
      release: PLATFORM_MODE.release,
      sessionMode: authStore.getSessionMode(),
      trustProxyEnabled: trustProxySetting !== false,
      auditAnchorConfigured: auditLedger.hasExternalAnchor(),
    });
  });

  // --- Authentication & Session Routes ---

  app.get('/api/auth/status', (req: AuthenticatedRequest, res) => {
    const verified = authStore.verifyBearerToken(req.headers.authorization);
    res.json({
      initialized: authStore.isInitialized(),
      setupRequired: authStore.isSetupRequired(),
      productionSetupLocked: authStore.isSetupLockedByProduction(),
      envPasscodeEnabled: authStore.isEnvPasscodeConfigured(),
      sessionUser: verified?.user ?? null,
    });
  });

  app.post('/api/auth/setup', (req: AuthenticatedRequest, res) => {
    if (!applyRateLimit(authLimiter, `auth:${clientIp(req)}`, req, res, 'Auth')) return;

    const body = req.body ?? {};
    const username = sanitizeSingleLine(body.username, 32);
    const displayName = sanitizeSingleLine(body.displayName, 80);
    const password = typeof body.password === 'string' ? body.password : '';

    const result = authStore.setupInitialAdmin({ username, displayName, password });
    if ('error' in result) {
      res.status(result.status).json({ error: result.error });
      return;
    }

    appendAudit({
      req,
      actor: result.user.displayName,
      actorId: result.user.id,
      actorRole: result.user.role,
      category: 'Auth',
      action: 'ตั้งค่าบัญชี Admin เริ่มต้น (First-Run Setup)',
      target: result.user.username,
      mode: 'security',
    });
    saveState(dataDir, stateFile, state);

    res.status(201).json({ token: result.token, user: result.user });
  });

  app.post('/api/auth/login', (req: AuthenticatedRequest, res) => {
    if (!applyRateLimit(authLimiter, `auth:${clientIp(req)}`, req, res, 'Auth')) return;

    const body = req.body ?? {};
    const username = sanitizeSingleLine(body.username, 64);
    const password = typeof body.password === 'string' ? body.password : '';

    if (!username || !password) {
      res.status(400).json({ error: 'กรุณาระบุชื่อผู้ใช้และรหัสผ่าน' });
      return;
    }

    const authenticated = authStore.authenticate(username, password);
    if (!authenticated) {
      appendAudit({
        req,
        actor: username,
        actorRole: 'system',
        category: 'Auth',
        action: 'เข้าสู่ระบบล้มเหลว',
        target: username,
        result: 'denied',
        mode: 'security',
      });
      saveState(dataDir, stateFile, state);
      res.status(401).json({ error: 'ชื่อผู้ใช้หรือรหัสผ่านไม่ถูกต้อง' });
      return;
    }

    appendAudit({
      req,
      actor: authenticated.user.displayName,
      actorId: authenticated.user.id,
      actorRole: authenticated.user.role,
      category: 'Auth',
      action: 'เข้าสู่ระบบสำเร็จ',
      target: authenticated.user.username,
      mode: 'security',
    });
    saveState(dataDir, stateFile, state);

    res.json({ token: authenticated.token, user: authenticated.user });
  });

  app.post('/api/auth/logout', requireAuth, (req: AuthenticatedRequest, res) => {
    if (req.authSessionId) {
      authStore.revokeSession(req.authSessionId);
    }
    appendAudit({
      req,
      category: 'Auth',
      action: 'ออกจากระบบ',
      target: req.authUser?.username ?? 'unknown',
      mode: 'security',
    });
    saveState(dataDir, stateFile, state);
    res.json({ ok: true });
  });

  // --- Admin User & RBAC Management ---

  app.get(
    '/api/auth/users',
    requireAuth,
    requirePermission('users:manage'),
    (_req: AuthenticatedRequest, res) => {
      res.json({ users: authStore.listUsers() });
    },
  );

  app.post(
    '/api/auth/users',
    requireAuth,
    requirePermission('users:manage'),
    (req: AuthenticatedRequest, res) => {
      const body = req.body ?? {};
      const username = sanitizeSingleLine(body.username, 32);
      const displayName = sanitizeSingleLine(body.displayName, 80);
      const password = typeof body.password === 'string' ? body.password : '';
      const role = (typeof body.role === 'string' ? body.role : 'viewer') as UserRole;

      const created = authStore.createUser({ username, displayName, password, role });
      if ('error' in created) {
        res.status(created.status).json({ error: created.error });
        return;
      }

      appendAudit({
        req,
        category: 'Auth',
        action: `สร้างบัญชีผู้ใช้ (${created.user.role})`,
        target: created.user.username,
        mode: 'security',
      });
      saveState(dataDir, stateFile, state);
      res.status(201).json({ user: created.user });
    },
  );

  app.patch(
    '/api/auth/users/:id',
    requireAuth,
    requirePermission('users:manage'),
    (req: AuthenticatedRequest, res) => {
      const body = req.body ?? {};
      const updates: { role?: UserRole; disabled?: boolean; displayName?: string } = {};
      if (body.role !== undefined) {
        if (!['admin', 'analyst', 'viewer'].includes(body.role)) {
          res.status(400).json({ error: 'Role ไม่ถูกต้อง' });
          return;
        }
        updates.role = body.role as UserRole;
      }
      if (typeof body.disabled === 'boolean') updates.disabled = body.disabled;
      if (typeof body.displayName === 'string') {
        updates.displayName = sanitizeSingleLine(body.displayName, 80);
      }

      const updated = authStore.updateUser(String(req.params.id), req.authUser!.id, updates);
      if ('error' in updated) {
        res.status(updated.status).json({ error: updated.error });
        return;
      }

      appendAudit({
        req,
        category: 'Auth',
        action: `อัปเดตสิทธิ์ผู้ใช้ (${updated.user.role}${updated.user.disabled ? '/disabled' : ''})`,
        target: updated.user.username,
        mode: 'security',
      });
      saveState(dataDir, stateFile, state);
      res.json({ user: updated.user });
    },
  );

  // --- Audit Trail Full Ledger Verification ---

  app.get(
    '/api/audit',
    requireAuth,
    requirePermission('audit:read'),
    (_req: AuthenticatedRequest, res) => {
      res.json(auditLedger.verify(100));
    },
  );

  // --- Protected State Routes ---

  app.get(
    '/api/state',
    requireAuth,
    requirePermission('state:read'),
    (_req: AuthenticatedRequest, res) => {
      res.json({ ...state, platformMode: PLATFORM_MODE });
    },
  );

  app.post(
    '/api/state/reset',
    requireAuth,
    requirePermission('state:reset'),
    (req: AuthenticatedRequest, res) => {
      state = { ...createInitialSecurityState(), platformMode: PLATFORM_MODE };
      appendAudit({
        req,
        category: 'Security',
        action: 'รีเซ็ตข้อมูลสถานะกลับสู่ค่าเริ่มต้น (Immutable Audit ไม่ถูกลบ)',
        target: 'sentinelx-state',
        mode: 'console',
      });
      // Sync visible audit tail from append-only ledger so reset never hides prior history
      state.auditLog = auditLedger.recent(100);
      saveState(dataDir, stateFile, state);
      res.json(state);
    },
  );

  // --- Firewall Policy Management (Simulation Engine) ---

  app.post(
    '/api/firewall/rules',
    requireAuth,
    requirePermission('firewall:write'),
    (req: AuthenticatedRequest, res) => {
      const body = req.body ?? {};
      const input = {
        name: sanitizeSingleLine(body.name, 120),
        action: (body.action === 'allow' ? 'allow' : 'block') as FirewallAction,
        direction: (body.direction === 'outbound' ? 'outbound' : 'inbound') as FirewallDirection,
        sourceIp: sanitizeSingleLine(body.sourceIp, 64),
        destinationIp: sanitizeSingleLine(body.destinationIp, 64),
        port: sanitizeSingleLine(body.port, 32),
        protocol: (['TCP', 'UDP', 'ICMP', 'ANY'].includes(body.protocol)
          ? body.protocol
          : 'TCP') as FirewallProtocol,
        policyGroup: sanitizeSingleLine(body.policyGroup || 'Enterprise Default', 64),
        description: sanitizeSingleLine(body.description ?? '', 300),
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
      appendAudit({
        req,
        category: 'Firewall',
        action: `สร้างกฎ ${newRule.action.toUpperCase()} (${newRule.direction})`,
        target: `${newRule.name} (${newRule.sourceIp} -> ${newRule.destinationIp}:${newRule.port})`,
        details: 'จำลองใน Policy Store (รอ WFP Agent R0.4)',
        mode: 'simulation',
      });
      saveState(dataDir, stateFile, state);
      res.status(201).json({ rule: newRule, state });
    },
  );

  app.patch(
    '/api/firewall/rules/:id',
    requireAuth,
    requirePermission('firewall:write'),
    (req: AuthenticatedRequest, res) => {
      const idx = state.firewallRules.findIndex((r) => r.id === req.params.id);
      if (idx === -1) {
        res.status(404).json({ error: 'ไม่พบกฎ Firewall ที่ระบุ' });
        return;
      }
      const existing = state.firewallRules[idx];
      const body = req.body ?? {};
      const updatedCandidate = {
        name: body.name !== undefined ? sanitizeSingleLine(body.name, 120) : existing.name,
        action: (body.action === 'allow' || body.action === 'block'
          ? body.action
          : existing.action) as FirewallAction,
        direction: (body.direction === 'inbound' || body.direction === 'outbound'
          ? body.direction
          : existing.direction) as FirewallDirection,
        sourceIp:
          body.sourceIp !== undefined ? sanitizeSingleLine(body.sourceIp, 64) : existing.sourceIp,
        destinationIp:
          body.destinationIp !== undefined
            ? sanitizeSingleLine(body.destinationIp, 64)
            : existing.destinationIp,
        port: body.port !== undefined ? sanitizeSingleLine(body.port, 32) : existing.port,
        protocol: (['TCP', 'UDP', 'ICMP', 'ANY'].includes(body.protocol)
          ? body.protocol
          : existing.protocol) as FirewallProtocol,
        policyGroup:
          body.policyGroup !== undefined
            ? sanitizeSingleLine(body.policyGroup, 64)
            : existing.policyGroup,
        description:
          body.description !== undefined
            ? sanitizeSingleLine(body.description, 300)
            : existing.description,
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

      appendAudit({
        req,
        category: 'Firewall',
        action:
          enabled !== existing.enabled
            ? `${enabled ? 'เปิดใช้งาน' : 'ปิดใช้งาน'}กฎ Firewall`
            : 'แก้ไขกฎ Firewall',
        target: state.firewallRules[idx].name,
        mode: 'simulation',
      });
      saveState(dataDir, stateFile, state);
      res.json({ rule: state.firewallRules[idx], state });
    },
  );

  app.post(
    '/api/firewall/rules/:id/move',
    requireAuth,
    requirePermission('firewall:write'),
    (req: AuthenticatedRequest, res) => {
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
        appendAudit({
          req,
          category: 'Firewall',
          action: `สลับลำดับความสำคัญกฎ (${dir})`,
          target: temp.name,
          mode: 'simulation',
        });
        saveState(dataDir, stateFile, state);
      }
      res.json({ state });
    },
  );

  app.delete(
    '/api/firewall/rules/:id',
    requireAuth,
    requirePermission('firewall:write'),
    (req: AuthenticatedRequest, res) => {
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
      appendAudit({
        req,
        category: 'Firewall',
        action: 'ลบกฎ Firewall',
        target: rule.name,
        mode: 'simulation',
      });
      saveState(dataDir, stateFile, state);
      res.json({ state });
    },
  );

  app.post(
    '/api/firewall/simulate',
    requireAuth,
    requirePermission('firewall:simulate'),
    (req: AuthenticatedRequest, res) => {
      const body = req.body ?? {};
      const portNum = Number(body.port ?? 443);
      const sourceIp = sanitizeSingleLine(body.sourceIp, 64);
      const destinationIp = sanitizeSingleLine(body.destinationIp, 64);

      if (!Number.isInteger(portNum) || portNum < 1 || portNum > 65535) {
        res.status(400).json({ error: 'พอร์ตต้องเป็นจำนวนเต็มระหว่าง 1–65535' });
        return;
      }
      if (!sourceIp || !destinationIp) {
        res.status(400).json({ error: 'กรุณาระบุ Source IP และ Destination IP' });
        return;
      }

      const simInput: TrafficSimulationInput = {
        direction: body.direction === 'outbound' ? 'outbound' : 'inbound',
        sourceIp,
        destinationIp,
        port: portNum,
        protocol: ['TCP', 'UDP', 'ICMP'].includes(body.protocol) ? body.protocol : 'TCP',
      };

      const result = evaluateTraffic(state.firewallRules, simInput);
      res.json(result);
    },
  );

  app.post(
    '/api/firewall/quick-block',
    requireAuth,
    requirePermission('firewall:write'),
    (req: AuthenticatedRequest, res) => {
      const ip = sanitizeSingleLine(req.body?.ip, 64);
      const port = sanitizeSingleLine(req.body?.port || 'any', 32) || 'any';
      const direction: FirewallDirection =
        req.body?.direction === 'inbound' ? 'inbound' : 'outbound';
      const reason = sanitizeSingleLine(
        req.body?.reason || 'บล็อก IP ต้องสงสัยจาก SOC',
        240,
      );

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

      appendAudit({
        req,
        category: 'Firewall',
        action: `Quick Block IP (${direction})`,
        target: ip,
        details: 'จำลองการบังคับใช้ (รอ WFP Agent R0.4)',
        mode: 'simulation',
      });
      saveState(dataDir, stateFile, state);
      res.json({ state });
    },
  );

  // --- EDR Response Routes (Simulation Mode) ---

  app.post(
    '/api/endpoints/:id/isolate',
    requireAuth,
    requirePermission('edr:respond'),
    (req: AuthenticatedRequest, res) => {
      const ep = state.endpoints.find((e) => e.id === req.params.id);
      if (!ep) {
        res.status(404).json({ error: 'ไม่พบเครื่อง Endpoint ที่ระบุ' });
        return;
      }
      if (typeof req.body?.isolate !== 'boolean') {
        res.status(400).json({ error: 'กรุณาระบุ isolate เป็น true หรือ false' });
        return;
      }

      const isolate = req.body.isolate;
      ep.status = isolate ? 'isolated' : 'online';
      ep.policyGroup = isolate ? 'Quarantine Group' : 'Enterprise Default';
      const nextRisk = recalculateEndpointRisk(ep);
      ep.riskScore = nextRisk.riskScore;
      ep.riskLevel = nextRisk.riskLevel;

      state.incidents.forEach((inc) => {
        if (inc.targetEndpointId === ep.id) {
          inc.timeline.push({
            id: `tl-${Date.now()}-${Math.floor(Math.random() * 1000)}`,
            timestamp: nowTimeStr(),
            source: 'EDR',
            summary: isolate
              ? `[Simulation] ตัดการเชื่อมต่อเครือข่าย (Isolate) เครื่อง ${ep.hostname}`
              : `[Simulation] ยกเลิก Isolate เครื่อง ${ep.hostname}`,
          });
          if (isolate && inc.status !== 'resolved') {
            inc.status = 'contained';
          }
          inc.updatedAt = nowDateTimeStr();
        }
      });

      appendAudit({
        req,
        category: 'EDR',
        action: isolate ? 'Isolate Endpoint (Simulation)' : 'ปลด Isolate Endpoint (Simulation)',
        target: ep.hostname,
        details: 'เปลี่ยนสถานะใน Console — ยังไม่เชื่อม Windows Agent (R0.3/R0.6)',
        mode: 'simulation',
      });
      saveState(dataDir, stateFile, state);
      res.json({ endpoint: ep, state });
    },
  );

  app.post(
    '/api/endpoints/:id/processes/:pid/kill',
    requireAuth,
    requirePermission('edr:respond'),
    (req: AuthenticatedRequest, res) => {
      const ep = state.endpoints.find((e) => e.id === req.params.id);
      if (!ep) {
        res.status(404).json({ error: 'ไม่พบเครื่อง Endpoint ที่ระบุ' });
        return;
      }
      const pid = Number(req.params.pid);
      if (!Number.isInteger(pid) || pid < 1 || pid > 4_194_304) {
        res.status(400).json({ error: 'PID ไม่ถูกต้อง' });
        return;
      }
      const proc = ep.processes.find((p) => p.pid === pid);
      if (!proc) {
        res.status(404).json({ error: `ไม่พบ Process PID ${pid}` });
        return;
      }
      proc.status = 'terminated';
      proc.cpuPercent = 0;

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
            summary: `[Simulation] ยุติโปรเซส ${proc.name} (PID ${proc.pid}) บนเครื่อง ${ep.hostname}`,
          });
          inc.updatedAt = nowDateTimeStr();
        }
      });

      appendAudit({
        req,
        category: 'EDR',
        action: 'Kill Process (Simulation)',
        target: `${proc.name} (PID ${proc.pid}) บน ${ep.hostname}`,
        details: 'เปลี่ยนสถานะใน Console — ยังไม่เรียก Process API บน Windows จริง (R0.5/R0.6)',
        mode: 'simulation',
      });
      saveState(dataDir, stateFile, state);
      res.json({ endpoint: ep, state });
    },
  );

  // --- Incident Management ---

  app.patch(
    '/api/incidents/:id',
    requireAuth,
    requirePermission('incident:write'),
    (req: AuthenticatedRequest, res) => {
      const inc = state.incidents.find((i) => i.id === req.params.id);
      if (!inc) {
        res.status(404).json({ error: 'ไม่พบ Incident ที่ระบุ' });
        return;
      }
      const status = req.body?.status as IncidentStatus | undefined;
      const note = sanitizeSingleLine(req.body?.note ?? '', 1000);

      if (status !== undefined) {
        if (!['open', 'investigating', 'contained', 'resolved'].includes(status)) {
          res.status(400).json({ error: 'สถานะ Incident ไม่ถูกต้อง' });
          return;
        }
        inc.status = status;
        inc.timeline.push({
          id: `tl-${Date.now()}-${Math.floor(Math.random() * 1000)}`,
          timestamp: nowTimeStr(),
          source: 'SOC Analyst',
          summary: `${req.authUser?.displayName ?? 'Analyst'} เปลี่ยนสถานะเป็น ${status.toUpperCase()}`,
        });
        appendAudit({
          req,
          category: 'Incident',
          action: `เปลี่ยนสถานะเป็น ${status.toUpperCase()}`,
          target: inc.id,
        });
      }
      if (note) {
        inc.timeline.push({
          id: `tl-${Date.now()}-${Math.floor(Math.random() * 1000)}`,
          timestamp: nowTimeStr(),
          source: 'SOC Analyst',
          summary: `${req.authUser?.displayName ?? 'Analyst'}: ${note}`,
        });
        appendAudit({
          req,
          category: 'Incident',
          action: 'เพิ่มบันทึกการวิเคราะห์',
          target: inc.id,
        });
      }
      inc.updatedAt = nowDateTimeStr();
      saveState(dataDir, stateFile, state);
      res.json({ incident: inc, state });
    },
  );

  // --- AI Security Assistant (Prompt-Injection Guarded + AI Rate Limit) ---

  app.post(
    '/api/ai/triage',
    requireAuth,
    requirePermission('ai:analyze'),
    async (req: AuthenticatedRequest, res) => {
      if (!applyRateLimit(aiLimiter, `ai:${req.authUser!.id}`, req, res, 'AI')) return;

      try {
        const incidentId =
          typeof req.body?.incidentId === 'string'
            ? sanitizeSingleLine(req.body.incidentId, 64)
            : undefined;
        const rawLog =
          typeof req.body?.rawLog === 'string' ? req.body.rawLog.trim().slice(0, 4000) : '';
        const incident = incidentId
          ? state.incidents.find((i) => i.id === incidentId)
          : undefined;

        if (!incident && !rawLog) {
          res.status(400).json({ error: 'กรุณาเลือก Incident หรือวาง Security Log เพื่อวิเคราะห์' });
          return;
        }

        const { result, injectionIndicators } = await runAiIncidentTriage({ incident, rawLog });

        if (incident) {
          incident.timeline.push({
            id: `tl-${Date.now()}-${Math.floor(Math.random() * 1000)}`,
            timestamp: nowTimeStr(),
            source: 'AI Assistant',
            summary: `วิเคราะห์อัตโนมัติ: ความเสี่ยง ${result.riskLevel.toUpperCase()} — ${result.threatCategory}${injectionIndicators.length > 0 ? ' (ตรวจพบ Prompt Injection Pattern)' : ''}`,
          });
          incident.updatedAt = nowDateTimeStr();
        }
        appendAudit({
          req,
          category: injectionIndicators.length > 0 ? 'Security' : 'AI',
          action:
            injectionIndicators.length > 0
              ? 'AI Triage (ตรวจพบสัญญาณ Prompt Injection)'
              : 'วิเคราะห์ภัยคุกคามอัตโนมัติ (AI Triage)',
          target: incident ? incident.id : 'Custom Log',
          details:
            injectionIndicators.length > 0 ? injectionIndicators.join(', ') : undefined,
          mode: 'ai',
        });
        saveState(dataDir, stateFile, state);

        res.json({ result, state });
      } catch (err: unknown) {
        const message =
          err instanceof Error
            ? err.message
            : 'เกิดข้อผิดพลาดระหว่างเรียกใช้ AI Security Assistant';
        console.error('AI Triage error:', err);
        res.status(502).json({ error: message });
      }
    },
  );

  app.post(
    '/api/ai/chat',
    requireAuth,
    requirePermission('ai:analyze'),
    async (req: AuthenticatedRequest, res) => {
      if (!applyRateLimit(aiLimiter, `ai:${req.authUser!.id}`, req, res, 'AI')) return;

      try {
        const message =
          typeof req.body?.message === 'string' ? req.body.message.trim().slice(0, 2000) : '';
        const history = Array.isArray(req.body?.history)
          ? (req.body.history as AiChatMessage[]).slice(-8).filter(
              (m) =>
                m &&
                (m.role === 'user' || m.role === 'assistant') &&
                typeof m.content === 'string',
            )
          : [];
        if (!message) {
          res.status(400).json({ error: 'กรุณาพิมพ์คำถามสำหรับ SOC Assistant' });
          return;
        }

        const contextSummary = [
          `Release: ${PLATFORM_MODE.release} (Firewall & EDR enforcement are SIMULATED)`,
          `Active Firewall Rules: ${state.firewallRules.filter((r) => r.enabled).length}/${state.firewallRules.length}`,
          `Endpoints: ${state.endpoints.map((e) => `${e.hostname} (${e.osFamily}, ${e.status}, risk ${e.riskScore})`).join(', ')}`,
          `Incidents: ${state.incidents.map((i) => `${i.id} [${i.severity}/${i.status}] ${i.title} (src ${i.sourceIp} -> ${i.targetHostname})`).join(' | ')}`,
        ].join('\n');

        const { reply, injectionIndicators } = await runAiSocChat({
          message,
          history,
          contextSummary,
        });

        if (injectionIndicators.length > 0) {
          appendAudit({
            req,
            category: 'Security',
            action: 'AI Chat (ตรวจพบสัญญาณ Prompt Injection)',
            target: req.authUser?.username ?? 'analyst',
            details: injectionIndicators.join(', '),
            mode: 'ai',
          });
          saveState(dataDir, stateFile, state);
        }

        res.json({ reply, securityWarnings: injectionIndicators.length > 0 ? injectionIndicators : undefined });
      } catch (err: unknown) {
        const message =
          err instanceof Error ? err.message : 'เกิดข้อผิดพลาดในการเชื่อมต่อ Gemini API';
        console.error('AI Chat error:', err);
        res.status(502).json({ error: message });
      }
    },
  );

  return { app, authStore, auditLedger, getState: () => state };
}
