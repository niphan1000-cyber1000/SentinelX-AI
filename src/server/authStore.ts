import crypto from 'crypto';
import fs from 'fs';
import path from 'path';
import type { AuthUser, UserRole } from '../types/security';
import {
  constantTimeEqualString,
  hashPassword,
  isValidUsername,
  signSessionToken,
  validatePasswordStrength,
  verifyPassword,
  verifySessionToken,
} from './securityGuard';

interface StoredUser extends AuthUser {
  passwordHash: string;
}

interface AuthStoreData {
  version: 1;
  claimedAt: string | null;
  users: StoredUser[];
}

interface ActiveSession {
  sid: string;
  userId: string;
  role: UserRole;
  createdAtMs: number;
  expiresAtMs: number;
}

const SESSION_TTL_MS = 8 * 60 * 60 * 1000; // 8 hours

export function toPublicUser(user: StoredUser): AuthUser {
  return {
    id: user.id,
    username: user.username,
    displayName: user.displayName,
    role: user.role,
    createdAt: user.createdAt,
    disabled: user.disabled,
  };
}

export interface AuthStoreOptions {
  sessionSecret?: string;
  isProduction?: boolean;
}

export class AuthStore {
  private readonly authFile: string;
  private readonly sessionSecret: string;
  private readonly isProduction: boolean;
  private readonly sessionMode: 'env-secret' | 'ephemeral-dev';
  private readonly sessions = new Map<string, ActiveSession>();
  private data: AuthStoreData;

  constructor(dataDir: string, optionsOrSecret?: string | AuthStoreOptions) {
    const opts: AuthStoreOptions =
      typeof optionsOrSecret === 'string'
        ? { sessionSecret: optionsOrSecret }
        : (optionsOrSecret ?? {});

    this.isProduction = opts.isProduction ?? process.env.NODE_ENV === 'production';
    this.authFile = path.join(dataDir, 'sentinelx-auth.json');

    const candidateSecret = opts.sessionSecret ?? process.env.SESSION_SECRET ?? '';
    if (candidateSecret.length >= 32) {
      this.sessionSecret = candidateSecret;
      this.sessionMode = 'env-secret';
    } else if (!this.isProduction && candidateSecret.length >= 16) {
      this.sessionSecret = candidateSecret;
      this.sessionMode = 'env-secret';
    } else if (this.isProduction) {
      // Keep ephemeral fallback so constructor never leaks, then assertProductionConfig fails closed on boot
      this.sessionSecret = crypto.randomBytes(32).toString('hex');
      this.sessionMode = 'ephemeral-dev';
    } else {
      this.sessionSecret = crypto.randomBytes(32).toString('hex');
      this.sessionMode = 'ephemeral-dev';
    }

    this.data = this.load(dataDir);
  }

  getSessionMode(): 'env-secret' | 'ephemeral-dev' {
    return this.sessionMode;
  }

  isProductionMode(): boolean {
    return this.isProduction;
  }

  assertProductionConfig(): void {
    if (!this.isProduction) return;
    if (this.sessionMode !== 'env-secret') {
      throw new Error(
        'Production security check failed: SESSION_SECRET must be set to a stable secret of at least 32 characters.',
      );
    }
    if (!this.isEnvPasscodeConfigured() && !this.hasAdminUser()) {
      throw new Error(
        'Production security check failed: ADMIN_BOOTSTRAP_PASSCODE must be configured before starting in production without an existing admin account.',
      );
    }
  }

  private load(dataDir: string): AuthStoreData {
    try {
      if (fs.existsSync(this.authFile)) {
        const raw = fs.readFileSync(this.authFile, 'utf-8');
        const parsed = JSON.parse(raw) as AuthStoreData;
        if (Array.isArray(parsed.users)) {
          return {
            version: 1,
            claimedAt: parsed.claimedAt ?? null,
            users: parsed.users,
          };
        }
      }
    } catch (err) {
      console.warn('Failed to load auth store, starting uninitialized:', err);
    }
    if (!fs.existsSync(dataDir)) {
      fs.mkdirSync(dataDir, { recursive: true });
    }
    return { version: 1, claimedAt: null, users: [] };
  }

  private save(): void {
    const dir = path.dirname(this.authFile);
    if (!fs.existsSync(dir)) {
      fs.mkdirSync(dir, { recursive: true });
    }
    const tmpFile = `${this.authFile}.tmp`;
    fs.writeFileSync(tmpFile, JSON.stringify(this.data, null, 2), 'utf-8');
    fs.renameSync(tmpFile, this.authFile);
  }

  isEnvPasscodeConfigured(): boolean {
    const val = process.env.ADMIN_BOOTSTRAP_PASSCODE?.trim() ?? '';
    return val.length >= 4 && val !== 'MY_ADMIN_PASSCODE';
  }

  hasAdminUser(): boolean {
    return this.data.users.some((u) => u.role === 'admin' && !u.disabled);
  }

  isInitialized(): boolean {
    return this.isEnvPasscodeConfigured() || this.hasAdminUser();
  }

  isSetupLockedByProduction(): boolean {
    return this.isProduction && !this.isEnvPasscodeConfigured() && !this.hasAdminUser();
  }

  isSetupRequired(): boolean {
    return !this.isProduction && !this.isEnvPasscodeConfigured() && !this.hasAdminUser();
  }

  setupInitialAdmin(params: {
    username: string;
    displayName: string;
    password: string;
  }): { user: AuthUser; token: string } | { error: string; status: number } {
    if (this.isSetupLockedByProduction()) {
      return {
        status: 403,
        error:
          'ปิดการตั้งค่า Admin ครั้งแรกอัตโนมัติในโหมด Production กรุณากำหนด ADMIN_BOOTSTRAP_PASSCODE ใน Server Secrets',
      };
    }
    if (!this.isSetupRequired()) {
      return {
        status: 409,
        error: 'ระบบตั้งค่าบัญชีผู้ดูแลเรียบร้อยแล้ว ไม่สามารถตั้งค่าซ้ำได้',
      };
    }

    const username = params.username.trim().toLowerCase();
    if (!isValidUsername(username)) {
      return {
        status: 400,
        error: 'ชื่อผู้ใช้ต้องเป็นตัวอักษรภาษาอังกฤษ ตัวเลข . _ - ความยาว 3–32 ตัว',
      };
    }
    const pwErr = validatePasswordStrength(params.password);
    if (pwErr) {
      return { status: 400, error: pwErr };
    }

    const nowIso = new Date().toISOString();
    const adminUser: StoredUser = {
      id: `usr-${crypto.randomBytes(6).toString('hex')}`,
      username,
      displayName: params.displayName.trim() || 'SOC Administrator',
      role: 'admin',
      createdAt: nowIso,
      disabled: false,
      passwordHash: hashPassword(params.password),
    };

    this.data.users.push(adminUser);
    this.data.claimedAt = nowIso;
    this.save();

    const token = this.issueSession(adminUser);
    return { user: toPublicUser(adminUser), token };
  }

  authenticate(
    usernameInput: string,
    passwordInput: string,
  ): { user: AuthUser; token: string } | null {
    const username = usernameInput.trim().toLowerCase();
    if (!username || !passwordInput) return null;

    // Configured env ADMIN_BOOTSTRAP_PASSCODE always overrides claimed fallback for "admin"
    if (this.isEnvPasscodeConfigured() && username === 'admin') {
      const envPasscode = process.env.ADMIN_BOOTSTRAP_PASSCODE!.trim();
      if (constantTimeEqualString(passwordInput, envPasscode)) {
        const envAdmin: AuthUser = {
          id: 'usr-env-admin',
          username: 'admin',
          displayName: 'Platform Admin (Env)',
          role: 'admin',
          createdAt: new Date().toISOString(),
          disabled: false,
        };
        const token = this.issueSession(envAdmin);
        return { user: envAdmin, token };
      }
      return null;
    }

    const user = this.data.users.find((u) => u.username === username);
    if (!user || user.disabled) return null;
    if (!verifyPassword(passwordInput, user.passwordHash)) return null;

    const token = this.issueSession(user);
    return { user: toPublicUser(user), token };
  }

  private issueSession(user: AuthUser): string {
    const now = Date.now();
    const sid = crypto.randomBytes(16).toString('hex');
    const exp = now + SESSION_TTL_MS;
    this.sessions.set(sid, {
      sid,
      userId: user.id,
      role: user.role,
      createdAtMs: now,
      expiresAtMs: exp,
    });
    return signSessionToken({ sid, uid: user.id, role: user.role, exp }, this.sessionSecret);
  }

  verifyBearerToken(authHeader: string | undefined): { user: AuthUser; sid: string } | null {
    if (!authHeader || !authHeader.startsWith('Bearer ')) return null;
    const token = authHeader.slice(7).trim();
    const payload = verifySessionToken(token, this.sessionSecret);
    if (!payload) return null;

    const session = this.sessions.get(payload.sid);
    if (!session || session.userId !== payload.uid || session.expiresAtMs <= Date.now()) {
      if (session) this.sessions.delete(payload.sid);
      return null;
    }

    if (payload.uid === 'usr-env-admin') {
      if (!this.isEnvPasscodeConfigured()) {
        this.sessions.delete(payload.sid);
        return null;
      }
      return {
        sid: payload.sid,
        user: {
          id: 'usr-env-admin',
          username: 'admin',
          displayName: 'Platform Admin (Env)',
          role: 'admin',
          createdAt: new Date(session.createdAtMs).toISOString(),
          disabled: false,
        },
      };
    }

    const stored = this.data.users.find((u) => u.id === payload.uid);
    if (!stored || stored.disabled) {
      this.sessions.delete(payload.sid);
      return null;
    }

    return { sid: payload.sid, user: toPublicUser(stored) };
  }

  revokeSession(sid: string): void {
    this.sessions.delete(sid);
  }

  listUsers(): AuthUser[] {
    return this.data.users.map(toPublicUser);
  }

  createUser(params: {
    username: string;
    displayName: string;
    password: string;
    role: UserRole;
  }): { user: AuthUser } | { error: string; status: number } {
    const username = params.username.trim().toLowerCase();
    if (!isValidUsername(username)) {
      return {
        status: 400,
        error: 'ชื่อผู้ใช้ต้องเป็นตัวอักษรภาษาอังกฤษ ตัวเลข . _ - ความยาว 3–32 ตัว',
      };
    }
    if (username === 'admin' && this.isEnvPasscodeConfigured()) {
      return { status: 409, error: 'ชื่อผู้ใช้ admin ถูกจองไว้โดยการตั้งค่าเซิร์ฟเวอร์' };
    }
    if (this.data.users.some((u) => u.username === username)) {
      return { status: 409, error: 'ชื่อผู้ใช้นี้มีอยู่ในระบบแล้ว' };
    }
    const pwErr = validatePasswordStrength(params.password);
    if (pwErr) {
      return { status: 400, error: pwErr };
    }
    if (!['admin', 'analyst', 'viewer'].includes(params.role)) {
      return { status: 400, error: 'บทบาท (Role) ไม่ถูกต้อง' };
    }

    const user: StoredUser = {
      id: `usr-${crypto.randomBytes(6).toString('hex')}`,
      username,
      displayName: params.displayName.trim() || username,
      role: params.role,
      createdAt: new Date().toISOString(),
      disabled: false,
      passwordHash: hashPassword(params.password),
    };
    this.data.users.push(user);
    this.save();
    return { user: toPublicUser(user) };
  }

  updateUser(
    id: string,
    actorId: string,
    updates: { role?: UserRole; disabled?: boolean; displayName?: string },
  ): { user: AuthUser } | { error: string; status: number } {
    const user = this.data.users.find((u) => u.id === id);
    if (!user) {
      return { status: 404, error: 'ไม่พบบัญชีผู้ใช้ที่ระบุ' };
    }
    if (user.id === actorId && updates.disabled === true) {
      return { status: 400, error: 'ไม่สามารถปิดใช้งานบัญชีที่คุณกำลังล็อกอินอยู่ได้' };
    }
    if (user.id === actorId && updates.role && updates.role !== 'admin') {
      return { status: 400, error: 'ไม่สามารถลดสิทธิ์บัญชีผู้ดูแลที่คุณกำลังล็อกอินอยู่ได้' };
    }
    if (updates.role && ['admin', 'analyst', 'viewer'].includes(updates.role)) {
      user.role = updates.role;
    }
    if (typeof updates.disabled === 'boolean') {
      user.disabled = updates.disabled;
      if (updates.disabled) {
        // Revoke active sessions immediately for disabled users
        for (const [sid, s] of this.sessions.entries()) {
          if (s.userId === user.id) this.sessions.delete(sid);
        }
      }
    }
    if (typeof updates.displayName === 'string' && updates.displayName.trim()) {
      user.displayName = updates.displayName.trim().slice(0, 80);
    }

    // Prevent locking out last active admin if no env passcode
    if (!this.isEnvPasscodeConfigured() && !this.hasAdminUser()) {
      user.role = 'admin';
      user.disabled = false;
      return { status: 400, error: 'ระบบต้องมีบัญชี Admin ที่เปิดใช้งานอย่างน้อย 1 บัญชี' };
    }

    this.save();
    return { user: toPublicUser(user) };
  }
}
