import crypto from 'crypto';
import type { AuditAction, AuditCategory, UserRole } from '../types/security';

export type Permission =
  | 'state:read'
  | 'firewall:write'
  | 'firewall:simulate'
  | 'edr:respond'
  | 'incident:write'
  | 'ai:analyze'
  | 'audit:read'
  | 'users:manage'
  | 'state:reset';

export const ROLE_PERMISSIONS: Record<UserRole, readonly Permission[]> = {
  admin: [
    'state:read',
    'firewall:write',
    'firewall:simulate',
    'edr:respond',
    'incident:write',
    'ai:analyze',
    'audit:read',
    'users:manage',
    'state:reset',
  ],
  analyst: [
    'state:read',
    'firewall:write',
    'firewall:simulate',
    'edr:respond',
    'incident:write',
    'ai:analyze',
    'audit:read',
  ],
  viewer: ['state:read', 'firewall:simulate', 'audit:read'],
};

export function hasPermission(role: UserRole, permission: Permission): boolean {
  return ROLE_PERMISSIONS[role]?.includes(permission) ?? false;
}

// --- Password Hashing (scrypt + random per-user salt) ---

const SCRYPT_KEYLEN = 64;

export function hashPassword(password: string): string {
  const salt = crypto.randomBytes(16).toString('hex');
  const derived = crypto.scryptSync(password, salt, SCRYPT_KEYLEN).toString('hex');
  return `scrypt$${salt}$${derived}`;
}

export function verifyPassword(password: string, storedHash: string): boolean {
  if (!storedHash || !password) return false;
  const parts = storedHash.split('$');
  if (parts.length !== 3 || parts[0] !== 'scrypt') return false;
  const [, salt, hexDigest] = parts;
  if (!salt || !hexDigest) return false;

  try {
    const expected = Buffer.from(hexDigest, 'hex');
    const actual = crypto.scryptSync(password, salt, expected.length);
    if (expected.length !== actual.length) return false;
    return crypto.timingSafeEqual(expected, actual);
  } catch {
    return false;
  }
}

export function constantTimeEqualString(a: string, b: string): boolean {
  const bufA = Buffer.from(a, 'utf-8');
  const bufB = Buffer.from(b, 'utf-8');
  if (bufA.length !== bufB.length) return false;
  return crypto.timingSafeEqual(bufA, bufB);
}

// --- Signed Session Tokens (HMAC-SHA256, verified server-side + revocable registry) ---

export interface SessionTokenPayload {
  sid: string;
  uid: string;
  role: UserRole;
  exp: number; // unix ms
}

export function signSessionToken(payload: SessionTokenPayload, secret: string): string {
  const encoded = Buffer.from(JSON.stringify(payload), 'utf-8').toString('base64url');
  const sig = crypto.createHmac('sha256', secret).update(encoded).digest('base64url');
  return `${encoded}.${sig}`;
}

export function verifySessionToken(
  token: string,
  secret: string,
  nowMs: number = Date.now(),
): SessionTokenPayload | null {
  if (!token || typeof token !== 'string') return null;
  const parts = token.split('.');
  if (parts.length !== 2) return null;
  const [encoded, sig] = parts;
  if (!encoded || !sig) return null;

  const expectedSig = crypto.createHmac('sha256', secret).update(encoded).digest('base64url');
  if (!constantTimeEqualString(sig, expectedSig)) return null;

  try {
    const parsed = JSON.parse(Buffer.from(encoded, 'base64url').toString('utf-8')) as Partial<
      SessionTokenPayload
    >;
    if (
      typeof parsed.sid !== 'string' ||
      typeof parsed.uid !== 'string' ||
      (parsed.role !== 'admin' && parsed.role !== 'analyst' && parsed.role !== 'viewer') ||
      typeof parsed.exp !== 'number'
    ) {
      return null;
    }
    if (parsed.exp <= nowMs) return null;
    return parsed as SessionTokenPayload;
  } catch {
    return null;
  }
}

// --- Sliding-Window Rate Limiter ---

export interface RateLimitResult {
  allowed: boolean;
  remaining: number;
  retryAfterSeconds: number;
}

export class SlidingWindowRateLimiter {
  private readonly buckets = new Map<string, number[]>();

  constructor(
    private readonly maxRequests: number,
    private readonly windowMs: number,
  ) {}

  check(key: string, nowMs: number = Date.now()): RateLimitResult {
    const cutoff = nowMs - this.windowMs;
    const history = (this.buckets.get(key) ?? []).filter((ts) => ts > cutoff);

    if (history.length >= this.maxRequests) {
      const oldest = history[0] ?? nowMs;
      const retryAfterMs = Math.max(1000, oldest + this.windowMs - nowMs);
      this.buckets.set(key, history);
      return {
        allowed: false,
        remaining: 0,
        retryAfterSeconds: Math.ceil(retryAfterMs / 1000),
      };
    }

    history.push(nowMs);
    this.buckets.set(key, history);
    // Occasional pruning to avoid unbounded memory growth
    if (this.buckets.size > 2000) {
      for (const [k, list] of this.buckets.entries()) {
        if (list.every((ts) => ts <= cutoff)) {
          this.buckets.delete(k);
        }
      }
    }

    return {
      allowed: true,
      remaining: Math.max(0, this.maxRequests - history.length),
      retryAfterSeconds: 0,
    };
  }
}

// --- Tamper-Evident SHA-256 Hash-Chained Audit Log ---

const GENESIS_HASH = '0'.repeat(64);

export function computeAuditHash(entry: Omit<AuditAction, 'hash'>, prevHash: string): string {
  const canonical = JSON.stringify({
    id: entry.id,
    seq: entry.seq ?? 0,
    timestamp: entry.timestamp,
    recordedAt: entry.recordedAt ?? '',
    actor: entry.actor,
    actorId: entry.actorId ?? '',
    actorRole: entry.actorRole ?? '',
    ipAddress: entry.ipAddress ?? '',
    result: entry.result ?? 'success',
    mode: entry.mode ?? 'console',
    action: entry.action,
    target: entry.target,
    details: entry.details ?? '',
    category: entry.category,
    prevHash,
  });
  return crypto.createHash('sha256').update(canonical).digest('hex');
}

export function createChainedAuditEntry(params: {
  previousEntries: AuditAction[];
  timestamp: string;
  actor: string;
  actorId?: string;
  actorRole?: UserRole | 'system';
  ipAddress?: string;
  result?: 'success' | 'denied' | 'error';
  mode?: 'simulation' | 'console' | 'ai' | 'security';
  category: AuditCategory;
  action: string;
  target: string;
  details?: string;
}): AuditAction {
  const prevHash = params.previousEntries[0]?.hash || GENESIS_HASH;
  const base: Omit<AuditAction, 'hash'> = {
    id: `aud-${Date.now()}-${crypto.randomBytes(2).toString('hex')}`,
    timestamp: params.timestamp,
    recordedAt: new Date().toISOString(),
    actor: params.actor,
    actorId: params.actorId,
    actorRole: params.actorRole,
    ipAddress: params.ipAddress,
    result: params.result ?? 'success',
    mode: params.mode ?? 'console',
    action: params.action,
    target: params.target,
    details: params.details,
    category: params.category,
    prevHash,
  };
  return {
    ...base,
    hash: computeAuditHash(base, prevHash),
  };
}

export function verifyAuditChain(entriesNewestFirst: AuditAction[]): {
  chainValid: boolean;
  verifiedCount: number;
  brokenAtId: string | null;
} {
  // Only verify contiguous chained entries (from newest down to oldest chained entry)
  const chained = entriesNewestFirst.filter((e) => typeof e.hash === 'string' && e.hash.length > 0);
  if (chained.length === 0) {
    return { chainValid: true, verifiedCount: 0, brokenAtId: null };
  }

  for (let i = 0; i < chained.length; i += 1) {
    const current = chained[i];
    const older = chained[i + 1];
    const expectedPrev = current.prevHash ?? GENESIS_HASH;

    if (older && older.hash && expectedPrev !== older.hash) {
      return { chainValid: false, verifiedCount: i, brokenAtId: current.id };
    }

    const { hash: actualHash, ...rest } = current;
    const recomputed = computeAuditHash(rest, expectedPrev);
    if (recomputed !== actualHash) {
      return { chainValid: false, verifiedCount: i, brokenAtId: current.id };
    }
  }

  return { chainValid: true, verifiedCount: chained.length, brokenAtId: null };
}

// --- Input Validation Helpers ---

export function isValidUsername(username: string): boolean {
  return /^[a-zA-Z0-9._-]{3,32}$/.test(username);
}

export function validatePasswordStrength(password: string): string | null {
  if (typeof password !== 'string' || password.length < 8) {
    return 'รหัสผ่านต้องมีความยาวอย่างน้อย 8 ตัวอักษร';
  }
  if (password.length > 128) {
    return 'รหัสผ่านยาวเกิน 128 ตัวอักษร';
  }
  return null;
}

export function sanitizeSingleLine(value: unknown, maxLen: number): string {
  if (typeof value !== 'string') return '';
  return value.replace(/[\u0000-\u001f\u007f]/g, '').trim().slice(0, maxLen);
}
