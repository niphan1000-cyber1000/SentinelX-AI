import crypto from 'crypto';
import fs from 'fs';
import path from 'path';
import type {
  AuditAction,
  AuditCategory,
  AuditCheckpoint,
  AuditVerificationResponse,
  UserRole,
} from '../types/security';
import { computeAuditHash } from './securityGuard';

const GENESIS_HASH = '0'.repeat(64);

function isBlockedPrivateHost(hostname: string): boolean {
  const host = hostname.toLowerCase().replace(/^\[|\]$/g, '');
  if (
    host === 'localhost' ||
    host === '::1' ||
    host === '0.0.0.0' ||
    host.endsWith('.local') ||
    host.endsWith('.internal')
  ) {
    return true;
  }
  const m = host.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
  if (!m) return false;
  const [a, b] = [Number(m[1]), Number(m[2])];
  if (a === 127 || a === 10 || a === 0) return true;
  if (a === 169 && b === 254) return true;
  if (a === 172 && b >= 16 && b <= 31) return true;
  if (a === 192 && b === 168) return true;
  return false;
}

export function validateExternalAnchorUrl(rawUrl: string | undefined): string | null {
  if (!rawUrl || !rawUrl.trim()) return null;
  try {
    const parsed = new URL(rawUrl.trim());
    if (parsed.protocol !== 'https:') return null;
    if (isBlockedPrivateHost(parsed.hostname)) return null;
    return parsed.toString();
  } catch {
    return null;
  }
}

export interface AppendLedgerInput {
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
}

/**
 * Append-only NDJSON audit ledger with SHA-256 hash chaining and a separate checkpoint anchor file.
 * Entries are never truncated on normal operations or demo state resets, and any deletion,
 * truncation, or payload modification is detected during verify().
 */
export class AuditLedger {
  private readonly ledgerFile: string;
  private readonly checkpointFile: string;
  private readonly externalAnchorUrl: string | null;
  private lastSeq = 0;
  private lastId = '';
  private lastHash = GENESIS_HASH;

  constructor(dataDir: string, externalAnchorUrl?: string) {
    if (!fs.existsSync(dataDir)) {
      fs.mkdirSync(dataDir, { recursive: true });
    }
    this.ledgerFile = path.join(dataDir, 'sentinelx-audit.ndjson');
    this.checkpointFile = path.join(dataDir, 'sentinelx-audit-checkpoint.json');
    this.externalAnchorUrl = validateExternalAnchorUrl(
      externalAnchorUrl ?? process.env.AUDIT_CHECKPOINT_WEBHOOK_URL,
    );
    this.bootstrapTail();
  }

  hasExternalAnchor(): boolean {
    return this.externalAnchorUrl !== null;
  }

  private readAllRaw(): AuditAction[] {
    if (!fs.existsSync(this.ledgerFile)) return [];
    const content = fs.readFileSync(this.ledgerFile, 'utf-8');
    const lines = content
      .split('\n')
      .map((l) => l.trim())
      .filter(Boolean);
    const out: AuditAction[] = [];
    for (const line of lines) {
      out.push(JSON.parse(line) as AuditAction);
    }
    return out;
  }

  private bootstrapTail(): void {
    try {
      const entries = this.readAllRaw();
      if (entries.length > 0) {
        const last = entries[entries.length - 1];
        this.lastSeq = typeof last.seq === 'number' ? last.seq : entries.length;
        this.lastId = last.id;
        this.lastHash = last.hash ?? GENESIS_HASH;
      }
    } catch (err) {
      console.warn('AuditLedger tail read warning:', err);
    }
  }

  private writeCheckpoint(entry: AuditAction): AuditCheckpoint {
    const checkpoint: AuditCheckpoint = {
      seq: entry.seq ?? this.lastSeq,
      lastId: entry.id,
      lastHash: entry.hash ?? this.lastHash,
      updatedAt: new Date().toISOString(),
      externalAnchorConfigured: this.externalAnchorUrl !== null,
    };
    const tmp = `${this.checkpointFile}.tmp`;
    fs.writeFileSync(tmp, JSON.stringify(checkpoint, null, 2), 'utf-8');
    fs.renameSync(tmp, this.checkpointFile);

    // Best-effort non-blocking external hash checkpoint anchor (never blocks request path)
    if (this.externalAnchorUrl) {
      void fetch(this.externalAnchorUrl, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(checkpoint),
        signal: AbortSignal.timeout(4000),
      }).catch(() => {
        // Logged silently without leaking webhook URL or breaking operations
      });
    }

    return checkpoint;
  }

  append(input: AppendLedgerInput): AuditAction {
    const nextSeq = this.lastSeq + 1;
    const prevHash = this.lastHash;
    const base: Omit<AuditAction, 'hash'> = {
      id: `aud-${Date.now()}-${crypto.randomBytes(2).toString('hex')}`,
      seq: nextSeq,
      timestamp: input.timestamp,
      recordedAt: new Date().toISOString(),
      actor: input.actor,
      actorId: input.actorId,
      actorRole: input.actorRole,
      ipAddress: input.ipAddress,
      result: input.result ?? 'success',
      mode: input.mode ?? 'console',
      action: input.action,
      target: input.target,
      details: input.details,
      category: input.category,
      prevHash,
    };
    const entry: AuditAction = {
      ...base,
      hash: computeAuditHash(base, prevHash),
    };

    fs.appendFileSync(this.ledgerFile, `${JSON.stringify(entry)}\n`, 'utf-8');
    this.lastSeq = nextSeq;
    this.lastId = entry.id;
    this.lastHash = entry.hash!;
    this.writeCheckpoint(entry);
    return entry;
  }

  readCheckpoint(): AuditCheckpoint | null {
    try {
      if (!fs.existsSync(this.checkpointFile)) return null;
      return JSON.parse(fs.readFileSync(this.checkpointFile, 'utf-8')) as AuditCheckpoint;
    } catch {
      return null;
    }
  }

  recent(limit = 100): AuditAction[] {
    try {
      const all = this.readAllRaw();
      return all.slice(-limit).reverse();
    } catch {
      return [];
    }
  }

  verify(recentLimit = 100): AuditVerificationResponse {
    const checkpoint = this.readCheckpoint();
    let all: AuditAction[] = [];
    try {
      all = this.readAllRaw();
    } catch {
      return {
        entries: [],
        chainValid: false,
        verifiedCount: 0,
        totalEntries: 0,
        checkpointMatched: false,
        checkpoint,
        brokenAtId: 'corrupted-ndjson',
      };
    }

    if (all.length === 0) {
      const checkpointMatched = checkpoint === null;
      return {
        entries: [],
        chainValid: checkpointMatched,
        verifiedCount: 0,
        totalEntries: 0,
        checkpointMatched,
        checkpoint,
        brokenAtId: checkpointMatched ? null : 'missing-ledger-entries',
      };
    }

    let expectedPrev = GENESIS_HASH;
    for (let i = 0; i < all.length; i += 1) {
      const current = all[i];
      const expectedSeq = i + 1;
      if (current.seq !== undefined && current.seq !== expectedSeq) {
        return {
          entries: all.slice(-recentLimit).reverse(),
          chainValid: false,
          verifiedCount: i,
          totalEntries: all.length,
          checkpointMatched: false,
          checkpoint,
          brokenAtId: current.id,
        };
      }
      if ((current.prevHash ?? '') !== expectedPrev) {
        return {
          entries: all.slice(-recentLimit).reverse(),
          chainValid: false,
          verifiedCount: i,
          totalEntries: all.length,
          checkpointMatched: false,
          checkpoint,
          brokenAtId: current.id,
        };
      }
      const { hash: actualHash, ...rest } = current;
      const recomputed = computeAuditHash(rest, expectedPrev);
      if (recomputed !== actualHash) {
        return {
          entries: all.slice(-recentLimit).reverse(),
          chainValid: false,
          verifiedCount: i,
          totalEntries: all.length,
          checkpointMatched: false,
          checkpoint,
          brokenAtId: current.id,
        };
      }
      expectedPrev = actualHash!;
    }

    const tail = all[all.length - 1];
    const checkpointMatched =
      checkpoint === null
        ? true
        : checkpoint.seq === all.length &&
          checkpoint.lastId === tail.id &&
          checkpoint.lastHash === tail.hash;

    return {
      entries: all.slice(-recentLimit).reverse(),
      chainValid: checkpointMatched,
      verifiedCount: all.length,
      totalEntries: all.length,
      checkpointMatched,
      checkpoint,
      brokenAtId: checkpointMatched ? null : 'checkpoint-mismatch',
    };
  }
}
