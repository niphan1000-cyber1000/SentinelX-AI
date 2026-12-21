import test from 'node:test';
import assert from 'node:assert/strict';
import {
  createChainedAuditEntry,
  hasPermission,
  hashPassword,
  signSessionToken,
  SlidingWindowRateLimiter,
  verifyAuditChain,
  verifyPassword,
  verifySessionToken,
} from './securityGuard';
import type { AuditAction } from '../types/security';

test('scrypt password hashing verifies correct password and rejects wrong password', () => {
  const hash = hashPassword('Sup3rStrong!Pass');
  assert.ok(hash.startsWith('scrypt$'));
  assert.equal(verifyPassword('Sup3rStrong!Pass', hash), true);
  assert.equal(verifyPassword('wrong-password', hash), false);
  assert.equal(verifyPassword('', hash), false);
});

test('HMAC session token validates authentic token, rejects tampering and expiry', () => {
  const secret = 'test-signing-secret-1234567890';
  const now = 1_700_000_000_000;
  const token = signSessionToken(
    { sid: 's1', uid: 'u1', role: 'analyst', exp: now + 60_000 },
    secret,
  );

  const valid = verifySessionToken(token, secret, now + 1000);
  assert.equal(valid?.uid, 'u1');
  assert.equal(valid?.role, 'analyst');

  // Expired token
  assert.equal(verifySessionToken(token, secret, now + 120_000), null);
  // Wrong secret
  assert.equal(verifySessionToken(token, 'other-secret-1234567890', now + 1000), null);
  // Tampered payload
  const [, sig] = token.split('.');
  const fakePayload = Buffer.from(
    JSON.stringify({ sid: 's1', uid: 'u1', role: 'admin', exp: now + 60_000 }),
  ).toString('base64url');
  assert.equal(verifySessionToken(`${fakePayload}.${sig}`, secret, now + 1000), null);
});

test('RBAC permission matrix enforces admin, analyst, and viewer boundaries', () => {
  assert.equal(hasPermission('admin', 'users:manage'), true);
  assert.equal(hasPermission('admin', 'state:reset'), true);

  assert.equal(hasPermission('analyst', 'firewall:write'), true);
  assert.equal(hasPermission('analyst', 'edr:respond'), true);
  assert.equal(hasPermission('analyst', 'users:manage'), false);
  assert.equal(hasPermission('analyst', 'state:reset'), false);

  assert.equal(hasPermission('viewer', 'state:read'), true);
  assert.equal(hasPermission('viewer', 'firewall:simulate'), true);
  assert.equal(hasPermission('viewer', 'firewall:write'), false);
  assert.equal(hasPermission('viewer', 'edr:respond'), false);
  assert.equal(hasPermission('viewer', 'ai:analyze'), false);
});

test('SlidingWindowRateLimiter blocks bursts and resets after window', () => {
  const limiter = new SlidingWindowRateLimiter(3, 10_000);
  assert.equal(limiter.check('ip1', 1000).allowed, true);
  assert.equal(limiter.check('ip1', 2000).allowed, true);
  assert.equal(limiter.check('ip1', 3000).allowed, true);
  const blocked = limiter.check('ip1', 4000);
  assert.equal(blocked.allowed, false);
  assert.ok(blocked.retryAfterSeconds >= 1);
  // Different key unaffected
  assert.equal(limiter.check('ip2', 4000).allowed, true);
  // Allowed again after window slides past oldest entry
  assert.equal(limiter.check('ip1', 11_500).allowed, true);
});

test('SHA-256 hash-chained audit trail validates intact chain and catches tampering', () => {
  const entries: AuditAction[] = [];
  const e1 = createChainedAuditEntry({
    previousEntries: entries,
    timestamp: '10:00:00',
    actor: 'Admin',
    actorRole: 'admin',
    category: 'Auth',
    action: 'Login',
    target: 'admin',
  });
  entries.unshift(e1);
  const e2 = createChainedAuditEntry({
    previousEntries: entries,
    timestamp: '10:01:00',
    actor: 'Analyst',
    actorRole: 'analyst',
    category: 'Firewall',
    action: 'Create rule',
    target: 'fw-999',
  });
  entries.unshift(e2);

  assert.equal(verifyAuditChain(entries).chainValid, true);
  assert.equal(verifyAuditChain(entries).verifiedCount, 2);

  // Tamper with older record
  const tampered = entries.map((e, idx) =>
    idx === 1 ? { ...e, action: 'Tampered action' } : e,
  );
  const check = verifyAuditChain(tampered);
  assert.equal(check.chainValid, false);
  assert.equal(check.brokenAtId, e1.id);
});
