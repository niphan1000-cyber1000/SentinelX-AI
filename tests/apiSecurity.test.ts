import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'fs';
import os from 'os';
import path from 'path';
import type { Server } from 'http';
import { createSentinelXApp } from '../src/server/createApp';

async function startTempServer(opts?: {
  authRateLimitMax?: number;
  sessionSecret?: string;
  isProduction?: boolean;
  enforceProductionConfig?: boolean;
  trustProxy?: boolean | number | string;
}) {
  const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'sentinelx-test-'));
  const { app } = createSentinelXApp({
    dataDir: tempDir,
    sessionSecret: opts?.sessionSecret ?? 'integration-test-secret-0123456789abcdef',
    isProduction: opts?.isProduction,
    enforceProductionConfig: opts?.enforceProductionConfig,
    trustProxy: opts?.trustProxy,
    authRateLimitMax: opts?.authRateLimitMax ?? 50,
    apiRateLimitMax: 200,
    aiRateLimitMax: 20,
  });

  const server = await new Promise<Server>((resolve) => {
    const s = app.listen(0, '127.0.0.1', () => resolve(s));
  });
  const addr = server.address();
  assert.ok(addr && typeof addr === 'object');
  const baseUrl = `http://127.0.0.1:${addr.port}`;

  const cleanup = async () => {
    await new Promise<void>((resolve) => server.close(() => resolve()));
    fs.rmSync(tempDir, { recursive: true, force: true });
  };

  return { baseUrl, cleanup };
}

test('R0.2 API security matrix: auth, setup lock, RBAC, validation, audit chain, logout', async () => {
  const { baseUrl, cleanup } = await startTempServer();
  try {
    // 1. Unauthenticated access must return 401
    for (const [method, endpoint] of [
      ['GET', '/api/state'],
      ['GET', '/api/audit'],
      ['POST', '/api/firewall/rules'],
      ['POST', '/api/endpoints/ep-01/isolate'],
      ['POST', '/api/ai/triage'],
      ['POST', '/api/state/reset'],
    ] as const) {
      const res = await fetch(`${baseUrl}${endpoint}`, {
        method,
        headers: { 'Content-Type': 'application/json' },
        body: method === 'POST' ? '{}' : undefined,
      });
      assert.equal(res.status, 401, `Expected 401 for unauthenticated ${method} ${endpoint}`);
    }

    // 2. First-run setup required initially
    const statusRes = await fetch(`${baseUrl}/api/auth/status`);
    assert.equal(statusRes.status, 200);
    const status = await statusRes.json();
    assert.equal(status.setupRequired, true);

    // 3. Initial Admin setup succeeds and locks setup endpoint afterward
    const setupRes = await fetch(`${baseUrl}/api/auth/setup`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        username: 'rootadmin',
        displayName: 'Root Admin',
        password: 'AdminPassword!123',
      }),
    });
    assert.equal(setupRes.status, 201);
    const adminAuth = (await setupRes.json()) as { token: string };
    assert.ok(adminAuth.token);

    const secondSetupRes = await fetch(`${baseUrl}/api/auth/setup`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        username: 'attacker',
        displayName: 'Attacker',
        password: 'AttackerPassword!1',
      }),
    });
    assert.equal(secondSetupRes.status, 409);

    // 4. Wrong password rejected with 401
    const badLogin = await fetch(`${baseUrl}/api/auth/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ username: 'rootadmin', password: 'wrong' }),
    });
    assert.equal(badLogin.status, 401);

    // 5. Admin creates analyst & viewer users
    const createAnalyst = await fetch(`${baseUrl}/api/auth/users`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${adminAuth.token}`,
      },
      body: JSON.stringify({
        username: 'soc_analyst',
        displayName: 'SOC Analyst',
        password: 'AnalystPassword!1',
        role: 'analyst',
      }),
    });
    assert.equal(createAnalyst.status, 201);

    const createViewer = await fetch(`${baseUrl}/api/auth/users`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${adminAuth.token}`,
      },
      body: JSON.stringify({
        username: 'auditor',
        displayName: 'Security Auditor',
        password: 'ViewerPassword!1',
        role: 'viewer',
      }),
    });
    assert.equal(createViewer.status, 201);

    const analystToken = (
      (await (
        await fetch(`${baseUrl}/api/auth/login`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ username: 'soc_analyst', password: 'AnalystPassword!1' }),
        })
      ).json()) as { token: string }
    ).token;

    const viewerToken = (
      (await (
        await fetch(`${baseUrl}/api/auth/login`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ username: 'auditor', password: 'ViewerPassword!1' }),
        })
      ).json()) as { token: string }
    ).token;

    // 6. Viewer can read & simulate, but gets 403 on mutations and admin endpoints
    const viewerState = await fetch(`${baseUrl}/api/state`, {
      headers: { Authorization: `Bearer ${viewerToken}` },
    });
    assert.equal(viewerState.status, 200);
    const stateJson = await viewerState.json();
    assert.equal(stateJson.platformMode.firewallEnforcement, 'simulation');
    assert.equal(stateJson.platformMode.edrResponse, 'simulation');

    const viewerSim = await fetch(`${baseUrl}/api/firewall/simulate`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${viewerToken}`,
      },
      body: JSON.stringify({
        direction: 'inbound',
        sourceIp: '203.0.113.10',
        destinationIp: '10.10.10.12',
        port: 3389,
        protocol: 'TCP',
      }),
    });
    assert.equal(viewerSim.status, 200);

    const viewerRuleDeny = await fetch(`${baseUrl}/api/firewall/rules`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${viewerToken}`,
      },
      body: JSON.stringify({
        name: 'Viewer rule',
        action: 'block',
        direction: 'inbound',
        sourceIp: '1.2.3.4',
        destinationIp: 'any',
        port: '80',
        protocol: 'TCP',
      }),
    });
    assert.equal(viewerRuleDeny.status, 403);

    const viewerIsoDeny = await fetch(`${baseUrl}/api/endpoints/ep-01/isolate`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${viewerToken}`,
      },
      body: JSON.stringify({ isolate: true }),
    });
    assert.equal(viewerIsoDeny.status, 403);

    // 7. Analyst can create firewall rule & isolate simulation, denied reset/user-admin
    const analystRule = await fetch(`${baseUrl}/api/firewall/rules`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${analystToken}`,
      },
      body: JSON.stringify({
        name: 'Block Test IP',
        action: 'block',
        direction: 'inbound',
        sourceIp: '198.51.100.200',
        destinationIp: 'any',
        port: '443',
        protocol: 'TCP',
      }),
    });
    assert.equal(analystRule.status, 201);

    const analystBadPid = await fetch(`${baseUrl}/api/endpoints/ep-01/processes/abc/kill`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${analystToken}` },
    });
    assert.equal(analystBadPid.status, 400);

    const analystResetDeny = await fetch(`${baseUrl}/api/state/reset`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${analystToken}` },
    });
    assert.equal(analystResetDeny.status, 403);

    const analystUsersDeny = await fetch(`${baseUrl}/api/auth/users`, {
      headers: { Authorization: `Bearer ${analystToken}` },
    });
    assert.equal(analystUsersDeny.status, 403);

    // 8. Audit chain verification passes and records denied RBAC attempts
    const auditRes = await fetch(`${baseUrl}/api/audit`, {
      headers: { Authorization: `Bearer ${adminAuth.token}` },
    });
    assert.equal(auditRes.status, 200);
    const audit = await auditRes.json();
    assert.equal(audit.chainValid, true);
    assert.ok(audit.verifiedCount >= 6);
    assert.ok(
      audit.entries.some((e: { result?: string }) => e.result === 'denied'),
      'Expected audit log to record RBAC denials',
    );

    // 9. Logout revokes session token immediately
    const logoutRes = await fetch(`${baseUrl}/api/auth/logout`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${analystToken}` },
    });
    assert.equal(logoutRes.status, 200);

    const revokedCheck = await fetch(`${baseUrl}/api/state`, {
      headers: { Authorization: `Bearer ${analystToken}` },
    });
    assert.equal(revokedCheck.status, 401);
  } finally {
    await cleanup();
  }
});

test('Rate limiter enforces 429 on repeated auth attempts', async () => {
  const { baseUrl, cleanup } = await startTempServer({ authRateLimitMax: 3 });
  try {
    for (let i = 0; i < 3; i += 1) {
      const res = await fetch(`${baseUrl}/api/auth/login`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ username: 'admin', password: 'wrong' }),
      });
      assert.equal(res.status, 401);
    }
    const limited = await fetch(`${baseUrl}/api/auth/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ username: 'admin', password: 'wrong' }),
    });
    assert.equal(limited.status, 429);
    assert.ok(limited.headers.get('retry-after'));
  } finally {
    await cleanup();
  }
});

test('R0.2.1 production boot fails closed without strong SESSION_SECRET or ADMIN_BOOTSTRAP_PASSCODE', () => {
  const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'sentinelx-prod-fail-'));
  const prevPass = process.env.ADMIN_BOOTSTRAP_PASSCODE;
  try {
    delete process.env.ADMIN_BOOTSTRAP_PASSCODE;
    assert.throws(
      () =>
        createSentinelXApp({
          dataDir: tempDir,
          isProduction: true,
          sessionSecret: 'too-short',
        }),
      /SESSION_SECRET/,
    );
    assert.throws(
      () =>
        createSentinelXApp({
          dataDir: tempDir,
          isProduction: true,
          sessionSecret: 'production-secret-key-with-at-least-32-chars',
        }),
      /ADMIN_BOOTSTRAP_PASSCODE/,
    );
  } finally {
    if (prevPass !== undefined) process.env.ADMIN_BOOTSTRAP_PASSCODE = prevPass;
    fs.rmSync(tempDir, { recursive: true, force: true });
  }
});

test('R0.2.1 production HTTP setup endpoint returns 403 and status reports productionSetupLocked', async () => {
  const prevPass = process.env.ADMIN_BOOTSTRAP_PASSCODE;
  delete process.env.ADMIN_BOOTSTRAP_PASSCODE;
  const { baseUrl, cleanup } = await startTempServer({
    isProduction: true,
    enforceProductionConfig: false,
    sessionSecret: 'production-secret-key-with-at-least-32-chars',
  });
  try {
    const statusRes = await fetch(`${baseUrl}/api/auth/status`);
    assert.equal(statusRes.status, 200);
    const status = await statusRes.json();
    assert.equal(status.setupRequired, false);
    assert.equal(status.productionSetupLocked, true);

    const setupRes = await fetch(`${baseUrl}/api/auth/setup`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        username: 'attacker',
        displayName: 'Attacker',
        password: 'AttackerPassword!1',
      }),
    });
    assert.equal(setupRes.status, 403);
  } finally {
    await cleanup();
    if (prevPass !== undefined) process.env.ADMIN_BOOTSTRAP_PASSCODE = prevPass;
  }
});

test('R0.2.1 spoofed X-Forwarded-For does not bypass rate limiter when trustProxy is disabled', async () => {
  const { baseUrl, cleanup } = await startTempServer({
    authRateLimitMax: 2,
    trustProxy: false,
  });
  try {
    for (let i = 0; i < 2; i += 1) {
      const res = await fetch(`${baseUrl}/api/auth/login`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'X-Forwarded-For': `198.51.100.${i + 10}`,
        },
        body: JSON.stringify({ username: 'admin', password: 'wrong' }),
      });
      assert.equal(res.status, 401);
    }
    const limited = await fetch(`${baseUrl}/api/auth/login`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-Forwarded-For': '203.0.113.99',
      },
      body: JSON.stringify({ username: 'admin', password: 'wrong' }),
    });
    assert.equal(limited.status, 429);
  } finally {
    await cleanup();
  }
});

test('R0.2.1 health flags and immutable audit ledger preserved across state reset', async () => {
  const { baseUrl, cleanup } = await startTempServer({ trustProxy: false });
  try {
    const healthRes = await fetch(`${baseUrl}/api/health`);
    assert.equal(healthRes.status, 200);
    const health = await healthRes.json();
    assert.equal(health.release, 'R0.2.1-security-hardening');
    assert.equal(health.sessionMode, 'env-secret');
    assert.equal(health.trustProxyEnabled, false);
    assert.equal(health.auditAnchorConfigured, false);

    const setupRes = await fetch(`${baseUrl}/api/auth/setup`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        username: 'rootadmin',
        displayName: 'Root Admin',
        password: 'AdminPassword!123',
      }),
    });
    assert.equal(setupRes.status, 201);
    const { token } = (await setupRes.json()) as { token: string };

    // Perform a mutation before reset
    const ruleRes = await fetch(`${baseUrl}/api/firewall/rules`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${token}`,
      },
      body: JSON.stringify({
        name: 'Pre-reset rule',
        action: 'block',
        direction: 'inbound',
        sourceIp: '198.51.100.77',
        destinationIp: 'any',
        port: '22',
        protocol: 'TCP',
      }),
    });
    assert.equal(ruleRes.status, 201);

    const beforeAudit = await (
      await fetch(`${baseUrl}/api/audit`, {
        headers: { Authorization: `Bearer ${token}` },
      })
    ).json();
    assert.equal(beforeAudit.chainValid, true);
    assert.equal(beforeAudit.checkpointMatched, true);

    const resetRes = await fetch(`${baseUrl}/api/state/reset`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${token}` },
    });
    assert.equal(resetRes.status, 200);
    const resetState = await resetRes.json();
    assert.equal(resetState.platformMode.auditStorage, 'append-only-ndjson');

    const afterAudit = await (
      await fetch(`${baseUrl}/api/audit`, {
        headers: { Authorization: `Bearer ${token}` },
      })
    ).json();
    assert.equal(afterAudit.chainValid, true);
    assert.equal(afterAudit.checkpointMatched, true);
    assert.equal(afterAudit.totalEntries, beforeAudit.totalEntries + 1);
    assert.equal(afterAudit.checkpoint.seq, afterAudit.totalEntries);
  } finally {
    await cleanup();
  }
});
