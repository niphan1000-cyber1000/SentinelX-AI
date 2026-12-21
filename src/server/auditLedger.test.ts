import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'fs';
import os from 'os';
import path from 'path';
import { AuditLedger, validateExternalAnchorUrl } from './auditLedger';

function makeTempDir() {
  return fs.mkdtempSync(path.join(os.tmpdir(), 'sentinelx-audit-'));
}

test('AuditLedger persists append-only NDJSON entries with monotonic seq and valid checkpoint', () => {
  const dir = makeTempDir();
  try {
    const ledger = new AuditLedger(dir);
    ledger.append({
      timestamp: '2026-12-20 10:00:00',
      actor: 'admin',
      actorRole: 'admin',
      ipAddress: '127.0.0.1',
      result: 'success',
      mode: 'security',
      category: 'Auth',
      action: 'Initial setup',
      target: 'auth:setup',
    });
    ledger.append({
      timestamp: '2026-12-20 10:01:00',
      actor: 'analyst01',
      actorRole: 'analyst',
      ipAddress: '127.0.0.1',
      result: 'success',
      mode: 'simulation',
      category: 'Firewall',
      action: 'Created rule',
      target: 'fw-101',
    });

    // Reload from disk to ensure persistence across restarts
    const reloaded = new AuditLedger(dir);
    const verified = reloaded.verify(10);
    assert.equal(verified.chainValid, true);
    assert.equal(verified.checkpointMatched, true);
    assert.equal(verified.totalEntries, 2);
    assert.equal(verified.verifiedCount, 2);
    assert.equal(verified.checkpoint?.seq, 2);
    assert.equal(verified.entries[0].seq, 2);
    assert.equal(verified.entries[1].seq, 1);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('AuditLedger detects payload tampering in existing NDJSON line', () => {
  const dir = makeTempDir();
  try {
    const ledger = new AuditLedger(dir);
    const first = ledger.append({
      timestamp: '2026-12-20 10:00:00',
      actor: 'admin',
      actorRole: 'admin',
      category: 'Firewall',
      action: 'Block IP',
      target: '203.0.113.10',
    });
    ledger.append({
      timestamp: '2026-12-20 10:01:00',
      actor: 'admin',
      actorRole: 'admin',
      category: 'EDR',
      action: 'Isolate endpoint',
      target: 'ep-01',
    });

    const ledgerPath = path.join(dir, 'sentinelx-audit.ndjson');
    const tampered = fs
      .readFileSync(ledgerPath, 'utf-8')
      .replace('203.0.113.10', '198.51.100.99');
    fs.writeFileSync(ledgerPath, tampered, 'utf-8');

    const result = ledger.verify();
    assert.equal(result.chainValid, false);
    assert.equal(result.checkpointMatched, false);
    assert.equal(result.brokenAtId, first.id);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('AuditLedger detects tail deletion / truncation via separate checkpoint anchor', () => {
  const dir = makeTempDir();
  try {
    const ledger = new AuditLedger(dir);
    ledger.append({
      timestamp: '2026-12-20 10:00:00',
      actor: 'admin',
      actorRole: 'admin',
      category: 'Auth',
      action: 'Login',
      target: 'admin',
    });
    ledger.append({
      timestamp: '2026-12-20 10:01:00',
      actor: 'admin',
      actorRole: 'admin',
      category: 'Security',
      action: 'State reset',
      target: 'state:reset',
    });

    const ledgerPath = path.join(dir, 'sentinelx-audit.ndjson');
    const lines = fs.readFileSync(ledgerPath, 'utf-8').trim().split('\n');
    // Drop the last entry while keeping line 1 hash-valid internally
    fs.writeFileSync(ledgerPath, `${lines[0]}\n`, 'utf-8');

    const result = ledger.verify();
    assert.equal(result.chainValid, false);
    assert.equal(result.checkpointMatched, false);
    assert.equal(result.brokenAtId, 'checkpoint-mismatch');
    assert.equal(result.totalEntries, 1);
    assert.equal(result.checkpoint?.seq, 2);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('AuditLedger detects missing first line (seq/prevHash gap)', () => {
  const dir = makeTempDir();
  try {
    const ledger = new AuditLedger(dir);
    ledger.append({
      timestamp: '2026-12-20 10:00:00',
      actor: 'admin',
      actorRole: 'admin',
      category: 'Auth',
      action: 'Event 1',
      target: 't1',
    });
    const second = ledger.append({
      timestamp: '2026-12-20 10:01:00',
      actor: 'admin',
      actorRole: 'admin',
      category: 'Auth',
      action: 'Event 2',
      target: 't2',
    });

    const ledgerPath = path.join(dir, 'sentinelx-audit.ndjson');
    const lines = fs.readFileSync(ledgerPath, 'utf-8').trim().split('\n');
    fs.writeFileSync(ledgerPath, `${lines[1]}\n`, 'utf-8');

    const result = ledger.verify();
    assert.equal(result.chainValid, false);
    assert.equal(result.brokenAtId, second.id);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('validateExternalAnchorUrl enforces HTTPS and blocks private/loopback/metadata targets', () => {
  assert.equal(validateExternalAnchorUrl(undefined), null);
  assert.equal(validateExternalAnchorUrl(''), null);
  assert.equal(validateExternalAnchorUrl('http://audit.example.com/hook'), null);
  assert.equal(validateExternalAnchorUrl('https://localhost/hook'), null);
  assert.equal(validateExternalAnchorUrl('https://127.0.0.1/hook'), null);
  assert.equal(validateExternalAnchorUrl('https://[::1]/hook'), null);
  assert.equal(validateExternalAnchorUrl('https://169.254.169.254/latest/meta-data'), null);
  assert.equal(validateExternalAnchorUrl('https://10.0.0.5/hook'), null);
  assert.equal(validateExternalAnchorUrl('https://172.16.1.10/hook'), null);
  assert.equal(validateExternalAnchorUrl('https://192.168.1.50/hook'), null);
  assert.equal(validateExternalAnchorUrl('https://vault.internal/hook'), null);
  assert.equal(validateExternalAnchorUrl('https://siem.local/hook'), null);
  assert.equal(
    validateExternalAnchorUrl('https://audit-anchor.example.com/v1/checkpoint'),
    'https://audit-anchor.example.com/v1/checkpoint',
  );
});
