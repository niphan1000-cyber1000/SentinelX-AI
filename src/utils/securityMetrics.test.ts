import test from 'node:test';
import assert from 'node:assert/strict';
import { createInitialSecurityState } from '../fixtures/seedData';
import {
  computeDashboardMetrics,
  computeGlobalThreatLevel,
  computeSystemIntegrity,
  formatCompactNumber,
  recalculateEndpointRisk,
} from './securityMetrics';
import { buildArchitecturePlan } from './architectureConfig';

test('computeDashboardMetrics aggregates counts accurately from seed state', () => {
  const state = createInitialSecurityState();
  const metrics = computeDashboardMetrics(state.endpoints, state.firewallRules, state.incidents);

  assert.equal(metrics.totalEndpoints, 6);
  assert.equal(metrics.isolatedEndpoints, 1);
  assert.equal(metrics.onlineEndpoints, 5);
  assert.equal(metrics.activeFirewallRules, 7);
  assert.equal(metrics.blockRulesCount, 4);
  assert.equal(metrics.openIncidents, 3);
  assert.equal(metrics.criticalIncidents, 1);
});

test('recalculateEndpointRisk drops after killing malicious processes and isolating host', () => {
  const state = createInitialSecurityState();
  const target = structuredClone(state.endpoints.find((e) => e.id === 'ep-01')!);
  const initialRisk = recalculateEndpointRisk(target).riskScore;

  target.processes.forEach((p) => {
    if (p.risk === 'malicious') p.status = 'terminated';
  });
  const afterKillRisk = recalculateEndpointRisk(target).riskScore;
  assert.ok(afterKillRisk < initialRisk, 'Risk score must drop after killing malicious processes');

  target.status = 'isolated';
  const afterIsolateRisk = recalculateEndpointRisk(target).riskScore;
  assert.ok(afterIsolateRisk <= afterKillRisk, 'Risk score must decrease further when isolated');
});

test('buildArchitecturePlan adapts stack and roadmap to configuration', () => {
  const enterpriseUnified = buildArchitecturePlan({
    scope: 'unified',
    osSupport: 'windows-linux-network',
    deployment: 'hybrid',
    tier: 'enterprise',
  });
  assert.equal(enterpriseUnified.complexityLabel, 'สูงมาก (Enterprise Grade)');
  assert.equal(enterpriseUnified.roadmap.length, 7);
  assert.ok(enterpriseUnified.stack.some((s) => s.technology.includes('FortiOS')));

  const mvpWin = buildArchitecturePlan({
    scope: 'edr',
    osSupport: 'windows',
    deployment: 'cloud',
    tier: 'mvp',
  });
  assert.equal(mvpWin.complexityLabel, 'เหมาะสมสำหรับต้นแบบ (Focused MVP)');
  assert.ok(mvpWin.coreModules.some((m) => m.includes('EDR')));
});

test('formatCompactNumber formats thousands and millions cleanly', () => {
  assert.equal(formatCompactNumber(540), '540');
  assert.equal(formatCompactNumber(12500), '12.5K');
  assert.equal(formatCompactNumber(2300000), '2.3M');
});

test('computeSystemIntegrity returns bounded score and active status flags', () => {
  const state = createInitialSecurityState();
  const integrity = computeSystemIntegrity(state.endpoints, state.firewallRules, state.incidents);
  assert.ok(integrity.score >= 42 && integrity.score <= 99);
  assert.equal(integrity.wafStatus, 'Active');
  assert.equal(integrity.edrStatus, 'Connected');
  assert.equal(integrity.ipsStatus, 'Enabled');
});

test('computeGlobalThreatLevel escalates when critical incidents are open', () => {
  const state = createInitialSecurityState();
  const threat = computeGlobalThreatLevel(state.incidents, state.endpoints);
  assert.equal(threat.label, 'Elevated');
  assert.equal(threat.tone, 'elevated');

  const resolvedIncidents = state.incidents.map((i) => ({ ...i, status: 'resolved' as const }));
  const calmThreat = computeGlobalThreatLevel(resolvedIncidents, state.endpoints);
  assert.equal(calmThreat.label, 'Guarded');
  assert.equal(calmThreat.tone, 'guarded');
});
