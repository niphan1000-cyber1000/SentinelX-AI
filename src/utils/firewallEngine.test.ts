import test from 'node:test';
import assert from 'node:assert/strict';
import {
  evaluateTraffic,
  isValidIpOrCidr,
  isValidPortSpec,
  matchesIpOrCidr,
  matchesPort,
  validateFirewallRuleInput,
} from './firewallEngine';
import type { FirewallRule } from '../types/security';

const SAMPLE_RULES: FirewallRule[] = [
  {
    id: 'r1',
    name: 'Block C2',
    action: 'block',
    direction: 'outbound',
    sourceIp: 'any',
    destinationIp: '185.220.101.44',
    port: 'any',
    protocol: 'ANY',
    policyGroup: 'Threat Intel',
    priority: 1,
    enabled: true,
    hitCount: 0,
    updatedAt: '2026-12-20',
  },
  {
    id: 'r2',
    name: 'Allow Corp HTTPS',
    action: 'allow',
    direction: 'outbound',
    sourceIp: '10.10.0.0/16',
    destinationIp: 'any',
    port: '443',
    protocol: 'TCP',
    policyGroup: 'Default',
    priority: 2,
    enabled: true,
    hitCount: 0,
    updatedAt: '2026-12-20',
  },
  {
    id: 'r3',
    name: 'Disabled RDP Allow',
    action: 'allow',
    direction: 'inbound',
    sourceIp: 'any',
    destinationIp: '10.10.10.12',
    port: '3389',
    protocol: 'TCP',
    policyGroup: 'Temp',
    priority: 3,
    enabled: false,
    hitCount: 0,
    updatedAt: '2026-12-20',
  },
];

test('isValidIpOrCidr validates IPv4, CIDR, and wildcards', () => {
  assert.equal(isValidIpOrCidr('10.10.0.0/16'), true);
  assert.equal(isValidIpOrCidr('192.168.1.5'), true);
  assert.equal(isValidIpOrCidr('any'), true);
  assert.equal(isValidIpOrCidr('*'), true);
  assert.equal(isValidIpOrCidr('999.0.0.1'), false);
  assert.equal(isValidIpOrCidr('10.0.0.0/33'), false);
  assert.equal(isValidIpOrCidr(''), false);
});

test('isValidPortSpec validates single port, range, and wildcard', () => {
  assert.equal(isValidPortSpec('443'), true);
  assert.equal(isValidPortSpec('8000-8080'), true);
  assert.equal(isValidPortSpec('any'), true);
  assert.equal(isValidPortSpec('0'), false);
  assert.equal(isValidPortSpec('70000'), false);
  assert.equal(isValidPortSpec('9000-8000'), false);
});

test('matchesIpOrCidr handles CIDR subnets accurately', () => {
  assert.equal(matchesIpOrCidr('10.10.20.14', '10.10.0.0/16'), true);
  assert.equal(matchesIpOrCidr('10.11.20.14', '10.10.0.0/16'), false);
  assert.equal(matchesIpOrCidr('185.220.101.44', '185.220.101.44'), true);
  assert.equal(matchesIpOrCidr('185.220.101.45', '185.220.101.44'), false);
});

test('matchesPort handles exact ports and ranges', () => {
  assert.equal(matchesPort(443, '443'), true);
  assert.equal(matchesPort(444, '443'), false);
  assert.equal(matchesPort(8042, '8000-8080'), true);
  assert.equal(matchesPort(9000, '8000-8080'), false);
});

test('evaluateTraffic enforces first-match priority and skips disabled rules', () => {
  const c2Res = evaluateTraffic(SAMPLE_RULES, {
    direction: 'outbound',
    sourceIp: '10.10.20.14',
    destinationIp: '185.220.101.44',
    port: 443,
    protocol: 'TCP',
  });
  assert.equal(c2Res.action, 'block');
  assert.equal(c2Res.matchedRule?.id, 'r1');

  const webRes = evaluateTraffic(SAMPLE_RULES, {
    direction: 'outbound',
    sourceIp: '10.10.20.14',
    destinationIp: '172.217.194.94',
    port: 443,
    protocol: 'TCP',
  });
  assert.equal(webRes.action, 'allow');
  assert.equal(webRes.matchedRule?.id, 'r2');

  const rdpRes = evaluateTraffic(SAMPLE_RULES, {
    direction: 'inbound',
    sourceIp: '203.0.113.45',
    destinationIp: '10.10.10.12',
    port: 3389,
    protocol: 'TCP',
  });
  assert.equal(rdpRes.action, 'block');
  assert.equal(rdpRes.matchedRule, null);
});

test('validateFirewallRuleInput rejects invalid entries', () => {
  const bad = validateFirewallRuleInput({
    name: 'x',
    action: 'block',
    direction: 'inbound',
    sourceIp: 'bad-ip',
    destinationIp: '10.0.0.1',
    port: '99999',
    protocol: 'TCP',
    policyGroup: '',
  });
  assert.equal(bad.valid, false);
  assert.ok(bad.errors.name);
  assert.ok(bad.errors.sourceIp);
  assert.ok(bad.errors.port);
  assert.ok(bad.errors.policyGroup);
});
