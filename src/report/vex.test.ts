import { describe, expect, it } from 'vitest';
import type { Finding, ScanReport, Vulnerability } from '../types.js';
import { toOpenVex, toPurl } from './vex.js';

function vulnerability(overrides: Partial<Vulnerability>): Vulnerability {
  return {
    id: 'GHSA-test-0000-0000',
    aliases: [],
    summary: 'test advisory',
    severity: 'HIGH',
    fixedVersions: ['1.2.3'],
    references: [],
    malicious: false,
    inKev: false,
    kevRansomware: false,
    symbols: [],
    symbolSource: 'none',
    symbolReachability: 'unknown',
    riskScore: 0,
    priority: 'none',
    ...overrides,
  };
}

function finding(overrides: Partial<Finding>): Finding {
  return {
    package: 'lodash',
    version: '4.17.20',
    dev: false,
    reachability: 'reachable_package',
    importedBy: ['src/app.js'],
    vulnerableSymbols: [],
    symbolSource: 'none',
    functionReachability: 'unknown',
    evidence: [],
    vulnerabilities: [vulnerability({})],
    priority: 'none',
    riskScore: 0,
    malwareSignals: [],
    ...overrides,
  };
}

function report(findings: Finding[]): ScanReport {
  return {
    schemaVersion: '0.4.0',
    generatedAt: '2026-11-28T00:00:00.000Z',
    project: { path: 'D:/demo', lockfile: 'D:/demo/package-lock.json', packageCount: 1 },
    summary: {
      dependencies: 1,
      vulnerable: findings.length,
      reachable: 0,
      notImported: 0,
      unknown: 0,
      functionReachable: 0,
      critical: 0,
      kev: 0,
      malicious: 0,
      epssHigh: 0,
    },
    findings,
    warnings: [],
  };
}

describe('toOpenVex', () => {
  it('emits not_affected for packages that are never imported', () => {
    const vex = toOpenVex(
      report([
        finding({
          reachability: 'not_imported',
          functionReachability: 'not_called',
          vulnerabilities: [vulnerability({ symbolReachability: 'not_called' })],
        }),
      ]),
    ) as { statements: Array<Record<string, unknown>> };

    expect(vex.statements).toHaveLength(1);
    expect(vex.statements[0].status).toBe('not_affected');
    expect(vex.statements[0].justification).toBe('vulnerable_code_not_in_execute_path');
  });

  it('emits affected with an action statement when the function is reachable', () => {
    const vex = toOpenVex(
      report([
        finding({
          functionReachability: 'reachable_function',
          vulnerabilities: [vulnerability({ symbolReachability: 'reachable_function', epss: 0.3 })],
        }),
      ]),
    ) as { statements: Array<Record<string, unknown>> };

    expect(vex.statements[0].status).toBe('affected');
    expect(vex.statements[0].action_statement).toContain('1.2.3');
    expect(vex.statements[0].impact_statement).toContain('EPSS');
  });

  it('encodes scoped packages as purls', () => {
    expect(toPurl('@scope/pkg', '1.0.0')).toBe('pkg:npm/%40scope/pkg@1.0.0');
    expect(toPurl('lodash', '4.17.21')).toBe('pkg:npm/lodash@4.17.21');
  });
});
