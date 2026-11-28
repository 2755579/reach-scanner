import { describe, expect, it } from 'vitest';
import type { ScanReport } from '../types.js';
import { toSarif } from './sarif.js';

const report: ScanReport = {
  schemaVersion: '0.4.0',
  generatedAt: '2026-11-28T00:00:00.000Z',
  project: {
    path: 'D:/demo',
    lockfile: 'D:/demo/package-lock.json',
    packageCount: 1,
  },
  summary: {
    dependencies: 1,
    vulnerable: 1,
    reachable: 1,
    notImported: 0,
    unknown: 0,
    functionReachable: 1,
    critical: 1,
    kev: 0,
    malicious: 0,
    epssHigh: 1,
  },
  findings: [
    {
      package: 'lodash',
      version: '4.17.20',
      dev: false,
      reachability: 'reachable_package',
      importedBy: ['src/unsafe.js'],
      vulnerableSymbols: [{ name: 'template', file: 'template.js', change: 'modified' }],
      symbolSource: 'patch-diff',
      functionReachability: 'reachable_function',
      evidence: ['src/unsafe.js:4 calls lodash.template()'],
      priority: 'critical',
      riskScore: 95,
      malwareSignals: [],
      vulnerabilities: [
        {
          id: 'GHSA-r5fr-rjxr-66jc',
          aliases: ['CVE-2021-23337'],
          cve: 'CVE-2021-23337',
          summary: 'Code Injection via template',
          severity: 'HIGH',
          fixedVersions: ['4.17.21'],
          references: ['https://example.com/advisory'],
          malicious: false,
          epss: 0.42,
          epssPercentile: 0.91,
          inKev: false,
          kevRansomware: false,
          symbols: [{ name: 'template', file: 'template.js', change: 'modified' }],
          symbolSource: 'patch-diff',
          symbolReachability: 'reachable_function',
          riskScore: 95,
          priority: 'critical',
        },
      ],
    },
  ],
  warnings: [],
};

describe('toSarif', () => {
  it('maps a reachable function finding to an error result', () => {
    const sarif = toSarif(report) as {
      version: string;
      runs: Array<{
        results: Array<{
          level: string;
          ruleId: string;
          locations: Array<{ physicalLocation: { artifactLocation: { uri: string }; region?: { startLine: number } } }>;
        }>;
      }>;
    };

    expect(sarif.version).toBe('2.1.0');
    expect(sarif.runs[0].results).toHaveLength(1);
    expect(sarif.runs[0].results[0].level).toBe('error');
    expect(sarif.runs[0].results[0].ruleId).toBe('GHSA-r5fr-rjxr-66jc');
    expect(sarif.runs[0].results[0].locations[0].physicalLocation.artifactLocation.uri).toBe(
      'src/unsafe.js',
    );
    expect(sarif.runs[0].results[0].locations[0].physicalLocation.region?.startLine).toBe(4);
  });
});
