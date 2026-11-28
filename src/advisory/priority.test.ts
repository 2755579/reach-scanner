import { describe, expect, it } from 'vitest';
import { assessRisk } from './priority.js';

describe('assessRisk', () => {
  it('ranks a reachable high-severity issue above an unreachable critical one', () => {
    const reachable = assessRisk({
      severity: 'HIGH',
      reachability: 'reachable_package',
      functionReachability: 'reachable_function',
      malicious: false,
      inKev: false,
      kevRansomware: false,
    });
    const notImported = assessRisk({
      severity: 'CRITICAL',
      reachability: 'not_imported',
      functionReachability: 'not_called',
      malicious: false,
      inKev: false,
      kevRansomware: false,
    });

    expect(reachable.score).toBeGreaterThan(notImported.score);
    expect(reachable.priority).toBe('high');
    expect(notImported.priority).toBe('info');
  });

  it('promotes CISA KEV entries and ransomware campaigns', () => {
    const kev = assessRisk({
      severity: 'MEDIUM',
      reachability: 'reachable_package',
      functionReachability: 'unknown',
      malicious: false,
      inKev: true,
      kevRansomware: false,
    });
    const ransomware = assessRisk({
      severity: 'MEDIUM',
      reachability: 'reachable_package',
      functionReachability: 'unknown',
      malicious: false,
      inKev: true,
      kevRansomware: true,
    });

    expect(kev.priority).toBe('high');
    expect(ransomware.score).toBeGreaterThanOrEqual(kev.score);
    expect(kev.reasons).toContain('CISA KEV');
  });

  it('blends EPSS probability into the score', () => {
    const base = assessRisk({
      severity: 'HIGH',
      reachability: 'reachable_package',
      functionReachability: 'unknown',
      malicious: false,
      inKev: false,
      kevRansomware: false,
    });
    const exploited = assessRisk({
      severity: 'HIGH',
      reachability: 'reachable_package',
      functionReachability: 'unknown',
      malicious: false,
      inKev: false,
      kevRansomware: false,
      epss: 0.9,
    });

    expect(exploited.score).toBeGreaterThan(base.score);
    expect(exploited.reasons.join(' ')).toContain('EPSS');
  });

  it('always treats known malicious packages as critical', () => {
    const result = assessRisk({
      severity: 'UNKNOWN',
      reachability: 'not_imported',
      functionReachability: 'not_called',
      malicious: true,
      inKev: false,
      kevRansomware: false,
    });

    expect(result.priority).toBe('critical');
    expect(result.score).toBe(100);
  });
});
