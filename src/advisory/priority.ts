import fs from 'node:fs/promises';
import path from 'node:path';
import type {
  Finding,
  FunctionReachability,
  Priority,
  Reachability,
  Severity,
  Vulnerability,
} from '../types.js';

const EPSS_URL = 'https://api.first.org/data/v1/epss';
const KEV_URL =
  'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json';
const REQUEST_TIMEOUT_MS = 20000;
const KEV_TTL_MS = 24 * 60 * 60 * 1000;
const EPSS_CHUNK_SIZE = 100;

const SEVERITY_BASE: Record<Severity, number> = {
  CRITICAL: 90,
  HIGH: 70,
  MEDIUM: 45,
  LOW: 20,
  UNKNOWN: 30,
};

const CVE_PATTERN = /^CVE-\d{4}-\d{4,}$/i;

interface EpssRow {
  cve?: string;
  epss?: string;
  percentile?: string;
}

interface EpssResponse {
  data?: EpssRow[];
}

interface KevEntry {
  cveID?: string;
  knownRansomwareCampaignUse?: string;
}

interface KevResponse {
  vulnerabilities?: KevEntry[];
  catalogVersion?: string;
  dateReleased?: string;
}

export interface EpssScore {
  epss: number;
  percentile: number;
}

export interface KevInfo {
  ransomware: boolean;
}

export function extractCve(advisory: { id: string; aliases?: string[] }): string | undefined {
  const candidates = [advisory.id, ...(advisory.aliases ?? [])];
  const match = candidates.find((candidate) => CVE_PATTERN.test(candidate));
  return match ? match.toUpperCase() : undefined;
}

function isOffline(): boolean {
  return process.env.REACH_OFFLINE === '1' || process.env.REACH_OFFLINE === 'true';
}

async function fetchJson<T>(url: string): Promise<T> {
  const response = await fetch(url, {
    headers: { accept: 'application/json', 'user-agent': 'reach-scanner' },
    signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS),
  });
  if (!response.ok) throw new Error(`HTTP ${response.status} from ${url}`);
  return (await response.json()) as T;
}

async function readCache<T>(file: string, ttlMs: number): Promise<T | null> {
  try {
    const stat = await fs.stat(file);
    if (Date.now() - stat.mtimeMs > ttlMs) return null;
    return JSON.parse(await fs.readFile(file, 'utf8')) as T;
  } catch {
    return null;
  }
}

async function writeCache(file: string, value: unknown): Promise<void> {
  try {
    await fs.mkdir(path.dirname(file), { recursive: true });
    await fs.writeFile(file, JSON.stringify(value), 'utf8');
  } catch {
    // Caching is best effort.
  }
}

/**
 * EPSS scores are keyed by CVE. Advisories without a CVE (GHSA-only) simply
 * receive no score, which is the correct behavior rather than a guessed one.
 */
export async function fetchEpss(
  cves: string[],
  warnings: string[],
): Promise<Map<string, EpssScore>> {
  const scores = new Map<string, EpssScore>();
  const unique = [...new Set(cves.map((cve) => cve.toUpperCase()))];
  if (unique.length === 0 || isOffline()) return scores;

  for (let offset = 0; offset < unique.length; offset += EPSS_CHUNK_SIZE) {
    const chunk = unique.slice(offset, offset + EPSS_CHUNK_SIZE);
    try {
      const url = `${EPSS_URL}?cve=${encodeURIComponent(chunk.join(','))}`;
      const data = await fetchJson<EpssResponse>(url);
      for (const row of data.data ?? []) {
        if (!row.cve) continue;
        const epss = Number.parseFloat(row.epss ?? '');
        const percentile = Number.parseFloat(row.percentile ?? '');
        if (!Number.isFinite(epss)) continue;
        scores.set(row.cve.toUpperCase(), {
          epss,
          percentile: Number.isFinite(percentile) ? percentile : 0,
        });
      }
    } catch (error) {
      warnings.push(
        `EPSS enrichment failed: ${error instanceof Error ? error.message : String(error)}`,
      );
      break;
    }
  }

  return scores;
}

/** CISA KEV is fetched once, cached for a day, and never blocks a scan. */
export async function fetchKev(
  cacheRoot: string,
  warnings: string[],
): Promise<Map<string, KevInfo>> {
  const index = new Map<string, KevInfo>();
  if (isOffline()) return index;

  const cacheFile = path.join(cacheRoot, 'kev.json');
  let data = await readCache<KevResponse>(cacheFile, KEV_TTL_MS);

  if (!data) {
    try {
      data = await fetchJson<KevResponse>(KEV_URL);
      await writeCache(cacheFile, data);
    } catch (error) {
      warnings.push(
        `CISA KEV enrichment failed: ${error instanceof Error ? error.message : String(error)}`,
      );
      return index;
    }
  }

  for (const entry of data.vulnerabilities ?? []) {
    if (!entry.cveID) continue;
    index.set(entry.cveID.toUpperCase(), {
      ransomware: (entry.knownRansomwareCampaignUse ?? '').toLowerCase() === 'known',
    });
  }

  return index;
}

export interface RiskInput {
  severity: Severity;
  reachability: Reachability;
  functionReachability: FunctionReachability;
  malicious: boolean;
  inKev: boolean;
  kevRansomware: boolean;
  epss?: number;
  malwareScore?: number;
}

export interface RiskAssessment {
  score: number;
  priority: Priority;
  reasons: string[];
}

function priorityFromScore(score: number): Priority {
  if (score >= 85) return 'critical';
  if (score >= 60) return 'high';
  if (score >= 40) return 'medium';
  if (score >= 20) return 'low';
  if (score > 0) return 'info';
  return 'none';
}

/**
 * Reachability is a multiplier on exploitability, not an additive bonus:
 * a critical CVE in code that is never imported must not outrank a reachable
 * high-severity issue. KEV and EPSS raise the ceiling only when the code is
 * actually reachable, so the ordering stays evidence-driven.
 */
export function assessRisk(input: RiskInput): RiskAssessment {
  const reasons: string[] = [];

  if (input.malicious) {
    return { score: 100, priority: 'critical', reasons: ['known malicious package'] };
  }

  const reachWeight =
    input.functionReachability === 'reachable_function'
      ? 1
      : input.reachability === 'reachable_package'
        ? 0.9
        : input.reachability === 'not_imported'
          ? 0.05
          : 0.6;

  let base = SEVERITY_BASE[input.severity];

  if (input.inKev) {
    base = Math.max(base, 92);
    reasons.push(input.kevRansomware ? 'CISA KEV (ransomware)' : 'CISA KEV');
  }

  if (input.epss !== undefined) {
    base += Math.round(input.epss * 25);
    if (input.epss >= 0.1) reasons.push(`EPSS ${(input.epss * 100).toFixed(1)}%`);
  }

  if (input.malwareScore !== undefined && input.malwareScore > 0) {
    base = Math.max(base, 50 + input.malwareScore * 0.5);
    reasons.push(`malware heuristics ${input.malwareScore}/100`);
  }

  const score = Math.round(Math.min(100, base * reachWeight));
  return { score, priority: priorityFromScore(score), reasons };
}

export function applyRiskScores(findings: Finding[]): void {
  for (const finding of findings) {
    for (const vuln of finding.vulnerabilities) {
      const assessment = assessRisk({
        severity: vuln.severity,
        reachability: finding.reachability,
        functionReachability: vuln.symbolReachability,
        malicious: vuln.malicious,
        inKev: vuln.inKev,
        kevRansomware: vuln.kevRansomware,
        epss: vuln.epss,
      });
      vuln.riskScore = assessment.score;
      vuln.priority = assessment.priority;
    }

    const malwareScore = finding.malwareSignals.reduce((total, signal) => {
      if (signal.severity === 'critical') return total + 50;
      if (signal.severity === 'high') return total + 25;
      if (signal.severity === 'medium') return total + 10;
      return total + 3;
    }, 0);

    const malicious = finding.vulnerabilities.some((vuln) => vuln.malicious);
    const top = finding.vulnerabilities.reduce(
      (best, vuln) => (vuln.riskScore > best.riskScore ? vuln : best),
      finding.vulnerabilities[0],
    );
    const aggregate = assessRisk({
      severity: top?.severity ?? 'UNKNOWN',
      reachability: finding.reachability,
      functionReachability: finding.functionReachability,
      malicious,
      inKev: finding.vulnerabilities.some((vuln) => vuln.inKev),
      kevRansomware: finding.vulnerabilities.some((vuln) => vuln.kevRansomware),
      epss: top?.epss,
      malwareScore,
    });

    finding.riskScore = Math.max(aggregate.score, top?.riskScore ?? 0, malicious ? 100 : 0);
    finding.priority = priorityFromScore(finding.riskScore);
  }
}

/**
 * Enrich every advisory with EPSS and KEV data, then recompute risk. Network
 * failures degrade to reachability + severity only and are surfaced as
 * warnings instead of aborting the scan.
 */
export async function enrichFindings(
  findings: Finding[],
  cacheRoot: string,
  warnings: string[],
): Promise<void> {
  const cves: string[] = [];
  for (const finding of findings) {
    for (const vuln of finding.vulnerabilities) {
      if (!vuln.cve) vuln.cve = extractCve(vuln);
      if (vuln.cve) cves.push(vuln.cve);
    }
  }

  if (cves.length === 0) {
    applyRiskScores(findings);
    return;
  }

  const [epss, kev] = await Promise.all([
    fetchEpss(cves, warnings),
    fetchKev(cacheRoot, warnings),
  ]);

  for (const finding of findings) {
    for (const vuln of finding.vulnerabilities) {
      if (!vuln.cve) continue;
      const score = epss.get(vuln.cve);
      if (score) {
        vuln.epss = score.epss;
        vuln.epssPercentile = score.percentile;
      }
      const kevInfo = kev.get(vuln.cve);
      if (kevInfo) {
        vuln.inKev = true;
        vuln.kevRansomware = kevInfo.ransomware;
      }
    }
  }

  applyRiskScores(findings);
}

export function collectCves(vulnerabilities: Vulnerability[]): string[] {
  return vulnerabilities
    .map((vuln) => vuln.cve ?? extractCve(vuln))
    .filter((cve): cve is string => Boolean(cve));
}
