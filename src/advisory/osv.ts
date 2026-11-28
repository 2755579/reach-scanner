import type { Severity, Vulnerability } from '../types.js';
import { extractCve } from './priority.js';

const OSV_BATCH_URL = 'https://api.osv.dev/v1/querybatch';
const OSV_VULN_URL = 'https://api.osv.dev/v1/vulns';
const CHUNK_SIZE = 100;
const DETAIL_CONCURRENCY = 8;
const REQUEST_TIMEOUT_MS = 30000;

interface OsvAffected {
  package?: { name?: string; ecosystem?: string };
  ranges?: Array<{ type?: string; events?: Array<{ introduced?: string; fixed?: string }> }>;
}

interface OsvVulnerability {
  id: string;
  aliases?: string[];
  summary?: string;
  details?: string;
  modified?: string;
  published?: string;
  withdrawn?: string;
  severity?: Array<{ type: string; score: string }>;
  database_specific?: { severity?: string };
  affected?: OsvAffected[];
  references?: Array<{ type: string; url: string }>;
}

interface OsvBatchResponse {
  results?: Array<{ vulns?: Array<{ id: string; modified?: string }> }>;
}

export interface OsvPackage {
  name: string;
  version: string;
}

function roundUp(input: number): number {
  const scaled = Math.round(input * 100000);
  if (scaled % 10000 === 0) return scaled / 100000;
  return (Math.floor(scaled / 10000) + 1) / 10;
}

function cvssV3BaseScore(vector: string): number | null {
  if (!vector.startsWith('CVSS:3.')) return null;

  const metrics = new Map<string, string>();
  for (const part of vector.split('/').slice(1)) {
    const [key, value] = part.split(':');
    if (key && value) metrics.set(key, value);
  }

  const avTable: Record<string, number> = { N: 0.85, A: 0.62, L: 0.55, P: 0.2 };
  const acTable: Record<string, number> = { L: 0.77, H: 0.44 };
  const uiTable: Record<string, number> = { N: 0.85, R: 0.62 };
  const ciaTable: Record<string, number> = { H: 0.56, L: 0.22, N: 0 };
  const scope = metrics.get('S');
  const prTable: Record<string, number> =
    scope === 'C' ? { N: 0.85, L: 0.68, H: 0.5 } : { N: 0.85, L: 0.62, H: 0.27 };

  const av = avTable[metrics.get('AV') ?? ''];
  const ac = acTable[metrics.get('AC') ?? ''];
  const pr = prTable[metrics.get('PR') ?? ''];
  const ui = uiTable[metrics.get('UI') ?? ''];
  const c = ciaTable[metrics.get('C') ?? ''];
  const i = ciaTable[metrics.get('I') ?? ''];
  const a = ciaTable[metrics.get('A') ?? ''];

  if (
    av === undefined ||
    ac === undefined ||
    pr === undefined ||
    ui === undefined ||
    c === undefined ||
    i === undefined ||
    a === undefined
  ) {
    return null;
  }

  const iss = 1 - (1 - c) * (1 - i) * (1 - a);
  const impact = scope === 'C' ? 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15 : 6.42 * iss;
  const exploitability = 8.22 * av * ac * pr * ui;

  if (impact <= 0) return 0;
  return scope === 'C'
    ? roundUp(Math.min(1.08 * (impact + exploitability), 10))
    : roundUp(Math.min(impact + exploitability, 10));
}

function severityFromScore(score: number): Severity {
  if (score >= 9) return 'CRITICAL';
  if (score >= 7) return 'HIGH';
  if (score >= 4) return 'MEDIUM';
  if (score > 0) return 'LOW';
  return 'UNKNOWN';
}

function normalizeSeverity(vuln: OsvVulnerability): Severity {
  const raw = vuln.database_specific?.severity;
  if (typeof raw === 'string') {
    const upper = raw.toUpperCase();
    if (upper === 'MODERATE') return 'MEDIUM';
    if (upper === 'CRITICAL' || upper === 'HIGH' || upper === 'MEDIUM' || upper === 'LOW') return upper;
  }

  const cvss = vuln.severity?.find((item) => item.type.startsWith('CVSS'));
  if (cvss) {
    const base = cvssV3BaseScore(cvss.score);
    if (base !== null) return severityFromScore(base);

    const numeric = Number.parseFloat(cvss.score);
    if (Number.isFinite(numeric)) return severityFromScore(numeric);
  }

  return 'UNKNOWN';
}

function extractFixedVersions(vuln: OsvVulnerability, packageName?: string): string[] {
  const fixed = new Set<string>();

  for (const affected of vuln.affected ?? []) {
    if (packageName && affected.package?.name && affected.package.name !== packageName) continue;
    for (const range of affected.ranges ?? []) {
      for (const event of range.events ?? []) {
        if (event.fixed) fixed.add(event.fixed);
      }
    }
  }

  return [...fixed].sort();
}

function normalize(vuln: OsvVulnerability, packageName?: string): Vulnerability {
  const aliases = vuln.aliases ?? [];
  const malicious = /^MAL-/i.test(vuln.id);

  return {
    id: vuln.id,
    aliases,
    cve: extractCve({ id: vuln.id, aliases }),
    summary: vuln.summary ?? vuln.details?.slice(0, 200) ?? '',
    severity: malicious ? 'CRITICAL' : normalizeSeverity(vuln),
    published: vuln.published,
    modified: vuln.modified,
    fixedVersions: extractFixedVersions(vuln, packageName),
    references: (vuln.references ?? []).map((ref) => ref.url).filter(Boolean),
    malicious,
    inKev: false,
    kevRansomware: false,
    symbols: [],
    symbolSource: 'none',
    symbolReachability: 'unknown',
    riskScore: 0,
    priority: 'none',
  };
}

function fallback(id: string): Vulnerability {
  return {
    id,
    aliases: [],
    summary: '',
    severity: 'UNKNOWN',
    fixedVersions: [],
    references: [],
    malicious: /^MAL-/i.test(id),
    inKev: false,
    kevRansomware: false,
    symbols: [],
    symbolSource: 'none',
    symbolReachability: 'unknown',
    riskScore: 0,
    priority: 'none',
  };
}

async function postWithRetry(body: unknown): Promise<OsvBatchResponse> {
  let lastError: unknown;

  for (let attempt = 0; attempt < 3; attempt++) {
    try {
      const response = await fetch(OSV_BATCH_URL, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify(body),
        signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS),
      });

      if (!response.ok) {
        throw new Error(`OSV HTTP ${response.status}: ${await response.text()}`);
      }

      return (await response.json()) as OsvBatchResponse;
    } catch (error) {
      lastError = error;
      if (attempt < 2) {
        await new Promise((resolve) => setTimeout(resolve, 500 * 2 ** attempt));
      }
    }
  }

  throw lastError instanceof Error ? lastError : new Error(String(lastError));
}

async function fetchDetail(id: string): Promise<OsvVulnerability | null> {
  try {
    const response = await fetch(`${OSV_VULN_URL}/${encodeURIComponent(id)}`, {
      signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS),
    });
    if (!response.ok) return null;
    return (await response.json()) as OsvVulnerability;
  } catch {
    return null;
  }
}

async function mapLimit<T>(items: T[], limit: number, fn: (item: T) => Promise<void>): Promise<void> {
  let cursor = 0;
  const workers = Array.from({ length: Math.min(limit, items.length) }, async () => {
    while (cursor < items.length) {
      const current = items[cursor++];
      await fn(current);
    }
  });
  await Promise.all(workers);
}

export async function queryOsv(
  packages: OsvPackage[],
  onProgress?: (done: number, total: number) => void,
): Promise<Map<string, Vulnerability[]>> {
  const idsByPackage = new Map<string, string[]>();
  const uniqueIds = new Set<string>();

  for (let offset = 0; offset < packages.length; offset += CHUNK_SIZE) {
    const chunk = packages.slice(offset, offset + CHUNK_SIZE);
    const body = {
      queries: chunk.map((pkg) => ({
        package: { name: pkg.name, ecosystem: 'npm' },
        version: pkg.version,
      })),
    };

    const data = await postWithRetry(body);
    const queryResults = data.results ?? [];

    chunk.forEach((pkg, index) => {
      const ids = (queryResults[index]?.vulns ?? []).map((vuln) => vuln.id).filter(Boolean);
      if (ids.length === 0) return;

      const key = `${pkg.name}@${pkg.version}`;
      idsByPackage.set(key, ids);
      for (const id of ids) uniqueIds.add(id);
    });

    onProgress?.(Math.min(offset + CHUNK_SIZE, packages.length), packages.length);
  }

  const details = new Map<string, OsvVulnerability>();
  await mapLimit([...uniqueIds], DETAIL_CONCURRENCY, async (id) => {
    const detail = await fetchDetail(id);
    if (detail) details.set(id, detail);
  });

  const results = new Map<string, Vulnerability[]>();
  for (const [key, ids] of idsByPackage) {
    const separator = key.lastIndexOf('@');
    const packageName = separator > 0 ? key.slice(0, separator) : key;
    const vulnerabilities = ids
      .filter((id) => !details.get(id)?.withdrawn)
      .map((id) => {
        const detail = details.get(id);
        return detail ? normalize(detail, packageName) : fallback(id);
      });
    if (vulnerabilities.length > 0) results.set(key, vulnerabilities);
  }

  return results;
}
