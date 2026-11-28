import fs from 'node:fs/promises';
import path from 'node:path';
import type { Finding, ScanReport, Vulnerability } from '../types.js';

const VERSION = '0.3.0';

interface SarifLocation {
  uri: string;
  line?: number;
}

function parseEvidence(evidence: string): SarifLocation | null {
  const match = evidence.match(/^(.+?):(\d+)\s/);
  if (!match) return null;
  return { uri: match[1].replace(/\\/g, '/'), line: Number.parseInt(match[2], 10) };
}

function levelFor(finding: Finding, vuln: Vulnerability): 'error' | 'warning' | 'note' {
  if (finding.functionReachability === 'reachable_function') return 'error';
  if (finding.reachability === 'reachable_package') {
    if (vuln.severity === 'CRITICAL' || vuln.severity === 'HIGH') return 'error';
    return 'warning';
  }
  return 'note';
}

export function toSarif(report: ScanReport): Record<string, unknown> {
  const rules = new Map<string, Record<string, unknown>>();
  const results: Record<string, unknown>[] = [];
  const fallbackUri = path
    .relative(report.project.path, report.project.lockfile)
    .replace(/\\/g, '/');

  for (const finding of report.findings) {
    for (const vuln of finding.vulnerabilities) {
      if (!rules.has(vuln.id)) {
        rules.set(vuln.id, {
          id: vuln.id,
          name: vuln.id.replace(/[^A-Za-z0-9]+/g, '_'),
          shortDescription: { text: vuln.summary || vuln.id },
          fullDescription: { text: vuln.summary || vuln.id },
          helpUri: vuln.references[0],
          properties: {
            severity: vuln.severity,
            tags: ['security', 'supply-chain'],
          },
        });
      }

      const location = finding.evidence
        .map(parseEvidence)
        .find((value): value is SarifLocation => value !== null);

      results.push({
        ruleId: vuln.id,
        level: levelFor(finding, vuln),
        message: {
          text: `${finding.package}@${finding.version}: ${vuln.summary || vuln.id} | package: ${finding.reachability}, function: ${finding.functionReachability}`,
        },
        locations: [
          {
            physicalLocation: {
              artifactLocation: { uri: location?.uri ?? fallbackUri },
              ...(location?.line ? { region: { startLine: location.line } } : {}),
            },
          },
        ],
        partialFingerprints: {
          primaryLocationLineHash: `${finding.package}@${finding.version}:${vuln.id}`,
        },
        properties: {
          package: finding.package,
          version: finding.version,
          severity: vuln.severity,
          reachability: finding.reachability,
          functionReachability: finding.functionReachability,
          symbols: finding.vulnerableSymbols.map((symbol) => symbol.name),
          fixedVersions: vuln.fixedVersions,
        },
      });
    }
  }

  return {
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    version: '2.1.0',
    runs: [
      {
        tool: {
          driver: {
            name: 'reach',
            version: VERSION,
            informationUri: 'https://github.com/',
            rules: [...rules.values()],
          },
        },
        results,
        invocations: [{ executionSuccessful: true }],
      },
    ],
  };
}

export async function writeSarifReport(report: ScanReport, outPath: string): Promise<void> {
  const json = `${JSON.stringify(toSarif(report), null, 2)}\n`;
  await fs.writeFile(outPath, json, 'utf8');
}
