import fs from 'node:fs/promises';
import path from 'node:path';
import type { Finding, ScanReport, Vulnerability } from '../types.js';

const VERSION = '0.4.0';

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
  if (vuln.priority === 'critical' || vuln.priority === 'high') return 'error';
  if (vuln.priority === 'medium') return 'warning';
  if (finding.reachability === 'reachable_package') return 'warning';
  return 'note';
}

function malwareLevel(severity: string): 'error' | 'warning' | 'note' {
  if (severity === 'critical' || severity === 'high') return 'error';
  if (severity === 'medium') return 'warning';
  return 'note';
}

export function toSarif(report: ScanReport): Record<string, unknown> {
  const rules = new Map<string, Record<string, unknown>>();
  const results: Record<string, unknown>[] = [];
  const fallbackUri = path
    .relative(report.project.path, report.project.lockfile)
    .replace(/\\/g, '/');

  const addRule = (id: string, description: string, helpUri?: string): void => {
    if (rules.has(id)) return;
    rules.set(id, {
      id,
      name: id.replace(/[^A-Za-z0-9]+/g, '_'),
      shortDescription: { text: description || id },
      fullDescription: { text: description || id },
      ...(helpUri ? { helpUri } : {}),
      properties: { tags: ['security', 'supply-chain'] },
    });
  };

  for (const finding of report.findings) {
    for (const vuln of finding.vulnerabilities) {
      addRule(vuln.id, vuln.summary || vuln.id, vuln.references[0]);

      const location = finding.evidence
        .map(parseEvidence)
        .find((value): value is SarifLocation => value !== null);

      results.push({
        ruleId: vuln.id,
        level: levelFor(finding, vuln),
        message: {
          text: `${finding.package}@${finding.version}: ${vuln.summary || vuln.id} | package: ${finding.reachability}, function: ${vuln.symbolReachability}, priority: ${vuln.priority}`,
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
          priority: vuln.priority,
          riskScore: vuln.riskScore,
          reachability: finding.reachability,
          functionReachability: finding.functionReachability,
          symbolReachability: vuln.symbolReachability,
          symbols: vuln.symbols.map((symbol) => symbol.name),
          fixedVersions: vuln.fixedVersions,
          cve: vuln.cve,
          malicious: vuln.malicious,
          epss: vuln.epss,
          epssPercentile: vuln.epssPercentile,
          inKev: vuln.inKev,
          kevRansomware: vuln.kevRansomware,
        },
      });
    }

    for (const signal of finding.malwareSignals) {
      const ruleId = `reach/malware/${signal.id}`;
      addRule(ruleId, signal.message);
      results.push({
        ruleId,
        level: malwareLevel(signal.severity),
        message: {
          text: `${finding.package}@${finding.version}: ${signal.message}`,
        },
        locations: [
          {
            physicalLocation: {
              artifactLocation: {
                uri: signal.file
                  ? `node_modules/${finding.package}/${signal.file}`
                  : `node_modules/${finding.package}/package.json`,
              },
              ...(signal.line ? { region: { startLine: signal.line } } : {}),
            },
          },
        ],
        partialFingerprints: {
          primaryLocationLineHash: `${finding.package}@${finding.version}:malware:${signal.id}`,
        },
        properties: {
          package: finding.package,
          version: finding.version,
          severity: signal.severity,
          kind: 'malware',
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
            informationUri: 'https://github.com/2755579/reach-scanner',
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
