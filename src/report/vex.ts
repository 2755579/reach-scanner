import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import type { Finding, ScanReport, Vulnerability } from '../types.js';

const OPENVEX_CONTEXT = 'https://openvex.dev/ns/v0.2.0';
const VEX_ID_BASE = 'https://github.com/2755579/reach-scanner/vex';

export type VexStatus = 'not_affected' | 'affected' | 'fixed' | 'under_investigation';

export type VexJustification =
  | 'component_not_present'
  | 'vulnerable_code_not_present'
  | 'vulnerable_code_not_in_execute_path'
  | 'vulnerable_code_cannot_be_controlled_by_adversary'
  | 'inline_mitigations_already_exist';

export function toPurl(name: string, version: string): string {
  const encoded = name.startsWith('@')
    ? `%40${name.slice(1)}`
    : name;
  return `pkg:npm/${encoded}@${version}`;
}

export function vexStatusFor(finding: Finding, vuln: Vulnerability): {
  status: VexStatus;
  justification?: VexJustification;
} {
  if (vuln.symbolReachability === 'reachable_function') return { status: 'affected' };
  if (finding.reachability === 'reachable_package') {
    return { status: 'affected' };
  }
  if (finding.reachability === 'not_imported' || vuln.symbolReachability === 'not_called') {
    return { status: 'not_affected', justification: 'vulnerable_code_not_in_execute_path' };
  }
  return { status: 'under_investigation' };
}

function statementFor(finding: Finding, vuln: Vulnerability): Record<string, unknown> {
  const { status, justification } = vexStatusFor(finding, vuln);
  const aliases = [vuln.id, ...vuln.aliases].filter((id) => id && id !== vuln.cve);

  const statement: Record<string, unknown> = {
    vulnerability: {
      name: vuln.cve ?? vuln.id,
      ...(aliases.length > 0 ? { aliases } : {}),
    },
    products: [{ '@id': toPurl(finding.package, finding.version) }],
    status,
  };

  if (status === 'not_affected' && justification) {
    statement.justification = justification;
  }

  if (status === 'affected') {
    const fixed = vuln.fixedVersions[0];
    if (fixed) {
      statement.action_statement = `Upgrade ${finding.package} to ${fixed} or later.`;
    }
    if (vuln.inKev) {
      statement.impact_statement = vuln.kevRansomware
        ? 'Listed in CISA KEV and tied to known ransomware campaigns.'
        : 'Listed in the CISA KEV catalog.';
    } else if (vuln.epss !== undefined) {
      statement.impact_statement = `EPSS ${(vuln.epss * 100).toFixed(1)}% probability of exploitation in 30 days.`;
    }
  }

  return statement;
}

export function toOpenVex(report: ScanReport): Record<string, unknown> {
  const statements: Record<string, unknown>[] = [];
  for (const finding of report.findings) {
    for (const vuln of finding.vulnerabilities) {
      statements.push(statementFor(finding, vuln));
    }
  }

  const digest = crypto
    .createHash('sha256')
    .update(JSON.stringify(statements))
    .digest('hex')
    .slice(0, 16);

  return {
    '@context': OPENVEX_CONTEXT,
    '@id': `${VEX_ID_BASE}/${digest}`,
    author: 'reach',
    timestamp: report.generatedAt,
    version: 1,
    tooling: 'reach-scanner',
    statements,
  };
}

export async function writeVexReport(report: ScanReport, outPath: string): Promise<void> {
  const json = `${JSON.stringify(toOpenVex(report), null, 2)}\n`;
  await fs.writeFile(outPath, json, 'utf8');
}
