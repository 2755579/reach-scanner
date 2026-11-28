import type { Finding, ScanReport } from '../types.js';

const COLORS = {
  reset: '\x1b[0m',
  bold: '\x1b[1m',
  dim: '\x1b[2m',
  red: '\x1b[31m',
  yellow: '\x1b[33m',
  green: '\x1b[32m',
};

function severityColor(severity: string): string {
  switch (severity) {
    case 'CRITICAL':
    case 'HIGH':
      return COLORS.red;
    case 'MEDIUM':
      return COLORS.yellow;
    case 'LOW':
      return COLORS.green;
    default:
      return COLORS.dim;
  }
}

function reachabilityLabel(finding: Finding): string {
  if (finding.reachability === 'reachable_package') return `${COLORS.red}REACHABLE${COLORS.reset}`;
  if (finding.reachability === 'unknown') return `${COLORS.yellow}UNKNOWN${COLORS.reset}`;
  return `${COLORS.dim}NOT IMPORTED${COLORS.reset}`;
}

export function printReport(report: ScanReport): void {
  const { summary } = report;

  console.log(`\n${COLORS.bold}reach${COLORS.reset} — ${report.project.path}`);
  console.log(`${COLORS.dim}lockfile:${COLORS.reset} ${report.project.lockfile}`);
  console.log(
    `dependencies: ${summary.dependencies} | vulnerable packages: ${summary.vulnerable} | reachable: ${summary.reachable} | function reachable: ${summary.functionReachable} | not imported: ${summary.notImported}${summary.unknown ? ` | unknown: ${summary.unknown}` : ''}\n`,
  );

  if (report.findings.length === 0) {
    console.log(`${COLORS.green}No known vulnerabilities found in the dependency tree.${COLORS.reset}\n`);
  }

  for (const finding of report.findings) {
    const devLabel = finding.dev ? ` ${COLORS.dim}(dev)${COLORS.reset}` : '';
    console.log(`${COLORS.bold}${finding.package}@${finding.version}${COLORS.reset}  ${reachabilityLabel(finding)}${devLabel}`);

    const functionLabel =
      finding.functionReachability === 'reachable_function'
        ? `${COLORS.red}FUNCTION REACHABLE${COLORS.reset}`
        : finding.functionReachability === 'not_called'
          ? `${COLORS.dim}FUNCTION NOT CALLED${COLORS.reset}`
          : `${COLORS.yellow}FUNCTION UNKNOWN${COLORS.reset}`;
    console.log(`  ${functionLabel}`);

    if (finding.vulnerableSymbols.length > 0) {
      const names = finding.vulnerableSymbols.slice(0, 8).map((symbol) => symbol.name).join(', ');
      const more =
        finding.vulnerableSymbols.length > 8
          ? ` (+${finding.vulnerableSymbols.length - 8})`
          : '';
      console.log(`  ${COLORS.dim}changed functions:${COLORS.reset} ${names}${more}`);
    }

    for (const line of finding.evidence.slice(0, 3)) {
      console.log(`  ${COLORS.dim}evidence:${COLORS.reset} ${line}`);
    }

    for (const vuln of finding.vulnerabilities) {
      console.log(
        `  ${severityColor(vuln.severity)}${vuln.severity.padEnd(8)}${COLORS.reset} ${vuln.id}  ${vuln.summary.slice(0, 110)}`,
      );
    }

    if (finding.importedBy.length > 0) {
      const shown = finding.importedBy.slice(0, 5).join(', ');
      const more = finding.importedBy.length > 5 ? ` (+${finding.importedBy.length - 5})` : '';
      console.log(`  ${COLORS.dim}imported by:${COLORS.reset} ${shown}${more}`);
    }

    console.log('');
  }

  for (const warning of report.warnings) {
    console.log(`${COLORS.yellow}warning:${COLORS.reset} ${warning}`);
  }

  console.log('');
}
