#!/usr/bin/env node
import { Command } from 'commander';
import fs from 'node:fs/promises';
import path from 'node:path';
import { queryOsv } from './advisory/osv.js';
import { applyRiskScores, enrichFindings } from './advisory/priority.js';
import { collectAppImports } from './graph/imports.js';
import { loadDependencies } from './ingest/lockfile.js';
import { analyzeCollectedCalls, collectAppCalls } from './reach/calls.js';
import { analyzeCrossPackage } from './reach/crosspkg.js';
import type { PackageGraph } from './reach/crosspkg.js';
import { computePackageReachability } from './reach/engine.js';
import { inspectPackage } from './reach/malware.js';
import { printReport } from './report/console.js';
import { writeJsonReport } from './report/json.js';
import { writeSarifReport } from './report/sarif.js';
import { writeVexReport } from './report/vex.js';
import { extractPackage, pickFixedVersion } from './symbols/fetch.js';
import { diffPackageSymbols } from './symbols/fingerprint.js';
import type {
  DependencyInfo,
  Finding,
  ScanReport,
  VulnerableSymbol,
} from './types.js';

const VERSION = '0.4.0';
const FAIL_ON_VALUES = new Set([
  'none',
  'reachable',
  'function',
  'critical',
  'high',
  'kev',
  'malicious',
]);

const program = new Command();

program
  .name('reach')
  .description('Function-level reachability and exploitability scanner for npm projects')
  .version(VERSION);

program
  .command('scan')
  .argument('[path]', 'project directory containing package-lock.json', '.')
  .option('--json', 'print the JSON report to stdout')
  .option('--out <file>', 'write the JSON report to a file')
  .option('--sarif <file>', 'write a SARIF 2.1.0 report')
  .option('--vex <file>', 'write an OpenVEX 0.2.0 document')
  .option('--prod-only', 'ignore devDependencies')
  .option('--deep', 'infer vulnerable symbols via patch diff and analyze function-level calls')
  .option('--no-enrich', 'skip EPSS and CISA KEV enrichment')
  .option('--no-malware', 'skip static malicious-package heuristics')
  .option(
    '--fail-on <level>',
    'exit with code 1 when findings match: none|reachable|function|critical|high|kev|malicious',
    'none',
  )
  .action(
    async (
      target: string,
      options: {
        json?: boolean;
        out?: string;
        sarif?: string;
        vex?: string;
        prodOnly?: boolean;
        deep?: boolean;
        enrich?: boolean;
        malware?: boolean;
        failOn?: string;
      },
    ) => {
      const projectPath = path.resolve(target);
      const showConsole = !options.json;
      const failOn = options.failOn ?? 'none';

      if (!FAIL_ON_VALUES.has(failOn)) {
        console.error(`reach: unknown --fail-on value "${failOn}"`);
        process.exitCode = 2;
        return;
      }

      try {
        const { dependencies, lockfile, warnings: lockWarnings } = await loadDependencies(
          projectPath,
          !options.prodOnly,
        );
        const { appImports, warnings: importWarnings } = await collectAppImports(projectPath);
        const {
          status,
          importedBy,
          warnings: reachWarnings,
        } = await computePackageReachability(dependencies, appImports);

        const packages = dependencies.map((dep) => ({ name: dep.name, version: dep.version }));
        const vulnerabilities = await queryOsv(packages, (done, total) => {
          if (showConsole && process.stderr.isTTY) {
            process.stderr.write(`\rquerying OSV: ${done}/${total}`);
          }
        });
        if (showConsole && process.stderr.isTTY) {
          process.stderr.write('\n');
        }

        const findings: Finding[] = [];
        for (const dep of dependencies) {
          const key = `${dep.name}@${dep.version}`;
          const vulns = vulnerabilities.get(key);
          if (!vulns || vulns.length === 0) continue;

          findings.push({
            package: dep.name,
            version: dep.version,
            dev: dep.dev,
            reachability: status.get(key) ?? 'unknown',
            importedBy: [...(importedBy.get(key) ?? [])].sort(),
            vulnerableSymbols: [],
            symbolSource: 'none',
            functionReachability:
              (status.get(key) ?? 'unknown') === 'not_imported' ? 'not_called' : 'unknown',
            evidence: [],
            vulnerabilities: vulns,
            priority: 'none',
            riskScore: 0,
            malwareSignals: [],
          });
        }

        const warnings: string[] = [...lockWarnings, ...importWarnings, ...reachWarnings];

        if (options.deep) {
          await runDeepAnalysis(projectPath, dependencies, findings, warnings, showConsole);
        } else {
          for (const finding of findings) {
            if (finding.reachability !== 'not_imported') continue;
            for (const vuln of finding.vulnerabilities) vuln.symbolReachability = 'not_called';
          }
        }

        if (options.malware !== false) {
          await runMalwareInspection(projectPath, dependencies, findings, warnings, showConsole);
        }

        if (options.enrich !== false) {
          await enrichFindings(findings, path.join(projectPath, '.reach-cache'), warnings);
        } else {
          applyRiskScores(findings);
        }

        findings.sort(
          (a, b) =>
            b.riskScore - a.riskScore ||
            b.vulnerabilities.length - a.vulnerabilities.length,
        );

        const report: ScanReport = {
          schemaVersion: VERSION,
          generatedAt: new Date().toISOString(),
          project: {
            path: projectPath,
            lockfile,
            packageCount: dependencies.length,
          },
          summary: {
            dependencies: dependencies.length,
            vulnerable: findings.length,
            reachable: findings.filter((finding) => finding.reachability === 'reachable_package').length,
            notImported: findings.filter((finding) => finding.reachability === 'not_imported').length,
            unknown: findings.filter((finding) => finding.reachability === 'unknown').length,
            functionReachable: findings.filter(
              (finding) => finding.functionReachability === 'reachable_function',
            ).length,
            critical: findings.filter((finding) => finding.priority === 'critical').length,
            kev: findings.filter((finding) =>
              finding.vulnerabilities.some((vuln) => vuln.inKev),
            ).length,
            malicious: findings.filter(
              (finding) =>
                finding.malwareSignals.length > 0 ||
                finding.vulnerabilities.some((vuln) => vuln.malicious),
            ).length,
            epssHigh: findings.filter((finding) =>
              finding.vulnerabilities.some((vuln) => (vuln.epss ?? 0) >= 0.1),
            ).length,
          },
          findings,
          warnings,
        };

        if (options.out) await writeJsonReport(report, options.out);
        if (options.sarif) await writeSarifReport(report, options.sarif);
        if (options.vex) await writeVexReport(report, options.vex);
        if (options.json) await writeJsonReport(report);
        if (showConsole) printReport(report);

        if (shouldFail(report, failOn)) process.exitCode = 1;
      } catch (error) {
        console.error(`reach: ${error instanceof Error ? error.message : String(error)}`);
        process.exitCode = 2;
      }
    },
  );

function shouldFail(report: ScanReport, failOn: string): boolean {
  switch (failOn) {
    case 'reachable':
      return report.summary.reachable > 0;
    case 'function':
      return report.summary.functionReachable > 0;
    case 'critical':
      return report.findings.some((finding) => finding.priority === 'critical');
    case 'high':
      return report.findings.some(
        (finding) => finding.priority === 'critical' || finding.priority === 'high',
      );
    case 'kev':
      return report.findings.some(
        (finding) =>
          finding.reachability !== 'not_imported' &&
          finding.vulnerabilities.some((vuln) => vuln.inKev),
      );
    case 'malicious':
      return report.findings.some(
        (finding) =>
          finding.malwareSignals.length > 0 ||
          finding.vulnerabilities.some((vuln) => vuln.malicious),
      );
    default:
      return false;
  }
}

function dedupeSymbols(symbols: VulnerableSymbol[]): VulnerableSymbol[] {
  const seen = new Set<string>();
  const result: VulnerableSymbol[] = [];
  for (const symbol of symbols) {
    const key = `${symbol.file ?? ''}::${symbol.name}`;
    if (seen.has(key)) continue;
    seen.add(key);
    result.push(symbol);
  }
  return result.slice(0, 100);
}

async function runDeepAnalysis(
  projectPath: string,
  dependencies: DependencyInfo[],
  findings: Finding[],
  warnings: string[],
  showProgress: boolean,
): Promise<void> {
  const cacheRoot = path.join(projectPath, '.reach-cache');
  const graphCache = new Map<string, PackageGraph | null>();
  const diffCache = new Map<string, VulnerableSymbol[]>();
  const warned = new Set<string>();

  const byName = new Map<string, DependencyInfo>();
  for (const dep of dependencies) {
    const current = byName.get(dep.name);
    if (!current || dep.depth < current.depth) byName.set(dep.name, dep);
  }

  const appInfo = await collectAppCalls(projectPath);

  const resolveDir = async (pkg: string): Promise<string | null> => {
    const dep = byName.get(pkg);
    if (!dep) return null;

    try {
      await fs.access(path.join(dep.location, 'package.json'));
      return dep.location;
    } catch {
      try {
        return await extractPackage(pkg, dep.version, cacheRoot);
      } catch {
        return null;
      }
    }
  };

  const getDiff = async (
    name: string,
    from: string,
    to: string,
  ): Promise<VulnerableSymbol[]> => {
    const key = `${name}@${from}->${to}`;
    const cached = diffCache.get(key);
    if (cached) return cached;

    const before = await extractPackage(name, from, cacheRoot);
    const after = await extractPackage(name, to, cacheRoot);
    const symbols = await diffPackageSymbols(before, after);
    diffCache.set(key, symbols);
    return symbols;
  };

  const warnOnce = (message: string): void => {
    if (warned.has(message)) return;
    warned.add(message);
    warnings.push(message);
  };

  for (const finding of findings) {
    if (finding.reachability === 'not_imported') {
      for (const vuln of finding.vulnerabilities) vuln.symbolReachability = 'not_called';
      continue;
    }

    if (showProgress && process.stderr.isTTY) {
      process.stderr.write(
        `\ranalyzing ${finding.package}@${finding.version} (${finding.vulnerabilities.length} advisories)...`,
      );
    }

    for (const vuln of finding.vulnerabilities) {
      if (vuln.malicious) {
        vuln.symbolSource = 'none';
        vuln.symbolReachability = 'unknown';
        continue;
      }

      const fixedVersion = pickFixedVersion(finding.version, vuln.fixedVersions);
      if (!fixedVersion) {
        vuln.symbolReachability = 'unknown';
        warnOnce(
          `No fixed version available for ${finding.package}@${finding.version} (${vuln.id}).`,
        );
        continue;
      }

      try {
        const symbols = await getDiff(finding.package, finding.version, fixedVersion);
        vuln.symbols = symbols;
        vuln.symbolSource = symbols.length > 0 ? 'patch-diff' : 'none';

        if (symbols.length === 0) {
          vuln.symbolReachability = 'unknown';
          warnOnce(
            `No changed functions found for ${finding.package}@${finding.version} -> ${fixedVersion} (${vuln.id}); function-level result is unknown.`,
          );
          continue;
        }

        const names = symbols.map((symbol) => symbol.name);
        const direct = analyzeCollectedCalls(appInfo, finding.package, names);
        vuln.symbolReachability = direct.functionReachability;

        if (direct.functionReachability !== 'reachable_function') {
          const cross = await analyzeCrossPackage(
            appInfo.calls,
            finding.package,
            new Set(names),
            resolveDir,
            graphCache,
          );

          if (cross.reachable) {
            vuln.symbolReachability = 'reachable_function';
            for (const line of cross.evidence) {
              if (!finding.evidence.includes(line)) finding.evidence.push(line);
            }
          } else if (cross.unknown) {
            vuln.symbolReachability = 'unknown';
          }
        } else {
          for (const line of direct.evidence) {
            if (!finding.evidence.includes(line)) finding.evidence.push(line);
          }
        }
      } catch (error) {
        vuln.symbolSource = 'none';
        vuln.symbolReachability = 'unknown';
        warnOnce(
          `Deep analysis failed for ${finding.package}@${finding.version} (${vuln.id}): ${
            error instanceof Error ? error.message : String(error)
          }`,
        );
      }
    }

    finding.vulnerableSymbols = dedupeSymbols(
      finding.vulnerabilities.flatMap((vuln) => vuln.symbols),
    );
    finding.symbolSource = finding.vulnerableSymbols.length > 0 ? 'patch-diff' : 'none';

    if (finding.vulnerabilities.some((vuln) => vuln.symbolReachability === 'reachable_function')) {
      finding.functionReachability = 'reachable_function';
    } else if (
      finding.vulnerabilities.every((vuln) => vuln.symbolReachability === 'not_called')
    ) {
      finding.functionReachability = 'not_called';
    } else {
      finding.functionReachability = 'unknown';
    }

    finding.evidence = finding.evidence.slice(0, 10);
  }

  if (showProgress && process.stderr.isTTY) process.stderr.write('\n');
}

/**
 * Inspect resolved packages for install-time and runtime malicious behavior.
 * Packages that are not imported are still inspected when they ship lifecycle
 * scripts, because `npm install` executes those regardless of imports.
 */
async function runMalwareInspection(
  projectPath: string,
  dependencies: DependencyInfo[],
  findings: Finding[],
  warnings: string[],
  showProgress: boolean,
): Promise<void> {
  const cacheRoot = path.join(projectPath, '.reach-cache');

  const byName = new Map<string, DependencyInfo>();
  for (const dep of dependencies) {
    const current = byName.get(dep.name);
    if (!current || dep.depth < current.depth) byName.set(dep.name, dep);
  }

  for (const finding of findings) {
    const hasMaliciousAdvisory = finding.vulnerabilities.some((vuln) => vuln.malicious);
    if (finding.reachability === 'not_imported' && !hasMaliciousAdvisory) continue;

    const dep = byName.get(finding.package);
    if (!dep) continue;

    let dir = dep.location;
    try {
      await fs.access(path.join(dir, 'package.json'));
    } catch {
      try {
        dir = await extractPackage(finding.package, finding.version, cacheRoot);
      } catch {
        continue;
      }
    }

    if (showProgress && process.stderr.isTTY) {
      process.stderr.write(`\rinspecting ${finding.package}@${finding.version} for malware...`);
    }

    try {
      const inspection = await inspectPackage(dir);
      finding.malwareSignals = inspection.signals;
    } catch (error) {
      warnings.push(
        `Malware inspection failed for ${finding.package}@${finding.version}: ${
          error instanceof Error ? error.message : String(error)
        }`,
      );
    }
  }

  if (showProgress && process.stderr.isTTY) process.stderr.write('\n');
}

program.parseAsync(process.argv).catch((error: unknown) => {
  console.error(`reach: ${error instanceof Error ? error.message : String(error)}`);
  process.exitCode = 2;
});
