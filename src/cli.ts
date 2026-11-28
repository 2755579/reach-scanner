#!/usr/bin/env node
import { Command } from 'commander';
import fs from 'node:fs/promises';
import path from 'node:path';
import { queryOsv } from './advisory/osv.js';
import { collectAppImports } from './graph/imports.js';
import { loadDependencies } from './ingest/lockfile.js';
import { analyzeCalls, collectAppCalls } from './reach/calls.js';
import { analyzeCrossPackage } from './reach/crosspkg.js';
import type { PackageGraph } from './reach/crosspkg.js';
import { computePackageReachability } from './reach/engine.js';
import { printReport } from './report/console.js';
import { writeJsonReport } from './report/json.js';
import { writeSarifReport } from './report/sarif.js';
import { extractPackage, pickFixedVersion } from './symbols/fetch.js';
import { diffPackageSymbols } from './symbols/fingerprint.js';
import type { DependencyInfo, Finding, ScanReport } from './types.js';

const program = new Command();

program
  .name('reach')
  .description('Package-level and function-level reachability scanner for npm projects')
  .version('0.3.0');

program
  .command('scan')
  .argument('[path]', 'project directory containing package-lock.json', '.')
  .option('--json', 'print the JSON report to stdout')
  .option('--out <file>', 'write the JSON report to a file')
  .option('--sarif <file>', 'write a SARIF 2.1.0 report')
  .option('--prod-only', 'ignore devDependencies')
  .option('--deep', 'infer vulnerable symbols via patch diff and analyze function-level calls')
  .option('--fail-on <level>', 'exit with code 1 when reachable vulnerabilities exist (reachable|function|none)', 'none')
  .action(
    async (
      target: string,
      options: {
        json?: boolean;
        out?: string;
        sarif?: string;
        prodOnly?: boolean;
        deep?: boolean;
        failOn?: string;
      },
    ) => {
      const projectPath = path.resolve(target);
      const showConsole = !options.json;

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
          });
        }

        const deepWarnings: string[] = [];
        if (options.deep) {
          await runDeepAnalysis(projectPath, dependencies, findings, deepWarnings, showConsole);
        }

        const rank = (finding: Finding): number => {
          if (finding.functionReachability === 'reachable_function') return 0;
          if (finding.reachability === 'reachable_package') return 1;
          if (finding.reachability === 'unknown') return 2;
          return 3;
        };
        findings.sort((a, b) => rank(a) - rank(b) || b.vulnerabilities.length - a.vulnerabilities.length);

        const report: ScanReport = {
          schemaVersion: '0.3.0',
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
          },
          findings,
          warnings: [...lockWarnings, ...importWarnings, ...reachWarnings, ...deepWarnings],
        };

        if (options.out) await writeJsonReport(report, options.out);
        if (options.sarif) await writeSarifReport(report, options.sarif);
        if (options.json) await writeJsonReport(report);
        if (showConsole) printReport(report);

        if (options.failOn === 'reachable' && report.summary.reachable > 0) {
          process.exitCode = 1;
        }
        if (options.failOn === 'function' && report.summary.functionReachable > 0) {
          process.exitCode = 1;
        }
      } catch (error) {
        console.error(`reach: ${error instanceof Error ? error.message : String(error)}`);
        process.exitCode = 2;
      }
    },
  );

async function runDeepAnalysis(
  projectPath: string,
  dependencies: DependencyInfo[],
  findings: Finding[],
  warnings: string[],
  showProgress: boolean,
): Promise<void> {
  const cacheRoot = path.join(projectPath, '.reach-cache');
  const graphCache = new Map<string, PackageGraph | null>();

  const byName = new Map<string, DependencyInfo>();
  for (const dep of dependencies) {
    const current = byName.get(dep.name);
    if (!current || dep.depth < current.depth) byName.set(dep.name, dep);
  }

  const appCalls = (await collectAppCalls(projectPath)).calls;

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

  for (const finding of findings) {
    if (finding.reachability === 'not_imported') continue;

    const fixedVersions = [...new Set(finding.vulnerabilities.flatMap((vuln) => vuln.fixedVersions))];
    const fixedVersion = pickFixedVersion(finding.version, fixedVersions);
    if (!fixedVersion) {
      warnings.push(`No fixed version available for ${finding.package}@${finding.version}.`);
      continue;
    }

    if (showProgress && process.stderr.isTTY) {
      process.stderr.write(
        `\ranalyzing ${finding.package}@${finding.version} -> ${fixedVersion}...`,
      );
    }

    try {
      const vulnerableDir = await extractPackage(finding.package, finding.version, cacheRoot);
      const fixedDir = await extractPackage(finding.package, fixedVersion, cacheRoot);
      const symbols = await diffPackageSymbols(vulnerableDir, fixedDir);

      finding.vulnerableSymbols = symbols;
      finding.symbolSource = symbols.length > 0 ? 'patch-diff' : 'none';

      if (symbols.length === 0) {
        finding.functionReachability = 'unknown';
        warnings.push(
          `No changed functions found for ${finding.package}@${finding.version} -> ${fixedVersion}; function-level result is unknown.`,
        );
        continue;
      }

      const symbolNames = symbols.map((symbol) => symbol.name);
      const analysis = await analyzeCalls(projectPath, finding.package, symbolNames);
      finding.functionReachability = analysis.functionReachability;
      finding.evidence = analysis.evidence;

      if (analysis.functionReachability !== 'reachable_function') {
        const cross = await analyzeCrossPackage(
          appCalls,
          finding.package,
          new Set(symbolNames),
          resolveDir,
          graphCache,
        );

        if (cross.reachable) {
          finding.functionReachability = 'reachable_function';
          finding.evidence = cross.evidence;
        } else if (cross.unknown) {
          finding.functionReachability = 'unknown';
        }
      }
    } catch (error) {
      finding.symbolSource = 'none';
      finding.functionReachability = 'unknown';
      warnings.push(
        `Deep analysis failed for ${finding.package}@${finding.version}: ${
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
