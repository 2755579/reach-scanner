export type Reachability = 'reachable_package' | 'not_imported' | 'unknown';
export type FunctionReachability = 'reachable_function' | 'not_called' | 'unknown';

export interface DependencyInfo {
  name: string;
  version: string;
  dev: boolean;
  optional: boolean;
  depth: number;
  location: string;
}

export type Severity = 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW' | 'UNKNOWN';

export interface Vulnerability {
  id: string;
  aliases: string[];
  summary: string;
  severity: Severity;
  published?: string;
  modified?: string;
  fixedVersions: string[];
  references: string[];
}

export interface VulnerableSymbol {
  name: string;
  file?: string;
  change: 'modified' | 'removed';
}

export interface Finding {
  package: string;
  version: string;
  dev: boolean;
  reachability: Reachability;
  importedBy: string[];
  vulnerableSymbols: VulnerableSymbol[];
  symbolSource: 'patch-diff' | 'none';
  functionReachability: FunctionReachability;
  evidence: string[];
  vulnerabilities: Vulnerability[];
}

export interface ScanReport {
  schemaVersion: string;
  generatedAt: string;
  project: {
    path: string;
    lockfile: string;
    packageCount: number;
  };
  summary: {
    dependencies: number;
    vulnerable: number;
    reachable: number;
    notImported: number;
    unknown: number;
    functionReachable: number;
  };
  findings: Finding[];
  warnings: string[];
}
