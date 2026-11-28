export type Reachability = 'reachable_package' | 'not_imported' | 'unknown';
export type FunctionReachability = 'reachable_function' | 'not_called' | 'unknown';
export type Priority = 'critical' | 'high' | 'medium' | 'low' | 'info' | 'none';
export type SymbolSource = 'patch-diff' | 'none';

export interface DependencyInfo {
  name: string;
  version: string;
  dev: boolean;
  optional: boolean;
  depth: number;
  location: string;
}

export type Severity = 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW' | 'UNKNOWN';

export interface VulnerableSymbol {
  name: string;
  file?: string;
  change: 'modified' | 'removed';
}

export interface MalwareSignal {
  id: string;
  severity: 'critical' | 'high' | 'medium' | 'low';
  message: string;
  file?: string;
  line?: number;
}

export interface Vulnerability {
  id: string;
  aliases: string[];
  cve?: string;
  summary: string;
  severity: Severity;
  published?: string;
  modified?: string;
  fixedVersions: string[];
  references: string[];
  /** True when the advisory describes a malicious package (OSV `MAL-*`). */
  malicious: boolean;
  /** EPSS probability of exploitation in the next 30 days (0..1). */
  epss?: number;
  /** EPSS percentile (0..1) relative to all scored vulnerabilities. */
  epssPercentile?: number;
  /** Present in the CISA Known Exploited Vulnerabilities catalog. */
  inKev: boolean;
  /** KEV entry is tied to known ransomware campaigns. */
  kevRansomware: boolean;
  /** Symbols attributed to this specific advisory. */
  symbols: VulnerableSymbol[];
  symbolSource: SymbolSource;
  /** Function reachability for this advisory's own symbols. */
  symbolReachability: FunctionReachability;
  riskScore: number;
  priority: Priority;
}

export interface Finding {
  package: string;
  version: string;
  dev: boolean;
  reachability: Reachability;
  importedBy: string[];
  vulnerableSymbols: VulnerableSymbol[];
  symbolSource: SymbolSource;
  functionReachability: FunctionReachability;
  evidence: string[];
  vulnerabilities: Vulnerability[];
  priority: Priority;
  riskScore: number;
  malwareSignals: MalwareSignal[];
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
    critical: number;
    kev: number;
    malicious: number;
    epssHigh: number;
  };
  findings: Finding[];
  warnings: string[];
}
