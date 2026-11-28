# reach

**English** | [简体中文](README.zh-CN.md)

[![ci](https://github.com/2755579/reach-scanner/actions/workflows/ci.yml/badge.svg)](https://github.com/2755579/reach-scanner/actions/workflows/ci.yml)
[![license](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![node](https://img.shields.io/badge/node-%3E%3D20-brightgreen.svg)](package.json)

**Stop patching dependencies you never call.**

`reach` is a function-level reachability scanner for npm supply-chain vulnerabilities. It answers the question most scanners skip:

> Is the vulnerable function actually reachable from my code, including through transitive packages?

A dependency being present is not the same as being exploitable. `reach` gives you the call path, or tells you it could not find one.

Since 0.4.0 it also ranks every advisory with **EPSS** and **CISA KEV**, detects **malicious package behavior** (install scripts, encoded payloads, credential exfiltration), and exports **OpenVEX** so downstream scanners can consume the result.

## The 30-second version

| Question | Typical SCA | reach |
| --- | --- | --- |
| Is the dependency vulnerable? | Yes | Yes |
| Is the package imported? | Sometimes | Yes |
| Is the changed function called directly? | No | Yes |
| Is it reachable through another package? | No | Best effort |
| Does it prioritize by real exploitation (EPSS/KEV)? | Rarely | Yes |
| Does it detect malicious packages, not just CVEs? | Sometimes | Yes |
| Does it produce VEX for the decisions it makes? | Rarely | Yes |
| Does it say `unknown` instead of "safe"? | Rarely | Yes |

## Why this exists

In one 2026 CODASPY case study, SBOM-based vulnerability scanners produced a **92% false-positive rate**, largely because they flag vulnerabilities in code that is never called ([paper](https://dl.acm.org/doi/10.1145/3800506.3803490)).

That is the gap `reach` targets. It runs after your existing SCA tool and adds evidence:

1. Parse `package-lock.json` and build the dependency tree.
2. Query OSV for known vulnerabilities and malicious-package advisories.
3. Enrich each advisory with EPSS probability and CISA KEV status.
4. With `--deep`, diff the vulnerable and fixed versions to infer which functions changed, then walk the call graph from your application through package boundaries.
5. Emit console, JSON, SARIF, and OpenVEX with a risk score and an explicit `unknown` when evidence is incomplete.

## See it in action

```text
lodash@4.17.20  CRITICAL  REACHABLE
  FUNCTION REACHABLE  risk 97/100
  changed functions: toNumber, template, trim, trimEnd
  evidence: src/unsafe.js:4 calls lodash.template()
  HIGH     CVE-2021-23337  Code injection via template  EPSS 42.3%  fn reachable

body-parser@1.20.1  HIGH  REACHABLE
  FUNCTION REACHABLE  risk 78/100
  evidence: app -> express.urlencoded -> body-parser.urlencoded

qs@6.11.0  MEDIUM  REACHABLE
  FUNCTION UNKNOWN  risk 41/100
  changed functions: parseArrayValue, parseValues, parseObject, parseKeys, ...

minimist@1.2.5  INFO  NOT IMPORTED
  FUNCTION NOT CALLED  risk 2/100
```

What to notice:

- `lodash`: the app calls `template`, so the advisory has a concrete path and the highest score.
- `body-parser`: the app never imports it directly. The path is `express.urlencoded` → `body-parser.urlencoded`.
- `qs`: the package is reachable, but the changed functions are not proven called. It stays `unknown`.
- `minimist`: never imported, so its critical advisory is demoted even though the CVE severity is high.

`unknown` is deliberate. Dynamic calls, prototype dispatch, and unresolved re-exports are not treated as safe.

## Who it's for

- Node.js and TypeScript teams with noisy dependency alerts
- Security engineers triaging CVEs across transitive dependencies
- DevSecOps teams that want a CI gate with fewer false positives
- Maintainers who need call-path evidence for compliance reviews

## How it works

| Layer | What it does |
| --- | --- |
| Lockfile | Reads `package-lock.json` with Arborist and builds the real dependency tree |
| Advisories | Queries OSV in batches and normalizes severity and fixed versions |
| Intelligence | Fetches EPSS probability and the CISA KEV catalog, then computes a reachability-weighted risk score |
| Patch diff | Downloads vulnerable and fixed tarballs, fingerprints functions, and infers what changed per advisory |
| Call graph | Walks from application code through local functions, package exports, re-exports, `require`, ESM imports, and factory-created objects such as `express()` |
| Malware | Static heuristics for install scripts, encoded payloads, environment exfiltration, credential access, and obfuscation |
| Reports | Console, JSON, SARIF 2.1.0, and OpenVEX 0.2.0 |

Package code is analyzed statically and never executed.

## Install

```bash
# GitHub Release tarball (available now)
npm install -g https://github.com/2755579/reach-scanner/releases/download/v0.4.0/reach-supply-chain-0.4.0.tgz

# npm (after the npm release is published)
npm install -g reach-supply-chain

# or run without installing
npx reach-supply-chain scan .
```

From source:

```bash
git clone https://github.com/2755579/reach-scanner.git
cd reach-scanner
npm ci
npm run build
node dist/cli.js scan fixtures/demo-app --deep
```

## Quick start

```bash
# Package-level scan
reach scan .

# Function-level scan
reach scan . --deep

# Reports
reach scan . --deep --out reach-report.json --sarif reach.sarif --vex reach.vex.json

# CI gate: fail only when a changed function is reachable
reach scan . --deep --fail-on function

# CI gate: fail on anything critical, including KEV exploits and malicious packages
reach scan . --deep --fail-on critical
```

### Options

| Option | Description |
| --- | --- |
| `--deep` | Run patch-diff symbol inference and cross-package call analysis |
| `--prod-only` | Ignore devDependencies |
| `--out <file>` | Write the JSON report |
| `--sarif <file>` | Write a SARIF 2.1.0 report |
| `--vex <file>` | Write an OpenVEX 0.2.0 document |
| `--json` | Print JSON to stdout |
| `--no-enrich` | Skip EPSS and CISA KEV enrichment (reachability and severity only) |
| `--no-malware` | Skip static malicious-package heuristics |
| `--fail-on <level>` | `none`, `reachable`, `function`, `critical`, `high`, `kev`, or `malicious` |

Set `REACH_OFFLINE=1` to run fully offline. Enrichment and tarball downloads are skipped and the report stays usable.

## GitHub Action

```yaml
name: reach
on: [pull_request]

permissions:
  contents: read
  security-events: write

jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
      - uses: 2755579/reach-scanner@v0.4.0
        with:
          path: .
          deep: "true"
          fail-on: function
      - uses: github/codeql-action/upload-sarif@v4
        if: always()
        with:
          sarif_file: reach.sarif
```

Pin `uses:` to a commit SHA for production. Code scanning upload requires GitHub Advanced Security on private repositories; public repositories can use it for free.

## Result semantics

| Field | Meaning |
| --- | --- |
| `reachability` | `reachable_package`, `not_imported`, or `unknown` |
| `functionReachability` | `reachable_function`, `not_called`, or `unknown` |
| `priority` | `critical`, `high`, `medium`, `low`, `info`, or `none` |
| `riskScore` | 0–100, combining severity, reachability, EPSS, and KEV |
| `vulnerableSymbols` | Functions changed between the vulnerable and fixed versions, attributed per advisory |
| `symbolReachability` | Per-advisory function-level result (`reachable_function`, `not_called`, `unknown`) |
| `epss` / `epssPercentile` | Exploitation probability and rank from FIRST EPSS |
| `inKev` / `kevRansomware` | CISA Known Exploited Vulnerabilities status |
| `malwareSignals` | Static evidence of install-time or runtime malicious behavior |
| `evidence` | Call path or source location that produced the result |

OpenVEX statements map results to standard statuses: `affected` for reachable code, `not_affected` with `vulnerable_code_not_in_execute_path` for unused packages, and `under_investigation` when the call graph is incomplete.

## Safety

- Tarballs are downloaded to `.reach-cache/` and analyzed statically.
- Package code is never executed.
- No source code leaves your machine. The only network calls are to the npm registry, OSV, FIRST EPSS, and the CISA KEV feed.
- Set `REACH_OFFLINE=1` to disable all external enrichment.

## Limits

- npm / `package-lock.json` only.
- Prototype and dynamic string dispatch are partially resolved; unresolved paths stay `unknown` rather than being assumed safe.
- Each package is capped at 500 files; cross-package traversal is capped at 100 packages.
- Deep analysis needs network access to fetch the vulnerable and fixed tarballs.
- Malware heuristics are static and evidence-based; they can produce false positives on legitimate packages that perform unusual install or network operations.

## Roadmap

- pnpm and yarn lockfile support.
- CycloneDX SBOM output alongside VEX.
- Deeper type-aware call resolution for CommonJS `require` patterns.
- Published npm package with provenance.
- Optional cache warming for CI.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). For security reports, use the [Security tab](SECURITY.md).

If this saves you from one unnecessary upgrade, a star helps other developers find it.

## License

MIT. See [LICENSE](LICENSE).
