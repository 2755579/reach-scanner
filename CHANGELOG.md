# Changelog

All notable changes to this project are documented here.

## 0.4.0

- Added EPSS and CISA KEV enrichment with a reachability-weighted risk score (0–100) and priority tiers.
- Added static malicious-package detection: install scripts, encoded payloads, environment exfiltration, credential access, and obfuscation.
- Added OpenVEX 0.2.0 output through `--vex`.
- Added per-advisory symbol mapping and per-advisory function reachability.
- Added factory and instance call resolution, such as `const app = express(); app.get()`.
- Added `--fail-on critical`, `--fail-on high`, `--fail-on kev`, and `--fail-on malicious`.
- Added `--no-enrich`, `--no-malware`, and `REACH_OFFLINE=1`.
- Withdrawn OSV advisories are now excluded.
- Expanded the test suite to 21 tests.

## 0.3.0

- Added SARIF 2.1.0 output (`--sarif`).
- Added a composite GitHub Action and a self-scanning workflow.
- Added cross-package function call graph: application calls can be followed through package exports, re-exports, `require`, ESM imports, and local aliases.
- Added internal vulnerable symbol detection inside a dependency.
- Added 10 tests covering imports, patch diffs, direct calls, and cross-package paths.

## 0.2.0

- Added patch-diff symbol inference between vulnerable and fixed versions.
- Added function-level analysis for direct application calls.
- Added `--fail-on function`.
- Added CVSS v3 base score parsing for severity normalization.

## 0.1.0

- Initial package-level reachability scanner.
- Parses `package-lock.json` with Arborist.
- Queries OSV batch API and fetches advisory details.
- Outputs JSON and a console report.
