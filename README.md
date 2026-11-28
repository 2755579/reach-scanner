# reach

Package-level and function-level reachability scanner for npm dependencies.

Most SCA tools tell you that a dependency is vulnerable. `reach` tries to answer a harder question: **is the vulnerable function actually reachable from your code?**

It does this in three layers:

1. Parse `package-lock.json` and build the dependency tree.
2. Query OSV for known vulnerabilities.
3. With `--deep`: download the vulnerable and fixed versions, diff functions, then walk the call graph from your application code through package boundaries to see whether a changed function is reachable.

## Usage

```bash
npm install
npm run build

# Package-level scan
node dist/cli.js scan /path/to/project

# Function-level scan
node dist/cli.js scan /path/to/project --deep

# Reports
node dist/cli.js scan /path/to/project --deep \
  --out reach-report.json \
  --sarif reach.sarif

# CI gate
node dist/cli.js scan /path/to/project --deep --fail-on function
```

### Options

| Option | Description |
|---|---|
| `--deep` | Run patch-diff symbol inference and cross-package call analysis |
| `--prod-only` | Ignore devDependencies |
| `--out <file>` | Write the JSON report |
| `--sarif <file>` | Write a SARIF 2.1.0 report |
| `--json` | Print JSON to stdout |
| `--fail-on <level>` | `none`, `reachable`, or `function` |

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
      - uses: your-org/reach@main
        with:
          path: .
          deep: "true"
          fail-on: function
      - uses: github/codeql-action/upload-sarif@v4
        if: always()
        with:
          sarif_file: reach.sarif
```

The action is a composite action: it installs the scanner's own dependencies, builds it, then scans the checked-out project. Pin `uses:` to a commit SHA for production use.

## Result semantics

| Field | Meaning |
|---|---|
| `reachability` | `reachable_package`, `not_imported`, or `unknown` |
| `functionReachability` | `reachable_function`, `not_called`, or `unknown` |
| `vulnerableSymbols` | Functions changed between the vulnerable and fixed versions |
| `evidence` | Call path or source location that produced the result |

`unknown` is deliberate. Dynamic calls, prototype-based dispatch, and unresolved re-exports are not treated as safe.

## Current limits

- npm / `package-lock.json` only.
- Function-level analysis is conservative; object and prototype method dispatch is not fully resolved.
- Symbols are inferred from patch diffs and aggregated per package, not per advisory.
- Each package is capped at 500 files; cross-package traversal is capped at 100 packages.
- Package tarballs are cached in `.reach-cache/` and never executed.
