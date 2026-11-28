# Contributing

Thanks for taking a look at `reach`.

## Development setup

```bash
npm ci
npm run build
npm test
npm run scan -- fixtures/demo-app
```

Deep analysis needs network access to the npm registry and OSV:

```bash
node dist/cli.js scan fixtures/demo-app --deep
```

## Project layout

| Path | Purpose |
| --- | --- |
| `src/ingest/` | Lockfile parsing |
| `src/graph/` | Source import extraction |
| `src/advisory/` | OSV queries and normalization |
| `src/reach/engine.ts` | Package-level reachability |
| `src/reach/calls.ts` | Application call collection |
| `src/reach/crosspkg.ts` | Cross-package function graph |
| `src/symbols/` | Tarball download and patch-diff symbol inference |
| `src/report/` | JSON, console, and SARIF output |

## Pull requests

1. Keep changes focused.
2. Add a test for behavior changes.
3. Run `npm run build` and `npm test`.
4. Update `CHANGELOG.md` for user-visible changes.
5. Explain false-positive or false-negative trade-offs in the PR description.

## Release process

1. Update `CHANGELOG.md` and `package.json`.
2. Run `npm ci && npm run build && npm test`.
3. Commit and push to `main`.
4. Create a GitHub Release with tag `vX.Y.Z`.
5. Attach the `npm pack` tarball to the release.
6. To publish to npm, add an `NPM_TOKEN` secret and publish the release. The `publish` workflow runs tests and `npm publish --provenance`.
