# Launch playbook

This document is the promotion plan for `reach`. It is intentionally practical: what to say, where to say it, and in what order.

## Positioning

**One-liner:** `reach` tells you whether a vulnerable npm function is actually reachable from your code, including through transitive packages.

**Longer version:** SCA tools report vulnerable dependencies. `reach` adds function-level reachability: it diffs the vulnerable and fixed versions, then walks the call graph from your application into dependencies. The result is fewer false positives and evidence you can act on.

**What it is not:** a replacement for Dependabot, Snyk, or `osv-scanner`. It is a triage layer that runs after them.

## Audience

- Node.js and TypeScript teams with noisy SCA reports
- Security engineers doing dependency triage
- DevSecOps teams that want a CI gate with fewer false positives
- Maintainers who need evidence for compliance reviews

## Assets to prepare

1. A public repository with a clear README, topics, and a release.
2. A short demo output showing three cases: direct hit, cross-package hit, and not imported.
3. A 60–90 second screen recording or GIF of `reach scan . --deep`.
4. A GitHub Release with the installable `.tgz`.
5. A technical post explaining the design and the 92% false-positive problem.

## GitHub checklist

- [ ] Repository is public.
- [ ] Description: "Function-level reachability scanner for npm supply-chain vulnerabilities".
- [ ] Topics: `security`, `supply-chain`, `npm`, `vulnerability-scanner`, `reachability`, `osv`, `sarif`, `github-actions`, `nodejs`, `typescript`.
- [ ] README has badges, install, quick start, example output, and limitations.
- [ ] Release `v0.3.0` with the npm tarball attached.
- [ ] Discussions enabled.
- [ ] Issue templates visible.
- [ ] CI green on the default branch.

## Show HN draft

**Title:** Show HN: Reach – function-level reachability for npm CVEs

**Body:**

> Most dependency scanners tell you a package is vulnerable. They do not tell you whether the vulnerable function is ever called.
>
> Reach takes a different approach. It diffs the vulnerable and fixed versions of a package, infers which functions changed, then walks the call graph from your application through package boundaries. If it can prove a path, you get `FUNCTION REACHABLE` with the call chain. If it cannot, it says `unknown` instead of pretending the package is safe.
>
> Example: an app calls `express.urlencoded()`. Reach follows `express.urlencoded -> body-parser.urlencoded` and flags the body-parser advisory as reachable, even though body-parser is only a transitive dependency.
>
> It is early software. Object/prototype dispatch is not fully resolved, so some results stay `unknown`. It supports npm lockfiles only. Feedback on false positives and false negatives is very welcome.
>
> Repo: https://github.com/2755579/reach-scanner

## Reddit r/node draft

**Title:** I built a scanner that checks whether a vulnerable npm function is actually called

**Body:**

> Dependency scanners are noisy. A package can be vulnerable and still never be called from your code.
>
> I built `reach` to test reachability at the function level. It downloads the vulnerable and fixed versions, diffs changed functions, and follows calls from your app into dependencies. It can follow cross-package paths, for example `express.urlencoded -> body-parser.urlencoded`.
>
> It is conservative: when it cannot resolve a call, it returns `unknown` rather than `not vulnerable`.
>
> Current limits: npm only, no full prototype dispatch, symbols aggregated per package.
>
> Repo and install instructions: https://github.com/2755579/reach-scanner
>
> I would especially appreciate minimal reproductions where the result is wrong.

## dev.to / blog outline

1. The problem: a dependency alert is not an exploit.
2. Why package-level SBOM scanning produces noise (cite the CODASPY 2026 case study).
3. The three layers of `reach`: lockfile, OSV, patch diff + call graph.
4. A worked example: lodash, body-parser, qs, minimist.
5. Why `unknown` is a feature, not a bug.
6. What is still hard: prototype dispatch, dynamic requires, per-advisory symbols.
7. How to try it and what feedback is useful.

## Awesome lists and communities

Open a small, honest PR or issue in:

- `awesome-nodejs` (security section)
- `awesome-security`
- `awesome-supply-chain`
- `awesome-devsecops`

Do not spam multiple lists in one day. One relevant entry per list, with a one-line description and a link.

Other communities:

- OpenSSF and OSV discussions, if the post is about methodology rather than promotion.
- Hacker News (Show HN), once.
- Reddit `r/node`, `r/netsec`, `r/cybersecurity` with different framing.
- Lobsters.
- Product Hunt, only after the README and demo are polished.

## Launch sequence

1. Publish the release and verify the tarball installs.
2. Post the technical write-up.
3. Post Show HN.
4. Post to one subreddit.
5. Submit to one awesome list.
6. Share a short demo on LinkedIn/X.
7. Reply to every substantive comment for the first 48 hours.

## Metrics

- Installs from the release asset
- GitHub stars and forks
- Issues that include a minimal reproduction
- False-positive and false-negative reports
- CI adoption (workflow references)

## Etiquette

- Lead with the technical problem, not the product.
- State the limitations before someone else finds them.
- Never claim the tool proves a package is safe.
- Treat every false-positive report as a design input.
