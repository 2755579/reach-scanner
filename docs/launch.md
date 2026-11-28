# Launch playbook

This document is the promotion plan for `reach`. It is intentionally practical: what to say, where to say it, and in what order.

## Positioning

**One-liner:** `reach` tells you whether a vulnerable npm function is actually reachable from your code — then ranks it with EPSS and CISA KEV, flags malicious packages, and emits OpenVEX.

**Longer version:** SCA tools report vulnerable dependencies. `reach` adds function-level reachability: it diffs the vulnerable and fixed versions, then walks the call graph from your application into dependencies. It enriches each advisory with real exploitation data, detects malicious install and runtime behavior, and produces evidence you can act on. The result is fewer false positives and a defensible VEX statement for every finding.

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
- [ ] Release `v0.4.0` with the npm tarball attached.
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
> It also prioritizes what is left with EPSS and the CISA KEV catalog, runs static heuristics for malicious install scripts and encoded payloads, and writes OpenVEX so the result can be consumed by other tools.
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

---

## 中文渠道文案

面向中文开发者时，不要直译英文稿。先讲“告警太多、无法判断”，再讲“函数级可达性”，最后才放仓库链接。

### 标题库

- 依赖有漏洞，但你的代码根本没调用它：一个函数级可达性扫描器
- 我们为什么不再按“包”判断 npm 漏洞
- 从 200 条告警到 3 条：npm 供应链漏洞的可达性分析
- 别再为永远不会调用的依赖打补丁
- 一个能给出调用链的 npm 漏洞扫描器

### 掘金文章草稿

标题：**别再为永远不会调用的依赖打补丁：npm 漏洞的函数级可达性分析**

开头：

> 大多数依赖扫描器只回答“这个包有没有漏洞”。但在真实项目里，更关键的问题是：这个漏洞对应的函数，到底会不会被调用？
>
> 我们做了一个小工具 `reach`，它会下载漏洞版和修复版，差分出变更函数，再从应用代码出发走调用图。它甚至能发现 `express.urlencoded -> body-parser.urlencoded` 这种跨包路径。

正文结构：

1. 一个真实例子：同一个项目里，4 个漏洞的 4 种结论
2. 为什么包级 SBOM 会产生大量误报（引用 2026 CODASPY 案例研究）
3. 实现拆解：lockfile、OSV、补丁差分、调用图
4. 为什么 `unknown` 比“安全”更诚实
5. 当前限制：原型方法分发、动态 require、按包聚合
6. 如何试用与反馈

结尾 CTA：

> 仓库：https://github.com/2755579/reach-scanner
> 如果你也遇到过“升级了但根本调不到”的漏洞，欢迎带最小复现来提 issue。

### 知乎回答草稿

适合问题：

- “npm 依赖漏洞扫描误报太多怎么办？”
- “如何判断一个 npm 漏洞是否真的影响自己的项目？”
- “有哪些好用的供应链安全工具？”

回答开头：

> 先给结论：不要只看“包是否包含漏洞”，要看“漏洞函数是否可达”。我们做了一个开源工具，思路是补丁差分 + 跨包调用图。

中间用 3 个要点：

1. 包级扫描为什么误报高；
2. 函数级可达性怎么做；
3. 为什么无法确定时要输出 `unknown`。

结尾：

> 工具还很早期，npm only，原型方法分发没完全解析。欢迎拍砖，尤其是误报/漏报的最小复现。

### V2EX 帖子草稿

节点：程序员 / Node.js

标题：**做了个 npm 漏洞扫描器，尝试判断漏洞函数到底会不会被调用**

正文：

> 最近在排查依赖漏洞，发现很多告警的包其实根本没被引用，或者引用了但漏洞函数没被调用。
>
> 写了个小工具 `reach`：解析 package-lock，查 OSV，`--deep` 时下载漏洞版和修复版做函数差分，再从应用代码走调用图。能给出类似 `express.urlencoded -> body-parser.urlencoded` 的跨包路径。
>
> 目前支持 npm，原型方法分发还没完全解析，所以很多结果是 `unknown`，不会假装安全。
>
> 仓库：https://github.com/2755579/reach-scanner
> 想听听大家对“unknown 优先于 false safe”这个取舍的看法。

### 开源中国 / InfoQ 简介

> `reach` 是一个面向 npm 供应链的函数级可达性扫描器。它不替代 SCA，而是在漏洞告警之后补一层调用路径证据：通过补丁差分推断变更函数，再沿应用与依赖的调用图判断是否可达。项目已开源，提供 CLI、SARIF 输出和 GitHub Action。

### 公众号 / 即刻短文案

> 依赖有漏洞，不等于你的项目可利用。
> `reach` 会告诉你：这个漏洞函数到底有没有被调用到，包括通过传递依赖。
> 开源、可本地跑、不执行包代码。
> https://github.com/2755579/reach-scanner

### B 站 3 分钟演示脚本

1. 0:00–0:20 问题：200 条依赖告警，先修哪个？
2. 0:20–0:50 演示 `reach scan . --deep`
3. 0:50–1:30 解释三个结果：直接可达、跨包可达、未引用
4. 1:30–2:20 讲补丁差分与调用图
5. 2:20–2:50 讲限制：`unknown`、原型方法、npm only
6. 2:50–3:00 CTA：仓库与 issue

### 发布顺序

1. 掘金发技术长文（主阵地）
2. V2EX 发简短分享（收集反馈）
3. 知乎回答 1–2 个相关问题（不要一稿多投）
4. 开源中国 / InfoQ 投递简介
5. 公众号 / 即刻发短文案
6. B 站发 3 分钟演示

### 中文社区注意事项

- 先讲问题和取舍，再放链接；不要标题党。
- 明确写出限制，尤其是 `unknown` 和 npm only。
- 不要承诺“零误报”或“证明安全”。
- 每个渠道用不同开头，避免被判定为重复灌水。
- 有人提误报时，优先要最小复现，不要争论。
