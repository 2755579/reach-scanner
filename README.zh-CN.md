# reach

[English](README.md) | **简体中文**

[![ci](https://github.com/2755579/reach-scanner/actions/workflows/ci.yml/badge.svg)](https://github.com/2755579/reach-scanner/actions/workflows/ci.yml)
[![license](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![node](https://img.shields.io/badge/node-%3E%3D20-brightgreen.svg)](package.json)

**别再为永远不会调用的依赖打补丁。**

`reach` 是一个面向 npm 供应链漏洞的**函数级可达性扫描器**。它回答大多数 SCA 工具不会回答的问题：

> 这个漏洞对应的函数，到底会不会被我的代码调用到？包括通过传递依赖调用。

依赖存在，不等于可利用。`reach` 要么给你一条调用路径，要么明确告诉你“没找到”。

从 0.4.0 起，它还会用 **EPSS** 和 **CISA KEV** 给每条漏洞排序，检测**恶意包行为**（安装脚本、编码载荷、凭据外传），并输出 **OpenVEX**，让下游扫描器直接复用你的判断。

## 30 秒看懂

| 问题 | 普通 SCA | reach |
| --- | --- | --- |
| 这个依赖有漏洞吗？ | 有 | 有 |
| 这个包被引用了吗？ | 有时 | 有 |
| 变更的函数被直接调用了吗？ | 没有 | 有 |
| 会通过其他包间接调用吗？ | 没有 | 尽力分析 |
| 会按真实利用概率（EPSS/KEV）排序吗？ | 很少 | 会 |
| 能发现恶意包而不只是 CVE 吗？ | 有时 | 会 |
| 会把自己的判断输出成 VEX 吗？ | 很少 | 会 |
| 无法确定时会说 `unknown` 吗？ | 很少 | 会 |

## 为什么做这个

在一项 2026 年 CODASPY 的案例研究中，基于 SBOM 的漏洞扫描器误报率高达 **92%**，主要原因是它们把“永远不会执行的代码”里的漏洞也标了出来（[论文](https://dl.acm.org/doi/10.1145/3800506.3803490)）。

`reach` 补的就是这一层，它运行在现有 SCA 工具之后：

1. 解析 `package-lock.json`，构建真实依赖树；
2. 查询 OSV，拿到漏洞与恶意包公告；
3. 用 EPSS 和 CISA KEV 为每条公告补充真实利用情报；
4. 加 `--deep` 时，下载漏洞版本和修复版本，按公告差分出变更函数，再从应用代码出发，沿着函数调用和包边界走一遍；
5. 输出控制台、JSON、SARIF 和 OpenVEX，给出风险分；证据不足时明确标记 `unknown`。

## 实际输出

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

看这四个结果：

- `lodash`：应用直接调用了 `template`，有具体路径，风险分最高；
- `body-parser`：应用没有直接引用它，但路径是 `express.urlencoded` → `body-parser.urlencoded`；
- `qs`：包可达，但变更函数没有被证明调用，保持 `unknown`；
- `minimist`：完全没有被引用，即使 CVE 严重等级高，也会被降级。

`unknown` 是刻意设计的。动态调用、原型方法分发、无法解析的再导出，都不会被当成“安全”。

## 适合谁

- 被依赖告警淹没的 Node.js / TypeScript 团队；
- 需要排查传递依赖 CVE 的安全工程师；
- 想要低误报 CI 门禁的 DevSecOps 团队；
- 需要调用路径证据做合规评审的维护者。

## 工作原理

| 层次 | 作用 |
| --- | --- |
| Lockfile | 用 Arborist 读取 `package-lock.json`，构建真实依赖树 |
| 漏洞库 | 批量查询 OSV，归一化严重等级与修复版本 |
| 威胁情报 | 拉取 EPSS 利用概率和 CISA KEV 目录，计算按可达性加权的风险分 |
| 补丁差分 | 下载漏洞版与修复版，给函数做指纹，按单条公告推断哪些函数变了 |
| 调用图 | 从应用代码出发，穿过本地函数、包导出、再导出、`require`、ESM 导入，以及 `express()` 这类工厂创建的对象 |
| 恶意检测 | 静态识别安装脚本、编码载荷、环境变量外传、凭据访问和混淆代码 |
| 报告 | 控制台、JSON、SARIF 2.1.0、OpenVEX 0.2.0 |

包代码只做静态分析，不会被执行。

## 安装

```bash
# GitHub Release 安装包（现在就能用）
npm install -g https://github.com/2755579/reach-scanner/releases/download/v0.4.0/reach-supply-chain-0.4.0.tgz

# npm 包（发布后可用）
npm install -g reach-supply-chain

# 不安装直接跑
npx reach-supply-chain scan .
```

从源码：

```bash
git clone https://github.com/2755579/reach-scanner.git
cd reach-scanner
npm ci
npm run build
node dist/cli.js scan fixtures/demo-app --deep
```

## 快速开始

```bash
# 包级扫描
reach scan .

# 函数级扫描
reach scan . --deep

# 输出报告
reach scan . --deep --out reach-report.json --sarif reach.sarif --vex reach.vex.json

# CI 门禁：只有变更函数真的可达时才失败
reach scan . --deep --fail-on function

# CI 门禁：出现 critical（含 KEV 在野利用、恶意包）就失败
reach scan . --deep --fail-on critical
```

### 参数

| 参数 | 说明 |
| --- | --- |
| `--deep` | 开启补丁差分和跨包调用分析 |
| `--prod-only` | 忽略 devDependencies |
| `--out <file>` | 输出 JSON 报告 |
| `--sarif <file>` | 输出 SARIF 2.1.0 报告 |
| `--vex <file>` | 输出 OpenVEX 0.2.0 文档 |
| `--json` | 把 JSON 打到标准输出 |
| `--no-enrich` | 跳过 EPSS 和 CISA KEV 情报（只保留可达性与严重等级） |
| `--no-malware` | 跳过静态恶意包检测 |
| `--fail-on <level>` | `none`、`reachable`、`function`、`critical`、`high`、`kev`、`malicious` |

设置 `REACH_OFFLINE=1` 可完全离线运行：跳过情报富化和 tarball 下载，报告仍然可用。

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

生产环境建议把 `uses:` 固定到具体 commit SHA。私有仓库上传 Code Scanning 需要 GitHub Advanced Security；公开仓库免费。

## 结果含义

| 字段 | 含义 |
| --- | --- |
| `reachability` | `reachable_package`、`not_imported`、`unknown` |
| `functionReachability` | `reachable_function`、`not_called`、`unknown` |
| `priority` | `critical`、`high`、`medium`、`low`、`info`、`none` |
| `riskScore` | 0–100，综合严重等级、可达性、EPSS 和 KEV |
| `vulnerableSymbols` | 漏洞版与修复版之间发生变化的函数，按单条公告归属 |
| `symbolReachability` | 单条公告的函数级结果（`reachable_function`、`not_called`、`unknown`） |
| `epss` / `epssPercentile` | FIRST EPSS 的利用概率与排名 |
| `inKev` / `kevRansomware` | CISA 已知在野利用目录状态 |
| `malwareSignals` | 安装期或运行期恶意行为的静态证据 |
| `evidence` | 得出该结果的调用路径或源码位置 |

OpenVEX 会把结果映射为标准状态：可达代码为 `affected`，未使用包为 `not_affected`（理由 `vulnerable_code_not_in_execute_path`），调用图不完整时为 `under_investigation`。

## 安全性

- 包 tarball 下载到 `.reach-cache/`，只做静态分析；
- 不执行包代码；
- 源码不会离开你的机器，只会访问 npm registry、OSV、FIRST EPSS 和 CISA KEV；
- 设置 `REACH_OFFLINE=1` 可关闭全部外部情报。

## 当前限制

- 只支持 npm / `package-lock.json`；
- 原型和动态字符串分发只能部分解析，无法解析的路径会保持 `unknown`，不会被当成安全；
- 每个包最多 500 个文件，跨包遍历最多 100 个包；
- `--deep` 需要联网下载漏洞版和修复版 tarball；
- 恶意检测是静态启发式，对执行异常安装或网络行为的正规包可能产生误报。

## 路线图

- 支持 pnpm 和 yarn；
- 增加 CycloneDX SBOM 输出；
- 更深入地解析 CommonJS `require` 的类型化调用；
- 发布带 provenance 的 npm 包；
- CI 缓存预热。

## 贡献

见 [CONTRIBUTING.md](CONTRIBUTING.md)。安全问题请走 [Security](SECURITY.md)。

如果它帮你省下一次不必要的升级，点个 star 能让更多开发者看到。

## 许可证

MIT，见 [LICENSE](LICENSE)。
