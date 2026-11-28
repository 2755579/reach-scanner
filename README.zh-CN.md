# reach

[English](README.md) | **简体中文**

[![ci](https://github.com/2755579/reach-scanner/actions/workflows/ci.yml/badge.svg)](https://github.com/2755579/reach-scanner/actions/workflows/ci.yml)
[![license](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![node](https://img.shields.io/badge/node-%3E%3D20-brightgreen.svg)](package.json)

**别再为永远不会调用的依赖打补丁。**

`reach` 是一个面向 npm 供应链漏洞的**函数级可达性扫描器**。它回答大多数 SCA 工具不会回答的问题：

> 这个漏洞对应的函数，到底会不会被我的代码调用到？包括通过传递依赖调用。

依赖存在，不等于可利用。`reach` 要么给你一条调用路径，要么明确告诉你“没找到”。

## 30 秒看懂

| 问题 | 普通 SCA | reach |
| --- | --- | --- |
| 这个依赖有漏洞吗？ | 有 | 有 |
| 这个包被引用了吗？ | 有时 | 有 |
| 变更的函数被直接调用了吗？ | 没有 | 有 |
| 会通过其他包间接调用吗？ | 没有 | 尽力分析 |
| 无法确定时会说 `unknown` 吗？ | 很少 | 会 |

## 为什么做这个

在一项 2026 年 CODASPY 的案例研究中，基于 SBOM 的漏洞扫描器误报率高达 **92%**，主要原因是它们把“永远不会执行的代码”里的漏洞也标了出来（[论文](https://dl.acm.org/doi/10.1145/3800506.3803490)）。

`reach` 补的就是这一层，它运行在现有 SCA 工具之后：

1. 解析 `package-lock.json`，构建真实依赖树；
2. 查询 OSV，拿到漏洞与修复版本；
3. 加 `--deep` 时，下载漏洞版本和修复版本，差分出变更函数，再从应用代码出发，沿着函数调用和包边界走一遍。

结果是一份更短的、有调用路径的证据清单；证据不足时明确给出 `unknown`。

## 实际输出

```text
lodash@4.17.20  REACHABLE
  FUNCTION REACHABLE
  changed functions: toNumber, template, trim, trimEnd
  evidence: src/unsafe.js:4 calls lodash.template()

body-parser@1.20.1  REACHABLE
  FUNCTION REACHABLE
  evidence: app -> express.urlencoded -> body-parser.urlencoded

qs@6.11.0  REACHABLE
  FUNCTION UNKNOWN
  changed functions: parseArrayValue, parseValues, parseObject, parseKeys, ...

minimist@1.2.5  NOT IMPORTED
  FUNCTION NOT CALLED
```

看这四个结果：

- `lodash`：应用直接调用了 `template`，有具体路径；
- `body-parser`：应用没有直接引用它，但路径是 `express.urlencoded` → `body-parser.urlencoded`；
- `qs`：包可达，但变更函数没有被证明调用，保持 `unknown`；
- `minimist`：完全没有被引用，它的 CRITICAL 漏洞不是优先项。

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
| 补丁差分 | 下载漏洞版与修复版，给函数做指纹，推断哪些函数变了 |
| 调用图 | 从应用代码出发，穿过本地函数、包导出、再导出、`require` 和 ESM 导入 |
| 报告 | 控制台、JSON、SARIF 2.1.0 |

包代码只做静态分析，不会被执行。

## 安装

```bash
# GitHub Release 安装包（现在就能用）
npm install -g https://github.com/2755579/reach-scanner/releases/download/v0.3.0/reach-supply-chain-0.3.0.tgz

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
reach scan . --deep --out reach-report.json --sarif reach.sarif

# CI 门禁：只有变更函数真的可达时才失败
reach scan . --deep --fail-on function
```

### 参数

| 参数 | 说明 |
| --- | --- |
| `--deep` | 开启补丁差分和跨包调用分析 |
| `--prod-only` | 忽略 devDependencies |
| `--out <file>` | 输出 JSON 报告 |
| `--sarif <file>` | 输出 SARIF 2.1.0 报告 |
| `--json` | 把 JSON 打到标准输出 |
| `--fail-on <level>` | `none`、`reachable`、`function` |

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
      - uses: 2755579/reach-scanner@v0.3.0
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
| `vulnerableSymbols` | 漏洞版与修复版之间发生变化的函数 |
| `evidence` | 得出该结果的调用路径或源码位置 |

## 安全性

- 包 tarball 下载到 `.reach-cache/`，只做静态分析；
- 不执行包代码；
- 源码不会离开你的机器，只会访问 npm registry 和 OSV。

## 当前限制

- 只支持 npm / `package-lock.json`；
- 对象和原型方法分发还没有完全解析，部分路径会保持 `unknown`；
- 符号按包聚合，尚未按单条 advisory 拆分；
- 每个包最多 500 个文件，跨包遍历最多 100 个包；
- `--deep` 需要联网下载漏洞版和修复版 tarball。

## 路线图

- 按单条 advisory 做符号映射；
- 解析对象/原型方法，打通 Express 路由链；
- 支持 pnpm 和 yarn；
- 发布带 provenance 的 npm 包；
- CI 缓存预热。

## 贡献

见 [CONTRIBUTING.md](CONTRIBUTING.md)。安全问题请走 [Security](SECURITY.md)。

如果它帮你省下一次不必要的升级，点个 star 能让更多开发者看到。

## 许可证

MIT，见 [LICENSE](LICENSE)。
