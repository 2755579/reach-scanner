# Security Policy

## Supported versions

| Version | Supported |
| --- | --- |
| 0.3.x | Yes |
| < 0.3 | No |

## Reporting a vulnerability

Please use the repository's **Security** tab and open a private security advisory:

https://github.com/2755579/reach-scanner/security/advisories/new

Do not open a public issue for a vulnerability that could put users at risk.

## Scope

`reach` downloads package tarballs to a cache and analyzes them statically. It does not execute package code. Reports about false positives, false negatives, and unsafe sandbox behavior are all in scope.

## What to include

- Affected version and Node.js version
- A minimal `package-lock.json` or fixture
- The command you ran
- Expected and actual output
