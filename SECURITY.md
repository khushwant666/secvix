# Security Policy

## Supported versions

| Version | Supported |
|---------|-----------|
| 0.2.x   | Yes       |
| < 0.2   | No        |

## Reporting a vulnerability

Please do **not** open a public issue for a security vulnerability.

Report it privately via
[GitHub Security Advisories](https://github.com/khushwant666/secvix/security/advisories/new)
for this repository. Include:

- a description of the issue and its impact,
- steps or a minimal config to reproduce it,
- the secvix version and Node.js version you used.

You should receive an acknowledgement within a few days. Once a fix is
ready, it will be released and the advisory published with credit to the
reporter (unless you prefer to stay anonymous).

## Scope notes

secvix is a security testing harness: it sends probe prompts to an agent
endpoint you configure. Findings in *your agent's* responses are the
product working as intended, not vulnerabilities in secvix. Issues in
secvix itself — for example SSRF-guard bypasses, config-parsing flaws, or
credential leakage in reports — are in scope.
