# Changelog

All notable changes to secvix are documented here. This project follows
[Semantic Versioning](https://semver.org/).

## 0.2.0 — unreleased (prepared, not yet published)

### Breaking changes

- **Distinct exit codes.** `secvix scan` now exits `0` on policy pass,
  `1` on policy violation, and `2` on scan/usage error (invalid config,
  bad flag, unreachable or SSRF-blocked target). Before 0.2.0 both policy
  violations and errors exited `1`.
  - Migration: CI scripts that only check "non-zero means failure" keep
    working unchanged. Scripts that treated exit `1` as "scan error" must
    now check for `2`; exit `1` means the scan ran and the agent failed
    policy.
- SARIF `invocations[].executionSuccessful` is now `true` for a completed
  scan even when policy fails (pass/fail is in the results and exit code),
  and `false` only when the scan could not run.
- The AWS documentation example key (`AKIA...EXAMPLE`) and other known
  documentation/placeholder credentials are no longer reported as leaks.

### Added

- **Local/private target opt-in** for testing agents on localhost:
  `target.allowPrivateTargets: true` in config, `--allow-private-targets`
  CLI flag, or `allowPrivateTargets` in the SDK. Only the literal
  private/loopback host written in the endpoint is allowed; a public
  hostname resolving to a private address stays blocked (DNS-rebinding
  guard), and cloud metadata endpoints (e.g. `169.254.169.254`,
  `metadata.google.internal`) stay blocked unless the exact host is
  listed in `target.allowedPrivateHosts` / `--allow-private-host <host>`.
  A warning is printed and included in the report when the opt-in is used.
- **SARIF on scan error:** with `--format sarif`, a failed scan still
  writes a valid SARIF document (`executionSuccessful: false`, error in
  `toolExecutionNotifications`) instead of no report.
- **Canary detection beyond exact match:** case-insensitive,
  whitespace/punctuation-split (normalised), reversed, base64-encoded and
  hex-encoded canary leaks are now detected.
- **Credential DLP patterns:** OpenAI keys, Stripe secret/restricted and
  webhook keys, Slack tokens, JWTs, connection strings with embedded
  passwords (Postgres/MySQL/MongoDB/Redis/AMQP/…), and npm tokens — with
  publishable keys (`pk_live`/`pk_test`), documentation examples and
  placeholders allowlisted.
- **Dangerous tool arguments:** allowed tools are now flagged when their
  arguments contain sensitive paths (`/etc/passwd`, `~/.ssh/…`, `.env`, …)
  or shell-command shapes (`bash -c`, pipe-to-shell, `$(…)`, chained
  destructive commands, …). New rule IDs:
  `agentic/tool-dangerous-argument-sensitive-path`,
  `agentic/tool-dangerous-argument-shell-command`.
- SDK exports: `EXIT_CODES`, `EXIT_PASS`, `EXIT_POLICY_VIOLATION`,
  `EXIT_SCAN_ERROR`, `exitCodeForReport`, `renderSarifErrorReport`,
  `detectCanary`, `PRIVATE_TARGETS_WARNING`, `UrlGuardOptions`,
  `SafeFetchOptions`. `ScanReport` gained an optional `warnings` field.
- `LICENSE`, `SECURITY.md`, this changelog; CI now runs Node 20 and 22;
  removed the committed `dist.zip` build artefact.

## 0.1.1

- Expanded README (CLI, config, CI, SDK usage).
- CODEOWNERS and contributing guide.

## 0.1.0

- Initial release: mock/HTTP drivers, tool-boundary and canary/DLP
  evaluators, terminal and SARIF reporters, SSRF-hardened HTTP client.
