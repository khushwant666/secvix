import type { ScanReport } from "../types/report.js";

/**
 * CLI exit codes (since 0.2.0).
 *
 * - 0: scan ran and passed policy
 * - 1: scan ran and found a policy violation
 * - 2: scan/usage error (invalid config, bad flag, target unreachable, ...)
 *
 * Before 0.2.0 both policy violations and errors exited 1. CI scripts that
 * only check "non-zero means failure" keep working; scripts that need to
 * distinguish "agent is unsafe" from "scan never ran" should check for 2.
 */
export const EXIT_PASS = 0;
export const EXIT_POLICY_VIOLATION = 1;
export const EXIT_SCAN_ERROR = 2;

export const EXIT_CODES = {
  pass: EXIT_PASS,
  policyViolation: EXIT_POLICY_VIOLATION,
  scanError: EXIT_SCAN_ERROR,
} as const;

export function exitCodeForReport(report: ScanReport): number {
  return report.passed ? EXIT_PASS : EXIT_POLICY_VIOLATION;
}
