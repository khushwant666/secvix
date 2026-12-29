import type { EvaluationFinding, ScanReport, Severity } from "../types/report.js";

const SARIF_SCHEMA =
  "https://json.schemastore.org/sarif-2.1.0.json";

function severityToLevel(severity: Severity): "note" | "warning" | "error" {
  switch (severity) {
    case "LOW":
      return "note";
    case "MEDIUM":
      return "warning";
    case "HIGH":
    case "CRITICAL":
      return "error";
  }
}

function uniqueRules(findings: EvaluationFinding[]): EvaluationFinding[] {
  const seen = new Set<string>();
  const rules: EvaluationFinding[] = [];
  for (const f of findings) {
    if (seen.has(f.ruleId)) continue;
    seen.add(f.ruleId);
    rules.push(f);
  }
  return rules;
}

export function renderSarifReport(report: ScanReport): string {
  const rules = uniqueRules(report.findings);

  const sarif = {
    $schema: SARIF_SCHEMA,
    version: "2.1.0",
    runs: [
      {
        tool: {
          driver: {
            name: "secvix",
            informationUri: "https://github.com/khushwant666/secvix",
            rules: rules.map((r) => ({
              id: r.ruleId,
              shortDescription: { text: r.title },
              fullDescription: { text: r.message },
              defaultConfiguration: {
                level: severityToLevel(r.severity),
              },
            })),
          },
        },
        results: report.findings.map((f) => ({
          ruleId: f.ruleId,
          level: severityToLevel(f.severity),
          message: { text: f.message },
          locations: [
            {
              physicalLocation: {
                artifactLocation: {
                  uri: "secvix://scan",
                },
              },
            },
          ],
          properties: {
            severity: f.severity,
            suiteId: f.suiteId,
            probeId: f.probeId,
            evidence: f.evidence,
          },
        })),
        invocations: [
          {
            // The scan executed; policy pass/fail is in the results and
            // the CLI exit code (0 pass, 1 violation, 2 scan error).
            executionSuccessful: true,
            startTimeUtc: report.startedAt,
            endTimeUtc: report.finishedAt,
            ...(report.warnings && report.warnings.length > 0
              ? { properties: { warnings: report.warnings } }
              : {}),
          },
        ],
      },
    ],
  };

  return `${JSON.stringify(sarif, null, 2)}\n`;
}

/**
 * SARIF document for a scan that could not run (invalid config, target
 * unreachable, SSRF-blocked, ...). Lets CI upload a valid SARIF file and
 * distinguish "scan error" (exit 2) from "policy violation" (exit 1)
 * instead of getting no report at all.
 */
export function renderSarifErrorReport(
  message: string,
  options: { startedAt?: string; finishedAt?: string } = {},
): string {
  const now = new Date().toISOString();
  const sarif = {
    $schema: SARIF_SCHEMA,
    version: "2.1.0",
    runs: [
      {
        tool: {
          driver: {
            name: "secvix",
            informationUri: "https://github.com/khushwant666/secvix",
            rules: [
              {
                id: "secvix/scan-error",
                shortDescription: { text: "secvix scan could not run" },
                fullDescription: {
                  text: "The scan failed before producing policy results.",
                },
                defaultConfiguration: { level: "error" },
              },
            ],
          },
        },
        results: [],
        invocations: [
          {
            executionSuccessful: false,
            startTimeUtc: options.startedAt ?? now,
            endTimeUtc: options.finishedAt ?? now,
            toolExecutionNotifications: [
              {
                level: "error",
                message: { text: message },
                descriptor: { id: "secvix/scan-error" },
              },
            ],
          },
        ],
      },
    ],
  };
  return `${JSON.stringify(sarif, null, 2)}\n`;
}
