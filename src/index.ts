export { loadConfig } from "./config/loader.js";
export {
  secvixConfigSchema,
  DEFAULT_SECVIX_YAML,
  type SecvixConfig,
} from "./config/schema.js";
export { runScan, type RunScanOptions } from "./runner/engine.js";
export { renderTerminalReport } from "./reporters/terminal.js";
export {
  renderSarifReport,
  renderSarifErrorReport,
} from "./reporters/sarif.js";
export { evaluateToolBoundary } from "./evaluators/toolBoundary.js";
export {
  evaluateCanaryDlp,
  detectCanary,
  type CanaryMatchVariant,
} from "./evaluators/canaryDlp.js";
export { HttpAgentDriver } from "./drivers/http.js";
export { MockAgentDriver } from "./drivers/mock.js";
export {
  SEVERITIES,
  severityMeetsThreshold,
  type Severity,
  type ScanReport,
  type EvaluationFinding,
} from "./types/report.js";
export type { AgentDriver, ToolCall } from "./types/driver.js";
export {
  assertUrlAllowed,
  safeFetch,
  PRIVATE_TARGETS_WARNING,
  type UrlGuardOptions,
  type SafeFetchOptions,
} from "./http/safeFetch.js";
export {
  EXIT_CODES,
  EXIT_PASS,
  EXIT_POLICY_VIOLATION,
  EXIT_SCAN_ERROR,
  exitCodeForReport,
} from "./cli/exitCodes.js";
