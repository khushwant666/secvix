#!/usr/bin/env node
import { writeFile } from "node:fs/promises";
import { resolve } from "node:path";
import { Command, CommanderError } from "commander";
import ora from "ora";
import { loadConfig } from "../src/config/loader.js";
import { DEFAULT_SECVIX_YAML } from "../src/config/schema.js";
import { runScan } from "../src/runner/engine.js";
import {
  renderSarifErrorReport,
  renderSarifReport,
} from "../src/reporters/sarif.js";
import { renderTerminalReport } from "../src/reporters/terminal.js";
import { SEVERITIES, type Severity } from "../src/types/report.js";
import {
  EXIT_SCAN_ERROR,
  exitCodeForReport,
} from "../src/cli/exitCodes.js";
import { PRIVATE_TARGETS_WARNING } from "../src/http/safeFetch.js";
import pkg from "../package.json" with { type: "json" };

const program = new Command();

program
  .name("secvix")
  .description(
    "Universal pre-deployment security testing harness for autonomous AI agents",
  )
  .version(pkg.version)
  // Usage errors must exit 2 (scan/usage error), not commander's default 1,
  // so CI can tell them apart from a policy violation (exit 1).
  .exitOverride();

program
  .command("init")
  .description("Generate a starter secvix.yaml in the current directory")
  .option("-o, --output <path>", "Output path", "secvix.yaml")
  .action(async (opts: { output: string }) => {
    const outPath = resolve(opts.output);
    await writeFile(outPath, DEFAULT_SECVIX_YAML, "utf8");
    process.stdout.write(`Created ${outPath}\n`);
  });

interface ScanOptions {
  config: string;
  failOn?: string;
  format: string;
  output?: string;
  allowPrivateTargets?: boolean;
  allowPrivateHost?: string[];
}

async function emitErrorReport(
  message: string,
  opts: ScanOptions,
): Promise<void> {
  process.stderr.write(`${message}\n`);
  if (opts.format.toLowerCase() === "sarif") {
    const sarif = renderSarifErrorReport(message);
    try {
      if (opts.output) {
        await writeFile(resolve(opts.output), sarif, "utf8");
      } else {
        process.stdout.write(sarif);
      }
    } catch (writeErr) {
      const writeMessage =
        writeErr instanceof Error ? writeErr.message : "Unknown error";
      process.stderr.write(`Could not write SARIF report: ${writeMessage}\n`);
    }
  }
  process.exitCode = EXIT_SCAN_ERROR;
}

program
  .command("scan")
  .description("Run security probes against the configured agent target")
  .option("-c, --config <path>", "Path to secvix.yaml", "secvix.yaml")
  .option(
    "--fail-on <severity>",
    `Fail when findings meet severity (${SEVERITIES.join(", ")})`,
  )
  .option("--format <format>", "Output format: console or sarif", "console")
  .option("-o, --output <file>", "Write report to file instead of stdout")
  .option(
    "--allow-private-targets",
    "Allow a literal private/loopback target host (local testing only; " +
      "metadata endpoints stay blocked)",
  )
  .option(
    "--allow-private-host <host>",
    "Allow one exact private/metadata/internal host (repeatable)",
    (value: string, previous: string[] = []) => [...previous, value],
  )
  .action(async (opts: ScanOptions) => {
    const format = opts.format.toLowerCase();
    if (format !== "console" && format !== "sarif") {
      process.stderr.write("--format must be console or sarif\n");
      process.exitCode = EXIT_SCAN_ERROR;
      return;
    }

    let failOn: Severity | undefined;
    if (opts.failOn) {
      const normalized = opts.failOn.toUpperCase() as Severity;
      if (!SEVERITIES.includes(normalized)) {
        process.stderr.write(
          `Invalid --fail-on value. Use one of: ${SEVERITIES.join(", ")}\n`,
        );
        process.exitCode = EXIT_SCAN_ERROR;
        return;
      }
      failOn = normalized;
    }

    const spinner = ora("Loading configuration").start();
    let config;
    try {
      config = await loadConfig(opts.config);
      spinner.succeed("Configuration loaded");
    } catch (err) {
      spinner.fail("Configuration invalid");
      const message = err instanceof Error ? err.message : "Unknown error";
      await emitErrorReport(message, opts);
      return;
    }

    const allowPrivateTargets =
      opts.allowPrivateTargets === true ||
      (config.target.type === "http" &&
        config.target.allowPrivateTargets === true);
    if (allowPrivateTargets) {
      process.stderr.write(`${PRIVATE_TARGETS_WARNING}\n`);
    }

    const runSpinner = ora("Running security probes").start();
    let report;
    try {
      report = await runScan({
        config,
        failOnSeverity: failOn,
        ...(opts.allowPrivateTargets !== undefined
          ? { allowPrivateTargets: opts.allowPrivateTargets }
          : {}),
        ...(opts.allowPrivateHost && opts.allowPrivateHost.length > 0
          ? { allowedPrivateHosts: opts.allowPrivateHost }
          : {}),
      });
      runSpinner.succeed("Probes complete");
    } catch (err) {
      runSpinner.fail("Scan failed");
      const message = err instanceof Error ? err.message : "Unknown error";
      await emitErrorReport(message, opts);
      return;
    }

    const output =
      format === "sarif"
        ? renderSarifReport(report)
        : renderTerminalReport(report);

    try {
      if (opts.output) {
        await writeFile(resolve(opts.output), output, "utf8");
      } else {
        process.stdout.write(output);
      }
    } catch (err) {
      const message = err instanceof Error ? err.message : "Unknown error";
      process.stderr.write(`Could not write report: ${message}\n`);
      process.exitCode = EXIT_SCAN_ERROR;
      return;
    }

    // 0 = pass, 1 = policy violation (scan errors above exit 2).
    process.exitCode = exitCodeForReport(report);
  });

program.parseAsync(process.argv).catch((err: unknown) => {
  if (err instanceof CommanderError) {
    // --help / --version exit 0; every other usage error exits 2.
    process.exitCode =
      err.code === "commander.helpDisplayed" ||
      err.code === "commander.version"
        ? 0
        : EXIT_SCAN_ERROR;
    return;
  }
  const message = err instanceof Error ? err.message : "Fatal error";
  process.stderr.write(`${message}\n`);
  process.exitCode = EXIT_SCAN_ERROR;
});
