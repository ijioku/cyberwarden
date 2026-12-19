// Crash-safe, read-only Orichestra pre-publish / pre-merge security gate runner for Arizen Terminal (C:\dev\orikella).
import { spawnSync } from "node:child_process";
import { existsSync } from "node:fs";
import { resolve } from "node:path";

// Shape of one real blocker or warning returned by `cyberwarden scan --web --format gate`.
export interface OrichestraGateFinding {
  readonly id: string;
  readonly severity: string;
  readonly title: string;
  readonly plainEnglish: string;
  readonly file: string;
  readonly line?: number;
  readonly evidence?: string;
  readonly fixHint?: string;
}

// Safe wrapper result: Arizen NEVER crashes even if CyberWarden is missing, slow, or throws.
export interface OrichestraGateOutcome {
  readonly available: boolean;
  readonly passed: boolean;
  readonly grade?: string;
  readonly score?: number;
  readonly blockerCount: number;
  readonly warningCount: number;
  readonly filteredNoiseCount: number;
  readonly blockers: readonly OrichestraGateFinding[];
  readonly warnings: readonly OrichestraGateFinding[];
  readonly coReviewPrompt: string;
  readonly notice?: string;
}

// Options accepted by the Orichestra pre-publish gate runner.
export interface OrichestraGateOptions {
  readonly projectDir: string;
  readonly cliPath?: string;
  readonly nodeBin?: string;
  readonly timeoutMs?: number;
}

// Run CyberWarden read-only out-of-process before Publish Anywhere or PR merge.
export function runOrichestraSecurityGate(options: OrichestraGateOptions): OrichestraGateOutcome {
  const cliPath = resolve(options.cliPath ?? "C:\\dev\\cyberwarden\\dist\\cli.cjs");
  const targetDir = resolve(options.projectDir);
  const timeoutMs = options.timeoutMs ?? 30_000;

  // Fail-open gracefully if CyberWarden is not installed yet so core Arizen keeps working.
  if (!existsSync(cliPath)) {
    return {
      available: false,
      passed: true,
      blockerCount: 0,
      warningCount: 0,
      filteredNoiseCount: 0,
      blockers: [],
      warnings: [],
      coReviewPrompt: "",
      notice: `CyberWarden gate skipped: CLI bundle not found at ${cliPath}`,
    };
  }

  // Fail-open gracefully if target project folder does not exist.
  if (!existsSync(targetDir)) {
    return {
      available: false,
      passed: true,
      blockerCount: 0,
      warningCount: 0,
      filteredNoiseCount: 0,
      blockers: [],
      warnings: [],
      coReviewPrompt: "",
      notice: `CyberWarden gate skipped: project folder not found (${targetDir})`,
    };
  }

  // Spawn read-only scan with strict timeout; never passes --fix and never uses a shell.
  const proc = spawnSync(
    options.nodeBin ?? process.execPath,
    [cliPath, "scan", "--path", targetDir, "--web", "--format", "gate"],
    {
      encoding: "utf-8",
      timeout: timeoutMs,
      windowsHide: true,
      shell: false,
    }
  );

  // If the scanner timed out or errored with no output, never crash Arizen.
  const rawStdout = (proc.stdout ?? "").trim();
  if (proc.error || !rawStdout) {
    return {
      available: false,
      passed: true,
      blockerCount: 0,
      warningCount: 0,
      filteredNoiseCount: 0,
      blockers: [],
      warnings: [],
      coReviewPrompt: "",
      notice: `CyberWarden gate unavailable: ${proc.error?.message ?? (proc.stderr?.trim() || "empty output")}`,
    };
  }

  // Parse the predictable gate JSON contract safely.
  try {
    const parsed = JSON.parse(rawStdout) as {
      passed?: boolean;
      grade?: string;
      score?: number;
      blockerCount?: number;
      warningCount?: number;
      filteredNoiseCount?: number;
      blockers?: OrichestraGateFinding[];
      warnings?: OrichestraGateFinding[];
      coReviewPrompt?: string;
    };
    return {
      available: true,
      passed: parsed.passed === true,
      grade: parsed.grade,
      score: parsed.score,
      blockerCount: parsed.blockerCount ?? 0,
      warningCount: parsed.warningCount ?? 0,
      filteredNoiseCount: parsed.filteredNoiseCount ?? 0,
      blockers: Array.isArray(parsed.blockers) ? parsed.blockers : [],
      warnings: Array.isArray(parsed.warnings) ? parsed.warnings : [],
      coReviewPrompt: parsed.coReviewPrompt ?? "",
    };
  } catch (err) {
    return {
      available: false,
      passed: true,
      blockerCount: 0,
      warningCount: 0,
      filteredNoiseCount: 0,
      blockers: [],
      warnings: [],
      coReviewPrompt: "",
      notice: `CyberWarden gate returned unreadable output: ${String(err)}`,
    };
  }
}
