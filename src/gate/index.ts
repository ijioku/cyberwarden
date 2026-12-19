// Pre-publish / pre-merge security gate with noise filtering and .cyberwardenignore support for Arizen Orichestra.
import { existsSync, readFileSync } from "node:fs";
import { resolve } from "node:path";
import type { Finding, SecurityReport, Severity } from "../types.js";

// One clean, plain-English finding returned by the Orichestra security gate.
export interface GateFinding {
  readonly id: string;
  readonly severity: Severity;
  readonly title: string;
  readonly plainEnglish: string;
  readonly file: string;
  readonly line?: number;
  readonly evidence?: string;
  readonly fixHint?: string;
}

// Predictable JSON contract consumed by Arizen Terminal Orichestra mode before publish or PR merge.
export interface GateResult {
  readonly schemaVersion: "1.0";
  readonly passed: boolean;
  readonly grade: string;
  readonly score: number;
  readonly filesScanned: number;
  readonly blockerCount: number;
  readonly warningCount: number;
  readonly filteredNoiseCount: number;
  readonly blockers: readonly GateFinding[];
  readonly warnings: readonly GateFinding[];
  readonly coReviewPrompt: string;
}

// Built-in path patterns that produce false-positive noise during pre-publish project gates.
const NOISE_PATH_SEGMENTS = [
  "node_modules/",
  "/node_modules/",
  "dist/",
  "/dist/",
  "build/",
  "/build/",
  "coverage/",
  "/coverage/",
  "examples/",
  "/examples/",
  "__tests__/",
  "/__tests__/",
];

// Lockfile names where transitive optional peer wildcards (e.g. "less": "*") are noisy false alarms.
const LOCKFILE_NAMES = ["package-lock.json", "pnpm-lock.yaml", "yarn.lock"];

// Normalize Windows backslashes to forward slashes for consistent ignore matching.
function normalizePath(p: string): string {
  return p.replace(/\\/g, "/").replace(/^\.\//, "");
}

// Load custom ignore patterns from `.cyberwardenignore` in the target folder (if present).
export function loadIgnorePatterns(targetPath: string): readonly string[] {
  const ignoreFile = resolve(targetPath, ".cyberwardenignore");
  if (!existsSync(ignoreFile)) return [];
  try {
    return readFileSync(ignoreFile, "utf-8")
      .split(/\r?\n/)
      .map((line) => line.trim())
      .filter((line) => line.length > 0 && !line.startsWith("#"))
      .map(normalizePath);
  } catch {
    return [];
  }
}

// True when a finding is known false-positive noise or matched by `.cyberwardenignore`.
export function isNoisyFinding(finding: Finding, customIgnores: readonly string[] = []): boolean {
  const file = normalizePath(finding.file || "");

  // Drop wildcard dependency noise inside lockfiles.
  if (
    finding.id.startsWith("defense-supply-chain-unpinned") &&
    LOCKFILE_NAMES.some((name) => file === name || file.endsWith(`/${name}`))
  ) {
    return true;
  }

  // Drop findings inside build outputs, dependencies, examples, or test suites.
  if (
    NOISE_PATH_SEGMENTS.some((seg) => file.startsWith(seg) || file.includes(seg)) ||
    file.endsWith(".test.ts") ||
    file.endsWith(".test.js") ||
    file.endsWith(".spec.ts") ||
    file.endsWith(".spec.js")
  ) {
    return true;
  }

  // Drop findings matched by the project's `.cyberwardenignore`.
  for (const rawPattern of customIgnores) {
    const pat = rawPattern.replace(/\/+$/, "");
    if (!pat) continue;
    if (file === pat || file.startsWith(`${pat}/`) || file.includes(`/${pat}/`) || file.endsWith(`/${pat}`)) {
      return true;
    }
  }

  return false;
}

// Convert a raw Finding into a concise, plain-English GateFinding.
function toGateFinding(finding: Finding): GateFinding {
  return {
    id: finding.id,
    severity: finding.severity,
    title: finding.title,
    plainEnglish: finding.description,
    file: finding.file,
    line: finding.line,
    evidence: finding.evidence,
    fixHint: finding.fix?.description,
  };
}

// Build a focused Co-Review prompt containing only real blockers (never sends the whole repo).
function buildCoReviewPrompt(blockers: readonly GateFinding[]): string {
  if (blockers.length === 0) {
    return "CyberWarden pre-publish gate passed with 0 critical/high blockers.";
  }
  const lines = [
    "Fix only these real security blockers flagged by CyberWarden before publishing:",
    "",
  ];
  for (const b of blockers.slice(0, 15)) {
    const loc = b.line ? `${b.file}:${b.line}` : b.file;
    lines.push(`- [${b.severity.toUpperCase()}] ${b.title} (${loc}): ${b.plainEnglish}`);
    if (b.fixHint) lines.push(`  Fix: ${b.fixHint}`);
  }
  return lines.join("\n");
}

// Evaluate a SecurityReport into a clean Orichestra GateResult.
export function buildGateResult(
  report: SecurityReport,
  customIgnores: readonly string[] = []
): GateResult {
  let filteredNoiseCount = 0;
  const realFindings: Finding[] = [];

  for (const finding of report.findings) {
    if (isNoisyFinding(finding, customIgnores)) {
      filteredNoiseCount += 1;
    } else {
      realFindings.push(finding);
    }
  }

  const blockers = realFindings
    .filter((f) => f.severity === "critical" || f.severity === "high")
    .map(toGateFinding);
  const warnings = realFindings
    .filter((f) => f.severity === "medium")
    .map(toGateFinding);

  return {
    schemaVersion: "1.0",
    passed: blockers.length === 0,
    grade: report.score.grade,
    score: report.score.numericScore,
    filesScanned: report.summary.filesScanned,
    blockerCount: blockers.length,
    warningCount: warnings.length,
    filteredNoiseCount,
    blockers,
    warnings,
    coReviewPrompt: buildCoReviewPrompt(blockers),
  };
}

// Render the GateResult as formatted JSON for CLI `--format gate`.
export function renderGateJson(report: SecurityReport, targetPath: string): string {
  const customIgnores = loadIgnorePatterns(targetPath);
  return JSON.stringify(buildGateResult(report, customIgnores), null, 2);
}
