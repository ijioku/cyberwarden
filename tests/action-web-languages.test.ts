// Copyright 2026 Amarachukwu Chikwekwem, All Rights Reserved
//
// The public GitHub Action must not surprise people: with web: "true" it
// checks only what it checked before (JS/TS, HTML, .env, .gitignore). The
// Python, Rust, Ruby and package-list checks run only with
// web-more-languages: "true". Runs the built dist/action.js like GitHub does.

// Test tools from vitest
import { describe, it, expect, beforeAll, afterAll } from "vitest";
// Node tools for running the action and making a throwaway project
import { spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { tmpdir } from "node:os";
// The scanner, to check the same switch directly
import { scan } from "../src/scanner/index.js";

// The built action file
const ACTION_PATH = resolve("dist/action.js");
// A throwaway project holding only Python, Rust and Ruby problems
let project = "";

// Make the project once
beforeAll(() => {
  // Fresh temp folder
  project = mkdtempSync(join(tmpdir(), "cw-action-langs-"));
  // Python shell injection
  writeFileSync(join(project, "app.py"), "import os\nos.system(cmd)\n");
  // Ruby SQL injection
  mkdirSync(join(project, "app"));
  writeFileSync(join(project, "app", "user.rb"), "User.where(\"name = '#{params[:n]}'\")\n");
  // Rust unwrap on outside data
  writeFileSync(join(project, "main.rs"), "fn main() { let n: u8 = std::env::args().nth(1).unwrap().parse().unwrap(); }\n");
});

// Remove our own temp folder afterwards
afterAll(() => {
  // Delete it
  rmSync(project, { recursive: true, force: true });
});

// Run the action with the given inputs and return its log and the findings count
function runAction(inputs: Record<string, string>): { status: number | null; stdout: string; total: number } {
  // A folder for this run's output files
  const work = mkdtempSync(join(tmpdir(), "cw-action-run-"));
  // Where the action writes its outputs
  const outputFile = join(work, "github-output.txt");
  // Run it the way GitHub would, with INPUT_ variables
  const result = spawnSync(process.execPath, [ACTION_PATH], {
    cwd: work,
    env: {
      ...process.env,
      GITHUB_WORKSPACE: project,
      GITHUB_OUTPUT: outputFile,
      GITHUB_STEP_SUMMARY: join(work, "summary.md"),
      INPUT_PATH: ".",
      "INPUT_MIN-SEVERITY": "info",
      "INPUT_FAIL-ON-FINDINGS": "false",
      "INPUT_SUPPLY-CHAIN": "false",
      ...inputs,
    },
    encoding: "utf-8",
  });
  // The total-findings number from the outputs file
  const match = readFileSync(outputFile, "utf-8").match(/total-findings=(\d+)/);
  // Clean up this run's folder
  rmSync(work, { recursive: true, force: true });
  // Hand back what we need
  return { status: result.status, stdout: result.stdout, total: Number(match?.[1] ?? -1) };
}

describe("GitHub Action: newer language checks are opt-in", () => {
  it("action.yml documents web-more-languages, off by default", () => {
    // Read the Action's settings file
    const yaml = readFileSync("action.yml", "utf-8");
    // The input exists with default "false"
    expect(yaml).toMatch(/\r?\n  web-more-languages:\r?\n[^\n]*\r?\n[^\n]*\r?\n    default: "false"/);
  });

  it("web: true alone finds nothing new in Python, Rust or Ruby code", () => {
    // The old setting only
    const run = runAction({ INPUT_WEB: "true" });
    // Finished without crashing, and says the new checks are off
    expect(run.status).toBe(0);
    expect(run.stdout).toContain("web-more-languages: false");
    // No Python, Rust or Ruby findings
    expect(run.stdout).not.toMatch(/webapp-(?:py|rs|rb)-/);
  });

  it("web-more-languages: true turns them on", () => {
    // Both settings on
    const on = runAction({ INPUT_WEB: "true", "INPUT_WEB-MORE-LANGUAGES": "true" });
    // The old setting only
    const off = runAction({ INPUT_WEB: "true" });
    // More findings with the new checks on
    expect(on.status).toBe(0);
    expect(on.total).toBeGreaterThan(off.total);
  });

  it("the scanner's js setting leaves the newer files out, and the default reads them", () => {
    // The Action's default
    const js = scan(project, { web: true, webLanguages: "js" });
    // The command line's default
    const all = scan(project, { web: true });
    // Only the default finds the Python, Rust and Ruby problems
    expect(js.findings.some((f) => /^webapp-(?:py|rs|rb)-/.test(f.id))).toBe(false);
    expect(all.findings.some((f) => /^webapp-(?:py|rs|rb)-/.test(f.id))).toBe(true);
  });
});
