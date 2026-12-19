// Unit tests for CyberWarden's Orichestra pre-publish gate, noise filtering, client branding, and entitlement check.
import { describe, it, expect } from "vitest";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { scan } from "../../src/scanner/index.js";
import { calculateScore } from "../../src/reporter/score.js";
import { renderDashboard } from "../../src/reporter/dashboard.js";
import { buildGateResult, isNoisyFinding, loadIgnorePatterns } from "../../src/gate/index.js";
import { hasProAccess } from "../../src/entitlement/index.js";
import { runOrichestraSecurityGate } from "../../integrations/arizen/orichestra-gate.js";
import type { Finding } from "../../src/types.js";

describe("Orichestra Pre-Publish Gate & Noise Filter", () => {
  // Verify lockfile wildcard noise and .cyberwardenignore patterns are filtered cleanly.
  it("filters lockfile wildcard noise and custom .cyberwardenignore paths", () => {
    const lockNoise: Finding = {
      id: "defense-supply-chain-unpinned",
      severity: "medium",
      category: "misconfiguration",
      title: "Unpinned Wildcard Dependency",
      description: "Wildcard version",
      file: "package-lock.json",
    };
    const customIgnored: Finding = {
      id: "webapp-xss",
      severity: "high",
      category: "webapp",
      title: "XSS",
      description: "Unsafe HTML",
      file: "legacy/old-widget.js",
    };
    const realBug: Finding = {
      id: "webapp-sql-injection",
      severity: "critical",
      category: "webapp",
      title: "SQL Injection",
      description: "User input interpolated in SQL",
      file: "src/api/orders.ts",
    };

    expect(isNoisyFinding(lockNoise)).toBe(true);
    expect(isNoisyFinding(customIgnored, ["legacy/"])).toBe(true);
    expect(isNoisyFinding(realBug, ["legacy/"])).toBe(false);
  });

  // Verify .cyberwardenignore file parsing ignores blank lines and comments.
  it("loads patterns from .cyberwardenignore", () => {
    const dir = mkdtempSync(join(tmpdir(), "cw-ignore-"));
    try {
      writeFileSync(join(dir, ".cyberwardenignore"), "# comment\n\nlegacy/\nvendor/foo.js\n", "utf-8");
      expect(loadIgnorePatterns(dir)).toEqual(["legacy/", "vendor/foo.js"]);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  // Verify buildGateResult blocks on vulnerable-shop and passes on fixed-shop.
  it("blocks on examples/vulnerable-shop and passes on examples/fixed-shop", () => {
    const vulnReport = calculateScore(scan(resolve(process.cwd(), "examples/vulnerable-shop"), { web: true }));
    const vulnGate = buildGateResult(vulnReport);
    expect(vulnGate.passed).toBe(false);
    expect(vulnGate.blockerCount).toBeGreaterThan(0);
    expect(vulnGate.coReviewPrompt).toContain("Fix only these real security blockers");

    const fixedReport = calculateScore(scan(resolve(process.cwd(), "examples/fixed-shop"), { web: true }));
    const fixedGate = buildGateResult(fixedReport);
    expect(fixedGate.passed).toBe(true);
    expect(fixedGate.blockerCount).toBe(0);
  });

  // Verify crash-safe Orichestra runner fails open cleanly when CLI is missing.
  it("runOrichestraSecurityGate fails open without crashing when CLI path does not exist", () => {
    const res = runOrichestraSecurityGate({
      projectDir: resolve(process.cwd(), "examples/fixed-shop"),
      cliPath: resolve(process.cwd(), "dist/does-not-exist-cli.cjs"),
    });
    expect(res.available).toBe(false);
    expect(res.passed).toBe(true);
    expect(res.notice).toContain("skipped");
  });

  // Verify white-label client/agency branding renders cleanly in offline HTML dashboard.
  it("renders clientName and agencyName into the offline HTML dashboard", () => {
    const report = calculateScore(scan(resolve(process.cwd(), "examples/fixed-shop"), { web: true }));
    const html = renderDashboard(report, {
      web: true,
      version: "1.7.0",
      clientName: "Lagos Bistro",
      agencyName: "Dozen Digital",
    });
    expect(html).toContain("Dozen Digital Security Report: Lagos Bistro");
    expect(html).toContain("Dozen Digital");
  });

  // Verify entitlement helper unlocks Pro for owner/pro and gates free tier cleanly.
  it("entitlement check keeps owner and pro unlocked while gating free tier", () => {
    expect(hasProAccess("branded-client-report", "owner")).toBe(true);
    expect(hasProAccess("orichestra-pr-gate", "pro")).toBe(true);
    expect(hasProAccess("branded-client-report", "free")).toBe(false);
  });
});
