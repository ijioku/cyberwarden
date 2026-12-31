// Copyright 2026 Amarachukwu Chikwekwem, All Rights Reserved
//
// Tests for the MCP tools' packages option (the OSV.dev check over MCP).
// A fake fetch stands in for OSV.dev, so no network is used.

// Test tools from vitest
import { describe, it, expect, beforeAll, afterAll } from "vitest";
// Node tools for a throwaway project folder
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { tmpdir } from "node:os";
// The code under test
import { handleMcpRequest, handleMcpRequestAsync, MCP_TOOLS } from "../../src/mcp/server.js";
// Runs the built server as a separate program for the crash test
import { spawnSync } from "node:child_process";
// The fake fetch type
import type { FetchLike } from "../../src/supply-chain/osv.js";

// The throwaway project
let root = "";

// Make a project with one vulnerable pinned package
beforeAll(() => {
  // Fresh temp folder
  root = mkdtempSync(join(tmpdir(), "cw-mcp-pkg-"));
  // One exact pin
  writeFileSync(join(root, "requirements.txt"), "pyyaml==5.3\n");
});

// Clean up our own temp folder
afterAll(() => {
  // Delete it
  rmSync(root, { recursive: true, force: true });
});

// A fake OSV that says pyyaml 5.3 has one high problem
const fakeOsv: FetchLike = async (url, init) => {
  // The batch question
  if (url.endsWith("/v1/querybatch")) {
    // Read the question
    const body = JSON.parse(init.body ?? "{}") as { queries: Array<{ package: { name: string } }> };
    // Answer: pyyaml has a problem, others don't
    const results = body.queries.map((q) => ({ vulns: q.package.name === "pyyaml" ? [{ id: "GHSA-test-test-test" }] : [] }));
    // Send it back
    return { ok: true, status: 200, text: async () => JSON.stringify({ results }) };
  }
  // The detail question
  return { ok: true, status: 200, text: async () => JSON.stringify({ id: "GHSA-test-test-test", summary: "Code execution in yaml.load", database_specific: { severity: "HIGH" } }) };
};

// A fetch that always fails, like having no internet
const offline: FetchLike = async () => { throw new Error("no internet"); };

// Build a tools/call request
function call(name: string, args: Record<string, unknown>): Parameters<typeof handleMcpRequest>[0] {
  // JSON-RPC request object
  return { jsonrpc: "2.0", id: 7, method: "tools/call", params: { name, arguments: args } };
}

// Read the JSON payload out of a tool answer
function payloadOf(response: unknown): Record<string, unknown> {
  // The tool result's first text block
  const text = (response as { result: { content: Array<{ text: string }> } }).result.content[0].text;
  // Parse it
  return JSON.parse(text) as Record<string, unknown>;
}

describe("MCP packages option", () => {
  it("lists packages as an option on all three scan tools", () => {
    // Every scan tool has the option
    for (const tool of MCP_TOOLS) {
      // Its input properties
      expect(Object.keys(tool.inputSchema.properties)).toContain("packages");
    }
  });

  it("red: scan_web with packages reports the vulnerable package and a summary", async () => {
    // Run the tool
    const payload = payloadOf(await handleMcpRequestAsync(call("scan_web", { path: root, packages: true }), "test", { fetch: fakeOsv }));
    // The package check ran
    expect(payload.packages).toMatchObject({ status: "checked", checked: 1, vulnerable: 1 });
    // And its finding is in the list
    expect((payload.findings as Array<{ id: string }>).some((f) => f.id.startsWith("webapp-vulnerable-package-PyPI-pyyaml-5.3"))).toBe(true);
  });

  it("scan_folder with packages turns on web, like the command line", async () => {
    // Run the tool without web
    const payload = payloadOf(await handleMcpRequestAsync(call("scan_folder", { path: root, packages: true }), "test", { fetch: fakeOsv }));
    // Web was turned on
    expect(payload.web).toBe(true);
  });

  it("works offline: the scan still answers and says the check was skipped", async () => {
    // Run with no internet
    const payload = payloadOf(await handleMcpRequestAsync(call("scan_web", { path: root, packages: true }), "test", { fetch: offline }));
    // Skipped, with a clear message, and still a grade
    expect(payload.packages).toMatchObject({ status: "offline" });
    expect(String((payload.packages as { message: string }).message)).toContain("skipped");
    expect(payload.grade).toBeTruthy();
  });

  it("blue: without packages nothing changes and no network is used", async () => {
    // A fetch that fails the test if it is ever called
    const forbidden: FetchLike = async () => { throw new Error("network must not be used"); };
    // Same answer from the old and the new handler
    const oldWay = payloadOf(handleMcpRequest(call("scan_web", { path: root }), "test"));
    const newWay = payloadOf(await handleMcpRequestAsync(call("scan_web", { path: root }), "test", { fetch: forbidden }));
    // No packages section, identical results
    expect(newWay.packages).toBeUndefined();
    expect(newWay).toEqual(oldWay);
  });

  it("purple: a missing folder gives the normal error without touching the network", async () => {
    // A fetch that fails the test if it is ever called
    const forbidden: FetchLike = async () => { throw new Error("network must not be used"); };
    // Ask about a folder that doesn't exist
    const response = await handleMcpRequestAsync(call("scan_web", { path: join(root, "nope"), packages: true }), "test", { fetch: forbidden });
    // The usual "Folder not found" error
    expect((response as { result: { isError: boolean } }).result.isError).toBe(true);
  });

  it("purple: packages as the text \"true\" doesn't switch the network on", async () => {
    // A fetch that fails the test if it is ever called
    const forbidden: FetchLike = async () => { throw new Error("network must not be used"); };
    // Only the real boolean true counts
    const payload = payloadOf(await handleMcpRequestAsync(call("scan_web", { path: root, packages: "true" }), "test", { fetch: forbidden }));
    // No package check
    expect(payload.packages).toBeUndefined();
  });

  it("purple: a line that is just null doesn't crash the server", () => {
    // Send null, then a ping, to the built server; it must answer both and keep running
    const run = spawnSync(process.execPath, ["dist/cli.cjs", "mcp"], { input: "null\n{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"ping\"}\n", encoding: "utf-8", timeout: 20000 });
    // Every line it printed
    const lines = run.stdout.trim().split("\n").filter((l) => l.startsWith("{"));
    // An "invalid request" answer for null
    expect(lines.some((l) => l.includes("-32600"))).toBe(true);
    // And the ping still got its answer, so the server kept going
    expect(lines.some((l) => l.includes("\"id\":1") && l.includes("result"))).toBe(true);
  });
});
