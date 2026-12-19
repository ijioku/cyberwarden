// Unit tests for CyberWarden's local stdio MCP server (used by Arizen Terminal and Oriana).
import { describe, it, expect } from "vitest";
import { existsSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { handleMcpRequest, MCP_TOOLS } from "../../src/mcp/server.js";

describe("CyberWarden MCP server", () => {
  // Verify the initialize handshake matches Arizen's expected protocol.
  it("responds to initialize with tools capability", () => {
    const res = handleMcpRequest(
      { jsonrpc: "2.0", id: 1, method: "initialize", params: {} },
      "1.7.0"
    );

    expect(res).not.toBeNull();
    expect(res?.error).toBeUndefined();
    const result = res?.result as {
      protocolVersion: string;
      serverInfo: { name: string; version: string };
      capabilities: { tools: Record<string, unknown> };
    };
    expect(result.protocolVersion).toBe("2025-06-18");
    expect(result.serverInfo).toEqual({ name: "cyberwarden", version: "1.7.0" });
    expect(result.capabilities.tools).toBeDefined();
  });

  // Notifications without an id should not emit a response.
  it("ignores notifications without an id", () => {
    const res = handleMcpRequest(
      { jsonrpc: "2.0", method: "notifications/initialized" },
      "1.7.0"
    );
    expect(res).toBeNull();
  });

  // Verify tools/list returns all three read-only security tools.
  it("lists scan_folder, scan_web, and generate_dashboard", () => {
    const res = handleMcpRequest(
      { jsonrpc: "2.0", id: 2, method: "tools/list", params: {} },
      "1.7.0"
    );
    const result = res?.result as { tools: typeof MCP_TOOLS };
    const names = result.tools.map((t) => t.name);
    expect(names).toEqual(["scan_folder", "scan_web", "generate_dashboard"]);
  });

  // Verify scan_web finds real issues in examples/vulnerable-shop.
  it("scans examples/vulnerable-shop with scan_web and returns findings", () => {
    const vulnerableShop = resolve(process.cwd(), "examples/vulnerable-shop");
    const res = handleMcpRequest(
      {
        jsonrpc: "2.0",
        id: 3,
        method: "tools/call",
        params: { name: "scan_web", arguments: { path: vulnerableShop } },
      },
      "1.7.0"
    );

    const result = res?.result as { content: Array<{ type: string; text: string }>; isError?: boolean };
    expect(result.isError).toBeUndefined();
    const payload = JSON.parse(result.content[0].text) as {
      grade: string;
      score: number;
      web: boolean;
      findings: unknown[];
    };
    expect(payload.web).toBe(true);
    expect(payload.findings.length).toBeGreaterThan(0);
  });

  // Verify generate_dashboard writes a valid offline HTML report.
  it("writes an offline HTML dashboard via generate_dashboard", () => {
    const tempDir = mkdtempSync(join(tmpdir(), "cw-mcp-test-"));
    const outFile = join(tempDir, "report.html");
    try {
      const fixedShop = resolve(process.cwd(), "examples/fixed-shop");
      const res = handleMcpRequest(
        {
          jsonrpc: "2.0",
          id: 4,
          method: "tools/call",
          params: {
            name: "generate_dashboard",
            arguments: { path: fixedShop, outputPath: outFile, web: true },
          },
        },
        "1.7.0"
      );

      const result = res?.result as { content: Array<{ type: string; text: string }>; isError?: boolean };
      expect(result.isError).toBeUndefined();
      expect(existsSync(outFile)).toBe(true);
      const html = readFileSync(outFile, "utf-8");
      expect(html).toContain("CyberWarden");
    } finally {
      rmSync(tempDir, { recursive: true, force: true });
    }
  });

  // Verify missing or nonexistent folders return a clean MCP error.
  it("returns isError when target folder does not exist", () => {
    const res = handleMcpRequest(
      {
        jsonrpc: "2.0",
        id: 5,
        method: "tools/call",
        params: { name: "scan_folder", arguments: { path: "/no/such/cyberwarden/folder" } },
      },
      "1.7.0"
    );
    const result = res?.result as { isError?: boolean; content: Array<{ text: string }> };
    expect(result.isError).toBe(true);
    expect(result.content[0].text).toContain("Folder not found");
  });
});
