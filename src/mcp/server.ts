// Local stdio MCP server so Arizen Terminal, Oriana, and other AI clients can run CyberWarden scans safely.
import { createInterface } from "node:readline";
import { existsSync, mkdirSync, writeFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { scan, withExtraFindings } from "../scanner/index.js";
// The free OSV.dev package check, used when a tool call sets packages: true
import { checkPackagesInFolder, describePackageCheck, type OsvCheckOptions, type OsvCheckResult } from "../supply-chain/osv.js";
import { calculateScore } from "../reporter/score.js";
import { renderDashboard } from "../reporter/dashboard.js";
import type { Finding, SecurityReport, Severity } from "../types.js";

// Supported severity ordering from highest to lowest.
const SEVERITY_ORDER: readonly Severity[] = ["critical", "high", "medium", "low", "info"];

// Minimal JSON-RPC 2.0 request shape sent over stdin.
export interface JsonRpcRequest {
  readonly jsonrpc?: string;
  readonly id?: string | number | null;
  readonly method?: string;
  readonly params?: Record<string, unknown>;
}

// Minimal JSON-RPC 2.0 response shape sent over stdout.
export interface JsonRpcResponse {
  readonly jsonrpc: "2.0";
  readonly id: string | number | null;
  readonly result?: unknown;
  readonly error?: {
    readonly code: number;
    readonly message: string;
  };
}

// Tool catalog exposed to MCP clients (read-only scans and report export).
export const MCP_TOOLS = [
  {
    name: "scan_folder",
    description:
      "Scan a local folder for AI coding setup security issues (leaked keys, risky permissions, hooks, MCP servers, prompt injection, and Defense-in-Depth rules). Set web=true to also scan website/web-app code.",
    inputSchema: {
      type: "object",
      properties: {
        path: { type: "string", description: "Absolute or relative path to the folder to scan" },
        web: { type: "boolean", description: "Also scan website and web-app code (default: false)" },
        // Opt-in OSV.dev check of exact package versions in lock files (needs internet; turns on web)
        packages: { type: "boolean", description: "Also check lock files (Cargo.lock, requirements.txt, poetry.lock, uv.lock, Pipfile.lock, Gemfile.lock, package-lock.json) against the free OSV.dev list of known vulnerable versions. Needs internet; turns on web (default: false)" },
        minSeverity: {
          type: "string",
          enum: ["critical", "high", "medium", "low", "info"],
          description: "Lowest severity to include in findings (default: low)",
        },
      },
      required: ["path"],
    },
  },
  {
    name: "scan_web",
    description:
      "Scan a website or web-app project folder with both AI-setup and web-app security rules enabled (SQL injection, XSS, weak hashing, secrets, webhooks, headers, and more).",
    inputSchema: {
      type: "object",
      properties: {
        path: { type: "string", description: "Absolute or relative path to the project folder" },
        // Opt-in OSV.dev check of exact package versions in lock files (needs internet; turns on web)
        packages: { type: "boolean", description: "Also check lock files (Cargo.lock, requirements.txt, poetry.lock, uv.lock, Pipfile.lock, Gemfile.lock, package-lock.json) against the free OSV.dev list of known vulnerable versions. Needs internet; turns on web (default: false)" },
        minSeverity: {
          type: "string",
          enum: ["critical", "high", "medium", "low", "info"],
          description: "Lowest severity to include in findings (default: low)",
        },
      },
      required: ["path"],
    },
  },
  {
    name: "generate_dashboard",
    description:
      "Run a CyberWarden scan on a folder and write a single offline interactive HTML dashboard report to disk.",
    inputSchema: {
      type: "object",
      properties: {
        path: { type: "string", description: "Absolute or relative path to the folder to scan" },
        outputPath: {
          type: "string",
          description: "Where to save the HTML file (default: cyberwarden-report.html inside the target folder)",
        },
        web: { type: "boolean", description: "Also scan website and web-app code (default: true)" },
        // Opt-in OSV.dev check of exact package versions in lock files (needs internet; turns on web)
        packages: { type: "boolean", description: "Also check lock files (Cargo.lock, requirements.txt, poetry.lock, uv.lock, Pipfile.lock, Gemfile.lock, package-lock.json) against the free OSV.dev list of known vulnerable versions. Needs internet; turns on web (default: false)" },
      },
      required: ["path"],
    },
  },
] as const;

// Build a SecurityReport object from a scan target path.
function runSecurityScan(targetPath: string, web: boolean, extra: ReadonlyArray<Finding> = []): SecurityReport {
  // Run the core CyberWarden scanner, add any package-check findings, and score it into a full SecurityReport.
  return calculateScore(withExtraFindings(scan(targetPath, { web }), extra));
}

// Filter findings so only items at or above minSeverity are returned.
function filterFindingsBySeverity(
  findings: SecurityReport["findings"],
  minSeverity: string | undefined
): SecurityReport["findings"] {
  // Find the threshold index, defaulting to "low" if omitted or unknown.
  const idx = SEVERITY_ORDER.indexOf((minSeverity ?? "low") as Severity);
  const cutoff = idx === -1 ? SEVERITY_ORDER.indexOf("low") : idx;
  return findings.filter((f) => {
    const fIdx = SEVERITY_ORDER.indexOf(f.severity);
    return fIdx !== -1 && fIdx <= cutoff;
  });
}

// Execute a single MCP tool call and return an MCP tool result payload.
function callMcpTool(
  name: string,
  args: Record<string, unknown>,
  version: string,
  // Result of the OSV.dev package check, when the call asked for one (packages: true)
  packageCheck?: OsvCheckResult
): { content: Array<{ type: "text"; text: string }>; isError?: boolean } {
  // Findings from the package check (none when it wasn't asked for)
  const extra = packageCheck?.findings ?? [];
  // A short summary of the package check for the tool's answer
  const packages = packageCheck
    ? { status: packageCheck.status, checked: packageCheck.packagesChecked, vulnerable: packageCheck.vulnerablePackages, message: describePackageCheck(packageCheck) }
    : undefined;
  // Validate that a folder path was supplied.
  const rawPath = typeof args.path === "string" ? args.path.trim() : "";
  if (!rawPath) {
    return {
      isError: true,
      content: [{ type: "text", text: "Missing required argument: path" }],
    };
  }

  // Resolve and verify the folder exists before scanning.
  const resolvedPath = resolve(rawPath);
  if (!existsSync(resolvedPath)) {
    return {
      isError: true,
      content: [{ type: "text", text: `Folder not found: ${resolvedPath}` }],
    };
  }

  // Handle scan_folder and scan_web tool calls.
  if (name === "scan_folder" || name === "scan_web") {
    // scan_web always checks web code; scan_folder does when web or packages is set
    const web = name === "scan_web" ? true : args.web === true || packageCheck !== undefined;
    const minSeverity = typeof args.minSeverity === "string" ? args.minSeverity : "low";
    const report = runSecurityScan(resolvedPath, web, extra);
    const filtered = filterFindingsBySeverity(report.findings, minSeverity);
    const payload = {
      targetPath: report.targetPath,
      web,
      // Only present when the call asked for the package check
      ...(packages ? { packages } : {}),
      grade: report.score.grade,
      score: report.score.numericScore,
      summary: report.summary,
      findings: filtered.map((f) => ({
        id: f.id,
        severity: f.severity,
        category: f.category,
        title: f.title,
        description: f.description,
        file: f.file,
        line: f.line,
        evidence: f.evidence,
        fix: f.fix,
      })),
    };
    return {
      content: [{ type: "text", text: JSON.stringify(payload, null, 2) }],
    };
  }

  // Handle generate_dashboard tool call.
  if (name === "generate_dashboard") {
    // The dashboard checks web code unless told not to, and always when packages is set
    const web = args.web !== false || packageCheck !== undefined;
    const report = runSecurityScan(resolvedPath, web, extra);
    const outputArg =
      typeof args.outputPath === "string" && args.outputPath.trim()
        ? args.outputPath.trim()
        : resolve(resolvedPath, "cyberwarden-report.html");
    const outputFile = resolve(outputArg);
    mkdirSync(dirname(outputFile), { recursive: true });
    const html = renderDashboard(report, { web, version });
    writeFileSync(outputFile, html, "utf-8");
    const payload = {
      targetPath: report.targetPath,
      outputPath: outputFile,
      web,
      // Only present when the call asked for the package check
      ...(packages ? { packages } : {}),
      grade: report.score.grade,
      score: report.score.numericScore,
      totalFindings: report.summary.totalFindings,
    };
    return {
      content: [{ type: "text", text: JSON.stringify(payload, null, 2) }],
    };
  }

  // Reject any unknown tool name cleanly.
  return {
    isError: true,
    content: [{ type: "text", text: `Unknown tool: ${name}` }],
  };
}

// Handle one JSON-RPC message and return a response, or null for notifications.
export function handleMcpRequest(
  request: JsonRpcRequest,
  version: string
): JsonRpcResponse | null {
  // Notifications have no id and expect no reply.
  if (request.id === undefined) {
    return null;
  }

  const id = request.id;
  const method = request.method ?? "";

  // Handshake: tell the client our protocol version and tool capability.
  if (method === "initialize") {
    return {
      jsonrpc: "2.0",
      id,
      result: {
        protocolVersion: "2025-06-18",
        capabilities: { tools: {} },
        serverInfo: { name: "cyberwarden", version },
      },
    };
  }

  // Health ping support.
  if (method === "ping") {
    return { jsonrpc: "2.0", id, result: {} };
  }

  // List available read-only security tools.
  if (method === "tools/list") {
    return {
      jsonrpc: "2.0",
      id,
      result: { tools: MCP_TOOLS },
    };
  }

  // Run one of the CyberWarden tools.
  if (method === "tools/call") {
    const params = request.params ?? {};
    const toolName = typeof params.name === "string" ? params.name : "";
    const toolArgs =
      params.arguments && typeof params.arguments === "object"
        ? (params.arguments as Record<string, unknown>)
        : {};
    return {
      jsonrpc: "2.0",
      id,
      result: callMcpTool(toolName, toolArgs, version),
    };
  }

  // Return standard JSON-RPC method-not-found error for unsupported methods.
  return {
    jsonrpc: "2.0",
    id,
    error: { code: -32601, message: `Method not found: ${method}` },
  };
}

/**
 * Same as handleMcpRequest, but also runs the OSV.dev package check when a
 * scan tool is called with packages: true. The check needs the network, so
 * it is async; every other request is answered exactly as before.
 */
export async function handleMcpRequestAsync(
  request: JsonRpcRequest,
  version: string,
  // Settings for the package check (tests pass a fake fetch here)
  osvOptions: OsvCheckOptions = {}
): Promise<JsonRpcResponse | null> {
  // The tool call's details, if this is one
  const params = request.params ?? {};
  // The tool's arguments, if any
  const toolArgs = params.arguments && typeof params.arguments === "object" ? (params.arguments as Record<string, unknown>) : {};
  // The tool's name
  const toolName = typeof params.name === "string" ? params.name : "";
  // Is this a scan tool call that asks for the package check?
  const wantsPackages = request.id !== undefined && request.method === "tools/call" && toolArgs.packages === true && ["scan_folder", "scan_web", "generate_dashboard"].includes(toolName);
  // Everything else: answer the normal way
  if (!wantsPackages) return handleMcpRequest(request, version);
  // The folder to scan (checked again inside callMcpTool)
  const rawPath = typeof toolArgs.path === "string" ? toolArgs.path.trim() : "";
  // Only run the network check for a folder that exists (callMcpTool reports the error otherwise)
  const packageCheck = rawPath && existsSync(resolve(rawPath)) ? await checkPackagesInFolder(resolve(rawPath), osvOptions) : undefined;
  // Answer with the scan plus the package check's results
  return { jsonrpc: "2.0", id: request.id ?? null, result: callMcpTool(toolName, toolArgs, version, packageCheck) };
}

// Start the stdio loop reading newline-delimited JSON-RPC messages from stdin.
export function startMcpServer(version: string): void {
  // Read stdin line by line without buffering extra prompts.
  const rl = createInterface({ input: process.stdin, crlfDelay: Infinity });

  rl.on("line", (rawLine) => {
    const line = rawLine.trim();
    if (!line) return;

    let parsed: JsonRpcRequest;
    try {
      parsed = JSON.parse(line) as JsonRpcRequest;
    } catch {
      const parseErr: JsonRpcResponse = {
        jsonrpc: "2.0",
        id: null,
        error: { code: -32700, message: "Invalid JSON" },
      };
      process.stdout.write(`${JSON.stringify(parseErr)}\n`);
      return;
    }

    // Anything that isn't a JSON object (null, a number, a list) isn't a request
    if (parsed === null || typeof parsed !== "object" || Array.isArray(parsed)) {
      // Standard "invalid request" answer
      const invalid: JsonRpcResponse = { jsonrpc: "2.0", id: null, error: { code: -32600, message: "Invalid request" } };
      // Send it and stop here
      process.stdout.write(`${JSON.stringify(invalid)}\n`);
      return;
    }
    // Answer (the package check may take a few seconds, so this is async; each answer carries its id)
    void handleMcpRequestAsync(parsed, version).then((response) => {
      // Notifications get no answer
      if (response) {
        process.stdout.write(`${JSON.stringify(response)}\n`);
      }
    }).catch((error: unknown) => {
      // Notifications (no id) get no answer, even on failure
      if (parsed.id === undefined) return;
      // Never crash the server: report the problem for this one request
      const failure: JsonRpcResponse = { jsonrpc: "2.0", id: parsed.id ?? null, error: { code: -32603, message: error instanceof Error ? error.message : "Internal error" } };
      process.stdout.write(`${JSON.stringify(failure)}\n`);
    });
  });
}
