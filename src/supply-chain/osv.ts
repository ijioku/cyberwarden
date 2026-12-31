// Copyright 2026 Amarachukwu Chikwekwem, All Rights Reserved
//
// CyberWarden: checks the exact package versions in your lock files against
// OSV.dev, Google's free public list of known security problems in open-source
// packages (no account or key needed). It covers Rust (Cargo.lock), Python
// (requirements*.txt pins, poetry.lock, uv.lock, Pipfile.lock, pyproject.toml
// pins), Ruby (Gemfile.lock) and npm (package-lock.json).
//
// It only runs with `scan --packages`. It sends package names and versions,
// nothing else. If the internet is off or OSV doesn't answer, the scan still
// finishes and prints that the package check was skipped.

// TOML reader (already used by the scanner) for Cargo.lock, poetry.lock, uv.lock and pyproject.toml
import { parse as parseToml } from "smol-toml";
// Shared types for files and findings
import type { ConfigFile, Finding, Severity } from "../types.js";
// Tells pip requirement files apart from other .txt files
import { isRequirementsFile } from "../rules/dependencies.js";
// Finds the lock files in a project folder
import { discoverWebAppFiles } from "../scanner/web-discovery.js";

// ─── Types ──────────────────────────────────────────────────

// The package ecosystems OSV knows, as OSV spells them
export type OsvEcosystem = "crates.io" | "PyPI" | "npm" | "RubyGems";

// One exact package version found in a lock file
export interface LockedPackage {
  // Which ecosystem it belongs to
  readonly ecosystem: OsvEcosystem;
  // The package name
  readonly name: string;
  // The exact version installed
  readonly version: string;
  // The file it was found in (relative path)
  readonly file: string;
}

// The small part of fetch() this module needs, so tests can pass a fake one
export type FetchLike = (
  url: string,
  init: { readonly method: string; readonly headers: Record<string, string>; readonly body?: string; readonly signal: AbortSignal }
) => Promise<{ readonly ok: boolean; readonly status: number; text(): Promise<string> }>;

// Settings for one check
export interface OsvCheckOptions {
  // fetch to use (defaults to the built-in one)
  readonly fetch?: FetchLike;
  // How long to wait for each answer, in milliseconds
  readonly timeoutMs?: number;
  // Most problem details to download (each is one small request)
  readonly maxDetails?: number;
  // OSV's address (only changed in tests)
  readonly baseUrl?: string;
  // Total time allowed for downloading problem details, in milliseconds
  readonly detailBudgetMs?: number;
}

// What the check found
export interface OsvCheckResult {
  // checked = OSV answered; offline = couldn't reach it; nothing-to-check = no lock files
  readonly status: "checked" | "offline" | "nothing-to-check";
  // How many exact package versions were sent
  readonly packagesChecked: number;
  // How many of them have at least one known problem
  readonly vulnerablePackages: number;
  // The report findings
  readonly findings: ReadonlyArray<Finding>;
  // A short reason when status is offline
  readonly error?: string;
}

// ─── Limits ─────────────────────────────────────────────────

// Most packages we send in one scan (very big monorepos are cut here)
const MAX_PACKAGES = 5000;
// OSV accepts up to 1000 queries per batch request
const BATCH_SIZE = 1000;
// Most bytes we accept in one answer, so a broken or hostile server can't fill memory
const MAX_RESPONSE_BYTES = 20 * 1024 * 1024;
// How many detail requests run at the same time
const DETAIL_CONCURRENCY = 6;
// A safe shape for a problem id like GHSA-xxxx-xxxx-xxxx, RUSTSEC-2023-0001, PYSEC-2024-12, CVE-2024-1234
const SAFE_ID = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,63}$/;

// ─── Reading lock files ─────────────────────────────────────

// The file name, lower-cased, without folders
function baseName(path: string): string {
  // Last part after a slash
  return (path.replace(/\\/g, "/").split("/").pop() ?? path).toLowerCase();
}

// Python names are compared in a standard lower-case form (PEP 503): Foo_Bar.baz -> foo-bar-baz
function normalizePythonName(name: string): string {
  // Lower case and turn runs of - _ . into a single -
  return name.toLowerCase().replace(/[-_.]+/g, "-");
}

// True for version text that is a plain exact version (no ranges, no spaces, not too long)
function isExactVersion(version: string): boolean {
  // Letters, digits and . + - _ ! only, starting with a digit or v
  return /^[vV]?\d[\w.+!-]{0,63}$/.test(version);
}

// Read a TOML file safely: broken files give null instead of crashing the scan
function readToml(content: string): Record<string, unknown> | null {
  // TOML parsing can throw on broken files
  try {
    // Parse the text
    return parseToml(content) as Record<string, unknown>;
  } catch {
    // Broken file: skip it
    return null;
  }
}

// Read a JSON file safely
function readJson(content: string): unknown {
  // JSON parsing can throw on broken files
  try {
    // Parse the text
    return JSON.parse(content);
  } catch {
    // Broken file: skip it
    return null;
  }
}

// True for a plain object (not an array or null)
function isRecord(value: unknown): value is Record<string, unknown> {
  // Objects that aren't arrays
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

// The [[package]] list from Cargo.lock, poetry.lock or uv.lock
function tomlPackages(content: string): ReadonlyArray<Record<string, unknown>> {
  // Parse the file
  const data = readToml(content);
  // The package list, if there is one
  const list = data?.package;
  // Keep only well-formed entries
  return Array.isArray(list) ? list.filter(isRecord) : [];
}

// Cargo.lock: crates from crates.io only (local and git crates aren't in OSV under these names)
function fromCargoLock(file: ConfigFile): ReadonlyArray<LockedPackage> {
  // Each [[package]] entry
  return tomlPackages(file.content)
    // Only crates downloaded from the crates.io registry
    .filter((pkg) => typeof pkg.source === "string" && /crates\.io-index|index\.crates\.io/.test(pkg.source))
    // Turn each into a LockedPackage
    .map((pkg) => ({ ecosystem: "crates.io" as const, name: String(pkg.name), version: String(pkg.version), file: file.path }));
}

// poetry.lock and uv.lock: Python packages from an index (skip local folders, git and editable installs)
function fromPythonTomlLock(file: ConfigFile): ReadonlyArray<LockedPackage> {
  // Each [[package]] entry
  return tomlPackages(file.content)
    // Skip packages that come from a folder, a file, git or an editable install
    .filter((pkg) => {
      // The "source" table, if any
      const source = isRecord(pkg.source) ? pkg.source : {};
      // poetry: source.type is "git", "directory", "file" or "url" for non-index packages
      if (typeof source.type === "string" && source.type !== "legacy") return false;
      // uv: source has "virtual", "editable", "path", "directory" or "git" for non-index packages
      return !["virtual", "editable", "path", "directory", "git"].some((key) => key in source);
    })
    // Turn each into a LockedPackage
    .map((pkg) => ({ ecosystem: "PyPI" as const, name: normalizePythonName(String(pkg.name)), version: String(pkg.version), file: file.path }));
}

// Pipfile.lock: {"default": {"name": {"version": "==1.2.3"}}, "develop": {...}}
function fromPipfileLock(file: ConfigFile): ReadonlyArray<LockedPackage> {
  // Parse the file
  const data = readJson(file.content);
  // Not a valid lock file
  if (!isRecord(data)) return [];
  // The packages we find
  const out: LockedPackage[] = [];
  // Both sections
  for (const section of ["default", "develop"]) {
    // The section's packages
    const packages = data[section];
    // Missing section
    if (!isRecord(packages)) continue;
    // Each package
    for (const [name, info] of Object.entries(packages)) {
      // The "==1.2.3" text
      const version = isRecord(info) && typeof info.version === "string" ? info.version.replace(/^==/, "") : "";
      // Keep exact versions only
      if (version) out.push({ ecosystem: "PyPI", name: normalizePythonName(name), version, file: file.path });
    }
  }
  // Hand back the list
  return out;
}

// One pip requirement like "Django[bcrypt]==4.2.1 ; python_version >= '3.9'" -> name and exact version
function parseRequirement(line: string): { readonly name: string; readonly version: string } | null {
  // Drop comments and environment markers
  const text = line.replace(/\s+#.*$/, "").split(";")[0].trim();
  // name, optional [extras], then == or === and the version
  const match = /^([A-Za-z0-9][A-Za-z0-9._-]*)\s*(?:\[[^\]]*\])?\s*===?\s*([^\s,\\]+)$/.exec(text);
  // Not an exact pin (>=, ~=, no version, a URL, an option line)
  if (!match) return null;
  // Hand back the parts
  return { name: normalizePythonName(match[1]), version: match[2] };
}

// requirements*.txt: only exact pins (name==version) can be checked
function fromRequirements(file: ConfigFile): ReadonlyArray<LockedPackage> {
  // Join lines that end with a backslash (pip-compile --generate-hashes puts hashes on the next lines)
  return file.content
    .replace(/\\\r?\n/g, " ")
    // Remove --hash=... options, which come after the version
    .replace(/\s--hash[=\s]\S+/g, "")
    .split(/\r?\n/)
    // Read each line as a requirement
    .map(parseRequirement)
    // Keep the exact pins
    .filter((req): req is { name: string; version: string } => req !== null)
    // Turn each into a LockedPackage
    .map((req) => ({ ecosystem: "PyPI" as const, name: req.name, version: req.version, file: file.path }));
}

// pyproject.toml: exact pins in [project].dependencies and optional-dependencies
function fromPyproject(file: ConfigFile): ReadonlyArray<LockedPackage> {
  // Parse the file
  const data = readToml(file.content);
  // The [project] table
  const project = isRecord(data?.project) ? data.project : {};
  // The main dependency list
  const main = Array.isArray(project.dependencies) ? project.dependencies : [];
  // Every optional group's list
  const optional = isRecord(project["optional-dependencies"]) ? Object.values(project["optional-dependencies"]).flat() : [];
  // Read each entry that is text
  return [...main, ...optional]
    .filter((entry): entry is string => typeof entry === "string")
    // Read each as a requirement
    .map(parseRequirement)
    // Keep exact pins
    .filter((req): req is { name: string; version: string } => req !== null)
    // Turn each into a LockedPackage
    .map((req) => ({ ecosystem: "PyPI" as const, name: req.name, version: req.version, file: file.path }));
}

// Gemfile.lock: gems listed under the GEM section's "specs:" (GIT and PATH gems aren't on rubygems.org)
function fromGemfileLock(file: ConfigFile): ReadonlyArray<LockedPackage> {
  // The gems we find
  const out: LockedPackage[] = [];
  // Which section we're in (GEM, GIT, PATH, PLATFORMS, ...)
  let section = "";
  // Read line by line
  for (const line of file.content.split(/\r?\n/)) {
    // A section name starts at the left edge in capitals
    if (/^[A-Z][A-Z ]*$/.test(line)) { section = line.trim(); continue; }
    // Only the GEM section's gems come from a gem server
    if (section !== "GEM") continue;
    // A gem line has exactly 4 spaces, its name, and (version) or (version-platform)
    const match = /^ {4}([A-Za-z0-9][\w.-]*) \(([^)\s]+)\)$/.exec(line);
    // Not a gem line (remote:, specs:, or a 6-space dependency line)
    if (!match) continue;
    // Drop a platform ending like -x86_64-linux or -java (OSV knows the plain version)
    const version = match[2].replace(/-(?:x86|x64|arm|aarch|universal|java|mingw|mswin|darwin|linux|musl)[\w.-]*$/i, "");
    // Keep it
    out.push({ ecosystem: "RubyGems", name: match[1], version, file: file.path });
  }
  // Hand back the list
  return out;
}

// package-lock.json (v1, v2 and v3): every installed npm package
function fromPackageLock(file: ConfigFile): ReadonlyArray<LockedPackage> {
  // Parse the file
  const data = readJson(file.content);
  // Not a valid lock file
  if (!isRecord(data)) return [];
  // The packages we find
  const out: LockedPackage[] = [];
  // v2/v3: "packages": {"node_modules/a/node_modules/b": {"version": "1.0.0"}}
  if (isRecord(data.packages)) {
    // Each entry
    for (const [path, info] of Object.entries(data.packages)) {
      // The root project ("") and linked local folders aren't downloaded packages
      if (path === "" || !isRecord(info) || info.link === true || typeof info.version !== "string") continue;
      // The real name: "name" field, or the part after the last node_modules/
      const name = typeof info.name === "string" ? info.name : path.split("node_modules/").pop() ?? "";
      // Keep it
      if (name) out.push({ ecosystem: "npm", name, version: info.version, file: file.path });
    }
    // Done for v2/v3
    return out;
  }
  // v1: nested "dependencies" objects
  const walk = (deps: unknown): void => {
    // Nothing here
    if (!isRecord(deps)) return;
    // Each dependency
    for (const [name, info] of Object.entries(deps)) {
      // Skip broken entries
      if (!isRecord(info)) continue;
      // Keep it when it has a version
      if (typeof info.version === "string") out.push({ ecosystem: "npm", name, version: info.version, file: file.path });
      // Go into its own dependencies
      walk(info.dependencies);
    }
  };
  // Start at the top
  walk(data.dependencies);
  // Hand back the list
  return out;
}

/**
 * Every exact package version in the given lock files, with duplicates
 * removed and odd-looking versions (ranges, URLs) left out.
 */
export function extractLockedPackages(files: ReadonlyArray<ConfigFile>): ReadonlyArray<LockedPackage> {
  // The packages we find
  const all: LockedPackage[] = [];
  // Look at each file
  for (const file of files) {
    // Its lower-case name
    const name = baseName(file.path);
    // Pick the right reader for the file
    if (name === "cargo.lock") all.push(...fromCargoLock(file));
    else if (name === "poetry.lock" || name === "uv.lock") all.push(...fromPythonTomlLock(file));
    else if (name === "pipfile.lock") all.push(...fromPipfileLock(file));
    else if (name === "pyproject.toml") all.push(...fromPyproject(file));
    else if (name === "package-lock.json") all.push(...fromPackageLock(file));
    else if (name === "gemfile.lock") all.push(...fromGemfileLock(file));
    else if (isRequirementsFile(file.path)) all.push(...fromRequirements(file));
  }
  // Keys we've already kept
  const seen = new Set<string>();
  // Remove duplicates and anything that isn't a clean exact version
  return all.filter((pkg) => {
    // Odd names or versions could be junk or an attack on the query, so leave them out
    if (!isExactVersion(pkg.version) || !/^[@A-Za-z0-9][\w@./+-]{0,213}$/.test(pkg.name)) return false;
    // One entry per ecosystem + name + version + file (so each lock file gets its own finding)
    const key = `${pkg.ecosystem}|${pkg.name}|${pkg.version}|${pkg.file}`;
    // Already kept
    if (seen.has(key)) return false;
    // Keep it
    seen.add(key);
    return true;
  }).slice(0, MAX_PACKAGES);
}

// ─── Talking to OSV ─────────────────────────────────────────

// Make one request with a time limit and a size limit, and parse the JSON answer
async function requestJson(fetchFn: FetchLike, url: string, timeoutMs: number, body?: string): Promise<unknown> {
  // Lets us cancel the request when it takes too long
  const controller = new AbortController();
  // Cancel after the time limit
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  // Make sure the timer is always cleared
  try {
    // Send the request (POST when there's a body, GET otherwise)
    const response = await fetchFn(url, {
      method: body === undefined ? "GET" : "POST",
      // Ask for JSON; a plain user agent with no personal details
      headers: { "Content-Type": "application/json", Accept: "application/json", "User-Agent": "cyberwarden-package-check" },
      // Only POST requests have a body
      ...(body === undefined ? {} : { body }),
      signal: controller.signal,
    });
    // OSV said no (rate limit, server error)
    if (!response.ok) throw new Error(`OSV answered with HTTP ${response.status}`);
    // Read the answer as text
    const text = await response.text();
    // Refuse answers that are far too big
    if (text.length > MAX_RESPONSE_BYTES) throw new Error("OSV answer was too large");
    // Turn the text into data
    return JSON.parse(text) as unknown;
  } finally {
    // Stop the timer
    clearTimeout(timer);
  }
}

// One problem's useful details
interface VulnDetails {
  // Its id, like GHSA-... or RUSTSEC-...
  readonly id: string;
  // A short summary, cleaned for display
  readonly summary: string;
  // How serious it is
  readonly severity: Severity;
  // The first version that fixes it, if OSV says
  readonly fixed?: string;
  // True when OSV marked the entry as withdrawn (a false report)
  readonly withdrawn: boolean;
}

// Remove control characters and cap the length, so a strange summary can't mess up reports
function cleanText(value: unknown, max = 200): string {
  // Only text is used
  const text = typeof value === "string" ? value : "";
  // Drop control characters and squash spaces
  // (characters below space, DEL and the C1 range, plus the right-to-left override marks used to hide text)
  const clean = [...text].map((ch) => {
    // The character's number
    const code = ch.codePointAt(0) ?? 0;
    // Control or direction-override characters become spaces
    return code < 0x20 || (code >= 0x7f && code <= 0x9f) || (code >= 0x202a && code <= 0x202e) || (code >= 0x2066 && code <= 0x2069) ? " " : ch;
  }).join("").replace(/\s+/g, " ").trim();
  // Cut long text
  return clean.length > max ? `${clean.substring(0, max - 3)}...` : clean;
}

// Turn OSV's severity words and CVSS scores into our levels
function severityFrom(data: Record<string, unknown>, id: string): Severity {
  // MAL- entries are known malware packages: always critical
  if (id.startsWith("MAL-")) return "critical";
  // GitHub-style label: CRITICAL, HIGH, MODERATE, LOW
  const label = isRecord(data.database_specific) && typeof data.database_specific.severity === "string" ? data.database_specific.severity.toUpperCase() : "";
  // Map the label
  if (label === "CRITICAL") return "critical";
  if (label === "HIGH") return "high";
  if (label === "MODERATE" || label === "MEDIUM") return "medium";
  if (label === "LOW") return "low";
  // RustSec "informational" notes (unmaintained, unsound, notice) aren't attacks on their own
  if (isRecord(data.database_specific) && data.database_specific.informational) return "low";
  // A CVSS score vector, read roughly: reachable over the network and high damage means high
  const vectors = Array.isArray(data.severity) ? data.severity.filter(isRecord).map((entry) => String(entry.score ?? "")) : [];
  // Any vector at all
  if (vectors.length > 0) {
    // Network reachable plus high confidentiality, integrity or availability damage
    return vectors.some((v) => /AV:N/.test(v) && /\/(?:C|I|A|VC|VI|VA):H/.test(v)) ? "high" : "medium";
  }
  // No information about the level: medium, so it is reported but not over-stated
  return "medium";
}

// Compare two version strings by their numbers (1.10.0 is newer than 1.9.2); a hint, not a full version parser
function compareVersions(a: string, b: string): number {
  // Text compare that reads runs of digits as numbers
  return a.replace(/^v/i, "").localeCompare(b.replace(/^v/i, ""), undefined, { numeric: true });
}

// The nearest version that fixes this problem for the version in use
function fixedVersionFor(data: Record<string, unknown>, pkg: LockedPackage): string | undefined {
  // The "affected" list
  const affected = Array.isArray(data.affected) ? data.affected.filter(isRecord) : [];
  // Look at each affected package entry
  for (const entry of affected) {
    // Its package name
    const name = isRecord(entry.package) ? String(entry.package.name ?? "") : "";
    // Only the entry for our package (Python names compared in standard form)
    if (pkg.ecosystem === "PyPI" ? normalizePythonName(name) !== pkg.name : name !== pkg.name) continue;
    // Fixed versions that are newer than the one in use
    const candidates: string[] = [];
    // Each version range (GIT ranges hold commit hashes, not versions, so skip them)
    for (const range of Array.isArray(entry.ranges) ? entry.ranges.filter(isRecord) : []) {
      // Only real version ranges
      if (range.type !== "ECOSYSTEM" && range.type !== "SEMVER") continue;
      // Each event in the range
      for (const event of Array.isArray(range.events) ? range.events.filter(isRecord) : []) {
        // A clean "fixed" version that is newer than ours
        if (typeof event.fixed === "string" && isExactVersion(event.fixed) && compareVersions(event.fixed, pkg.version) > 0) candidates.push(event.fixed);
      }
    }
    // The smallest such version is the nearest safe upgrade
    if (candidates.length > 0) return candidates.sort(compareVersions)[0];
  }
  // OSV gave no usable fixed version
  return undefined;
}

// Run async jobs with at most `limit` running at once
async function inBatches<T, R>(items: ReadonlyArray<T>, limit: number, job: (item: T) => Promise<R>): Promise<R[]> {
  // The results, in the same order as the items
  const results: R[] = new Array<R>(items.length);
  // The next item to start
  let next = 0;
  // One worker: keeps taking the next item until none are left
  const worker = async (): Promise<void> => {
    // Keep going while there are items
    while (next < items.length) {
      // Take an item
      const index = next++;
      // Run the job and keep its result
      results[index] = await job(items[index]);
    }
  };
  // Start the workers and wait for all of them
  await Promise.all(Array.from({ length: Math.min(limit, items.length) }, worker));
  // Hand back all results
  return results;
}

// The order of severities, worst first
const SEVERITY_RANK: Record<Severity, number> = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };

// Find the line in the lock file where the package is named, for the report
function lineOf(file: ConfigFile | undefined, pkg: LockedPackage): number | undefined {
  // No file text to look in
  if (!file) return undefined;
  // The lines of the file
  const lines = file.content.split("\n");
  // The first line that mentions the name and version
  const index = lines.findIndex((line) => line.includes(pkg.name) && line.includes(pkg.version));
  // Fall back to the first line that mentions the name
  const fallback = index === -1 ? lines.findIndex((line) => line.toLowerCase().includes(pkg.name.toLowerCase())) : index;
  // Lines count from 1
  return fallback === -1 ? undefined : fallback + 1;
}

/**
 * Check every exact package version in the lock files against OSV.dev.
 * Never throws: network problems give status "offline" and no findings.
 */
export async function checkPackagesWithOsv(files: ReadonlyArray<ConfigFile>, options: OsvCheckOptions = {}): Promise<OsvCheckResult> {
  // The packages to check
  const packages = extractLockedPackages(files);
  // No lock files or no exact versions: nothing to do
  if (packages.length === 0) return { status: "nothing-to-check", packagesChecked: 0, vulnerablePackages: 0, findings: [] };
  // The fetch to use (the built-in one unless a test passes its own)
  const fetchFn: FetchLike = options.fetch ?? (globalThis.fetch as unknown as FetchLike);
  // Time limit per request
  const timeoutMs = options.timeoutMs ?? 15000;
  // OSV's address
  const baseUrl = (options.baseUrl ?? "https://api.osv.dev").replace(/\/+$/, "");
  // Package index -> list of problem ids
  const idsByPackage: string[][] = packages.map(() => []);
  // Anything can go wrong on the network, so guard the whole talk with OSV
  try {
    // Send the packages in batches of up to 1000
    for (let start = 0; start < packages.length; start += BATCH_SIZE) {
      // This batch
      const batch = packages.slice(start, start + BATCH_SIZE);
      // OSV's batch question format
      const body = JSON.stringify({ queries: batch.map((pkg) => ({ package: { name: pkg.name, ecosystem: pkg.ecosystem }, version: pkg.version })) });
      // Ask OSV
      const answer = await requestJson(fetchFn, `${baseUrl}/v1/querybatch`, timeoutMs, body);
      // The list of results, one per question
      const results = isRecord(answer) && Array.isArray(answer.results) ? answer.results : null;
      // A wrong-shaped answer means we can't trust it
      if (!results || results.length !== batch.length) throw new Error("OSV answer had an unexpected shape");
      // Read each result
      results.forEach((result, i) => {
        // The problems for this package
        const vulns = isRecord(result) && Array.isArray(result.vulns) ? result.vulns : [];
        // Keep only ids with a safe shape (they go into a web address next)
        idsByPackage[start + i] = vulns.map((v) => (isRecord(v) ? String(v.id ?? "") : "")).filter((id) => SAFE_ID.test(id));
      });
    }
  } catch (error) {
    // Couldn't reach OSV: say so and carry on without package results
    const reason = error instanceof Error ? (error.name === "AbortError" ? "OSV didn't answer in time" : error.message) : "unknown network problem";
    // Hand back an "offline" result; the command line prints the reason. No finding is added,
    // so a scan without internet doesn't look like a change when compared with an earlier one.
    return { status: "offline", packagesChecked: packages.length, vulnerablePackages: 0, error: cleanText(reason, 120), findings: [] };
  }
  // Every different problem id that came back
  const uniqueIds = [...new Set(idsByPackage.flat())];
  // Download details for up to maxDetails of them
  const toFetch = uniqueIds.slice(0, options.maxDetails ?? 80);
  // id -> raw details (or null when the detail request failed)
  const details = new Map<string, Record<string, unknown> | null>();
  // Stop asking for details after this moment, so a slow OSV can't hold the scan for minutes
  const detailDeadline = Date.now() + (options.detailBudgetMs ?? 45000);
  // Fetch details a few at a time
  await inBatches(toFetch, DETAIL_CONCURRENCY, async (id) => {
    // Out of time: keep the finding, just without its summary
    if (Date.now() > detailDeadline) { details.set(id, null); return; }
    // A failed detail request only loses the summary, not the finding
    try {
      // Ask for this one problem
      const data = await requestJson(fetchFn, `${baseUrl}/v1/vulns/${encodeURIComponent(id)}`, timeoutMs);
      // Keep it when it's an object
      details.set(id, isRecord(data) ? data : null);
    } catch {
      // Remember that we couldn't get it
      details.set(id, null);
    }
  });
  // Build one finding per vulnerable package
  const findings: Finding[] = [];
  // Files by path, to find line numbers
  const fileByPath = new Map(files.map((file) => [file.path, file]));
  // Look at each package
  packages.forEach((pkg, i) => {
    // Its problem ids
    const ids = idsByPackage[i];
    // No known problems
    if (ids.length === 0) return;
    // Turn each id into details (with safe defaults when details are missing)
    const vulns: VulnDetails[] = ids.map((id): VulnDetails => {
      // The raw details, if we got them
      const data = details.get(id) ?? null;
      // Missing details: still a known problem, rated high
      // (MAL- ids stay critical; the rest are rated high because we couldn't read their level)
      if (!data) return { id, summary: "", severity: id.startsWith("MAL-") ? "critical" : "high", withdrawn: false };
      // Read what we need
      return { id, summary: cleanText(data.summary ?? data.details), severity: severityFrom(data, id), fixed: fixedVersionFor(data, pkg), withdrawn: typeof data.withdrawn === "string" };
    }).filter((v) => !v.withdrawn);
    // Every problem was withdrawn: nothing to report
    if (vulns.length === 0) return;
    // The worst level among its problems
    const severity = vulns.reduce<Severity>((worst, v) => (SEVERITY_RANK[v.severity] < SEVERITY_RANK[worst] ? v.severity : worst), "info");
    // Each problem's nearest fix
    const fixes = vulns.map((v) => v.fixed).filter((f): f is string => f !== undefined);
    // The highest of them, so one upgrade fixes every listed problem
    const fixedIn = fixes.sort(compareVersions).pop();
    // Up to 5 problems listed by id and summary
    const listed = vulns.slice(0, 5).map((v) => (v.summary ? `${v.id}: ${v.summary}` : v.id)).join("; ");
    // How many more weren't listed
    const more = vulns.length > 5 ? ` (and ${vulns.length - 5} more)` : "";
    // Line in the lock file
    const line = lineOf(fileByPath.get(pkg.file), pkg);
    // Build the finding
    findings.push({
      id: `webapp-vulnerable-package-${pkg.ecosystem}-${pkg.name}-${pkg.version}`,
      severity,
      category: "webapp",
      title: `${pkg.name} ${pkg.version} has ${vulns.length} known security problem${vulns.length === 1 ? "" : "s"}`,
      description: `OSV.dev lists known security problems in the exact version of ${pkg.name} (${pkg.ecosystem}) this project uses: ${listed}${more}. Attackers look for apps running these versions because the problems are public.`,
      file: pkg.file,
      ...(line === undefined ? {} : { line }),
      evidence: `${pkg.name}@${pkg.version}`,
      fix: {
        description: fixedIn ? `Update ${pkg.name} to ${fixedIn} or newer, then run the tests` : `Update ${pkg.name} to the newest version, or replace it if no fix exists yet`,
        before: `${pkg.name} ${pkg.version}`,
        after: fixedIn ? `${pkg.name} ${fixedIn}` : `${pkg.name} (newest)`,
        auto: false,
      },
    });
  });
  // Hand back the result
  return { status: "checked", packagesChecked: packages.length, vulnerablePackages: findings.length, findings };
}

/**
 * Find every lock file in a project folder and check it on OSV.dev.
 * Used by `scan --packages` and by the MCP tools' packages option.
 */
export async function checkPackagesInFolder(targetPath: string, options: OsvCheckOptions = {}): Promise<OsvCheckResult> {
  // Only package lists and lock files are needed
  const lockFiles = discoverWebAppFiles(targetPath).filter((file) => file.type === "web-manifest");
  // Ask OSV.dev about every exact version
  return checkPackagesWithOsv(lockFiles, options);
}

// One plain-English line saying what the package check did
export function describePackageCheck(check: OsvCheckResult): string {
  // No lock files with exact versions
  if (check.status === "nothing-to-check") return "Package check: no lock files with exact versions found";
  // OSV answered
  if (check.status === "checked") return `Package check: ${check.packagesChecked} package versions checked on OSV.dev, ${check.vulnerablePackages} with known problems`;
  // OSV couldn't be reached
  return `Package check skipped: ${check.error ?? "OSV.dev could not be reached"}. The rest of the scan still ran.`;
}
