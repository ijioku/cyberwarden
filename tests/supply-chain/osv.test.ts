// Copyright 2026 Amarachukwu Chikwekwem, All Rights Reserved
//
// Tests for the OSV.dev package check (scan --packages).
// The network is never used: a fake fetch plays the part of OSV, so the
// tests also cover OSV being down, slow, or sending back strange answers.

// Test tools from vitest
import { describe, it, expect } from "vitest";
// The code under test
import { checkPackagesWithOsv, extractLockedPackages, type FetchLike } from "../../src/supply-chain/osv.js";
// Type describing a scanned file
import type { ConfigFile } from "../../src/types.js";

// Make a fake lock file
const file = (path: string, content: string): ConfigFile => ({ path, type: "web-manifest", content });

// A small Cargo.lock with one crates.io crate, one local crate and one git crate
const CARGO_LOCK = [
  "version = 3",
  "[[package]]",
  "name = \"smallvec\"",
  "version = \"1.6.0\"",
  "source = \"registry+https://github.com/rust-lang/crates.io-index\"",
  "[[package]]",
  "name = \"my-app\"",
  "version = \"0.1.0\"",
  "[[package]]",
  "name = \"forked\"",
  "version = \"0.2.0\"",
  "source = \"git+https://github.com/x/forked#abc\"",
].join("\n");

// Build a fake fetch that answers like OSV
function fakeOsv(vulnsFor: Record<string, ReadonlyArray<string>>, details: Record<string, unknown> = {}): { fetch: FetchLike; calls: string[] } {
  // Every URL the code asked for
  const calls: string[] = [];
  // The fake fetch itself
  const fetch: FetchLike = async (url, init) => {
    // Remember the call
    calls.push(url);
    // The batch question
    if (url.endsWith("/v1/querybatch")) {
      // Read what was asked
      const body = JSON.parse(init.body ?? "{}") as { queries: Array<{ package: { name: string }; version: string }> };
      // Answer each question with the ids we were told about
      const results = body.queries.map((q) => ({ vulns: (vulnsFor[`${q.package.name}@${q.version}`] ?? []).map((id) => ({ id })) }));
      // Send it back as text
      return { ok: true, status: 200, text: async () => JSON.stringify({ results }) };
    }
    // A detail question: /v1/vulns/<id>
    const id = decodeURIComponent(url.split("/v1/vulns/")[1] ?? "");
    // Send back the details we were given (or a 404)
    return id in details ? { ok: true, status: 200, text: async () => JSON.stringify(details[id]) } : { ok: false, status: 404, text: async () => "" };
  };
  // Hand back the fake and its call log
  return { fetch, calls };
}

describe("extractLockedPackages", () => {
  it("reads crates.io crates from Cargo.lock and skips local and git crates", () => {
    // Read the lock file
    const packages = extractLockedPackages([file("Cargo.lock", CARGO_LOCK)]);
    // Only the crates.io crate
    expect(packages).toEqual([{ ecosystem: "crates.io", name: "smallvec", version: "1.6.0", file: "Cargo.lock" }]);
  });

  it("reads exact pins from requirements files and normalises names", () => {
    // A mix of exact pins, ranges, options and comments
    const packages = extractLockedPackages([file("requirements.txt", "# comment\n-r base.txt\nDjango[bcrypt]==4.2.1 ; python_version >= '3.9'\nPyYAML===5.3\nrequests>=2.0\nflask\n")]);
    // Only the two exact pins, with standard lower-case names
    expect(packages.map((p) => `${p.name}@${p.version}`)).toEqual(["django@4.2.1", "pyyaml@5.3"]);
  });

  it("reads poetry.lock, uv.lock, Pipfile.lock, pyproject.toml and package-lock.json", () => {
    // One package in each format
    const packages = extractLockedPackages([
      file("poetry.lock", "[[package]]\nname = \"Jinja2\"\nversion = \"2.10\"\n[[package]]\nname = \"local\"\nversion = \"1.0\"\n[package.source]\ntype = \"directory\"\nurl = \"../local\"\n"),
      file("uv.lock", "[[package]]\nname = \"urllib3\"\nversion = \"1.26.4\"\nsource = { registry = \"https://pypi.org/simple\" }\n[[package]]\nname = \"me\"\nversion = \"0.1.0\"\nsource = { editable = \".\" }\n"),
      file("Pipfile.lock", JSON.stringify({ default: { pillow: { version: "==8.0.0" } }, develop: {} })),
      file("pyproject.toml", "[project]\nname = \"x\"\ndependencies = [\"lxml==4.6.2\", \"click>=8\"]\n"),
      file("package-lock.json", JSON.stringify({ lockfileVersion: 3, packages: { "": { version: "1.0.0" }, "node_modules/lodash": { version: "4.17.15" }, "node_modules/a/node_modules/@scope/b": { version: "2.0.0" }, "node_modules/linked": { link: true, version: "1.0.0" } } })),
    ]);
    // Every expected package, and none of the local ones
    expect(packages.map((p) => `${p.ecosystem}:${p.name}@${p.version}`)).toEqual([
      "PyPI:jinja2@2.10",
      "PyPI:urllib3@1.26.4",
      "PyPI:pillow@8.0.0",
      "PyPI:lxml@4.6.2",
      "npm:lodash@4.17.15",
      "npm:@scope/b@2.0.0",
    ]);
  });

  it("removes duplicates and refuses odd names or versions (purple team: junk in a lock file)", () => {
    // The same pin twice, a version with spaces, and a name with a slash trick
    const packages = extractLockedPackages([
      file("requirements.txt", "flask==3.0.0\nflask==3.0.0\n"),
      file("Pipfile.lock", JSON.stringify({ default: { "evil\n": { version: "==1.0" }, ok: { version: "==1.0 ; rm -rf" } } })),
    ]);
    // Only one clean flask entry
    expect(packages.map((p) => `${p.name}@${p.version}`)).toEqual(["flask@3.0.0"]);
  });

  it("doesn't crash on broken lock files", () => {
    // Broken TOML and broken JSON
    expect(extractLockedPackages([file("Cargo.lock", "[[package\nname ="), file("package-lock.json", "{not json")])).toEqual([]);
  });
});

describe("checkPackagesWithOsv", () => {
  it("red: reports a vulnerable crate with its severity and the fixed version", async () => {
    // OSV says smallvec 1.6.0 has one high problem fixed in 1.6.1
    const osv = fakeOsv({ "smallvec@1.6.0": ["RUSTSEC-2021-0003"] }, {
      "RUSTSEC-2021-0003": { id: "RUSTSEC-2021-0003", summary: "Buffer overflow in SmallVec::insert_many", database_specific: { severity: "HIGH" }, affected: [{ package: { name: "smallvec" }, ranges: [{ type: "SEMVER", events: [{ introduced: "0.3.0" }, { fixed: "1.6.1" }] }] }] },
    });
    // Run the check
    const result = await checkPackagesWithOsv([file("Cargo.lock", CARGO_LOCK)], { fetch: osv.fetch });
    // OSV answered
    expect(result.status).toBe("checked");
    // One finding, high, with the fix
    expect(result.findings).toHaveLength(1);
    expect(result.findings[0].severity).toBe("high");
    expect(result.findings[0].fix?.description).toContain("1.6.1");
    // It points at the right line of Cargo.lock
    expect(result.findings[0].line).toBe(3);
  });

  it("blue: clean packages give no findings", async () => {
    // OSV knows no problems
    const osv = fakeOsv({});
    // Run the check
    const result = await checkPackagesWithOsv([file("Cargo.lock", CARGO_LOCK)], { fetch: osv.fetch });
    // Checked, nothing found, and no detail requests were made
    expect(result).toMatchObject({ status: "checked", packagesChecked: 1, vulnerablePackages: 0 });
    expect(osv.calls).toHaveLength(1);
  });

  it("works offline: a network error gives status offline and no findings", async () => {
    // A fetch that always fails, like having no internet
    const offline: FetchLike = async () => { throw new Error("getaddrinfo ENOTFOUND api.osv.dev"); };
    // Run the check
    const result = await checkPackagesWithOsv([file("Cargo.lock", CARGO_LOCK)], { fetch: offline });
    // Offline, with the reason, and no findings (so it can't look like a change against an online scan)
    expect(result.status).toBe("offline");
    expect(result.error).toContain("ENOTFOUND");
    expect(result.findings).toEqual([]);
  });

  it("works when OSV is slow: the time limit gives status offline", async () => {
    // A fetch that waits until it is cancelled
    const slow: FetchLike = (_url, init) => new Promise((_resolve, reject) => {
      // Fail the way fetch does when the time limit cancels it
      init.signal.addEventListener("abort", () => reject(Object.assign(new Error("aborted"), { name: "AbortError" })));
    });
    // Run the check with a tiny time limit
    const result = await checkPackagesWithOsv([file("Cargo.lock", CARGO_LOCK)], { fetch: slow, timeoutMs: 20 });
    // Offline, with a clear reason
    expect(result.status).toBe("offline");
    expect(result.error).toBe("OSV didn't answer in time");
  });

  it("purple: a wrong-shaped answer is not trusted", async () => {
    // An answer with the wrong number of results
    const bad: FetchLike = async () => ({ ok: true, status: 200, text: async () => JSON.stringify({ results: [] }) });
    // Run the check
    const result = await checkPackagesWithOsv([file("Cargo.lock", CARGO_LOCK)], { fetch: bad });
    // Treated as offline, not as "all clean"
    expect(result.status).toBe("offline");
  });

  it("purple: an HTTP error (rate limit) is not treated as all clean", async () => {
    // OSV says "too many requests"
    const limited: FetchLike = async () => ({ ok: false, status: 429, text: async () => "" });
    // Run the check
    const result = await checkPackagesWithOsv([file("Cargo.lock", CARGO_LOCK)], { fetch: limited });
    // Offline with the status code
    expect(result).toMatchObject({ status: "offline", error: "OSV answered with HTTP 429" });
  });

  it("purple: unsafe ids from a hostile answer are never put in a web address", async () => {
    // An answer with a path-trick id and a normal one
    const osv = fakeOsv({ "smallvec@1.6.0": ["../../admin?x=1", "GHSA-aaaa-bbbb-cccc"] });
    // Run the check
    await checkPackagesWithOsv([file("Cargo.lock", CARGO_LOCK)], { fetch: osv.fetch });
    // Only the normal id was looked up
    expect(osv.calls.filter((u) => u.includes("/v1/vulns/"))).toEqual(["https://api.osv.dev/v1/vulns/GHSA-aaaa-bbbb-cccc"]);
  });

  it("purple: control characters and direction tricks in summaries are cleaned", async () => {
    // A summary with a terminal escape code and a right-to-left override
    const osv = fakeOsv({ "smallvec@1.6.0": ["GHSA-aaaa-bbbb-cccc"] }, {
      "GHSA-aaaa-bbbb-cccc": { id: "GHSA-aaaa-bbbb-cccc", summary: "bad\u001b[31m red \u202e txet", database_specific: { severity: "LOW" } },
    });
    // Run the check
    const result = await checkPackagesWithOsv([file("Cargo.lock", CARGO_LOCK)], { fetch: osv.fetch });
    // No escape or override characters reach the report
    expect(result.findings[0].description).not.toMatch(/[\u001b\u202e]/);
    // The low label is used
    expect(result.findings[0].severity).toBe("low");
  });

  it("marks known malware (MAL- ids) as critical and skips withdrawn reports", async () => {
    // One malware entry and one withdrawn entry on two packages
    const osv = fakeOsv({ "lodash@4.17.15": ["MAL-2024-1"], "smallvec@1.6.0": ["GHSA-wwww-wwww-wwww"] }, {
      "MAL-2024-1": { id: "MAL-2024-1", summary: "Malicious code" },
      "GHSA-wwww-wwww-wwww": { id: "GHSA-wwww-wwww-wwww", withdrawn: "2024-01-01T00:00:00Z", database_specific: { severity: "HIGH" } },
    });
    // Run the check on two lock files
    const result = await checkPackagesWithOsv([
      file("Cargo.lock", CARGO_LOCK),
      file("package-lock.json", JSON.stringify({ lockfileVersion: 3, packages: { "node_modules/lodash": { version: "4.17.15" } } })),
    ], { fetch: osv.fetch });
    // Only the malware finding, and it's critical
    expect(result.findings.map((f) => f.severity)).toEqual(["critical"]);
  });

  it("still reports a problem when its details can't be downloaded", async () => {
    // The batch answer names a problem but the detail request fails (404)
    const osv = fakeOsv({ "smallvec@1.6.0": ["RUSTSEC-2099-0001"] });
    // Run the check
    const result = await checkPackagesWithOsv([file("Cargo.lock", CARGO_LOCK)], { fetch: osv.fetch });
    // Reported as high, so it isn't missed
    expect(result.findings[0].severity).toBe("high");
  });

  it("review fix: picks the nearest real fix version, never a git commit or an older version", async () => {
    // A GIT range with a commit hash, and two version ranges (1.x fixed in 1.2.5, 2.x fixed in 2.0.3)
    const lock = file("requirements.txt", "foo==2.0.1\n");
    // OSV's answer
    const osv = fakeOsv({ "foo@2.0.1": ["GHSA-ffff-ffff-ffff"] }, {
      "GHSA-ffff-ffff-ffff": { id: "GHSA-ffff-ffff-ffff", database_specific: { severity: "HIGH" }, affected: [{ package: { name: "foo" }, ranges: [
        { type: "GIT", events: [{ introduced: "0" }, { fixed: "9a1b2c3d4e5f60718293a4b5c6d7e8f901234567" }] },
        { type: "ECOSYSTEM", events: [{ introduced: "0" }, { fixed: "1.2.5" }, { introduced: "2.0.0" }, { fixed: "2.0.3" }] },
      ] }] },
    });
    // Run the check
    const result = await checkPackagesWithOsv([lock], { fetch: osv.fetch });
    // 2.0.3 is the right upgrade for someone on 2.0.1
    expect(result.findings[0].fix?.after).toBe("foo 2.0.3");
  });

  it("review fix: RustSec informational notes are low, CVSS vectors are read, no level is medium", async () => {
    // Three problems on three packages
    const lock = file("requirements.txt", "a==1.0\nb==1.0\nc==1.0\n");
    // OSV's answer
    const osv = fakeOsv({ "a@1.0": ["RUSTSEC-2020-0001"], "b@1.0": ["PYSEC-2020-0002"], "c@1.0": ["PYSEC-2020-0003"] }, {
      "RUSTSEC-2020-0001": { id: "RUSTSEC-2020-0001", database_specific: { informational: "unmaintained" } },
      "PYSEC-2020-0002": { id: "PYSEC-2020-0002", severity: [{ type: "CVSS_V3", score: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H" }] },
      "PYSEC-2020-0003": { id: "PYSEC-2020-0003" },
    });
    // Run the check
    const result = await checkPackagesWithOsv([lock], { fetch: osv.fetch });
    // Severity by package
    const byName = Object.fromEntries(result.findings.map((f) => [f.evidence, f.severity]));
    // Informational = low, network + high damage = high, unknown = medium
    expect(byName).toEqual({ "a@1.0": "low", "b@1.0": "high", "c@1.0": "medium" });
  });

  it("review fix: reads hash-pinned requirements (pip-compile --generate-hashes)", () => {
    // Pins with hashes on continuation lines
    const packages = extractLockedPackages([file("requirements.txt", "django==3.2.0 \\\n    --hash=sha256:abc \\\n    --hash=sha256:def\nrequests==2.0.0 --hash=sha256:123\n")]);
    // Both packages are read
    expect(packages.map((p) => `${p.name}@${p.version}`)).toEqual(["django@3.2.0", "requests@2.0.0"]);
  });

  it("review fix: the same package in two lock files gets a finding in each", async () => {
    // Two requirement files pinning the same version
    const osv = fakeOsv({ "flask@0.12": ["GHSA-aaaa-bbbb-cccc"] }, { "GHSA-aaaa-bbbb-cccc": { id: "GHSA-aaaa-bbbb-cccc", database_specific: { severity: "HIGH" } } });
    // Run the check
    const result = await checkPackagesWithOsv([file("requirements.txt", "flask==0.12\n"), file("api/requirements.txt", "flask==0.12\n")], { fetch: osv.fetch });
    // One finding per file
    expect(result.findings.map((f) => f.file)).toEqual(["requirements.txt", "api/requirements.txt"]);
  });

  it("says nothing-to-check when there are no lock files", async () => {
    // No files at all
    const result = await checkPackagesWithOsv([], { fetch: fakeOsv({}).fetch });
    // Nothing to check
    expect(result.status).toBe("nothing-to-check");
  });
});
