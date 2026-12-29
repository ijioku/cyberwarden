// Copyright 2026 Amarachukwu Chikwekwem, All Rights Reserved
//
// CyberWarden: package-list rules for the --web scan (no internet needed).
// They read requirements*.txt, pyproject.toml, Pipfile and Cargo.toml and
// look for settings that let someone swap in a fake package: extra package
// indexes, plain-http indexes, trusted-host overrides, unpinned git sources
// and "any version" wildcards. The internet check for known vulnerable
// versions lives in src/supply-chain/osv.ts (scan --packages).

// Shared types for files, findings and rules
import type { ConfigFile, Finding, Rule, Severity } from "../types.js";
// Shared helpers for building findings
import { findAll, makeLangFinding } from "./lang-source.js";

// The file's name, lower-cased, without folders
function fileName(file: ConfigFile): string {
  // Take the part after the last slash
  return (file.path.split("/").pop() ?? file.path).toLowerCase();
}

// True for pip requirement files: requirements*.txt, constraints*.txt, or any .txt inside a "requirements" folder
export function isRequirementsFile(pathOrName: string): boolean {
  // Forward slashes and lower case, so Windows paths work too
  const path = pathOrName.replace(/\\/g, "/").toLowerCase();
  // Just the file name
  const name = path.split("/").pop() ?? path;
  // requirements*.txt or constraints*.txt anywhere
  if (/^(?:requirements|constraints)[\w.-]*\.txt$/.test(name)) return true;
  // requirements/base.txt, requirements/prod.txt and so on
  return /(?:^|\/)requirements\/[\w.-]+\.txt$/.test(path);
}

// Shortcut to add one finding
function add(out: Finding[], file: ConfigFile, index: number, severity: Severity, title: string, description: string, fix: string, before: string, after: string, ruleId: string): void {
  // Build the finding and add it to the list
  out.push(makeLangFinding({ ruleId, severity, file, index, title, description, fixDescription: fix, before, after }));
}

// Package sources that can be hijacked: extra indexes, plain http and trusted hosts
const packageSourceRule: Rule = {
  id: "webapp-deps-package-source",
  name: "Packages: risky package sources",
  description: "Finds --extra-index-url (dependency confusion), plain-http package indexes, --trusted-host, and Cargo registries over plain http.",
  severity: "high",
  category: "webapp",
  check(file: ConfigFile): ReadonlyArray<Finding> {
    // Only package-list files
    if (file.type !== "web-manifest") return [];
    // The findings we collect
    const out: Finding[] = [];
    // The lower-case file name
    const name = fileName(file);
    // Python files: requirements, pyproject, Pipfile
    const pythonFile = isRequirementsFile(file.path) || name === "pyproject.toml" || name === "pipfile";
    // pip's --extra-index-url and the matching pyproject/Pipfile settings
    if (pythonFile) {
      // Each extra index line
      for (const match of findAll(file.content, /^[ \t]*(?:--extra-index-url|extra-index-url|extra_index_urls?)\b[^\n]*/gim)) {
        // Add the finding
        add(out, file, match.index ?? 0, "high", "An extra package index is used (dependency confusion risk)",
          "With an extra index, pip picks the highest version from either place. Anyone can upload a package with your private package's name and a bigger version number to the public index, and pip will install theirs. This is how many companies were hacked in 2021.",
          "Use one index (--index-url) that mirrors the public one, or pin each package with --hash", "--extra-index-url https://pypi.mycompany.com/simple", "--index-url https://pypi.mycompany.com/simple  # one source only", "webapp-deps-package-source");
      }
      // Package indexes over plain http, and --trusted-host
      for (const match of findAll(file.content, /^[ \t]*(?:--(?:extra-)?index-url|-i|--find-links|-f|url\s*=)\s*["']?http:\/\/[^\n]*|^[ \t]*--trusted-host\b[^\n]*/gim)) {
        // Add the finding
        add(out, file, match.index ?? 0, "high", "Packages are downloaded without HTTPS protection",
          "Plain http (or --trusted-host, which skips the certificate check) lets anyone on the network swap the package for malware while it downloads.",
          "Use an https:// index with a valid certificate", "--index-url http://pypi.internal/simple", "--index-url https://pypi.internal/simple", "webapp-deps-package-source");
      }
    }
    // Cargo.toml registries over plain http
    if (name === "cargo.toml") {
      // Each http:// registry or index
      for (const match of findAll(file.content, /^[ \t]*(?:index|registry)\s*=\s*["']http:\/\/[^\n]*/gim)) {
        // Add the finding
        add(out, file, match.index ?? 0, "high", "A Cargo registry is used without HTTPS",
          "Crates fetched over plain http can be swapped for malware by anyone on the network.",
          "Use an https:// registry", "index = \"http://crates.internal/index\"", "index = \"https://crates.internal/index\"", "webapp-deps-package-source");
      }
    }
    // Hand back everything found
    return out;
  },
};

// Unpinned sources: git without a fixed commit, and "any version" wildcards
const unpinnedRule: Rule = {
  id: "webapp-deps-unpinned",
  name: "Packages: sources that can change under you",
  description: "Finds git packages without a fixed commit and version = \"*\" wildcards in Cargo.toml and requirement files.",
  severity: "medium",
  category: "webapp",
  check(file: ConfigFile): ReadonlyArray<Finding> {
    // Only package-list files
    if (file.type !== "web-manifest") return [];
    // The findings we collect
    const out: Finding[] = [];
    // The lower-case file name
    const name = fileName(file);
    // Cargo.toml dependencies
    if (name === "cargo.toml") {
      // { git = "..." } without rev = "..." (branch and tag can be moved)
      for (const match of findAll(file.content, /^[ \t]*[\w-]+\s*=\s*\{[^}\n]*\bgit\s*=[^}\n]*\}/gm)) {
        // A fixed commit makes it safe
        if (/\brev\s*=/.test(match[0])) continue;
        // Add the finding
        add(out, file, match.index ?? 0, "medium", "A crate comes from git without a fixed commit",
          "A branch or tag can be moved to new code at any time, so the next build may pull in changes nobody reviewed, including malicious ones if that repo is taken over.",
          "Pin the exact commit with rev = \"<commit hash>\"", "foo = { git = \"https://github.com/x/foo\" }", "foo = { git = \"https://github.com/x/foo\", rev = \"3f2a9c1\" }", "webapp-deps-unpinned");
      }
      // version = "*" or name = "*"
      for (const match of findAll(file.content, /^[ \t]*[\w-]+\s*=\s*(?:\{[^}\n]*\bversion\s*=\s*)?"\*"/gm)) {
        // Add the finding
        add(out, file, match.index ?? 0, "medium", "A crate accepts any version (\"*\")",
          "Any future version, including one with breaking or malicious changes, will be used the next time someone builds without a lock file.",
          "Give a real version range like \"1.4\"", "serde = \"*\"", "serde = \"1.0\"", "webapp-deps-unpinned");
      }
    }
    // pip requirement files
    if (isRequirementsFile(file.path)) {
      // git+https://... without @<commit>
      for (const match of findAll(file.content, /^[ \t]*(?:-e\s+)?git\+[^\s#]+/gm)) {
        // A full 40-character commit hash after @ makes it fixed
        if (/@[0-9a-f]{40}\b/i.test(match[0])) continue;
        // Add the finding
        add(out, file, match.index ?? 0, "medium", "A package comes from git without a fixed commit",
          "Without @<commit hash> pip installs whatever the branch or tag points at today, which can change without anyone noticing.",
          "Add @ and the full commit hash", "git+https://github.com/x/foo.git@main", "git+https://github.com/x/foo.git@3f2a9c1e5b...  # full 40-character hash", "webapp-deps-unpinned");
      }
    }
    // Hand back everything found
    return out;
  },
};

// All package-list rules
export const dependencyRules: ReadonlyArray<Rule> = [packageSourceRule, unpinnedRule];
