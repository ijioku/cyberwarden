// Copyright 2026 Amarachukwu Chikwekwem, All Rights Reserved
//
// End-to-end tests: the --web scan really finds and reads Python, Rust and
// package-list files, skips virtual environments, build output and test files,
// and runs the hardcoded-secret rule on Python and Rust too.

// Test tools from vitest
import { describe, it, expect, beforeAll, afterAll } from "vitest";
// Node tools for making a throwaway project folder
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
// Node tools for paths and the temp folder
import { join } from "node:path";
import { tmpdir } from "node:os";
// The code under test
import { discoverWebAppFiles } from "../../src/scanner/web-discovery.js";
import { scan } from "../../src/scanner/index.js";

// The throwaway project folder
let root = "";

// Write a file inside the project, making folders as needed
function put(relative: string, content: string): void {
  // Full path of the file
  const full = join(root, relative);
  // Make its folder
  mkdirSync(join(full, ".."), { recursive: true });
  // Write it
  writeFileSync(full, content);
}

// Build the project once before the tests
beforeAll(() => {
  // A fresh temp folder
  root = mkdtempSync(join(tmpdir(), "cw-langs-"));
  // Vulnerable Python app code
  put("app.py", "import os\nos.system(cmd)\n");
  // Vulnerable Rust code
  put("src/main.rs", "fn main() { let p: u16 = std::env::args().nth(1).unwrap().parse().unwrap(); }\n");
  // Package lists
  put("Cargo.toml", "[dependencies]\nserde = \"*\"\n");
  put("Cargo.lock", "version = 3\n");
  put("requirements.txt", "--extra-index-url https://pypi.corp/simple\nflask==3.0.0\n");
  put("requirements/dev.txt", "pytest==8.0.0\n");
  // A Python file holding a fake key built at runtime (so this test file has no key-shaped text)
  put("settings_keys.py", `AWS_ACCESS_KEY_ID = "${"AKIA"}${"QWERTYUIOPASDFGH"}"\n`);
  // Things that must be skipped
  put("test_app.py", "eval(x)\n");
  put("tests/test_more.py", "eval(x)\n");
  put("conftest.py", "eval(x)\n");
  put("target/debug/build/gen.rs", "unsafe { *p }\n");
  put("myenv/pyvenv.cfg", "home = /usr/bin\n");
  put("myenv/lib/python3.12/site-packages/pkg/mod.py", "eval(x)\n");
  put("lib/site-packages/other.py", "eval(x)\n");
  // Ruby app code, a Ruby test file and a Gemfile.lock
  put("app/models/user.rb", "class User\n  def self.find_it(id) = find_by_sql(\"SELECT * FROM users WHERE id = #{id}\")\nend\n");
  put("lib/user_spec.rb", "eval(x)\n");
  put("Gemfile.lock", "GEM\n  remote: https://rubygems.org/\n  specs:\n    rails (7.0.4)\n");
  // An ordinary text file that isn't a requirements file
  put("notes.txt", "eval(x)\n");
});

// Remove the folder afterwards
afterAll(() => {
  // Delete everything we made (only our own temp folder)
  rmSync(root, { recursive: true, force: true });
});

describe("web discovery for Python, Rust and package lists", () => {
  it("finds the right files with the right types and skips the rest", () => {
    // Discover files
    const files = discoverWebAppFiles(root);
    // Path -> type, sorted for a stable comparison
    const found = Object.fromEntries(files.map((f) => [f.path, f.type]));
    // Everything that should be found
    expect(found).toMatchObject({
      "app.py": "web-python",
      "settings_keys.py": "web-python",
      "src/main.rs": "web-rust",
      "Cargo.toml": "web-manifest",
      "Cargo.lock": "web-manifest",
      "requirements.txt": "web-manifest",
      "requirements/dev.txt": "web-manifest",
      "app/models/user.rb": "web-ruby",
      "Gemfile.lock": "web-manifest",
    });
    // Nothing that should be skipped
    for (const skipped of ["test_app.py", "tests/test_more.py", "conftest.py", "target/debug/build/gen.rs", "myenv/lib/python3.12/site-packages/pkg/mod.py", "lib/site-packages/other.py", "notes.txt", "lib/user_spec.rb"]) {
      // Not in the list
      expect(found[skipped]).toBeUndefined();
    }
  });

  it("scan --web reports Python, Rust, package and hardcoded-secret findings", () => {
    // Run the real scan
    const result = scan(root, { web: true });
    // The rule ids that fired
    const ids = result.findings.map((f) => f.id);
    // Each kind of problem shows up
    expect(ids.some((id) => id.startsWith("webapp-py-shell-injection-app.py"))).toBe(true);
    expect(ids.some((id) => id.startsWith("webapp-rs-unwrap-untrusted-src/main.rs"))).toBe(true);
    expect(ids.some((id) => id.startsWith("webapp-deps-unpinned-Cargo.toml"))).toBe(true);
    expect(ids.some((id) => id.startsWith("webapp-deps-package-source-requirements.txt"))).toBe(true);
    // Ruby code is checked too
    expect(ids.some((id) => id.startsWith("webapp-rb-sql-injection-app/models/user.rb"))).toBe(true);
    // The fake AWS key in the Python file is caught by the shared secret rule
    expect(result.findings.some((f) => f.file === "settings_keys.py" && f.category === "secrets")).toBe(true);
    // The web scan flag is set so the Web App score bar shows
    expect(result.webScan).toBe(true);
  });

  it("a normal scan without --web doesn't read Python or Rust", () => {
    // Run without --web
    const result = scan(root);
    // No Python or Rust findings
    expect(result.findings.some((f) => /^webapp-(?:py|rs|rb|deps)-/.test(f.id))).toBe(false);
  });
});
