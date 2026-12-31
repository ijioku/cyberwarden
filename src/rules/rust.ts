// Copyright 2026 Amarachukwu Chikwekwem, All Rights Reserved
//
// CyberWarden: Rust code rules for the --web scan.
// They read .rs files and look for well-known risky patterns: unsafe blocks
// (especially the memory tricks inside them), unwrap() on outside data that
// can crash the program, shell commands and SQL built with format!(),
// switched-off certificate checks and more. Code inside #[cfg(test)] modules
// and comments is ignored. These are pattern checks, not a proof of safety.

// Shared types for files, findings and rules
import type { ConfigFile, Finding, Rule, Severity } from "../types.js";
// Shared helpers: comment masking, call reading and finding building
import { findAll, lineTextAt, makeLangFinding, maskRust, onePerLine, readCallArgs } from "./lang-source.js";

// ─── Helpers ────────────────────────────────────────────────

// True for files this module checks
function isRust(file: ConfigFile): boolean {
  // Only .rs files found by the --web scan
  return file.type === "web-rust";
}

// Common shape for every rule's check function: masked code plus a list to add to
type Checker = (file: ConfigFile, code: string, out: Finding[]) => void;

// Wrap a checker so it only runs on Rust files, sees masked code, and reports once per line
function rustRule(meta: Omit<Rule, "check" | "category">, checker: Checker): Rule {
  // Build the rule object
  return {
    ...meta,
    // Every rule here counts toward the Web App score
    category: "webapp",
    check(file: ConfigFile): ReadonlyArray<Finding> {
      // Skip anything that isn't Rust
      if (!isRust(file)) return [];
      // Hide comments and test modules first
      const code = maskRust(file.content);
      // Collect findings
      const out: Finding[] = [];
      // Run the rule's own logic
      checker(file, code, out);
      // One finding per line is enough
      return onePerLine(out, meta.id);
    },
  };
}

// The start of the statement that contains `index`, up to `index`: from the previous ; { or }
function statementBefore(code: string, index: number): string {
  // Look back for where the statement starts
  let start = index;
  // Walk back to a statement boundary (but not more than 600 characters)
  while (start > 0 && index - start < 600 && !";{}".includes(code[start - 1])) start--;
  // Cut out the statement up to the given position
  return code.substring(start, index);
}

// True when Rust text is just a fixed "string" (or &"string")
function isFixedString(arg: string): boolean {
  // A normal or raw string literal with nothing else around it
  return /^&?\s*(?:"(?:[^"\\]|\\.)*"|r#*"[^]*?"#*)$/.test(arg.trim());
}

// Words that mean "this value must stay secret"
const SECRET_WORD = /\b\w*(?:password|passwd|pwd|secret|token|api_?key|otp|nonce|salt|session)\w*\b/i;

// ─── Rules ──────────────────────────────────────────────────

// unsafe blocks switch off Rust's memory safety; the tricks inside them are the dangerous part
const unsafeRule = rustRule(
  {
    id: "webapp-rs-unsafe",
    name: "Rust: unsafe code",
    description: "Finds unsafe blocks, functions and impls, and rates them higher when they use raw pointers, transmute, from_raw_parts, get_unchecked or set_len.",
    severity: "medium",
  },
  (file, code, out) => {
    // The memory tricks that cause most real Rust security bugs
    const risky = /\b(?:transmute(?:_copy)?|from_raw_parts(?:_mut)?|get_unchecked(?:_mut)?|set_len|unwrap_unchecked|from_utf8_unchecked|uninitialized|zeroed|copy_nonoverlapping|offset|add|sub)\s*(?:::\s*<[^>]*>\s*)?\(|\bptr\s*::\s*(?:read|write)\w*\s*\(|\*\s*(?:mut|const)\s+\w|\bas\s+\*(?:mut|const)\b/;
    // unsafe { ... } blocks (any spacing, also unsafe{ )
    for (const match of findAll(code, /\bunsafe\s*\{/g)) {
      // Where the block starts
      const open = (match.index ?? 0) + match[0].length - 1;
      // What's inside the block
      const body = readCallArgs(code, open, 4000);
      // A "// SAFETY:" note just above shows someone checked it, so lower the level
      const above = file.content.substring(Math.max(0, (match.index ?? 0) - 300), match.index ?? 0);
      // Has a SAFETY note in the lines just before
      const explained = /SAFETY\s*:/i.test(above.split("\n").slice(-4).join("\n"));
      // How serious this block is
      const severity: Severity = risky.test(body) ? (explained ? "medium" : "high") : explained ? "low" : "medium";
      // Add the finding
      out.push(makeLangFinding({
        ruleId: "webapp-rs-unsafe", severity, file, index: match.index ?? 0,
        title: risky.test(body) ? "unsafe block uses raw memory tricks" : "unsafe block switches off Rust's safety checks",
        description: "Inside unsafe, Rust no longer stops out-of-bounds reads, use-after-free and similar bugs. A mistake here can crash the program or let an attacker read or change memory. Keep unsafe code tiny, explain why it is correct in a // SAFETY: comment, and test it with Miri.",
        fixDescription: "Use the safe version (slice indexing, .get(), Vec methods, bytemuck/zerocopy) or wrap the unsafe part in a small checked function",
        before: "unsafe { *ptr.add(i) }",
        after: "slice.get(i).copied()  // returns None instead of reading past the end",
      }));
    }
    // unsafe fn / unsafe impl / unsafe trait declarations
    for (const match of findAll(code, /\bunsafe\s+(?:extern\s+"[^"]*"\s+)?(?:fn|impl|trait)\b/g)) {
      // Add the finding as low: the danger is in the callers' unsafe blocks
      out.push(makeLangFinding({
        ruleId: "webapp-rs-unsafe", severity: "low", file, index: match.index ?? 0,
        title: "An unsafe function, impl or trait is declared",
        description: "Every caller must uphold rules the compiler can't check. Document them in a # Safety section so callers know what they promise.",
        fixDescription: "Prefer a safe wrapper; if it must be unsafe, document the rules in a /// # Safety section",
        before: "pub unsafe fn read_at(p: *const u8) -> u8",
        after: "pub fn read_at(data: &[u8], i: usize) -> Option<u8>",
      }));
    }
  }
);

// unwrap()/expect() on outside data: one bad input crashes the whole program
const unwrapRule = rustRule(
  {
    id: "webapp-rs-unwrap-untrusted",
    name: "Rust: unwrap()/expect() on outside data",
    description: "Finds unwrap() and expect() right after parsing, decoding or reading outside data (parse, from_str, serde from_*, from_utf8, read_line, env vars, headers, args).",
    severity: "medium",
  },
  (file, code, out) => {
    // Calls whose result depends on outside data and can fail
    const parsing = /\.\s*parse\s*(?:::\s*<[^>]*>)?\s*\(|\bfrom_str\s*\(|\bserde_\w+\s*::\s*from_\w+\s*\(|\b(?:toml|serde_yaml|serde_json|bincode|rmp_serde|ciborium|postcard)\s*::\s*(?:from_\w+|de\w*|decode\w*)\s*\(|\bfrom_utf8\s*\(|\bread_line\s*\(|\bread_to_string\s*\(|\benv\s*::\s*var\s*\(|\bargs\s*\(\s*\)|\.\s*headers\s*\(\s*\)|\bheaders\s*\.\s*get\s*\(|\bdecode\s*\(|\bUrl\s*::\s*parse\s*\(|\btry_into\s*\(|\btry_from\s*\(/;
    // Each unwrap() / expect(...)
    for (const match of findAll(code, /\.\s*(?:unwrap|expect)\s*\(/g)) {
      // The statement leading up to this unwrap
      const head = statementBefore(code, match.index ?? 0);
      // Only when outside data is being parsed in the same statement
      if (!parsing.test(head)) continue;
      // Add the finding
      out.push(makeLangFinding({
        ruleId: "webapp-rs-unwrap-untrusted", severity: "medium", file, index: match.index ?? 0,
        title: "unwrap() on outside data can crash the program",
        description: "If the input is wrong (a bad number, broken JSON, a missing header), unwrap() panics. In a server one bad request can take the service down or kill a worker thread, which an attacker can repeat on purpose (denial of service).",
        fixDescription: "Handle the error with ? or match, and return a clear error to the caller",
        before: "let n: u32 = input.parse().unwrap();",
        after: "let n: u32 = input.parse().map_err(|_| Error::BadNumber)?;",
      }));
    }
  }
);

// Shell commands built with format!(): lets an attacker add their own commands
const commandRule = rustRule(
  {
    id: "webapp-rs-command-injection",
    name: "Rust: shell commands built from changing text",
    description: "Finds Command::new(\"sh\"/\"bash\"/\"cmd\"/\"powershell\") with -c, /C or -Command and a changing argument, and Command::new(format!(...)).",
    severity: "critical",
  },
  (file, code, out) => {
    // Command::new("sh") and the other shells
    // (bare names, full Unix paths like /bin/sh, and Windows .exe names)
    const shell = /\bCommand\s*::\s*new\s*\(\s*"(?:(?:\/usr)?\/bin\/)?(?:sh|bash|zsh|dash|cmd|cmd\.exe|powershell|powershell\.exe|pwsh)"\s*\)/gi;
    // Check each shell command
    for (const match of findAll(code, shell)) {
      // The next part of the code, where its arguments are added (also on a variable later)
      const nearby = code.substring(match.index ?? 0, (match.index ?? 0) + 900);
      // Stop at the next Command::new, so another command's arguments aren't mixed in
      const nextCommand = nearby.substring(1).search(/\bCommand\s*::\s*new\s*\(/);
      // This command's part of the code
      const chain = nextCommand === -1 ? nearby : nearby.substring(0, nextCommand + 1);
      // The flag that says "run this text as a command"
      const runText = /"(?:-c|\/c|\/C|-Command|-command|-EncodedCommand)"/.test(chain);
      // Not running text: a normal program call
      if (!runText) continue;
      // Every argument added with .arg(...) or .args([...])
      const argTexts = [...findAll(chain, /\.\s*args?\s*\(/g)].map((m) => readCallArgs(chain, (m.index ?? 0) + m[0].length - 1));
      // Any argument that isn't a fixed string (a variable or format!) can carry attacker text
      const changing = argTexts.some((arg) => arg.split(",").some((part) => part.replace(/^\s*&?\s*\[/, "").replace(/\]\s*$/, "").trim() !== "" && !isFixedString(part.replace(/^\s*&?\s*\[/, "").replace(/\]\s*$/, ""))));
      // Fixed commands are fine
      if (!changing) continue;
      // format! right in an argument is clearly built from changing text: critical.
      // A plain variable may be checked elsewhere, so it is high: a person should confirm it.
      // A variable passed in counts as format! too when it was made with  let x = format!(...)
      const builtWithFormat = (arg: string): boolean => /\bformat\s*!/.test(arg) || [...arg.matchAll(/&?\s*(\w+)/g)].some((m) => new RegExp(`\\blet\\s+(?:mut\\s+)?${m[1]}\\s*(?::[^=]+)?=\\s*format\\s*!`).test(code.substring(0, match.index ?? 0)));
      // Any argument built that way
      const formatted = argTexts.some(builtWithFormat);
      // Add the finding
      out.push(commandFinding(file, match.index ?? 0, formatted ? "critical" : "high"));
    }
    // Command::new(format!(...)) or Command::new(some_variable): the program name itself changes
    for (const match of findAll(code, /\bCommand\s*::\s*new\s*\(/g)) {
      // The program argument
      const program = readCallArgs(code, (match.index ?? 0) + match[0].length - 1);
      // format! in the program name is the risky case
      if (!/\bformat\s*!/.test(program)) continue;
      // Add the finding
      out.push(commandFinding(file, match.index ?? 0, "high"));
    }
  }
);

// The finding shared by every command case
function commandFinding(file: ConfigFile, index: number, severity: Severity): Finding {
  // Build it
  return makeLangFinding({
    ruleId: "webapp-rs-command-injection", severity, file, index,
    title: "A shell command is built from changing text",
    description: "When text runs through sh -c or cmd /C, characters like ; | & and $( ) start new commands. If any part comes from a user, a file name or the network, they can run their own commands on the machine.",
    fixDescription: "Call the program directly with Command::new(\"program\").arg(value), one .arg() per value, and no shell",
    before: "Command::new(\"sh\").arg(\"-c\").arg(format!(\"convert {} out.png\", name))",
    after: "Command::new(\"convert\").arg(name).arg(\"out.png\")",
  });
}

// SQL built with format!(): the classic SQL injection
const sqlRule = rustRule(
  {
    id: "webapp-rs-sql-injection",
    name: "Rust: SQL built with format!()",
    description: "Finds query(), execute(), query_as(), prepare(), sql_query() and similar given SQL made with format!() or string joining.",
    severity: "critical",
  },
  (file, code, out) => {
    // Database calls that take SQL text first (sqlx, diesel, rusqlite, postgres, tokio-postgres)
    const sinks = /\b(?:query|query_as|query_scalar|query_with|execute|execute_batch|batch_execute|query_row|query_one|query_opt|query_map|prepare|prepare_cached|sql_query|raw_sql)\s*(?:::\s*<[^>]*>\s*)?\(/g;
    // SQL words, so we only flag SQL text
    const sqlWords = /\b(?:select|insert|update|delete|drop|create|alter|where|from|into|values|union)\b/i;
    // Check each call
    for (const match of findAll(code, sinks)) {
      // The first argument (the SQL)
      const first = readCallArgs(code, (match.index ?? 0) + match[0].length - 1).split(",")[0] ?? "";
      // format!(...) right in the call
      const formatted = /\bformat\s*!/.test(first) && sqlWords.test(first);
      // A variable built with format! earlier, like  let q = format!("SELECT ... {}", x);
      const name = first.replace(/^\s*&\s*/, "").replace(/\.\s*as_str\s*\(\s*\)\s*$/, "").trim();
      // Only plain variable names can be looked up
      // (also  let q = "SELECT ...".to_string() + name;  and .to_owned() + ...)
      const fromVariable = /^\w+$/.test(name) && new RegExp(`\\blet\\s+(?:mut\\s+)?${name}\\s*(?::[^=]+)?=\\s*(?:format\\s*!\\s*\\(\\s*"[^"]*${sqlWords.source}|"[^"]*${sqlWords.source}[^"]*"\\s*\\.\\s*to_(?:string|owned)\\s*\\(\\s*\\)\\s*\\+)`, "i").test(code.substring(0, match.index ?? 0));
      // String joining: "SELECT ..." + &value / .push_str(value)
      const joined = sqlWords.test(first) && /"\s*\+\s*&|\.to_owned\s*\(\s*\)\s*\+/.test(first);
      // None of the risky shapes
      if (!formatted && !fromVariable && !joined) continue;
      // Add the finding
      out.push(makeLangFinding({
        ruleId: "webapp-rs-sql-injection", severity: "critical", file, index: match.index ?? 0,
        title: "SQL is built with format!()",
        description: "Putting values into SQL with format!() lets anyone who controls a value change the query itself, for example reading every user or deleting tables (SQL injection). Rust's type safety doesn't protect SQL text.",
        fixDescription: "Use placeholders and .bind() (sqlx), params![] (rusqlite) or the query! macro",
        before: "sqlx::query(&format!(\"SELECT * FROM users WHERE name = '{}'\", name))",
        after: "sqlx::query(\"SELECT * FROM users WHERE name = $1\").bind(name)",
      }));
    }
  }
);

// Certificate checks switched off: anyone on the network can read and change the traffic
const tlsRule = rustRule(
  {
    id: "webapp-rs-tls-off",
    name: "Rust: HTTPS certificate checks switched off",
    description: "Finds danger_accept_invalid_certs(true), danger_accept_invalid_hostnames(true), SslVerifyMode::NONE and rustls verifiers that accept any certificate.",
    severity: "high",
  },
  (file, code, out) => {
    // Every common way of turning the checks off
    const patterns = /\bdanger_accept_invalid_(?:certs|hostnames)\s*\(\s*true\s*\)|\bSslVerifyMode\s*::\s*NONE\b|\bset_verify\s*\(\s*(?:openssl\s*::\s*ssl\s*::\s*)?SslVerifyMode\s*::\s*NONE|\.\s*dangerous\s*\(\s*\)\s*\.\s*set_certificate_verifier\s*\(|\b(?:NoCertificateVerification|NoVerifier|AcceptAnyCert\w*|InsecureVerifier|SkipServerVerification)\b/g;
    // Report each one
    for (const match of findAll(code, patterns)) {
      // Add the finding
      out.push(makeLangFinding({
        ruleId: "webapp-rs-tls-off", severity: "high", file, index: match.index ?? 0,
        title: "HTTPS certificate checking is switched off",
        description: "Without the certificate check your program will talk to anyone pretending to be the real server, so someone on the same network can read passwords and keys in the traffic and change the replies.",
        fixDescription: "Remove the setting; for a private certificate, add it as a trusted root instead",
        before: "Client::builder().danger_accept_invalid_certs(true)",
        after: "Client::builder().add_root_certificate(company_ca)",
      }));
    }
  }
);

// Weak hashing and predictable random numbers for secrets
const weakCryptoRule = rustRule(
  {
    id: "webapp-rs-weak-crypto",
    name: "Rust: weak hashing or predictable random numbers for secrets",
    description: "Finds md5/sha1 on passwords or tokens, and seeded or small random generators (SmallRng, seed_from_u64, fastrand) used to make secrets.",
    severity: "medium",
  },
  (file, code, out) => {
    // md5/sha1 calls
    for (const match of findAll(code, /\bmd5\s*::\s*compute\s*\(|\b(?:Md5|Sha1)\s*::\s*(?:new|digest)\s*\(|\bsha1_smol\s*::|\bSha1\s*::\s*from\s*\(/g)) {
      // The line it's on
      const line = lineTextAt(code, match.index ?? 0);
      // Only for secrets: md5 for file checksums is fine
      if (!SECRET_WORD.test(line)) continue;
      // Add the finding
      out.push(makeLangFinding({
        ruleId: "webapp-rs-weak-crypto", severity: /pass|pwd/i.test(line) ? "high" : "medium", file, index: match.index ?? 0,
        title: "md5/sha1 is used for a password or secret",
        description: "md5 and sha1 are fast and broken, so stolen hashes can be cracked quickly and signatures can be forged.",
        fixDescription: "Use argon2 or bcrypt for passwords, and HMAC-SHA256 for signatures",
        before: "md5::compute(password)",
        after: "argon2::Argon2::default().hash_password(password.as_bytes(), &salt)",
      }));
    }
    // Predictable random generators
    for (const match of findAll(code, /\bSmallRng\b|\bseed_from_u64\s*\(|\bfastrand\s*::|\bStdRng\s*::\s*seed_from_u64|\bXorShiftRng\b|\boorandom\s*::/g)) {
      // The line it's on
      const line = lineTextAt(code, match.index ?? 0);
      // Only for secrets: seeded random numbers for games and tests are fine
      if (!SECRET_WORD.test(line)) continue;
      // Add the finding
      out.push(makeLangFinding({
        ruleId: "webapp-rs-weak-crypto", severity: "medium", file, index: match.index ?? 0,
        title: "Secret values are made with a predictable random generator",
        description: "Small or seeded generators are fast but predictable: an attacker who sees a few values can guess the rest, including tokens and reset codes.",
        fixDescription: "Use rand::rngs::OsRng or rand::thread_rng() for anything secret",
        before: "let token: u64 = SmallRng::seed_from_u64(now).gen();",
        after: "let token: u64 = OsRng.gen();",
      }));
    }
  }
);

// static mut: shared changeable data with no protection against races
const staticMutRule = rustRule(
  {
    id: "webapp-rs-static-mut",
    name: "Rust: static mut (unprotected shared data)",
    description: "Finds static mut globals, which any thread can change at the same time.",
    severity: "medium",
  },
  (file, code, out) => {
    // Each static mut
    for (const match of findAll(code, /\bstatic\s+mut\s+\w+/g)) {
      // Add the finding
      out.push(makeLangFinding({
        ruleId: "webapp-rs-static-mut", severity: "medium", file, index: match.index ?? 0,
        title: "static mut can be changed by two threads at once",
        description: "A static mut has no lock. Two threads touching it at the same time is undefined behaviour, which can corrupt data or crash. The 2024 edition of Rust warns on every use.",
        fixDescription: "Use an atomic type, a Mutex/RwLock, or OnceLock/LazyLock",
        before: "static mut COUNTER: u32 = 0;",
        after: "static COUNTER: AtomicU32 = AtomicU32::new(0);",
      }));
    }
  }
);

// File paths built from request data: lets a visitor read or delete any file
const pathRule = rustRule(
  {
    id: "webapp-rs-path-traversal",
    name: "Rust: file paths built from request data",
    description: "Finds File::open, fs::read, fs::write, fs::remove_file, NamedFile::open and similar given request, query, form or path values.",
    severity: "high",
  },
  (file, code, out) => {
    // File calls that take a path
    const sinks = /\b(?:File\s*::\s*(?:open|create)|fs\s*::\s*(?:read|read_to_string|write|remove_file|remove_dir_all|copy|rename)|NamedFile\s*::\s*open|ServeFile\s*::\s*new)\s*\(/g;
    // Signs the value came from a web request
    const fromRequest = /\b(?:req|request|query|params|form|payload|path_params|multipart)\s*\.\s*\w+|\bPath\s*\(\s*\w+\s*\)|\.\s*file_name\s*\(\s*\)|\bfilename\b/;
    // Check each call
    for (const match of findAll(code, sinks)) {
      // The path argument
      const args = readCallArgs(code, (match.index ?? 0) + match[0].length - 1);
      // Only when request data is in it
      if (!fromRequest.test(args)) continue;
      // Add the finding
      out.push(makeLangFinding({
        ruleId: "webapp-rs-path-traversal", severity: "high", file, index: match.index ?? 0,
        title: "A file path comes from the request",
        description: "A visitor can send ../../ in a name to reach files outside the folder you meant, and read secrets or delete files.",
        fixDescription: "Reject names with .. or slashes, then check the canonical path still starts with your folder",
        before: "fs::read(format!(\"uploads/{}\", query.name))",
        after: "let p = safe_join(\"uploads\", &query.name)?; fs::read(p)",
      }));
    }
  }
);

// All Rust rules, in report order
export const rustRules: ReadonlyArray<Rule> = [
  unsafeRule,
  unwrapRule,
  commandRule,
  sqlRule,
  tlsRule,
  weakCryptoRule,
  staticMutRule,
  pathRule,
];
