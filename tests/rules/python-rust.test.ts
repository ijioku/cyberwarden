// Copyright 2026 Amarachukwu Chikwekwem, All Rights Reserved
//
// Tests for the Python, Rust and package-list rules.
// Red team: real attack patterns the rules must catch.
// Blue team: normal safe code the rules must NOT flag (no false alarms).
// Purple team: trickier versions of the attacks (aliases, hidden calls,
// odd spacing, values built earlier) that a weak rule would miss.

// Test tools from vitest
import { describe, it, expect } from "vitest";
// The rules under test
import { pythonRules } from "../../src/rules/python.js";
import { rustRules } from "../../src/rules/rust.js";
import { dependencyRules } from "../../src/rules/dependencies.js";
// The masking helpers under test
import { maskPython, maskRust } from "../../src/rules/lang-source.js";
// Type describing a scanned file
import type { ConfigFile, Finding, Rule } from "../../src/types.js";

// Run a list of rules on some code and return every finding
function runAll(rules: ReadonlyArray<Rule>, content: string, path: string, type: ConfigFile["type"]): ReadonlyArray<Finding> {
  // The fake scanned file
  const file: ConfigFile = { path, type, content };
  // Every rule's findings, joined
  return rules.flatMap((rule) => rule.check(file, [file]));
}

// Run the Python rules on some code
const py = (code: string, path = "app.py"): ReadonlyArray<Finding> => runAll(pythonRules, code, path, "web-python");
// Run the Rust rules on some code
const rs = (code: string, path = "src/main.rs"): ReadonlyArray<Finding> => runAll(rustRules, code, path, "web-rust");
// Run the package-list rules on a file
const deps = (content: string, path: string): ReadonlyArray<Finding> => runAll(dependencyRules, content, path, "web-manifest");

// The rule ids (without the file/position part) of a list of findings
function ruleIds(findings: ReadonlyArray<Finding>): ReadonlyArray<string> {
  // Every known rule id
  const known = [...pythonRules, ...rustRules, ...dependencyRules].map((rule) => rule.id);
  // For each finding, the longest known id it starts with
  return findings.map((f) => known.filter((id) => f.id.startsWith(`${id}-`)).sort((a, b) => b.length - a.length)[0] ?? f.id);
}

// True when the findings include the given rule
const has = (findings: ReadonlyArray<Finding>, id: string): boolean => ruleIds(findings).includes(id);

// ─── Shape ────────────────────────────────────────────────────

describe("rule set shape", () => {
  it("has 13 Python, 8 Rust and 2 package rules, all webapp, with unique ids", () => {
    // Counts per group
    expect(pythonRules).toHaveLength(13);
    expect(rustRules).toHaveLength(8);
    expect(dependencyRules).toHaveLength(2);
    // Everything together
    const all = [...pythonRules, ...rustRules, ...dependencyRules];
    // Every rule counts toward the Web App score
    expect(all.every((rule) => rule.category === "webapp" && rule.id.startsWith("webapp-"))).toBe(true);
    // No two rules share an id
    expect(new Set(all.map((rule) => rule.id)).size).toBe(all.length);
  });

  it("ignores files of the wrong type", () => {
    // Python code inside a JS file type
    expect(runAll(pythonRules, "eval(request.args['x'])", "a.js", "web-code")).toHaveLength(0);
    // Rust code inside a Python file type
    expect(runAll(rustRules, "unsafe { *p }", "a.py", "web-python")).toHaveLength(0);
    // A Cargo.toml given as code is not a package list
    expect(runAll(dependencyRules, "x = { git = \"https://g/x\" }", "Cargo.toml", "web-code")).toHaveLength(0);
  });
});

// ─── Masking ──────────────────────────────────────────────────

describe("masking", () => {
  it("hides Python comments and docstrings but keeps code strings and line count", () => {
    // Code with a comment, a docstring and a real string with a # inside
    const code = "x = 1  # eval(bad)\n\"\"\"\neval(doc)\n\"\"\"\nurl = \"http://a#b\"\n";
    // Mask it
    const masked = maskPython(code);
    // Same length, so positions don't move
    expect(masked).toHaveLength(code.length);
    // Comment and docstring are gone
    expect(masked).not.toContain("eval");
    // The real string (with its #) is kept
    expect(masked).toContain("\"http://a#b\"");
  });

  it("hides Rust comments (nested too) and #[cfg(test)] modules", () => {
    // Code with a nested block comment, a line comment and a test module
    const code = "/* a /* b */ unsafe { } */\nlet s = \"// not a comment\";\n// unsafe { }\n#[cfg(test)]\nmod tests { fn t() { x.parse::<u8>().unwrap(); } }\nfn main() {}\n";
    // Mask it
    const masked = maskRust(code);
    // Same length
    expect(masked).toHaveLength(code.length);
    // No unsafe or unwrap left
    expect(masked).not.toMatch(/unsafe|unwrap/);
    // The string with // inside is kept
    expect(masked).toContain("\"// not a comment\"");
    // Code after the test module is kept
    expect(masked).toContain("fn main() {}");
  });

  it("keeps Rust raw strings and char literals from confusing the masker", () => {
    // A raw string holding quotes and a char literal holding a quote
    const code = "let a = r#\"he said \"hi\" // x\"#; let q = '\"'; unsafe { std::ptr::read(p) };\n";
    // The unsafe block after them is still seen
    expect(has(rs(code), "webapp-rs-unsafe")).toBe(true);
  });
});

// ─── Python: red team (must catch) ────────────────────────────

describe("Python red team: real attacks are caught", () => {
  // Each case: a name, the code and the rule that must fire
  const cases: ReadonlyArray<readonly [string, string, string]> = [
    ["eval on request data", "x = eval(request.args['q'])", "webapp-py-code-exec"],
    ["exec on a variable", "exec(code_from_db)", "webapp-py-code-exec"],
    ["pickle.loads on request body", "import pickle\nobj = pickle.loads(request.data)", "webapp-py-unsafe-deserialize"],
    ["torch.load without weights_only", "import torch\nm = torch.load(path)", "webapp-py-unsafe-deserialize"],
    ["numpy allow_pickle", "import numpy as np\nnp.load(f, allow_pickle=True)", "webapp-py-unsafe-deserialize"],
    ["yaml.load without Loader", "import yaml\ncfg = yaml.load(text)", "webapp-py-yaml-load"],
    ["yaml.load with full Loader", "import yaml\nyaml.load(text, Loader=yaml.Loader)", "webapp-py-yaml-load"],
    ["yaml.unsafe_load", "import yaml\nyaml.unsafe_load(text)", "webapp-py-yaml-load"],
    ["subprocess shell=True with f-string", "import subprocess\nsubprocess.run(f\"ping {host}\", shell=True)", "webapp-py-shell-injection"],
    ["os.system with concatenation", "import os\nos.system(\"rm -rf \" + folder)", "webapp-py-shell-injection"],
    ["os.popen with format", "import os\nos.popen(\"ls {}\".format(d))", "webapp-py-shell-injection"],
    ["SQL f-string in execute", "cur.execute(f\"SELECT * FROM users WHERE id = {uid}\")", "webapp-py-sql-injection"],
    ["SQL % formatting", "cur.execute(\"DELETE FROM t WHERE name = '%s'\" % name)", "webapp-py-sql-injection"],
    ["SQL .format", "cursor.execute(\"SELECT * FROM t WHERE a = {}\".format(a))", "webapp-py-sql-injection"],
    ["requests verify=False", "requests.get(url, verify=False)", "webapp-py-tls-off"],
    ["unverified ssl context", "ctx = ssl._create_unverified_context()", "webapp-py-tls-off"],
    ["JWT signature off", "jwt.decode(t, options={\"verify_signature\": False})", "webapp-py-jwt-unverified"],
    ["JWT none algorithm", "jwt.decode(t, key, algorithms=[\"none\"])", "webapp-py-jwt-unverified"],
    ["Flask debug", "app.run(host=\"0.0.0.0\", debug=True)", "webapp-py-debug-on"],
    ["md5 for passwords", "h = hashlib.md5(password.encode()).hexdigest()", "webapp-py-weak-crypto"],
    ["random for tokens", "import random\nreset_token = ''.join(random.choices(chars, k=20))", "webapp-py-weak-crypto"],
    ["AES ECB", "c = AES.new(key, AES.MODE_ECB)", "webapp-py-weak-crypto"],
    ["open() on request path", "data = open(os.path.join(BASE, request.args['f'])).read()", "webapp-py-path-traversal"],
    ["tar extractall no filter", "import tarfile\nwith tarfile.open(p) as t:\n    t.extractall(dest)", "webapp-py-path-traversal"],
    ["SSRF via requests", "r = requests.get(request.args.get('url'))", "webapp-py-ssrf"],
    ["template from f-string", "return render_template_string(f\"<h1>{name}</h1>\")", "webapp-py-template-injection"],
    ["mark_safe on f-string", "mark_safe(f\"<b>{comment}</b>\")", "webapp-py-template-injection"],
    ["tempfile.mktemp", "import tempfile\np = tempfile.mktemp()", "webapp-py-insecure-file-handling"],
    ["XXE resolve_entities", "parser = etree.XMLParser(resolve_entities=True)", "webapp-py-insecure-file-handling"],
  ];
  // Run each case
  for (const [name, code, rule] of cases) {
    it(`catches ${name}`, () => {
      // The rule must be in the findings
      expect(ruleIds(py(code))).toContain(rule);
    });
  }

  it("rates request-driven eval and pickle as critical", () => {
    // eval on request data
    expect(py("eval(request.form['x'])")[0].severity).toBe("critical");
    // pickle on request data
    expect(py("import pickle\npickle.loads(request.get_data())").find((f) => f.id.startsWith("webapp-py-unsafe-deserialize"))?.severity).toBe("critical");
  });

  it("reports the right line number", () => {
    // The bad call is on line 3
    const findings = py("import os\n\nos.system(cmd)\n");
    // Line 3
    expect(findings[0].line).toBe(3);
  });
});

// ─── Python: blue team (must NOT flag) ────────────────────────

describe("Python blue team: safe code is left alone", () => {
  // Each case: a name and safe code
  const cases: ReadonlyArray<readonly [string, string]> = [
    ["ast.literal_eval", "import ast\nv = ast.literal_eval(text)"],
    ["model.eval() in PyTorch", "model.eval()\nwith torch.no_grad(): pass"],
    ["eval on a fixed string", "x = eval(\"1 + 2\")"],
    ["pickle.dumps (saving, not loading)", "import pickle\nb = pickle.dumps(obj)"],
    ["torch.load weights_only", "import torch\ntorch.load(p, weights_only=True)"],
    ["numpy.load without pickle", "import numpy as np\nnp.load(f)"],
    ["yaml.safe_load", "import yaml\nyaml.safe_load(text)"],
    ["yaml.load SafeLoader", "import yaml\nyaml.load(text, Loader=yaml.SafeLoader)"],
    ["yaml.load CSafeLoader", "import yaml\nyaml.load(text, Loader=yaml.CSafeLoader)"],
    ["subprocess list, no shell", "import subprocess\nsubprocess.run([\"ping\", \"-c\", \"1\", host])"],
    ["os.system fixed command", "import os\nos.system(\"clear\")"],
    ["parameterized SQL with %s", "cur.execute(\"SELECT * FROM users WHERE id = %s\", (uid,))"],
    ["parameterized SQL with ?", "cur.execute(\"SELECT * FROM users WHERE id = ?\", [uid])"],
    ["f-string that isn't SQL", "cur.execute(stmt, params)\nlog(f\"done {n}\")"],
    ["requests default verify", "requests.get(url, timeout=5)"],
    ["md5 for a file checksum", "digest = hashlib.md5(file_bytes).hexdigest()"],
    ["random for a game", "import random\nroll = random.randint(1, 6)"],
    ["secrets module", "import secrets\ntoken = secrets.token_urlsafe(32)"],
    ["send_from_directory", "return send_from_directory('uploads', request.args['f'])"],
    ["open fixed file", "with open('config.json') as f: pass"],
    ["tar extractall with filter", "import tarfile\nt.extractall(dest, filter=\"data\")"],
    ["requests to fixed host", "requests.get(\"https://api.example.com/v1\", timeout=5)"],
    ["render_template_string fixed", "render_template_string(\"Hello {{ name }}\", name=name)"],
    ["jwt.decode verified", "jwt.decode(t, KEY, algorithms=[\"HS256\"])"],
    ["comment mentioning eval", "# never call eval(request.args['x']) here\nx = 1"],
    ["docstring with bad example", "def f():\n    \"\"\"\n    Example: os.system(user_cmd)\n    \"\"\"\n    return 1"],
    ["app.run without debug", "app.run(host=\"127.0.0.1\", port=5000)"],
  ];
  // Run each case
  for (const [name, code] of cases) {
    it(`does not flag ${name}`, () => {
      // No findings at all
      expect(py(code).map((f) => f.title)).toEqual([]);
    });
  }
});

// ─── Python: purple team (trickier evasions) ──────────────────

describe("Python purple team: evasions are still caught", () => {
  // Each case: a name, the code and the rule that must fire
  const cases: ReadonlyArray<readonly [string, string, string]> = [
    ["pickle imported under an alias", "import pickle as pk\nobj = pk.loads(blob)", "webapp-py-unsafe-deserialize"],
    ["bare loads from pickle", "from pickle import loads\nobj = loads(blob)", "webapp-py-unsafe-deserialize"],
    ["bare loads renamed", "from pickle import loads as decode_it\nobj = decode_it(blob)", "webapp-py-unsafe-deserialize"],
    ["pandas read_pickle via pd", "import pandas as pd\ndf = pd.read_pickle(path)", "webapp-py-unsafe-deserialize"],
    ["yaml imported as y", "import yaml as y\ny.load(stream)", "webapp-py-yaml-load"],
    ["bare yaml load import", "from yaml import load, Loader\nload(stream, Loader=Loader)", "webapp-py-yaml-load"],
    ["shell hidden in **kwargs", "import subprocess\nsubprocess.Popen(cmd, **{\"shell\": True})", "webapp-py-shell-injection"],
    ["shell via list with -c", "import subprocess\nsubprocess.run([\"bash\", \"-c\", f\"tar xf {name}\"])", "webapp-py-shell-injection"],
    ["os via __import__", "__import__(\"os\").system(user_cmd)", "webapp-py-shell-injection"],
    ["bare system import", "from os import system\nsystem(cmd)", "webapp-py-shell-injection"],
    ["subprocess alias with spaces", "import subprocess as sp\nsp . run(cmd, shell = True)", "webapp-py-shell-injection"],
    ["eval through builtins", "import builtins\nbuiltins.eval(expr)", "webapp-py-code-exec"],
    ["eval through getattr", "getattr(__builtins__, \"eval\")(expr)", "webapp-py-code-exec"],
    ["SQL built earlier then executed", "q = f\"SELECT * FROM orders WHERE user = '{user}'\"\ncur.execute(q)", "webapp-py-sql-injection"],
    ["SQL built with += then executed", "q = \"SELECT * FROM t WHERE 1=1\"\nq += \" AND name = '\" + name + \"'\"\ncur.execute(q)", "webapp-py-sql-injection"],
    ["SQLAlchemy text with f-string", "from sqlalchemy import text\nconn.execute(text(f\"SELECT * FROM t WHERE id = {i}\"))", "webapp-py-sql-injection"],
    ["SQL in a multi-line f-string", "cur.execute(f\"\"\"\n  SELECT *\n  FROM users WHERE name = '{n}'\n\"\"\")", "webapp-py-sql-injection"],
    ["eval split over lines", "result = eval(\n    request.args[\"expr\"]\n)", "webapp-py-code-exec"],
    ["CERT_NONE", "ctx.verify_mode = ssl.CERT_NONE", "webapp-py-tls-off"],
    ["hashlib.new md5 for password", "hashlib.new('md5', password.encode())", "webapp-py-weak-crypto"],
  ];
  // Run each case
  for (const [name, code, rule] of cases) {
    it(`catches ${name}`, () => {
      // The rule must be in the findings
      expect(ruleIds(py(code))).toContain(rule);
    });
  }

  it("doesn't let an other object's .loads() count as pickle", () => {
    // json.loads is safe, even when pickle is imported too
    expect(py("import pickle, json\ndata = json.loads(body)")).toHaveLength(0);
  });
});

// ─── Rust: red team ───────────────────────────────────────────

describe("Rust red team: real attacks are caught", () => {
  // Each case: a name, the code and the rule that must fire
  const cases: ReadonlyArray<readonly [string, string, string]> = [
    ["unsafe raw pointer read", "fn f(p: *const u8) -> u8 { unsafe { *p.add(10) } }", "webapp-rs-unsafe"],
    ["unsafe transmute", "let x: u64 = unsafe { std::mem::transmute(bytes) };", "webapp-rs-unsafe"],
    ["unsafe get_unchecked", "let v = unsafe { data.get_unchecked(i) };", "webapp-rs-unsafe"],
    ["unwrap on parse", "let port: u16 = input.trim().parse().unwrap();", "webapp-rs-unwrap-untrusted"],
    ["expect on serde_json", "let cfg: Config = serde_json::from_str(&body).expect(\"bad json\");", "webapp-rs-unwrap-untrusted"],
    ["unwrap on env var", "let key = std::env::var(\"API_KEY\").unwrap();", "webapp-rs-unwrap-untrusted"],
    ["sh -c with format!", "Command::new(\"sh\").arg(\"-c\").arg(format!(\"convert {} out.png\", name)).output()?;", "webapp-rs-command-injection"],
    ["cmd /C with user arg", "Command::new(\"cmd\").args([\"/C\", &user_cmd]).spawn()?;", "webapp-rs-command-injection"],
    ["powershell -Command", "Command::new(\"powershell\").arg(\"-Command\").arg(script).status()?;", "webapp-rs-command-injection"],
    ["sqlx query with format!", "sqlx::query(&format!(\"SELECT * FROM users WHERE name = '{}'\", name)).fetch_all(&pool).await?;", "webapp-rs-sql-injection"],
    ["rusqlite execute with format!", "conn.execute(&format!(\"DELETE FROM t WHERE id = {}\", id), [])?;", "webapp-rs-sql-injection"],
    ["reqwest invalid certs", "let c = reqwest::Client::builder().danger_accept_invalid_certs(true).build()?;", "webapp-rs-tls-off"],
    ["openssl verify none", "builder.set_verify(SslVerifyMode::NONE);", "webapp-rs-tls-off"],
    ["md5 for password", "let h = md5::compute(password.as_bytes());", "webapp-rs-weak-crypto"],
    ["seeded rng for token", "let token: u64 = StdRng::seed_from_u64(now).gen(); // session token", "webapp-rs-weak-crypto"],
    ["static mut", "static mut COUNTER: u32 = 0;", "webapp-rs-static-mut"],
    ["file path from query", "let bytes = fs::read(format!(\"uploads/{}\", query.name))?;", "webapp-rs-path-traversal"],
  ];
  // Run each case
  for (const [name, code, rule] of cases) {
    it(`catches ${name}`, () => {
      // The rule must be in the findings
      expect(ruleIds(rs(code))).toContain(rule);
    });
  }

  it("rates raw-memory unsafe higher than a plain unsafe block", () => {
    // unsafe with a raw pointer read
    expect(rs("unsafe { *ptr.add(1) }")[0].severity).toBe("high");
    // unsafe that only calls an FFI function
    expect(rs("unsafe { libc_call() }")[0].severity).toBe("medium");
  });
});

// ─── Rust: blue team ──────────────────────────────────────────

describe("Rust blue team: safe code is left alone", () => {
  // Each case: a name and safe code
  const cases: ReadonlyArray<readonly [string, string]> = [
    ["#![forbid(unsafe_code)]", "#![forbid(unsafe_code)]\nfn main() {}"],
    ["unwrap on a fixed literal", "let n: u32 = \"42\".to_string().len() as u32; let v = vec![1].first().copied().unwrap();"],
    ["parse handled with ?", "let port: u16 = input.parse()?;"],
    ["parse with unwrap_or", "let port: u16 = input.parse().unwrap_or(8080);"],
    ["Command without a shell", "Command::new(\"git\").arg(\"status\").arg(&path).output()?;"],
    ["sh -c with only fixed text", "Command::new(\"sh\").arg(\"-c\").arg(\"ls -la\").status()?;"],
    ["sqlx bind", "sqlx::query(\"SELECT * FROM users WHERE name = $1\").bind(name).fetch_all(&pool).await?;"],
    ["sqlx query! macro", "sqlx::query!(\"SELECT * FROM users WHERE id = $1\", id).fetch_one(&pool).await?;"],
    ["format! that isn't SQL", "let msg = format!(\"hello {}\", name); conn.execute(\"UPDATE t SET a = ?1\", params![msg])?;"],
    ["reqwest default", "let c = reqwest::Client::builder().timeout(d).build()?;"],
    ["md5 for a file checksum", "let digest = md5::compute(&file_bytes);"],
    ["seeded rng in a game", "let mut rng = StdRng::seed_from_u64(42); let roll = rng.gen_range(1..7);"],
    ["atomic static", "static COUNTER: AtomicU32 = AtomicU32::new(0);"],
    ["fixed file path", "let cfg = fs::read_to_string(\"config.toml\")?;"],
    ["unsafe in a comment", "// unsafe { *p } was removed\n/* static mut X: u8 = 0; */\nfn f() {}"],
    ["unwrap inside cfg(test)", "#[cfg(test)]\nmod tests {\n    #[test]\n    fn t() { let n: u8 = \"7\".parse().unwrap(); unsafe { std::ptr::read(p) }; }\n}"],
  ];
  // Run each case
  for (const [name, code] of cases) {
    it(`does not flag ${name}`, () => {
      // No findings at all
      expect(rs(code).map((f) => f.title)).toEqual([]);
    });
  }
});

// ─── Rust: purple team ────────────────────────────────────────

describe("Rust purple team: evasions are still caught", () => {
  // Each case: a name, the code and the rule that must fire
  const cases: ReadonlyArray<readonly [string, string, string]> = [
    ["unsafe with no space", "let x = unsafe{*p};", "webapp-rs-unsafe"],
    ["unsafe with a comment before the brace", "let x = unsafe /* trust me */ { *p };", "webapp-rs-unsafe"],
    ["unwrap after a multi-line chain", "let cfg: Cfg = serde_json::from_slice(\n    &bytes,\n)\n.unwrap();", "webapp-rs-unwrap-untrusted"],
    ["shell command built on a variable", "let mut c = Command::new(\"bash\");\nc.arg(\"-c\");\nc.arg(user_input);\nc.spawn()?;", "webapp-rs-command-injection"],
    ["shell with full std path", "std::process::Command::new(\"sh\").args(&[\"-c\", cmd.as_str()]).output()?;", "webapp-rs-command-injection"],
    ["SQL built earlier with format!", "let q = format!(\"SELECT * FROM t WHERE name = '{}'\", name);\nclient.query(&q, &[]).await?;", "webapp-rs-sql-injection"],
    ["SQL with as_str()", "let sql = format!(\"DELETE FROM t WHERE id = {}\", id);\nconn.execute(sql.as_str(), [])?;", "webapp-rs-sql-injection"],
    ["query_as with turbofish", "sqlx::query_as::<_, User>(&format!(\"SELECT * FROM users WHERE n = '{}'\", n)).fetch_one(&p).await?;", "webapp-rs-sql-injection"],
    ["rustls accept-any verifier", "config.dangerous().set_certificate_verifier(Arc::new(NoVerifier));", "webapp-rs-tls-off"],
    ["invalid hostnames", "native_tls::TlsConnector::builder().danger_accept_invalid_hostnames(true);", "webapp-rs-tls-off"],
    ["Command::new(format!)", "Command::new(format!(\"/usr/bin/{}\", tool)).status()?;", "webapp-rs-command-injection"],
  ];
  // Run each case
  for (const [name, code, rule] of cases) {
    it(`catches ${name}`, () => {
      // The rule must be in the findings
      expect(ruleIds(rs(code))).toContain(rule);
    });
  }

  it("lowers a commented // SAFETY: block", () => {
    // A plain unsafe block with a SAFETY note above it
    const findings = rs("// SAFETY: the FFI call has no preconditions\nunsafe { libc_call() }");
    // Low instead of medium
    expect(findings[0].severity).toBe("low");
  });
});

// ─── Review fixes (second-reviewer findings, Dec 29) ─────────

describe("review fixes: evasions and slow files found by the second review", () => {
  it("a test module holding \"{\" or '{' can't hide real unsafe code after it", () => {
    // Test modules with unbalanced braces inside strings and char literals
    for (const trick of ["const OPEN: &str = \"{\";", "const C: char = '{';", "let s = format!(\"{{\");", "let r = r#\"{\"#;"]) {
      // Production unsafe code after the test module
      const code = `#[cfg(test)]\nmod tests { ${trick} }\nfn prod() { unsafe { std::ptr::null::<u8>().read(); } }\n`;
      // Still caught
      expect(has(rs(code), "webapp-rs-unsafe")).toBe(true);
    }
  });

  it("a never-closed test module hides nothing", () => {
    // Broken test module, then real code
    expect(has(rs("#[cfg(test)]\nmod tests {\nfn prod() { unsafe { *p } "), "webapp-rs-unsafe")).toBe(true);
  });

  it("test modules with extra attributes are still ignored", () => {
    // #[allow(unused)] between cfg(test) and mod
    expect(rs("#[cfg(test)]\n#[allow(unused)]\nmod tests { fn t() { let n: u8 = \"7\".parse().unwrap(); } }\n")).toHaveLength(0);
  });

  it("multi-line SQL in a triple-quoted f-string inside a call is caught", () => {
    // The string starts its own line but is an argument, not a docstring
    expect(has(py("cursor.execute(\n    f\"\"\"SELECT * FROM t WHERE id = {uid}\"\"\"\n)"), "webapp-py-sql-injection")).toBe(true);
    // "..." % value on its own line inside the call
    expect(has(py("cursor.execute(\n    \"\"\"\n    SELECT * FROM t WHERE id = %s\n    \"\"\" % uid\n)"), "webapp-py-sql-injection")).toBe(true);
  });

  it("SQL built by implicit string joining in brackets is caught", () => {
    // ("SELECT ... " f"... {name}") then execute(q)
    expect(has(py("q = (\n    \"SELECT * FROM users \"\n    f\"WHERE n = '{name}'\"\n)\ncur.execute(q)"), "webapp-py-sql-injection")).toBe(true);
  });

  it("Rust: /bin/sh is a shell, and the next command's arguments aren't mixed in", () => {
    // Full shell path with format!
    expect(has(rs("Command::new(\"/bin/sh\").arg(\"-c\").arg(format!(\"ls {}\", u)).status()?;"), "webapp-rs-command-injection")).toBe(true);
    // A fixed sh -c, then a separate safe command with a variable argument
    expect(rs("Command::new(\"sh\").arg(\"-c\").arg(\"echo hi\").status()?;\nCommand::new(\"ls\").arg(&p).status()?;")).toHaveLength(0);
  });

  it("Rust: a shell command made with format! earlier is critical", () => {
    // let cmd = format!(...); then .arg(&cmd)
    const findings = rs("let cmd = format!(\"ls {}\", u);\nCommand::new(\"sh\").arg(\"-c\").arg(&cmd).status()?;");
    // Critical, not high
    expect(findings.find((f) => f.id.startsWith("webapp-rs-command-injection"))?.severity).toBe("critical");
  });

  it("Rust: SQL joined with .to_string() + is caught", () => {
    // String joining into a variable, then the query
    expect(has(rs("let q = \"SELECT * FROM t WHERE n = '\".to_string() + name;\nsqlx::query(&q).fetch_all(&pool).await?;"), "webapp-rs-sql-injection")).toBe(true);
  });

  it("stays fast on big files (400 KB one-line Python list, many findings)", () => {
    // A 400 KB data file on one line
    const longLine = `x = [${"'a',".repeat(100000)}]\n`;
    // Time it
    const start = Date.now();
    // Run every Python rule
    py(longLine);
    // 8000 SQL calls in one file
    py("cur.execute(f\"SELECT {a}\")\n".repeat(8000));
    // 10000 unwraps in one Rust file
    rs("let n: u8 = s.parse().unwrap();\n".repeat(10000));
    // All three well under a few seconds (they took 7 s, 2.8 s and 1.7 s before the fix)
    expect(Date.now() - start).toBeLessThan(4000);
  });
});

// ─── Package lists ────────────────────────────────────────────

describe("package-list rules", () => {
  it("red: catches --extra-index-url, http indexes and --trusted-host", () => {
    // A risky requirements file
    const findings = deps("--extra-index-url https://pypi.corp/simple\n--index-url http://mirror/simple\n--trusted-host mirror\nflask==3.0.0\n", "requirements.txt");
    // Three source problems
    expect(findings.filter((f) => f.id.startsWith("webapp-deps-package-source"))).toHaveLength(3);
  });

  it("red: catches unpinned git crates and wildcard versions", () => {
    // A risky Cargo.toml
    const findings = deps("[dependencies]\nfoo = { git = \"https://github.com/x/foo\", branch = \"main\" }\nserde = \"*\"\n", "Cargo.toml");
    // Two unpinned problems
    expect(findings.filter((f) => f.id.startsWith("webapp-deps-unpinned"))).toHaveLength(2);
  });

  it("red: catches unpinned git requirements and files in a requirements/ folder", () => {
    // git+ without a full commit hash, in requirements/prod.txt
    expect(deps("git+https://github.com/x/lib.git@main#egg=lib\n", "requirements/prod.txt")).toHaveLength(1);
  });

  it("blue: leaves clean files alone", () => {
    // Pinned requirements on one https index
    expect(deps("--index-url https://pypi.org/simple\nflask==3.0.0\nrequests>=2.31\n", "requirements.txt")).toHaveLength(0);
    // Cargo.toml with normal versions and a git crate pinned to a commit
    expect(deps("[dependencies]\nserde = \"1.0\"\nfoo = { git = \"https://github.com/x/foo\", rev = \"3f2a9c1\" }\n", "Cargo.toml")).toHaveLength(0);
    // git+ pinned to a full commit hash
    expect(deps(`git+https://github.com/x/lib.git@${"a".repeat(40)}\n`, "requirements.txt")).toHaveLength(0);
  });
});
