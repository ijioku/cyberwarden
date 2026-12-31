// Copyright 2026 Amarachukwu Chikwekwem, All Rights Reserved
//
// CyberWarden: Python code rules for the --web scan.
// They read .py files and look for well-known dangerous patterns: running
// text as code, unsafe loading of saved data, shell commands built from user
// input, SQL glued together from strings, switched-off certificate checks and
// more. They are pattern checks: they catch clear mistakes, they can't prove
// code is safe.

// Shared types for files, findings and rules
import type { ConfigFile, Finding, Rule, Severity } from "../types.js";
// Shared helpers: comment masking, call reading and finding building
import { findAll, lineTextAt, makeLangFinding, maskPython, onePerLine, readCallArgs } from "./lang-source.js";

// ─── Helpers ────────────────────────────────────────────────

// Signs that a value comes from the outside world (a web request, the keyboard, the command line)
const UNTRUSTED = /\b(?:request|req|self\.request|flask\.request)\s*\.|\binput\s*\(|\bsys\.argv\b|\bargv\b|\.(?:args|form|values|files|json|get_json|data|GET|POST|query_params|path_params|cookies|headers)\b|\buser_input\b|\bpayload\b|\bbody\b/;

// SQL words, used to tell an SQL string apart from any other text
const SQL_WORDS = /\b(?:select|insert|update|delete|drop|create|alter|where|from|into|values|union|order\s+by|group\s+by)\b/i;

// True for files this module checks
function isPython(file: ConfigFile): boolean {
  // Only .py files found by the --web scan
  return file.type === "web-python";
}

// Escape text so it can sit inside a regular expression
function escapeRegex(text: string): string {
  // Put a backslash before every special character
  return text.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

/**
 * Every name the file uses for a module: the module itself, plus aliases
 * from "import pickle as pk". So "pk.loads(x)" is still caught.
 */
function moduleNames(code: string, module: string): ReadonlyArray<string> {
  // Always include the real module name
  const names = new Set<string>([module]);
  // "import module as alias" (also inside "import a, module as alias")
  const aliasPattern = new RegExp(`\\bimport\\s+(?:[\\w.]+\\s*(?:as\\s+\\w+)?\\s*,\\s*)*${escapeRegex(module)}\\s+as\\s+(\\w+)`, "g");
  // Add each alias found
  for (const match of findAll(code, aliasPattern)) names.add(match[1]);
  // Hand back the list
  return [...names];
}

/**
 * Bare names the file imported straight from a module, like "loads" in
 * "from pickle import loads" or "l" in "from pickle import loads as l".
 */
function importedNames(code: string, module: string, wanted: ReadonlyArray<string>): ReadonlyArray<string> {
  // The names we find
  const names = new Set<string>();
  // "from module import a, b as c" (with or without brackets)
  const fromPattern = new RegExp(`\\bfrom\\s+${escapeRegex(module)}\\s+import\\s+\\(?([\\w\\s,]+)\\)?`, "g");
  // Look at each such import line
  for (const match of findAll(code, fromPattern)) {
    // Split "a, b as c" into its parts
    for (const part of match[1].split(",")) {
      // "loads as l" becomes ["loads", "as", "l"]
      const words = part.trim().split(/\s+/);
      // Skip anything we don't care about
      if (!wanted.includes(words[0])) continue;
      // Use the alias when there is one, otherwise the real name
      names.add(words[1] === "as" && words[2] ? words[2] : words[0]);
    }
  }
  // Hand back the list
  return [...names];
}

/**
 * A pattern that finds calls to `funcs` on any of the module's names
 * (pickle.loads, pk.loads) and to bare imported names (loads).
 * Group 1 of each match is the opening bracket position marker.
 */
function callPattern(code: string, module: string, funcs: ReadonlyArray<string>): RegExp {
  // The module's names, escaped for the pattern
  const mods = moduleNames(code, module).map(escapeRegex);
  // Bare names imported from the module
  const bare = importedNames(code, module, funcs).map(escapeRegex);
  // "pickle.loads(" style calls, allowing spaces around the dot
  const dotted = `(?<![\\w.])(?:${mods.join("|")})\\s*\\.\\s*(?:${funcs.map(escapeRegex).join("|")})\\s*\\(`;
  // "loads(" style calls, but not "x.loads(" (some other object's method)
  const plain = bare.length > 0 ? `|(?<![\\w.])(?:${bare.join("|")})\\s*\\(` : "";
  // One pattern for both
  return new RegExp(`${dotted}${plain}`, "g");
}

// Split call arguments at top-level commas: "a, f(b, c), d" -> ["a", "f(b, c)", "d"]
function splitArgs(args: string): ReadonlyArray<string> {
  // The pieces we collect
  const parts: string[] = [];
  // How deep inside brackets we are
  let depth = 0;
  // The quote we're inside, if any
  let quote = "";
  // Start of the current piece
  let start = 0;
  // Walk through the arguments
  for (let i = 0; i < args.length; i++) {
    // The current character
    const ch = args[i];
    // Inside a string: only watch for its end
    if (quote) {
      // Skip escaped characters
      if (ch === "\\") { i++; continue; }
      // The string ends
      if (ch === quote) quote = "";
      continue;
    }
    // A string starts
    if (ch === '"' || ch === "'") { quote = ch; continue; }
    // Opening bracket
    if ("([{".includes(ch)) depth++;
    // Closing bracket
    if (")]}".includes(ch)) depth--;
    // A comma at the top level ends a piece
    if (ch === "," && depth === 0) { parts.push(args.substring(start, i).trim()); start = i + 1; }
  }
  // Add the last piece
  parts.push(args.substring(start).trim());
  // Drop empty pieces
  return parts.filter((part) => part !== "");
}

// True when an argument is a fixed string with no f-string, formatting or joining
function isPlainLiteral(arg: string): boolean {
  // A quoted string with an optional r/b/u prefix (but no f), and nothing else
  return /^[rRbBuU]{0,2}(?:"(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*')$/s.test(arg.trim());
}

// True when an argument builds text from pieces: f-strings, % formatting, .format() or +
function isBuiltString(arg: string): boolean {
  // f"...{x}..." (any prefix order like rf, fr), also when it isn't the first piece: "SELECT " f"{x}"
  // (triple-quoted f-strings may span lines; one-line ones stop at their own closing quote)
  if (/(?:^|[\s(+,])[rRbB]?[fF][rRbB]?(?:"""(?:(?!""")[\s\S])*\{|'''(?:(?!''')[\s\S])*\{|"[^"\n]*\{|'[^'\n]*\{)/.test(arg.trim())) return true;
  // "..." % value
  if (/["']\s*%\s*[\w([{]/.test(arg)) return true;
  // "...".format(...)
  if (/["']\s*\.\s*format\s*\(/.test(arg)) return true;
  // "..." + value  or  value + "..."
  return /["']\s*\+|\+\s*[rRbBuU]{0,2}["']/.test(arg);
}

// The first argument of the call whose "(" ends the match
function firstArgAt(code: string, match: RegExpMatchArray): { readonly args: string; readonly first: string } {
  // Position of the "(" (the last character of the match)
  const open = (match.index ?? 0) + match[0].length - 1;
  // Everything between the brackets
  const args = readCallArgs(code, open);
  // The first top-level argument
  return { args, first: splitArgs(args)[0] ?? "" };
}

// Common shape for every rule's check function: masked code plus a list to add to
type Checker = (file: ConfigFile, code: string, out: Finding[]) => void;

// Wrap a checker so it only runs on Python files, sees masked code, and reports once per line
function pythonRule(meta: Omit<Rule, "check" | "category">, checker: Checker): Rule {
  // Build the rule object
  return {
    ...meta,
    // Every rule here counts toward the Web App score
    category: "webapp",
    check(file: ConfigFile): ReadonlyArray<Finding> {
      // Skip anything that isn't Python
      if (!isPython(file)) return [];
      // Hide comments and docstrings first
      const code = maskPython(file.content);
      // Collect findings
      const out: Finding[] = [];
      // Run the rule's own logic
      checker(file, code, out);
      // One finding per line is enough
      return onePerLine(out, meta.id);
    },
  };
}

// ─── Rules ──────────────────────────────────────────────────

// eval() / exec() on text that isn't fixed: lets an attacker run any Python code
const codeExecRule = pythonRule(
  {
    id: "webapp-py-code-exec",
    name: "Python: eval/exec on changing text",
    description: "Finds eval() and exec() run on text that isn't fixed in the code.",
    severity: "critical",
  },
  (file, code, out) => {
    // Plain eval( / exec( (not obj.eval(), which is often something else, like a PyTorch model)
    const direct = /(?<![\w.])(?:eval|exec)\s*\(/g;
    // builtins.eval( / __builtins__.exec(
    const viaBuiltins = /(?<![\w.])(?:builtins|__builtins__)\s*\.\s*(?:eval|exec)\s*\(/g;
    // Check both kinds of call
    for (const match of [...findAll(code, direct), ...findAll(code, viaBuiltins)]) {
      // Read the call's arguments
      const { args, first } = firstArgAt(code, match);
      // eval("1 + 1") with fixed text is harmless enough, so skip it
      if (first === "" || isPlainLiteral(first)) continue;
      // Worse when the text clearly comes from outside
      const severity: Severity = UNTRUSTED.test(args) ? "critical" : "high";
      // Report it
      out.push(makeLangFinding({
        ruleId: "webapp-py-code-exec", severity, file, index: match.index ?? 0,
        title: "eval()/exec() runs text as Python code",
        description: "eval() and exec() run whatever text they are given as real Python code. If any part of that text comes from a user, a file or the network, an attacker can run their own commands on your server, read every file and steal your keys.",
        fixDescription: "Use ast.literal_eval() for simple values, json.loads() for data, or a fixed lookup table instead of running text",
        before: "value = eval(request.args['n'])",
        after: "value = ast.literal_eval(request.args['n'])  # only numbers, strings, lists and dicts",
      }));
    }
    // getattr(__builtins__, "eval") is the same thing, hidden
    for (const match of findAll(code, /getattr\s*\(\s*(?:__builtins__|builtins)\s*,\s*["'](?:eval|exec)["']/g)) {
      // Report it as critical: hiding eval is a strong warning sign
      out.push(makeLangFinding({
        ruleId: "webapp-py-code-exec", severity: "critical", file, index: match.index ?? 0,
        title: "eval()/exec() is called in a hidden way",
        description: "getattr(__builtins__, 'eval') reaches eval() without writing its name. This is a common way to sneak code execution past reviewers. Anything passed to it runs as real Python code.",
        fixDescription: "Remove the hidden call and use a safe parser for the data",
        before: "getattr(__builtins__, 'eval')(text)",
        after: "json.loads(text)",
      }));
    }
  }
);

// pickle and friends: loading saved data with them can run code hidden inside it
const deserializeRule = pythonRule(
  {
    id: "webapp-py-unsafe-deserialize",
    name: "Python: unsafe loading of saved data (pickle and friends)",
    description: "Finds pickle, dill, marshal, shelve, joblib, jsonpickle, pandas.read_pickle, torch.load and numpy.load(allow_pickle=True).",
    severity: "high",
  },
  (file, code, out) => {
    // Every module/function pair that can run code while loading data
    const sinks: ReadonlyArray<readonly [string, ReadonlyArray<string>]> = [
      ["pickle", ["load", "loads", "Unpickler"]],
      ["cPickle", ["load", "loads", "Unpickler"]],
      ["_pickle", ["load", "loads", "Unpickler"]],
      ["dill", ["load", "loads"]],
      ["cloudpickle", ["load", "loads"]],
      ["marshal", ["load", "loads"]],
      ["shelve", ["open"]],
      ["joblib", ["load"]],
      ["jsonpickle", ["decode"]],
      ["pandas", ["read_pickle"]],
    ];
    // Look for calls to each one
    for (const [module, funcs] of sinks) {
      // Find the calls, including aliases and bare imports
      for (const match of findAll(code, callPattern(code, module, funcs))) {
        // Read the call's arguments
        const { args } = firstArgAt(code, match);
        // Critical when the data clearly comes from a request or user
        const severity: Severity = UNTRUSTED.test(args) ? "critical" : "high";
        // Report it
        out.push(deserializeFinding(file, match.index ?? 0, severity, module));
      }
    }
    // torch.load is pickle underneath unless weights_only=True
    for (const match of findAll(code, callPattern(code, "torch", ["load"]))) {
      // Read the arguments
      const { args } = firstArgAt(code, match);
      // weights_only=True makes it safe
      if (/weights_only\s*=\s*True/.test(args)) continue;
      // Report it
      out.push(deserializeFinding(file, match.index ?? 0, UNTRUSTED.test(args) ? "critical" : "high", "torch"));
    }
    // numpy.load is only dangerous with allow_pickle=True
    for (const match of findAll(code, callPattern(code, "numpy", ["load"]))) {
      // Read the arguments
      const { args } = firstArgAt(code, match);
      // Without allow_pickle=True it's fine
      if (!/allow_pickle\s*=\s*True/.test(args)) continue;
      // Report it
      out.push(deserializeFinding(file, match.index ?? 0, UNTRUSTED.test(args) ? "critical" : "high", "numpy"));
    }
  }
);

// The finding shared by every unsafe-loading case
function deserializeFinding(file: ConfigFile, index: number, severity: Severity, module: string): Finding {
  // Build it
  return makeLangFinding({
    ruleId: "webapp-py-unsafe-deserialize", severity, file, index,
    title: `${module} can run hidden code while loading data`,
    description: `${module} doesn't just read data: a specially made file can tell it to run any command while loading. If the data could ever come from a user, an upload, a cache or the network, an attacker can take over the machine. Only load files your own program wrote and kept somewhere nobody else can change.`,
    fixDescription: "Use JSON (or another plain data format) for anything from outside; for PyTorch pass weights_only=True",
    before: "obj = pickle.loads(request.data)",
    after: "obj = json.loads(request.data)",
  });
}

// yaml.load without a safe loader can build any Python object, which can run code
const yamlRule = pythonRule(
  {
    id: "webapp-py-yaml-load",
    name: "Python: yaml.load without a safe loader",
    description: "Finds yaml.load / load_all without SafeLoader, and yaml.unsafe_load / full_load.",
    severity: "high",
  },
  (file, code, out) => {
    // yaml.load(...) and yaml.load_all(...)
    for (const match of findAll(code, callPattern(code, "yaml", ["load", "load_all"]))) {
      // Read the arguments
      const { args } = firstArgAt(code, match);
      // SafeLoader, CSafeLoader and BaseLoader can't build Python objects, so they're fine
      if (/Loader\s*=\s*(?:[\w.]*\.)?(?:Safe|CSafe|Base)Loader\b/.test(args)) continue;
      // Report it
      out.push(yamlFinding(file, match.index ?? 0, "high"));
    }
    // yaml.unsafe_load(...) is unsafe by name
    for (const match of findAll(code, callPattern(code, "yaml", ["unsafe_load", "unsafe_load_all"]))) {
      // Report it
      out.push(yamlFinding(file, match.index ?? 0, "high"));
    }
    // yaml.full_load(...) had code-running bugs in the past and still builds many objects
    for (const match of findAll(code, callPattern(code, "yaml", ["full_load", "full_load_all"]))) {
      // Report it as medium
      out.push(yamlFinding(file, match.index ?? 0, "medium"));
    }
  }
);

// The finding shared by every yaml case
function yamlFinding(file: ConfigFile, index: number, severity: Severity): Finding {
  // Build it
  return makeLangFinding({
    ruleId: "webapp-py-yaml-load", severity, file, index,
    title: "YAML is loaded in a way that can run code",
    description: "Loading YAML without the safe loader lets the file create any Python object, and a crafted file can use that to run commands. Settings files can be changed by other people, uploads and pull requests, so always use the safe loader.",
    fixDescription: "Use yaml.safe_load(), or pass Loader=yaml.SafeLoader",
    before: "config = yaml.load(text)",
    after: "config = yaml.safe_load(text)",
  });
}

// Shell commands built from changing text: lets an attacker add their own commands
const shellRule = pythonRule(
  {
    id: "webapp-py-shell-injection",
    name: "Python: shell commands built from changing text",
    description: "Finds subprocess with shell=True, os.system, os.popen, subprocess.getoutput and shell-style lists like ['sh', '-c', f'...'].",
    severity: "critical",
  },
  (file, code, out) => {
    // subprocess calls that accept shell=True
    for (const match of findAll(code, callPattern(code, "subprocess", ["run", "call", "Popen", "check_output", "check_call"]))) {
      // Read the arguments
      const { args, first } = firstArgAt(code, match);
      // shell=True, or the same thing hidden in **{"shell": True}
      const shellOn = /\bshell\s*=\s*True\b|["']shell["']\s*:\s*True\b/.test(args);
      // A list like ["bash", "-c", f"..."] is a shell too
      const shellList = /^\[\s*["'](?:sh|bash|zsh|dash|cmd(?:\.exe)?|powershell(?:\.exe)?|pwsh)["']\s*,\s*["'](?:-c|\/c|\/C|-Command|-command)["']/.test(first);
      // Not a shell call: lists of plain arguments are the safe way
      if (!shellOn && !shellList) continue;
      // The command text for shell=True, or the rest of the list for ["sh", "-c", ...]
      const command = shellList ? first.replace(/^\[[^,]*,[^,]*,/, "") : first;
      // A fixed command with shell=True is low risk
      const fixed = shellList ? isPlainLiteral(command.replace(/\]\s*$/, "").trim()) : isPlainLiteral(command);
      // Report it: critical when the command changes, low when it's fixed text
      out.push(shellFinding(file, match.index ?? 0, fixed ? "low" : "critical"));
    }
    // os.system / os.popen always use a shell; subprocess.getoutput / getstatusoutput too
    const alwaysShell = [
      ...findAll(code, callPattern(code, "os", ["system", "popen"])),
      ...findAll(code, callPattern(code, "subprocess", ["getoutput", "getstatusoutput"])),
      ...findAll(code, callPattern(code, "commands", ["getoutput", "getstatusoutput"])),
      ...findAll(code, callPattern(code, "asyncio", ["create_subprocess_shell"])),
      // __import__("os").system(...) is a hidden way to reach os.system
      ...findAll(code, /__import__\s*\(\s*["']os["']\s*\)\s*\.\s*(?:system|popen)\s*\(/g),
    ];
    // Check each call
    for (const match of alwaysShell) {
      // Read the arguments
      const { first } = firstArgAt(code, match);
      // A fixed command can't be changed by a user
      if (isPlainLiteral(first)) continue;
      // Report it
      out.push(shellFinding(file, match.index ?? 0, "critical"));
    }
  }
);

// The finding shared by every shell case
function shellFinding(file: ConfigFile, index: number, severity: Severity): Finding {
  // Build it
  return makeLangFinding({
    ruleId: "webapp-py-shell-injection", severity, file, index,
    title: severity === "low" ? "A fixed command runs through the shell" : "A shell command is built from changing text",
    description: "When a command runs through the shell, characters like ; | & and $( ) start new commands. If any part of the command comes from a user or a file name, they can add their own command, for example deleting files or downloading malware.",
    fixDescription: "Pass a list of arguments with shell=False (the default), and never glue user text into one command string",
    before: "subprocess.run(f\"convert {name} out.png\", shell=True)",
    after: "subprocess.run([\"convert\", name, \"out.png\"])  # no shell, name can't start a new command",
  });
}

// SQL glued together from strings: the classic SQL injection
const sqlRule = pythonRule(
  {
    id: "webapp-py-sql-injection",
    name: "Python: SQL built by gluing strings",
    description: "Finds execute(), executemany(), read_sql(), raw(), extra() and SQLAlchemy text() given SQL made with f-strings, %, .format() or +.",
    severity: "critical",
  },
  (file, code, out) => {
    // Database calls that take SQL text as the first argument
    const sinks = /\.\s*(?:execute|executemany|executescript|raw|extra|read_sql|read_sql_query|exec_driver_sql)\s*\(|(?<![\w.])(?:read_sql|read_sql_query)\s*\(/g;
    // SQLAlchemy's text() counts only when the file imports it from SQLAlchemy
    const textSink = /\bfrom\s+sqlalchemy(?:\.\w+)*\s+import\b[^\n]*\btext\b/.test(code) ? /(?<![\w.])text\s*\(|\bsqlalchemy\s*\.\s*text\s*\(/g : /\bsqlalchemy\s*\.\s*text\s*\(/g;
    // Check every database call
    for (const match of [...findAll(code, sinks), ...findAll(code, textSink)]) {
      // Read the arguments
      const { first } = firstArgAt(code, match);
      // SQL built right inside the call
      const builtHere = isBuiltString(first) && SQL_WORDS.test(first);
      // SQL built earlier and passed in by name, like  q = f"SELECT ... {x}"  then  execute(q)
      const builtEarlier = /^\w+$/.test(first) && variableHoldsBuiltSql(code, first, match.index ?? 0);
      // Parameters passed separately are safe
      if (!builtHere && !builtEarlier) continue;
      // Report it
      out.push(makeLangFinding({
        ruleId: "webapp-py-sql-injection", severity: "critical", file, index: match.index ?? 0,
        title: "SQL is built by gluing strings together",
        description: "The SQL text is made with an f-string, % or + instead of passing values separately. If any value comes from a user, they can change the query itself, for example reading every account or deleting tables (SQL injection).",
        fixDescription: "Put placeholders in the SQL and pass the values as a separate argument",
        before: "cur.execute(f\"SELECT * FROM users WHERE id = {user_id}\")",
        after: "cur.execute(\"SELECT * FROM users WHERE id = %s\", (user_id,))",
      }));
    }
  }
);

// True when `name` was set to SQL built from pieces somewhere before `before`
function variableHoldsBuiltSql(code: string, name: string, before: number): boolean {
  // "name = ..." or "name += ..." lines before the call
  const assign = new RegExp(`(?<![\\w.])${escapeRegex(name)}\\s*\\+?=(?!=)\\s*([^\\n]+)`, "g");
  // Check each assignment that comes before the call
  for (const match of findAll(code, assign).filter((m) => (m.index ?? 0) < before)) {
    // Where the value starts (just after the "=")
    const valueStart = (match.index ?? 0) + match[0].length - match[1].length;
    // A value in brackets can run over many lines, like  q = ("SELECT ..." f"... {x}")
    const value = match[1].trimStart().startsWith("(") ? readCallArgs(code, code.indexOf("(", valueStart)) : match[1];
    // Built SQL text: flag it
    if (isBuiltString(value) && SQL_WORDS.test(value)) return true;
    // "+=" that adds a changing value to SQL text built earlier
    if (/\+=/.test(match[0]) && !isPlainLiteral(value.trim()) && SQL_WORDS.test(code.substring(0, before))) {
      // Only when the variable earlier held SQL
      if (new RegExp(`(?<![\\w.])${escapeRegex(name)}\\s*=\\s*[rRbBuUfF]{0,2}["'][^\\n]*${SQL_WORDS.source}`, "i").test(code.substring(0, before))) return true;
    }
  }
  // Nothing suspicious found
  return false;
}

// Certificate checks switched off: anyone on the network can read and change the traffic
const tlsRule = pythonRule(
  {
    id: "webapp-py-tls-off",
    name: "Python: HTTPS certificate checks switched off",
    description: "Finds verify=False, ssl._create_unverified_context, CERT_NONE and check_hostname=False.",
    severity: "high",
  },
  (file, code, out) => {
    // Every way of turning the checks off
    const patterns = /\bverify\s*=\s*False\b|\bssl\s*\.\s*_create_unverified_context\b|\bCERT_NONE\b|\bcheck_hostname\s*=\s*False\b/g;
    // Report each one
    for (const match of findAll(code, patterns)) {
      // Add the finding
      out.push(makeLangFinding({
        ruleId: "webapp-py-tls-off", severity: "high", file, index: match.index ?? 0,
        title: "HTTPS certificate checking is switched off",
        description: "Without the certificate check your program will talk to anyone pretending to be the real server. Someone on the same Wi-Fi, a bad router or a hacked network can read passwords and keys in the traffic and change the replies.",
        fixDescription: "Remove verify=False / CERT_NONE; if you use a private certificate, point verify= at its file instead",
        before: "requests.get(url, verify=False)",
        after: "requests.get(url, verify=\"/path/to/company-ca.pem\")  # or just leave verify out",
      }));
    }
  }
);

// JWT login tokens accepted without checking their signature
const jwtRule = pythonRule(
  {
    id: "webapp-py-jwt-unverified",
    name: "Python: login tokens (JWT) accepted without a signature check",
    description: "Finds jwt.decode with verify_signature False, verify=False or the 'none' algorithm.",
    severity: "critical",
  },
  (file, code, out) => {
    // Turning off the signature check, or allowing unsigned tokens
    const patterns = /["']verify_signature["']\s*:\s*False\b|algorithms\s*=\s*\[[^\]]*["']none["']/gi;
    // Report each one
    for (const match of findAll(code, patterns)) {
      // Add the finding
      out.push(jwtFinding(file, match.index ?? 0));
    }
    // jwt.decode(..., verify=False) in older PyJWT
    for (const match of findAll(code, callPattern(code, "jwt", ["decode"]))) {
      // Read the arguments
      const { args } = firstArgAt(code, match);
      // Only the verify=False form
      if (!/\bverify\s*=\s*False\b/.test(args)) continue;
      // Add the finding
      out.push(jwtFinding(file, match.index ?? 0));
    }
  }
);

// The finding shared by every JWT case
function jwtFinding(file: ConfigFile, index: number): Finding {
  // Build it
  return makeLangFinding({
    ruleId: "webapp-py-jwt-unverified", severity: "critical", file, index,
    title: "Login tokens are accepted without checking their signature",
    description: "A JWT is only trustworthy because of its signature. Skipping the check, or allowing the 'none' algorithm, means anyone can write their own token saying they are an admin and your app will believe it.",
    fixDescription: "Always verify: pass the key and a fixed list of real algorithms",
    before: "jwt.decode(token, options={\"verify_signature\": False})",
    after: "jwt.decode(token, SECRET_KEY, algorithms=[\"HS256\"])",
  });
}

// Debug mode on a web server: shows code and often lets visitors run commands
const debugRule = pythonRule(
  {
    id: "webapp-py-debug-on",
    name: "Python: web app debug mode switched on",
    description: "Finds app.run(debug=True), use_debugger=True and Django DEBUG = True.",
    severity: "high",
  },
  (file, code, out) => {
    // app.run(..., debug=True) and run_simple(..., use_debugger=True)
    for (const match of findAll(code, /\.\s*run\s*\(|\brun_simple\s*\(/g)) {
      // Read the arguments
      const { args } = firstArgAt(code, match);
      // Only when debug is on
      if (!/\b(?:debug|use_debugger)\s*=\s*True\b/.test(args)) continue;
      // Add the finding
      out.push(debugFinding(file, match.index ?? 0, "high"));
    }
    // Django settings: DEBUG = True at the start of a line
    if (/INSTALLED_APPS|ALLOWED_HOSTS/.test(code) || /settings[\w-]*\.py$/i.test(file.path)) {
      // Each DEBUG = True line
      for (const match of findAll(code, /^DEBUG\s*=\s*True\b/gm)) {
        // Add the finding as medium (it may be a local-only settings file)
        out.push(debugFinding(file, match.index ?? 0, "medium"));
      }
    }
  }
);

// The finding shared by every debug case
function debugFinding(file: ConfigFile, index: number, severity: Severity): Finding {
  // Build it
  return makeLangFinding({
    ruleId: "webapp-py-debug-on", severity, file, index,
    title: "Debug mode is switched on",
    description: "Debug mode shows your code, settings and secrets on error pages. Flask's debugger even lets a visitor type Python commands into the error page, which hands them your server.",
    fixDescription: "Read debug from an environment variable that is off in production",
    before: "app.run(debug=True)",
    after: "app.run(debug=os.environ.get(\"FLASK_DEBUG\") == \"1\")",
  });
}

// Weak hashing and guessable random numbers used for passwords, tokens and keys
const weakCryptoRule = pythonRule(
  {
    id: "webapp-py-weak-crypto",
    name: "Python: weak hashing or guessable random numbers for secrets",
    description: "Finds md5/sha1 used on passwords or tokens, random.* used to make tokens, and broken ciphers like DES, RC4 and ECB mode.",
    severity: "medium",
  },
  (file, code, out) => {
    // Words that mean "this value must stay secret"
    const secretWord = /\b(?:password|passwd|pwd|secret|token|api_?key|otp|pin|nonce|salt|session|reset|verification)\w*/i;
    // md5/sha1 calls
    for (const match of findAll(code, /\bhashlib\s*\.\s*(?:md5|sha1)\s*\(|\bhashlib\s*\.\s*new\s*\(\s*["'](?:md5|sha1)["']/gi)) {
      // The line it's on
      const line = lineTextAt(code, match.index ?? 0);
      // Only flag it for secrets: md5 for file checksums is fine
      if (!secretWord.test(line)) continue;
      // Passwords are the worst case
      const severity: Severity = /pass|pwd/i.test(line) ? "high" : "medium";
      // Add the finding
      out.push(makeLangFinding({
        ruleId: "webapp-py-weak-crypto", severity, file, index: match.index ?? 0,
        title: "md5/sha1 is used for a password or secret",
        description: "md5 and sha1 are very fast, so a stolen list of hashes can be cracked by trying billions of guesses a second. They are also broken for signatures.",
        fixDescription: "Hash passwords with bcrypt, argon2 or hashlib.scrypt; sign with hmac and sha256",
        before: "hashlib.md5(password.encode()).hexdigest()",
        after: "bcrypt.hashpw(password.encode(), bcrypt.gensalt())",
      }));
    }
    // random.* used to make something secret
    for (const match of findAll(code, callPattern(code, "random", ["random", "randint", "choice", "choices", "randrange", "getrandbits", "sample", "uniform", "randbytes"]))) {
      // The line it's on
      const line = lineTextAt(code, match.index ?? 0);
      // Only for secrets: random numbers for games or shuffling are fine
      if (!secretWord.test(line)) continue;
      // Add the finding
      out.push(makeLangFinding({
        ruleId: "webapp-py-weak-crypto", severity: "medium", file, index: match.index ?? 0,
        title: "Secret values are made with the guessable random module",
        description: "Python's random module is not secret: after seeing a few of its numbers an attacker can predict the rest, including reset codes, session ids and API tokens.",
        fixDescription: "Use the secrets module for anything secret",
        before: "token = ''.join(random.choices(chars, k=32))",
        after: "token = secrets.token_urlsafe(32)",
      }));
    }
    // Broken ciphers and the ECB mode that leaks patterns
    for (const match of findAll(code, /\b(?:DES|DES3|ARC4|ARC2|Blowfish)\s*\.\s*new\s*\(|\bMODE_ECB\b|\balgorithms\s*\.\s*(?:TripleDES|ARC4|Blowfish)\s*\(|\bmodes\s*\.\s*ECB\s*\(/g)) {
      // Add the finding
      out.push(makeLangFinding({
        ruleId: "webapp-py-weak-crypto", severity: "medium", file, index: match.index ?? 0,
        title: "A broken or outdated cipher is used",
        description: "DES, RC4 and Blowfish are broken or too weak today, and ECB mode shows patterns in the data even when the key is strong.",
        fixDescription: "Use AES-GCM or ChaCha20-Poly1305 (for example Fernet from the cryptography package)",
        before: "AES.new(key, AES.MODE_ECB)",
        after: "Fernet(key).encrypt(data)",
      }));
    }
  }
);

// File paths taken from a web request: lets a visitor read or delete any file
const pathRule = pythonRule(
  {
    id: "webapp-py-path-traversal",
    name: "Python: file paths taken from a request, and unsafe tar extraction",
    description: "Finds open(), send_file(), FileResponse(), os.path.join(), os.remove() and shutil given request values, and tarfile extractall() without a filter.",
    severity: "high",
  },
  (file, code, out) => {
    // File calls that take a path
    const sinks = /(?<![\w.])(?:open|send_file|FileResponse|Path)\s*\(|\bos\s*\.\s*(?:path\s*\.\s*join|remove|unlink|rmdir)\s*\(|\bshutil\s*\.\s*(?:rmtree|copy\w*|move)\s*\(/g;
    // Signs the path came from a web request
    const fromRequest = /\b(?:request|req)\s*\.\s*(?:args|form|values|files|json|GET|POST|query_params|path_params|data|get_json)\b|\bfilename\b\s*(?:=|\))?.*\brequest\b/;
    // Check each file call
    for (const match of findAll(code, sinks)) {
      // Read the arguments
      const { args } = firstArgAt(code, match);
      // Only when a request value is in the path
      if (!fromRequest.test(args)) continue;
      // Add the finding
      out.push(makeLangFinding({
        ruleId: "webapp-py-path-traversal", severity: "high", file, index: match.index ?? 0,
        title: "A file path comes straight from the request",
        description: "A visitor can send a name like ../../etc/passwd or ..\\..\\.env to reach files outside the folder you meant, and read your secrets or delete files.",
        fixDescription: "Use werkzeug's safe_join / send_from_directory, or check the resolved path stays inside your folder",
        before: "open(os.path.join('uploads', request.args['name']))",
        after: "send_from_directory('uploads', request.args['name'])  # refuses ../ paths",
      }));
    }
    // tarfile extractall without filter= writes files anywhere the archive says
    if (/\btarfile\b/.test(code)) {
      // Each extractall call
      for (const match of findAll(code, /\.\s*extractall\s*\(/g)) {
        // Read the arguments
        const { args } = firstArgAt(code, match);
        // filter="data" (Python 3.12+) blocks the trick
        if (/\bfilter\s*=/.test(args)) continue;
        // Add the finding
        out.push(makeLangFinding({
          ruleId: "webapp-py-path-traversal", severity: "medium", file, index: match.index ?? 0,
          title: "A tar archive is unpacked without a safety filter",
          description: "A crafted .tar file can hold names like ../../home/user/.bashrc, so unpacking it can overwrite files anywhere on the computer.",
          fixDescription: "Pass filter=\"data\" (Python 3.12 and newer), or check every member's path before extracting",
          before: "tar.extractall(dest)",
          after: "tar.extractall(dest, filter=\"data\")",
        }));
      }
    }
  }
);

// Server-side requests to an address the visitor chose (SSRF)
const ssrfRule = pythonRule(
  {
    id: "webapp-py-ssrf",
    name: "Python: server fetches a web address the visitor chose",
    description: "Finds requests, httpx and urlopen calls whose address comes from the request.",
    severity: "high",
  },
  (file, code, out) => {
    // HTTP client calls
    const sinks = /\b(?:requests|httpx)\s*\.\s*(?:get|post|put|patch|delete|head|options|request|stream)\s*\(|(?<![\w.])urlopen\s*\(|\burllib\s*\.\s*request\s*\.\s*(?:urlopen|Request)\s*\(/g;
    // Check each call
    for (const match of findAll(code, sinks)) {
      // Read the first argument (the address)
      const { first, args } = firstArgAt(code, match);
      // requests.request("GET", url) puts the address second
      const target = /request\s*\($/.test(match[0]) ? (splitArgs(args)[1] ?? "") : first;
      // Only when the address comes from the request
      if (!UNTRUSTED.test(target)) continue;
      // Add the finding
      out.push(makeLangFinding({
        ruleId: "webapp-py-ssrf", severity: "high", file, index: match.index ?? 0,
        title: "The server fetches an address the visitor chose",
        description: "A visitor can make your server call internal addresses, such as the cloud metadata service at 169.254.169.254 or your database admin page, and see the reply (server-side request forgery).",
        fixDescription: "Only allow addresses on a fixed list of hosts, and block private and local IP ranges",
        before: "requests.get(request.args['url'])",
        after: "url = check_allowed_host(request.args['url']); requests.get(url, timeout=5)",
      }));
    }
  }
);

// Templates built from user text: lets visitors run code or inject scripts
const templateRule = pythonRule(
  {
    id: "webapp-py-template-injection",
    name: "Python: templates or safe-HTML built from changing text",
    description: "Finds render_template_string with changing text, Markup/mark_safe on built strings and autoescape=False.",
    severity: "high",
  },
  (file, code, out) => {
    // render_template_string(...) and jinja2 Template(...)
    for (const match of findAll(code, /(?<![\w.])(?:render_template_string|Template)\s*\(|\bjinja2\s*\.\s*Template\s*\(/g)) {
      // Read the first argument
      const { first, args } = firstArgAt(code, match);
      // A fixed template is fine; plain Template() counts only with request data
      if (first === "" || isPlainLiteral(first)) continue;
      // Template(...) is a common class name, so only flag it when request data is passed in
      if (/^Template/.test(match[0]) && !UNTRUSTED.test(args)) continue;
      // Add the finding
      out.push(makeLangFinding({
        ruleId: "webapp-py-template-injection", severity: UNTRUSTED.test(args) ? "critical" : "high", file, index: match.index ?? 0,
        title: "A template is built from changing text",
        description: "Template code like {{ ... }} can reach Python itself. If a user can put text into the template (not just into its values), they can run commands on your server (server-side template injection).",
        fixDescription: "Keep templates fixed and pass user text in as a value",
        before: "render_template_string(f\"Hello {name}\")",
        after: "render_template_string(\"Hello {{ name }}\", name=name)",
      }));
    }
    // Markup()/mark_safe() tell the template "this HTML is safe", so built strings are XSS
    for (const match of findAll(code, /(?<![\w.])(?:Markup|mark_safe)\s*\(/g)) {
      // Read the first argument
      const { first } = firstArgAt(code, match);
      // Fixed HTML is fine
      if (first === "" || isPlainLiteral(first)) continue;
      // Only flag text built from pieces or request values
      if (!isBuiltString(first) && !UNTRUSTED.test(first)) continue;
      // Add the finding
      out.push(makeLangFinding({
        ruleId: "webapp-py-template-injection", severity: "high", file, index: match.index ?? 0,
        title: "User text is marked as safe HTML",
        description: "Markup() and mark_safe() switch off the template's protection. If the text includes anything a user typed, they can add <script> tags that run in other visitors' browsers (XSS).",
        fixDescription: "Escape user text first (markupsafe.escape / format_html), or let the template handle it",
        before: "mark_safe(f\"<b>{comment}</b>\")",
        after: "format_html(\"<b>{}</b>\", comment)",
      }));
    }
    // autoescape=False turns off HTML escaping for a whole template environment
    for (const match of findAll(code, /\bautoescape\s*=\s*False\b/g)) {
      // Add the finding
      out.push(makeLangFinding({
        ruleId: "webapp-py-template-injection", severity: "medium", file, index: match.index ?? 0,
        title: "HTML escaping is switched off for templates",
        description: "With autoescape off, every value shown in a page is treated as HTML, so any user text can inject scripts (XSS).",
        fixDescription: "Use autoescape=True or select_autoescape()",
        before: "Environment(autoescape=False)",
        after: "Environment(autoescape=select_autoescape())",
      }));
    }
  }
);

// Small leftovers: tempfile.mktemp races, XML that loads outside files
const miscRule = pythonRule(
  {
    id: "webapp-py-insecure-file-handling",
    name: "Python: unsafe temporary files and XML parsing",
    description: "Finds tempfile.mktemp() and XML parsers with resolve_entities=True.",
    severity: "medium",
  },
  (file, code, out) => {
    // tempfile.mktemp only invents a name, so another program can grab it first
    for (const match of findAll(code, callPattern(code, "tempfile", ["mktemp"]))) {
      // Add the finding
      out.push(makeLangFinding({
        ruleId: "webapp-py-insecure-file-handling", severity: "medium", file, index: match.index ?? 0,
        title: "tempfile.mktemp() can be hijacked",
        description: "mktemp() only picks a name; another program can create that file first and read or change what you write.",
        fixDescription: "Use tempfile.NamedTemporaryFile() or mkstemp(), which create the file safely",
        before: "path = tempfile.mktemp()",
        after: "with tempfile.NamedTemporaryFile(delete=False) as f: path = f.name",
      }));
    }
    // lxml with resolve_entities=True can read local files (XXE)
    for (const match of findAll(code, /\bresolve_entities\s*=\s*True\b/g)) {
      // Add the finding
      out.push(makeLangFinding({
        ruleId: "webapp-py-insecure-file-handling", severity: "high", file, index: match.index ?? 0,
        title: "XML parsing can read files from the server (XXE)",
        description: "With entity resolving on, an uploaded XML file can pull in /etc/passwd or your .env and show it back to the attacker.",
        fixDescription: "Use defusedxml, or create the parser with resolve_entities=False",
        before: "etree.XMLParser(resolve_entities=True)",
        after: "defusedxml.lxml.fromstring(data)",
      }));
    }
  }
);

// All Python rules, in report order
export const pythonRules: ReadonlyArray<Rule> = [
  codeExecRule,
  deserializeRule,
  yamlRule,
  shellRule,
  sqlRule,
  tlsRule,
  jwtRule,
  debugRule,
  weakCryptoRule,
  pathRule,
  ssrfRule,
  templateRule,
  miscRule,
];
