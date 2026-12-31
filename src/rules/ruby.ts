// Copyright 2026 Amarachukwu Chikwekwem, All Rights Reserved
//
// CyberWarden: Ruby (and Ruby on Rails) code rules for the --web scan.
// They read .rb files and look for well-known dangerous patterns: running
// text as code, shell commands and SQL built with #{...}, unsafe loading of
// saved data, HTML marked safe, switched-off certificate checks, mass
// assignment, open redirects, file paths from the request, weak random
// numbers, CSRF protection turned off and server-side requests to visitor addresses. Comments, =begin/=end blocks and
// test files are ignored. These are pattern checks, not a proof of safety.

// Shared types for files, findings and rules
import type { ConfigFile, Finding, Rule, Severity } from "../types.js";
// Shared helpers: comment masking, call reading and finding building
import { findAll, lineTextAt, makeLangFinding, maskRuby, onePerLine, readCallArgs } from "./lang-source.js";

// ─── Helpers ────────────────────────────────────────────────

// Signs that a value comes from the outside world (a web request, the keyboard, the command line)
const UNTRUSTED = /\bparams\b|\brequest\s*\.|\bcookies\s*\[|\bsession\s*\[|\bgets\b|\bARGV\b|\bSTDIN\b/;

// Words that mean "this value must stay secret"
const SECRET_WORD = /\b\w*(?:password|passwd|pwd|secret|token|api_?key|otp|nonce|salt|session|reset|verification)\w*\b/i;

// True for files this module checks
function isRuby(file: ConfigFile): boolean {
  // Only .rb files found by the --web scan
  return file.type === "web-ruby";
}

/**
 * The arguments of a Ruby call whose name ends at `after`. Ruby allows calls
 * with or without brackets: where("x") and where "x" are the same, so with
 * no "(" the rest of the line counts as the arguments.
 */
function rubyArgs(code: string, after: number): string {
  // Skip spaces (not line breaks) after the name
  let i = after;
  // Move past spaces and tabs
  while (code[i] === " " || code[i] === "\t") i++;
  // Brackets: read to the matching ")"
  if (code[i] === "(") return readCallArgs(code, i);
  // No brackets: the rest of the line
  const end = code.indexOf("\n", i);
  // Cut out the rest of the line
  return code.substring(i, end === -1 ? code.length : end);
}

// Split call arguments at top-level commas, respecting brackets and quotes
function splitArgs(args: string): ReadonlyArray<string> {
  // The pieces we collect
  const parts: string[] = [];
  // Bracket depth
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
    if (ch === '"' || ch === "'" || ch === "`") { quote = ch; continue; }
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

// One cached table per file: line-end position -> the heredocs that start on that line (end word and body)
let heredocCacheCode: string | null = null;
let heredocCache = new Map<number, Array<{ readonly word: string; readonly body: string }>>();

// Read every heredoc in the file once (a single pass), so looking one up later is instant
function heredocTable(code: string): Map<number, Array<{ readonly word: string; readonly body: string }>> {
  // Already built for this file
  if (code === heredocCacheCode) return heredocCache;
  // The table we build
  const table = new Map<number, Array<{ word: string; body: string }>>();
  // Where we are in the file
  let pos = 0;
  // Go line by line
  while (pos < code.length) {
    // End of this line
    const lineEnd = code.indexOf("\n", pos);
    // Last line: no body can follow it
    if (lineEnd === -1) break;
    // Heredoc starts on this line that can hold #{...} (<<~'X' with single quotes can't)
    const starts = [...code.substring(pos, lineEnd).matchAll(/(?:^|[\s(,=])<<[~-]?(["`]?)([A-Za-z_]\w*)\1/g)].map((m) => m[2]);
    // Next line starts here
    let next = lineEnd + 1;
    // Read each heredoc body in turn
    const bodies: Array<{ word: string; body: string }> = [];
    // One body per start
    for (const word of starts) {
      // Where this body starts
      const bodyStart = next;
      // Read lines until the end word (or the end of the file)
      while (next < code.length) {
        // End of the body line
        const end = code.indexOf("\n", next);
        // Its text
        const line = code.substring(next, end === -1 ? code.length : end);
        // The end word closes the body
        if (line.trim() === word) { bodies.push({ word, body: code.substring(bodyStart, next) }); next = end === -1 ? code.length : end + 1; break; }
        // Move to the next line
        next = end === -1 ? code.length : end + 1;
        // Ran off the end: the body is the rest of the file
        if (next >= code.length) bodies.push({ word, body: code.substring(bodyStart) });
      }
    }
    // Remember the bodies for this line
    if (bodies.length > 0) table.set(lineEnd, bodies);
    // Carry on after the bodies (lines inside a body are not read as code here)
    pos = next;
  }
  // Cache it
  heredocCacheCode = code;
  heredocCache = table;
  // Hand it back
  return table;
}

// The body of the heredoc named by `arg` (like <<~SQL), started on the line of `at`; empty if none
function heredocBody(code: string, arg: string, at: number): string {
  // <<~SQL, <<-SQL or <<SQL; single quotes (<<~'SQL') mean no #{...} inside, so they don't count
  const start = /^<<[~-]?(["`]?)([A-Za-z_]\w*)\1/.exec(arg.trim());
  // Not a heredoc that can hold #{...}
  if (!start) return "";
  // The end of the line the call is on
  const lineEnd = code.indexOf("\n", at);
  // The heredocs starting on that line, then the one with this end word
  return heredocTable(code).get(lineEnd)?.find((h) => h.word === start[2])?.body ?? "";
}

// True when an argument builds text from changing parts: "#{x}", `#{x}`, %Q(#{x}), "a" + x, "%s" % x, format(...)
function isBuiltString(arg: string, code = "", at = 0): boolean {
  // The argument without spaces around it, and without the [ of the array form where(["... #{x}"])
  const text = arg.trim().replace(/^\[\s*/, "");
  // "...#{...}" or `...#{...}` (double quotes and backticks interpolate; single quotes don't)
  if (/^(?:"[^"]*#\{|`[^`]*#\{|%[QWIx]?[([{<|!][^\n]*#\{)/.test(text)) return true;
  // A heredoc whose body has #{...}
  if (/^<<[~-]?["`]?[A-Za-z_]/.test(text) && heredocBody(code, text, at).includes("#{")) return true;
  // "..." + value  or  value + "..."
  if (/["']\s*\+|\+\s*["']/.test(text)) return true;
  // "...%s" % value  and  format("...", value) / sprintf(...)
  return /["']\s*%\s*[\w([]/.test(text) || /^(?:format|sprintf)\s*\(/.test(text);
}

// True when an argument is a fixed string: '...', "..." without #{...}, or %w[...]
function isPlainLiteral(arg: string): boolean {
  // The argument without spaces around it
  const text = arg.trim();
  // A single-quoted string, or a double-quoted one with no #{
  return /^(?:'(?:[^'\\]|\\.)*'|"(?:[^"\\#]|\\.|#(?!\{))*"|:\w+)$/.test(text);
}

// Common shape for every rule's check function: masked code plus a list to add to
type Checker = (file: ConfigFile, code: string, out: Finding[]) => void;

// Wrap a checker so it only runs on Ruby files, sees masked code, and reports once per line
function rubyRule(meta: Omit<Rule, "check" | "category">, checker: Checker): Rule {
  // Build the rule object
  return {
    ...meta,
    // Every rule here counts toward the Web App score
    category: "webapp",
    check(file: ConfigFile): ReadonlyArray<Finding> {
      // Skip anything that isn't Ruby
      if (!isRuby(file)) return [];
      // Hide comments first
      const code = maskRuby(file.content);
      // Collect findings
      const out: Finding[] = [];
      // Run the rule's own logic
      checker(file, code, out);
      // One finding per line is enough
      return onePerLine(out, meta.id);
    },
  };
}

// Shortcut to add one finding
function add(out: Finding[], ruleId: string, severity: Severity, file: ConfigFile, index: number, title: string, description: string, fixDescription: string, before: string, after: string): void {
  // Build it and add it to the list
  out.push(makeLangFinding({ ruleId, severity, file, index, title, description, fixDescription, before, after }));
}

// ─── Rules ──────────────────────────────────────────────────

// eval and friends on changing text, send() with a method name from the request, constantize on params
const codeExecRule = rubyRule(
  {
    id: "webapp-rb-code-exec",
    name: "Ruby: running changing text as code",
    description: "Finds eval, instance_eval, class_eval and module_eval on changing text, send/public_send with a method name from the request, and constantize on request values.",
    severity: "critical",
  },
  (file, code, out) => {
    // eval-style calls, bare or on an object (obj.instance_eval, binding.eval)
    for (const match of findAll(code, /(?<![\w:])(?:eval|instance_eval|class_eval|module_eval)\b(?![?!])/g)) {
      // The arguments after the name
      const args = rubyArgs(code, (match.index ?? 0) + match[0].length);
      // A block (class_eval do ... end / { ... }) runs fixed code, which is fine
      if (/^\s*(?:do\b|\{)/.test(args) || args.trim() === "") continue;
      // The first argument
      const first = splitArgs(args)[0] ?? "";
      // Fixed text is fine
      if (isPlainLiteral(first)) continue;
      // Report it
      add(out, "webapp-rb-code-exec", UNTRUSTED.test(args) ? "critical" : "high", file, match.index ?? 0,
        "eval runs text as Ruby code",
        "eval and its relatives run whatever text they get as real Ruby code. If any part of that text comes from a user, a file or the network, an attacker can run their own commands on your server.",
        "Don't run text as code: use a fixed lookup table or a safe parser (JSON.parse) for data",
        "eval(params[:expr])",
        "OPERATIONS.fetch(params[:op])  # a fixed list of allowed actions");
    }
    // obj.send(params[:x]) lets a visitor call any method, including system or destroy
    for (const match of findAll(code, /\.\s*(?:send|public_send|__send__|try)\s*\(?\s*(?:params|request\.|cookies\[)/g)) {
      // Report it
      add(out, "webapp-rb-code-exec", "critical", file, match.index ?? 0,
        "A visitor chooses which method gets called",
        "send() calls any method by name, including private ones like system or destroy. Taking that name from the request lets a visitor run code or delete data.",
        "Check the name against a fixed list of allowed methods first",
        "user.send(params[:field])",
        "user.public_send(params[:field]) if %w[name email].include?(params[:field])");
    }
    // render inline: runs visitor text as an ERB template (Ruby code inside <%= %>)
    for (const match of findAll(code, /\brender\s*\(?\s*(?:inline|plain_template)\s*:\s*(?:params|request\.|cookies\[|"[^"\n]*#\{)/g)) {
      // Report it
      add(out, "webapp-rb-code-exec", "critical", file, match.index ?? 0,
        "Visitor text is run as a template",
        "render inline: treats the text as an ERB template, and <%= %> inside it runs Ruby code. A visitor who controls the text can run commands on the server.",
        "Render a fixed template and pass the text in as a variable",
        "render inline: params[:tpl]",
        "render :preview, locals: { text: params[:tpl] }");
    }
    // const_get / instance_variable_get with a name from the request
    for (const match of findAll(code, /\b(?:const_get|instance_variable_get|instance_variable_set|class_variable_get|method)\s*\(\s*(?:params|request\.|cookies\[|"[^"\n]*#\{[^}]*(?:params|request))/g)) {
      // Report it
      add(out, "webapp-rb-code-exec", "high", file, match.index ?? 0,
        "A visitor chooses which class, method or variable is used",
        "const_get, method() and instance_variable_get with request text let a visitor reach classes, methods or data you never meant to expose.",
        "Map allowed names to values with a fixed hash",
        "Object.const_get(params[:k])",
        "{ \"csv\" => CsvExport }.fetch(params[:k])");
    }
    // params[...].constantize turns visitor text into any class
    for (const match of findAll(code, /\.\s*(?:constantize|safe_constantize)\b/g)) {
      // Only when the line uses request values
      if (!UNTRUSTED.test(lineTextAt(code, match.index ?? 0))) continue;
      // Report it
      add(out, "webapp-rb-code-exec", "high", file, match.index ?? 0,
        "Visitor text is turned into a class name",
        "constantize on request values lets a visitor pick any class in your app, and some classes run code or touch files when created.",
        "Map allowed names to classes with a fixed hash",
        "params[:type].constantize.new",
        "{ \"post\" => Post, \"page\" => Page }.fetch(params[:type]).new");
    }
  }
);

// Shell commands built from changing text
const shellRule = rubyRule(
  {
    id: "webapp-rb-shell-injection",
    name: "Ruby: shell commands built from changing text",
    description: "Finds system, exec, spawn, IO.popen and Open3 with one built string, backticks and %x() with #{...}, and Kernel#open on request values (which runs commands for names starting with |).",
    severity: "critical",
  },
  (file, code, out) => {
    // The shared explanation
    const description = "A single command string runs through the shell, where characters like ; | & and $( ) start new commands. If part of it comes from a user or a file name, they can run their own commands on the server.";
    // system / exec / spawn / IO.popen / Open3.* with one argument
    for (const match of findAll(code, /(?<![\w.])(?:Kernel\s*\.\s*)?(?:system|exec|spawn)\b|\bProcess\s*\.\s*spawn\b|\bIO\s*\.\s*popen\b|\bOpen3\s*\.\s*(?:capture2e?|capture3|popen2e?|popen3|pipeline\w*)\b/g)) {
      // The arguments
      const args = rubyArgs(code, (match.index ?? 0) + match[0].length);
      // The separate pieces (an env hash first is allowed)
      const parts = splitArgs(args).filter((part) => !/^\{/.test(part));
      // system("sh", "-c", text) runs text through a shell even though the pieces are separate
      const shellDashC = parts.length >= 3 && /^["'](?:(?:\/usr)?\/bin\/)?(?:sh|bash|zsh|dash)["']$/.test(parts[0]) && /^["']-c["']$/.test(parts[1]) && !isPlainLiteral(parts[2]);
      // Several pieces ("ls", dir) don't go through the shell, which is the safe form
      if (parts.length !== 1 && !shellDashC) continue;
      // The command text that reaches the shell
      const command = shellDashC ? parts[2] : parts[0];
      // Only when it is built or comes from outside
      if (!shellDashC && !isBuiltString(command, code, match.index ?? 0) && !UNTRUSTED.test(command)) continue;
      // Critical when request values are in it; high when it's built from other values (a person should check where they come from)
      const severity: Severity = UNTRUSTED.test(command) || UNTRUSTED.test(heredocBody(code, command, match.index ?? 0)) ? "critical" : "high";
      // Report it
      add(out, "webapp-rb-shell-injection", severity, file, match.index ?? 0, "A shell command is built from changing text", description,
        "Pass the program and each value as separate arguments: system(\"convert\", name, \"out.png\")",
        "system(\"convert #{name} out.png\")", "system(\"convert\", name, \"out.png\")");
    }
    // `...#{...}` backticks and %x(...#{...})
    for (const match of findAll(code, /`[^`\n]*#\{|%x[([{<|!][^\n]*#\{/g)) {
      // Critical when request values are on the line, high otherwise
      const severity: Severity = UNTRUSTED.test(lineTextAt(code, match.index ?? 0)) ? "critical" : "high";
      // Report it
      add(out, "webapp-rb-shell-injection", severity, file, match.index ?? 0, "A shell command is built from changing text", description,
        "Use Open3.capture2 with separate arguments instead of backticks",
        "`ping -c 1 #{host}`", "Open3.capture2(\"ping\", \"-c\", \"1\", host)");
    }
    // open(params[...]) / open("| ...") run a command when the name starts with |
    for (const match of findAll(code, /(?<![\w.])(?:Kernel\s*\.\s*)?open\s*\(?\s*(?:params|request\.|cookies\[|"\|)/g)) {
      // Report it
      add(out, "webapp-rb-shell-injection", "critical", file, match.index ?? 0, "open() can run a command from a file name",
        "Kernel#open treats a name starting with | as a command to run. A visitor who controls the name can run anything on the server.",
        "Use File.open (or File.read) for files and URI(url).open only for checked web addresses",
        "open(params[:file])", "File.open(safe_path(params[:file]))");
    }
  }
);

// SQL built with #{...}
const sqlRule = rubyRule(
  {
    id: "webapp-rb-sql-injection",
    name: "Ruby: SQL built from changing text",
    description: "Finds ActiveRecord where/order/group/pluck/select/joins/having/from, find_by_sql, update_all, delete_all and connection.execute/exec_query/select_all given SQL built with #{...}, + or %, including heredocs, and order/group/pluck given request values.",
    severity: "critical",
  },
  (file, code, out) => {
    // Methods that take SQL text, called on a model (User.where) or bare inside one (where(...) in a scope)
    const sinks = /(?:\.\s*|(?<![\w.:@$]))(?:where|not|rewhere|find_by_sql|count_by_sql|select|joins|order|reorder|group|having|pluck|from|lock|update_all|delete_all|execute|exec_query|exec_update|exec_delete|select_all|select_one|select_value|select_values|select_rows|query|find_by)\b/g;
    // Check each call
    for (const match of findAll(code, sinks)) {
      // The arguments
      const args = rubyArgs(code, (match.index ?? 0) + match[0].length);
      // Array#select { ... } and blocks aren't SQL
      if (/^\s*(?:do\b|\{)/.test(args)) continue;
      // The first argument
      const first = splitArgs(args)[0] ?? "";
      // SQL text built from pieces
      const built = isBuiltString(first, code, match.index ?? 0);
      // order(params[:sort]) and friends put a raw request value straight into SQL
      const rawParam = /^(?:order|reorder|group|pluck|select|from|lock)/.test(match[0].replace(/^\.\s*/, "")) && /^(?:params|request\.|cookies\[)/.test(first);
      // Neither risky shape
      if (!built && !rawParam) continue;
      // Report it
      add(out, "webapp-rb-sql-injection", built ? "critical" : "high", file, match.index ?? 0,
        "SQL is built from changing text",
        "Putting values into SQL with #{...} or + lets anyone who controls a value change the query itself, for example reading every user or deleting tables (SQL injection). ActiveRecord only protects you when values are passed separately.",
        "Use placeholders (where(\"name = ?\", name)) or a hash (where(name: name)); for order, check the column against a fixed list",
        "User.where(\"email = '#{params[:email]}'\")",
        "User.where(email: params[:email])");
    }
    // Arel.sql marks text as trusted SQL, so request values inside it go straight into the query
    for (const match of findAll(code, /\bArel\s*\.\s*sql\s*\(\s*(?:params|request\.|cookies\[|"[^"\n]*#\{)/g)) {
      // Report it
      add(out, "webapp-rb-sql-injection", "critical", file, match.index ?? 0,
        "Visitor text is marked as trusted SQL",
        "Arel.sql tells Rails the text is safe SQL. Request values inside it can change the query (SQL injection).",
        "Check the value against a fixed list of columns before using it",
        "Post.order(Arel.sql(params[:sort]))",
        "Post.order(SORTS.fetch(params[:sort], :created_at))");
    }
  }
);

// Marshal, YAML and JSON loading that can build any object
const deserializeRule = rubyRule(
  {
    id: "webapp-rb-unsafe-deserialize",
    name: "Ruby: unsafe loading of saved data",
    description: "Finds Marshal.load, YAML/Psych.unsafe_load, YAML.load (unsafe before Psych 4 / Ruby 3.1), Oj.load without a safe mode, and JSON.load.",
    severity: "high",
  },
  (file, code, out) => {
    // The shared fix text
    const fix = "Use JSON.parse, or YAML.safe_load with a short list of permitted classes";
    // Marshal.load / Marshal.restore and YAML/Psych.unsafe_load can build any object, which can run code
    for (const match of findAll(code, /\bMarshal\s*\.\s*(?:load|restore)\b|\b(?:YAML|Psych)\s*\.\s*(?:unsafe_load|unsafe_load_file|load_documents)\b/g)) {
      // The arguments
      const args = rubyArgs(code, (match.index ?? 0) + match[0].length);
      // Report it
      add(out, "webapp-rb-unsafe-deserialize", UNTRUSTED.test(args) ? "critical" : "high", file, match.index ?? 0,
        "Loading this data can run hidden code",
        "Marshal and unsafe YAML loading can rebuild any Ruby object, and crafted data can use that to run commands (this is how many Rails apps were hacked). Only load data your own app wrote and kept where nobody else can change it.",
        fix, "Marshal.load(cookies[:cart])", "JSON.parse(cookies[:cart])");
    }
    // YAML.load is safe on Ruby 3.1+ (Psych 4) but unsafe on older versions; Oj.load and JSON.load can build objects
    for (const match of findAll(code, /\b(?:YAML|Psych)\s*\.\s*(?:load|load_file)\b(?!_)|\bOj\s*\.\s*load\b|\bJSON\s*\.\s*load\b/g)) {
      // The arguments
      const args = rubyArgs(code, (match.index ?? 0) + match[0].length);
      // Oj with a strict or compat mode is safe
      if (/^Oj/.test(match[0]) && /mode:\s*:(?:strict|compat|null)/.test(args)) continue;
      // Report it as medium: safe on new Ruby versions, unsafe on old ones
      add(out, "webapp-rb-unsafe-deserialize", "medium", file, match.index ?? 0,
        "Data is loaded in a way that can build any object",
        "On older Ruby (before 3.1) YAML.load can build any object. Oj.load's default mode and JSON.load can also create objects from the data. Crafted input can use this to run code or change data.",
        fix, "YAML.load(params[:config])", "YAML.safe_load(params[:config], permitted_classes: [Date])");
    }
  }
);

// HTML marked safe when it holds visitor text (XSS)
const xssRule = rubyRule(
  {
    id: "webapp-rb-xss",
    name: "Ruby: visitor text marked as safe HTML",
    description: "Finds .html_safe on built strings or request values, and raw() given them.",
    severity: "high",
  },
  (file, code, out) => {
    // .html_safe and raw(...)
    for (const match of findAll(code, /\.\s*html_safe\b|(?<![\w.])raw\s*\(?/g)) {
      // The line it's on
      const line = lineTextAt(code, match.index ?? 0);
      // For raw(): its arguments; for .html_safe: the line before the call
      const subject = match[0].startsWith("raw") ? rubyArgs(code, (match.index ?? 0) + match[0].length) : line.substring(0, line.indexOf(".html_safe") === -1 ? line.length : line.indexOf(".html_safe"));
      // Only when it holds #{...} or request values
      if (!/#\{/.test(subject) && !UNTRUSTED.test(subject)) continue;
      // Every #{...} already escaped with h(), sanitize() and friends is safe
      const pieces = [...subject.matchAll(/#\{([^}]*)\}/g)].map((m) => m[1].trim());
      // All pieces escaped, and no request value outside them
      if (pieces.length > 0 && pieces.every((p) => /^(?:h|ERB::Util\.h|ERB::Util\.html_escape|html_escape|sanitize|escape_once|CGI\.escapeHTML)\s*\(/.test(p)) && !UNTRUSTED.test(subject.replace(/#\{[^}]*\}/g, ""))) continue;
      // Report it
      add(out, "webapp-rb-xss", "high", file, match.index ?? 0,
        "Visitor text is marked as safe HTML",
        "html_safe and raw switch off Rails' automatic escaping. If the text includes anything a visitor typed, they can add <script> tags that run in other people's browsers (XSS).",
        "Let Rails escape it, or use sanitize() / content_tag with the user text as content",
        "\"<b>#{comment}</b>\".html_safe",
        "content_tag(:b, comment)");
    }
  }
);

// HTTPS certificate checks off
const tlsRule = rubyRule(
  {
    id: "webapp-rb-tls-off",
    name: "Ruby: HTTPS certificate checks switched off",
    description: "Finds OpenSSL::SSL::VERIFY_NONE and ssl_verify / verify_ssl options set to false.",
    severity: "high",
  },
  (file, code, out) => {
    // Every common way of turning the checks off
    for (const match of findAll(code, /\bssl\s*(?::|=>)\s*\{[^}\n]*\bverify\s*(?::|=>)\s*false\b|\bVERIFY_NONE\b|\b(?:ssl_verify(?:_peer|_mode|_host)?|verify_ssl|ssl_verifypeer|ssl_verifyhost)\b\s*(?::|=>|=)\s*(?:false|0)\b/g)) {
      // Report it
      add(out, "webapp-rb-tls-off", "high", file, match.index ?? 0,
        "HTTPS certificate checking is switched off",
        "Without the certificate check your app will talk to anyone pretending to be the real server, so someone on the network can read passwords and keys and change the replies.",
        "Remove the setting; for a private certificate, add it with ca_file instead",
        "http.verify_mode = OpenSSL::SSL::VERIFY_NONE",
        "http.verify_mode = OpenSSL::SSL::VERIFY_PEER");
    }
  }
);

// Mass assignment: every field from the request is accepted
const massAssignRule = rubyRule(
  {
    id: "webapp-rb-mass-assignment",
    name: "Ruby: every request field accepted (mass assignment)",
    description: "Finds params.permit! and to_unsafe_h, which let a visitor set any field such as admin or role.",
    severity: "high",
  },
  (file, code, out) => {
    // permit! and to_unsafe_h
    for (const match of findAll(code, /\.\s*permit!|\.\s*to_unsafe_h(?:ash)?\b/g)) {
      // Report it
      add(out, "webapp-rb-mass-assignment", match[0].includes("permit") ? "high" : "medium", file, match.index ?? 0,
        "Every field from the request is accepted",
        "permit! lets a visitor set any column, for example adding admin=true or changing someone else's user_id when they update their profile.",
        "List the allowed fields with permit(:name, :email)",
        "User.update(params.require(:user).permit!)",
        "User.update(params.require(:user).permit(:name, :email))");
    }
  }
);

// Open redirect: sending visitors to an address from the request
const redirectRule = rubyRule(
  {
    id: "webapp-rb-open-redirect",
    name: "Ruby: redirect to an address from the request",
    description: "Finds redirect_to given params, cookies or the referer.",
    severity: "high",
  },
  (file, code, out) => {
    // redirect_to with a request value
    for (const match of findAll(code, /\bredirect_to\s*\(?\s*(?:params|cookies\s*\[|request\.(?:referr?er|params|query_parameters)|"[^"\n]*#\{[^}]*(?:params|request|cookies))|\bredirect_back\b[^\n]*\bfallback_location\s*:\s*(?:params|request\.)/g)) {
      // Report it
      add(out, "webapp-rb-open-redirect", "high", file, match.index ?? 0,
        "Visitors are sent to an address from the request",
        "Anyone can make a link to your site that bounces visitors to a fake login page. It looks trustworthy because it starts with your address (open redirect, used in phishing).",
        "Only redirect to paths in your app, or to a fixed list of hosts",
        "redirect_to params[:return_to]",
        "redirect_to safe_return_path(params[:return_to]) || root_path");
    }
  }
);

// File paths from the request
const pathRule = rubyRule(
  {
    id: "webapp-rb-path-traversal",
    name: "Ruby: file paths from the request",
    description: "Finds File/IO read, open, write and delete, send_file, File.join and FileUtils given request values.",
    severity: "high",
  },
  (file, code, out) => {
    // File calls that take a path
    for (const match of findAll(code, /\brender\s*\(?\s*(?:file|template)\s*:|\b(?:File|IO)\s*\.\s*(?:read|open|write|binread|binwrite|readlines|foreach|delete|unlink|join|expand_path)\b|(?<![\w.])send_file\b|\bFileUtils\s*\.\s*(?:rm|rm_r|rm_rf|rm_f|cp|cp_r|mv|remove_file)\b|\bRails\s*\.\s*root\s*\.\s*join\b/g)) {
      // The arguments
      const args = rubyArgs(code, (match.index ?? 0) + match[0].length);
      // Only when request values are in them
      if (!UNTRUSTED.test(args)) continue;
      // Report it
      add(out, "webapp-rb-path-traversal", "high", file, match.index ?? 0,
        "A file path comes from the request",
        "A visitor can send ../../ in a name to reach files outside the folder you meant, and read secrets like config/master.key or delete files.",
        "Use File.basename on the name, then check the full path still starts with your folder",
        "send_file Rails.root.join(\"uploads\", params[:name])",
        "send_file Rails.root.join(\"uploads\", File.basename(params[:name]))");
    }
  }
);

// Weak hashing and guessable random numbers for secrets
const weakCryptoRule = rubyRule(
  {
    id: "webapp-rb-weak-crypto",
    name: "Ruby: weak hashing or guessable random numbers for secrets",
    description: "Finds Digest::MD5/SHA1 on passwords or tokens, and rand/Random/sample/shuffle used to make secrets.",
    severity: "medium",
  },
  (file, code, out) => {
    // md5/sha1 calls
    for (const match of findAll(code, /\bDigest\s*::\s*(?:MD5|SHA1)\b/g)) {
      // The line it's on
      const line = lineTextAt(code, match.index ?? 0);
      // Only for secrets: MD5 for file checksums and cache keys is fine
      if (!SECRET_WORD.test(line)) continue;
      // Report it
      add(out, "webapp-rb-weak-crypto", /pass|pwd/i.test(line) ? "high" : "medium", file, match.index ?? 0,
        "MD5/SHA1 is used for a password or secret",
        "MD5 and SHA1 are fast and broken, so stolen hashes can be cracked quickly.",
        "Use has_secure_password (bcrypt) for passwords and OpenSSL::HMAC with SHA256 for signatures",
        "Digest::MD5.hexdigest(password)", "BCrypt::Password.create(password)");
    }
    // Guessable random numbers
    for (const match of findAll(code, /(?<![\w.])rand\s*\(|\bRandom\s*\.\s*(?:rand|new)\b|\.\s*(?:sample|shuffle)\b/g)) {
      // The line it's on
      const line = lineTextAt(code, match.index ?? 0);
      // Only for secrets: random numbers for games or shuffling are fine
      if (!SECRET_WORD.test(line)) continue;
      // Report it
      add(out, "webapp-rb-weak-crypto", "medium", file, match.index ?? 0,
        "Secret values are made with guessable random numbers",
        "rand and Random are not secret: after seeing some values an attacker can predict the rest, including reset tokens and codes.",
        "Use SecureRandom for anything secret",
        "token = rand(36**20).to_s(36)", "token = SecureRandom.urlsafe_base64(24)");
    }
  }
);

// CSRF protection switched off
const csrfRule = rubyRule(
  {
    id: "webapp-rb-csrf-off",
    name: "Ruby: CSRF protection switched off",
    description: "Finds skip_before_action :verify_authenticity_token, skip_forgery_protection and allow_forgery_protection = false.",
    severity: "medium",
  },
  (file, code, out) => {
    // Every common way of turning it off
    for (const match of findAll(code, /\bskip_(?:before_action|before_filter)\s+:verify_authenticity_token\b|\bskip_forgery_protection\b|\ballow_forgery_protection\s*=\s*false\b/g)) {
      // Report it
      add(out, "webapp-rb-csrf-off", "medium", file, match.index ?? 0,
        "Protection against forged form posts is switched off",
        "Without CSRF protection, another website can make a logged-in visitor's browser submit forms to your app, for example changing their email or sending money. API-only controllers that use tokens instead of cookies are the exception.",
        "Keep protect_from_forgery on; for token-based APIs, inherit from ActionController::API instead",
        "skip_before_action :verify_authenticity_token",
        "class Api::BaseController < ActionController::API  # no cookie sessions, so no CSRF risk");
    }
  }
);

// The server fetching a web address the visitor chose (SSRF)
const ssrfRule = rubyRule(
  {
    id: "webapp-rb-ssrf",
    name: "Ruby: server fetches a web address the visitor chose",
    description: "Finds URI.open, Net::HTTP, HTTParty, Faraday, RestClient and Excon calls whose address comes from the request.",
    severity: "high",
  },
  (file, code, out) => {
    // HTTP client calls that take an address
    for (const match of findAll(code, /\bURI\s*\.\s*open\b|\bNet::HTTP\s*\.\s*(?:get|get_response|post_form|start)\b|\bHTTParty\s*\.\s*(?:get|post|put|patch|delete|head)\b|\bFaraday\s*\.\s*(?:get|post|new)\b|\bRestClient\s*\.\s*(?:get|post|put|delete)\b|\bExcon\s*\.\s*(?:get|post|new)\b/g)) {
      // The arguments
      const args = rubyArgs(code, (match.index ?? 0) + match[0].length);
      // The address (first piece)
      const address = splitArgs(args)[0] ?? "";
      // Only when the address comes from the request
      if (!UNTRUSTED.test(address)) continue;
      // Report it
      add(out, "webapp-rb-ssrf", "high", file, match.index ?? 0,
        "The server fetches an address the visitor chose",
        "A visitor can make your server call internal addresses, like the cloud metadata service at 169.254.169.254 or an admin page, and see the reply (server-side request forgery).",
        "Only allow addresses on a fixed list of hosts, and block private and local IP ranges",
        "URI.open(params[:url])",
        "url = allowed_url!(params[:url]); Net::HTTP.get(URI(url))");
    }
  }
);

// All Ruby rules, in report order
export const rubyRules: ReadonlyArray<Rule> = [
  codeExecRule,
  shellRule,
  sqlRule,
  deserializeRule,
  xssRule,
  tlsRule,
  massAssignRule,
  redirectRule,
  pathRule,
  weakCryptoRule,
  csrfRule,
  ssrfRule,
];
