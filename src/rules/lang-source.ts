// Copyright 2026 Amarachukwu Chikwekwem, All Rights Reserved
//
// CyberWarden: shared helpers for the Python and Rust code rules.
// The main job here is "masking": hiding comments (and Python docstrings, and
// Rust test-only code) behind spaces, so the rules don't flag text that never
// runs. Masking keeps every character in place, so line numbers still match.

// Shared types for files, findings and severities
import type { ConfigFile, Finding, Severity } from "../types.js";

// ─── Masking ────────────────────────────────────────────────

// Replace every character except line breaks with a space, keeping the length the same
function blank(text: string): string {
  // Swap anything that isn't a newline for a space
  return text.replace(/[^\n]/g, " ");
}

/**
 * Python source with comments and standalone docstrings turned into spaces.
 * Strings that are part of code (like f"SELECT {x}") are kept, because the
 * rules need to read them. Positions and line numbers stay exactly the same.
 */
export function maskPython(content: string): string {
  // The output, built piece by piece
  let out = "";
  // Where we are in the text
  let i = 0;
  // Walk through every character
  while (i < content.length) {
    // The character we're looking at
    const ch = content[i];
    // A "#" outside a string starts a comment that runs to the end of the line
    if (ch === "#") {
      // Find where the line ends
      const end = content.indexOf("\n", i);
      // Stop at the line break, or at the end of the file
      const stop = end === -1 ? content.length : end;
      // Hide the comment
      out += blank(content.substring(i, stop));
      // Carry on after the comment
      i = stop;
      continue;
    }
    // A quote starts a string (possibly with a prefix like f, r, b, rb we already copied)
    if (ch === '"' || ch === "'") {
      // Triple quotes (""" or ''') start a multi-line string
      const triple = content.startsWith(ch.repeat(3), i);
      // The text that closes this string
      const closer = triple ? ch.repeat(3) : ch;
      // Look for the closing quote, skipping backslash escapes
      let j = i + closer.length;
      // Scan forward until we find the closer
      while (j < content.length) {
        // A backslash escapes the next character, so jump over both
        if (content[j] === "\\") { j += 2; continue; }
        // Found the closing quote(s)
        if (content.startsWith(closer, j)) { j += closer.length; break; }
        // A normal one-line string can't cross a line break
        if (!triple && content[j] === "\n") break;
        // Next character
        j++;
      }
      // The full string text, quotes included
      const literal = content.substring(i, Math.min(j, content.length));
      // Text on the same line before the string (to spot standalone docstrings)
      const lineStart = content.lastIndexOf("\n", i - 1) + 1;
      // What comes before the quote on this line, minus any string prefix letters
      const before = content.substring(lineStart, i).replace(/[rRbBuUfF]{0,2}$/, "");
      // A triple-quoted string alone on its line is a docstring: it never runs, so hide it
      if (triple && before.trim() === "") {
        // Hide the docstring but keep its line breaks
        out += blank(literal);
      } else {
        // Keep normal strings, the rules read them
        out += literal;
      }
      // Continue after the string
      i += literal.length;
      continue;
    }
    // Any other character is copied as it is
    out += ch;
    // Next character
    i++;
  }
  // Hand back the masked text
  return out;
}

/**
 * Rust source with comments and test-only modules turned into spaces.
 * Handles line comments, nested block comments, normal strings with escapes,
 * raw strings like r#"..."#, and character literals like '"'.
 */
export function maskRust(content: string): string {
  // The output, built piece by piece
  let out = "";
  // Where we are in the text
  let i = 0;
  // Walk through every character
  while (i < content.length) {
    // The character we're looking at
    const ch = content[i];
    // "//" starts a line comment (including /// doc comments)
    if (ch === "/" && content[i + 1] === "/") {
      // Find the end of the line
      const end = content.indexOf("\n", i);
      // Stop at the line break or the end of the file
      const stop = end === -1 ? content.length : end;
      // Hide the comment
      out += blank(content.substring(i, stop));
      // Carry on after it
      i = stop;
      continue;
    }
    // "/*" starts a block comment, and Rust lets them nest
    if (ch === "/" && content[i + 1] === "*") {
      // How many block comments deep we are
      let depth = 1;
      // Start looking after the opening "/*"
      let j = i + 2;
      // Scan until every opened comment is closed
      while (j < content.length && depth > 0) {
        // Another nested comment opens
        if (content[j] === "/" && content[j + 1] === "*") { depth++; j += 2; continue; }
        // One comment closes
        if (content[j] === "*" && content[j + 1] === "/") { depth--; j += 2; continue; }
        // Next character
        j++;
      }
      // Hide the whole comment, keeping line breaks
      out += blank(content.substring(i, j));
      // Continue after it
      i = j;
      continue;
    }
    // Raw strings: r"..." or r#"..."# (any number of #), possibly with a b prefix
    const raw = /^b?r(#*)"/.exec(content.substring(i, i + 260));
    // Only treat it as a raw string when the "r" isn't the end of a longer word
    if (raw && !/[A-Za-z0-9_]/.test(content[i - 1] ?? "")) {
      // The closing text is a quote followed by the same number of #
      const closer = `"${raw[1]}`;
      // Find the closer after the opening
      const end = content.indexOf(closer, i + raw[0].length);
      // Where the string stops (or the end of the file if it never closes)
      const stop = end === -1 ? content.length : end + closer.length;
      // Keep the string text, the rules read it
      out += content.substring(i, stop);
      // Continue after it
      i = stop;
      continue;
    }
    // A normal string "..." with backslash escapes
    if (ch === '"') {
      // Start after the opening quote
      let j = i + 1;
      // Scan to the closing quote
      while (j < content.length && content[j] !== '"') {
        // Skip escaped characters like \"
        j += content[j] === "\\" ? 2 : 1;
      }
      // Keep the string, including the closing quote
      out += content.substring(i, j + 1);
      // Continue after it
      i = j + 1;
      continue;
    }
    // A character literal like '"' or '\n' (but not a lifetime like 'a)
    if (ch === "'") {
      // Escaped character literal such as '\'' or '\u{1F600}'
      const escaped = /^'\\(?:u\{[0-9A-Fa-f]{1,6}\}|x[0-9A-Fa-f]{2}|.)'/.exec(content.substring(i, i + 14));
      // Plain one-character literal such as 'x' or '"'
      const plain = /^'[^\\']'/u.exec(content.substring(i, i + 6));
      // Whichever matched
      const literal = escaped?.[0] ?? plain?.[0];
      // It really was a character literal
      if (literal) {
        // Keep it as it is
        out += literal;
        // Continue after it
        i += literal.length;
        continue;
      }
    }
    // Any other character is copied as it is
    out += ch;
    // Next character
    i++;
  }
  // Last step: hide #[cfg(test)] modules, where unwrap() and unsafe test code are normal
  return maskRustTestModules(out);
}

// Hide every "#[cfg(test)] mod name { ... }" block in already comment-masked Rust code
function maskRustTestModules(code: string): string {
  // Work on a copy we can change
  let out = code;
  // Find each test-only module header
  const header = /#\s*\[\s*cfg\s*\(\s*test\s*\)\s*\]\s*(?:pub(?:\([^)]*\))?\s+)?mod\s+\w+\s*\{/g;
  // Look at each match in turn
  for (const match of [...code.matchAll(header)]) {
    // Where the module's opening brace is
    const open = (match.index ?? 0) + match[0].length - 1;
    // Find the matching closing brace
    const close = matchingBrace(code, open);
    // Hide the whole module, header included
    out = out.substring(0, match.index) + blank(code.substring(match.index ?? 0, close + 1)) + out.substring(close + 1);
  }
  // Hand back the code without test modules
  return out;
}

// Find the "}" that closes the "{" at `open` (strings are already safe at this point)
function matchingBrace(code: string, open: number): number {
  // How many braces are open
  let depth = 0;
  // Walk forward from the opening brace
  for (let i = open; i < code.length; i++) {
    // One more brace opens
    if (code[i] === "{") depth++;
    // One brace closes
    if (code[i] === "}") depth--;
    // Back to zero: this is the matching brace
    if (depth === 0) return i;
  }
  // Never closed: treat the rest of the file as the block
  return code.length - 1;
}

// ─── Reading code ───────────────────────────────────────────

/**
 * The text between the "(" at `open` and its matching ")". Quotes are
 * respected, so a ")" inside a string doesn't end the call early.
 * Gives up after `max` characters so huge files stay fast.
 */
export function readCallArgs(code: string, open: number, max = 2000): string {
  // How many brackets are open
  let depth = 0;
  // The quote character we're inside, if any
  let quote = "";
  // Walk forward from the opening bracket
  for (let i = open; i < Math.min(code.length, open + max); i++) {
    // The current character
    const ch = code[i];
    // Inside a string: only look for its end
    if (quote) {
      // Skip escaped characters
      if (ch === "\\") { i++; continue; }
      // The string ends here
      if (ch === quote) quote = "";
      continue;
    }
    // A string starts
    if (ch === '"' || ch === "'") { quote = ch; continue; }
    // Opening bracket of any kind
    if (ch === "(" || ch === "[" || ch === "{") depth++;
    // Closing bracket of any kind
    if (ch === ")" || ch === "]" || ch === "}") depth--;
    // Back to zero: we've found the matching ")"
    if (depth === 0) return code.substring(open + 1, i);
  }
  // No match within the limit: return what we have
  return code.substring(open + 1, Math.min(code.length, open + max));
}

// Find every match of a pattern (adds the "g" flag if it's missing)
export function findAll(content: string, pattern: RegExp): ReadonlyArray<RegExpMatchArray> {
  // matchAll needs the global flag
  const flags = pattern.flags.includes("g") ? pattern.flags : `${pattern.flags}g`;
  // Return all matches
  return [...content.matchAll(new RegExp(pattern.source, flags))];
}

// The 1-based line number of a character position
export function lineNumberAt(content: string, index: number): number {
  // Count line breaks before the position, plus one
  return content.substring(0, index).split("\n").length;
}

// The text of the line that holds a character position
export function lineTextAt(content: string, index: number): string {
  // Start of the line (just after the previous line break)
  const start = content.lastIndexOf("\n", index - 1) + 1;
  // End of the line (the next line break or the end of the file)
  const end = content.indexOf("\n", index);
  // Cut out that line
  return content.substring(start, end === -1 ? content.length : end);
}

// Shorten text for the "evidence" shown in reports
export function shorten(text: string, max = 160): string {
  // Squash runs of spaces and trim the ends
  const clean = text.replace(/\s+/g, " ").trim();
  // Cut long text and add "..."
  return clean.length > max ? `${clean.substring(0, max - 3)}...` : clean;
}

// ─── Findings ───────────────────────────────────────────────

// What each rule fills in to make a finding
export interface LangFindingInput {
  // Which rule found it
  readonly ruleId: string;
  // How serious it is
  readonly severity: Severity;
  // Short headline
  readonly title: string;
  // Plain-English explanation of the risk
  readonly description: string;
  // The file it was found in
  readonly file: ConfigFile;
  // Character position of the problem (for the line number)
  readonly index: number;
  // How to fix it
  readonly fixDescription: string;
  // A tiny "before" example
  readonly before: string;
  // A tiny "after" example
  readonly after: string;
}

// Build a finding in the shape the rest of the scanner expects
export function makeLangFinding(input: LangFindingInput): Finding {
  // Return the finding object
  return {
    // Rule + file + position, so two problems in one file stay separate
    id: `${input.ruleId}-${input.file.path}-${input.index}`,
    severity: input.severity,
    // These are code problems, so they count toward the Web App score
    category: "webapp",
    title: input.title,
    description: input.description,
    file: input.file.path,
    // Line number worked out from the position
    line: lineNumberAt(input.file.content, input.index),
    // The line of code that triggered it, shortened
    evidence: shorten(lineTextAt(input.file.content, input.index)),
    // Suggested fix (never applied automatically: code changes need a human)
    fix: { description: input.fixDescription, before: input.before, after: input.after, auto: false },
  };
}

// Keep only one finding per rule per line, so one bad line isn't reported twice
export function onePerLine(findings: ReadonlyArray<Finding>, ruleId: string): ReadonlyArray<Finding> {
  // Lines we've already reported for this rule
  const seen = new Set<string>();
  // Keep a finding only the first time its file+line appears
  return findings.filter((finding) => {
    // Rule, file and line together
    const key = `${ruleId}|${finding.file}|${finding.line ?? 0}`;
    // Already reported on this line
    if (seen.has(key)) return false;
    // First time: remember it and keep it
    seen.add(key);
    return true;
  });
}
