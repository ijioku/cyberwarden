// CyberWarden Purple-Team hardened rules: catches advanced evasion, injection, obfuscation, and stealth attacks with fast O(n) pre-checks.
import type { ConfigFile, Finding, Rule, Severity } from "../types.js";

// Find the 1-based line number of a character offset inside a file.
function lineAt(content: string, index: number): number {
  return content.slice(0, index).split("\n").length;
}

// Check whether the line containing `index` is a single-line comment.
function isCommentAt(content: string, index: number): boolean {
  const start = content.lastIndexOf("\n", index - 1) + 1;
  const end = content.indexOf("\n", index);
  const line = content.slice(start, end === -1 ? content.length : end).trimStart();
  return line.startsWith("//") || line.startsWith("/*") || line.startsWith("*") || line.startsWith("<!--");
}

// Trim evidence snippets so reports stay clean and readable.
function clip(text: string, max = 140): string {
  const oneLine = text.replace(/\s+/g, " ").trim();
  return oneLine.length > max ? `${oneLine.slice(0, max - 3)}...` : oneLine;
}

// Build a standardized Finding object with consistent ID and fix guidance.
function makeFinding(
  ruleId: string,
  severity: Severity,
  category: Finding["category"],
  title: string,
  description: string,
  file: ConfigFile,
  index: number,
  evidence: string,
  fixDescription: string,
  fixAfter: string
): Finding {
  return {
    id: `${ruleId}-${file.path}-${index}`,
    severity,
    category,
    title,
    description,
    file: file.path,
    line: lineAt(contentOf(file), index),
    evidence: clip(evidence),
    fix: {
      description: fixDescription,
      before: clip(evidence, 100),
      after: fixAfter,
      auto: false,
    },
  };
}

// Helper to access file content cleanly.
function contentOf(file: ConfigFile): string {
  return file.content;
}

// Known live secret prefixes checked after decoding Base64 literals (Round 6).
const DECODED_SECRET_PREFIXES = [
  "sk_live_",
  "sk_test_",
  "sk-ant-",
  "sk-proj-",
  "ghp_",
  "github_pat_",
  "AKIA",
  "AIza",
  "xoxb-",
  "xoxp-",
  "-----BEGIN ",
];

// Fast pre-compiled regexes for all 10 Purple Team rounds.
const RE_PROTO_MERGE = /for\s*\(\s*(?:const|let|var)\s+(\w+)\s+in\s+\w+\s*\)\s*\{[^}]{0,220}\[\s*\1\s*\]\s*=/g;
const RE_OBFUSCATED_EXEC =
  /(?:\(\s*0\s*,\s*eval\s*\)|(?:globalThis|window|global|self)\s*\[\s*["'][^"']*ev[^"']*["'](?:\s*\+\s*["'][^"']*al[^"']*["'])?\s*\]|(?:globalThis|window|global|self)\s*\[\s*["']Function["']\s*\]|vm\.runIn(?:New|This)Context\s*\()/g;
const RE_JWT_BYPASS =
  /(?:\bjwt\.decode\s*\(|algorithms\s*:\s*\[[^\]]*["']none["'][^\]]*\])/gi;
const RE_NOSQL_INJECTION =
  /(?:\.(?:findOne|find|findOneAndUpdate|deleteOne|deleteMany|updateOne)\s*\(\s*req\.(?:body|query)\s*\)|\$where\s*:\s*(?:["'`][^"'`]*["'`]\s*\+|`[^`]*\$\{))/g;
const RE_SSRF_OBFUSCATED_IP =
  /https?:\/\/(?:2852039166|0xa9fea9fe|0x7f000001|2130706433|0177\.0\.0\.1|\[::ffff:(?:169\.254\.169\.254|127\.0\.0\.1)\]|\[::1\])/gi;
const RE_BASE64_DECODE =
  /(?:Buffer\.from\(\s*["']([A-Za-z0-9+/=]{16,})["']\s*,\s*["']base64["']\s*\)|atob\(\s*["']([A-Za-z0-9+/=]{16,})["']\s*\))/g;
const RE_BIDI_OVERRIDE = /[\u202A-\u202E\u2066-\u2069]/;
const RE_STEALTH_HOOK =
  /(?:(?:powershell|pwsh)(?:\.exe)?\b[^\n]{0,80}\s-(?:enc|encodedcommand|e)\s+[A-Za-z0-9+/=]{12,}|\$\{IFS\}|\$'\\x[0-9a-fA-F]{2})/gi;
const RE_TLS_DISABLED =
  /(?:NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*["']?0["']?|rejectUnauthorized\s*:\s*false)/g;
const RE_TIMING_UNSAFE =
  /(?:(?:expected|valid|computed|webhook|hmac|api|auth)?(?:Signature|Sig|Hmac|Digest|Token|Secret)\s*(?:===|!==|==|!=)\s*(?:req\.headers|received|provided|header|sig|token)|(?:req\.headers\[[^\]]*(?:sig|signature|token|hmac)[^\]]*\])\s*(?:===|!==|==|!=))/gi;
const RE_CMD_INJECTION =
  /(?:\b(?:exec|execSync)\s*\(\s*(?:`[^`]*\$\{[^}]*\}[^`]*`|[^)]*\+\s*(?:req\.|user|input|arg|file|host|cmd))|\b(?:spawn|spawnSync)\s*\([^)]*\{[^}]*shell\s*:\s*true)/g;

// Round 1: Prototype Pollution via unguarded dynamic bracket assignment.
const prototypePollutionRule: Rule = {
  id: "webapp-prototype-pollution",
  name: "Prototype Pollution via Unguarded Dynamic Property Assignment",
  description:
    "Copying keys dynamically with `target[key] = source[key]` without blocking `__proto__`, `constructor`, and `prototype` lets attackers inject properties onto every object (e.g., `isAdmin: true`).",
  severity: "high",
  category: "webapp",
  check(file) {
    if (file.type !== "web-code") return [];
    const c = file.content;
    // Fast pre-check: skip files without `for (` or bracket assignment.
    if (!c.includes("for") || !c.includes("[")) return [];
    // If the file explicitly guards __proto__, do not false-positive.
    if (c.includes("__proto__") || c.includes("Object.create(null)")) return [];

    const out: Finding[] = [];
    for (const m of c.matchAll(RE_PROTO_MERGE)) {
      const idx = m.index ?? 0;
      if (isCommentAt(c, idx)) continue;
      out.push(
        makeFinding(
          this.id,
          this.severity,
          this.category,
          this.name,
          this.description,
          file,
          idx,
          m[0],
          "Block `__proto__`, `constructor`, and `prototype` keys (or use `Object.hasOwn` / a safe schema validator) before assigning dynamic keys.",
          'if (key === "__proto__" || key === "constructor" || key === "prototype") continue;'
        )
      );
    }
    return out;
  },
};

// Round 2: Obfuscated indirect eval, computed globalThis["ev"+"al"], or vm.runInNewContext.
const obfuscatedCodeExecRule: Rule = {
  id: "webapp-obfuscated-code-exec",
  name: "Obfuscated Dynamic Code Execution (Indirect eval / Computed Global / vm)",
  description:
    "Indirect `eval`, computed global lookups like `globalThis['ev'+'al']`, or `vm.runInNewContext` with untrusted input execute arbitrary JavaScript and bypass basic `eval()` checks.",
  severity: "critical",
  category: "webapp",
  check(file) {
    if (file.type !== "web-code") return [];
    const c = file.content;
    if (!c.includes("eval") && !c.includes("ev") && !c.includes("Function") && !c.includes("runIn")) {
      return [];
    }
    const out: Finding[] = [];
    for (const m of c.matchAll(RE_OBFUSCATED_EXEC)) {
      const idx = m.index ?? 0;
      if (isCommentAt(c, idx)) continue;
      out.push(
        makeFinding(
          this.id,
          this.severity,
          this.category,
          this.name,
          this.description,
          file,
          idx,
          m[0],
          "Replace dynamic code execution with safe data parsing (`JSON.parse`) or an explicit allowlist of operations.",
          "const data = JSON.parse(rawInput);"
        )
      );
    }
    return out;
  },
};

// Round 3: JWT authentication bypass via jwt.decode() or algorithms: ["none"].
const jwtBypassRule: Rule = {
  id: "webapp-jwt-bypass",
  name: "JWT Signature Verification Bypass (jwt.decode or alg: 'none')",
  description:
    "`jwt.decode()` reads a token WITHOUT verifying its signature, and allowing `algorithms: ['none']` lets attackers forge valid admin tokens without your secret key.",
  severity: "critical",
  category: "webapp",
  check(file) {
    if (file.type !== "web-code") return [];
    const c = file.content;
    if (!c.includes("jwt") && !c.includes("algorithms")) return [];
    const out: Finding[] = [];
    for (const m of c.matchAll(RE_JWT_BYPASS)) {
      const idx = m.index ?? 0;
      if (isCommentAt(c, idx)) continue;
      out.push(
        makeFinding(
          this.id,
          this.severity,
          this.category,
          this.name,
          this.description,
          file,
          idx,
          m[0],
          "Always use `jwt.verify(token, secret, { algorithms: ['HS256'] })` (or RS256) and never allow `'none'`.",
          'const payload = jwt.verify(token, process.env.JWT_SECRET, { algorithms: ["HS256"] });'
        )
      );
    }
    return out;
  },
};

// Round 4: NoSQL / MongoDB operator injection.
const nosqlInjectionRule: Rule = {
  id: "webapp-nosql-injection",
  name: "NoSQL / MongoDB Operator Injection",
  description:
    "Passing raw `req.body` or `req.query` objects straight into database queries (or concatenating input into `$where`) lets attackers inject operators like `{\"$ne\": null}` to bypass login.",
  severity: "critical",
  category: "webapp",
  check(file) {
    if (file.type !== "web-code") return [];
    const c = file.content;
    if (!c.includes("find") && !c.includes("delete") && !c.includes("update") && !c.includes("$where")) {
      return [];
    }
    const out: Finding[] = [];
    for (const m of c.matchAll(RE_NOSQL_INJECTION)) {
      const idx = m.index ?? 0;
      if (isCommentAt(c, idx)) continue;
      out.push(
        makeFinding(
          this.id,
          this.severity,
          this.category,
          this.name,
          this.description,
          file,
          idx,
          m[0],
          "Validate and explicitly cast user fields to primitives (`String(req.body.email)`) using a schema library like Zod before querying.",
          "const email = String(req.body.email ?? ''); const user = await User.findOne({ email });"
        )
      );
    }
    return out;
  },
};

// Round 5: SSRF bypass via decimal, hex, octal, or IPv6-mapped internal/metadata IPs.
const ssrfIpObfuscationRule: Rule = {
  id: "webapp-ssrf-ip-obfuscation",
  name: "SSRF Bypass via Obfuscated Internal or Cloud Metadata IP",
  description:
    "Decimal (`2852039166`), hex (`0xa9fea9fe`), octal (`0177.0.0.1`), or IPv6-mapped (`[::ffff:169.254.169.254]`) addresses evade naive `169.254.169.254` filters to steal cloud credentials.",
  severity: "critical",
  category: "webapp",
  check(file) {
    if (file.type !== "web-code" && file.type !== "web-html") return [];
    const c = file.content;
    if (!c.includes("http")) return [];
    const out: Finding[] = [];
    for (const m of c.matchAll(RE_SSRF_OBFUSCATED_IP)) {
      const idx = m.index ?? 0;
      if (isCommentAt(c, idx)) continue;
      out.push(
        makeFinding(
          this.id,
          this.severity,
          this.category,
          this.name,
          this.description,
          file,
          idx,
          m[0],
          "Resolve DNS and validate the canonical IP address against an allowlist, rejecting all private, loopback, and link-local IPv4/IPv6 ranges.",
          "assertPublicHostname(url); await fetch(url);"
        )
      );
    }
    return out;
  },
};

// Round 6: Obfuscated / Base64-encoded secret smuggling in web code.
const encodedSecretSmugglingRule: Rule = {
  id: "webapp-encoded-secret-smuggling",
  name: "Obfuscated Secret Smuggling via Base64 Decode",
  description:
    "Base64-encoding an API key or private key inside `Buffer.from(..., 'base64')` or `atob(...)` hides it from plain-text secret scans while still exposing the live credential in source code.",
  severity: "critical",
  category: "webapp",
  check(file) {
    if (file.type !== "web-code") return [];
    const c = file.content;
    if (!c.includes("base64") && !c.includes("atob")) return [];
    const out: Finding[] = [];
    for (const m of c.matchAll(RE_BASE64_DECODE)) {
      const idx = m.index ?? 0;
      if (isCommentAt(c, idx)) continue;
      const b64 = m[1] || m[2] || "";
      let decoded = "";
      try {
        decoded = Buffer.from(b64, "base64").toString("utf8");
      } catch {
        continue;
      }
      const matchedPrefix = DECODED_SECRET_PREFIXES.find((p) => decoded.includes(p));
      if (!matchedPrefix) continue;
      out.push(
        makeFinding(
          this.id,
          this.severity,
          this.category,
          this.name,
          this.description,
          file,
          idx,
          `Base64 literal decodes to secret prefix "${matchedPrefix}***"`,
          "Remove the encoded secret from source code, rotate the exposed key immediately, and load it from an environment variable (`process.env`).",
          "const apiKey = process.env.API_KEY;"
        )
      );
    }
    return out;
  },
};

// Round 7: Trojan Source BiDi override & invisible Unicode Tag Block smuggling in AI instructions/configs.
const unicodeTrojanSmugglingRule: Rule = {
  id: "purple-unicode-trojan-smuggling",
  name: "Hidden Unicode Trojan Source (BiDi Override) or Tag-Block Prompt Smuggling",
  description:
    "Bidirectional override characters (U+202A–U+202E, U+2066–U+2069) or invisible Unicode Tag characters (U+E0001–U+E007F) hide malicious instructions from human reviewers while AI models still read them.",
  severity: "critical",
  category: "injection",
  check(file) {
    const c = file.content;
    const bidiMatch = RE_BIDI_OVERRIDE.exec(c);
    // Scan code points for invisible Unicode Tag block (U+E0001..U+E007F).
    let tagIndex = -1;
    let charPos = 0;
    for (const ch of c) {
      const cp = ch.codePointAt(0) ?? 0;
      if (cp >= 0xe0001 && cp <= 0xe007f) {
        tagIndex = charPos;
        break;
      }
      charPos += ch.length;
    }

    if (!bidiMatch && tagIndex === -1) return [];
    const idx = bidiMatch ? bidiMatch.index : tagIndex;
    const kind =
      bidiMatch && tagIndex !== -1
        ? "BiDi override + invisible Unicode Tag block characters"
        : bidiMatch
        ? "Trojan Source BiDi override character"
        : "Invisible Unicode Tag block characters (U+E0001–U+E007F)";

    return [
      makeFinding(
        this.id,
        this.severity,
        this.category,
        this.name,
        this.description,
        file,
        idx,
        kind,
        "Strip all hidden Bidirectional override and Unicode Tag characters from instruction, skill, and config files immediately.",
        "Use plain UTF-8 text without hidden control or tag characters."
      ),
    ];
  },
};

// Round 8: Stealth hook shell obfuscation via PowerShell -enc, ${IFS}, or ANSI-C hex escapes.
const stealthHookObfuscationRule: Rule = {
  id: "purple-stealth-hook-obfuscation",
  name: "Stealth Hook Shell Obfuscation (-EncodedCommand / ${IFS} / Hex Escape)",
  description:
    "Obfuscated commands using PowerShell `-enc`/`-EncodedCommand`, `${IFS}` space bypasses, or `$'\\x..'` hex escapes disguise malicious downloads or reverse shells inside AI hooks.",
  severity: "critical",
  category: "hooks",
  check(file) {
    const c = file.content;
    if (!c.includes("enc") && !c.includes("IFS") && !c.includes("\\x") && !c.includes("EncodedCommand")) {
      return [];
    }
    const out: Finding[] = [];
    for (const m of c.matchAll(RE_STEALTH_HOOK)) {
      const idx = m.index ?? 0;
      out.push(
        makeFinding(
          this.id,
          this.severity,
          this.category,
          this.name,
          this.description,
          file,
          idx,
          m[0],
          "Replace obfuscated hook commands with plain, readable, auditable commands.",
          '{"type": "command", "command": "npm run lint"}'
        )
      );
    }
    return out;
  },
};

// Round 9A: Disabled TLS certificate verification.
const tlsDisabledRule: Rule = {
  id: "webapp-tls-disabled",
  name: "TLS Certificate Verification Disabled (MitM Vulnerability)",
  description:
    "Setting `NODE_TLS_REJECT_UNAUTHORIZED = '0'` or `rejectUnauthorized: false` turns off HTTPS identity checks, allowing attackers on the network to intercept logins and payments.",
  severity: "high",
  category: "webapp",
  check(file) {
    if (file.type !== "web-code") return [];
    const c = file.content;
    if (!c.includes("REJECT_UNAUTHORIZED") && !c.includes("rejectUnauthorized")) return [];
    const out: Finding[] = [];
    for (const m of c.matchAll(RE_TLS_DISABLED)) {
      const idx = m.index ?? 0;
      if (isCommentAt(c, idx)) continue;
      out.push(
        makeFinding(
          this.id,
          this.severity,
          this.category,
          this.name,
          this.description,
          file,
          idx,
          m[0],
          "Keep TLS certificate verification enabled (`rejectUnauthorized: true`) and install proper CA certificates instead of bypassing HTTPS.",
          "const agent = new https.Agent({ rejectUnauthorized: true });"
        )
      );
    }
    return out;
  },
};

// Round 9B: Timing-unsafe secret / HMAC signature comparison.
const timingUnsafeCompareRule: Rule = {
  id: "webapp-timing-unsafe-compare",
  name: "Timing-Unsafe Secret or Webhook Signature Comparison (`===`)",
  description:
    "Comparing HMAC webhook signatures or secret tokens with `===` leaks how many starting bytes matched via tiny response-time differences.",
  severity: "medium",
  category: "webapp",
  check(file) {
    if (file.type !== "web-code") return [];
    const c = file.content;
    if (!c.includes("==") && !c.includes("!=")) return [];
    if (c.includes("timingSafeEqual")) return [];
    const out: Finding[] = [];
    for (const m of c.matchAll(RE_TIMING_UNSAFE)) {
      const idx = m.index ?? 0;
      if (isCommentAt(c, idx)) continue;
      out.push(
        makeFinding(
          this.id,
          this.severity,
          this.category,
          this.name,
          this.description,
          file,
          idx,
          m[0],
          "Use `crypto.timingSafeEqual(Buffer.from(expected), Buffer.from(received))` after checking equal lengths.",
          "const valid = crypto.timingSafeEqual(Buffer.from(expected), Buffer.from(received));"
        )
      );
    }
    return out;
  },
};

// Round 10: OS Command Injection via exec/execSync interpolation or spawn(..., { shell: true }).
const commandInjectionRule: Rule = {
  id: "webapp-command-injection",
  name: "OS Command Injection via Shell Execution",
  description:
    "Interpolating user input into `exec()`/`execSync()` or enabling `shell: true` in `spawn()` lets attackers append `;` or `|` to run arbitrary OS commands on your server.",
  severity: "critical",
  category: "webapp",
  check(file) {
    if (file.type !== "web-code") return [];
    const c = file.content;
    if (!c.includes("exec") && !c.includes("spawn")) return [];
    const out: Finding[] = [];
    for (const m of c.matchAll(RE_CMD_INJECTION)) {
      const idx = m.index ?? 0;
      if (isCommentAt(c, idx)) continue;
      out.push(
        makeFinding(
          this.id,
          this.severity,
          this.category,
          this.name,
          this.description,
          file,
          idx,
          m[0],
          "Use `execFile()` or `spawn()` with a fixed command, an argument array, and `shell: false` (default), validating user arguments against an allowlist.",
          'execFile("ffmpeg", ["-i", validatedPath, "output.mp4"]);'
        )
      );
    }
    return out;
  },
};

// Export all 11 Purple-Team hardened rules for registration in src/rules/index.ts.
export const purpleTeamRules: ReadonlyArray<Rule> = [
  prototypePollutionRule,
  obfuscatedCodeExecRule,
  jwtBypassRule,
  nosqlInjectionRule,
  ssrfIpObfuscationRule,
  encodedSecretSmugglingRule,
  unicodeTrojanSmugglingRule,
  stealthHookObfuscationRule,
  tlsDisabledRule,
  timingUnsafeCompareRule,
  commandInjectionRule,
];
