// Copyright 2026 Amarachukwu Chikwekwem, All Rights Reserved
//
// Tests for the Ruby rules, the Ruby masking, Gemfile checks and Gemfile.lock reading.
// Red team: real attacks the rules must catch.
// Blue team: normal safe Ruby/Rails code the rules must NOT flag.
// Purple team: trickier versions (no brackets, heredocs, %x, hidden send).

// Test tools from vitest
import { describe, it, expect } from "vitest";
// The rules under test
import { rubyRules } from "../../src/rules/ruby.js";
import { dependencyRules } from "../../src/rules/dependencies.js";
// The masking helper under test
import { maskRuby } from "../../src/rules/lang-source.js";
// The Gemfile.lock reader under test
import { extractLockedPackages } from "../../src/supply-chain/osv.js";
// Type describing a scanned file
import type { ConfigFile, Finding } from "../../src/types.js";

// Run the Ruby rules on some code
function rb(code: string, path = "app/controllers/users_controller.rb"): ReadonlyArray<Finding> {
  // The fake scanned file
  const file: ConfigFile = { path, type: "web-ruby", content: code };
  // Every rule's findings, joined
  return rubyRules.flatMap((rule) => rule.check(file, [file]));
}

// The rule ids (without the file/position part) of a list of findings
function ruleIds(findings: ReadonlyArray<Finding>): ReadonlyArray<string> {
  // Every known Ruby rule id
  const known = rubyRules.map((rule) => rule.id);
  // For each finding, the longest known id it starts with
  return findings.map((f) => known.filter((id) => f.id.startsWith(`${id}-`)).sort((a, b) => b.length - a.length)[0] ?? f.id);
}

describe("Ruby rule set", () => {
  it("has 12 rules, all webapp, with unique ids", () => {
    // 12 rules
    expect(rubyRules).toHaveLength(12);
    // All in the webapp category with webapp-rb- ids
    expect(rubyRules.every((r) => r.category === "webapp" && r.id.startsWith("webapp-rb-"))).toBe(true);
    // Unique ids
    expect(new Set(rubyRules.map((r) => r.id)).size).toBe(rubyRules.length);
  });

  it("ignores non-Ruby files", () => {
    // Ruby code given as a Python file
    expect(rubyRules.flatMap((r) => r.check({ path: "a.py", type: "web-python", content: "eval(params[:x])" }))).toHaveLength(0);
  });
});

describe("Ruby masking", () => {
  it("hides # comments and =begin blocks but keeps strings, #{...} and heredocs", () => {
    // Code with a comment, a block comment, a string with # and interpolation, and a heredoc with #{...}
    const code = "x = 1 # eval(params[:x])\n=begin\nsystem(\"rm #{a}\")\n=end\ns = \"a#b #{c}\"\nq = <<~SQL\n  SELECT #{id}\nSQL\n";
    // Mask it
    const masked = maskRuby(code);
    // Same length, so positions don't move
    expect(masked).toHaveLength(code.length);
    // The comment and block comment are gone
    expect(masked).not.toMatch(/eval|system/);
    // The string and heredoc body are kept
    expect(masked).toContain("\"a#b #{c}\"");
    expect(masked).toContain("SELECT #{id}");
  });

  it("keeps %w[...] and %q(...) literals with # inside", () => {
    // A %q string holding a # sign, then code
    const masked = maskRuby("x = %q(a # b)\ny = 2\n");
    // The # inside the literal isn't treated as a comment
    expect(masked).toContain("%q(a # b)");
  });
});

describe("Ruby red team: real attacks are caught", () => {
  // Each case: a name, the code and the rule that must fire
  const cases: ReadonlyArray<readonly [string, string, string]> = [
    ["eval on params", "eval(params[:code])", "webapp-rb-code-exec"],
    ["instance_eval on a string variable", "obj.instance_eval(user_code)", "webapp-rb-code-exec"],
    ["send with a method name from params", "@user.send(params[:method])", "webapp-rb-code-exec"],
    ["constantize on params", "klass = params[:type].constantize", "webapp-rb-code-exec"],
    ["system with interpolation", "system(\"convert #{params[:file]} out.png\")", "webapp-rb-shell-injection"],
    ["backticks with interpolation", "out = `ping -c 1 #{host}`", "webapp-rb-shell-injection"],
    ["IO.popen with interpolation", "IO.popen(\"ls #{dir}\")", "webapp-rb-shell-injection"],
    ["Open3 with one built string", "Open3.capture2(\"git log #{branch}\")", "webapp-rb-shell-injection"],
    ["Kernel open on params", "data = open(params[:url]).read", "webapp-rb-shell-injection"],
    ["where with interpolation", "User.where(\"email = '#{params[:email]}'\")", "webapp-rb-sql-injection"],
    ["find_by_sql with interpolation", "User.find_by_sql(\"SELECT * FROM users WHERE id = #{id}\")", "webapp-rb-sql-injection"],
    ["order from params", "Post.order(params[:sort])", "webapp-rb-sql-injection"],
    ["connection.execute with concatenation", "ActiveRecord::Base.connection.execute(\"DELETE FROM t WHERE id = \" + id)", "webapp-rb-sql-injection"],
    ["Marshal.load on a cookie", "cart = Marshal.load(Base64.decode64(cookies[:cart]))", "webapp-rb-unsafe-deserialize"],
    ["YAML.unsafe_load", "cfg = YAML.unsafe_load(text)", "webapp-rb-unsafe-deserialize"],
    ["YAML.load on old Ruby", "cfg = YAML.load(params[:config])", "webapp-rb-unsafe-deserialize"],
    ["html_safe on interpolated text", "\"<b>#{comment.body}</b>\".html_safe", "webapp-rb-xss"],
    ["raw on params", "raw(params[:bio])", "webapp-rb-xss"],
    ["VERIFY_NONE", "http.verify_mode = OpenSSL::SSL::VERIFY_NONE", "webapp-rb-tls-off"],
    ["Faraday ssl verify false", "Faraday.new(url, ssl: { verify_ssl: false })", "webapp-rb-tls-off"],
    ["permit!", "User.create(params.require(:user).permit!)", "webapp-rb-mass-assignment"],
    ["redirect to params", "redirect_to params[:return_to]", "webapp-rb-open-redirect"],
    ["send_file from params", "send_file Rails.root.join(\"uploads\", params[:name])", "webapp-rb-path-traversal"],
    ["File.read from params", "File.read(\"docs/#{params[:page]}\")", "webapp-rb-path-traversal"],
    ["MD5 for a password", "self.hash = Digest::MD5.hexdigest(password)", "webapp-rb-weak-crypto"],
    ["rand for a reset token", "self.reset_token = rand(36**20).to_s(36)", "webapp-rb-weak-crypto"],
    ["CSRF check skipped", "skip_before_action :verify_authenticity_token", "webapp-rb-csrf-off"],
  ];
  // Run each case
  for (const [name, code, rule] of cases) {
    it(`catches ${name}`, () => {
      // The rule must be in the findings
      expect(ruleIds(rb(code))).toContain(rule);
    });
  }
});

describe("Ruby blue team: safe code is left alone", () => {
  // Each case: a name and safe code
  const cases: ReadonlyArray<readonly [string, string]> = [
    ["where with a hash", "User.where(email: params[:email])"],
    ["where with a placeholder", "User.where(\"email = ?\", params[:email])"],
    ["where with a fixed string", "Post.where(\"published = true\")"],
    ["Array#select with a block", "admins = users.select { |u| u.admin? }"],
    ["order by a fixed column", "Post.order(created_at: :desc)"],
    ["system with separate arguments", "system(\"convert\", params[:file], \"out.png\")"],
    ["system with a fixed command", "system(\"bundle exec rake db:migrate\")"],
    ["class_eval with a block", "Foo.class_eval do\n  def bar; end\nend"],
    ["public_send with a fixed symbol", "user.public_send(:name)"],
    ["YAML.safe_load", "cfg = YAML.safe_load(text, permitted_classes: [Date])"],
    ["JSON.parse", "data = JSON.parse(request.body.read)"],
    ["Oj strict mode", "Oj.load(json, mode: :strict)"],
    ["html_safe on a fixed string", "\"<br>\".html_safe"],
    ["permit with a list", "params.require(:user).permit(:name, :email)"],
    ["redirect to a path helper", "redirect_to root_path"],
    ["send_file with a fixed path", "send_file Rails.root.join(\"public\", \"terms.pdf\")"],
    ["MD5 for a cache key", "key = Digest::MD5.hexdigest(url)"],
    ["SecureRandom token", "self.token = SecureRandom.urlsafe_base64(24)"],
    ["rand for a dice game", "roll = rand(1..6)"],
    ["VERIFY_PEER", "http.verify_mode = OpenSSL::SSL::VERIFY_PEER"],
    ["File.open with a fixed name", "File.open(\"log/app.log\", \"a\") { |f| f.puts(msg) }"],
    ["comment mentioning eval", "# never do eval(params[:x])\nx = 1"],
    ["=begin block with bad code", "=begin\nsystem(\"rm -rf #{params[:dir]}\")\n=end\nputs 1"],
  ];
  // Run each case
  for (const [name, code] of cases) {
    it(`does not flag ${name}`, () => {
      // No findings at all
      expect(rb(code).map((f) => f.title)).toEqual([]);
    });
  }
});

describe("Ruby purple team: evasions are still caught", () => {
  // Each case: a name, the code and the rule that must fire
  const cases: ReadonlyArray<readonly [string, string, string]> = [
    ["where without brackets", "User.where \"name = '#{params[:name]}'\"", "webapp-rb-sql-injection"],
    ["SQL in a heredoc", "User.find_by_sql(<<~SQL)\n  SELECT * FROM users WHERE id = #{params[:id]}\nSQL", "webapp-rb-sql-injection"],
    ["SQL with % formatting", "User.where(\"name = '%s'\" % params[:name])", "webapp-rb-sql-injection"],
    ["%x shell literal", "out = %x(ls #{params[:dir]})", "webapp-rb-shell-injection"],
    ["system without brackets", "system \"tar xf #{archive}\"", "webapp-rb-shell-injection"],
    ["Kernel.system", "Kernel.system(\"rm #{f}\")", "webapp-rb-shell-injection"],
    ["open with a pipe", "open(\"| ls\")", "webapp-rb-shell-injection"],
    ["try() with a params name", "user.try(params[:m])", "webapp-rb-code-exec"],
    ["eval without brackets", "eval params[:x]", "webapp-rb-code-exec"],
    ["Psych.unsafe_load", "Psych.unsafe_load(data)", "webapp-rb-unsafe-deserialize"],
    ["hash-rocket ssl option", "RestClient::Request.execute(url: u, :verify_ssl => false)", "webapp-rb-tls-off"],
    ["to_unsafe_h", "User.update(params.to_unsafe_h)", "webapp-rb-mass-assignment"],
    ["redirect to the referer", "redirect_to request.referer", "webapp-rb-open-redirect"],
    ["bare find_by_sql inside a model", "class User < ApplicationRecord\n  def self.lookup(id)\n    find_by_sql(\"SELECT * FROM users WHERE id = #{id}\")\n  end\nend", "webapp-rb-sql-injection"],
    ["bare where inside a scope", "scope :named, ->(n) { where(\"name LIKE '%#{n}%'\") }", "webapp-rb-sql-injection"],
    ["# inside a string before bad code", "label = \"Item #1\"; system(\"rm #{f}\")", "webapp-rb-shell-injection"],
  ];
  // Run each case
  for (const [name, code, rule] of cases) {
    it(`catches ${name}`, () => {
      // The rule must be in the findings
      expect(ruleIds(rb(code))).toContain(rule);
    });
  }

  it("a single-quoted heredoc (no #{} possible) is not flagged", () => {
    // <<~'SQL' doesn't interpolate
    expect(rb("User.find_by_sql(<<~'SQL')\n  SELECT * FROM users WHERE id = #{id}\nSQL")).toHaveLength(0);
  });
});

describe("round 2 review fixes (Dec 31)", () => {
  // Each case: a name, the code and the rule that must fire
  const caught: ReadonlyArray<readonly [string, string, string]> = [
    ["# inside a regex before bad code", "x =~ /#/; eval(params[:c])", "webapp-rb-code-exec"],
    ["# inside %r{} before bad code", "ok = %r{#}; system(\"ls #{params[:d]}\")", "webapp-rb-shell-injection"],
    ["regex with #{} before bad code", "x =~ /a#{b}/; eval(params[:x])", "webapp-rb-code-exec"],
    ["?# character before bad code", "c = ?#; eval(params[:x])", "webapp-rb-code-exec"],
    ["array-form SQL", "User.find_by_sql([\"SELECT * FROM users WHERE id = #{params[:id]}\"])", "webapp-rb-sql-injection"],
    ["render inline from params", "render inline: params[:tpl]", "webapp-rb-code-exec"],
    ["render file from params", "render file: params[:path]", "webapp-rb-path-traversal"],
    ["const_get from params", "Object.const_get(params[:k])", "webapp-rb-code-exec"],
    ["URI.open from params", "body = URI.open(params[:url]).read", "webapp-rb-ssrf"],
    ["Net::HTTP.get from params", "Net::HTTP.get(URI(params[:url]))", "webapp-rb-ssrf"],
    ["sh -c with separate pieces", "system(\"sh\", \"-c\", params[:cmd])", "webapp-rb-shell-injection"],
    ["Faraday ssl verify false", "Faraday.new(url, ssl: { verify: false })", "webapp-rb-tls-off"],
    ["redirect to an interpolated param", "redirect_to \"#{params[:next]}\"", "webapp-rb-open-redirect"],
    ["redirect_back to a param", "redirect_back fallback_location: params[:to]", "webapp-rb-open-redirect"],
    ["Arel.sql on params", "Post.order(Arel.sql(params[:s]))", "webapp-rb-sql-injection"],
  ];
  // Run each caught case
  for (const [name, code, rule] of caught) {
    it(`catches ${name}`, () => {
      // The rule must be in the findings
      expect(ruleIds(rb(code))).toContain(rule);
    });
  }

  it("no false alarm: html_safe with every value escaped by h()", () => {
    // Every interpolation is escaped
    expect(rb("\"<b>#{ERB::Util.h(title)}</b>\".html_safe")).toHaveLength(0);
  });

  it("system with a non-request value is high, not critical", () => {
    // Rails.env isn't visitor input
    expect(rb("system \"echo #{Rails.env}\"")[0].severity).toBe("high");
  });

  it("a regex with a quote doesn't turn a comment into code", () => {
    // /'/ used to open a fake string, keeping the comment as code
    expect(rb("s.gsub(/'/, '') # eval(params[:x])")).toHaveLength(0);
  });

  it("list<<item isn't read as a heredoc that hides the rest of the file from masking", () => {
    // The comment after it must still be masked
    expect(maskRuby("list<<item\n# eval(params[:x])\n")).not.toContain("eval");
  });

  it("code after __END__ is data, not code", () => {
    // Bad-looking text after __END__
    expect(rb("puts 1\n__END__\neval(params[:x])\n")).toHaveLength(0);
  });

  it("stays fast on a 400 KB file of unclosed heredocs (took 8.7 s and 11.4 s before)", () => {
    // 35,000 lines that each open a heredoc that never closes
    const sqlBomb = "where <<~S\n".repeat(35000);
    // Same for shell calls
    const shellBomb = "system <<~S\n".repeat(35000);
    // Time both
    const start = Date.now();
    // Run every Ruby rule on each
    rb(sqlBomb);
    rb(shellBomb);
    // Both together well under 2 seconds
    expect(Date.now() - start).toBeLessThan(2000);
  });
});

describe("Gemfile and Gemfile.lock", () => {
  // Run the package-list rules on a Gemfile
  const gem = (content: string): ReadonlyArray<Finding> => dependencyRules.flatMap((r) => r.check({ path: "Gemfile", type: "web-manifest", content }));

  it("red: catches http sources, two global sources and unpinned git gems", () => {
    // A risky Gemfile
    const findings = gem("source \"http://rubygems.org\"\nsource \"https://gems.corp\" # private gems\ngem \"foo\", git: \"https://github.com/x/foo\"\n");
    // Plain http, two global sources, unpinned git
    expect(findings).toHaveLength(3);
  });

  it("blue: a normal Gemfile is clean", () => {
    // One https source, a private block, a pinned git gem
    expect(gem("source \"https://rubygems.org\"\nsource \"https://gems.corp\" do\n  gem \"priv\"\nend\ngem \"rails\", \"~> 7.1\"\ngem \"foo\", git: \"https://github.com/x/foo\", ref: \"3f2a9c1\"\n")).toHaveLength(0);
  });

  it("reads GEM specs from Gemfile.lock, drops platforms and skips GIT and PATH gems", () => {
    // A small lock file
    const lock = [
      "GIT", "  remote: https://github.com/x/forked", "  specs:", "    forked (0.1.0)",
      "", "PATH", "  remote: .", "  specs:", "    myapp (1.0.0)",
      "", "GEM", "  remote: https://rubygems.org/", "  specs:", "    nokogiri (1.13.10-x86_64-linux)", "      racc (~> 1.4)", "    rails (7.0.4)",
      "", "PLATFORMS", "  x86_64-linux",
    ].join("\n");
    // Read it
    const packages = extractLockedPackages([{ path: "Gemfile.lock", type: "web-manifest", content: lock }]);
    // Only the two rubygems.org gems, with plain versions
    expect(packages.map((p) => `${p.ecosystem}:${p.name}@${p.version}`)).toEqual(["RubyGems:nokogiri@1.13.10", "RubyGems:rails@7.0.4"]);
  });
});
