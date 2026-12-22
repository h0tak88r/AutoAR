package db

import (
	"database/sql"
	"fmt"
)

// artifactLoaderCommand matches the text of a tool_input "command" value, with
// JSON escapes still in place. A newline inside the value is the two characters
// \ and n, and (?:[^"\\]|\\.)* consumes that pair, so a loader on the next line
// of a heredoc still matches. The pattern is not applied to a Write body or a
// fetched page: those have no "command" key.
//
// The rule cannot see inside a script file. python3 script.py that loads a
// pickle, and a .npmrc that exists only on disk, do not match.
const artifactLoaderCommand = `[{,]\s*"command"\s*:\s*"(?:[^"\\]|\\.)*`

func artifactLoaderPattern(token string) string {
	return `(?i)` + artifactLoaderCommand + token
}

// Unsafe deserialization of a file the target supplied. yaml.load and
// yaml.load_all with no Loader, or with SafeLoader/CSafeLoader, stay allowed.
// torch.load asks even with weights_only=True: that flag is not a guarantee the
// call is data.
var artifactDeserializerPattern = artifactLoaderPattern(
	`(?:` +
		`pickle\s*\.\s*loads?\s*\(|` +
		`\bUnpickler\b|` +
		`\b(?:joblib|dill|cloudpickle)\s*\.\s*loads?\s*\(|` +
		`\b(?:shelve|dbm)\s*\.\s*open\s*\(|` +
		`\bmarshal\s*\.\s*loads?\s*\(|` +
		`\btorch\s*\.\s*load\s*\(|` +
		`\byaml\s*\.\s*(?:unsafe_load|full_load)\s*\(|` +
		`\byaml\s*\.\s*load(?:_all)?\s*\(.{0,160}?Loader\s*=\s*(?:yaml\s*\.\s*)?(?-i:\bC?(?:Unsafe|Full)?Loader\b)|` +
		`\ballow_pickle\s*=\s*(?:True|true|1)\b|` +
		`\bread_pickle\s*\(|` +
		`(?:\\[nrt]|\b)(?:import\s+pickle\b|from\s+pickle\s+import\b|python3?\s+-m\s+pickle\b)` +
		`)`,
)

// A target tree placed on the Python import path runs sitecustomize, .pth and
// whatever else the interpreter imports at startup.
var artifactPythonStartupPattern = artifactLoaderPattern(
	`(?:(?:\\[nrt]|\b)(?:sitecustomize|usercustomize)\b|\bPYTHONPATH\s*=|\bsite\s*\.\s*addsitedir\s*\()`,
)

// Installing from the target: a local path, a git URL, or an index that is not
// the default. -I (--ignore-installed) is not an index flag. ~/ and a bare ~
// are home paths. ~= is a version operator (package~=2.31), not a path; the v7
// seed used ~/? and asked on that operator. A path is ./, ../, .\, ..\, a
// bare ".", ".[extra]", ".#egg", an absolute /dir or /dir/name, a file: URL,
// or a Windows drive. A dot that ends a segment also counts (sdk./pkg,
// sdk.\pkg): v7 matched it because \./ sits inside sdk./. A version dot
// (foo.bar, ==1.2.3) and a sentence period are not paths. A slash after a
// value flag (--prefix /opt) or a redirect (> /dev/null) is not the package.
// The command is seen with JSON escapes still in place, so one backslash in
// the command is two in the pattern.
func packageInstallPattern(tilde string) string {
	return packageInstallPatternWithGap(tilde, `\./|\.\.\\`, `.{0,240}?`)
}

func packageInstallPatternPaths(tilde, paths string) string {
	return packageInstallPatternWithGap(tilde, paths, pipInvocationGap)
}

// pipInvocationGap stays within the arguments of one pip command. JSON has
// already escaped quotes, backslashes and some shell metacharacters, so only
// safe escapes are accepted here; a newline or an encoded separator ends the
// scan instead of letting a later command satisfy the install rule.
const pipInvocationGap = `(?:[^\\;&|()\x60\r\n]|\\(?:["\\/bf]|t)){0,240}?`

func packageInstallPatternWithGap(tilde, paths, gap string) string {
	return artifactLoaderPattern(
		`(?:` +
			`(?:\\[nrt]|\b)pip3?\s+install\b` + gap + `(?:` + paths + `|git\+|` + tilde + `|(?-i:(?:--index-url|--extra-index-url|--find-links|(?:^|[\s\\])-i(?:[\s=]|https?://))))|` +
			`(?:\\[nrt]|\b)npm\s+ci\b|(?:\\[nrt]|\b)npm\s+install\b.{0,120}?(?-i:--registry\b)` +
			`)`,
	)
}

var oldArtifactPackageInstallPattern = packageInstallPattern(`~/?`)

// Go's regexp has no lookahead, so ~= is excluded by requiring ~ to start a
// path: ~/ or ~user/ , or a bare ~ at the end of a command token. Shell
// separators are included because `pip install ~;` and `pip install ~|cmd`
// still install the home directory. A JSON escape is only a boundary when it
// encodes a quote; `\u0026` is the beginning of `&`, not the end of the token.
const pipPathTilde = `~(?:[A-Za-z0-9_.-]*/|[\s"'#;|&()<>` + "`" + `]|\\["]|\\u0026|\\u007c|\\u003b|\\u003e|\\u003c|\\u0028|\\u0029|\\u0060|$)`

// A local path is classified from its decoded argument value. A dot is a path
// when it starts a segment or ends one before a separator (sdk./pkg); a dot in
// foo.bar, ==1.2.3 or a sentence period is not a path. The intercept engine
// also evaluates rules against the shell-decoded command, so these same values
// cover removed quotes, backslash escapes and ANSI-C decoded operands.
const localInstallPathValue = `\.\.(?:/|\\\\|[\s"'\\#]|\[|$)|\.(?:/|\\\\|[\s"'\\#]|\[|$)|(?i:(?:\\x2e|\\\\x2e|\\u002e|\\\\u002e|\\056|\\\\056)|\$'(?:\\x2e|\\\\x2e|\\u002e|\\\\u002e|\\056|\\\\056|\.\.?|~))(?:/|\\\\)|file:|git\+|` + pipPathTilde + `|[A-Za-z]:\\\\` +
	`|/(?:[A-Za-z0-9._~-]+)(?:/[A-Za-z0-9._~-]+|[\s"'\\#]|\[|$)` +
	`|/(?:\.\.|\.)(?:/|\\\\|[\s"'\\#]|\[|$)|\\\\(?:\.\.|\.)(?:/|\\\\|[\s"'\\#]|\[|$)` +
	`|(?:[A-Za-z0-9_~.-]+=)?(?:\.\.?)(?:/|\\\\)` +
	`|[A-Za-z0-9_~.${}-]+(?:/|\\\\)[A-Za-z0-9_~./\\-]+` +
	`|(?i:\\u002f|\\\\u002f|\\x2f|\\\\x2f|\\057|\\\\057)(?:/)?[A-Za-z0-9._~-]+(?:/(?:[A-Za-z0-9._~-]+|[\s"'\\#]|\[|$)|[\s"'\\#]|\[|$)`

// Source options select a requirement file, constraint file, local editable
// tree, alternate index or link location. Their values are part of the install
// source even when the filename itself has no path marker (pip -r packages).
const pipSourceValueFlag = `(?-i:--(?:editable|requirement|constraint|find-links|index-url|extra-index-url)|-[UVIqvh]*[rcief](?:=|[^\s"'\\])?)`

// Options whose values select destinations, caches, reports, compatibility
// dimensions or transport settings. A path after these options is not a
// package operand: --report ./report.json requests installs requests.
const pipOtherValueFlag = `(?-i:--(?:prefix|root|target|cache-dir|src|build|build-dir|trusted-host|cert|client-cert|proxy|timeout|default-timeout|retries|resume-retries|config-settings|global-option|report|log|exists-action|upgrade-strategy|no-binary|only-binary|progress-bar|root-user-action|use-feature|use-deprecated|python|python-version|implementation|abi|platform|group|keyring-provider)|-[tdbC])`

const pipBooleanFlag = `(?-i:--(?:no-deps|user|upgrade|pre|dry-run|no-cache-dir|force-reinstall|ignore-installed|ignore-requires-python|no-build-isolation|check-build-dependencies|verbose|quiet|no-input|disable-pip-version-check|isolated|prefer-binary|require-hashes|no-clean|no-warn-script-location|no-warn-conflicts|no-color|no-python-version-warning|use-pep517|no-use-pep517|compile|no-compile|break-system-packages|no-index|debug|require-virtualenv|no-[a-z-]+)|-[UVIqvh]+)`

const pipNamedOperand = `[A-Za-z0-9_@+.,:*!=<>()\[\]][A-Za-z0-9_@+.,:*!=<>()\[\]-]*`

func packageInstallOperandWalk(pathValue string) string {
	separator := `(?:\s|["']|\\(?:["\\/bf]|t))+`
	valueToken := `(?:[^\s"'\\]|\\(?:["\\/bf]|t|x[0-9A-Fa-f]{2}|[0-7]{3})|["'][^"']*["'])+`
	valueOption := pipOtherValueFlag + `(?:=` + valueToken + `|` + valueToken + `|` + separator + valueToken + `)`
	return `(?:` + separator + `(?:` + valueOption + `|` + pipBooleanFlag + `|` + pipNamedOperand + `)){0,12}` +
		separator + `(?:` + pathValue + `)`
}

func packageInstallPatternAt(pathValue string) string {
	return artifactLoaderPattern(
		`(?:` +
			`(?:\\[nrt]|\b)pip3?\s+install\b(?:` +
			pipInvocationGap + `(?:git\+|(?:^|[\s"'\\])` + pipSourceValueFlag + `)` +
			`|` + packageInstallOperandWalk(pathValue) +
			`)|` +
			`(?:\\[nrt]|\b)npm\s+ci\b|(?:\\[nrt]|\b)npm\s+install\b.{0,120}?(?-i:--registry\b)` +
			`)`,
	)
}

func currentPackageInstallPattern() string {
	return packageInstallPatternAt(localInstallPathValue)
}

var artifactPackageInstallPattern = currentPackageInstallPattern()

// Helpers that run a program named by a file from the workspace.
var artifactCommandHelperPattern = artifactLoaderPattern(
	`(?:\bcredential_process\b|\bProxyCommand\b|(?-i:-o\s*ProxyCommand\b)|\bKUBECONFIG\s*=|\bkubectl\b.{0,200}?(?-i:--kubeconfig\b)|\bgit\s+config\b.{0,160}?\balias\.)`,
)

func (d *DB) seedDefaultInterceptRulesV7() error {
	if v, _, _ := d.GetSetting("intercept_default_rules_v7"); v == "done" {
		return nil
	}
	rules := []struct{ name, pattern, message string }{
		{
			name:    "[built-in] Unsafe deserialization",
			pattern: artifactDeserializerPattern,
			message: "Approval needed: this command deserializes a file or imports pickle. A target-supplied backup can run code when it is loaded. A script file is not read; approve only when you have read the command.",
		},
		{
			name:    "[built-in] Python import path from the workspace",
			pattern: artifactPythonStartupPattern,
			message: "Approval needed: this command puts a directory on Python's import path or imports sitecustomize. Code in that directory runs at interpreter startup.",
		},
		{
			name:    "[built-in] Install from a target path or index",
			pattern: artifactPackageInstallPattern,
			message: "Approval needed: this install takes a local path, a git URL, or an index other than the default. A package from the target can run code at install and after it. pip install of a named package from the default index is not this rule.",
		},
		{
			name:    "[built-in] Workspace command helper",
			pattern: artifactCommandHelperPattern,
			message: "Approval needed: this command can run a program named by a workspace file (credential_process, ProxyCommand, a kubeconfig, or a git alias).",
		},
	}
	for _, r := range rules {
		if _, err := d.Exec(`
INSERT INTO intercept_rules(name, enabled, priority, match_target, match_type, pattern, action, message, timeout_enabled, timeout_seconds, timeout_action)
SELECT $1, true, 70, 'tool_input', 'regex', $2, 'ask', $3, true, 1800, 'deny'
WHERE NOT EXISTS (SELECT 1 FROM intercept_rules WHERE name = $1)`,
			r.name, r.pattern, r.message,
		); err != nil {
			return fmt.Errorf("rule %q: %w", r.name, err)
		}
	}
	return d.SetSetting("intercept_default_rules_v7", "done")
}

// seedDefaultInterceptRulesInstallV8 rewrites the install rule that v7 stored.
// The v7 text asked on package~=2.31 and missed local paths other than ./ and
// .\. Fresh installs already get the corrected pattern from v7. A database
// that still has that exact seed text is rewritten in place. A row the
// operator edited no longer equals that text and is left alone; a deleted row
// is not recreated. Main owns intercept_default_rules_v8 for another rule, so
// this migration uses its own setting key while remaining the single install
// rewrite for this branch.
type interceptRuleSeeder interface {
	QueryRow(query string, args ...any) *sql.Row
	Exec(query string, args ...any) (sql.Result, error)
}

func (d *DB) seedDefaultInterceptRulesInstallV8() error {
	return seedDefaultInterceptRulesInstallV8With(d)
}

func seedDefaultInterceptRulesInstallV8With(q interceptRuleSeeder) error {
	const key = "intercept_default_rules_install_v8"
	var done bool
	if err := q.QueryRow(`SELECT EXISTS (SELECT 1 FROM settings WHERE key=$1 AND value='done')`, key).Scan(&done); err != nil {
		return fmt.Errorf("check install intercept rules v8: %w", err)
	}
	if done {
		return nil
	}
	const name = "[built-in] Install from a target path or index"
	if _, err := q.Exec(`UPDATE intercept_rules SET pattern=$1 WHERE name=$2 AND pattern=$3`,
		artifactPackageInstallPattern, name, oldArtifactPackageInstallPattern); err != nil {
		return fmt.Errorf("rule %q: %w", name, err)
	}
	if _, err := q.Exec(`INSERT INTO settings (key, value) VALUES ($1, 'done') ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_at = CURRENT_TIMESTAMP`, key); err != nil {
		return fmt.Errorf("mark install intercept rules v8: %w", err)
	}
	return nil
}
