package db

import "fmt"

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
// the default. -I (--ignore-installed) is not an index flag.
var artifactPackageInstallPattern = artifactLoaderPattern(
	`(?:` +
		`(?:\\[nrt]|\b)pip3?\s+install\b.{0,240}?(?:\./|\.\.\\|git\+|~/?|(?-i:(?:--index-url|--extra-index-url|--find-links|(?:^|[\s\\])-i(?:[\s=]|https?://))))|` +
		`(?:\\[nrt]|\b)npm\s+ci\b|(?:\\[nrt]|\b)npm\s+install\b.{0,120}?(?-i:--registry\b)` +
		`)`,
)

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
