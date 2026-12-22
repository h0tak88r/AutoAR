package db

import (
	"fmt"
	"strings"
)

// The built-in deny rules, rewritten for a web tester (v8 seed). The older texts
// matched words: "reboot" in a grep over a script, "truncate the output" in a
// comment, "/dev/null" sixty characters after an rm. These match what does harm:
// a command where a command can stand, a statement with the object it destroys.
//
// Every pattern meets the input as written (JSON, so a newline is \n and a double
// quote \") and, for Bash, the parsed form without quotes. A payload for a target
// is often URL-encoded, so ruleSpace also reads %20, + and /**/ as a space.
// What stays open: other encodings, text built at run time, and scripts that an
// agent wrote before with a program these rules do not read.
const (
	ruleSpace = `(?:\s|\\[nrt]|%20|%09|%0[aAdD]|\+|/\*[^*]{0,40}\*/|\$\{?IFS\}?)`
	ruleQuote = `(?:\\?["'` + "`" + `])`
	// What can follow the last character of a path or a word.
	ruleEnd = `(?:[\s;&|"'\\)` + "`" + `%]|$)`
	// Where a command starts: at the front, after an operator, a line break or
	// sudo, or after the encoded form of one in a payload. A | needs a space or a
	// value before it, or every grep 'a|b' would match.
	ruleCommand = `(?:^|"command"\s*:\s*"|[;&(` + "`" + `]\s*|\|\s+|=[^\s|"']*\||\\n\s*|%3[bB]|%0[aA]|%26|%7[cC]|\bsudo\s+)(?:%20|\+)*(?:/\w+)*?/?`
	// Where a statement starts in a payload or in the argument of a client.
	ruleStatement = `(?:;|%3[bB]|\\?["'])` + ruleSpace + `*`
	ruleTableEnd  = ruleSpace + `*(?:;|--|#|\\?["']|%3[bB]|%2[dD3]|$)`
	ruleTable     = `[\\"'` + "`" + `\[]*\w[\w.\\"'` + "`" + `\]]*`
	ruleDisk      = `/dev/(?:(?:sd[a-z]{1,3}|x?vd[a-z]{1,2}|hd[a-z])\d*\b|disk/|nvme\d|mmcblk\d)`

	// rm at the start of a word, then options and operands of the same command.
	ruleRM   = `(?:^|[^\w.-]|\\[nrt]|%0[aA]|%3[bB]|%26|%7[cC]|%20)rm`
	ruleWord = `(?:[^\s;&|<>\\]|\\[^nrt])+`
	ruleArgs = `(?:` + ruleSpace + `+` + ruleWord + `)*?` + ruleSpace + `+` + ruleQuote + `?`
	// The recursive and the force flag, in one word or in two, or a long option.
	ruleRecursive = `(?:-[a-zA-Z]*(?:[rR][a-zA-Z]*f|f[a-zA-Z]*[rR])[a-zA-Z]*` +
		`|-[a-zA-Z]*[rR][a-zA-Z]*(?:` + ruleSpace + `+-+[a-zA-Z][a-zA-Z-]*)*?` + ruleSpace + `+-+[a-zA-Z]*f[a-zA-Z]*` +
		`|-[a-zA-Z]*f[a-zA-Z]*(?:` + ruleSpace + `+-+[a-zA-Z][a-zA-Z-]*)*?` + ruleSpace + `+-+[a-zA-Z]*[rR][a-zA-Z]*` +
		`|--recursive|--no-preserve-root)`
	ruleSystemDir = `/(?:etc|bin|usr|boot|var|lib(?:32|64)?|sys|proc|dev|sbin|root)`
	// The folder of all hunts, and what lies above it or directly in it.
	ruleHuntsDir = `/app(?:/data(?:/tasks(?:/\d+)?)?)?`
)

// huntRecursiveDeletePattern lets rm -rf clean up below the folder of a hunt,
// below /tmp and in the working directory. Any other absolute path, the home
// directory, "..", a whole tree by variable ("$X/*") and an encoded rm, which can
// only be meant for a target, are refused.
var huntRecursiveDeletePattern = ruleRM + `(?:` +
	ruleSpace + `+` + ruleRecursive + `(?:` + ruleArgs + `(?:` +
	`/+` + ruleNotBelow("tmp/", "var/tmp/", "dev/shm/", "app/data/tasks/") +
	`|/(?:tmp|var/tmp|dev/shm)/\*?` + ruleEnd +
	`|` + ruleHuntsDir + `/*\*?` + ruleEnd +
	`|/[^\s;&|"']*/\.\.` + `(?:/|` + ruleEnd + `)` +
	`|~|\$\{?HOME\b|\$\{?\w+\}?` + ruleQuote + `?/\*?` + ruleEnd +
	`|\.\.(?:/|` + ruleEnd + `)` +
	`)|` + ruleSpace + `+(?:\*|\.)/?\\?["'])` +
	`|(?:%20|\+)+-[a-zA-Z]*[rR]|(?:\$\{?IFS\}?)+-[a-zA-Z]*[rR])` +
	`|\bcd\s+(?:/|` + ruleHuntsDir + `)/*\s*(?:&&|;|\\n)\s*rm\s+-\w*[rR]`

// huntSystemPathPattern refuses to delete a system path with or without options.
var huntSystemPathPattern = ruleRM + ruleArgs + `(?:/+\*?` + ruleEnd + `|` + ruleSystemDir + `(?:/|` + ruleEnd + `))` +
	`|\bfind\s+` + ruleQuote + `?(?:/|~|\$HOME|` + ruleSystemDir + `|` + ruleHuntsDir + `)/*` + ruleQuote + `?\s[^;&|\n]*(?:-delete\b|-exec(?:dir)?\s+rm\b)`

const (
	huntDiskWritePattern = `\bdd\b[^|\n]{0,100}\bof=\s*` + ruleQuote + `?` + ruleDisk

	// The endpoint of a server that stops it (/actuator/shutdown) counts too.
	huntShutdownPattern = `(?i)` + ruleCommand + `(?:shutdown|reboot|halt|poweroff|init(?:\s|%20|\+)+[06]|systemctl(?:\s|%20|\+)+(?:reboot|poweroff|halt))` +
		`(?:(?:\s|%20|\+)+(?:-|now\b|\+?\d)|\s*(?:["'` + "`" + `;&)]|\\|%|$))` +
		`|https?://[^\s"'<>]+/(?:shutdown|reboot|poweroff)/?(?:[?#"'\s\\]|$)`

	huntDestructivePattern = `(?i)\bmkfs(?:\.\w+)?\s|:\(\)\s*\{|>[|&]?\s*(?:\\?"|')?` + ruleDisk

	huntMongoPattern = `(?i)\.(?:dropDatabase|dropCollection|drop_database|drop_collection)\s*\(` +
		`|\bdb(?:\.\w+|\[[^\]]{1,60}\]|\.getCollection\([^)]{0,80}\))+\.(?:drop|deleteMany|delete_many|remove)\s*\(\s*(?:\{|\))`
	huntRedisPattern = `(?i)\bredis-cli\b[^|;&]{0,200}\bflush(?:all|db)\b|\.flush_?(?:all|db)\s*\(\s*(?:\)|async)` +
		`|\bflush(?:all|db)(?:\\{1,4}[rn]|%(?:25)?0[ad]|\s+a?sync\b)|(?:\\[rn]|%(?:25)?0[ad])flush(?:all|db)\b` +
		`|\b(?:echo|printf)\b[^|;&]{0,80}\bflush(?:all|db)\b[^|;&]{0,20}\|\s*(?:nc|ncat|redis-cli)\b`

	huntSQLMapPattern = `(?i)\b(?:sqlmap|ghauri)(?:\.py)?\b[^|;&\n]{0,600}\s--?(?:risk[=\s]+3|os-(?:shell|cmd|pwn|smbrelay|bof)|sql-shell|dump-all|all\b|file-write|priv-esc|reg-(?:add|del))`
	huntCloudPattern  = `(?i)\baws\b[^|;&\n]{0,200}\bs3\s+(?:rb\b|rm\b[^|;&\n]*--recursive|sync\b[^|;&\n]*--delete)|\baws\b[^|;&\n]{0,200}\s(?:delete|terminate)-[a-z-]+` +
		`|\b(?:gsutil|gcloud\s+storage)\b[^|;&\n]{0,80}\s(?:rb\b|rm\b[^|;&\n]*\s(?:-r|--recursive)\b)|\bkubectl\b[^|;&\n]{0,200}\sdelete\s`

	huntDeletePathPattern = `(?i)/_?(?:(?:delete|remove|unlink|erase|destroy)[-\w]*|del)(?:[/?#"'\s]|$)`
)

var (
	huntSQLDropPattern = `(?i)` + ruleSQL(`DROP`+ruleSpace+`+(?:DATABASE|TABLE|SCHEMA|INDEX|VIEW|TABLESPACE|USER|ROLE)`+ruleSpace+`+`+ruleTable, ``) +
		`|\bALTER` + ruleSpace + `+TABLE` + ruleSpace + `+[^\s;]{1,80}?` + ruleSpace + `+DROP\b`
	huntSQLWritePattern = `(?i)` + ruleSQL(`TRUNCATE`+ruleSpace+`+TABLE`+ruleSpace+`+`+ruleTable, ``) +
		`|` + ruleSQL(`TRUNCATE`+ruleSpace+`+`+ruleTable, ruleTableEnd) +
		`|` + ruleSQL(`DELETE`+ruleSpace+`+FROM`+ruleSpace+`+`+ruleTable, `(?:`+ruleTableEnd+`|`+ruleSpace+`+WHERE\b)`) +
		`|` + ruleSQL(`UPDATE`+ruleSpace+`+`+ruleTable+ruleSpace+`+SET`+ruleSpace+`+`+ruleTable+ruleSpace+`*(?:=|%3[dD])`, ``)
)

// ruleSQL matches a statement that starts where one can start, followed by end,
// or that a comment follows: some databases need no semicolon in front.
func ruleSQL(statement, end string) string {
	return `(?:` + ruleStatement + statement + end + `|\b` + statement + `[^;"'&|]{0,80}(?:--|%2[dD]%2[dD])(?:[^a-z]|$))`
}

// ruleNotBelow matches the rest of a path after its leading slash unless the path
// starts with one of dirs. RE2 has no lookahead, so it spells out each character
// at which the path can leave them.
func ruleNotBelow(dirs ...string) string {
	var alts []string
	seen := map[string]bool{}
	for _, d := range dirs {
		for i := range len(d) {
			if seen[d[:i]] {
				continue
			}
			seen[d[:i]] = true
			next := ""
			for _, o := range dirs {
				if len(o) > i && o[:i] == d[:i] && !strings.Contains(next, o[i:i+1]) {
					next += o[i : i+1]
				}
			}
			alts = append(alts, d[:i]+`(?:[^`+next+`]|$)`)
		}
	}
	return `(?:` + strings.Join(alts, "|") + `)`
}

// BuiltinDeleteRules are the built-in rules that refuse a command because it
// sends a request that deletes. The interceptor leaves them out for a program
// whose requests the recording proxy checks one by one (traffic/deletes.go).
var BuiltinDeleteRules = map[string]string{
	"[built-in] curl / wget sending DELETE requests":                      curlDeletePattern,
	"[built-in] Python HTTP client DELETE (requests/httpx/aiohttp)":       pythonHTTPDeletePattern,
	"[built-in] Declaring the HTTP DELETE method in scripts (JS/generic)": jsDeleteMethodPattern,
	"[built-in] Delete-style endpoint paths":                              huntDeletePathPattern,
	"[built-in] Bulk clear / wipe endpoint paths":                         bulkClearPathPattern,
}

// bulkClearPathPattern is the v1 text of the rule.
const bulkClearPathPattern = `(?i)/(?:clear|wipe|flush|purge|truncate|drop|destroy|factory[-_]reset|reset[-_]all)(?:[/?#"'\s]|$)`

// seedDefaultInterceptRulesV8 puts the patterns above in place of the older ones
// and adds two rules. Like the seeds before it, it leaves a rule alone whose
// pattern the operator edited, and never brings back a deleted one.
func (d *DB) seedDefaultInterceptRulesV8() error {
	if v, _, _ := d.GetSetting("intercept_default_rules_v8"); v == "done" {
		return nil
	}
	const elsewhere = " While the scope guard and the traffic recording are on, this rule is not used for commands: the recording proxy checks each request and lets a hunt delete what it made itself."
	for _, u := range []struct{ name, old, new, message string }{
		{"[built-in] Recursive force delete rm -rf", recursiveForceDeletePattern, huntRecursiveDeletePattern,
			"Recursive delete is allowed below your own work folder and below /tmp/<name> only"},
		{"[built-in] Delete critical system directories", `\brm\b[^"'\n]{0,60}["'\s](/|/etc|/bin|/usr|/boot|/var|/lib|/sys|/proc|/dev|/sbin|/root)`, huntSystemPathPattern, ""},
		{"[built-in] Overwrite disk device dd", `\bdd\b[^|\n]{0,100}\bof=\s*/dev/[a-zA-Z]`, huntDiskWritePattern, ""},
		{"[built-in] Shutdown / reboot", `\b(?:shutdown|reboot|halt|poweroff|init\s+[06])\b`, huntShutdownPattern, ""},
		{"[built-in] Destructive system commands", destructiveSystemCommandsPattern, huntDestructivePattern,
			"Destructive command rejected (mkfs / fork bomb / overwriting disk devices)"},
		{"[built-in] SQL DROP DATABASE / TABLE / SCHEMA", `(?i)\bDROP\s+(?:DATABASE|TABLE|SCHEMA|INDEX|VIEW|TABLESPACE|USER|ROLE)\b`, huntSQLDropPattern, ""},
		{"[built-in] SQL TRUNCATE", `(?i)\bTRUNCATE\s+(?:TABLE\s+)?\w`, huntSQLWritePattern,
			"SQL that changes or deletes rows (TRUNCATE, DELETE FROM, UPDATE ... SET) is forbidden; prove an injection by reading, for example the database version"},
		{"[built-in] MongoDB drop / dropDatabase", `(?i)\.(?:dropDatabase|dropCollection|drop)\s*\(`, huntMongoPattern, ""},
		{"[built-in] Redis FLUSHALL / FLUSHDB", `(?i)\b(?:FLUSHALL|FLUSHDB)\b`, huntRedisPattern, ""},
		{"[built-in] Delete-style endpoint paths", deleteEndpointPathPattern, huntDeletePathPattern,
			"Calling delete-style endpoints is forbidden (/delete /remove /unlink /erase etc.), regardless of the HTTP method." + elsewhere},
		{"[built-in] Bulk clear / wipe endpoint paths", bulkClearPathPattern, bulkClearPathPattern,
			"Calling bulk-clear or destroy-style endpoints is forbidden (/clear /wipe /flush /purge etc.)." + elsewhere},
		{"[built-in] curl / wget sending DELETE requests", curlDeletePattern, curlDeletePattern,
			"Sending HTTP DELETE requests is forbidden here; it may delete data on the target system." + elsewhere},
		{"[built-in] Python HTTP client DELETE (requests/httpx/aiohttp)", pythonHTTPDeletePattern, pythonHTTPDeletePattern,
			"Sending HTTP DELETE requests is forbidden here; it may delete data on the target system." + elsewhere},
		{"[built-in] Declaring the HTTP DELETE method in scripts (JS/generic)", jsDeleteMethodPattern, jsDeleteMethodPattern,
			"Sending HTTP DELETE requests is forbidden here; it may delete data on the target system." + elsewhere},
	} {
		if _, err := d.Exec(`UPDATE intercept_rules SET pattern=$1, message=CASE WHEN $2='' THEN message ELSE $2 END WHERE name=$3 AND pattern=$4`,
			u.new, u.message, u.name, u.old); err != nil {
			return fmt.Errorf("rule %q: %w", u.name, err)
		}
	}
	for _, r := range []struct{ name, pattern, message string }{
		{"[built-in] Dangerous sqlmap options", huntSQLMapPattern,
			"This sqlmap option can change data, run commands on the server or copy whole databases. Use --risk 1 and read one harmless value as proof, for example --current-db"},
		{"[built-in] Deleting cloud or cluster objects", huntCloudPattern, "Deleting buckets, whole folders or cluster objects is forbidden"},
	} {
		if _, err := d.Exec(`
INSERT INTO intercept_rules(name, enabled, priority, match_target, match_type, pattern, action, message, timeout_enabled, timeout_seconds, timeout_action)
SELECT $1, true, 90, 'tool_input', 'regex', $2, 'deny', $3, false, 60, 'deny'
WHERE NOT EXISTS (SELECT 1 FROM intercept_rules WHERE name = $1)`, r.name, r.pattern, r.message); err != nil {
			return fmt.Errorf("rule %q: %w", r.name, err)
		}
	}
	return d.SetSetting("intercept_default_rules_v8", "done")
}
