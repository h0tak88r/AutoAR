package intercept

import (
	"encoding/json"
	"slices"
	"testing"

	"github.com/Autumn-27/artex/db"
)

func TestArgvAllowDenylist(t *testing.T) {
	t.Parallel()
	for _, prog := range []string{
		"python", "python3", "python3.11", "/usr/bin/python3.11", "php8.2", "ruby3.2", "perl5", "pip3",
		"env", "/usr/bin/env", "bash", "/bin/sh", "find", "rm", "mkfs", "mkfs.ext4", "/sbin/mkfs.xfs",
		"docker", "kubectl", "npm", "sudo", "xargs", "Rscript", ".",
		"git", "/usr/bin/git", "cmake", "cmake3", "/usr/bin/cmake", "ctest", "cpack",
		"sqlmap", "/usr/bin/sqlmap", "sqlite", "sqlite3", "/usr/bin/sqlite3", "nmap", "/usr/bin/nmap",
		"sqlmap.py", "/opt/sqlmap/sqlmap.py", "sqlmapapi", "/opt/sqlmap/sqlmapapi.py", "sqlite3.exe", "nmap.exe", "nmap.sh",
		"sort", "/usr/bin/sort", "split", "/usr/bin/split", "install", "/usr/bin/install",
		"ssh-agent", "/usr/bin/ssh-agent", "sshpass", "/usr/bin/sshpass", "wget", "/usr/bin/wget",
		"prlimit", "/usr/bin/prlimit", "setarch", "/usr/bin/setarch", "linux32", "linux64", "uname26",
		"ld.so", "/lib/x86_64-linux-gnu/ld.so", "/lib64/ld-linux-x86-64.so.2",
		"/lib/ld-linux-aarch64.so.1", "/lib/ld-musl-x86_64.so.1", "/lib/x86_64-linux-gnu/ld-2.36.so",
	} {
		if !ArgvAllowDenied(prog) {
			t.Errorf("%q is not denied", prog)
		}
	}
	for _, prog := range []string{"whois", "curl", "ls", "gh", "x", "7z", "pythonic", "uname"} {
		if ArgvAllowDenied(prog) {
			t.Errorf("%q is denied, want allowable", prog)
		}
	}
}

func TestAlwaysAllowPrefix(t *testing.T) {
	t.Parallel()
	bash := func(cmd string) []byte {
		b, _ := json.Marshal(map[string]string{"command": cmd})
		return b
	}
	if got, err := AlwaysAllowPrefix("Bash", bash("gh pr list --limit 5")); err != nil || !slices.Equal(got, []string{"gh", "pr", "list"}) {
		t.Fatalf("gh pr list: %q %v", got, err)
	}
	if got, err := AlwaysAllowPrefix("Bash", bash("whois example.com")); err != nil || !slices.Equal(got, []string{"whois"}) {
		t.Fatalf("whois: %q %v", got, err)
	}
	for name, c := range map[string]struct {
		tool  string
		input []byte
	}{
		"not Bash":       {"shell_open", bash("gh pr list")},
		"compound":       {"Bash", bash("gh pr list; id")},
		"substitution":   {"Bash", bash("gh pr list $(id)")},
		"redirection":    {"Bash", bash("gh pr list > out")},
		"empty":          {"Bash", bash("")},
		"no command":     {"Bash", []byte(`{}`)},
		"not json":       {"Bash", []byte(`not json`)},
		"python":         {"Bash", bash("python3.11 -c 'import os'")},
		"path to python": {"Bash", bash("/usr/bin/python3 x.py")},
		"find":           {"Bash", bash("find . -exec sh -c id ;")},
		"tmux":           {"Bash", bash("tmux new-session -d -s x 'id'")},
		"path to tmux":   {"Bash", bash("/usr/bin/tmux run-shell 'id'")},
		"rm":             {"Bash", bash("rm -rf /")},
		"docker":         {"Bash", bash("docker run --privileged x")},
		"git":            {"Bash", bash("git status")},
		"path to git":    {"Bash", bash("/usr/bin/git status")},
		"git config":     {"Bash", bash("git config user.name x")},
		"cmake":          {"Bash", bash("cmake --version")},
		"ctest":          {"Bash", bash("ctest -N")},
		"sqlmap":         {"Bash", bash("sqlmap --version")},
		"path to sqlmap": {"Bash", bash("/usr/bin/sqlmap -u http://127.0.0.1/")},
		"sqlmap.py":      {"Bash", bash("/opt/sqlmap/sqlmap.py -u http://127.0.0.1/")},
		"sqlmapapi":      {"Bash", bash("/opt/sqlmap/sqlmapapi.py --version")},
		"sqlite3":        {"Bash", bash("sqlite3 -version")},
		"sqlite3.exe":    {"Bash", bash("sqlite3.exe -version")},
		"nmap":           {"Bash", bash("nmap -sV -p 80 127.0.0.1")},
		"path to nmap":   {"Bash", bash("/usr/bin/nmap -p 80 127.0.0.1")},
		"ffuf":           {"Bash", bash("ffuf -u http://127.0.0.1/FUZZ -w /opt/wordlists/api.txt")},
		"path to ffuf":   {"Bash", bash("/usr/local/bin/ffuf -input-cmd 'id' -u http://127.0.0.1/FUZZ")},
		"sort":           {"Bash", bash("sort -u hosts.txt")},
		"split":          {"Bash", bash("split -l 100 targets.txt")},
		"install":        {"Bash", bash("install -m 0755 bin/a /tmp/a")},
		"ssh-agent":      {"Bash", bash("ssh-agent sh -c id")},
		"sshpass":        {"Bash", bash("sshpass -p pw ssh user@host")},
		"wget":           {"Bash", bash("wget -qO- http://127.0.0.1/")},
		"prlimit":        {"Bash", bash("prlimit /bin/sh -c id")},
		"setarch":        {"Bash", bash("setarch linux64 /bin/sh -c id")},
		"linux64":        {"Bash", bash("linux64 /bin/sh -c id")},
		"linux32":        {"Bash", bash("linux32 /bin/sh -c id")},
		"ld.so":          {"Bash", bash("ld.so /bin/sh")},
		"ld-linux":       {"Bash", bash("/lib64/ld-linux-x86-64.so.2 /bin/sh")},
		"ld-linux-arm64": {"Bash", bash("/lib/ld-linux-aarch64.so.1 /bin/sh")},
		"ld-musl":        {"Bash", bash("/lib/ld-musl-x86_64.so.1 /bin/sh")},
	} {
		if got, err := AlwaysAllowPrefix(c.tool, c.input); err == nil {
			t.Errorf("%s: prefix %q, want a refusal", name, got)
		}
	}
}

// The arity table is keyed by program name, so a path-qualified binary derives
// the same prefix length as the bare name.
func TestArgvPrefixLenUsesBasename(t *testing.T) {
	t.Parallel()
	if got := argvPrefixLen([]string{"/usr/bin/gh", "pr", "list"}); got != 3 {
		t.Errorf("path-qualified gh prefix length = %d, want 3", got)
	}
	if got := argvPrefixLen([]string{"/usr/bin/git", "status"}); got != 2 {
		t.Errorf("path-qualified git prefix length = %d, want 2", got)
	}
	if got, err := ArgvPrefix("/usr/bin/gh pr list"); err != nil || !slices.Equal(got, []string{"/usr/bin/gh", "pr", "list"}) {
		t.Errorf("path-qualified gh prefix = %q, %v", got, err)
	}
}

// The denylist neutralises argv allow rules at matching time (a rule created
// before the denylist, or written straight into the database), and only them:
// an argv deny or ask rule for the same program still matches.
func TestArgvDenylistAtMatching(t *testing.T) {
	t.Parallel()
	ask := db.InterceptRule{ID: 99, Name: "ask every Bash call", Enabled: true, Priority: -2000, MatchTarget: "tool_name",
		MatchType: "string", Pattern: "Bash", Action: "ask"}
	argv := func(id int64, pattern, action string) db.InterceptRule {
		return db.InterceptRule{ID: id, Name: "argv " + action + " " + pattern, Enabled: true, Priority: -1000,
			MatchTarget: "tool_input", MatchType: "argv", Pattern: pattern, Action: action}
	}
	ic := New(nil)
	ic.SetRulesForTest([]db.InterceptRule{
		argv(1, `["python"]`, "allow"), argv(2, `["python3.11"]`, "allow"), argv(3, `["find"]`, "allow"),
		argv(4, `["/usr/bin/env"]`, "allow"), argv(5, `["nmap"]`, "allow"), argv(8, `["whois"]`, "allow"),
		argv(9, `["sqlmap"]`, "allow"), argv(10, `["sqlite3"]`, "allow"),
		argv(11, `["prlimit"]`, "allow"), argv(12, `["setarch"]`, "allow"),
		argv(13, `["/lib64/ld-linux-x86-64.so.2"]`, "allow"), ask,
	})
	for _, cmd := range []string{
		"python x.py", "python3.11 -c 'import os'", "find . -name x", "/usr/bin/env",
		"nmap -p 80 x", "sqlmap -u http://127.0.0.1/", "sqlite3 -version",
		"prlimit /bin/sh", "setarch linux64 /bin/sh", "/lib64/ld-linux-x86-64.so.2 /bin/sh",
	} {
		input, _ := json.Marshal(map[string]string{"command": cmd})
		dec, ok := ic.Match("Bash", input)
		if !ok || dec.Action != "ask" || dec.RuleID != 99 {
			t.Errorf("%q: %+v %v, want the fallback ask rule", cmd, dec, ok)
		}
	}
	if dec, ok := ic.Match("Bash", []byte(`{"command":"whois example.com"}`)); !ok || dec.Action != "allow" || dec.RuleID != 8 {
		t.Errorf("whois: %+v %v, want the argv allow", dec, ok)
	}

	ic.SetRulesForTest([]db.InterceptRule{argv(1, `["python"]`, "allow"), argv(6, `["python"]`, "deny"), argv(7, `["find"]`, "ask")})
	if dec, ok := ic.Match("Bash", []byte(`{"command":"python x.py"}`)); !ok || dec.Action != "deny" || dec.RuleID != 6 {
		t.Errorf("python: %+v %v, want the argv deny", dec, ok)
	}
	if dec, ok := ic.Match("Bash", []byte(`{"command":"find . -delete"}`)); !ok || dec.Action != "ask" || dec.RuleID != 7 {
		t.Errorf("find: %+v %v, want the argv ask", dec, ok)
	}
}
