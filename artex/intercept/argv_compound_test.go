package intercept

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

func bashInput(cmd string) []byte {
	b, _ := json.Marshal(map[string]string{"command": cmd})
	return b
}

func matchSingleArgvRule(action, pattern, toolName string, input []byte) (Decision, bool) {
	ic := New(nil)
	ic.SetRulesForTest([]db.InterceptRule{{
		ID:          1,
		Name:        action + " " + pattern,
		Enabled:     true,
		Priority:    100,
		MatchTarget: "tool_input",
		MatchType:   "argv",
		Pattern:     pattern,
		Action:      action,
	}})
	return ic.Match(toolName, input)
}

func TestArgvDenyAndAskCompoundAndWrapped(t *testing.T) {
	t.Parallel()
	nmapShouldMatch := []struct {
		name string
		cmd  string
	}{
		{"plain", "nmap -p 80 x"},
		{"command wrapper", "command nmap -p 80 x"},
		{"command double dash", "command -- nmap -p 80 x"},
		{"command -p", "command -p nmap -p 80 x"},
		{"path qualified", "/usr/bin/nmap -p 80 x"},
		{"sudo", "sudo nmap -p 80 x"},
		{"sudo with flags and assign", "sudo -u root -n FOO=1 nmap -p 80 x"},
		{"doas", "doas -u root nmap -p 80 x"},
		{"env with assign", "env FOO=1 nmap -p 80 x"},
		{"env with flags", "env -i -u HOME -C /tmp -S arg FOO=1 nmap -p 80 x"},
		{"env with expansion in assign", "env FOO=$(id) nmap -p 80 x"},
		{"env -S separate", "env -S 'nmap -p 80 x'"},
		{"env -S attached", "env -S'nmap -p 80 x'"},
		{"env --split-string equals", "env --split-string='nmap -p 80 x'"},
		{"env --split-string separate", "env --split-string 'nmap -p 80 x'"},
		{"env -S with env flags", "env -S '-i FOO=1 nmap -p 80 x'"},
		{"timeout", "timeout 30 nmap -p 80 x"},
		{"timeout with flags", "timeout -k 5 -s KILL 30 nmap -p 80 x"},
		{"nohup", "nohup nmap -p 80 x"},
		{"setsid", "setsid -f nmap -p 80 x"},
		{"stdbuf", "stdbuf -oL -eL nmap -p 80 x"},
		{"nice -n", "nice -n 10 nmap -p 80 x"},
		{"nice numeric flag", "nice -10 nmap -p 80 x"},
		{"ionice", "ionice -c 3 nmap -p 80 x"},
		{"taskset", "taskset -c 0-1 nmap -p 80 x"},
		{"chrt", "chrt -f 50 nmap -p 80 x"},
		{"watch", "watch -n 5 nmap -p 80 x"},
		{"watch -d permanent", "watch -d permanent nmap -p 80 x"},
		{"watch -x exec mode", "watch -x nmap -p 80 x"},
		{"watch -- quoted shell string", "watch -- 'nmap -p 80 x'"},
		{"watch -n -x does not treat -x as exec", "watch -n -x 'nmap -p 80 x'"},
		{"watch quoted shell string", "watch -n 5 'nmap -p 80 x'"},
		{"watch compound quoted string", `watch "echo ok; nmap -p 80 x"`},
		{"watch compound escaped semicolon", `watch echo ok \; nmap -p 80 x`},
		{"flock", "flock -n /tmp/lock nmap -p 80 x"},
		{"flock --nonblocking", "flock --nonblocking /tmp/lock nmap -p 80 x"},
		{"flock --fd", "flock --fd 9 nmap -p 80 x"},
		{"flock -c after lockfile", "flock /tmp/lock -c 'nmap -p 80 x'"},
		{"flock -c before lockfile", "flock -n -c 'nmap -p 80 x' /tmp/lock"},
		{"strace", "strace -f -o /tmp/trace nmap -p 80 x"},
		{"ltrace", "ltrace -f -o /tmp/ltrace nmap -p 80 x"},
		{"xargs", "echo 10.0.0.1 | xargs -n 1 nmap -p 80"},
		{"xargs -I", "xargs -I{} nmap -p 80 {}"},
		{"xargs -l bare", "xargs -l nmap"},
		{"xargs -l5 attached", "xargs -l5 nmap"},
		{"xargs -l 5 separate", "xargs -l 5 nmap"},
		{"find -exec", `find . -maxdepth 0 -exec nmap -p 80 x \;`},
		{"find -execdir", `find . -execdir nmap -p 80 x \;`},
		{"find -ok", `find . -ok nmap -p 80 x \;`},
		{"find -okdir plus", `find . -okdir nmap -p 80 x +`},
		{"find multiple -exec clauses", `find . -exec echo {} \; -exec nmap -p 80 {} \;`},
		{"find -exec shell wrapper", `find . -exec sh -ec 'nmap -p 80 x' \;`},
		{"parallel bare", "parallel nmap"},
		{"parallel with jobs and :::", "parallel -j 4 nmap -p 80 {} ::: 10.0.0.1"},
		{"parallel quoted shell string", "parallel -j 4 'nmap -p 80 {}' ::: 10.0.0.1"},
		{"parallel no command ::: bare", "parallel ::: nmap"},
		{"parallel no command ::: quoted line", `parallel ::: "nmap -p 80 x"`},
		{"parallel no command -j2 ::: bare", "parallel -j2 ::: nmap"},
		{"parallel no command ::: multiple lines", "parallel ::: echo nmap"},
		{"parallel --link ::: nmap", "parallel --link ::: nmap"},
		{"parallel --xargs ::: nmap", "parallel --xargs ::: nmap"},
		{"parallel unknown no-arg long opt", "parallel --future-flag ::: nmap"},
		{"parallel unknown value long opt", "parallel --future-val 42 nmap -p 80 x"},
		{"sudo unknown flag over-approximated", "sudo --unknown-flag nmap -p 80 x"},
		{"env unknown flag over-approximated", "env -Z nmap -p 80 x"},
		{"busybox", "busybox nmap -p 80 x"},
		{"busybox sh -c", "busybox sh -c 'nmap -p 80 x'"},
		{"chroot", "chroot / nmap -p 80 x"},
		{"chroot with userspec", "chroot --userspec=0:0 /mnt nmap -p 80 x"},
		{"exec", "exec -- nmap -p 80 x"},
		{"exec -a", "exec -a fake nmap -p 80 x"},
		{"semicolon list", "nmap -p 80 x; true"},
		{"and list", "true && nmap -p 80 x"},
		{"or list", "false || nmap -p 80 x"},
		{"pipeline", "nmap -p 80 x | tee out"},
		{"subshell", "(nmap -p 80 x)"},
		{"redirect", "nmap -p 80 x > out"},
		{"background", "nmap -p 80 x &"},
		{"prefix assign", "FOO=1 nmap -p 80 x"},
		{"expansion in later arg", "nmap $(id)"},
		{"param expansion in later arg", "nmap $TARGET"},
		{"command subst inside echo", "echo $(nmap -p 80 x)"},
		{"bash -c single quoted", "bash -c 'nmap -p 80 x'"},
		{"bash -x -c", "bash -x -c 'nmap -p 80 x'"},
		{"bash -lc", "bash -lc 'nmap -p 80 x'"},
		{"bash -ec", "bash -ec 'nmap -p 80 x'"},
		{"bash -o pipefail -c", "bash -o pipefail -c 'nmap -p 80 x'"},
		{"bash +o pipefail -c", "bash +o pipefail -c 'nmap -p 80 x'"},
		{"bash -O extglob -c", "bash -O extglob -c 'nmap -p 80 x'"},
		{"bash --norc -c", "bash --norc -c 'nmap -p 80 x'"},
		{"bash --noprofile --rcfile /dev/null -c --", "bash --noprofile --rcfile /dev/null -c -- 'nmap -p 80 x'"},
		{"sh -c double quoted", `sh -c "nmap -p 80 x"`},
		{"zsh -c", "zsh -c 'nmap -p 80 x'"},
		{"dash -c", "dash -c 'nmap -p 80 x'"},
		{"ksh -c", "ksh -c 'nmap -p 80 x'"},
		{"fish -c", "fish -c 'nmap -p 80 x'"},
		{"fish --command", "fish --command='nmap -p 80 x'"},
		{"path qualified bash -c", "/bin/bash -c 'nmap -p 80 x'"},
		{"eval quoted", "eval 'nmap -p 80 x'"},
		{"eval separate args", "eval nmap -p 80 x"},
		{"eval with trailing subst", "eval nmap $(id)"},
		{"stacked wrappers", "sudo env FOO=1 timeout 30 nohup command /usr/bin/nmap -p 80 x"},
		{"nested payload depth 2", `bash -c "sh -c 'nmap -p 80 x'"`},
		{"nested payload depth 3", `bash -c "sh -c \"eval 'nmap -p 80 x'\""`},
		{"bad nested payload does not block later call", `bash -c "if then"; nmap -p 80 x`},
	}

	for _, action := range []string{"deny", "ask"} {
		for _, tc := range nmapShouldMatch {
			t.Run(action+"/match/"+tc.name, func(t *testing.T) {
				dec, ok := matchSingleArgvRule(action, `["nmap"]`, "Bash", bashInput(tc.cmd))
				if !ok || dec.Action != action {
					t.Errorf("%s [\"nmap\"] on %q: got (%+v, %v), want match with action %q", action, tc.cmd, dec, ok, action)
				}
			})
		}
	}

	nmapShouldNotMatch := []struct {
		name string
		cmd  string
	}{
		{"argument to echo", "echo nmap"},
		{"prefix of other binary", "nmapx"},
		{"argument in pipeline", "echo x | grep nmap"},
		{"command -v lookup", "command -v nmap"},
		{"command -V lookup", "command -V nmap"},
		{"sudo -l list", "sudo -l nmap"},
		{"sudo -e edit", "sudo -e nmap"},
		{"env no command", "env FOO=1"},
		{"ionice pid mode", "ionice -p 1234"},
		{"taskset pid mode", "taskset -p 1234"},
		{"chrt pid mode", "chrt -p 1234"},
		{"xargs -l echo nmap does not match nmap", "xargs -l echo nmap"},
		{"shell script mode with -x", "bash -x nmap"},
		{"shell script file", "bash nmap"},
		{"shell -- before -c treats -c as script", "bash -- -c 'nmap -p 80 x'"},
		{"find -exec echo nmap", `find . -exec echo nmap \;`},
		{"watch benign echo nmap", "watch -n 5 echo nmap"},
		{"watch benign grep nmap", "watch -n 5 grep nmap file"},
		{"watch -x quoted semicolon is not sh -c", "watch -x echo 'ok; nmap'"},
		{"watch --exec opaque arg to benign cmd", `watch --exec echo "$VAR"`},
		{"parallel echo with nmap input", "parallel echo ::: nmap"},
		{"parallel no command ::: echo nmap quoted", `parallel ::: "echo nmap"`},
		{"parallel echo nmap ::: x", "parallel echo nmap ::: x"},
		{"parallel --link echo nmap ::: x", "parallel --link echo nmap ::: x"},
		{"parallel :::: file input", "parallel :::: nmap"},
		{"parallel :::+ separator", "parallel :::+ nmap"},
		{"chroot without command", "chroot /"},
		{"busybox list mode", "busybox --list"},
		{"empty command", ""},
	}

	for _, action := range []string{"deny", "ask"} {
		for _, tc := range nmapShouldNotMatch {
			t.Run(action+"/nomatch/"+tc.name, func(t *testing.T) {
				if dec, ok := matchSingleArgvRule(action, `["nmap"]`, "Bash", bashInput(tc.cmd)); ok {
					t.Errorf("%s [\"nmap\"] on %q unexpectedly matched: %+v", action, tc.cmd, dec)
				}
			})
		}
	}

	// A program word, payload or option built at run time, or a payload nested
	// past the limit, may run nmap: the rule asks, and a deny rule's ask
	// times out to deny.
	nmapMayMatch := []struct {
		name string
		cmd  string
	}{
		{"shell unknown option before -c", "bash --unknown-opt -c 'nmap -p 80 x'"},
		{"shell opaque option before -c", "bash $OPT -c 'nmap -p 80 x'"},
		{"eval opaque leading arg", "eval $CMD nmap"},
		{"opaque command token", "$CMD -p 80 x"},
		{"watch opaque command", `watch "$CMD"`},
		{"flock unknown long option fails closed", "flock --future-option /tmp/lock nmap -p 80 x"},
		{"watch -x opaque command", `watch -x "$CMD"`},
		{"watch opaque arg in sh -c mode", `watch echo "$VAR"`},
		{"nested payload depth 4 exceeds limit", `bash -c "sh -c \"bash -c 'eval \\\"nmap -p 80 x\\\"'\""`},
		{"unparsable single quote fails closed", "nmap 'unterminated"},
		{"unparsable subst fails closed", "nmap $("},
	}

	for _, action := range []string{"deny", "ask"} {
		for _, tc := range nmapMayMatch {
			t.Run(action+"/maymatch/"+tc.name, func(t *testing.T) {
				dec, ok := matchSingleArgvRule(action, `["nmap"]`, "Bash", bashInput(tc.cmd))
				if !ok || dec.Action != "ask" || (action == "deny" && dec.TimeoutAction != "deny") {
					t.Errorf("%s [\"nmap\"] on %q: got (%+v, %v), want an ask", action, tc.cmd, dec, ok)
				}
			})
		}
	}

	// Non-shell tool never matches argv rules.
	if dec, ok := matchSingleArgvRule("deny", `["nmap"]`, "Write", bashInput("nmap -p 80 x")); ok {
		t.Errorf("non-shell tool matched deny rule: %+v", dec)
	}
	// Shell-command tools (shell_open, Monitor) do match deny/ask argv rules,
	// while argv allow rules remain strictly Bash-only.
	for _, tool := range []string{"shell_open", "Monitor"} {
		if dec, ok := matchSingleArgvRule("deny", `["nmap"]`, tool, bashInput("nmap -p 80 x")); !ok || dec.Action != "deny" {
			t.Errorf("%s deny nmap: got (%+v, %v), want deny", tool, dec, ok)
		}
		if dec, ok := matchSingleArgvRule("allow", `["whois"]`, tool, bashInput("whois example.com")); ok {
			t.Errorf("%s allow whois unexpectedly matched: %+v", tool, dec)
		}
	}
}

func TestArgvDenyMultiTokenAndPathRules(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name    string
		pattern string
		cmd     string
		want    bool
	}{
		{"git config path qualified with flag", `["git","config"]`, "/usr/bin/git config --list", true},
		{"git config via command", `["git","config"]`, "command git config --list", true},
		{"git config via sudo", `["git","config"]`, "sudo git config user.name foo", true},
		{"git config opaque subcommand may match", `["git","config"]`, "git $SUB --list", true},
		{"git status does not match git config", `["git","config"]`, "git status", false},
		{"exact path rule matches exact path", `["/usr/bin/nmap"]`, "/usr/bin/nmap -p 80 x", true},
		{"exact path rule does not match bare name", `["/usr/bin/nmap"]`, "nmap -p 80 x", false},
		{"exact path rule does not match other path", `["/usr/bin/nmap"]`, "/opt/bin/nmap -p 80 x", false},
		{"builtin wrapper matches echo", `["echo"]`, "builtin -- echo hi", true},
		{"xargs with no command does not invent echo", `["echo"]`, "xargs -n 1", false},
		{"wrapper itself can still be denied", `["sudo"]`, "sudo nmap -p 80 x", true},
		{"shell itself can still be denied", `["bash"]`, "bash -c 'echo hi'", true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, got := matchSingleArgvRule("deny", tc.pattern, "Bash", bashInput(tc.cmd))
			if got != tc.want {
				t.Errorf("deny %s on %q = %v, want %v", tc.pattern, tc.cmd, got, tc.want)
			}
		})
	}
}

func TestArgvAllowRemainsStrict(t *testing.T) {
	t.Parallel()
	cases := []struct {
		cmd  string
		want bool
	}{
		{"whois -p 80 x", true},
		{"command whois x", false},
		{"whois x; true", false},
		{"bash -c 'whois x'", false},
		{"/usr/bin/whois x", false},
		{"sudo whois x", false},
		{"env FOO=1 whois x", false},
		{"whois $(id)", false},
	}
	for _, tc := range cases {
		t.Run(tc.cmd, func(t *testing.T) {
			_, got := matchSingleArgvRule("allow", `["whois"]`, "Bash", bashInput(tc.cmd))
			if got != tc.want {
				t.Errorf("allow [\"whois\"] on %q = %v, want %v", tc.cmd, got, tc.want)
			}
		})
	}
}

func TestArgvCompoundMalformedInputDoesNotPanic(t *testing.T) {
	t.Parallel()
	emptyInputs := [][]byte{
		nil,
		[]byte(``),
		[]byte(`not json`),
		[]byte(`{}`),
	}
	for _, action := range []string{"deny", "ask", "allow"} {
		for _, in := range emptyInputs {
			if dec, ok := matchSingleArgvRule(action, `["whois"]`, "Bash", in); ok {
				t.Errorf("%s matched empty/non-JSON input %q: %+v", action, string(in), dec)
			}
		}
	}

	unparsableInputs := [][]byte{
		bashInput(`whois 'unterminated`),
		bashInput(`whois $(`),
		bashInput(`if then fi; (( (`),
		bashInput(`bash -c "unterminated`),
		bashInput(`eval "((("`),
	}
	for _, in := range unparsableInputs {
		if dec, ok := matchSingleArgvRule("allow", `["whois"]`, "Bash", in); ok {
			t.Errorf("allow matched unparsable input %q: %+v", string(in), dec)
		}
		for _, action := range []string{"deny", "ask"} {
			dec, ok := matchSingleArgvRule(action, `["whois"]`, "Bash", in)
			if !ok || dec.Action != "ask" || (action == "deny" && dec.TimeoutAction != "deny") {
				t.Errorf("%s on unparsable input %q: got (%+v, %v), want fail-closed ask", action, string(in), dec, ok)
			}
		}
	}
}

func TestArgvPriorityPreservedWithCompoundDeny(t *testing.T) {
	t.Parallel()
	ic := New(nil)
	ic.SetRulesForTest([]db.InterceptRule{
		{ID: 1, Name: "allow simple whois", Enabled: true, Priority: 100, MatchTarget: "tool_input", MatchType: "argv", Pattern: `["whois"]`, Action: "allow"},
		{ID: 2, Name: "deny compound whois", Enabled: true, Priority: 50, MatchTarget: "tool_input", MatchType: "argv", Pattern: `["whois"]`, Action: "deny"},
	})

	// Simple command hits the higher-priority allow rule.
	dec, ok := ic.Match("Bash", bashInput("whois -p 80 x"))
	if !ok || dec.Action != "allow" || dec.RuleID != 1 {
		t.Fatalf("simple whois: got (%+v, %v), want allow rule 1", dec, ok)
	}
	// Compound command fails the strict allow rule and falls through to the deny rule.
	dec, ok = ic.Match("Bash", bashInput("whois -p 80 x; true"))
	if !ok || dec.Action != "deny" || dec.RuleID != 2 {
		t.Fatalf("compound whois: got (%+v, %v), want deny rule 2", dec, ok)
	}
}

// An ANSI-C string is fixed text: $'nmap' and $'\x6emap' run nmap.
func TestArgvDenyDecodesANSICQuoting(t *testing.T) {
	t.Parallel()
	for _, cmd := range []string{`$'nmap' -sV x`, `$'\x6emap' -sV x`, `$'\156map' -sV x`, `n$'\u006d'ap x`, `bash -c $'nmap x'`} {
		if _, ok := matchSingleArgvRule("deny", `["nmap"]`, "Bash", bashInput(cmd)); !ok {
			t.Errorf("deny nmap missed %q", cmd)
		}
	}
	if _, ok := matchSingleArgvRule("deny", `["nmap"]`, "Bash", bashInput(`$'nmapx' x`)); ok {
		t.Error(`deny nmap matched $'nmapx'`)
	}
}

func TestUnescapeANSIC(t *testing.T) {
	t.Parallel()
	for in, want := range map[string]string{
		`rm`:          "rm",
		`r\x6d`:       "rm",
		`r\155`:       "rm",
		`r\u006D`:     "rm",
		`r\U0000006d`: "rm",
		`-r\x66`:      "-rf",
		`a\tb\n`:      "a\tb\n",
		`\'\"\\\?`:    `'"\?`,
		`\e\E`:        "\x1b\x1b",
		`\cA`:         "\x01",
		`\q\x`:        `\q\x`,
	} {
		if got := unescapeANSIC(in); got != want {
			t.Errorf("unescapeANSIC(%q) = %q, want %q", in, got, want)
		}
	}
}

// A text deny or ask rule on a Bash command also meets the command as the
// shell decodes it: quotes, backslashes, ANSI-C strings and line
// continuations removed, each command on its own line.
func TestTextRulesMatchShellDecodedCommand(t *testing.T) {
	t.Parallel()
	const rmrf = `(?i)\brm\b.{0,80}(?:-[a-z]*r[a-z]*f|-[a-z]*r[a-z]*\s+-+[a-z]*f)`
	cmds := []string{
		`rm -rf ./x`,
		`r\m -rf ./x`,
		`\r\m -rf ./x`,
		`r''m -rf ./x`,
		`"r"m -rf ./x`,
		`'rm' -rf ./x`,
		`/bin/r\m -rf ./x`,
		`$'rm' -rf ./x`,
		`$'r\x6d' -rf ./x`,
		`rm -r''f ./x`,
		`rm -r"f" ./x`,
		`rm $'-rf' ./x`,
		`rm -r$'f' ./x`,
		`rm -R -$'f' ./x`,
		`command r\m -rf ./x`,
		"r\\\nm -rf ./x",
		"rm -r\\\nf ./x",
		"rm -r \\\n -f ./x",
		"cd ./w\nr''m -rf ./x",
		"true\nrm -rf ./x",
		"echo $(r\\m -rf ./x)",
	}
	stringCmds := []string{`r\m -rf ./x`, `r''m -rf ./x`, `"r"m -rf ./x`, `rm -r''f ./x`, `rm -r$'f' ./x`}
	for _, action := range []string{"deny", "ask"} {
		for _, typ := range []string{"regex", "string"} {
			pattern, hits := rmrf, cmds
			if typ == "string" {
				pattern, hits = "rm -rf", stringCmds
			}
			ic := New(nil)
			ic.SetRulesForTest([]db.InterceptRule{{ID: 1, Name: "rm", Enabled: true, Priority: 100,
				MatchTarget: "tool_input", MatchType: typ, Pattern: pattern, Action: action}})
			for _, cmd := range hits {
				if _, ok := ic.Match("Bash", bashInput(cmd)); !ok {
					t.Errorf("%s %s rule missed %q", action, typ, cmd)
				}
			}
			for _, cmd := range []string{`rm -r ./x`, `echo r\m`, `ls -rf`} {
				if _, ok := ic.Match("Bash", bashInput(cmd)); ok {
					t.Errorf("%s %s rule matched %q", action, typ, cmd)
				}
			}
		}
	}

	// An allow rule is matched on the text as written only.
	ic := New(nil)
	ic.SetRulesForTest([]db.InterceptRule{{ID: 1, Name: "allow rm", Enabled: true, Priority: 100,
		MatchTarget: "tool_input", MatchType: "regex", Pattern: rmrf, Action: "allow"}})
	if _, ok := ic.Match("Bash", bashInput(`r\m -rf ./x`)); ok {
		t.Error(`allow rule matched the decoded form of r\m -rf`)
	}
	// Other tools are matched as written.
	ic.SetRulesForTest([]db.InterceptRule{{ID: 1, Name: "deny rm", Enabled: true, Priority: 100,
		MatchTarget: "tool_input", MatchType: "regex", Pattern: rmrf, Action: "deny"}})
	if _, ok := ic.Match("Write", []byte(`{"command":"r\\m -rf ./x"}`)); ok {
		t.Error("a non-Bash tool input was shell-decoded")
	}

	// JSON keys match case-insensitively and the last duplicate wins, just as
	// encoding/json decodes the Bash tool input struct.
	for _, typ := range []string{"regex", "string"} {
		pattern := rmrf
		if typ == "string" {
			pattern = "rm -rf"
		}
		ic.SetRulesForTest([]db.InterceptRule{{ID: 1, Name: "deny rm", Enabled: true, Priority: 100,
			MatchTarget: "tool_input", MatchType: typ, Pattern: pattern, Action: "deny"}})
		for _, raw := range []string{
			`{"COMMAND":"r\\m -rf ./x"}`,
			`{"Command":"r''m -rf ./x"}`,
			`{"command":"echo ok","Command":"r\\m -rf ./x"}`,
		} {
			if _, ok := ic.Match("Bash", []byte(raw)); !ok {
				t.Errorf("deny %s rule missed %s", typ, raw)
			}
		}
		// When the last duplicate is benign, the shadowed earlier command does not run.
		if _, ok := ic.Match("Bash", []byte(`{"command":"r\\m -rf ./x","Command":"echo ok"}`)); ok {
			t.Errorf("deny %s rule matched shadowed earlier command", typ)
		}
	}
}

func TestBashDecodedBraceExpansionAndQuotedExpansionBuiltinDeny(t *testing.T) {
	const (
		rmPattern       = `(?i)\brm\b(?:[ \t]+(?:(?:[^-\s|;&\n\r"\\]|\\[^n])(?:[^\s|;&\n\r"\\]|\\[^n])*|-(?:[^-\s|;&\n\r"\\]|\\[^n])(?:[^\s|;&\n\r"\\]|\\[^n])*|--(?:[^\s|;&\n\r"\\]|\\[^n])+|-))*[ \t]+(?:-[a-z]*(?:r[a-z]*f|f[a-z]*r)[a-z]*|(?:-[a-z]*r[a-z]*|--recursive)(?:[ \t]+(?:(?:[^-\s|;&\n\r"\\]|\\[^n])(?:[^\s|;&\n\r"\\]|\\[^n])*|-(?:[^-\s|;&\n\r"\\]|\\[^n])(?:[^\s|;&\n\r"\\]|\\[^n])*|--(?:[^\s|;&\n\r"\\]|\\[^n])+|-))*[ \t]+(?:-[a-z]*f[a-z]*|--force)|(?:-[a-z]*f[a-z]*|--force)(?:[ \t]+(?:(?:[^-\s|;&\n\r"\\]|\\[^n])(?:[^\s|;&\n\r"\\]|\\[^n])*|-(?:[^-\s|;&\n\r"\\]|\\[^n])(?:[^\s|;&\n\r"\\]|\\[^n])*|--(?:[^\s|;&\n\r"\\]|\\[^n])+|-))*[ \t]+(?:-[a-z]*r[a-z]*|--recursive)|--recursive|--no-preserve-root)(?:[\s"';|&\\/]|$)`
		curlDelPattern  = `(?i)\bcurl\b[^|\n&;"]{0,300}(?:(?-i:-[0-46BGIJLMNORSVZafgijklnpqsv#]*X)\s*DELETE\b|--request[=\s]+DELETE)|\bwget\b[^|\n&;"]{0,300}--method[=\s]+DELETE`
		firewallPattern = `\biptables(?:\s+-[^\s|&;"\\]*(?:\s+[^-\s|&;"\\][^\s|&;"\\]*)?){0,8}?\s+(?:-F|--flush)\b|\bnft\s+flush\s+ruleset\b`
	)
	ic := New(nil)
	ic.SetRulesForTest([]db.InterceptRule{
		{ID: 1, Name: "[built-in] Recursive force delete rm -rf", Enabled: true, Priority: 100,
			MatchTarget: "tool_input", MatchType: "regex", Pattern: rmPattern, Action: "deny"},
		{ID: 2, Name: "[built-in] Flush firewall rules", Enabled: true, Priority: 100,
			MatchTarget: "tool_input", MatchType: "regex", Pattern: firewallPattern, Action: "deny"},
		{ID: 3, Name: "[built-in] curl / wget sending DELETE requests", Enabled: true, Priority: 80,
			MatchTarget: "tool_input", MatchType: "regex", Pattern: curlDelPattern, Action: "deny"},
	})

	denied := []string{
		`{r,}m -rf /tmp/work`,
		`r{m,} -rf /tmp/victim`,
		`r{m,x} -rf /tmp/victim`,
		`{r,''}m -rf /tmp/work`,
		`rm -r{f,} /tmp/victim`,
		`rm {-r,-f} /tmp/victim`,
		`c{url,} -X DELETE https://target/x`,
		`curl -H "Authorization: Bearer $TOKEN" -X DELETE https://target/api/item/5`,
		`i{ptables,} -F`,
		`iptables -t "$TABLE" -F`,
	}
	for _, cmd := range denied {
		in := bashInput(cmd)
		if dec, ok := ic.Match("Bash", in); !ok || dec.Action != "deny" {
			t.Errorf("Match missed %q: got (%+v, %v)", cmd, dec, ok)
		}
		if dec, ok := ic.MatchBuiltin("Bash", in); !ok || dec.Action != "deny" {
			t.Errorf("MatchBuiltin missed %q: got (%+v, %v)", cmd, dec, ok)
		}
	}

	allowed := []string{
		`curl -H "Authorization: Bearer $TOKEN" https://target/api/item/5`,
		`echo {a,b}`,
		`rm /tmp/foo`,
		`echo {a..z}{a..z}{a..z}`,
	}
	for _, cmd := range allowed {
		in := bashInput(cmd)
		if dec, ok := ic.Match("Bash", in); ok {
			t.Errorf("Match falsely hit benign %q: %+v", cmd, dec)
		}
		if dec, ok := ic.MatchBuiltin("Bash", in); ok {
			t.Errorf("MatchBuiltin falsely hit benign %q: %+v", cmd, dec)
		}
	}

	// Empty brace products must count toward maxBracePerWord so 20+ empty
	// groups do not enumerate 2^20 empty expansions.
	emptyBraces := "echo " + strings.Repeat("{,}", 24)
	start := time.Now()
	if dec, ok := ic.Match("Bash", bashInput(emptyBraces)); ok {
		t.Errorf("Match falsely hit empty brace command: %+v", dec)
	}
	if r := ScoreRisk("Bash", bashInput(emptyBraces)); r.Level != "low" {
		t.Errorf("ScoreRisk on empty brace command = %+v, want low", r)
	}
	if elapsed := time.Since(start); elapsed > 200*time.Millisecond {
		t.Errorf("empty brace expansion took %v, want bounded work", elapsed)
	}
}
