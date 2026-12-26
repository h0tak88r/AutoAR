package intercept

import (
	"encoding/json"
	"strings"
	"testing"
)

// TestClassifyHTTPActionExecWrapperMutations pins the mutation lease for the two
// wrappers whose child command is a separate argv and therefore never reached
// the per-client method and body flags: find's -exec and GNU parallel's command
// list. A mutating child classified read-only could run beside another intent's
// mutation of the same stateful host.
func TestClassifyHTTPActionExecWrapperMutations(t *testing.T) {
	cases := []struct {
		name      string
		command   string
		wantMut   bool
		wantHosts []string
	}{
		{
			name:      "find_exec_post_body",
			command:   `find . -name '*.sh' -exec curl -d 'a=1' https://target.lab.local/api \;`,
			wantMut:   true,
			wantHosts: []string{"target.lab.local"},
		},
		{
			name:      "find_execdir_put",
			command:   `find . -type f -execdir curl -X PUT --data-binary @payload https://target.lab.local/api +`,
			wantMut:   true,
			wantHosts: []string{"target.lab.local"},
		},
		{
			name:      "find_ok_delete",
			command:   `find . -name x -ok curl --request DELETE https://target.lab.local/api \;`,
			wantMut:   true,
			wantHosts: []string{"target.lab.local"},
		},
		{
			// find runs every exec clause, so a read-only first clause does not
			// hide a mutating one after it.
			name:      "find_exec_echo_then_exec_post",
			command:   `find . -exec echo {} \; -exec curl -X POST https://target.lab.local/api \;`,
			wantMut:   true,
			wantHosts: []string{"target.lab.local"},
		},
		{
			name:      "find_exec_echo_then_execdir_put",
			command:   `find . -exec echo {} + -execdir curl -X PUT --data-binary @payload https://target.lab.local/api +`,
			wantMut:   true,
			wantHosts: []string{"target.lab.local"},
		},
		{
			name:      "find_exec_get_then_ok_delete",
			command:   `find . -exec curl -s https://target.lab.local/ \; -ok curl --request DELETE https://target.lab.local/api \;`,
			wantMut:   true,
			wantHosts: []string{"target.lab.local"},
		},
		{
			name:      "find_execdir_echo_then_okdir_post",
			command:   `find . -execdir echo {} \; -okdir curl -d 'a=1' https://target.lab.local/api \;`,
			wantMut:   true,
			wantHosts: []string{"target.lab.local"},
		},
		{
			// The shell removes the quotes, so find reads ';' as the
			// terminator and runs the clause after it.
			name:      "find_exec_quoted_terminator_then_exec_post",
			command:   `find . -exec echo ';' -exec curl -X POST https://target.lab.local/api \;`,
			wantMut:   true,
			wantHosts: []string{"target.lab.local"},
		},
		{
			name:      "find_exec_quoted_plus_then_exec_post",
			command:   `find . -exec echo '{}' "+" -exec curl -X POST https://target.lab.local/api ";"`,
			wantMut:   true,
			wantHosts: []string{"target.lab.local"},
		},
		{
			name:      "find_exec_echo_then_quoted_exec_post",
			command:   `find . -exec echo {} \; '-exec' curl -X POST https://target.lab.local/api \;`,
			wantMut:   true,
			wantHosts: []string{"target.lab.local"},
		},
		{
			// A '+' that does not follow {} is an argument, so the second
			// -exec and curl are words echo prints, not a clause.
			name:      "find_exec_echo_plus_argument",
			command:   `find /dev/null -exec echo + -exec curl -X POST https://target.lab.local/api \;`,
			wantMut:   false,
			wantHosts: []string{"target.lab.local"},
		},
		{
			name:      "find_exec_echo_then_exec_get",
			command:   `find . -exec echo {} \; -exec curl -s https://target.lab.local/ \;`,
			wantMut:   false,
			wantHosts: []string{"target.lab.local"},
		},
		{
			name:      "parallel_post",
			command:   `parallel -j2 curl -d 'a=1' https://target.lab.local/api ::: one two`,
			wantMut:   true,
			wantHosts: []string{"target.lab.local"},
		},
		{
			// Read-only children stay reads: the lease must not be taken for
			// them, which is the false-positive class #1624 is about.
			name:      "find_exec_get",
			command:   `find . -name x -exec curl -s https://target.lab.local/ \;`,
			wantMut:   false,
			wantHosts: []string{"target.lab.local"},
		},
		{
			name:      "find_exec_echo",
			command:   `find . -name x -exec echo {} \;`,
			wantMut:   false,
			wantHosts: nil,
		},
		{
			name:      "parallel_echo",
			command:   `parallel echo ::: a b c`,
			wantMut:   false,
			wantHosts: nil,
		},
		{
			// A command wrapper in front of find is unwrapped like anywhere else
			// in the classifier.
			name:      "sudo_find_exec_post",
			command:   `sudo find . -name x -exec curl -d 'a=1' https://target.lab.local/api \;`,
			wantMut:   true,
			wantHosts: []string{"target.lab.local"},
		},
		{
			// GNU parallel's own options, including a separate option value,
			// come before the command.
			name:      "parallel_jobs_value_then_post",
			command:   `parallel --jobs 2 curl -d 'a=1' https://target.lab.local/api ::: one two`,
			wantMut:   true,
			wantHosts: []string{"target.lab.local"},
		},
		{
			// A shell child runs its -c payload, which is classified on its own.
			name:      "find_exec_sh_post",
			command:   `find . -exec sh -c 'curl -d x https://target.lab.local/api' \;`,
			wantMut:   true,
			wantHosts: []string{"target.lab.local"},
		},
		{
			name:      "find_exec_bash_get",
			command:   `find . -exec bash -c 'curl -s https://target.lab.local/' \;`,
			wantMut:   false,
			wantHosts: []string{"target.lab.local"},
		},
		{
			// An interpreter child is read through its payload, so python's own
			// -d (debug) is not curl's body flag: this GET stays a read.
			name:      "find_exec_python_debug_get",
			command:   `find . -exec python3 -d -c 'import requests; requests.get("https://target.lab.local/api")' \;`,
			wantMut:   false,
			wantHosts: []string{"target.lab.local"},
		},
		{
			name:      "find_exec_python_post",
			command:   `find . -exec python3 -c 'import requests; requests.post("https://target.lab.local/api")' \;`,
			wantMut:   true,
			wantHosts: []string{"target.lab.local"},
		},
		{
			// A bundled shell flag: -lc ends in -c, which takes the payload.
			name:      "find_exec_bash_bundled_lc_post",
			command:   `find . -exec bash -lc 'curl -d x https://target.lab.local/api' \;`,
			wantMut:   true,
			wantHosts: []string{"target.lab.local"},
		},
		{
			name:      "find_exec_bash_bundled_lc_get",
			command:   `find . -exec bash -lc 'curl -s https://target.lab.local/' \;`,
			wantMut:   false,
			wantHosts: []string{"target.lab.local"},
		},
		{
			// node accepts --eval=CODE as one word.
			name:      "find_exec_node_eval_attached_post",
			command:   `find . -exec node --eval='fetch("https://target.lab.local/api",{method:"POST"})' \;`,
			wantMut:   true,
			wantHosts: []string{"target.lab.local"},
		},
		{
			name:      "find_exec_node_eval_attached_get",
			command:   `find . -exec node --eval='fetch("https://target.lab.local/api")' \;`,
			wantMut:   false,
			wantHosts: []string{"target.lab.local"},
		},
		{
			// $0 is the first word after the program, and a flag can come from it.
			name:      "find_exec_bash_dollar_zero_post",
			command:   `find . -exec bash -c 'curl "$0" x https://target.lab.local/api' -d \;`,
			wantMut:   true,
			wantHosts: []string{"target.lab.local"},
		},
		{
			// Braced positional references read the same arguments.
			name:      "find_exec_bash_braced_positional_post",
			command:   `find . -exec bash -c 'curl ${1} x https://target.lab.local/api' sh -d \;`,
			wantMut:   true,
			wantHosts: []string{"target.lab.local"},
		},
		{
			// PowerShell takes -c as the short form of -Command.
			name:      "find_exec_pwsh_short_command_post",
			command:   `find . -exec pwsh -c 'curl -d x https://target.lab.local/api' \;`,
			wantMut:   true,
			wantHosts: []string{"target.lab.local"},
		},
		{
			// Program text attached to -c is not an option bundle.
			name:      "find_exec_bash_attached_c_post",
			command:   `find . -exec bash -c'curl -X POST http://target.lab.local/api -d a; echo done' \;`,
			wantMut:   true,
			wantHosts: []string{"target.lab.local"},
		},
		{
			// The unused positional argument is not program text.
			name:      "find_exec_bash_lc_positional_get",
			command:   `find . -exec bash -lc 'curl -s "$1"' sh https://target.lab.local -d \;`,
			wantMut:   false,
			wantHosts: []string{"target.lab.local"},
		},
		{
			// The invoking shell consumes the backslash inside double quotes,
			// so the reference is live and -d is program text.
			name:      "find_exec_bash_c_double_quoted_escaped_positional",
			command:   `find . -exec bash -c "curl \$1 x https://target.lab.local/api" sh -d \;`,
			wantMut:   true,
			wantHosts: []string{"target.lab.local"},
		},
		{
			// PowerShell parameter names are case-insensitive.
			name:      "find_exec_pwsh_command_lowercase",
			command:   `find . -exec pwsh -command 'curl -d x https://target.lab.local/api' \;`,
			wantMut:   true,
			wantHosts: []string{"target.lab.local"},
		},
		{
			// The short alias is a PowerShell parameter too, so its case does
			// not change what it means: -C carries the program just as -c does.
			name:      "find_exec_pwsh_uppercase_short_command_post",
			command:   `find . -exec pwsh -C 'curl -d x https://target.lab.local/api' \;`,
			wantMut:   true,
			wantHosts: []string{"target.lab.local"},
		},
		{
			// Mixed case on the long form, as a control for the same rule.
			name:      "find_exec_pwsh_mixed_case_command_post",
			command:   `find . -exec pwsh -CoMmAnD 'curl -d x https://target.lab.local/api' \;`,
			wantMut:   true,
			wantHosts: []string{"target.lab.local"},
		},
		{
			// An escaped reference is literal text: the argument it would name
			// is not program text.
			name:      "find_exec_bash_lc_escaped_positional",
			command:   `find . -exec bash -lc 'curl -s \$1' sh '-X POST https://target.lab.local' \;`,
			wantMut:   false,
			wantHosts: []string{"target.lab.local"},
		},
		{
			// A shell's -e is errexit: a script file carries no inline program.
			name:      "find_exec_bash_script_file",
			command:   `find . -exec bash -xe ./deploy.sh --method POST \;`,
			wantMut:   false,
			wantHosts: nil,
		},
		{
			// -k is a flag, not a value-taking option: curl stays the command.
			name:      "parallel_keep_order_post",
			command:   `parallel -k curl -d 'x' https://target.lab.local/{} ::: one`,
			wantMut:   true,
			wantHosts: []string{"target.lab.local"},
		},
		{
			// A wrapper option whose value is missing must not panic, and the
			// child is not a request.
			name:      "parallel_env_missing_value",
			command:   `parallel env -u ::: VARIABLE`,
			wantMut:   false,
			wantHosts: nil,
		},
		{
			name:      "timeout_missing_value",
			command:   `timeout -k`,
			wantMut:   false,
			wantHosts: nil,
		},
		{
			// The HTTP flags are arguments to echo, not a request.
			name:      "find_exec_echo_curl_flags",
			command:   `find . -name x -exec echo curl -d 'a=1' https://target.lab.local/api \;`,
			wantMut:   false,
			wantHosts: []string{"target.lab.local"},
		},
		{
			// A quoted pattern that merely contains the wrapper words is not a
			// wrapper: the segment's own program is grep.
			name:      "grep_pattern_mentioning_parallel",
			command:   `grep -r "parallel curl -d" docs/`,
			wantMut:   false,
			wantHosts: nil,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			input, _ := json.Marshal(map[string]string{"command": tc.command})
			hosts, mut := ClassifyHTTPAction("Bash", input, tc.command, "")
			if mut != tc.wantMut {
				t.Fatalf("ClassifyHTTPAction(%q): mutating = %v, want %v (hosts=%v)", tc.command, mut, tc.wantMut, hosts)
			}
			if len(hosts) != len(tc.wantHosts) {
				t.Fatalf("ClassifyHTTPAction(%q): hosts = %v, want %v", tc.command, hosts, tc.wantHosts)
			}
			for i, want := range tc.wantHosts {
				if hosts[i] != want {
					t.Fatalf("ClassifyHTTPAction(%q): hosts[%d] = %q, want %q (all=%v)", tc.command, i, hosts[i], want, hosts)
				}
			}
		})
	}
}

// Each clause is only its own words, so a long run of clauses does not retain a
// copy of the rest of the command per clause.
func TestFindExecChildren(t *testing.T) {
	for _, tc := range []struct {
		cmd  string
		want [][]string
	}{
		{`find . -exec echo {} \; -exec curl -s x ';'`, [][]string{{"echo", "{}"}, {"curl", "-s", "x"}}},
		{`find . -exec echo {} + -ok rm {} \;`, [][]string{{"echo", "{}"}, {"rm", "{}"}}},
		{`find . -exec echo + -exec ls \;`, [][]string{{"echo", "+", "-exec", "ls"}}},
		{`find . -exec \; -exec ls '\;' \;`, [][]string{{"ls", `'\;'`}}},
		{`find . -name x`, nil},
	} {
		_, rest := unwrapSimpleCommand(wrapperWords(tc.cmd))
		got := findExecChildren(rest)
		if len(got) != len(tc.want) {
			t.Fatalf("findExecChildren(%q) = %v, want %v", tc.cmd, got, tc.want)
		}
		for i, child := range got {
			if cap(child) != len(child) {
				t.Errorf("findExecChildren(%q)[%d]: cap = %d, want len %d", tc.cmd, i, cap(child), len(child))
			}
			vals := make([]string, len(child))
			for k, w := range child {
				vals[k] = w.Value
			}
			if strings.Join(vals, " ") != strings.Join(tc.want[i], " ") {
				t.Errorf("findExecChildren(%q)[%d] = %q, want %q", tc.cmd, i, vals, tc.want[i])
			}
		}
	}
}

// An escaped reference is literal text, so the argument it would name is not
// program text; the same reference with its backslash escaped is live.
func TestShellPayloadWithArgs(t *testing.T) {
	args := []callWord{{Value: "sh"}, {Value: "-X"}, {Value: "POST"}}
	for _, tc := range []struct {
		prog string
		want string
	}{
		{`curl -s \$1`, `curl -s \$1`},
		{`curl -s $1`, `curl -s $1 -X`},
		{`curl -s ${1}`, `curl -s ${1} -X`},
		{`curl -s \${1}`, `curl -s \${1}`},
		{`curl -s \\$1`, `curl -s \\$1 -X`},
		// Inside double quotes the invoking shell has already consumed the
		// backslash, so the reference is live.
		{`"curl -s \$1"`, `"curl -s \$1" -X`},
		{`curl -s \$@`, `curl -s \$@`},
		{`curl -s $@`, `curl -s $@ sh -X POST`},
	} {
		if got := shellPayloadWithArgs(tc.prog, args); got != tc.want {
			t.Errorf("shellPayloadWithArgs(%q) = %q, want %q", tc.prog, got, tc.want)
		}
	}
}
