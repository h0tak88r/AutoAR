package intercept

import (
	"context"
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
	t.Parallel()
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
	t.Parallel()
	for _, tc := range []struct {
		cmd  string
		want [][]string
	}{
		{`find . -exec echo {} \; -exec curl -s x ';'`, [][]string{{"echo", "{}"}, {"curl", "-s", "x"}}},
		{`find . -exec echo {} + -ok rm {} \;`, [][]string{{"echo", "{}"}, {"rm", "{}"}}},
		{`find . -exec echo + -exec ls \;`, [][]string{{"echo", "+", "-exec", "ls"}}},
		{`find . -exec \; -exec ls '\;' \;`, [][]string{{"ls", `\;`}}},
		{`find . -name x`, nil},
	} {
		readings, _ := unwrapReadings(wrapperWords(tc.cmd))
		got := findExecChildren(readings[0].rest)
		if len(got) != len(tc.want) {
			t.Fatalf("findExecChildren(%q) = %v, want %v", tc.cmd, got, tc.want)
		}
		for i, child := range got {
			if cap(child.words) != len(child.words) {
				t.Errorf("findExecChildren(%q)[%d]: cap = %d, want len %d", tc.cmd, i, cap(child.words), len(child.words))
			}
			vals := make([]string, len(child.words))
			for k, w := range child.words {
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
	t.Parallel()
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

// The operand of a GNU parallel option is not the command: every option that
// takes one, in each spelling GNU parallel accepts, leaves the child after it to
// be classified and to need a baseline.
func TestParallelOptionOperandIsNotTheCommand(t *testing.T) {
	t.Parallel()
	const post = `curl -d 'a=1' https://target.lab.local/api ::: one two`
	for _, tc := range []struct {
		opts    string
		child   string
		wantMut bool
	}{
		// Separate operand.
		{"-j 2", post, true},
		{"-P 2", post, true},
		{"-P 2", `http POST https://target.lab.local/api ::: one`, true},
		{"--max-procs 2", post, true},
		{"-C ,", post, true},
		{"--colsep ,", post, true},
		{"-d ,", post, true},
		{"--delimiter ,", post, true},
		{"--tagstring x", post, true},
		{"--workdir /tmp", post, true},
		{"--wd /tmp", post, true},
		{"--retries 2", post, true},
		{"-E END", post, true},
		{"-e END", post, true},
		{"--eof END", post, true},
		{"-i {}", post, true},
		{"--replace {}", post, true},
		{"-s 1000", post, true},
		{"--max-chars 1000", post, true},
		{"--total-jobs 2", post, true},
		{"--transferfile /tmp/x", post, true},
		{"--tf /tmp/x", post, true},
		{"--tmpdir /tmp", post, true},
		{"--limit true", post, true},
		{"--rpl {x}", post, true},
		{"--results out --joblog log --halt now,fail=1", post, true},
		{"-k -P 2 --retries 3 --bar", post, true},
		// The last letter of a bundle takes the next word.
		{"-kP 2", post, true},
		// Attached operand: the next word is the command.
		{"-j2", post, true},
		{"-P2", post, true},
		{"-kP2", post, true},
		{"-C,", post, true},
		{"-d,", post, true},
		{"-eEND", post, true},
		{"-I{}", post, true},
		{"--max-procs=2", post, true},
		{"--tagstring=x", post, true},
		{"--workdir=/tmp", post, true},
		{"--retries=2", post, true},
		{"--eof=END", post, true},
		// -l and --max-lines take the next word only if it is a number.
		{"--max-lines", post, true},
		{"--max-lines 1", post, true},
		{"--maxlines 1", post, true},
		{"-l", post, true},
		{"-l 1", post, true},
		{"-l 1.5", post, true},
		{"-l1", post, true},
		{"-kl 1", post, true},
		{"-l1k", post, true},
		{"-lP 2", post, true},
		{"-l 1", `post https://target.lab.local/api ::: one`, true},
		{"-l", `post https://target.lab.local/api ::: one`, true},
		// A required operand is taken even if it looks like an option.
		{"--tagstring -P", post, true},
		{"--tagstring --", post, true},
		{"--tagstring :::", post, true},
		{"-P -k", post, true},
		// An optional operand is not.
		{"-i -k", post, true},
		{"--max-lines -k", post, true},
		// A quoted or escaped operand is one word.
		{`--tagstring "x y"`, post, true},
		{`--tagstring 'x y'`, post, true},
		{`--tagstring x\ y`, post, true},
		{`--tagstring="x y"`, post, true},
		{`--tagstring ""`, post, true},
		{"--colsep ' '", post, true},
		{`--max-lines "1"`, post, true},
		{`"-P" 2`, post, true},
		// An expansion keeps its place as the operand.
		{"-P $(nproc)", post, true},
		{`-P "$(nproc)"`, post, true},
		{"-P$(nproc)", post, true},
		{"-P $JOBS", post, true},
		{"-l $N", post, true},
		{"-l $(echo 1)", post, true},
		{"-l $'1'", post, true},
		{"-l $'echo'", post, false},
		{`-l $'\x31'`, post, true},
		{`--max-lines $'\061'`, post, true},
		{`--max-lines $'\u0031'`, post, true},
		{`--max-lines $'\x{31}'`, post, true},
		{`--max-lines $'\x{131}'`, post, true},
		{`-l $'1\x{}2'`, post, true},
		{`-l $'\x{65}cho'`, post, false},
		{`-l $'\x65cho'`, post, false},
		{`-l $'1\000'`, post, true},
		{`--max-lines $'1\x00 a\'b'`, post, true},
		{`--maxlines $'\c@x'1`, post, true},
		{`--max-lines "1$(true)"`, post, true},
		{"-l 1$X", post, true},
		// '$x' is the command, not the -l operand, and without
		// -q the child shell expands it: an empty x leaves curl
		// as the command, so the POST counts.
		{"-l '$x'", post, true},
		// An optional string operand can be ::: or a lone dash.
		{`-i ":::"`, post, true},
		{"--eof :::", post, true},
		{"-i -", post, true},
		// Options without an operand, known or not.
		{"-k", post, true},
		{"--tag", post, true},
		{"--line-buffered", post, true},
		{"-P 2 --", post, true},
		// A read-only child stays a read.
		{"-P 2", `curl -s https://target.lab.local/{} ::: one`, false},
		{"-d ,", `curl -s https://target.lab.local/{} ::: one`, false},
		{`--tagstring "curl -d a=1"`, `curl -s https://target.lab.local/{} ::: one`, false},
		{"-P $(nproc)", `curl -s https://target.lab.local/{} ::: one`, false},
		{"--tagstring x", `echo curl -d 'a=1' https://target.lab.local/api ::: one`, false},
		{"--line-buffered", `echo curl -d 'a=1' https://target.lab.local/api ::: one`, false},
	} {
		cmd := "parallel " + tc.opts + " " + tc.child
		t.Run(cmd, func(t *testing.T) {
			input, _ := json.Marshal(map[string]string{"command": cmd})
			if hosts, mut := ClassifyHTTPAction("Bash", input, cmd, ""); mut != tc.wantMut {
				t.Errorf("ClassifyHTTPAction: mutating = %v, want %v (hosts=%v)", mut, tc.wantMut, hosts)
			}
			ctx := WithStatefulActor(WithStatefulGuard(context.Background(), NewStatefulTargetGuard()), "task-1", 7)
			err := CheckStatefulTool(ctx, "Bash", input, cmd, "")
			if tc.wantMut && (err == nil || !strings.Contains(err.Error(), "pre-mutation baseline required")) {
				t.Errorf("CheckStatefulTool: err = %v, want a missing baseline", err)
			}
			if !tc.wantMut && err != nil {
				t.Errorf("CheckStatefulTool: err = %v, want nil for a read", err)
			}
		})
	}
}

// TestExecWrapperChildWithSubstitution pins that a substitution in the child
// command neither hides a known HTTP client nor makes an unknown program a read.
func TestExecWrapperChildWithSubstitution(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		cmd     string
		wantMut bool
	}{
		{"parallel -j 2 curl$(true) -d 'a=1' https://target.lab.local/api ::: one", true},
		{"find . -exec curl$(true) -d 'a=1' https://target.lab.local/api \\;", true},
		{"parallel -P $(nproc) curl -H \"X: $(id)\" -d 'a=1' https://target.lab.local/api ::: one", true},
		{"parallel \"$(command -v curl)\" -d 'a=1' https://target.lab.local/api ::: one", true},
		{"parallel $(command -v curl) -d 'a=1' https://target.lab.local/api ::: one", true},
		{"parallel $CURL -d 'a=1' https://target.lab.local/api ::: one", true},
		{"find . -exec \"$(command -v curl)\" -d 'a=1' https://target.lab.local/api \\;", true},
		{"parallel timeout $(echo 5) curl -d 'a=1' https://target.lab.local/api ::: one", true},
		{"find . -exec timeout $(echo 5) curl -d 'a=1' https://target.lab.local/api \\;", true},
		{"parallel -l $(true)curl -d 'a=1' https://target.lab.local/api ::: one", true},
		{"parallel -l $CURL -d 'a=1' https://target.lab.local/api ::: one", true},
		{"parallel -l $N curl -s https://target.lab.local/{} ::: one", false},
		{"parallel \"$(command -v curl)\" -s https://target.lab.local/{} ::: -d a=1", false},
		{"parallel \"$(command -v curl)\" -s https://target.lab.local/{} \":::\" -d a=1", false},
		{"parallel \"$(command -v curl)\" -s https://target.lab.local/{} \\::: -d a=1", false},
		{"parallel -j 2 curl$(true) -s https://target.lab.local/{} ::: one", false},
		{"parallel \"$(command -v curl)\" -s https://target.lab.local/{} ::: one", false},
		{"parallel \"$(dirname x)/echo\" curl -d 'a=1' https://target.lab.local/api ::: one", false},
		{"find . -exec echo $(id) curl -d 'a=1' https://target.lab.local/api \\;", false},
	} {
		t.Run(tc.cmd, func(t *testing.T) {
			input, _ := json.Marshal(map[string]string{"command": tc.cmd})
			if hosts, mut := ClassifyHTTPAction("Bash", input, tc.cmd, ""); mut != tc.wantMut {
				t.Errorf("mutating = %v, want %v (hosts=%v)", mut, tc.wantMut, hosts)
			}
		})
	}
}
