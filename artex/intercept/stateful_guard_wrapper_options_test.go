package intercept

import (
	"context"
	"encoding/json"
	"slices"
	"strings"
	"testing"
)

// TestStatefulGuardWrapperOptions pins the mutation lease for HTTP clients
// behind a command wrapper. The unwrapper kept its own, shorter option
// lists, so a wrapper or option missing there hid the client and the request
// was classified read-only.
func TestStatefulGuardWrapperOptions(t *testing.T) {
	t.Parallel()
	const post = `curl -X POST https://target.lab.local/api`
	cases := []struct {
		name    string
		command string
		wantMut bool
	}{
		{"sudo_long_user", `sudo --user root ` + post, true},
		{"sudo_long_user_attached", `sudo --user=root ` + post, true},
		{"sudo_chdir", `sudo -D /tmp ` + post, true},
		{"sudo_assignment", `sudo FOO=bar ` + post, true},
		{"sudo_options_and_assignment", `sudo -n --user root FOO=bar ` + post, true},
		{"sudo_options_after_assignment", `sudo FOO=bar -u root ` + post, true},
		{"stdbuf_long_output", `stdbuf --output 0 ` + post, true},
		{"setsid", `setsid ` + post, true},
		{"setsid_flags", `setsid -f --wait ` + post, true},
		{"ionice_class", `ionice -c 3 ` + post, true},
		{"ionice_long_class", `ionice --class 2 --classdata 7 ` + post, true},
		{"doas", `doas -u root ` + post, true},
		{"flock", `flock /tmp/lock ` + post, true},
		{"taskset", `taskset -c 0 ` + post, true},
		{"httpie_child", `setsid http POST https://target.lab.local/api a=1`, true},
		{"body_flag_child", `ionice -c 3 curl -d 'a=1' https://target.lab.local/api`, true},

		{"env_split_string", `env -S "` + post + `"`, true},
		{"env_split_string_attached", `env -S"` + post + `"`, true},
		{"env_split_string_long", `env --split-string "` + post + `"`, true},
		{"env_split_string_long_attached", `env --split-string="` + post + `"`, true},
		{"env_split_string_bundled", `env -iS "` + post + `"`, true},
		{"env_split_string_after_value", `env -u FOO -S "` + post + `"`, true},
		{"env_split_string_options_inside", `env -S "-i -u FOO BAR=1 ` + post + `"`, true},
		{"env_split_string_trailing_args", `env -S http POST https://target.lab.local/api`, true},
		{"env_split_string_quotes", `env -S "sh -c '` + post + `'"`, true},
		{"env_split_string_operator_is_text", `env -S "` + post + `?a=1&b=2"`, true},
		{"env_split_string_escaped_blank", `env -S '-i curl\_' -X POST https://target.lab.local/api`, true},
		{"env_split_string_quoted_payload_and_operator", `env -S '-i sh -c "curl -X POST \"\$1\"" sh https://target.lab.local/api?a=1&b=2'`, true},
		{"env_split_string_expanded_body_item", `ITEM=a=1 env -S 'http --ignore-stdin https://target.lab.local/api ${ITEM}'`, true},
		{"env_split_string_expanded_body_item_with_blank", `ITEM=a=1 env -S 'http --ignore-stdin https://target.lab.local/api "${ITEM} "'`, true},
		{"env_split_string_expansion_in_payload", `env -S 'sh -c "curl -X POST https://target.lab.local/api/${ID}"'`, true},
		{"env_split_string_newline_in_payload", `env -S 'sh -c "echo ok\ncurl -X POST https://target.lab.local/api"'`, true},
		{"env_split_string_unquoted_newline_in_payload", `env -S 'sh -c "echo ok"\n"curl -X POST https://target.lab.local/api"'`, true},
		{"env_split_string_expanded_method", `METHOD=POST env -S 'http ${METHOD} https://target.lab.local/api'`, true},
		{"expanded_method", `http $METHOD https://target.lab.local/api`, true},
		{"expanded_method_and_path", `http $METHOD https://target.lab.local/api/$ID`, true},
		{"xargs_bare_eof", `xargs --eof curl -d a=1 https://target.lab.local/api`, true},
		{"xargs_bare_max_lines", `xargs --max-lines curl -d a=1 https://target.lab.local/api`, true},
		{"unknown_option_takes_value", `sudo --unknown val ` + post, true},
		{"unknown_short_option_takes_value", `stdbuf -z 0 curl -d a=1 https://target.lab.local/api`, true},
		{"unknown_option_before_shell", `sudo --unknown val sh -c '` + post + `'`, true},
		{"unknown_option_after_assignment", `sudo A=1 --unknown val ` + post, true},
		{"unknown_option_nested_wrappers", `sudo --unknown val nice --other val ` + post, true},
		{"unknown_option_find_child", `find . -exec sudo --unknown val curl -d a=1 https://target.lab.local/api \;`, true},
		{"unknown_option_python_argv", `python3 -c 'import subprocess; subprocess.run(["sudo", "--unknown", "val", "curl", "-X", "POST", "https://target.lab.local/api"])'`, true},
		{"unknown_option_adb_shell", `adb shell sudo --unknown val ` + post, true},
		{"too_many_readings", `sudo ` + strings.Repeat(`--unknown val `, 9) + post, true},
		{"env_unset_named_S", `env -u S ` + post, true},

		{"nested_shell", `sh -c 'sudo --user root ` + post + `'`, true},
		{"nested_wrappers", `sudo -u root env -S "` + post + `"`, true},
		{"nested_xargs", `xargs -n 1 sudo --user root ` + post, true},
		{"find_child_assignment", `find . -exec sudo FOO=bar curl -d a=1 https://target.lab.local/api \;`, true},
		{"python_argv_literals", `python3 -c 'import subprocess; subprocess.run(["setsid", "curl", "-X", "POST", "https://target.lab.local/api"])'`, true},

		// Forms the old option lists already handled.
		{"sudo_short_user", `sudo -u root ` + post, true},
		{"env_unset", `env -u FOO A=1 ` + post, true},
		{"timeout", `timeout -k 1 10 ` + post, true},
		{"nice_number", `nice -10 ` + post, true},
		{"time_program", `/usr/bin/time -p ` + post, true},
		{"busybox", `busybox env ` + post, true},

		// Reads stay reads, and an option's value is not the command.
		{"sudo_long_user_get", `sudo --user root curl https://target.lab.local/api`, false},
		{"unknown_option_get", `sudo --unknown val curl https://target.lab.local/api`, false},
		{"unknown_option_adb_shell_get", `adb shell sudo --unknown val curl https://target.lab.local/api`, false},
		{"setsid_get", `setsid curl https://target.lab.local/api`, false},
		{"env_split_string_get", `env -S "curl https://target.lab.local/api"`, false},
		{"env_help_before_split_string", `env --help -S "` + post + `"`, false},
		{"env_split_string_literal_dollar", `env -S "http https://target.lab.local/api '\${ITEM}'"`, false},
		{"env_split_string_expanded_header", `env -S 'http https://target.lab.local/api "Authorization:Bearer ${TOKEN}"'`, false},
		{"env_split_string_expanded_query", `env -S 'http https://target.lab.local/api q==${TERM}'`, false},
		{"expanded_url_with_header", `BASE=https://target.lab.local/api; http $BASE Accept:text/html`, false},
		{"expanded_url_with_query", `BASE=https://target.lab.local/api; http $BASE q==1`, false},
		{"expanded_url_with_slash_in_query_name", `BASE=https://target.lab.local/api; http $BASE filter/name==1`, false},
		{"expanded_method_offline", `http --offline $METHOD https://preview.lab.local; http https://target.lab.local/api`, false},
		{"env_split_string_echo", `env -S "echo ` + post + `"`, false},
		{"sudo_echo", `sudo --user root echo ` + post, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			input, err := json.Marshal(map[string]string{"command": tc.command})
			if err != nil {
				t.Fatal(err)
			}
			hosts, mutating := ClassifyHTTPAction("Bash", input, tc.command, "")
			if mutating != tc.wantMut {
				t.Errorf("ClassifyHTTPAction(%q) mutating = %v, want %v", tc.command, mutating, tc.wantMut)
			}
			if len(hosts) != 1 || hosts[0] != "target.lab.local" {
				t.Errorf("ClassifyHTTPAction(%q) hosts = %v, want [target.lab.local]", tc.command, hosts)
			}
			g := NewStatefulTargetGuard()
			ctx := WithStatefulActor(WithStatefulGuard(context.Background(), g), "task-1", 1)
			if err := CheckStatefulTool(ctx, "Bash", input, tc.command, ""); (err != nil) != tc.wantMut {
				t.Errorf("CheckStatefulTool(%q) = %v, want a missing-baseline error: %v", tc.command, err, tc.wantMut)
			}
			// With a baseline the first intent takes the lease and a second
			// one is refused, unless the command only reads.
			g.RecordBaseline("task-1", "target.lab.local")
			if err := CheckStatefulTool(ctx, "Bash", input, tc.command, ""); err != nil {
				t.Errorf("CheckStatefulTool(%q) with a baseline = %v, want nil", tc.command, err)
			}
			other := WithStatefulActor(WithStatefulGuard(context.Background(), g), "task-1", 2)
			err = CheckStatefulTool(other, "Bash", input, tc.command, "")
			if held := err != nil && strings.Contains(err.Error(), "mutation lease for host target.lab.local"); held != tc.wantMut {
				t.Errorf("CheckStatefulTool(%q) from a second intent = %v, want a lease conflict: %v", tc.command, err, tc.wantMut)
			}
		})
	}
}

// TestStatefulGuardSplitStringAssignments covers a split string that assigns both
// the host of a skipped preview and the host of a mutation: only the second one
// is charged, whichever wrapper the assignments are in.
func TestStatefulGuardSplitStringAssignments(t *testing.T) {
	t.Parallel()
	const payload = `sh -c "http --offline \$PREVIEW; curl -X POST \$TARGET"`
	for _, cmd := range []string{
		`env -S 'PREVIEW=https://preview.lab.local TARGET=https://target.lab.local/api ` + payload + `'`,
		`env PREVIEW=https://preview.lab.local env -S 'TARGET=https://target.lab.local/api ` + payload + `'`,
		`env TARGET=https://target.lab.local/api env -S 'PREVIEW=https://preview.lab.local ` + payload + `'`,
		`env --argv0=https://target.lab.local/api -S 'sh -c "http --offline https://preview.lab.local; curl -X POST \$0"'`,
		`env --argv0 https://target.lab.local/api -S 'sh -c "http --offline https://preview.lab.local; curl -X POST \$0"'`,
		`env -S $'-i URL=https://target.lab.local/api sh -c "http --offline \\$URL; env -S \'http POST \\${URL}\'"'`,
		`http --offline https://preview.lab.local; sudo --unknown val ` + `curl -X POST https://target.lab.local/api`,
	} {
		input, err := json.Marshal(map[string]string{"command": cmd})
		if err != nil {
			t.Fatal(err)
		}
		hosts, mutating := ClassifyHTTPAction("Bash", input, cmd, "")
		if !mutating || !slices.Equal(hosts, []string{"target.lab.local"}) {
			t.Errorf("ClassifyHTTPAction(%q) = %v, %v, want only target.lab.local and mutating", cmd, hosts, mutating)
		}
	}
}

// TestStatefulGuardSplitStringKeepsPayloadHosts covers a split string whose shell
// payload also has a skipped local-only request: the host the mutation reads from
// an assignment inside the string must still be charged.
func TestStatefulGuardSplitStringKeepsPayloadHosts(t *testing.T) {
	t.Parallel()
	cmd := `env -S '-i URL=https://target.lab.local/api sh -c "http --offline https://preview.lab.local; curl -X POST \$URL"'`
	input, err := json.Marshal(map[string]string{"command": cmd})
	if err != nil {
		t.Fatal(err)
	}
	hosts, mutating := ClassifyHTTPAction("Bash", input, cmd, "")
	if !mutating || !slices.Contains(hosts, "target.lab.local") {
		t.Errorf("ClassifyHTTPAction(%q) = %v, %v, want target.lab.local and mutating", cmd, hosts, mutating)
	}
	ctx := WithStatefulActor(WithStatefulGuard(context.Background(), NewStatefulTargetGuard()), "task-1", 1)
	if err := CheckStatefulTool(ctx, "Bash", input, cmd, ""); err == nil {
		t.Errorf("CheckStatefulTool(%q) = nil, want a missing-baseline error", cmd)
	}
}
