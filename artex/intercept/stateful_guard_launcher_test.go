package intercept

import (
	"encoding/hex"
	"encoding/json"
	"slices"
	"strings"
	"testing"
)

// tmux runs the command text its subcommands carry, and bwrap runs the argv
// after its own options. The argv deny and ask rules already unwrap both,
// but the mutation classification did not: a POST behind either was
// classified read-only, so it needed no baseline and took no mutation
// lease, and its completion could be recorded as the read-only baseline
// for the host.
func TestClassifyHTTPActionTmuxBwrapCommand(t *testing.T) {
	cases := []struct {
		name    string
		command string
		want    bool
	}{
		{"tmux new-session quoted post", `tmux new-session -d 'curl -X POST https://api.example.test/x'`, true},
		{"tmux new-session argv post", `tmux new-session -d curl -X POST https://api.example.test/x`, true},
		{"tmux new-window quoted post", `tmux new-window 'curl -d a=1 https://api.example.test/x'`, true},
		{"tmux split-window quoted post", `tmux split-window -h 'curl -X DELETE https://api.example.test/x'`, true},
		{"tmux respawn-pane quoted post", `tmux respawn-pane -k 'curl -X PUT https://api.example.test/x'`, true},
		{"tmux respawn-window argv post", `tmux respawn-window -k curl -X PATCH https://api.example.test/x`, true},
		{"tmux display-popup quoted post", `tmux display-popup -E 'curl -X POST https://api.example.test/x'`, true},
		{"tmux run-shell post", `tmux run-shell 'curl -X POST https://api.example.test/x'`, true},
		{"tmux run-shell background post", `tmux run-shell -b 'curl -X POST https://api.example.test/x'`, true},
		{"tmux global shell command post", `tmux -c 'curl -X POST https://api.example.test/x'`, true},
		{"tmux socket option value skipped", `tmux -L work new-session -d 'curl -X POST https://api.example.test/x'`, true},
		{"tmux session name option value skipped", `tmux new-session -d -s curl 'curl -X POST https://api.example.test/x'`, true},
		{"tmux environment option value skipped", `tmux new-session -d -e MODE=curl 'curl -X POST https://api.example.test/x'`, true},
		{"tmux chained subcommand post", `tmux new-session -d 'echo hi' \; run-shell 'curl -X POST https://api.example.test/x'`, true},
		{"tmux run-shell command string post", `tmux run-shell -C "run-shell 'curl -X POST https://api.example.test/x'"`, true},
		{"tmux if-shell condition post", `tmux if-shell 'curl -X POST https://api.example.test/x' 'display-message ok'`, true},
		{"tmux pipe-pane post", `tmux pipe-pane 'curl -X POST https://api.example.test/x'`, true},
		{"tmux send-keys post with enter", `tmux send-keys 'curl -X POST https://api.example.test/x' Enter`, true},
		{"tmux behind a wrapper", `sudo tmux run-shell 'curl -X POST https://api.example.test/x'`, true},
		{"tmux inside a shell payload", `sh -c "tmux run-shell 'curl -X POST https://api.example.test/x'"`, true},
		{"tmux as a find child", `find . -exec tmux run-shell 'curl -X POST https://api.example.test/x' \;`, true},
		{"tmux as a parallel child", `parallel tmux run-shell 'curl -X POST https://api.example.test/x' ::: a`, true},
		{"bwrap post after bind options", `bwrap --ro-bind / / --dev /dev curl -X POST https://api.example.test/x`, true},
		{"bwrap post after separator", `bwrap --ro-bind / / -- curl -X POST https://api.example.test/x`, true},
		{"bwrap shell payload post", `bwrap --ro-bind / / sh -c 'curl -X POST https://api.example.test/x'`, true},
		{"bwrap setenv value skipped", `bwrap --setenv MODE curl curl -X POST https://api.example.test/x`, true},
		{"bwrap bind destination skipped", `bwrap --bind /tmp curl curl -X POST https://api.example.test/x`, true},
		{"bwrap behind a wrapper", `timeout 5 bwrap --ro-bind / / curl -d a=1 https://api.example.test/x`, true},
		{"bwrap inside a shell payload", `sh -c 'bwrap --ro-bind / / curl -X POST https://api.example.test/x'`, true},
		{"bwrap as a find child", `find . -exec bwrap --ro-bind / / curl -X POST https://api.example.test/x \;`, true},
		{"bwrap as a parallel child", `parallel bwrap --ro-bind / / curl -X POST https://api.example.test/x ::: a`, true},
		{"tmux new-session read-only command", `tmux new-session -d 'curl https://api.example.test/x'`, false},
		{"tmux run-shell read-only command", `tmux run-shell 'curl https://api.example.test/x'`, false},
		{"tmux list-sessions", `tmux list-sessions`, false},
		{"tmux new-session without a command", `tmux new-session -d`, false},
		{"tmux send-keys without enter", `tmux send-keys 'curl -X POST https://api.example.test/x'`, false},
		{"tmux printed payload", `tmux run-shell 'echo curl -X POST https://api.example.test/x'`, false},
		{"quoted printed payload with an unclosed quote as a find child", `find . -exec sh -c "'echo \"curl -X POST https://api.example.test/x'" \;`, false},
		{"quoted client payload with an unclosed quote as a find child", `find . -exec sh -c "'curl -X POST https://api.example.test/x \"y'" \;`, true},
		{"tmux mentioned as text", `echo 'tmux run-shell curl -X POST https://api.example.test/x'`, false},
		{"tmux opaque payload", `tmux run-shell "$CMD"`, false},
		{"bwrap read-only command", `bwrap --ro-bind / / --dev /dev curl https://api.example.test/x`, false},
		{"bwrap without a command", `bwrap --ro-bind / / --dev /dev`, false},
		{"bwrap printed payload", `bwrap --ro-bind / / echo curl -X POST https://api.example.test/x`, false},
		{"bwrap mentioned as text", `echo 'bwrap curl -X POST https://api.example.test/x'`, false},
		{"bwrap opaque bind source, fixed command", `bwrap --bind "$SRC" / curl -X POST https://api.example.test/x`, true},
		{"bwrap opaque command", `bwrap --ro-bind / / "$CMD"`, false},
		{"tmux at the nesting depth boundary", `sh -c 'sh -c "sh -c \"tmux run-shell '\''curl -X POST https://api.example.test/x'\''\""'`, true},
		{"bwrap running tmux post", `bwrap --ro-bind / / tmux run-shell 'curl -X POST https://api.example.test/x'`, true},
		{"tmux running bwrap post", `tmux run-shell 'bwrap --ro-bind / / curl -X POST https://api.example.test/x'`, true},
		{"printed tmux payload as a find child", `find . -exec tmux run-shell 'echo curl -X POST https://api.example.test/x' \;`, false},
		{"printed bwrap payload as a find child", `find . -exec bwrap --ro-bind / / echo curl -X POST https://api.example.test/x \;`, false},
		{"mixed quote shell payload as a find child", `find . -exec sh -c cu'rl -X POST https://api.example.test/x' \;`, true},
		{"mixed quote shell payload as a parallel child", `parallel sh -c cu'rl -X POST https://api.example.test/x' ::: a`, true},
		{"printed mixed quote shell payload as a find child", `find . -exec sh -c ec'ho curl -X POST https://api.example.test/x' \;`, false},
		{"tmux send-keys as a find child", `find . -exec tmux send-keys 'curl -X POST https://api.example.test/x' Enter \;`, true},
		{"tmux send-keys as a parallel child", `parallel tmux send-keys 'curl -X POST https://api.example.test/x' Enter ::: a`, true},
		{"tmux if-shell as a find child", `find . -exec tmux if-shell 'curl -X POST https://api.example.test/x' 'display-message ok' \;`, true},
		{"tmux set-hook as a find child", `find . -exec tmux set-hook after-new-session "run-shell 'curl -X POST https://api.example.test/x'" \;`, true},
		{"tmux set-option as a find child", `find . -exec tmux set-option default-command 'curl -X POST https://api.example.test/x' \;`, true},
		{"tmux if-shell format condition is not a command", `tmux if-shell -F "run-shell 'curl -X POST https://api.example.test/x'" 'display-message ok'`, false},
		{"tmux if-shell format branch post", `tmux if-shell -F '#{==:#{session_name},work}' "run-shell 'curl -X POST https://api.example.test/x'"`, true},
		{"tmux send-keys literal enter word", `tmux send-keys -l 'curl -X POST https://api.example.test/x' Enter`, false},
		{"tmux send-keys literal embedded newline", `tmux send-keys -l $'curl -X POST https://api.example.test/x\n'`, true},
		{"tmux send-keys embedded newline submits", `tmux send-keys $'curl -X POST https://api.example.test/x\n'`, true},
		{"tmux send-keys unsubmitted tail", `tmux send-keys 'echo ok' Enter 'curl -X POST https://api.example.test/x'`, false},
		{"tmux send-keys submitted head", `tmux send-keys 'curl -X POST https://api.example.test/x' Enter 'echo ok'`, true},
		{"tmux run-shell positional url", `tmux run-shell 'curl -X POST #{1}' https://api.example.test/x`, true},
		{"tmux run-shell positional method", `tmux run-shell 'curl -X #{1} https://api.example.test/x' POST`, true},
		{"tmux run-shell printed positional", `tmux run-shell 'echo curl -X POST #{1}' https://api.example.test/x`, false},
		{"bwrap setenv note is not a curl flag", `bwrap --ro-bind / / --setenv NOTE 'note -X POST' curl https://api.example.test/x`, false},
		{"tmux session name is not a curl flag", `tmux new-session -d -s 'curl -X POST https://api.example.test/x' 'curl https://api.example.test/x'`, false},
		{"tmux send-keys interrupt clears the line", `tmux send-keys 'curl -X POST https://api.example.test/x' C-c 'echo ok' Enter`, false},
		{"tmux run-shell positional as a find child", `find . -exec tmux run-shell 'curl -X POST #{1}' https://api.example.test/x \;`, true},
		{"env split-string expanded program as a find child", `find /dev/null -exec env -S '${CURL} -d x https://api.example.test/x' \;`, true},
		{"env split-string expanded program as a parallel child", `parallel env -S '${CURL} -d x https://api.example.test/x' ::: a`, true},
		{"env split-string quoted dollar stays literal", `find /dev/null -exec env -S "'\${CURL} -d x https://api.example.test/x'" \;`, false},
		{"escaped quote shell payload as a find child", `find . -exec sh -c '\"curl -X POST https://api.example.test/x\"' \;`, false},
		{"escaped quote shell payload as a parallel child", `parallel sh -c '\"curl -X POST https://api.example.test/x\"' ::: a`, false},
		{"tmux window name is not a queued reading flag", `tmux new-window -n 'a -X POST' curl https://api.example.test/x \; new-window curl https://api.example.test/y`, false},
		{"bwrap attached body value with a space", `bwrap --ro-bind / / curl -d'a b' https://api.example.test/x`, true},
		{"bwrap long body value with a space", `bwrap --ro-bind / / curl --data='a b' https://api.example.test/x`, true},
		{"tmux argv attached body value with a space", `tmux new-window curl -d'a b' https://api.example.test/x`, true},
		{"bwrap attached body value with a space as a find child", `find . -exec bwrap --ro-bind / / curl -d'a b' https://api.example.test/x \;`, true},
		{"bwrap attached body value with a space as a parallel child", `parallel bwrap --ro-bind / / curl -d'a b' https://api.example.test/x ::: a`, true},
		{"bwrap attached expanded body value", `bwrap --ro-bind / / curl -d"$BODY" https://api.example.test/x`, true},
		{"tmux argv attached expanded body value", `tmux new-window curl -d"$BODY" https://api.example.test/x`, true},
		{"bwrap long expanded body value", `bwrap --ro-bind / / curl --data="$BODY" https://api.example.test/x`, true},
		{"bwrap header value is not a body flag", `bwrap --ro-bind / / curl -H '-da b' https://api.example.test/x`, false},
		{"bwrap grpcurl verbose then attached body", `bwrap --ro-bind / / grpcurl -v -d'a b' api.example.test:443 pkg.Svc/Method`, true},
		{"bwrap grpcurl header value is not a body flag", `bwrap --ro-bind / / grpcurl -H '-da b' api.example.test:443 pkg.Svc/Method`, false},
		{"bwrap grpcurl single dash header value is not a body flag", `bwrap --ro-bind / / grpcurl -header '-da b' api.example.test:443 pkg.Svc/Method`, false},
		{"bwrap grpcurl plaintext then attached body", `bwrap --ro-bind / / grpcurl --plaintext -d'a b' api.example.test:443 pkg.Svc/Method`, true},
		{"bwrap grpcurl long header value is not a body flag", `bwrap --ro-bind / / grpcurl --header '-da b' api.example.test:443 pkg.Svc/Method`, false},
		{"bwrap ffuf silent then attached body", `bwrap --ro-bind / / ffuf -s -d'a b' -u https://api.example.test/FUZZ`, true},
		{"bwrap wfuzz color then attached body", `bwrap --ro-bind / / wfuzz -c -d'a b' https://api.example.test/FUZZ`, true},
		{"bwrap hurl verbose then attached form", `bwrap --ro-bind / / hurl -v --form='a b' https://api.example.test/x`, true},
		{"bwrap hurl user-agent value is not a body flag", `bwrap --ro-bind / / hurl -A '-da b' https://api.example.test/x`, false},
		{"bwrap hurl cert value is not a body flag", `bwrap --ro-bind / / hurl -E '-da b' https://api.example.test/x`, false},
		{"bwrap hurl cookie value is not a body flag", `bwrap --ro-bind / / hurl -b '-da b' https://api.example.test/x`, false},
		{"bwrap hurl cookie-jar value is not a body flag", `bwrap --ro-bind / / hurl -c '-da b' https://api.example.test/x`, false},
		{"bwrap hurl max-time value is not a body flag", `bwrap --ro-bind / / hurl -m '-da b' https://api.example.test/x`, false},
		{"bwrap attached expanded body value as a find child", `find . -exec bwrap --ro-bind / / curl -d"$BODY" https://api.example.test/x \;`, true},
		{"bwrap attached expanded body value as a parallel child", `parallel bwrap --ro-bind / / curl -d"$BODY" https://api.example.test/x ::: a`, true},
		{"tmux send-keys backspace edits the line", `tmux send-keys 'curl -X POST https://api.example.test/xY' BSpace Enter`, true},
		{"tmux send-keys backspace cannot cross a submission", `tmux send-keys 'curl -X POST https://api.example.test/x' Enter BSpace BSpace 'echo ok' Enter`, true},
		{"tmux send-keys line kill cannot cross a submission", `tmux send-keys 'curl -X POST https://api.example.test/x' Enter 'echo ok' C-u Enter`, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			hosts, mutating := ClassifyHTTPAction("Bash", json.RawMessage(`{}`), tc.command, "")
			if mutating != tc.want {
				t.Fatalf("mutating = %v, want %v for %q", mutating, tc.want, tc.command)
			}
			if tc.want && !slices.Contains(hosts, "api.example.test") {
				t.Fatalf("hosts = %v, want api.example.test for %q", hosts, tc.command)
			}
		})
	}
}

// Launcher environment values feed the child through a variable, so host
// filtering must see them under their name: a value read by the mutating
// request keeps its host, a value read only by an offline preview drops.
func TestClassifyHTTPActionLauncherEnvironmentHosts(t *testing.T) {
	cases := []struct {
		name    string
		command string
	}{
		{"bwrap setenv feeds post", `bwrap --ro-bind / / --setenv URL https://api.example.test/x sh -c 'curl -X POST "$URL"; http --offline https://preview.example.test'`},
		{"tmux session env feeds post", `tmux new-session -d -e URL=https://api.example.test/x 'curl -X POST "$URL"; http --offline https://preview.example.test'`},
		{"bwrap setenv feeds only preview", `bwrap --ro-bind / / --setenv URL https://preview.example.test sh -c 'http --offline "$URL"; curl -X POST https://api.example.test/x'`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			hosts, mutating := ClassifyHTTPAction("Bash", json.RawMessage(`{}`), tc.command, "")
			if !mutating {
				t.Fatalf("mutating = false, want true for %q", tc.command)
			}
			if !slices.Equal(hosts, []string{"api.example.test"}) {
				t.Fatalf("hosts = %v, want [api.example.test] for %q", hosts, tc.command)
			}
		})
	}
}

// send-keys -H types hexadecimal bytes: the decoded destination must be
// retained for host collection even though the source text holds no URL.
func TestClassifyHTTPActionTmuxSendKeysHex(t *testing.T) {
	hexKeys := func(s string) string {
		enc := hex.EncodeToString([]byte(s))
		var keys []string
		for i := 0; i < len(enc); i += 2 {
			keys = append(keys, enc[i:i+2])
		}
		return strings.Join(keys, " ")
	}
	hosts, mutating := ClassifyHTTPAction("Bash", json.RawMessage(`{}`),
		"tmux send-keys -H "+hexKeys("curl -X POST https://api.example.test/x\r"), "")
	if !mutating || !slices.Contains(hosts, "api.example.test") {
		t.Fatalf("hosts = %v, mutating = %v, want api.example.test and true", hosts, mutating)
	}
	hosts, mutating = ClassifyHTTPAction("Bash", json.RawMessage(`{}`),
		"tmux send-keys -H "+hexKeys("http --offline https://preview.example.test; curl -X POST https://api.example.test/x\n"), "")
	if !mutating || !slices.Equal(hosts, []string{"api.example.test"}) {
		t.Fatalf("hosts = %v, mutating = %v, want [api.example.test] and true", hosts, mutating)
	}
	hosts, mutating = ClassifyHTTPAction("Bash", json.RawMessage(`{}`),
		"tmux send-keys -H "+hexKeys("curl -X POST https://api.example.test/x"), "")
	if mutating {
		t.Fatalf("hosts = %v, mutating = true, want false without a submission byte", hosts)
	}
	// The decoded destination must also reach host collection when the
	// send-keys reading is a find or parallel child, or a secondary
	// reading behind an earlier subcommand: the source text holds no
	// URL for the statement scan to recover.
	for _, command := range []string{
		`find /dev/null -exec tmux send-keys -H 63 75 72 6c 20 2d 64 20 78 20 68 74 74 70 3a 2f 2f 61 2e 74 65 73 74 0d \;`,
		`parallel tmux send-keys -H 63 75 72 6c 20 2d 64 20 78 20 68 74 74 70 3a 2f 2f 61 2e 74 65 73 74 0d ::: a`,
		`tmux run-shell 'echo ok' \; send-keys -H 63 75 72 6c 20 2d 64 20 78 20 68 74 74 70 3a 2f 2f 61 2e 74 65 73 74 0d`,
	} {
		hosts, mutating = ClassifyHTTPAction("Bash", json.RawMessage(`{}`), command, "")
		if !mutating || !slices.Contains(hosts, "a.test") {
			t.Fatalf("hosts = %v, mutating = %v, want a.test and true for %q", hosts, mutating, command)
		}
	}
	// A read-only secondary reading still decodes a destination the
	// statement text never names: the host must be retained so the
	// completed read can establish its baseline.
	hosts, mutating = ClassifyHTTPAction("Bash", json.RawMessage(`{}`),
		`tmux run-shell 'echo ok' \; send-keys -H `+hexKeys("curl https://a.test\r"), "")
	if mutating || !slices.Contains(hosts, "a.test") {
		t.Fatalf("hosts = %v, mutating = %v, want a.test and false for a read-only secondary reading", hosts, mutating)
	}
	// The same holds when the read-only send-keys reading is a find or
	// parallel child: dropping its decoded host would leave the
	// completed read with no baseline to record.
	for _, command := range []string{
		`find /dev/null -exec tmux send-keys -H ` + hexKeys("curl https://a.test\r") + ` \;`,
		`parallel tmux send-keys -H ` + hexKeys("curl https://a.test\r") + ` ::: a`,
	} {
		hosts, mutating = ClassifyHTTPAction("Bash", json.RawMessage(`{}`), command, "")
		if mutating || !slices.Contains(hosts, "a.test") {
			t.Fatalf("hosts = %v, mutating = %v, want a.test and false for %q", hosts, mutating, command)
		}
	}
	// A decoded offline preview is not a read: its host stays out, so
	// completing it records no baseline.
	hosts, mutating = ClassifyHTTPAction("Bash", json.RawMessage(`{}`),
		`find /dev/null -exec tmux send-keys -H `+hexKeys("http --offline https://preview.example.test\r")+` \;`, "")
	if mutating || slices.Contains(hosts, "preview.example.test") {
		t.Fatalf("hosts = %v, mutating = %v, want no preview.example.test and false for a decoded offline preview", hosts, mutating)
	}
	// The same exclusion holds when the decoded payload itself runs
	// the preview through another exec wrapper, outer find or
	// parallel alike: the raw payload scan must not put the preview
	// host back. A genuine read beside the preview keeps its host.
	for _, command := range []string{
		`find /dev/null -exec tmux send-keys -H ` + hexKeys("find /dev/null -exec http --offline https://preview.example.test \\;\r") + ` \;`,
		`parallel tmux send-keys -H ` + hexKeys("parallel http --offline https://preview.example.test ::: a\r") + ` ::: a`,
		`find /dev/null -exec http --offline https://preview.example.test \;`,
		// A prefix assignment feeds the preview through the
		// wrapper environment: the assignment literal is not a
		// read either.
		`URL=https://preview.example.test find /dev/null -exec http --offline $URL \;`,
		`URL=https://preview.example.test parallel http --offline $URL ::: a`,
	} {
		hosts, mutating = ClassifyHTTPAction("Bash", json.RawMessage(`{}`), command, "")
		if mutating || slices.Contains(hosts, "preview.example.test") {
			t.Fatalf("hosts = %v, mutating = %v, want no preview.example.test and false for %q", hosts, mutating, command)
		}
	}
	hosts, mutating = ClassifyHTTPAction("Bash", json.RawMessage(`{}`),
		`find /dev/null -exec tmux send-keys -H `+hexKeys("find /dev/null -exec http --offline https://preview.example.test \\;; curl https://a.test\r")+` \;`, "")
	if mutating || slices.Contains(hosts, "preview.example.test") || !slices.Contains(hosts, "a.test") {
		t.Fatalf("hosts = %v, mutating = %v, want a.test without preview.example.test and false beside a nested preview", hosts, mutating)
	}
	// tmux reads each -H argument as one hexadecimal number and skips
	// a value above 0xff, so a whole command spelled as one argument
	// types nothing.
	hosts, mutating = ClassifyHTTPAction("Bash", json.RawMessage(`{}`),
		`tmux send-keys -H 6375726c202d5820504f53542068747470733a2f2f612e746573740d`, "")
	if mutating || slices.Contains(hosts, "a.test") {
		t.Fatalf("hosts = %v, mutating = %v, want no a.test and false for an oversized -H argument", hosts, mutating)
	}
}

// decodeHexKeys follows tmux 3.3a: strtol with base 16 over the whole
// argument, skipped when empty, negative, above 0xff, or not fully
// consumed. A skipped argument types nothing, so the bytes around it
// still decode.
func TestDecodeHexKeys(t *testing.T) {
	cases := []struct {
		arg  string
		want string
	}{
		{"63", "c"},
		{"0x63", "c"},
		{"0063", "c"},
		{"+63", "c"},
		{" 63", "c"},
		{"0d", "\r"},
		{"00", ""},
		{"", ""},
		{"6375726c", ""},
		{"100", ""},
		{"-1", ""},
		{"63zz", ""},
		{"63 75", ""},
		{"63 ", ""},
		{"zz", ""},
	}
	for _, tc := range cases {
		if got := decodeHexKeys(tc.arg); got != tc.want {
			t.Errorf("decodeHexKeys(%q) = %q, want %q", tc.arg, got, tc.want)
		}
	}
}

// Nested launchers unwrap iteratively: each reading is a suffix of the
// previous argv, so a deep bwrap chain still classifies its command.
func TestClassifyHTTPActionNestedBwrap(t *testing.T) {
	command := strings.Repeat("bwrap --ro-bind / / ", 500) + "curl -X POST https://api.example.test/x"
	hosts, mutating := ClassifyHTTPAction("Bash", json.RawMessage(`{}`), command, "")
	if !mutating || !slices.Contains(hosts, "api.example.test") {
		t.Fatalf("hosts = %v, mutating = %v, want api.example.test and true", hosts, mutating)
	}
}
