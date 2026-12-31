package intercept

import (
	"context"
	"encoding/json"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"

	"mvdan.cc/sh/v3/syntax"
)

// su, runuser, script and sg run a shell command line given as text, and
// watch without -x joins its arguments and runs them through sh -c. The argv
// deny and ask rules already unwrap all of these, but the mutation
// classification did not: a POST behind any of them was classified
// read-only, so it needed no baseline and took no mutation lease, and its
// completion could be recorded as the read-only baseline for the host.
func TestClassifyHTTPActionRunnerCommandText(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name    string
		command string
		want    bool
	}{
		{"su command after user", `su nobody -c 'curl -X POST https://api.example.test/x'`, true},
		{"su command before user", `su -c 'curl -X POST https://api.example.test/x' nobody`, true},
		{"su long command", `su --command='curl -X POST https://api.example.test/x' nobody`, true},
		{"su shell option value skipped", `su -s /bin/bash -c 'curl -d a=1 https://api.example.test/x' nobody`, true},
		{"su attached command", `su nobody -c'curl -X DELETE https://api.example.test/x'`, true},
		{"runuser command text", `runuser -u nobody -c 'curl -X POST https://api.example.test/x'`, true},
		{"runuser direct command", `runuser -u nobody -- curl -X POST https://api.example.test/x`, true},
		{"runuser direct command no separator", `runuser --user=nobody curl -X POST https://api.example.test/x`, true},
		{"script command", `script -qec 'curl -X POST https://api.example.test/x' /dev/null`, true},
		{"script long command", `script --command='curl -X POST https://api.example.test/x' /dev/null`, true},
		{"script timing option value skipped", `script -o /tmp/timing -c 'curl -X POST https://api.example.test/x' /dev/null`, true},
		{"sg command flag", `sg docker -c 'curl -X POST https://api.example.test/x'`, true},
		{"sg bare command", `sg docker 'curl -X POST https://api.example.test/x'`, true},
		{"watch quoted command", `watch 'curl -X POST https://api.example.test/x'`, true},
		{"watch interval quoted command", `watch -n 5 'curl -X POST https://api.example.test/x'`, true},
		{"watch compound command", `watch 'curl -X POST https://api.example.test/x; echo done'`, true},
		{"watch plain argv command", `watch curl -X POST https://api.example.test/x`, true},
		{"watch exec command", `watch -x curl -X POST https://api.example.test/x`, true},
		{"watch differences option", `watch -d curl -X POST https://api.example.test/x`, true},
		{"runner as a find child", `find . -exec su nobody -c 'curl -X POST https://api.example.test/x' \;`, true},
		{"watch as a find child", `find . -exec watch 'curl -X POST https://api.example.test/x' \;`, true},
		{"runner behind a wrapper", `timeout 5 su nobody -c 'curl -X POST https://api.example.test/x'`, true},
		{"runner inside a shell payload", `sh -c "su nobody -c 'curl -X POST https://api.example.test/x'"`, true},
		{"su read-only command", `su nobody -c 'curl https://api.example.test/x'`, false},
		{"script read-only command", `script -c 'curl https://api.example.test/x' /dev/null`, false},
		{"runuser read-only direct command", `runuser -u nobody -- curl https://api.example.test/x`, false},
		{"sg read-only command", `sg docker -c 'curl https://api.example.test/x'`, false},
		{"watch read-only quoted command", `watch 'curl https://api.example.test/x'`, false},
		{"watch read-only exec command", `watch -x curl https://api.example.test/x`, false},
		{"su without a command", `su nobody`, false},
		{"runuser without a command", `runuser -u nobody`, false},
		{"sg without a command", `sg docker`, false},
		{"watch without a command", `watch -n 5`, false},
		{"script typescript only", `script /tmp/typescript`, false},
		{"watch local command", `watch -n 5 echo hello`, false},
		{"runner mentioned as text", `echo 'su nobody -c curl -X POST https://api.example.test/x'`, false},
		{"option value that looks like a command flag", `su -s -c nobody`, false},
		{"printed watch payload as a find child", `find . -exec watch echo curl -X POST https://api.example.test/x \;`, false},
		{"printed su payload as a find child", `find . -exec su nobody -c 'echo curl -X POST https://api.example.test/x' \;`, false},
		{"su positional argument is the request target", `su -s /bin/sh root -c 'curl -X POST "$1"' sh https://api.example.test/x`, true},
		{"watch at the nesting depth boundary", `sh -c 'sh -c "sh -c \"watch curl -X POST https://api.example.test/x\""'`, true},
		{"watch exec at the nesting depth boundary", `sh -c 'sh -c "sh -c \"watch -x curl -X POST https://api.example.test/x\""'`, true},
		{"script at the nesting depth boundary", `sh -c 'sh -c "sh -c \"script -qc \\\"curl -X POST https://api.example.test/x\\\" /dev/null\""'`, true},
		{"runuser separator before a printed command", `runuser -u root -- echo -c 'curl -X POST https://api.example.test/x'`, false},
		{"runuser separator before a direct command with a cookie flag", `runuser -u nobody -- curl -X POST https://api.example.test/x -c /tmp/cookies`, true},
		{"su repeated command last wins mutating", `su root -c 'curl https://api.example.test/x' -c 'curl -X POST https://api.example.test/x'`, true},
		{"su repeated command last wins read-only", `su root -c 'curl -X POST https://api.example.test/x' -c 'curl https://api.example.test/x'`, false},
		{"su repeated attached and long command last wins mutating", `su root --command='curl https://api.example.test/x' -c'curl -X POST https://api.example.test/x'`, true},
		{"su repeated attached and long command last wins read-only", `su root -c'curl -X POST https://api.example.test/x' --command='curl https://api.example.test/x'`, false},
		{"su repeated command runtime payload last", `su root -c 'curl -X POST https://api.example.test/x' -c "$CMD"`, false},
		{"su repeated command runtime payload first", `su root -c "$CMD" -c 'curl -X POST https://api.example.test/x'`, true},
		{"runuser repeated command last wins read-only", `runuser -u root -c 'curl -X POST https://api.example.test/x' -c 'curl https://api.example.test/x'`, false},
		{"script repeated command last wins mutating", `script -c 'curl https://api.example.test/x' -c 'curl -X POST https://api.example.test/x' /dev/null`, true},
		{"su shell option value then a command", `su -s -c -c 'curl -X POST https://api.example.test/x' nobody`, true},
		{"su separator before the user", `su -- root -c 'curl -X POST https://api.example.test/x'`, true},
		{"su repeated command as a find child last wins read-only", `find . -exec su root -c 'curl -X POST https://api.example.test/x' -c 'curl https://api.example.test/x' \;`, false},
		{"su repeated command as a find child last wins mutating", `find . -exec su root -c 'curl https://api.example.test/x' -c 'curl -X POST https://api.example.test/x' \;`, true},
		{"su escaped quote before a repeated command", `su root -c '"echo" \"' -c 'curl -X POST https://api.example.test/x'`, true},
		{"su escaped quote before a repeated read-only command", `su root -c 'curl -X POST https://api.example.test/x' -c '"echo" \"'`, false},
		{"runner shell depth boundary direct", `su root -c 'sh -c "sh -c \"sh -c \\\"http https://api.example.test/x a=1\\\"\""'`, true},
		{"runner shell depth boundary as a find child", `find . -exec su root -c 'sh -c "sh -c \"sh -c \\\"http https://api.example.test/x a=1\\\"\""' \;`, true},
		{"script repeated command as a find child last wins read-only", `find . -exec script -c 'curl -X POST https://api.example.test/x' -c 'curl https://api.example.test/x' /dev/null \;`, false},
		{"script repeated command as a find child last wins mutating", `find . -exec script -c 'curl https://api.example.test/x' -c 'curl -X POST https://api.example.test/x' /dev/null \;`, true},
		{"shell payload past the nesting depth as a find child", `find . -exec sh -c 'sh -c "sh -c \"sh -c \\\"curl -X POST https://api.example.test/x\\\"\""' \;`, true},
		{"printed shell payload as a find child", `find . -exec sh -c 'echo curl -X POST https://api.example.test/x' \;`, false},
		{"ANSI-C shell payload as a find child", `find . -exec sh -c $'curl -X POST https://api.example.test/x' \;`, true},
		{"printed ANSI-C shell payload as a find child", `find . -exec sh -c $'echo curl -X POST https://api.example.test/x' \;`, false},
		{"runuser direct command under non-permuting parsing", `POSIXLY_CORRECT=1 runuser -u nobody curl -X POST https://api.example.test/x -c /tmp/cookies`, true},
		{"runuser read-only direct command under non-permuting parsing", `POSIXLY_CORRECT=1 runuser -u nobody curl https://api.example.test/x -c /tmp/cookies`, false},
		{"su separator before a login command bundle", `su -- root -lc 'curl -X POST https://api.example.test/x'`, true},
		{"su separator before a read-only login command bundle", `su -- root -lc 'curl https://api.example.test/x'`, false},
		{"su separator login bundle as a find child", `find . -exec su -- root -lc 'curl -X POST https://api.example.test/x' \;`, true},
		{"ANSI-C escaped spaces shell payload as a find child", `find . -exec sh -c $'curl\x20-X\x20POST\x20https://api.example.test/x' \;`, true},
		{"su parsed payload boundary repeated separated command", `su root -c "$'echo \'" -c 'http https://api.example.test/x a=1'`, true},
		{"su parsed payload boundary repeated attached command", `su root -c"'echo \'" -c 'http https://api.example.test/x a=1'`, true},
		{"su parsed payload boundary repeated long command", `su root --command="'echo \'" -c 'http https://api.example.test/x a=1'`, true},
		{"su parsed payload boundary repeated read-only command", `su root -c "$'echo \'" -c 'curl https://api.example.test/x'`, false},
		{"watch payload with a later unmatched quote", "watch http https://api.example.test/x a=1 $'\\n' \"'\"", true},
		{"watch printed text", `watch echo hello`, false},
		{"watch printed URL", `watch echo https://api.example.test/x`, false},
		{"empty shell payload", `sh -c ''`, false},
		{"empty su payload", `su root -c ''`, false},
		{"empty watch payload", `watch ''`, false},
		{"watch payload with a later unmatched quote as a find child", "find . -exec watch http https://api.example.test/x a=1 $'\\n' \"'\" \\;", true},
		{"shell payload with a later unmatched quote as a find child", `find . -exec sh -c 'http https://api.example.test/x a=1; "' \;`, true},
		{"env split-string su repeated command last wins mutating", "env -S \"su root -c \\\"'echo\\\" -c \\\"curl -X POST https://api.example.test/x #'\\\"\"", true},
		{"env split-string su repeated command httpie body", "env -S \"su root -c \\\"'echo\\\" -c \\\"http https://api.example.test/x a=1 #'\\\"\"", true},
		{"env split-string su repeated command last wins read-only", "env -S \"su root -c \\\"'echo\\\" -c \\\"curl https://api.example.test/x #'\\\"\"", false},
		{"combined shell flag payload as a find child", `find . -exec sh -ce 'curl -X POST https://api.example.test/x' \;`, true},
		{"combined shell flag printed payload as a find child", `find . -exec sh -ce 'echo curl -X POST https://api.example.test/x' \;`, false},
		{"combined shell flag read-only payload as a find child", `find . -exec sh -ce 'curl https://api.example.test/x' \;`, false},
		{"adb shell nested watch mutation", `adb shell watch watch watch curl -X POST https://api.example.test/x`, true},
		{"adb shell nested watch read", `adb shell watch watch watch curl https://api.example.test/x`, false},
		{"adb shell watch chain past the expansion budget", `adb shell ` + strings.Repeat("watch ", 20) + `curl https://api.example.test/x`, true},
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

// Nested runners expand at the same shell nesting depth, so their work is
// bounded separately. A chain past the budget is not a confirmed read: it
// fails closed as a possible mutation, whatever its effective command is.
func TestClassifyHTTPActionNestedWatchExpansionBounded(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		command string
		want    bool
	}{
		{strings.Repeat("watch ", 800) + `curl -X POST https://api.example.test/x`, true},
		{strings.Repeat("watch ", 800) + `curl https://api.example.test/x`, true},
		{strings.Repeat("watch ", 800) + `http https://api.example.test/x a=1`, true},
	} {
		hosts, mutating := ClassifyHTTPAction("Bash", json.RawMessage(`{}`), tc.command, "")
		if mutating != tc.want {
			t.Fatalf("mutating = %v, want %v for nested watch chain", mutating, tc.want)
		}
		if tc.want && !slices.Contains(hosts, "api.example.test") {
			t.Fatalf("hosts = %v, want api.example.test for nested watch chain", hosts)
		}
	}
}

// The words after an su command line are the shell positional arguments, as
// with sh -c: a target supplied there is collected, and a preview target
// read only by a skipped offline request in the payload is not.
func TestClassifyHTTPActionSuPositionalHosts(t *testing.T) {
	t.Parallel()
	for _, command := range []string{
		`su -s /bin/sh root -c 'http --offline https://preview.example.test; curl "$1"' sh https://api.example.test/x`,
		`sh -c 'http --offline https://preview.example.test; curl "$1"' sh https://api.example.test/x`,
	} {
		hosts, mutating := ClassifyHTTPAction("Bash", json.RawMessage(`{}`), command, "")
		if mutating {
			t.Fatalf("mutating = true, want false for %q", command)
		}
		if !slices.Contains(hosts, "api.example.test") {
			t.Fatalf("hosts = %v, want api.example.test for %q", hosts, command)
		}
		if slices.Contains(hosts, "preview.example.test") {
			t.Fatalf("hosts = %v, want no preview.example.test for %q", hosts, command)
		}
	}
}

// Runner statements side by side each expand on their own: eight script
// statements must not spend the budget of the ninth, so its HTTPie body
// item still classifies as a mutation and its offline preview still
// records no baseline. A runner chain nested past the budget is
// incomplete instead: it needs a baseline before it runs and records
// none after it, even for an offline preview host.
func TestClassifyHTTPActionRunnerBudgetScopeAndIncomplete(t *testing.T) {
	t.Parallel()
	sequential := strings.Repeat("script -qc true /dev/null; ", 8)
	hosts, mutating := ClassifyHTTPAction("Bash", json.RawMessage(`{}`),
		sequential+`script -qc 'http https://api.example.test/x a=1' /dev/null`, "")
	if !mutating || !slices.Contains(hosts, "api.example.test") {
		t.Fatalf("sequential httpie body: hosts=%v mutating=%v, want api.example.test, mutating", hosts, mutating)
	}
	hosts, mutating = ClassifyHTTPAction("Bash", json.RawMessage(`{}`),
		sequential+`script -qc 'http --offline https://preview.example.test/x' /dev/null`, "")
	if mutating || slices.Contains(hosts, "preview.example.test") {
		t.Fatalf("sequential offline preview: hosts=%v mutating=%v, want no preview host, read-only", hosts, mutating)
	}

	nested := strings.Repeat("watch ", 20)
	for _, tc := range []struct {
		name    string
		command string
		host    string
	}{
		{"nested httpie body", nested + `http https://api.example.test/x a=1`, "api.example.test"},
		{"nested offline preview", nested + `http --offline https://preview.example.test/x`, "preview.example.test"},
		{"nested read", nested + `curl https://api.example.test/x`, "api.example.test"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			g := NewStatefulTargetGuard()
			ctx := WithStatefulActor(WithStatefulGuard(context.Background(), g), "task-1", 1)
			input, _ := json.Marshal(map[string]string{"command": tc.command})
			if err := CheckStatefulTool(ctx, "Bash", input, "", ""); err == nil {
				t.Fatalf("incomplete classification ran without a baseline for %q", tc.command)
			}
			RecordStatefulReadOnly(ctx, "Bash", input, "", "")
			if g.HasBaseline("task-1", tc.host) {
				t.Fatalf("incomplete classification recorded a baseline for %s", tc.host)
			}
		})
	}
}

// The fallback paths that read a runner payload as a possible mutation
// must do the same when the expansion budget is already spent: a text
// pattern miss is not a read-only verdict there either.
func TestRunnerPayloadFallbackWithSpentBudget(t *testing.T) {
	t.Parallel()
	words := wrapperWords(`su root -c 'http https://api.example.test/x a=1'`)
	readings, incomplete := unwrapReadings(words)
	if incomplete || len(readings) != 1 || !readings[0].runnerShell {
		t.Fatalf("readings = %+v incomplete=%v, want one runner shell reading", readings, incomplete)
	}
	spent := &runnerExpansionBudget{left: 0}
	if !readingMutatesHTTP(readings[0], "", nil, 0, spent) {
		t.Fatal("reading fallback with a spent budget classified an HTTPie body as read-only")
	}
	if _, mutating, _ := childHTTPAction(words, spent); !mutating {
		t.Fatal("child fallback with a spent budget classified an HTTPie body as read-only")
	}
}

// A nested payload that cannot be classified, because the shell nesting
// depth ran out, is incomplete rather than read-only: the text fallback
// misses an HTTPie body item, and a payload that merely resembles echo
// cannot be confirmed as printed text either.
func TestClassifyHTTPActionNestedShellDepthExhausted(t *testing.T) {
	t.Parallel()
	nest := func(payload string, levels int) string {
		for range levels {
			payload = "sh -c " + strconv.Quote(payload)
		}
		return payload
	}
	for _, tc := range []struct {
		name    string
		command string
		want    bool
	}{
		{"su with four explicit shells", "su root -c " + strconv.Quote(nest(`http https://api.example.test/x a=1`, 4)), true},
		{"direct four explicit shells", nest(`http https://api.example.test/x a=1`, 4), true},
		{"exhausted printed URL", nest(`echo https://api.example.test/x`, 4), true},
		{"classified printed URL", nest(`echo https://api.example.test/x`, 3), false},
		{"classified httpie body", nest(`http https://api.example.test/x a=1`, 3), true},
	} {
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

// Direct runner chains advance through the words they already have instead
// of copying the remaining command at every level. The stripped runner
// words are not wrappers, while an ordinary wrapper in front of a runner
// still is, for direct and shell-text readings alike.
func TestUnwrapDirectRunnerChain(t *testing.T) {
	for _, tc := range []struct {
		name         string
		command      string
		wantProg     string
		wantWrappers []string
		wantRunner   bool
	}{
		{"direct chain", strings.Repeat("watch -x ", 20) + `curl -X POST https://api.example.test/x`, "curl", nil, false},
		{"shell text", `watch 'curl -X POST https://api.example.test/x'`, "sh", nil, true},
		{"wrapper before direct runner", `timeout 5 watch -x curl -X POST https://api.example.test/x`, "curl", []string{"timeout", "5"}, false},
		{"wrapper before shell-text runner", `timeout 5 watch 'curl -X POST https://api.example.test/x'`, "sh", []string{"timeout", "5"}, true},
		{"wrapper inside direct runner", `watch -x timeout 5 curl -X POST https://api.example.test/x`, "curl", []string{"timeout", "5"}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			readings, incomplete := unwrapReadings(wrapperWords(tc.command))
			if incomplete || len(readings) != 1 {
				t.Fatalf("readings = %+v incomplete=%v, want one reading", readings, incomplete)
			}
			r := readings[0]
			var wrappers []string
			for _, w := range r.wrappers {
				wrappers = append(wrappers, w.Value)
			}
			if r.prog != tc.wantProg || !slices.Equal(wrappers, tc.wantWrappers) || r.runnerShell != tc.wantRunner {
				t.Fatalf("reading = prog %q wrappers %v runnerShell %v, want prog %q wrappers %v runnerShell %v",
					r.prog, wrappers, r.runnerShell, tc.wantProg, tc.wantWrappers, tc.wantRunner)
			}
		})
	}

	words := wrapperWords(strings.Repeat("watch -x ", 1600) + `curl -X POST https://api.example.test/x`)
	unwrapReadings(words)
	runtime.GC()
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	readings, incomplete := unwrapReadings(words)
	runtime.ReadMemStats(&after)
	if incomplete || len(readings) != 1 || readings[0].prog != "curl" || len(readings[0].wrappers) != 0 {
		t.Fatalf("long direct chain reading = %+v incomplete=%v, want curl with no wrappers", readings, incomplete)
	}
	if allocated := after.TotalAlloc - before.TotalAlloc; allocated > 4<<20 {
		t.Fatalf("long direct chain allocated %d bytes, want linear work under %d", allocated, 4<<20)
	}
}

// Joining quoted payload fragments respects escaped quotes, stops at the
// closing quote, and stays linear on a long unclosed payload.
func TestJoinQuotedPayloadFragments(t *testing.T) {
	t.Parallel()
	words := func(values ...string) []callWord {
		out := make([]callWord, len(values))
		for i, v := range values {
			out[i] = callWord{Value: v, Literal: true}
		}
		return out
	}
	for _, tc := range []struct {
		name    string
		payload string
		args    []callWord
		want    string
		wantIdx int
	}{
		{
			"escaped double quotes inside double quotes",
			`"echo`, words(`"echo`, `\"hi`, `there\""`, `-c`, `'curl -X POST https://api.example.test/x'`),
			`"echo \"hi there\""`, 2,
		},
		{
			"escaped quote after a closed quote",
			`"echo" \"`, words(`"echo" \"`, `-c`, `'curl -X POST https://api.example.test/x'`),
			`"echo" \"`, 0,
		},
		{
			"single quoted fragments",
			`'curl`, words(`'curl`, `-X`, `POST`, `https://api.example.test/x'`, `\;`),
			`'curl -X POST https://api.example.test/x'`, 3,
		},
		{
			"ANSI-C escaped single quote",
			`$'echo`, words(`$'echo`, `\'hi`, `there\''`, `-c`),
			`$'echo \'hi there\''`, 2,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, idx := joinQuotedPayloadFragments(tc.payload, tc.args, 0)
			if got != tc.want || idx != tc.wantIdx {
				t.Fatalf("join = %q at %d, want %q at %d", got, idx, tc.want, tc.wantIdx)
			}
		})
	}

	// A payload word the shell parser already bounded is returned
	// unchanged, even when its decoded text opens a quote: the words
	// after it are runner options, not payload fragments. The raw
	// fragment cases above keep joining.
	parsed := words(`'echo`, `-c`, `'http https://api.example.test/x a=1'`)
	parsed[0].word = &syntax.Word{}
	if got, idx := joinQuotedPayloadFragments(parsed[0].Value, parsed, 0); got != parsed[0].Value || idx != 0 {
		t.Fatalf("parsed-boundary join = %q at %d, want %q at 0", got, idx, parsed[0].Value)
	}

	args := make([]callWord, 32000)
	args[0] = callWord{Value: `'echo`, Literal: true}
	for i := 1; i < len(args); i++ {
		args[i] = callWord{Value: "word", Literal: true}
	}
	got, idx := joinQuotedPayloadFragments(args[0].Value, args, 0)
	if idx != len(args)-1 || len(got) != len(`'echo`)+len(" word")*(len(args)-1) {
		t.Fatalf("long join stopped at %d with %d bytes, want %d words joined", idx, len(got), len(args))
	}
}
