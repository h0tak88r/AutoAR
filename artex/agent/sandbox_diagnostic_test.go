package agent

import (
	"strings"
	"testing"

	"github.com/Autumn-27/artex/landlock"
	"github.com/Autumn-27/artex/sandbox"
)

// TestFormatSandboxOutputKeepsThePolicyLineVisible covers the oversized-output
// case: actool.Capture keeps the head of the result, so a command that prints
// tens of KB of stdout must not hide the one line that says what the policy did.
func TestFormatSandboxOutputKeepsThePolicyLineVisible(t *testing.T) {
	t.Parallel()
	warning := "artex-exec-wrap: WARNING: " + landlock.DegradedNotice + " (landlock: not supported by this kernel); the command runs without filesystem confinement."
	hint := "[sandbox] if this was a local filesystem operation, the worker filesystem policy may have denied it: writes are allowed only in /home/exec, /tmp, /workspace."
	big := strings.Repeat("filler line of a chatty command\n", 2000)

	for _, tc := range []struct {
		name           string
		stdout, stderr string
		wantFirst      string
	}{
		{"warning on stderr after a large stdout", big, warning + "\n", warning},
		{"hint on stderr after a large stdout", big, hint + "\n", hint},
		{"no diagnostic", big, "plain stderr\n", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := FormatSandboxOutput(tc.stdout, tc.stderr)
			if tc.wantFirst == "" {
				if !strings.HasPrefix(got, strings.TrimSuffix(tc.stdout, "\n")) {
					t.Fatalf("output without a diagnostic must start with stdout")
				}
				return
			}
			if first := strings.SplitN(got, "\n", 2)[0]; first != tc.wantFirst {
				t.Fatalf("first line = %q, want %q", first, tc.wantFirst)
			}
			if strings.Count(got, tc.wantFirst) != 1 {
				t.Fatalf("the diagnostic was duplicated or dropped")
			}
			if !strings.Contains(got, "filler line of a chatty command") {
				t.Fatal("the command output was dropped")
			}
		})
	}
}

// TestFormatSandboxOutputLeavesOrdinaryOutputAlone pins the other direction: only
// the worker's own diagnostics on stderr are hoisted, so an application that
// prints something that looks like a hint keeps its order.
func TestFormatSandboxOutputLeavesOrdinaryOutputAlone(t *testing.T) {
	t.Parallel()
	stdout := "first line\n[sandbox] this is the application's own log\nlast line"
	got := FormatSandboxOutput(stdout, "")
	if got != stdout {
		t.Fatalf("stdout was reordered:\n%q", got)
	}
	// A stdout line that mimics the wrapper is not moved ahead of earlier output.
	withWarning := "line one\n" + "artex-exec-wrap: WARNING: " + landlock.DegradedNotice + " (someone else)\n"
	if got := FormatSandboxOutput(withWarning, ""); got != withWarning {
		t.Fatalf("a stdout line was treated as a worker diagnostic:\n%q", got)
	}
}

// TestFormatSandboxOutputMatchesTheCombinedShape keeps the previous join shape
// for ordinary output (stdout, newline, stderr).
func TestFormatSandboxOutputMatchesTheCombinedShape(t *testing.T) {
	t.Parallel()
	if got, want := FormatSandboxOutput("out", "err"), "out\nerr"; got != want {
		t.Fatalf("combined output = %q, want %q", got, want)
	}
	if got, want := FormatSandboxOutput("out\n", "err"), "out\nerr"; got != want {
		t.Fatalf("combined output = %q, want %q", got, want)
	}
	if got, want := FormatSandboxOutput("", "err"), "err"; got != want {
		t.Fatalf("stderr-only output = %q, want %q", got, want)
	}
}

// TestFormatSandboxExecResultHoistsPolicyDiagnostic checks the wiring: the
// formatted, model-visible text starts with the worker's policy line even when
// the command wrote a lot of output.
func TestFormatSandboxExecResultHoistsPolicyDiagnostic(t *testing.T) {
	t.Parallel()
	warning := "artex-exec-wrap: WARNING: " + landlock.DegradedNotice + " (landlock: not supported by this kernel); the command runs without filesystem confinement."
	resp := sandbox.ExecResponse{
		ExitCode: 0,
		Stdout:   strings.Repeat("x", 40000),
		Stderr:   warning,
	}
	res := formatSandboxExecResult(resp, nil)
	if res.IsError {
		t.Fatalf("a successful command must not be an error result: %+v", res)
	}
	if len(res.Content) == 0 || !strings.HasPrefix(res.Content[0].Text, warning) {
		t.Fatalf("the policy warning is not first in the result: %+v", res.Content)
	}
}
