package server

import (
	"os"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/landlock"
	"github.com/Autumn-27/artex/sandbox"
	actool "github.com/Autumn-27/norma/tool"
)

// TestFormatSandboxScriptOutputKeepsTheWarningVisible is the script path's half
// of the oversized-output fix: a Python script that prints a lot of stdout must
// not push the worker's policy warning out of the model-visible head that
// actool.Capture keeps.
func TestFormatSandboxScriptOutputKeepsTheWarningVisible(t *testing.T) {
	t.Parallel()
	warning := "artex-exec-wrap: WARNING: " + landlock.DegradedNotice + " (landlock: not supported by this kernel); the command runs without filesystem confinement."
	resp := sandbox.ExecResponse{
		ExitCode: 0,
		Stdout:   strings.Repeat("print output line\n", 3000),
		Stderr:   warning,
	}
	got := formatSandboxScriptOutput(resp)
	if !strings.HasPrefix(got, warning) {
		t.Fatalf("the policy warning is not first in the script result:\n%.160s", got)
	}
	// The previous join shape is unchanged for ordinary output.
	if small := formatSandboxScriptOutput(sandbox.ExecResponse{Stdout: "a", Stderr: "b"}); small != "a\nb" {
		t.Fatalf("script output = %q, want a\\nb", small)
	}
}

// TestSandboxScriptOutputIsCapturedOnce pins the single-Capture contract of the
// script path: the formatter returns the full text, and only the caller's
// Capture spills it, so the model's pointer names the one file it can read.
func TestSandboxScriptOutputIsCapturedOnce(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	tc := &actool.ToolContext{OutputDir: dir}
	body := formatSandboxScriptOutput(sandbox.ExecResponse{
		Stdout: strings.Repeat("script output line\n", 3000),
		Stderr: "artex-exec-wrap: WARNING: " + landlock.DegradedNotice + " (...)",
	})
	// The formatter keeps the full body (no spill yet) and the warning first.
	if !strings.HasPrefix(body, "artex-exec-wrap: WARNING:") {
		t.Fatalf("warning not first: %.80s", body)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Fatalf("the formatter spilled %d file(s) on its own", len(entries))
	}
	out := actool.Capture(tc, body)
	entries, err = os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 {
		t.Fatalf("capture spilled %d files, want exactly one", len(entries))
	}
	if !strings.HasPrefix(out, "artex-exec-wrap: WARNING:") {
		t.Fatalf("warning not first after capture: %.80s", out)
	}
}
