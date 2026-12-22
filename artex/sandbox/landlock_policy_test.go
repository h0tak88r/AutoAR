package sandbox

import (
	"errors"
	"reflect"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/landlock"
)

func TestParseLandlockMode(t *testing.T) {
	tests := []struct {
		in      string
		want    string
		wantErr bool
	}{
		{in: "", want: LandlockEnforce},
		{in: "  ", want: LandlockEnforce},
		{in: "enforce", want: LandlockEnforce},
		{in: "ENFORCE", want: LandlockEnforce},
		{in: "required", want: LandlockRequired},
		{in: " Required ", want: LandlockRequired},
		{in: "off", want: LandlockOff},
		{in: " Off ", want: LandlockOff},
		{in: "warn", wantErr: true},
		{in: "permissive", wantErr: true},
	}
	for _, tc := range tests {
		got, err := ParseLandlockMode(tc.in)
		if tc.wantErr {
			if err == nil {
				t.Errorf("ParseLandlockMode(%q) = %q, want an error", tc.in, got)
			}
			continue
		}
		if err != nil || got != tc.want {
			t.Errorf("ParseLandlockMode(%q) = %q, %v; want %q", tc.in, got, err, tc.want)
		}
	}
}

func TestLandlockExecFlag(t *testing.T) {
	if got, want := landlockExecFlag(""), "--landlock="+LandlockEnforce; got != want {
		t.Fatalf("landlockExecFlag(\"\") = %q, want %q", got, want)
	}
	for _, mode := range []string{LandlockEnforce, LandlockRequired, LandlockOff} {
		if got, want := landlockExecFlag(mode), "--landlock="+mode; got != want {
			t.Fatalf("landlockExecFlag(%q) = %q, want %q", mode, got, want)
		}
	}
}

// TestWrappedExecArgv pins the argv the exec API receives. The worker always
// carries a policy mode; an MCP container (empty mode) keeps the argv an older
// administrator image was built against.
func TestWrappedExecArgv(t *testing.T) {
	req := ExecRequest{Argv: []string{"bash", "-c", "id"}, TimeoutMS: 60000}
	for _, tc := range []struct {
		mode string
		want []string
	}{
		{"", []string{"artex-exec-wrap", "60000", "--", "bash", "-c", "id"}},
		{LandlockEnforce, []string{"artex-exec-wrap", "--landlock=enforce", "60000", "--", "bash", "-c", "id"}},
		{LandlockRequired, []string{"artex-exec-wrap", "--landlock=required", "60000", "--", "bash", "-c", "id"}},
		{LandlockOff, []string{"artex-exec-wrap", "--landlock=off", "60000", "--", "bash", "-c", "id"}},
	} {
		got := wrappedExecArgv(req, tc.mode)
		if len(got) == 0 || got[0] != "/usr/local/bin/artex-exec-wrap" {
			t.Fatalf("mode %q: argv[0] = %q", tc.mode, got[0])
		}
		got[0] = "artex-exec-wrap"
		if !reflect.DeepEqual(got, tc.want) {
			t.Errorf("mode %q: argv = %q, want %q", tc.mode, got, tc.want)
		}
	}
}

func TestApplyLandlockHint(t *testing.T) {
	failed := ExecResponse{ExitCode: 1, Stderr: "bash: /dev/shm/x: Permission denied"}
	for _, mode := range []string{LandlockEnforce, LandlockRequired} {
		hinted := ApplyLandlockHint(failed, mode)
		if !strings.Contains(hinted.Stderr, "[sandbox]") || !strings.Contains(hinted.Stderr, "/workspace") {
			t.Fatalf("%s: a permission failure must carry the policy hint, got %q", mode, hinted.Stderr)
		}
		if !strings.Contains(hinted.Stderr, "execution only from") {
			t.Fatalf("%s: the hint must mention the execution restriction: %q", mode, hinted.Stderr)
		}
		if hinted.ExitCode != failed.ExitCode {
			t.Fatalf("%s: the hint must not change the exit code: %d", mode, hinted.ExitCode)
		}
		// Appending twice must not duplicate the hint.
		if again := ApplyLandlockHint(hinted, mode); again.Stderr != hinted.Stderr {
			t.Fatalf("%s: hint applied twice: %q", mode, again.Stderr)
		}
	}

	cases := []struct {
		name string
		res  ExecResponse
		mode string
	}{
		{name: "policy off", res: failed, mode: LandlockOff},
		{name: "no mode (MCP container)", res: failed, mode: ""},
		{name: "successful command", res: ExecResponse{ExitCode: 0, Stdout: "permission denied"}, mode: LandlockEnforce},
		{name: "timeout", res: ExecResponse{ExitCode: 124, TimedOut: true, Stderr: "permission denied"}, mode: LandlockEnforce},
		{name: "truncated stream", res: ExecResponse{ExitCode: 1, Truncated: true, Stderr: "permission denied"}, mode: LandlockEnforce},
		{name: "unrelated failure", res: ExecResponse{ExitCode: 2, Stderr: "syntax error"}, mode: LandlockEnforce},
		{name: "grant refused", res: ExecResponse{ExitCode: 126, Stderr: "artex-exec-wrap: refusing to run the command: invalid filesystem grant or policy failure: landlock: open /srv/example: permission denied"}, mode: LandlockEnforce},
		{name: "stderr at the output cap", res: ExecResponse{ExitCode: 1, Stderr: strings.Repeat("x", MaxOutputBytes-len("permission denied")) + "permission denied"}, mode: LandlockEnforce},
	}
	for _, tc := range cases {
		if got := ApplyLandlockHint(tc.res, tc.mode); got.Stderr != tc.res.Stderr || got.Stdout != tc.res.Stdout {
			t.Errorf("%s: result changed to %+v", tc.name, got)
		}
	}

	// A denial printed on stdout (a tool that does not use stderr) still gets it.
	if got := ApplyLandlockHint(ExecResponse{ExitCode: 1, Stdout: "ls: cannot open directory '/boot': Permission denied"}, LandlockEnforce); !strings.Contains(got.Stderr, "[sandbox]") {
		t.Errorf("stdout denial was not annotated: %+v", got)
	}
	// An SSH login failure also says "Permission denied"; the hint must stay
	// conditional and must not claim it was the policy.
	ssh := ApplyLandlockHint(ExecResponse{ExitCode: 255, Stderr: "Permission denied (publickey)."}, LandlockEnforce)
	if !strings.HasPrefix(ssh.Stderr, "Permission denied (publickey).\n[sandbox] if this was a local filesystem operation") ||
		strings.Contains(ssh.Stderr, "came from") {
		t.Errorf("ssh failure hint = %q", ssh.Stderr)
	}
	// A cross-directory rename on ABI 1 gets the rename explanation instead,
	// worded as one possible cause (a real cross-filesystem move is the other).
	rename := ApplyLandlockHint(ExecResponse{ExitCode: 1, Stderr: "mv: cannot move 'a' to 'b': Invalid cross-device link"}, LandlockEnforce)
	if !strings.Contains(rename.Stderr, "EXDEV") || !strings.Contains(rename.Stderr, "REFER") || !strings.Contains(rename.Stderr, "may be one explanation") {
		t.Errorf("rename hint = %q", rename.Stderr)
	}
	// A required-mode refusal is a startup failure, not a filesystem denial: the
	// cause can itself be "operation not permitted", and the command never ran.
	refused := ApplyLandlockHint(ExecResponse{ExitCode: 126, Stderr: "artex-exec-wrap: " + landlock.RefusedNotice + ": cannot enforce the filesystem policy (operation not permitted). Set ARTEX_LANDLOCK=enforce to run unconfined where the kernel cannot enforce it, or off to disable the policy."}, LandlockRequired)
	if strings.Contains(refused.Stderr, "[sandbox]") {
		t.Errorf("a required-mode refusal must not get a filesystem hint: %q", refused.Stderr)
	}
	// A command that ran unconfined because the host cannot enforce the policy
	// must not get a policy hint at all.
	degraded := ApplyLandlockHint(ExecResponse{ExitCode: 1, Stderr: "artex-exec-wrap: WARNING: " + landlock.DegradedNotice + " (landlock: not supported by this kernel); the command runs without filesystem confinement.\nls: cannot open '/boot': Permission denied"}, LandlockEnforce)
	if strings.Contains(degraded.Stderr, "[sandbox]") {
		t.Errorf("degraded execution must not get a policy hint: %q", degraded.Stderr)
	}
}

// TestExecEnvCannotChangeThePolicy pins the "no widening on retry" contract at
// the request boundary: a retried command may not smuggle ARTEX_LANDLOCK into
// the exec, because every ARTEX_* name is a validation error.
func TestExecEnvCannotChangeThePolicy(t *testing.T) {
	for _, name := range []string{"ARTEX_LANDLOCK", "artex_landlock"} {
		req := ExecRequest{Argv: []string{"id"}, Env: map[string]string{name: LandlockOff}}
		err := ValidateExecRequest(&req)
		if !errors.Is(err, ErrBadRequest) {
			t.Fatalf("%s in ExecRequest.Env: err = %v, want ErrBadRequest", name, err)
		}
	}
	// The panel-side filter must drop it as well, so it never reaches the runner.
	if got := FilterPanelEnv([]string{"ARTEX_LANDLOCK=off", "PATH=/bin", "HOME=/home/exec"}); len(got) != 0 {
		t.Fatalf("FilterPanelEnv kept %v", got)
	}
}
