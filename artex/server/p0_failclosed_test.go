package server

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestLockDownKeyDirTightensBindMountedDir(t *testing.T) {
	t.Parallel()
	if runtime.GOOS == "windows" {
		t.Skip("POSIX permission bits checked on Unix")
	}
	dir := filepath.Join(t.TempDir(), "keys")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	jwtPath := filepath.Join(dir, "jwt.key")
	secPath := filepath.Join(dir, "secret.key")
	if err := os.WriteFile(jwtPath, []byte("0123456789abcdef0123456789abcdef"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(secPath, []byte("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := LockDownKeyDir(dir); err != nil {
		t.Fatalf("LockDownKeyDir: %v", err)
	}
	fi, err := os.Stat(dir)
	if err != nil {
		t.Fatal(err)
	}
	if got := fi.Mode().Perm(); got != 0o700 {
		t.Fatalf("key dir mode = %#o, want 0700", got)
	}
	for _, p := range []string{jwtPath, secPath} {
		fi, err := os.Stat(p)
		if err != nil {
			t.Fatal(err)
		}
		if got := fi.Mode().Perm(); got != 0o600 {
			t.Fatalf("%s mode = %#o, want 0600", p, got)
		}
	}

	// Refuses symlinked key files.
	symDir := filepath.Join(t.TempDir(), "symkeys")
	if err := os.MkdirAll(symDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/etc/passwd", filepath.Join(symDir, "secret.key")); err != nil {
		t.Fatal(err)
	}
	if err := LockDownKeyDir(symDir); err == nil {
		t.Fatal("LockDownKeyDir accepted symlinked secret.key")
	}
}

func TestAllowUnisolatedFromEnv(t *testing.T) {
	for _, tc := range []struct {
		val  string
		want bool
	}{
		{"", false},
		{"0", false},
		{"false", false},
		{"true", false},
		{"1", true},
		{" 1 ", true},
	} {
		t.Setenv(AllowUnisolatedEnv, tc.val)
		if got := AllowUnisolatedFromEnv(); got != tc.want {
			t.Errorf("%s=%q -> %v, want %v", AllowUnisolatedEnv, tc.val, got, tc.want)
		}
	}
}

func TestSecurityStartupWarnings(t *testing.T) {
	if w := SecurityStartupWarnings(SecurityPostureCheck{EgressMode: "enforce", UngatedActiveTasks: 0}); len(w) != 0 {
		t.Fatalf("enforce + 0 ungated tasks produced unexpected warnings: %v", w)
	}
	if w := SecurityStartupWarnings(SecurityPostureCheck{ScopeGuard: true}); len(w) != 0 {
		t.Fatalf("the scope guard is on, yet: %v", w)
	}
	out := captureLog(t, func() {
		LogSecurityStartupWarnings(SecurityPostureCheck{EgressMode: "monitor", UngatedActiveTasks: 2, TargetGateOptedOut: true})
	})
	for _, want := range []string{"SECURITY POSTURE WARNING", "EGRESS ENFORCEMENT IS OFF", "EGRESS_MODE=monitor", "TARGET GATE IS OFF ON 2 UNFINISHED TASK(S) AT STARTUP", "TARGET GATE IS OFF BY EXPLICIT OPT-OUT AT STARTUP"} {
		if !strings.Contains(out, want) {
			t.Errorf("startup warning output missing %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "arbitrary hosts") {
		t.Errorf("target-gate warning overstates network access under sandbox egress:\n%s", out)
	}
	unknown := SecurityStartupWarnings(SecurityPostureCheck{
		EgressMode:                   "enforce",
		TargetGatePostureUnavailable: true,
	})
	if len(unknown) != 1 || !strings.Contains(unknown[0], "STATUS UNKNOWN AT STARTUP") {
		t.Fatalf("failed posture read must report unknown, not zero: %v", unknown)
	}
}
