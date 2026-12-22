//go:build unix

package aiagent

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// newWorkspace makes a workspace straight under the temp dir, as production
// does: t.TempDir() nests it in a root-only directory nobody cannot enter.
func newWorkspace(t *testing.T) string {
	t.Helper()
	ws, err := os.MkdirTemp("", "agent-ws-test-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(ws) })
	return ws
}

// fakeRoot makes sandbox() believe AutoAR runs as root and records chowns.
func fakeRoot(t *testing.T, chownErr error) *[]string {
	t.Helper()
	var calls []string
	euid, chown := sandboxEUID, sandboxChown
	t.Cleanup(func() { sandboxEUID, sandboxChown = euid, chown })
	sandboxEUID = func() int { return 0 }
	sandboxChown = func(p string, uid, gid int) error {
		calls = append(calls, p)
		if uid != sandboxUID || gid != sandboxGID {
			t.Errorf("chown to %d:%d, want nobody", uid, gid)
		}
		return chownErr
	}
	return &calls
}

// A hostile page can steer the agent into running `env`: the server's
// secrets must not be in what the shell inherits.
func TestAgentShellGetsNoServerSecrets(t *testing.T) {
	t.Setenv("CLAUDE_CODE_OAUTH_TOKEN", "cc-fixture-token")
	t.Setenv("DATABASE_URL", "postgres://fixture@db/fixture")
	t.Setenv("DEEPSEEK_API_KEY", "ds-fixture-key")
	ws := newWorkspace(t)

	out := runBash(context.Background(), ws, "env; pwd")
	for _, leak := range []string{"cc-fixture-token", "postgres://fixture", "ds-fixture-key", "DATABASE_URL"} {
		if strings.Contains(out, leak) {
			t.Fatalf("agent shell sees %q:\n%s", leak, out)
		}
	}
	if !strings.Contains(out, "HOME="+ws) {
		t.Fatalf("HOME is not the workspace:\n%s", out)
	}
}

// As root, agent commands run as nobody with no supplementary groups, so
// they reach neither root-only files nor the Docker socket.
func TestAgentCommandsDropRootWhenServerIsRoot(t *testing.T) {
	calls := fakeRoot(t, nil)
	ws := t.TempDir()
	cmd := exec.Command("true")
	if err := sandbox(cmd, ws); err != nil {
		t.Fatal(err)
	}
	if len(*calls) != 1 || (*calls)[0] != ws {
		t.Fatalf("workspace not handed to nobody: %v", *calls)
	}
	c := cmd.SysProcAttr
	if c == nil || c.Credential == nil {
		t.Fatal("command keeps root")
	}
	if c.Credential.Uid != sandboxUID || c.Credential.Gid != sandboxGID {
		t.Fatalf("runs as %d:%d", c.Credential.Uid, c.Credential.Gid)
	}
	if c.Credential.Groups == nil || len(c.Credential.Groups) != 0 || c.Credential.NoSetGroups {
		t.Fatalf("supplementary groups not cleared: %+v", c.Credential)
	}
}

// Not root (a dev box, or the image's own non-root user): nothing to drop.
func TestAgentCommandsLeaveNonRootAlone(t *testing.T) {
	euid, chown := sandboxEUID, sandboxChown
	t.Cleanup(func() { sandboxEUID, sandboxChown = euid, chown })
	sandboxEUID = func() int { return 1000 }
	sandboxChown = func(string, int, int) error { t.Fatal("chown as non-root"); return nil }
	cmd := exec.Command("true")
	if err := sandbox(cmd, t.TempDir()); err != nil {
		t.Fatal(err)
	}
	if cmd.SysProcAttr != nil {
		t.Fatal("credentials set for a non-root server")
	}
}

// If the sandbox cannot be set up, nothing runs: not the shell, and not the
// file tools, which used to read and write as root in-process.
func TestAgentToolsFailClosedWithoutSandbox(t *testing.T) {
	fakeRoot(t, errors.New("operation not permitted"))
	ws := t.TempDir()
	secret := filepath.Join(ws, "secret")
	if err := os.WriteFile(secret, []byte("root-only-fixture"), 0o600); err != nil {
		t.Fatal(err)
	}

	if out := runBash(context.Background(), ws, "touch ran"); !strings.HasPrefix(out, "error: sandbox") {
		t.Fatalf("bash ran without sandbox: %q", out)
	}
	if _, err := os.Stat(filepath.Join(ws, "ran")); err == nil {
		t.Fatal("bash command executed")
	}
	if out := readWorkspaceFile(context.Background(), ws, "secret"); strings.Contains(out, "root-only-fixture") || !strings.HasPrefix(out, "error: sandbox") {
		t.Fatalf("read_file bypassed the sandbox: %q", out)
	}
	if out := writeWorkspaceFile(context.Background(), ws, "new.txt", "x"); !strings.HasPrefix(out, "error: sandbox") {
		t.Fatalf("write_file bypassed the sandbox: %q", out)
	}
	if _, err := os.Stat(filepath.Join(ws, "new.txt")); err == nil {
		t.Fatal("write_file wrote without sandbox")
	}
}

func TestAgentFileToolsRoundTrip(t *testing.T) {
	ws := newWorkspace(t)
	if out := writeWorkspaceFile(context.Background(), ws, "notes/a b.txt", "hello\n"); !strings.HasPrefix(out, "wrote ") {
		t.Fatal(out)
	}
	if out := readWorkspaceFile(context.Background(), ws, "notes/a b.txt"); out != "hello\n" {
		t.Fatalf("read back %q", out)
	}
	if out := readWorkspaceFile(context.Background(), ws, "missing"); !strings.HasPrefix(out, "error: ") {
		t.Fatalf("missing file: %q", out)
	}
	big := strings.Repeat("A", fileReadCap+10)
	writeWorkspaceFile(context.Background(), ws, "big", big)
	if out := readWorkspaceFile(context.Background(), ws, "big"); len(out) > fileReadCap+20 || !strings.HasSuffix(out, "…[truncated]") {
		t.Fatalf("big file not capped: %d bytes", len(out))
	}
}

// The real thing, run as root on Linux (CI runs unprivileged and skips it):
// the shell is nobody with no groups and cannot read the server's environ or
// a root-only file, through bash or through read_file.
func TestAgentSandboxAsRealRoot(t *testing.T) {
	if os.Geteuid() != 0 || runtime.GOOS != "linux" {
		t.Skip("needs root on Linux")
	}
	t.Setenv("CLAUDE_CODE_OAUTH_TOKEN", "cc-fixture-token")
	ws := newWorkspace(t)
	secretDir, err := os.MkdirTemp("", "root-secret-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(secretDir) })
	os.Chmod(secretDir, 0o755)
	secret := filepath.Join(secretDir, "key")
	if err := os.WriteFile(secret, []byte("root-only-fixture"), 0o600); err != nil {
		t.Fatal(err)
	}

	out := runBash(context.Background(), ws, fmt.Sprintf("id -u; id -G; cat /proc/%d/environ; cat %s; echo done", os.Getpid(), secret))
	lines := strings.Split(out, "\n")
	if len(lines) < 2 || lines[0] != "65534" || lines[1] != "65534" {
		t.Fatalf("not nobody without groups:\n%s", out)
	}
	if strings.Contains(out, "cc-fixture-token") || strings.Contains(out, "root-only-fixture") || !strings.Contains(out, "done") {
		t.Fatalf("sandbox leaked or did not run:\n%s", out)
	}
	if got := readWorkspaceFile(context.Background(), ws, secret); strings.Contains(got, "root-only-fixture") {
		t.Fatalf("read_file read a root-only file: %q", got)
	}
	if got := writeWorkspaceFile(context.Background(), ws, "/etc/agent-test", "x"); !strings.HasPrefix(got, "error: ") {
		t.Fatalf("write_file wrote outside as root: %q", got)
	}
	if got := writeWorkspaceFile(context.Background(), ws, "ok.txt", "x"); !strings.HasPrefix(got, "wrote ") {
		t.Fatalf("write_file cannot write its own workspace: %q", got)
	}
}
