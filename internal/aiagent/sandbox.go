package aiagent

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"time"
)

// The agent runs commands a model picked, and the model reads whatever the
// targets it probes send back, so a hostile page can steer those commands.
// AutoAR's own process holds every secret (database URL, provider keys, the
// Claude Code token) and, in the shipped compose file, runs as root beside the
// Docker socket. So everything the agent runs starts from an empty environment
// and, when AutoAR is root, as the unprivileged nobody user, which can read
// neither the server's /proc/<pid>/environ, nor root-only files, nor the
// socket. The file tools take the same path, so a symlink planted in the
// workspace gains nothing either.

const (
	sandboxUID  = 65534 // nobody
	sandboxGID  = 65534 // nogroup
	fileReadCap = 256 << 10
	fileTimeout = 30 * time.Second
)

// Seams for tests, which cannot run as root.
var (
	sandboxEUID  = os.Geteuid
	sandboxChown = os.Chown
)

// sandboxEnv is the entire environment an agent command starts with.
func sandboxEnv(ws string) []string {
	path := os.Getenv("PATH")
	if path == "" {
		path = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
	}
	return []string{"PATH=" + path, "HOME=" + ws, "TMPDIR=" + ws, "LANG=C.UTF-8", "TERM=dumb"}
}

// sandbox prepares cmd to run in the workspace with no inherited secrets and,
// when AutoAR is root, without root. On error the command must not run.
func sandbox(cmd *exec.Cmd, ws string) error {
	cmd.Dir = ws
	cmd.Env = sandboxEnv(ws)
	if sandboxEUID() != 0 {
		return nil
	}
	if err := sandboxChown(ws, sandboxUID, sandboxGID); err != nil {
		return fmt.Errorf("sandbox: %w", err)
	}
	return dropPrivileges(cmd, sandboxUID, sandboxGID)
}

// readWorkspaceFile reads a file with the sandbox's rights, not AutoAR's.
func readWorkspaceFile(ctx context.Context, ws, path string) string {
	path = safePath(ws, path)
	ctx, cancel := context.WithTimeout(ctx, fileTimeout)
	defer cancel()
	// head, not cat: a symlink to /dev/zero must not stream forever.
	cmd := exec.CommandContext(ctx, "head", "-c", fmt.Sprint(fileReadCap+1), "--", path)
	if err := sandbox(cmd, ws); err != nil {
		return "error: " + err.Error()
	}
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	if err := cmd.Run(); err != nil {
		return "error: " + firstNonBlank(errb.String(), err.Error())
	}
	if out.Len() > fileReadCap {
		return out.String()[:fileReadCap] + "\n…[truncated]"
	}
	return out.String()
}

// writeWorkspaceFile writes a file with the sandbox's rights, not AutoAR's.
func writeWorkspaceFile(ctx context.Context, ws, path, content string) string {
	path = safePath(ws, path)
	ctx, cancel := context.WithTimeout(ctx, fileTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, "sh", "-c", `mkdir -p -- "$(dirname -- "$1")" && cat > "$1"`, "sh", path)
	if err := sandbox(cmd, ws); err != nil {
		return "error: " + err.Error()
	}
	var errb bytes.Buffer
	cmd.Stdin, cmd.Stderr = strings.NewReader(content), &errb
	if err := cmd.Run(); err != nil {
		return "error: " + firstNonBlank(errb.String(), err.Error())
	}
	return "wrote " + path
}

func firstNonBlank(vals ...string) string {
	for _, v := range vals {
		if v = strings.TrimSpace(v); v != "" {
			return v
		}
	}
	return ""
}
