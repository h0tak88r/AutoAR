package server

import (
	"strings"
	"testing"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/sandbox"
)

// The task main-agent chat runs inside the task sandbox, where tasks/<id> is
// mounted at /workspace and the main run directory is /workspace/main. The
// attachment paths spliced into the agent message must be the ones the sandboxed
// agent can actually open, not the panel-side host path, which does not exist in
// the worker. Outside sandbox mode the host run directory is the real one.
func TestTaskChatAttachmentBaseUsesWorkspaceInSandbox(t *testing.T) {
	const hostMain = "/app/data/tasks/11/main"

	if got := taskChatAttachmentBase(hostMain); got != hostMain {
		t.Fatalf("no sandbox: base = %q, want the host run dir %q", got, hostMain)
	}

	agent.SetSandboxExecutor(&agent.SandboxExecutor{Mode: sandbox.ModeRequired})
	t.Cleanup(func() { agent.SetSandboxExecutor(nil) })

	if got := taskChatAttachmentBase(hostMain); got != "/workspace/main" {
		t.Fatalf("required sandbox: base = %q, want /workspace/main", got)
	}

	msg := composeAgentMessage("analyze the HAR", []chatAttachment{
		{Name: "booking.har", Path: "uploads/booking.har", Size: 60 << 20},
	}, taskChatAttachmentBase(hostMain))
	if !strings.Contains(msg, "/workspace/main/uploads/booking.har") {
		t.Fatalf("message lacks the worker-visible path: %s", msg)
	}
	if strings.Contains(msg, hostMain+"/uploads/booking.har") {
		t.Fatalf("message leaked the panel host path the worker cannot open: %s", msg)
	}
}
