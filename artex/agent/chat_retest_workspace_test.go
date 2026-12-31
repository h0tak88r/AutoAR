package agent

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/Autumn-27/artex/db"
)

func TestChatRetestWorkspace(t *testing.T) {
	t.Parallel()
	for _, sandboxed := range []bool{false, true} {
		name := "ordinary"
		if sandboxed {
			name = "sandboxed"
		}
		t.Run(name, func(t *testing.T) {
			root := t.TempDir()
			dir := filepath.Join(root, "sessions", "conv-1499")
			ctx := t.Context()
			if sandboxed {
				dir = filepath.Join(root, "tasks", "retest-1499")
				ctx = WithSandboxRunInfo(ctx, SandboxRunInfo{TaskID: "retest-1499", TaskDir: dir})
			}
			p := &sessionProbe{}
			c := NewChatAgent(p, "test-model", root, nil, 100000)
			if _, err := c.Chat(ctx, db.FindingRetestAgentKey, "conv-1499", "hello", 1, 0, false, nil); err != nil {
				t.Fatal(err)
			}
			if ids := p.seen(); len(ids) != 1 || ids[0] != "conv-1499" {
				t.Fatalf("session ids: %v", ids)
			}
			if st, err := os.Stat(dir); err != nil || !st.IsDir() {
				t.Fatalf("workspace not created: %v", err)
			}
			if sandboxed {
				if _, err := os.Stat(filepath.Join(root, "sessions", "conv-1499")); !os.IsNotExist(err) {
					t.Fatalf("created a second workspace: %v", err)
				}
			}
		})
	}
}

func TestChatRejectsMismatchedRetestWorkspace(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct{ name, agent, session, task, dir string }{
		{"another_conversation", db.FindingRetestAgentKey, "conv-1499", "retest-1500", "tasks/retest-1500"},
		{"another_directory", db.FindingRetestAgentKey, "conv-1499", "retest-1499", "tasks/retest-1500"},
		{"outside_tasks", db.FindingRetestAgentKey, "conv-1499", "retest-1499", "retest-1499"},
		{"outside_root", db.FindingRetestAgentKey, "conv-1499", "retest-1499", "../retest-1499"},
		{"session_directory", db.FindingRetestAgentKey, "conv-1499", "retest-1499", "sessions/conv-1499"},
		{"wrong_agent", "assistant", "conv-1499", "retest-1499", "tasks/retest-1499"},
		{"wrong_prefix", db.FindingRetestAgentKey, "other-1499", "retest-1499", "tasks/retest-1499"},
		{"zero_id", db.FindingRetestAgentKey, "conv-0", "retest-0", "tasks/retest-0"},
		{"noncanonical_id", db.FindingRetestAgentKey, "conv-01499", "retest-01499", "tasks/retest-01499"},
		{"nonnumeric_id", db.FindingRetestAgentKey, "conv-test", "retest-test", "tasks/retest-test"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			p := &sessionProbe{}
			c := NewChatAgent(p, "test-model", root, nil, 100000)
			ctx := WithSandboxRunInfo(t.Context(), SandboxRunInfo{TaskID: tc.task, TaskDir: filepath.Join(root, tc.dir)})
			if _, err := c.Chat(ctx, tc.agent, tc.session, "hello", 1, 0, false, nil); err == nil {
				t.Fatal("accepted mismatched retest workspace")
			}
			if len(p.seen()) != 0 {
				t.Fatal("provider called before rejecting workspace")
			}
			entries, err := os.ReadDir(root)
			if err != nil || len(entries) != 0 {
				t.Fatalf("rejected request changed filesystem: %v %v", entries, err)
			}
		})
	}
}
