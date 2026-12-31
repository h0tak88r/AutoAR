package agent

import (
	"path/filepath"
	"testing"
)

func TestContainerWorkdirAllowsDoubleDotPrefixedName(t *testing.T) {
	t.Parallel()
	root := filepath.Join(t.TempDir(), "task")
	if got := containerWorkdir(root, filepath.Join(root, "..foo")); got != "/workspace/..foo" {
		t.Fatalf("..foo workdir = %q, want /workspace/..foo", got)
	}
	if got := containerWorkdir(root, filepath.Join(root, "sub", "dir")); got != "/workspace/sub/dir" {
		t.Fatalf("nested workdir = %q, want /workspace/sub/dir", got)
	}
	if got := containerWorkdir(root, root); got != "/workspace" {
		t.Fatalf("root workdir = %q, want /workspace", got)
	}
	if got := containerWorkdir(root, filepath.Join(filepath.Dir(root), "other")); got != "/workspace" {
		t.Fatalf("escaping workdir = %q, want /workspace", got)
	}
	if got := containerWorkdir(root, filepath.Join(filepath.Dir(root), "task-other")); got != "/workspace" {
		t.Fatalf("sibling prefix workdir = %q, want /workspace", got)
	}
}
