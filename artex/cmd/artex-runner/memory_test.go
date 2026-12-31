package main

import (
	"testing"

	"github.com/Autumn-27/artex/sandbox"
)

func TestBuildBackendDockerMemoryObserveFlag(t *testing.T) {
	dir := t.TempDir()
	for _, kv := range [][2]string{
		{sandbox.EnvRunnerBackend, "docker"},
		{sandbox.EnvWorkspaceRoot, dir},
		{sandbox.EnvAuditRoot, dir},
		{"DOCKER_HOST", ""},
		{"DOCKER_SOCK", dir + "/nonexistent.sock"},
		{sandbox.EnvDockerMemoryObserve, ""},
	} {
		t.Setenv(kv[0], kv[1])
	}
	b, err := buildBackend()
	if err != nil {
		t.Fatalf("default docker backend: %v", err)
	}
	if got := b.(*sandbox.DockerBackend).MemorySnapshot(); got != nil {
		t.Fatalf("default observation = %+v, want disabled", got)
	}
	for _, v := range []string{"true", "1", "on", "yes"} {
		t.Setenv(sandbox.EnvDockerMemoryObserve, v)
		b, err := buildBackend()
		if err != nil {
			t.Fatalf("memory observe=%q backend: %v", v, err)
		}
		if got := b.(*sandbox.DockerBackend).MemorySnapshot(); got == nil || got.InventoryReady {
			t.Fatalf("memory observe=%q: got %+v, want pending", v, got)
		}
	}
}
