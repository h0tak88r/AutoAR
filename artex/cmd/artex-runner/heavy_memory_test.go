package main

import (
	"testing"

	"github.com/Autumn-27/artex/sandbox"
)

func TestParseWorkerHeavyMemoryMiB(t *testing.T) {
	for _, tc := range []struct {
		raw  string
		std  int64
		want int64
		bad  bool
	}{
		{"", 4096, 0, false},
		{"6144", 4096, 6144, false},
		{"4096", 4096, 0, true},
		{"2048", 4096, 0, true},
		{"nope", 4096, 0, true},
		{"100", 2048, 0, true},
		{"99999", 4096, 0, true},
		{"6144", 0, 6144, false},
	} {
		got, err := parseWorkerHeavyMemoryMiB(tc.raw, tc.std)
		if tc.bad && err == nil || !tc.bad && (err != nil || got != tc.want) {
			t.Errorf("parseWorkerHeavyMemoryMiB(%q,%d) = %d,%v", tc.raw, tc.std, got, err)
		}
	}
}

func TestBuildBackendHeavyMemoryConfig(t *testing.T) {
	dir := t.TempDir()
	for _, kv := range [][2]string{
		{sandbox.EnvRunnerBackend, "docker"},
		{sandbox.EnvWorkspaceRoot, dir},
		{sandbox.EnvAuditRoot, dir},
		{"DOCKER_HOST", ""},
		{"DOCKER_SOCK", dir + "/nonexistent.sock"},
		{sandbox.EnvWorkerMemoryMiB, "4096"},
		{sandbox.EnvWorkerHeavyMemoryMiB, "6144"},
	} {
		t.Setenv(kv[0], kv[1])
	}
	b, err := buildBackend()
	if err != nil {
		t.Fatal(err)
	}
	standard, heavy := b.(*sandbox.DockerBackend).WorkerMemoryProfiles()
	if standard != 4096 || heavy != 6144 {
		t.Fatalf("WorkerMemoryProfiles = %d,%d, want 4096,6144", standard, heavy)
	}
	t.Setenv(sandbox.EnvWorkerHeavyMemoryMiB, "4096")
	if _, err := buildBackend(); err == nil {
		t.Fatal("heavy <= standard was accepted")
	}
	t.Setenv(sandbox.EnvWorkerHeavyMemoryMiB, "")
	b, err = buildBackend()
	if err != nil {
		t.Fatal(err)
	}
	if _, heavy := b.(*sandbox.DockerBackend).WorkerMemoryProfiles(); heavy != 0 {
		t.Fatalf("disabled heavy = %d", heavy)
	}
}
