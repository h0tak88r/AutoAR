package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestMCPMemoryBudgetConfig(t *testing.T) {
	t.Setenv("ARTEX_RUNNER_BACKEND", "docker")
	t.Setenv("ARTEX_WORKER_HEAVY_MEMORY_MIB", "6144")
	t.Setenv("ARTEX_WORKER_MEMORY_MIB", "2048")
	file := filepath.Join(t.TempDir(), "profiles.json")
	t.Setenv("ARTEX_MCP_PROFILES_FILE", file)
	for _, tc := range []struct {
		budget, extra string
		ok            bool
	}{
		{"", "", true}, {"0", "", true}, {"511", "", false}, {"512", "", true},
		{"-1", "", false}, {"4Gi", "", false}, {"9223372036854775807", "", false},
		{"512", `,"heavy_memory_mib":1024`, false},
		{"1024", `,"heavy_memory_mib":1024`, true},
		{"", `,"heavy_memory_mib":512`, false}, {"", `,"heavy_memory_mib":32769`, false},
	} {
		t.Setenv("ARTEX_MCP_MEMORY_BUDGET_MIB", tc.budget)
		raw := `{"fixture":{"image":"fixture:local","command":"/usr/bin/fixture","memory_mib":512` + tc.extra + `}}`
		if err := os.WriteFile(file, []byte(raw), 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := buildBackend(); (err == nil) != tc.ok {
			t.Errorf("budget %q extra %q: %v", tc.budget, tc.extra, err)
		}
	}
}
