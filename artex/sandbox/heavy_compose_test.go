package sandbox

import (
	"os"
	"testing"

	"gopkg.in/yaml.v3"
)

func TestComposeHeavyMemoryAndConcurrencyWiring(t *testing.T) {
	for _, file := range []string{"docker-compose.yml", "docker-compose.ghcr.yml", "docker-compose.sandbox.yml"} {
		t.Run(file, func(t *testing.T) {
			raw, err := os.ReadFile("../" + file)
			if err != nil {
				t.Fatal(err)
			}
			var project struct {
				Services map[string]struct {
					Environment map[string]string `yaml:"environment"`
				}
			}
			if err := yaml.Unmarshal(raw, &project); err != nil {
				t.Fatal(err)
			}
			if got := project.Services["artex-runner"].Environment[EnvWorkerHeavyMemoryMiB]; got != "${ARTEX_WORKER_HEAVY_MEMORY_MIB:-}" {
				t.Errorf("runner %s = %q", EnvWorkerHeavyMemoryMiB, got)
			}
			if got := project.Services["artex-runner"].Environment["ARTEX_MCP_MEMORY_BUDGET_MIB"]; got != "${ARTEX_MCP_MEMORY_BUDGET_MIB:-}" {
				t.Errorf("runner MCP budget = %q", got)
			}
			if _, present := project.Services["artex"].Environment[EnvWorkerHeavyMemoryMiB]; present {
				t.Errorf("panel unexpectedly receives runner memory setting")
			}
			if got := project.Services["artex"].Environment["ARTEX_HEAVY_TASK_CONCURRENCY"]; got != "${ARTEX_HEAVY_TASK_CONCURRENCY:-}" {
				t.Errorf("panel ARTEX_HEAVY_TASK_CONCURRENCY = %q", got)
			}
			if _, present := project.Services["artex-runner"].Environment["ARTEX_HEAVY_TASK_CONCURRENCY"]; present {
				t.Errorf("runner unexpectedly receives panel concurrency setting")
			}
		})
	}
}
