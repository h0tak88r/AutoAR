// Package huntllm is the model gateway of the embedded hunt engine: an
// OpenAI-compatible chat-completions endpoint that answers claude-* models with
// the admin's own Claude plan (through the claude CLI) and everything else with
// a chain of DeepSeek providers.
package huntllm

import (
	"os"
	"regexp"
	"strings"
)

// Settings keys for the models the engine's agents run on.
const (
	PlannerModelEnv    = "HUNT_PLANNER_MODEL"    // goals, planner, chat
	BrainstormModelEnv = "HUNT_BRAINSTORM_MODEL" // hypotheses
	WorkerModelEnv     = "HUNT_WORKER_MODEL"     // every other agent

	DefaultPlannerModel    = "claude-opus-5-6"
	DefaultBrainstormModel = "claude-mythos-5-2"
	DefaultWorkerModel     = "deepseek-v4.1-flash"
)

// Models returns the model ids for the planner, the brainstormer and the
// workers: the saved setting, or the default while it is empty or unusable.
func Models() (planner, brainstorm, worker string) {
	return modelSetting(PlannerModelEnv, DefaultPlannerModel),
		modelSetting(BrainstormModelEnv, DefaultBrainstormModel),
		modelSetting(WorkerModelEnv, DefaultWorkerModel)
}

var modelIDRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:/@\[\]-]{0,127}$`)

// ValidModel reports whether id can be saved as one of the settings above.
func ValidModel(id string) bool { return modelIDRE.MatchString(strings.TrimSpace(id)) }

func modelSetting(env, def string) string {
	if v := strings.TrimSpace(os.Getenv(env)); ValidModel(v) {
		return v
	}
	return def
}

func isClaude(model string) bool { return strings.HasPrefix(model, "claude-") }
