// Package huntllm is the model gateway of the embedded hunt engine: an
// OpenAI-compatible chat-completions endpoint that answers claude-* models with
// the admin's own Claude plan (through the claude CLI) and everything else with
// a chain of DeepSeek providers.
package huntllm

import (
	"os"
	"regexp"
	"strconv"
	"strings"

	"github.com/h0tak88r/AutoAR/internal/brain"
)

// Settings keys for the models of the engine's agents that nobody chose one for (Picks).
const (
	PlannerModelEnv    = "HUNT_PLANNER_MODEL"    // goals, planner
	BrainstormModelEnv = "HUNT_BRAINSTORM_MODEL" // the background Dreamer
	WorkerModelEnv     = "HUNT_WORKER_MODEL"     // every other agent

	// PlanMaxCallsEnv caps the calls one hunt's planning may make on the Claude
	// plan. After that the worker model plans. 0 means no limit.
	PlanMaxCallsEnv     = "HUNT_PLANNER_MAX_CALLS"
	DefaultPlanMaxCalls = 500

	// Each of these ("on") runs these agents on DefaultWorkerModel with the keys of that
	// plan, and none on the Claude plan. The three models above stay saved. OpenCode's
	// documents say Go is designed for coding agents (opencode.ai/docs/console/go,
	// "Where can I use it?"), and 100millionseek keeps what it gets for up to 90 days and
	// may share it as training data (100milionseek.top/terms). So hunts leave these two
	// alone until the admin switches them on, also when they have a key.
	OpenCodeGoEnv  = "HUNT_USE_OPENCODE_GO"
	MillionSeekEnv = "HUNT_USE_100MILLIONSEEK"
	VercelEnv      = "HUNT_USE_VERCEL"
	CommandCodeEnv = "HUNT_USE_COMMANDCODE"

	DefaultPlannerModel    = "claude-opus-5-6"
	DefaultBrainstormModel = "claude-mythos-5-2"
	DefaultWorkerModel     = "deepseek-v4.1-flash"
)

// Models returns the model ids for the planner, the brainstormer and the
// workers: the saved setting, or the default while it is empty or unusable.
func Models() (planner, brainstorm, worker string) {
	if brain.OnlyActive() {
		only := DefaultWorkerModel
		if s := onlyStep(); ValidPick(Pick{Provider: s.provider, Model: s.model}) {
			only = s.provider + ":" + s.model
		}
		return only, only, only
	}
	if OnPlan() {
		return DefaultWorkerModel, DefaultWorkerModel, DefaultWorkerModel
	}
	return modelSetting(PlannerModelEnv, DefaultPlannerModel), modelSetting(BrainstormModelEnv, DefaultBrainstormModel), modelSetting(WorkerModelEnv, DefaultWorkerModel)
}

// PlanMaxCalls returns the saved limit, or the default while it is empty or unusable.
func PlanMaxCalls() int {
	if n, ok := ParsePlanMaxCalls(os.Getenv(PlanMaxCallsEnv)); ok {
		return n
	}
	return DefaultPlanMaxCalls
}

// OnPlan reports whether one of the plans that can be switched on runs the agents.
func OnPlan() bool {
	return UsesOpenCodeGo() || UsesMillionSeek() || UsesVercel() || UsesCommandCode()
}

// UsesOpenCodeGo reports whether the hunts run on the OpenCode Go plan.
func UsesOpenCodeGo() bool { return isOn(OpenCodeGoEnv) }

// UsesMillionSeek reports whether the hunts run on the 100millionseek plan.
func UsesMillionSeek() bool { return isOn(MillionSeekEnv) }

// UsesVercel reports whether the hunts run on the Vercel Token Pass.
func UsesVercel() bool { return isOn(VercelEnv) }

// UsesCommandCode reports whether the hunts run on the Command Code plan.
func UsesCommandCode() bool { return isOn(CommandCodeEnv) }

func isOn(env string) bool { return strings.EqualFold(strings.TrimSpace(os.Getenv(env)), "on") }

// ParsePlanMaxCalls reads a limit as an admin types it: a whole number from 0.
func ParsePlanMaxCalls(v string) (int, bool) {
	n, err := strconv.Atoi(strings.TrimSpace(v))
	return n, err == nil && n >= 0 && n <= 1_000_000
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
