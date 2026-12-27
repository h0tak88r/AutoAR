package db

import (
	"context"
	"encoding/json"
)

// TaskLaunchOptions are the opt-in launch settings of a task. They live in the
// payload of the task's origin node: that node is written once, in the transaction
// that creates the task, and archive and restore carry it whole.
type TaskLaunchOptions struct {
	// EscalationLLMProfileID is the LLM profile of stall escalation. nil = the
	// deployment default (ARTEX_ESCALATION_LLM_PROFILE), 0 = off for this task.
	EscalationLLMProfileID *int64 `json:"escalation_llm_profile_id,omitempty"`
	// BootstrapGraceSeconds keeps the planner asleep on the first writes of the seed
	// intent for this long. 0 = off.
	BootstrapGraceSeconds int `json:"bootstrap_grace_seconds,omitempty"`
	// HypothesisBranches is how many workers a tournament puts on a stuck objective,
	// MinBranches to MaxBranches. nil = the deployment default
	// (ARTEX_HYPOTHESIS_TOURNAMENT), 0 = off for this task.
	HypothesisBranches *int `json:"hypothesis_branches,omitempty"`
}

// MaxBootstrapGraceSeconds bounds TaskLaunchOptions.BootstrapGraceSeconds.
const MaxBootstrapGraceSeconds = 600

// LaunchOptions reads the launch settings of the task. A task that sets none has the
// zero value.
func (s *ExplorationStore) LaunchOptions(ctx context.Context) (TaskLaunchOptions, error) {
	var raw []byte
	var out TaskLaunchOptions
	if err := s.db.QueryRowContext(ctx, `SELECT payload FROM exploration_nodes
WHERE exploration_id=$1 AND kind='fact' AND state='origin' ORDER BY id LIMIT 1`, s.expID).Scan(&raw); err != nil {
		return out, err
	}
	err := json.Unmarshal(raw, &out)
	return out, err
}
