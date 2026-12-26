package agent

import (
	"cmp"
	"fmt"
	"strings"

	"github.com/Autumn-27/artex/db"
)

const (
	deadEndsMax = 8
	// Runes of the vector and of the blocker: a row stays near 150.
	deadEndPart = 65
)

// deadEndsBlock lists the newest approaches of the task that ended without a
// verified result, so that neither the planner nor a new worker spends another run
// on one. Empty when there is no dead end.
func deadEndsBlock(ts *db.ExplorationStore, env dataEnvelope) string {
	if ts == nil {
		return ""
	}
	rows, err := ts.DeadEnds(deadEndsMax)
	if err != nil || len(rows) == 0 {
		return ""
	}
	var list []string
	for _, r := range rows {
		blocker := cleanDebriefText(cmp.Or(r.Blocker, r.State), deadEndPart)
		if r.Unproven {
			blocker += " (unproven)"
		}
		list = append(list, fmt.Sprintf("#%d %s -> %s", r.IntentID, cleanDebriefText(r.Summary, deadEndPart), blocker))
	}
	return "\n\n[Tried & exhausted approaches, newest first (intent, vector -> blocker): they ended without a verified result. " +
		"Choose a different vector or an orthogonal angle, do not repeat these. " +
		"The same target under another identity or method is a different vector. " +
		"No recorded exchange backs a blocker marked (unproven): test it again when your work depends on it. " +
		"One that left a checkpoint (planning_continuations, or a checkpoint your intent references) may be continued from that checkpoint, never restarted from zero.]\n" +
		env.wrap("dead_ends", strings.Join(list, "\n")) + "\n"
}
