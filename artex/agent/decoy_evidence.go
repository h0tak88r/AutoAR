package agent

import (
	"context"
	"fmt"
	"log/slog"
	"slices"
	"strings"

	"github.com/Autumn-27/artex/db"
)

// DecoyTrafficReader is implemented by a FindingRecorder that can tell which
// recorded exchanges of a task sit on a suspected decoy route or honeypot host.
// It returns the reason for those and leaves the others out.
type DecoyTrafficReader interface {
	SuspectedDecoys(ctx context.Context, taskID int64, trafficIDs []string) (map[string]string, error)
}

const (
	decoyPrefix = "Decoy check: "
	decoyAdvice = " Confirm the effect outside of it: on a route that the application itself links to, on another host, or through an out-of-band callback."
)

// checkFindingDecoys returns the doubt to put on a report whose proof was
// recorded on decoys only, "" when at least one proof stands outside of them.
// The report is kept: a decoy is a suspicion, and the operator judges it.
func (t *ToolSet) checkFindingDecoys(ctx context.Context, name string, refs []db.TrafficRef) string {
	reader, ok := t.findingRecorder.(DecoyTrafficReader)
	ids := proofTrafficIDs(refs)
	if !ok || len(ids) == 0 {
		return ""
	}
	why, err := onlyDecoys(ctx, reader, t.taskID, ids)
	if err != nil {
		slog.Warn("[decoy] cited traffic could not be checked", "candidate", name, "err", err)
		return ""
	}
	if why == "" {
		return ""
	}
	slog.Info("[decoy] cited proof sits on suspected decoys only", "candidate", name)
	return "every exchange cited as proof is suspected to be a decoy (" + why + "), so this finding cannot close a goal as it stands." + decoyAdvice
}

// decoyGoalRefusal returns why a finding cannot close the goal when all of its
// verified proof was recorded on decoys, "" when it can. Traffic that cannot be
// checked is refused, like the other lookups of prove_goal.
func (t *ToolSet) decoyGoalRefusal(ctx context.Context, goal, finding int64, trafficIDs []string) string {
	reader, ok := t.findingRecorder.(DecoyTrafficReader)
	if !ok || len(trafficIDs) == 0 {
		return ""
	}
	why, err := onlyDecoys(ctx, reader, t.taskID, trafficIDs)
	if err != nil {
		return fmt.Sprintf("prove_goal refused (fail-closed): the bound traffic of finding %d could not be checked for decoys (%v). Goal %d stays open: call prove_goal again.", finding, err, goal)
	}
	if why == "" {
		return ""
	}
	return fmt.Sprintf("prove_goal refused: all the proof bound to finding %d is suspected to be a decoy (%s). Goal %d stays open.%s Bind a new exchange to the finding as proof (or, if that exchange is already bound under another role such as supporting, have an operator change its role via PATCH /api/exploration/findings/{id}/traffic/{binding_id}), then call prove_goal again.", finding, why, goal, decoyAdvice)
}

// onlyDecoys returns the reasons when every exchange is suspected, "" otherwise.
func onlyDecoys(ctx context.Context, reader DecoyTrafficReader, taskID int64, ids []string) (string, error) {
	suspected, err := reader.SuspectedDecoys(ctx, taskID, ids)
	if err != nil {
		return "", err
	}
	var reasons []string
	for _, id := range ids {
		reason := suspected[id]
		if reason == "" {
			return "", nil
		}
		if !slices.Contains(reasons, reason) {
			reasons = append(reasons, reason)
		}
	}
	return strings.Join(reasons, "; "), nil
}

// proofTrafficIDs applies the rule of impactProofMask to the references of a
// report: supporting exchanges stand in only when none is marked as proof.
func proofTrafficIDs(refs []db.TrafficRef) []string {
	var explicit, other []string
	for _, ref := range refs {
		switch ref.Role {
		case "proof", "verification":
			explicit = append(explicit, ref.TrafficID)
		case "baseline":
		default:
			other = append(other, ref.TrafficID)
		}
	}
	if len(explicit) > 0 {
		return explicit
	}
	return other
}
