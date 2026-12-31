package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/Autumn-27/artex/db"
)

// The agents' side of a tournament (db.OriginTournament): what each branch is told, what
// the planner sees of it, and which objectives are allowed.

// branchAngles keep the workers of one objective apart. The texts are fixed; they name
// ways of looking and existing tools, and nothing of the target goes into them.
var branchAngles = map[string]string{
	"A": "protocol and wire. Find out which layer answers (proxy, filter or application) and how each one reads the request. Compare complete answers instead of status codes (RawHTTP with waf_differential, batch_probe, verify_timing) and record what each layer does.",
	"B": "identity, state and logic. Look at accounts, sessions, ownership and the order of steps, only with accounts the task already has (AuthMatrix for the same request under several identities, RaceHTTP for state that is read and written at the same time).",
	"C": "computation and source. Use the source or client code the task holds, and py_exec to decode, compute and model formats, tokens and signatures, before you send another request.",
}

type branchPayload struct {
	Branch string `json:"branch"`
	Winner int64  `json:"branch_winner_id"`
}

func branchOf(intent *db.Node) (branchPayload, bool) {
	var p branchPayload
	if intent == nil || intent.Origin != db.OriginTournament || json.Unmarshal(intent.Payload, &p) != nil {
		return p, false
	}
	return p, branchAngles[p.Branch] != ""
}

// BranchName returns the letter of a branch of a tournament, "" for any other intent.
func BranchName(intent *db.Node) string {
	p, ok := branchOf(intent)
	if !ok {
		return ""
	}
	return p.Branch
}

// lostBranch reports whether another branch won the tournament of intent.
func lostBranch(intent *db.Node) bool {
	p, ok := branchOf(intent)
	return ok && p.Winner != 0 && p.Winner != intent.ID
}

// branchAngle is the part of the worker's prompt that only a branch gets. One that is run
// again after the decision is alone and gets none.
func branchAngle(intent *db.Node) string {
	p, ok := branchOf(intent)
	if !ok || p.Winner != 0 {
		return ""
	}
	return fmt.Sprintf("\n\n[Your angle, branch %s]: several workers follow this objective at the same time, each from another angle. Yours is %s Other workers follow the other angles: stay on yours, with the tools you have. Record facts as usual, and report a finding with its exchanges as soon as the objective is shown; the platform then stops the other branches.", p.Branch, branchAngles[p.Branch])
}

// describeBranch adds to the row m of a branch what keeps the planner from taking it for
// a duplicate, or a stopped one for a failure. p is the payload.
func describeBranch(m, p map[string]any) {
	m["branch_group_id"], m["branch"] = p["branch_group_id"], p["branch"]
	if winner := p["branch_winner_id"]; winner != nil {
		m["branch_winner_id"] = winner
		m["branch_note"] = "decided: the branch branch_winner_id brought a proof first and the others were stopped. If that proof was rejected since, the objective is open again"
		return
	}
	m["branch_note"] = "one of several workers on this objective from different angles, no duplicate; the first one to show it ends the others"
}

// FindingDoubts are the starts of the remarks that the checks of report_finding write
// into the counterevidence of a finding they doubt.
func FindingDoubts() []string { return []string{impactPrefix, decoyPrefix} }

// CheckTournamentObjective refuses an objective that add_intent would refuse as well: a
// closed hypothesis, a constant gate, or a direction that an intent in flight covers. ctx
// is the one of the planning round; parents are the nodes the objective was derived from.
func CheckTournamentObjective(ctx context.Context, ts *db.ExplorationStore, summary string, assets, parents []int64) error {
	t := NewToolSet(ts, "planner")
	t.setCTFMode(ctfModeFrom(ctx))
	if turboFromContext(ctx) && !gateConstantEnvExplicit() {
		t.SetGateConstantStrict(false)
	}
	it := intentItem{Summary: summary}
	for _, id := range assets {
		it.AssetIDs = append(it.AssetIDs, json.RawMessage(fmt.Sprint(id)))
	}
	for _, id := range parents {
		it.ParentIDs = append(it.ParentIDs, json.RawMessage(fmt.Sprint(id)))
	}
	if _, _, err := t.checkClosedHypothesis(it); err != nil {
		return err
	}
	if _, err := t.checkGateConstantIntent(it); err != nil {
		return err
	}
	return t.checkDuplicateIntent(it)
}

// finishReport returns the context in which a report is written. It ends with ctx, but not
// when a sibling branch won: that run is cancelled at once, and what it was reporting is
// still saved.
func finishReport(ctx context.Context) (context.Context, func()) {
	out, cancel := context.WithCancelCause(context.WithoutCancel(ctx))
	unlink := context.AfterFunc(ctx, func() {
		cause := context.Cause(ctx)
		if errors.Is(cause, AbortSiblingWon) {
			select {
			case <-out.Done():
			case <-time.After(30 * time.Second):
			}
		}
		cancel(cause)
	})
	return out, func() {
		unlink()
		cancel(nil)
	}
}

// CapabilityObjective picks, from the capabilities untried, the newest one that is held,
// verified and one step from running commands or from an administrator session, and says
// that step. It returns 0 when there is none, or when the task holds such a power already.
func CapabilityObjective(ts *db.ExplorationStore, untried []int64) (id int64, summary string, err error) {
	nodes, err := ts.FactsBySubtype(db.FactSubtypeCapability)
	if err != nil {
		return 0, "", err
	}
	var held, free []capRef
	for _, n := range NewToolSet(ts, "planner").provenOnly(nodes) {
		c, ok := isCapabilityNode(n)
		if !ok || c.Status != "held" || !c.Verified || isInactiveChainNode(n) {
			continue
		}
		held = append(held, capRef{id: n.ID, cap: c})
		if slices.Contains(untried, n.ID) {
			free = append(free, capRef{id: n.ID, cap: c})
		}
	}
	for _, power := range []string{"execute_command", "act_as_admin"} {
		if slices.ContainsFunc(held, func(c capRef) bool { return capabilityKind(c.cap.Verb) == power }) {
			return 0, "", nil
		}
		start, path := capabilityPath(capRef{cap: capabilityPayload{Verb: power}}, free, func(string, []int64) bool { return false })
		if len(path) == 1 {
			return start.id, fmt.Sprintf("With capability #%d (%s on %s), %s. Objective: %s",
				start.id, path[0].from, clipRunes(start.cap.Object, grantObjectMaxRunes), path[0].how, power), nil
		}
	}
	return 0, "", nil
}
