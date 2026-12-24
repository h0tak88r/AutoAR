package agent

import (
	"fmt"
	"log/slog"
	"slices"
	"strings"

	"github.com/Autumn-27/artex/db"
)

// What one agent hands to the next has to say whether it is proven. A hypothesis
// is stored as a confirmed fact, a finding keeps its state after triage rejected
// it, and a capability outlives the finding that proved it.

// addProofState puts on the compact view of a node what tells a proven one from
// the others.
func addProofState(m map[string]any, n *db.Node, payload map[string]any) {
	// Lets the planner see which conclusion is only inferred, above all a
	// negative one or an inferred capability.
	if s, ok := payload["confidence"].(string); ok && s != "" {
		m["confidence"] = s
	}
	if h, ok := isHypothesisNode(n); ok {
		m["subtype"], m["state"], m["summary"] = db.FactSubtypeHypothesis, h.Status, h.Hypothesis
		if h.Status == "closed" && h.CloseReason != "" {
			m["close_reason"] = h.CloseReason
		}
		return
	}
	if c, ok := isCapabilityNode(n); ok {
		m["subtype"], m["state"], m["verified"] = db.FactSubtypeCapability, c.Status, c.Verified
		m["summary"] = strings.Join([]string{c.Holder, c.Verb, c.Object}, " ")
		return
	}
	if n.Kind == db.KindFinding {
		if s := findingPayloadStatus(n); s != "" {
			m["status"] = s
		}
	}
}

// proofRejected reports whether everything that proved a capability was marked a
// false positive.
func (c capabilityPayload) proofRejected(rejected map[int64]bool) bool {
	return c.Status == "held" && len(c.ProvingIDs) > 0 && len(c.TrafficRefs) == 0 &&
		!slices.ContainsFunc(c.ProvingIDs, func(id int64) bool { return !rejected[id] })
}

// provenOnly takes the held capabilities out of nodes whose proof was rejected.
// The ledger is not changed: they are back once triage takes the finding back.
func (t *ToolSet) provenOnly(nodes []*db.Node) []*db.Node {
	if !slices.ContainsFunc(nodes, func(n *db.Node) bool {
		c, ok := isCapabilityNode(n)
		return ok && c.Status == "held" && len(c.ProvingIDs) > 0
	}) {
		return nodes
	}
	rejected, err := t.ts.RejectedFindings()
	if err != nil {
		slog.Warn("[capability] rejected findings not read", "err", err)
		return nodes
	}
	if len(rejected) == 0 {
		return nodes
	}
	kept := make([]*db.Node, 0, len(nodes))
	for _, n := range nodes {
		if c, ok := isCapabilityNode(n); ok && c.proofRejected(rejected) {
			continue
		}
		kept = append(kept, n)
	}
	return kept
}

// newProofKeeper returns a predicate reporting whether a node should be kept
// (i.e. is not a held capability whose proving findings were all rejected).
// Rejected findings are loaded lazily at most once and fail open on error.
func (t *ToolSet) newProofKeeper() func(*db.Node) bool {
	var loaded bool
	var rejected map[int64]bool
	return func(n *db.Node) bool {
		c, ok := isCapabilityNode(n)
		if !ok || c.Status != "held" || len(c.ProvingIDs) == 0 {
			return true
		}
		if !loaded {
			loaded = true
			var err error
			rejected, err = t.ts.RejectedFindings()
			if err != nil {
				slog.Warn("[capability] rejected findings not read", "err", err)
				rejected = nil
			}
		}
		return !c.proofRejected(rejected)
	}
}

// checkIntentParent refuses an intent that builds on a rejected finding.
func checkIntentParent(n *db.Node) error {
	if n.Kind == db.KindFinding && findingPayloadStatus(n) == db.FindingFalsePositive {
		return fmt.Errorf("parent_id %d is a finding that was marked false_positive, so nothing can build on it: anchor the intent on a fact that still holds, or leave parent_ids empty", n.ID)
	}
	return nil
}
