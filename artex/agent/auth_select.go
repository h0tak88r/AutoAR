package agent

import (
	"cmp"
	"encoding/json"
	"log/slog"
	"regexp"
	"slices"
	"strings"

	"github.com/Autumn-27/artex/db"
)

// Selection integrity of what the planner reads from the graph (the idea of
// AuthSelect, arXiv:2606.12290). A target decides how much text its pages make
// the agents write down, so a plain "newest N" window lets it choose what the
// planner forgets. The rows the platform could tie to recorded work are selected
// first, and the others share a part they can never exceed.
const (
	recentFactsCap = 20
	// recentUnverifiedFactsCap is 30 percent of recent_facts.
	recentUnverifiedFactsCap = 6

	overviewHintsCap      = 50
	overviewAgentHintsCap = 15
	// overviewHintsRead is how many hints are looked through for the operator's.
	overviewHintsRead = 500

	// unverifiedChainsCap is 30 percent of maxUnlockedChains.
	unverifiedChainsCap = 3

	// olderRecordedFactsRead is how many recorded facts are read behind the
	// window of facts, for a task that has more facts than the window holds.
	olderRecordedFactsRead = 200
)

// authSelect returns at most total of items in their order: the first ones that
// are authenticated, and at most secondary of the others. A share the
// authenticated ones leave empty stays empty.
func authSelect[T any](items []T, authenticated func(T) bool, total, secondary int) []T {
	others := 0
	for _, it := range items {
		if !authenticated(it) {
			others++
		}
	}
	others = min(others, secondary)
	main := total - others
	out := make([]T, 0, min(len(items), total))
	for _, it := range items {
		left := &others
		if authenticated(it) {
			left = &main
		}
		if *left > 0 {
			*left--
			out = append(out, it)
		}
	}
	return out
}

// authenticatedFact reports whether the platform tied a fact to recorded work or to a
// message of the operator (factProvenance), or wrote it itself. A fact that only relays
// what the target answered is not, nor is one its author calls inferred. The outcome does
// not count: it is the word of the agent that wrote it.
func authenticatedFact(n *db.Node) bool {
	var p map[string]any
	if n == nil || json.Unmarshal(n.Payload, &p) != nil || p == nil || isUntrustedFactProvenance(n, p) {
		return false
	}
	p["state"], p["origin"] = n.State, n.Origin
	return authenticatedEntry(p)
}

// authenticatedEntry is authenticatedFact for an entry of recent_facts (compactFact).
func authenticatedEntry(p map[string]any) bool {
	provenance := stringish(p["provenance"])
	switch {
	case p["state"] == "origin": // the text of the task
		return true
	case isUntrustedFactProvenance(nil, p) || strings.EqualFold(strings.TrimSpace(stringish(p["confidence"])), "inferred"):
		return false
	case provenance == "":
		return p["origin"] == "system" // the fingerprint of the target, a coverage record
	}
	return provenance == factProvenanceRecorded || provenance == factProvenanceOperator
}

// opensUnverified reports whether a fact may open a chain although it is not
// authenticated. A dead end opens nothing: it stays, since it closes chains.
func opensUnverified(n *db.Node) bool {
	var p map[string]any
	if n == nil || json.Unmarshal(n.Payload, &p) != nil || isNonObservationFact(n, p) {
		return false
	}
	outcome, _ := p["outcome"].(string)
	return !isNonPositiveFactOutcome(outcome) && !authenticatedFact(n)
}

// selectUnlockedChains returns the chains to show, the highest priority first: those
// that stand without the facts nothing recorded backs, then what sweeps gives for the
// room they leave, then at most unverifiedChainsCap that only such a fact opens. all
// also has the chains of the last kind that got no place.
func selectUnlockedChains(facts, findings, active []*db.Node, creds []map[string]any, history chainHistory, sweeps func(room int) []UnlockedChain) (shown, all []UnlockedChain) {
	backed := slices.DeleteFunc(slices.Clone(facts), opensUnverified)
	shown = perceiveUnlockedChains(backed, findings, active, creds, history)
	shown = append(shown, sweeps(maxUnlockedChains-len(shown))...)
	var unverified []UnlockedChain
	if len(backed) < len(facts) {
		unverified = slices.DeleteFunc(perceiveUnlockedChains(facts, findings, active, creds, history), func(c UnlockedChain) bool {
			return slices.ContainsFunc(shown, func(s UnlockedChain) bool { return s.ID == c.ID })
		})
	}
	all = slices.Concat(shown, unverified)
	shown = append(shown, unverified[:max(0, min(len(unverified), unverifiedChainsCap, maxUnlockedChains-len(shown)))]...)
	slices.SortStableFunc(shown, func(a, b UnlockedChain) int { return cmp.Compare(b.Priority, a.Priority) })
	return shown, all
}

// olderRecordedFacts returns the newest recorded facts behind a newest-first
// window of facts, so that no number of newer facts hides them.
func (t *ToolSet) olderRecordedFacts(window []*db.Node) []*db.Node {
	if len(window) == 0 {
		return nil
	}
	older, err := t.ts.RecordedFactsBefore(window[len(window)-1].ID, olderRecordedFactsRead)
	if err != nil {
		slog.Warn("[overview] older recorded facts not read", "err", err)
	}
	return older
}

// chainNameRe finds what may be the ID of a chain in the payload of an intent.
var chainNameRe = regexp.MustCompile(`(?i)[a-z_]@[a-z0-9]|capability_(path|bridge)#`)

// withClosingFacts adds to facts what finished intents recorded while they carried a
// chain. It closes that chain (closedNegative) whatever backs it, so it is needed next to
// the older recorded facts, which open chains.
func (t *ToolSet) withClosingFacts(facts []*db.Node, history chainHistory) []*db.Node {
	have := make(map[int64]bool, len(facts))
	for _, f := range facts {
		have[f.ID] = true
	}
	var ids []int64
	for _, in := range history.intents {
		if in.State != "done" || !chainNameRe.Match(in.Payload) {
			continue
		}
		for _, id := range history.yieldsOf[in.ID] {
			if !have[id] {
				have[id], ids = true, append(ids, id)
			}
		}
	}
	nodes, err := t.ts.NodesByIDs(ids)
	if err != nil {
		slog.Warn("[overview] facts that close chains not read", "err", err)
	}
	return append(facts, slices.DeleteFunc(nodes, func(n *db.Node) bool {
		_, capability := isCapabilityNode(n) // withOlderCapabilities has those that stand
		return capability || n.Kind != db.KindFact
	})...)
}
