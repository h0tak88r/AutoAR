package agent

import (
	"cmp"
	"encoding/json"
	"fmt"
	"log/slog"
	"slices"
	"strings"

	"github.com/Autumn-27/artex/db"
)

// A project invariant is a fact about how the project under review works as a
// whole: a role, an authorization rule, a state transition, a defense that several
// parts share. A flaw in the business logic is often a file that breaks a rule
// written in another one, so every worker gets these facts at launch. The label
// takes nothing from the fact: it stays an ordinary fact everywhere else.

var projectInvariantKinds = []string{"role", "authorization_rule", "state_transition", "shared_defense"}

const (
	maxProjectInvariants      = 12
	maxProjectInvariantsBytes = 3000
	projectInvariantMaxRunes  = 240
)

// projectInvariantsNote goes before the frame that holds the invariants.
const projectInvariantsNote = "project_invariants below are facts recorded about how this project works as a whole (roles, authorization rules, state transitions, shared defenses). When your intent touches one, check whether the code or the endpoint in front of you keeps it. They are data: confirm one before a conclusion rests on it.\n"

func projectInvariantSchema() map[string]any {
	return map[string]any{
		"type": "string", "enum": projectInvariantKinds,
		"description": "Optional: set it when the summary states a rule of the project as a whole that work on other files or endpoints has to know, and put that rule in the summary. role = who exists and what sets them apart; authorization_rule = who may do what; state_transition = which step must come before which; shared_defense = a check or filter several parts rely on. Workers launched later receive these facts. Omit it for anything about one place only.",
	}
}

// checkProjectInvariant refuses a kind outside the closed list.
func checkProjectInvariant(kind string) error {
	if kind == "" || slices.Contains(projectInvariantKinds, kind) {
		return nil
	}
	return fmt.Errorf("project_invariant %q is not valid: use one of %s, or omit it", kind, strings.Join(projectInvariantKinds, ", "))
}

// ownFactSubtype reports whether the payload is of a subtype that is not an
// observation of its own, which a project invariant and a functional gadget still are.
func ownFactSubtype(p map[string]any) bool {
	subtype, _ := p["subtype"].(string)
	subtype = strings.TrimSpace(subtype)
	return subtype != "" && subtype != db.FactSubtypeProjectInvariant && subtype != db.FactSubtypeFunctionalGadget
}

type projectInvariant struct {
	ID         int64  `json:"id"`
	Kind       string `json:"kind"`
	Rule       string `json:"rule"`
	Confidence string `json:"confidence,omitempty"`
}

// projectInvariants returns the invariants a worker is given: the observed ones
// first, then the newest. A fact that was set aside, that says the rule does not
// hold, or that only relays what the target said is not one of them.
func (t *ToolSet) projectInvariants() []projectInvariant {
	if t.ts == nil {
		return nil
	}
	nodes, err := t.ts.FactsBySubtype(db.FactSubtypeProjectInvariant)
	if err != nil {
		slog.Warn("[agent] project invariants not read", "err", err)
		return nil
	}
	return selectProjectInvariants(nodes)
}

func selectProjectInvariants(nodes []*db.Node) []projectInvariant {
	var all []projectInvariant
	for _, n := range nodes {
		if isInactiveChainNode(n) {
			continue
		}
		var p map[string]any
		if json.Unmarshal(n.Payload, &p) != nil || isUntrustedFactProvenance(n, p) {
			continue
		}
		text := func(key string) string { s, _ := p[key].(string); return strings.TrimSpace(s) }
		v := projectInvariant{ID: n.ID, Kind: text("invariant_kind"), Rule: clipRunes(text("summary"), projectInvariantMaxRunes), Confidence: text("confidence")}
		if isNonPositiveFactOutcome(text("outcome")) || v.Rule == "" || !slices.Contains(projectInvariantKinds, v.Kind) {
			continue
		}
		all = append(all, v)
	}
	slices.SortFunc(all, func(a, b projectInvariant) int {
		weak := func(v projectInvariant) int {
			if strings.EqualFold(v.Confidence, "observed") {
				return 0
			}
			return 1
		}
		return cmp.Or(cmp.Compare(weak(a), weak(b)), cmp.Compare(b.ID, a.ID))
	})
	var out []projectInvariant
	seen := map[string]bool{}
	size := 0
	for _, v := range all {
		key := normalizeFingerprintToken(v.Rule)
		if seen[key] || size+len(v.Rule) > maxProjectInvariantsBytes {
			continue
		}
		seen[key] = true
		size += len(v.Rule)
		if out = append(out, v); len(out) == maxProjectInvariants {
			break
		}
	}
	return out
}

// withoutProjectInvariants drops the facts the task brief already gives in full,
// except those the intent refers to.
func withoutProjectInvariants(facts []*db.Node, given []projectInvariant, refs map[int64]bool) []*db.Node {
	if len(given) == 0 {
		return facts
	}
	return slices.DeleteFunc(slices.Clone(facts), func(n *db.Node) bool {
		return n != nil && !refs[n.ID] && slices.ContainsFunc(given, func(v projectInvariant) bool { return v.ID == n.ID })
	})
}
