package agent

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/db"
)

const (
	cloudLeadsMax   = 3 // at one time, so that a large account leaves room for other leads
	cloudLeadSteps  = 8 // shown of one way
	cloudLeadName   = 100
	cloudLeadRuleID = "cloud_path"
)

// chainID names a way with its start.
func (p cloudFactPath) chainID() string {
	b, _ := json.Marshal([]any{p.Start, p.Steps})
	sum := sha256.Sum256(b)
	return cloudLeadRuleID + "@" + hex.EncodeToString(sum[:6])
}

// cloudSummary gives the detail of a summary fact.
func cloudSummary(n *db.Node) (f cloudFact, ok bool) {
	detail, ok := ingestFactDetail(n, cloudIngestSummaryPrefix)
	if !ok || isInactiveChainNode(n) {
		return f, false
	}
	var p map[string]any
	return f, json.Unmarshal(n.Payload, &p) == nil && !isUntrustedFactProvenance(n, p) && json.Unmarshal([]byte(detail), &f) == nil
}

// replacedCloudSummary gives the newest summary before this one. When that says the same
// already, it gives what that one replaced, so that the two are one fact.
func replacedCloudSummary(facts []*db.Node, hash, target string) int64 {
	var newest int64
	var now cloudFact
	for _, n := range facts {
		if f, ok := cloudSummary(n); ok && n.ID > newest {
			newest, now = n.ID, f
		}
	}
	if now.Hash == hash && now.TargetHost == target {
		return now.Replaces
	}
	return newest
}

// cloudPathLeads gives the best ways to administrator rights of the newest cloud summary that
// are not settled yet. A summary can only name identities and permissions; what to do comes
// from here.
func cloudPathLeads(facts, findings []*db.Node, history chainHistory) []UnlockedChain {
	var newest int64
	var now cloudFact
	// The oldest summary that has the way: a newer one is no new evidence, unless no point of
	// the way is open any more.
	first := map[string]int64{}
	open := func(way cloudFactPath) bool { return way.Status == "conditional" }
	for _, n := range facts {
		f, ok := cloudSummary(n)
		if !ok {
			continue
		}
		for _, way := range f.Paths {
			ids := []string{way.chainID()}
			if !open(way) {
				ids = append(ids, ids[0]+" settled")
			}
			for _, id := range ids {
				if old, ok := first[id]; !ok || n.ID < old {
					first[id] = n.ID
				}
			}
		}
		if n.ID > newest {
			newest, now = n.ID, f
		}
	}
	var out []UnlockedChain
	for _, way := range now.Paths {
		if len(way.Steps) == 0 {
			continue
		}
		c := way.lead(now.TargetHost)
		c.EvidenceNodeIDs = []int64{first[c.ID]}
		if !open(way) {
			c.EvidenceNodeIDs = []int64{first[c.ID+" settled"]}
		}
		if slices.ContainsFunc(out, func(o UnlockedChain) bool { return o.ID == c.ID }) ||
			history.closedNegative(c, facts, findings) || cloudPathProved(history, c.ID, facts, findings) {
			continue
		}
		c.Priority = 87 - 8*len(out)
		if out = append(out, c); len(out) == cloudLeadsMax {
			break
		}
	}
	return out
}

func (p cloudFactPath) lead(host string) UnlockedChain {
	name := func(s string) string { return strconv.Quote(clipRunes(s, cloudLeadName)) } // text of the exports among text of the platform
	start := name(p.Start)
	if p.Others > 0 {
		start += fmt.Sprintf(" (and %d alike)", p.Others)
	}
	status := map[string]string{"conditional": "with open points", "verified_by_policy_sim": "confirmed by a policy simulation or an access review"}[p.Status]
	if status == "" {
		status = "no open point"
	}
	way := []string{start}
	for i, s := range p.Steps {
		switch last := len(p.Steps) - 1; {
		case i < cloudLeadSteps-1 || i == last:
			way = append(way, clipRunes(s.Edge, cloudLeadName)+" to "+name(s.To))
		case i == cloudLeadSteps-1:
			way = append(way, fmt.Sprintf("(%d steps left out)", last-i))
		}
	}
	return UnlockedChain{
		ID: p.chainID(), RuleID: cloudLeadRuleID, Host: host, assumed: true, // an account without a host keeps none open
		Preconditions: []string{fmt.Sprintf("cloud_path(%s, %s, %d steps, %s)", start, name(p.Target), len(p.Steps), status)},
		NextAction: "the cloud and cluster exports show this way to administrator rights: " + strings.Join(way, ", ") +
			". " + cloudPathsTool + " with from and to says which statement, binding or setting each step rests on, what is open and how to close it. Check read-only that the first step still holds, then prove the way as far as the rules of the task allow and report the permission or setting that opens it",
	}
}

// cloudPathProved reports whether a finished intent that carried the chain confirmed it: with
// a finding, or with a fact that is verified.
func cloudPathProved(h chainHistory, id string, facts, findings []*db.Node) bool {
	for _, in := range h.intents {
		if in == nil || in.State != "done" || !intentCarriesChain(in, id) {
			continue
		}
		after, _ := steeredSince(in, id) // what it wrote before was about something else
		yielded := func(n *db.Node) (map[string]any, bool) {
			if n == nil || n.ID <= after || !slices.Contains(h.yieldsOf[in.ID], n.ID) || isInactiveChainNode(n) {
				return nil, false
			}
			var p map[string]any
			return p, json.Unmarshal(n.Payload, &p) == nil
		}
		for _, n := range findings {
			if p, ok := yielded(n); ok {
				if status, _ := p["status"].(string); !isDismissedFindingStatus(status) {
					return true
				}
			}
		}
		for _, n := range facts {
			if p, ok := yielded(n); ok {
				if outcome, _ := p["outcome"].(string); strings.EqualFold(strings.TrimSpace(outcome), "verified") && !isUntrustedFactProvenance(n, p) {
					return true
				}
			}
		}
	}
	return false
}
