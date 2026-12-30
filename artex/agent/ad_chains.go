package agent

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/adgraph"
	"github.com/Autumn-27/artex/db"
)

const (
	adLeadsMax   = 3 // at one time, so that a large directory leaves room for other leads
	adLeadSteps  = 8 // shown of one way
	adLeadName   = 100
	adLeadRuleID = "ad_path"
)

// chainID names a way, with its start: the same steps from an account that was saved later
// are another lead.
func (p adFactPath) chainID() string {
	b, _ := json.Marshal([]any{p.Start, p.Holder, p.Steps})
	sum := sha256.Sum256(b)
	return adLeadRuleID + "@" + hex.EncodeToString(sum[:6])
}

// adPathLeads gives the best ways to tier zero of the newest directory summary that are not
// settled yet. A summary can only name objects of the directory: each edge must be one that
// this program knows, and what to do comes from here.
func adPathLeads(facts, findings []*db.Node, history chainHistory) []UnlockedChain {
	var newest int64
	var now adFact
	first := map[string]int64{} // the oldest summary that has the way with no more open points: a newer one is no new evidence
	for _, n := range facts {
		detail, ok := ingestFactDetail(n, adIngestSummaryPrefix)
		if !ok || isInactiveChainNode(n) {
			continue
		}
		var p map[string]any
		var f adFact
		if json.Unmarshal(n.Payload, &p) != nil || isUntrustedFactProvenance(n, p) || json.Unmarshal([]byte(detail), &f) != nil {
			continue
		}
		for _, way := range f.Paths {
			ids := []string{way.chainID()}
			if !way.Conditional {
				ids = append(ids, ids[0]+" complete")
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
		c, ok := way.lead(now.TargetHost)
		if !ok {
			continue
		}
		id := c.ID
		if !way.Conditional {
			id += " complete"
		}
		c.EvidenceNodeIDs = []int64{first[id]}
		if slices.ContainsFunc(out, func(o UnlockedChain) bool { return o.ID == c.ID }) ||
			history.closedNegative(c, facts, findings) || history.proved(c.ID, facts, findings) {
			continue
		}
		c.Priority = 87 - 8*len(out)
		if out = append(out, c); len(out) == adLeadsMax {
			break
		}
	}
	return out
}

func (p adFactPath) lead(host string) (UnlockedChain, bool) {
	if len(p.Steps) == 0 {
		return UnlockedChain{}, false
	}
	name := func(s string) string { return strconv.Quote(clipRunes(s, adLeadName)) } // whoever made the object chose it
	start, status := name(p.Start), "no open point"
	if p.Saved {
		start += " (saved account)"
	}
	if p.Conditional {
		status = "with open points"
	}
	way := []string{start}
	if p.Holder != "" {
		way = append(way, "which is in "+name(p.Holder))
	}
	for i, s := range p.Steps {
		if _, ok := adgraph.EdgeByName(s.Edge); !ok {
			return UnlockedChain{}, false
		}
		switch last := len(p.Steps) - 1; {
		case i < adLeadSteps-1 || i == last:
			way = append(way, s.Edge+" to "+name(s.To))
		case i == adLeadSteps-1:
			way = append(way, fmt.Sprintf("(%d steps left out)", last-i))
		}
	}
	return UnlockedChain{
		ID: p.chainID(), RuleID: adLeadRuleID, Host: host, assumed: true,
		Preconditions: []string{fmt.Sprintf("ad_path(%s, %s, %d steps, %s)", start, name(p.Target), len(p.Steps), status)},
		NextAction: "the directory exports show this way to tier zero: " + strings.Join(way, ", ") +
			". " + adPathsTool + " with from and to says what each step allows, what is open and how to close it. Check read-only that the first step still holds, then prove the way as far as the rules of the task allow and report the permission or setting that opens it",
	}, true
}

// proved reports whether a finished intent that carried the chain confirmed it: with a
// finding, or with a fact that is verified.
func (h chainHistory) proved(id string, facts, findings []*db.Node) bool {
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
