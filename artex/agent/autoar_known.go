package agent

import (
	"context"
	"encoding/json"
	"strings"

	"github.com/Autumn-27/artex/db"
)

// Known is what a hunt has recorded so far about a host or with some words. Workers have no
// other list of it: list_facts belongs to the planner.
type Known struct {
	Facts      []map[string]any `json:"facts"` // the newest first, those that name the host themselves before the others
	TotalFacts int              `json:"total_facts"`
	NextOffset int              `json:"next_offset,omitempty"` // of the facts
	Findings   []string         `json:"findings,omitempty"`    // all in one line each, on the first page
	MoreFound  int              `json:"findings_left_out,omitempty"`
}

const (
	knownFacts        = 20 // of one page
	knownFactsSize    = 10_000
	knownFindingsSize = 4_500
)

// KnownHost is the host that somebody typed, also from a URL, "" when it is none.
func KnownHost(s string) string { return normalizeChainHost(strings.TrimSpace(s)) }

// KnownAbout looks up what the hunt knows of host and the hosts below it. words narrows it to
// what has every one of them; one of the two may be empty.
func KnownAbout(ctx context.Context, ts *db.ExplorationStore, host, words string, offset int) (Known, error) {
	k := Known{Facts: []map[string]any{}}
	ties, err := ts.Ties(ctx)
	if err != nil {
		return k, err
	}
	want := strings.Fields(strings.ToLower(words))
	// about tells how closely a record belongs to the host: 0 its own words or its asset, 1 its
	// details or the check that made it, -1 not at all.
	about := func(n *db.Node) int {
		all := strings.ToLower(string(n.Payload))
		tied := ties[n.ID]
		for _, w := range want {
			if !strings.Contains(all, w) && !strings.Contains(strings.ToLower(tied.Assets), w) {
				return -1
			}
		}
		if host == "" {
			return 0
		}
		var p map[string]json.RawMessage
		_ = json.Unmarshal(n.Payload, &p)
		own := tied.Assets
		for _, key := range []string{"summary", "name", "host", "url", "verified_scope", "observation_scope"} {
			own += " " + string(p[key])
		}
		switch {
		case onHost(host, own):
			return 0
		case onHost(host, all) || onHost(host, tied.Checks):
			return 1
		}
		return -1
	}

	facts, _, err := ts.ListByKindPage(db.KindFact, 0, roomyFactsRead)
	if err != nil {
		return k, err
	}
	var near, far []*db.Node
	for _, f := range facts {
		if f.State == "origin" {
			continue
		}
		switch about(f) {
		case 0:
			near = append(near, f)
		case 1:
			far = append(far, f)
		}
	}
	list := append(near, far...)
	k.TotalFacts = len(list)
	at := min(max(offset, 0), len(list))
	size := 0
	for _, f := range list[at:] {
		m := compactFact(f)
		longerSummary(m, f)
		m["date"] = f.CreatedAt.UTC().Format("2006-01-02 15:04")
		b, _ := json.Marshal(m)
		if len(k.Facts) == knownFacts || len(k.Facts) > 0 && size+len(b) > knownFactsSize {
			k.NextOffset = at + len(k.Facts)
			break
		}
		size += len(b)
		k.Facts = append(k.Facts, m)
	}
	if offset > 0 {
		return k, nil
	}

	findings, err := ts.ListByKind(db.KindFinding, roomyFindingsRead)
	if err != nil {
		return k, err
	}
	size = 0
	for _, f := range findings {
		if about(f) < 0 {
			continue
		}
		line := findingLine(f)
		if size += len(line); size > knownFindingsSize {
			k.MoreFound++
			continue
		}
		k.Findings = append(k.Findings, line)
	}
	return k, nil
}

// onHost tells whether text names host or a host below it.
func onHost(host, text string) bool {
	if hostMatchesBoundary([]string{host}, text) {
		return true
	}
	lower, below := strings.ToLower(text), "."+host
	for from := 0; ; {
		i := strings.Index(lower[from:], below)
		if i < 0 {
			return false
		}
		start, end := from+i, from+i+len(below)
		if start > 0 && isHostTokenChar(lower[start-1]) && lower[start-1] != '.' &&
			(end == len(lower) || !isHostTokenChar(lower[end]) || lower[end] == '.' && !startsWithHostRune(lower[end+1:])) {
			return true
		}
		from = start + 1
	}
}
