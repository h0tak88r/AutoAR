package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"net/url"
	"regexp"
	"slices"
	"strings"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/traffic"
)

// What a worker is told of the hunt when it starts. ARTEX gives it 12 facts and the 8 findings
// about its host, which suits a model that keeps 128,000 tokens. With a large one it gets up to
// 40 facts, first those about its own host, route and account, and every finding of the hunt in
// one line, so that it does not search the earlier results by hand.
//
// All of it stays under 45,000 characters, about 11,000 tokens: every call of the worker sends
// it again, and it is under a twentieth of the smallest window that gets it.
const (
	roomyWindow = 256_000 // tokens before a conversation is shortened

	roomyFacts        = 40
	roomyFactRunes    = 400 // of the summary of a fact about the worker's own subject; others keep factSummaryMax
	roomyFactsSize    = 30_000
	roomyTitleRunes   = 160
	roomyFindingsSize = 15_000

	roomyFactsRead    = 2000 // the newest, with their whole text
	roomyFindingsRead = 1000
)

// roomyFields are the fields that only a large window gets.
type roomyFields struct {
	AllFindings []string `json:"all_findings,omitempty"` // newest first
}

// withRoom marks the run of a worker whose model keeps a long conversation.
func withRoom(ctx context.Context, window int) context.Context {
	if fn, _ := ctx.Value(secondModelKey{}).(func() (SecondModel, bool)); fn != nil {
		if m, ok := fn(); ok {
			window = min(window, m.Window)
		}
	}
	if window < roomyWindow {
		return ctx
	}
	return traffic.WithRoom(ctx)
}

// subject is what an intent is about besides its hosts and assets.
type subject struct {
	facts    map[int64]bool // named by number
	routes   []string
	accounts []string // addresses, user names and long ids, in small letters
}

var (
	namedFactRe = regexp.MustCompile(`#(\d{1,12})\b`)
	accountIDRe = regexp.MustCompile(`[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}|\b\d{5,}\b|\b[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}\b`)
)

func (t *ToolSet) subjectOf(intent *db.Node) subject {
	s := subject{facts: map[int64]bool{}}
	if intent == nil {
		return s
	}
	text := intentPayloadSummary(intent)
	for _, m := range namedFactRe.FindAllStringSubmatch(text, -1) {
		s.facts[pid(json.RawMessage(m[1]))] = true
	}
	s.routes = namedRoutes(text)
	for _, id := range accountIDRe.FindAllString(text, -1) {
		s.accounts = append(s.accounts, strings.ToLower(id))
	}
	if t.ts != nil && t.taskID > 0 {
		if list, err := t.ts.TaskCredentials(t.taskID); err == nil {
			for _, c := range list {
				if name := strings.ToLower(strings.TrimSpace(c.Username)); len(name) > 2 && mentions(strings.ToLower(text), name) {
					s.accounts = append(s.accounts, name)
				}
			}
		}
	}
	return s
}

// namedRoutes lists the paths a text names, with their ids as :id. One too short to tell two
// parts of a site apart is left out.
func namedRoutes(text string) []string {
	var out []string
	for _, raw := range strings.Fields(text) {
		tok := trimHostToken(raw)
		path := ""
		if strings.Contains(tok, "://") {
			if u, err := url.Parse(tok); err == nil {
				path = u.Path
			}
		} else if i := strings.IndexByte(tok, '/'); i == 0 || i > 0 && parseSchemelessHostToken(tok) != "" {
			path = tok[i:]
		}
		low := strings.ToLower(path)
		if slices.ContainsFunc(reassessmentNonRoutePrefixes, func(p string) bool { return strings.HasPrefix(low, p) }) {
			continue
		}
		parts := strings.Split(normalizeRoutePath(path), "/")
		for i, p := range parts {
			if strings.HasPrefix(p, "{") || strings.HasPrefix(p, "<") {
				parts[i] = ":id"
			}
		}
		route := strings.Join(parts, "/")
		if (len(parts) > 2 || len(route) > 5) && !slices.Contains(out, route) {
			out = append(out, route)
		}
	}
	return out
}

// sameRoute tells whether one of these paths is one of those, or lies below or above it.
func sameRoute(these, those []string) bool {
	for _, a := range these {
		for _, b := range those {
			if a == b || strings.HasPrefix(a, b+"/") || strings.HasPrefix(b, a+"/") {
				return true
			}
		}
	}
	return false
}

// mentions tells whether word stands in text by itself. Both are in small letters.
func mentions(text, word string) bool {
	part := func(c byte) bool { return c >= 'a' && c <= 'z' || c >= '0' && c <= '9' }
	for from := 0; ; {
		i := strings.Index(text[from:], word)
		if i < 0 {
			return false
		}
		start, end := from+i, from+i+len(word)
		if (start == 0 || !part(text[start-1])) && (end == len(text) || !part(text[end])) {
			return true
		}
		from = start + 1
	}
}

// factRoutes are the paths that a fact is about.
func factRoutes(f *db.Node) []string {
	var p struct {
		Summary  string `json:"summary"`
		Path     string `json:"path"`
		Verified string `json:"verified_scope"`
		Scope    struct {
			Path string `json:"path"`
			URL  string `json:"url"`
		} `json:"observation_scope"`
	}
	_ = json.Unmarshal(f.Payload, &p)
	return namedRoutes(strings.Join([]string{p.Summary, p.Path, p.Verified, p.Scope.Path, p.Scope.URL}, " "))
}

// rank puts a fact in one of the groups of the list, the first ones first.
func (s subject) rank(f *db.Node, hosts []string, asset, referenced bool) int {
	if referenced || s.facts[f.ID] {
		return 0
	}
	text := strings.ToLower(string(f.Payload))
	own := asset || hostMatchesBoundary(hosts, text)
	near := sameRoute(s.routes, factRoutes(f)) || slices.ContainsFunc(s.accounts, func(a string) bool { return mentions(text, a) })
	_, gate := isGateConstantNode(f)
	switch {
	case isInactiveChainNode(f):
		return 7
	case own && near:
		return 1
	case own && (gate || isStateBearingFact(f)):
		return 2
	case own:
		return 3
	case gate:
		return 7
	case near:
		return 4
	case isStateBearingFact(f):
		return 5
	}
	return 6
}

// widen replaces the facts and adds every finding, when the model of the run has the room.
func (t *ToolSet) widen(ctx context.Context, proj *WorkerIntentProjection, intent *db.Node, assets map[int64]struct{}, refs, anchored map[int64]bool) {
	if !traffic.HasRoom(ctx) || t.ts == nil {
		return
	}
	keep := t.newProofKeeper()
	facts, unread, err := collectWorkerProjectionFacts(
		func(before int64, limit int) ([]*db.Node, bool, error) {
			return t.ts.ListByKindPage(db.KindFact, before, limit)
		},
		func() (int, error) {
			_, total, err := t.ts.NodesPage(db.NodeFilter{Kinds: []string{db.KindFact}}, 1, 1)
			return total, err
		},
		proj.TargetHosts, assets, refs, anchored, roomyFactsRead, 1, keep)
	if err == nil {
		s := t.subjectOf(intent)
		named := maps.Clone(refs)
		maps.Copy(named, s.facts)
		var groups [8][]*db.Node
		held, all := 0, 0
		for _, f := range withoutProjectInvariants(slices.DeleteFunc(facts, func(f *db.Node) bool { return !keep(f) }), t.projectInvariants(), named) {
			if f.State == "origin" {
				continue
			}
			if _, ok := isHypothesisNode(f); ok {
				continue
			}
			if c, ok := isCapabilityNode(f); ok {
				if c.Status == "held" {
					held++
				}
				continue
			}
			all++
			r := s.rank(f, proj.TargetHosts, anchored[f.ID] || assetIDsOverlap(f.Anchors, assets), refs[f.ID])
			groups[r] = append(groups[r], f)
		}
		proj.TargetFacts = []map[string]any{}
		size := 0
	list:
		for r, group := range groups {
			for _, f := range group {
				m := compactFact(f)
				if r <= 3 {
					longerSummary(m, f)
				}
				b, _ := json.Marshal(m)
				if len(proj.TargetFacts) == roomyFacts || size+len(b) > roomyFactsSize {
					break list
				}
				size += len(b)
				proj.TargetFacts = append(proj.TargetFacts, m)
			}
		}
		proj.OmittedFacts = all - len(proj.TargetFacts) + unread + max(held-len(proj.HeldCapabilities), 0)
	}

	findings, err := t.ts.ListByKind(db.KindFinding, roomyFindingsRead)
	if err != nil {
		return
	}
	size := 0
	for _, f := range findings {
		line := findingLine(f)
		if size += len(line); size > roomyFindingsSize {
			break
		}
		proj.AllFindings = append(proj.AllFindings, line)
	}
	proj.OmittedFindings = len(findings) - len(proj.AllFindings)
}

// longerSummary gives a fact of compactFact more of its summary.
func longerSummary(m map[string]any, f *db.Node) {
	var p struct {
		Summary string `json:"summary"`
	}
	_ = json.Unmarshal(f.Payload, &p)
	r := []rune(p.Summary)
	if len(r) <= roomyFactRunes {
		m["summary"] = p.Summary
		delete(m, "summary_truncated")
		return
	}
	m["summary"] = string(r[:roomyFactRunes]) + "…"
}

// findingLine is a finding in one line: its number, severity, status, title and host.
func findingLine(n *db.Node) string {
	var p map[string]any
	_ = json.Unmarshal(n.Payload, &p)
	word := func(key string) string { s, _ := p[key].(string); return strings.TrimSpace(s) }
	title := word("name")
	if title == "" {
		title = word("summary")
	}
	if r := []rune(strings.Join(strings.Fields(title), " ")); len(r) > roomyTitleRunes {
		title = string(r[:roomyTitleRunes]) + "…"
	} else {
		title = string(r)
	}
	line := fmt.Sprintf("#%d %s", n.ID, db.NormalizeSeverity(word("severity")))
	if status := word("status"); status != "" {
		line += ", " + status
	}
	line += ": " + title
	if host := extractFindingHost(p, word("summary")); host != "" {
		line += " (" + host + ")"
	}
	return line
}
