package agent

import (
	"cmp"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/url"
	"slices"
	"strings"
	"sync"

	"github.com/Autumn-27/artex/db"
)

// A flaw rarely has a single copy: the same helper, filter or missing check is
// often behind the routes next to it. A variant sweep is the lead that says so,
// once per class of flaw and host. A weakness of the server's configuration is
// left out: it is already one finding for the whole host (finding_systemic.go).

const (
	variantSweepPrefix     = "variant_sweep_"
	variantSweepOtherClass = "other" // a class findingPowers does not know
	variantSweepPriority   = 40      // below every chain
	maxVariantSweeps       = 3
	maxVariantSiblings     = 5
)

// sweepRoute is a recorded endpoint in the form the sweep compares.
type sweepRoute struct {
	host, route, method string
	params              []string
	path                []string // its segments with nothing hidden, for a comparison only
	task                int64    // the task it was read for
}

// isVariantSweepRule reports whether rule is the rule of a sweep.
func isVariantSweepRule(rule string) bool {
	class, ok := strings.CutPrefix(rule, variantSweepPrefix)
	return ok && (class == variantSweepOtherClass ||
		slices.ContainsFunc(findingPowers, func(p findingPower) bool { return p.class == class && !p.clue }))
}

// collectSweepRoutes returns the endpoints recorded in the scope of the task.
func collectSweepRoutes(as *db.AssetStore, taskID int64) []sweepRoute {
	if as == nil || taskID <= 0 {
		return nil
	}
	assets, err := as.QueryDSLInScope("", "endpoint", taskID, frontierGateMaxEndpoints, 0)
	if err != nil {
		slog.Warn("[chains] endpoints not read for the variant sweep", "task", taskID, "err", err)
		return nil
	}
	routes := sweepRoutesOf(assets)
	for i := range routes {
		routes[i].task = taskID
	}
	return routes
}

func sweepRoutesOf(assets []*db.Asset) []sweepRoute {
	var out []sweepRoute
	for _, a := range assets {
		if a == nil {
			continue
		}
		u, err := url.Parse(strings.TrimSpace(a.URL))
		if err != nil {
			continue
		}
		r := sweepRoute{
			host:   canonicalWireHost(cmp.Or(a.Domain, a.IP, u.Host)),
			route:  canonicalRouteTemplate(u.EscapedPath()),
			method: strings.ToUpper(strings.TrimSpace(a.Method)),
			params: sortedQueryParamNames(u.RawQuery),
			path:   openSegments(u.EscapedPath()),
		}
		for _, p := range a.Params {
			if name, _ := p["name"].(string); strings.TrimSpace(name) != "" {
				r.params = append(r.params, strings.ToLower(strings.TrimSpace(name)))
			}
		}
		if r.host != "" && r.route != "" && !isStaticNonAppPath(r.route) {
			out = append(out, r)
		}
	}
	return out
}

// sweptFinding is a confirmed finding whose flaw may have copies.
type sweptFinding struct {
	id             int64
	host, class    string
	words          string // the class it was filed under, for one the table does not know
	routes, params []string
}

// sweptFindingOf reads a finding, or reports false when it has nothing to sweep:
// it was dismissed, names no host, is about the whole server, or is a thing found
// lying around rather than a flaw.
func sweptFindingOf(n *db.Node) (sweptFinding, bool) {
	if isInactiveChainNode(n) {
		return sweptFinding{}, false
	}
	var raw map[string]any
	var p struct {
		VulnClass string `json:"vulnclass"`
		Name      string `json:"name"`
		Summary   string `json:"summary"`
		Status    string `json:"status"`
		Evidence  struct {
			PoC string `json:"poc"`
		} `json:"evidence"`
	}
	if json.Unmarshal(n.Payload, &raw) != nil || json.Unmarshal(n.Payload, &p) != nil || isDismissedFindingStatus(p.Status) {
		return sweptFinding{}, false
	}
	f := sweptFinding{id: n.ID, host: extractFindingHost(raw, p.Summary), class: variantSweepOtherClass}
	// The systemic key needs an address, which this finding may only give in its
	// assets. Which one does not matter here.
	if f.host == "" || systemicFindingKey(db.RecordFindingInput{Name: p.Name, VulnClass: p.VulnClass}, "https://host.invalid/") != "" {
		return sweptFinding{}, false
	}
	if power := findingPowerOf(p.VulnClass, p.Summary); power != nil {
		if power.clue {
			return sweptFinding{}, false
		}
		f.class = power.class
	}
	f.words = clipRunes(classWordsReplacer.Replace(strings.ToLower(p.VulnClass)), 60)
	f.routes, f.params = sweptPlaces(p.Name+"\n"+p.Summary+"\n"+p.Evidence.PoC, f.host)
	return f, true
}

// sweptPlaces returns the routes and the parameters a finding names on host.
func sweptPlaces(text, host string) (routes, params []string) {
	add := func(path, query string) {
		if r := canonicalRouteTemplate(path); r != "" && r != "/" && !slices.Contains(routes, r) {
			routes = append(routes, r)
		}
		params = append(params, sortedQueryParamNames(query)...)
	}
	for _, raw := range fpURLRe.FindAllString(text, 20) {
		if u, err := url.Parse(strings.TrimRight(raw, ".,;:!?)")); err == nil && canonicalWireHost(u.Host) == canonicalWireHost(host) {
			add(u.EscapedPath(), u.RawQuery)
		}
	}
	for _, m := range fpMethodPathRe.FindAllStringSubmatch(text, 20) {
		path, query, _ := strings.Cut(strings.TrimRight(m[1], ".,;:!?)"), "?")
		add(path, query)
	}
	for _, m := range fpParamRe.FindAllStringSubmatch(text, 20) {
		params = append(params, strings.ToLower(strings.TrimRight(m[1], ".-")))
	}
	return routes, dedupSortedStrings(params)
}

// kinship says how close a route is to the ones of a finding: two for each
// parameter they share, one for each leading segment. 0 means not a sibling.
func (r sweepRoute) kinship(routes, params []string) int {
	score := 0
	for _, p := range dedupSortedStrings(r.params) {
		if slices.Contains(params, p) {
			score += 2
		}
	}
	best := 0
	own := strings.Split(strings.Trim(r.route, "/"), "/")
	for _, route := range routes {
		n := 0
		for i, seg := range strings.Split(strings.Trim(route, "/"), "/") {
			if i >= len(own) || own[i] != seg || seg == "{id}" {
				break
			}
			n++
		}
		best = max(best, n)
	}
	return score + best
}

// isSweepClass reports whether text speaks of the class.
func isSweepClass(class, words, text string) bool {
	text = classWordsReplacer.Replace(strings.ToLower(text))
	if class == variantSweepOtherClass {
		return words != "" && strings.Contains(text, words)
	}
	if classifyVulnText(text) == class {
		return true
	}
	return slices.ContainsFunc(findingPowers, func(p findingPower) bool {
		return p.class == class && p.vc != nil && p.vc.MatchString(text)
	})
}

// sweepTested returns the routes of host that a conclusive fact says were tested
// for the class.
func sweepTested(facts []*db.Node, host, class, words string) map[string]bool {
	out := map[string]bool{}
	for _, n := range facts {
		if isInactiveChainNode(n) {
			continue
		}
		var p struct {
			Summary       string                `json:"summary"`
			TestDimension string                `json:"test_dimension"`
			Outcome       string                `json:"outcome"`
			Scope         *FactObservationScope `json:"observation_scope"`
		}
		if json.Unmarshal(n.Payload, &p) != nil || p.Scope == nil || p.Outcome != "negative" && p.Outcome != "verified" {
			continue
		}
		if canonicalWireHost(p.Scope.Host) == canonicalWireHost(host) && isSweepClass(class, words, p.TestDimension+" "+p.Summary) {
			out[canonicalRouteTemplate(p.Scope.Path)] = true
		}
	}
	return out
}

// sweptSince reports whether an intent took the sweep on after the newest finding
// it is about. What that intent found itself is not a reason to start again.
func (h chainHistory) sweptSince(c UnlockedChain, open []*db.Node) bool {
	if slices.ContainsFunc(open, func(in *db.Node) bool { return !isInactiveChainNode(in) && intentCarriesChain(in, c.ID) }) {
		return true
	}
	return slices.ContainsFunc(h.intents, func(in *db.Node) bool {
		if in == nil || in.State != "done" && in.State != "exhausted" || !intentCarriesChain(in, c.ID) {
			return false
		}
		since := in.ID
		if after, ok := steeredSince(in, c.ID); ok {
			since = after
		}
		return !slices.ContainsFunc(c.EvidenceNodeIDs, func(id int64) bool { return id > since && !slices.Contains(h.yieldsOf[in.ID], id) })
	})
}

// variantSweeps returns the source leads and the sweeps worth an intent, the newest
// finding first. room is what the chains left of the window: neither takes the place
// of one. recorded reads the endpoints of the task, only when there is something to
// sweep or to confirm.
func variantSweeps(facts, findings, open []*db.Node, history chainHistory, room int, recorded func() []sweepRoute) []UnlockedChain {
	recorded = sync.OnceValue(recorded)
	leads := sourceLeads(facts, findings, open, history, room, recorded)
	room -= len(leads)
	type key struct{ class, host string }
	groups := map[key][]sweptFinding{}
	var order []key
	for _, n := range slices.SortedFunc(slices.Values(findings), func(a, b *db.Node) int { return cmp.Compare(nodeID(b), nodeID(a)) }) {
		f, ok := sweptFindingOf(n)
		if !ok {
			continue
		}
		k := key{f.class, f.host}
		if groups[k] == nil {
			order = append(order, k)
		}
		groups[k] = append(groups[k], f)
	}
	var out []UnlockedChain
	for _, k := range order {
		if len(out) >= min(room, maxVariantSweeps) {
			break
		}
		group := groups[k]
		c := UnlockedChain{
			RuleID: variantSweepPrefix + k.class, Priority: variantSweepPriority, Host: k.host, assumed: true,
			ID: variantSweepPrefix + k.class + "@" + k.host,
		}
		for _, f := range group {
			c.EvidenceNodeIDs = append(c.EvidenceNodeIDs, f.id)
		}
		if history.sweptSince(c, open) {
			continue
		}
		siblings, tested := sweepSiblings(recorded(), facts, group)
		if tested && len(siblings) == 0 {
			continue // every sibling the task knows was tested
		}
		c.EvidenceNodeIDs = c.EvidenceNodeIDs[:min(len(c.EvidenceNodeIDs), 3)]
		c.Preconditions = []string{fmt.Sprintf("vuln_confirmed(%s, %s)", k.class, k.host)}
		where := "the routes and handlers next to it, which this task has not recorded yet: list them first"
		if n := len(siblings); n > 0 {
			where = "its siblings: " + strings.Join(siblings[:min(n, maxVariantSiblings)], ", ")
			if n > maxVariantSiblings {
				where += fmt.Sprintf(" and %d more", n-maxVariantSiblings)
			}
		}
		c.NextAction = fmt.Sprintf("check whether the flaw of finding #%d (%s) repeats in %s. With the source at hand, start from the other callers of the code at fault. "+
			"Prove each variant as the first one was, report it as a finding of its own, and record the routes that hold as negative facts with their observation_scope",
			group[0].id, cmp.Or(group[0].words, k.class), where)
		c.NextAction = sweepRecord(c.NextAction, group[0]) // AutoAR: autoar_same_finding.go
		out = append(out, c)
	}
	return append(leads, out...)
}

func nodeID(n *db.Node) int64 {
	if n == nil {
		return 0
	}
	return n.ID
}

// sweepSiblings returns the recorded routes that are siblings of the ones the
// findings name and still untested for the class, the closest first. tested says
// that at least one other was.
func sweepSiblings(routes []sweepRoute, facts []*db.Node, group []sweptFinding) (names []string, tested bool) {
	var own, params []string
	done := map[string]bool{}
	for _, f := range group {
		own = append(own, f.routes...)
		params = append(params, f.params...)
		for route := range sweepTested(facts, f.host, f.class, f.words) {
			done[route] = true
		}
	}
	score := map[string]int{}
	methods := map[string]string{}
	for _, r := range routes {
		if r.host != canonicalWireHost(group[0].host) || slices.Contains(own, r.route) {
			continue
		}
		if n := r.kinship(own, params); n > score[r.route] {
			score[r.route], methods[r.route] = n, r.method
		}
	}
	for route := range score {
		if done[route] {
			tested = true
		} else {
			names = append(names, route)
		}
	}
	slices.SortFunc(names, func(a, b string) int { return cmp.Or(cmp.Compare(score[b], score[a]), cmp.Compare(a, b)) })
	for i, route := range names {
		names[i] = strings.TrimSpace(methods[route] + " " + route)
	}
	return names, tested
}
