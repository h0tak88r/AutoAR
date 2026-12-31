package agent

import (
	"cmp"
	"context"
	"encoding/json"
	"log/slog"
	"net"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/db"
)

// ExchangeTargetReader is implemented by a FindingRecorder that can say what a
// recorded exchange of a task requested.
type ExchangeTargetReader interface {
	ExchangeTarget(ctx context.Context, taskID int64, trafficID string) (method, url string, ok bool, err error)
}

// maxCoverageCitations bounds how many ids of each kind one result is checked with.
const maxCoverageCitations = 20

var (
	coverageNodeRe   = regexp.MustCompile(`(?i)\b(?:facts?|findings?)\b[\s#:=]*(?:(?:node|id|ids)\b[\s#:=]*)*((?:#?\d{1,18}\b(?:\s*(?:,|and|&)\s*)?)+)`)
	coverageNumberRe = regexp.MustCompile(`\d+`)
	coverageMethodRe = regexp.MustCompile(`\b(?:GET|HEAD|POST|PUT|PATCH|DELETE|OPTIONS|TRACE|CONNECT|PROPFIND|PROPPATCH|MKCOL|COPY|MOVE|LOCK|UNLOCK|QUERY)\b`)
	coverageHostRe   = regexp.MustCompile(`^(?:[a-z0-9_](?:[a-z0-9_-]*[a-z0-9_])?(?:\.[a-z0-9_](?:[a-z0-9_-]*[a-z0-9_])?)+|localhost|\[[0-9a-f:.]+\])(?::\d+)?$`)
)

// coverageSurface is a surface of the ledger, read for comparison.
type coverageSurface struct {
	raw        string
	host, port string // empty when the surface names none
	path       string // template of the path, "" for the host as a whole
	web        bool   // false for what no HTTP request can be compared with

	within netip.Prefix // the address range that the surface is, see autoar_unreachable.go
}

func parseCoverageSurface(surface, vector string) coverageSurface {
	s := coverageSurface{raw: strings.ToLower(strings.TrimSpace(surface))}
	text := strings.TrimSpace(surface)
	if p, err := netip.ParsePrefix(text); err == nil {
		s.within, s.web = p.Masked(), true
		return s
	}
	switch scheme, _, ok := strings.Cut(text, "://"); {
	case ok && !strings.EqualFold(scheme, "http") && !strings.EqualFold(scheme, "https"):
		return s
	case ok, strings.HasPrefix(text, "/"):
	default:
		host, _, _ := strings.Cut(text, "/")
		if !coverageHostRe.MatchString(strings.ToLower(host)) {
			return s
		}
		text = "//" + text
	}
	u, err := url.Parse(text)
	if err != nil {
		return s
	}
	s.web, s.host, s.port, s.path = true, strings.ToLower(u.Hostname()), urlPort(u), coveragePath(u.Path)
	// A host is also the address of its root page. With a method it is the page.
	if s.path == "/" && s.host != "" && !strings.HasPrefix(vector, db.HTTPVectorPrefix) {
		s.path = ""
	}
	return s
}

func urlPort(u *url.URL) string {
	if p := u.Port(); p != "" {
		return p
	}
	switch u.Scheme {
	case "http":
		return "80"
	case "https":
		return "443"
	}
	return ""
}

// coveragePath folds a path so that two requests of one route compare equal.
func coveragePath(p string) string {
	segs := strings.Split(db.TemplatePath("/"+strings.Trim(p, "/")), "/")
	for i, s := range segs {
		if strings.HasPrefix(s, "{") || strings.HasPrefix(s, ":") {
			segs[i] = "{}"
		}
	}
	return strings.Join(segs, "/")
}

// requestedBy reports whether a request to rawURL is about the surface. Discovery
// is about everything under it.
func (s coverageSurface) requestedBy(rawURL string, discovery bool) bool {
	if s.within.IsValid() {
		return s.rangeHasURL(rawURL)
	}
	u, err := url.Parse(rawURL)
	if err != nil || !s.web {
		return false
	}
	if s.host != "" && (!strings.EqualFold(u.Hostname(), s.host) || s.port != "" && urlPort(u) != s.port) {
		return false
	}
	path := coveragePath(u.Path)
	return s.path == "" || path == s.path || discovery && strings.HasPrefix(path, strings.TrimSuffix(s.path, "/")+"/")
}

type factScopeTarget struct {
	hasScope bool
	host     string
	port     string
	route    string
	method   string
}

func splitScopeHostPort(raw string) (host, port string) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", ""
	}
	if strings.Contains(raw, "://") {
		if u, err := url.Parse(raw); err == nil && u.Hostname() != "" {
			return strings.ToLower(strings.TrimSuffix(u.Hostname(), ".")), urlPort(u)
		}
	}
	if strings.HasPrefix(raw, "[") || strings.Count(raw, ":") == 1 {
		if h, p, err := net.SplitHostPort(raw); err == nil {
			return strings.ToLower(strings.TrimSuffix(strings.TrimSpace(h), ".")), strings.TrimSpace(p)
		}
	}
	return canonicalWireHost(raw), ""
}

func factScopeFromNode(n *db.Node, info plannerFactSurfaceInfo) factScopeTarget {
	if n != nil && len(n.Payload) > 0 {
		var p struct {
			ObservationScope *FactObservationScope `json:"observation_scope"`
		}
		if json.Unmarshal(n.Payload, &p) == nil && p.ObservationScope != nil {
			obs := p.ObservationScope
			h, port := splitScopeHostPort(obs.Host)
			route := strings.TrimSpace(obs.Path)
			if i := strings.IndexAny(route, "?#"); i >= 0 {
				route = route[:i]
			}
			method := strings.ToUpper(strings.TrimSpace(obs.Method))
			if h != "" || route != "" || method != "" {
				if route == "" {
					route = info.route
				}
				if method == "" {
					method = strings.ToUpper(strings.TrimSpace(info.method))
				}
				return factScopeTarget{hasScope: true, host: h, port: port, route: route, method: method}
			}
		}
	}
	if len(info.scopes) > 0 {
		return factScopeTarget{
			hasScope: true,
			host:     strings.ToLower(strings.TrimSpace(info.host)),
			route:    info.route,
			method:   strings.ToUpper(strings.TrimSpace(info.method)),
		}
	}
	return factScopeTarget{}
}

func coverageTextWords(text string) []string {
	return strings.FieldsFunc(text, func(r rune) bool { return strings.ContainsRune(" \t\r\n\"'`()<>,;", r) })
}

func (s coverageSurface) hostMatchesText(text string) bool {
	if s.host == "" {
		return true
	}
	low := strings.ToLower(text)
	if !containsToken(low, s.host) {
		return false
	}
	if s.port == "" {
		return true
	}
	sawHostURL := false
	matchedPort := false
	for _, word := range coverageTextWords(text) {
		clean := strings.TrimRight(word, ".:")
		if strings.Contains(clean, "://") {
			u, err := url.Parse(clean)
			if err != nil || !strings.EqualFold(u.Hostname(), s.host) {
				continue
			}
			sawHostURL = true
			if urlPort(u) == s.port {
				matchedPort = true
			}
			continue
		}
		if h, p, err := net.SplitHostPort(clean); err == nil && strings.EqualFold(h, s.host) {
			sawHostURL = true
			if p == s.port {
				matchedPort = true
			}
		}
	}
	return !sawHostURL || matchedPort
}

// namedIn reports whether a fact or finding is about the surface: by the place it
// was observed on, else by naming it in its text.
func (s coverageSurface) namedIn(scope factScopeTarget, text string) bool {
	if s.within.IsValid() {
		return s.rangeNamedIn(scope, text)
	}
	low := strings.ToLower(text)
	if !s.web {
		if containsToken(low, s.raw) {
			return true
		}
		if rest, ok := strings.CutPrefix(s.raw, "android:"); ok {
			return containsToken(low, rest)
		}
		if _, rest, ok := strings.Cut(s.raw, "://"); ok {
			return containsToken(low, strings.TrimRight(rest, "/"))
		}
		return false
	}
	// When the fact carries an explicit observation scope with a host, require
	// that host (and port when present) to match before considering any text.
	if scope.hasScope && scope.host != "" {
		if s.host != "" && !strings.EqualFold(scope.host, s.host) {
			return false
		}
		if s.port != "" && scope.port != "" && scope.port != s.port {
			return false
		}
		if s.path == "" {
			return s.host != ""
		}
		if scope.route != "" {
			return coveragePath(scope.route) == s.path
		}
	}
	hostNamed := s.host == "" || (scope.hasScope && strings.EqualFold(scope.host, s.host)) || s.hostMatchesText(text)
	if s.path == "" || !hostNamed {
		return hostNamed && s.host != ""
	}
	if scope.hasScope && scope.route != "" {
		return coveragePath(scope.route) == s.path
	}
	return s.pathMatchesText(text, true)
}

func (s coverageSurface) wordMatchesEndpoint(word string, allowBarePath bool) (matches bool, isOtherEndpoint bool) {
	clean := strings.TrimRight(word, ".:")
	u, err := url.Parse(clean)
	if err != nil || !strings.HasPrefix(u.Path, "/") {
		return false, false
	}
	if u.Host != "" {
		if s.host != "" && !strings.EqualFold(u.Hostname(), s.host) {
			return false, true
		}
		if s.port != "" && urlPort(u) != "" && urlPort(u) != s.port {
			return false, true
		}
		if coveragePath(u.Path) == s.path {
			return true, false
		}
		return false, true
	}
	if allowBarePath && coveragePath(u.Path) == s.path {
		return true, false
	}
	return false, true
}

func (s coverageSurface) pathMatchesText(text string, allowBarePath bool) bool {
	return slices.ContainsFunc(coverageTextWords(text), func(word string) bool {
		matched, _ := s.wordMatchesEndpoint(word, allowBarePath)
		return matched
	})
}

// surfaceMethodsInText extracts HTTP methods associated with surface s. When a
// clause mentions multiple endpoints (for example "GET https://a.test/orders and
// POST https://a.test/users"), a method is attributed only when it immediately
// precedes a URL or path matching s.
func (s coverageSurface) surfaceMethodsInText(text string) []string {
	var out []string
	clauses := strings.FieldsFunc(text, func(r rune) bool { return r == '\n' || r == ';' })
	for _, clause := range clauses {
		if !s.web || s.path == "" {
			if s.namedIn(factScopeTarget{}, clause) {
				out = append(out, coverageMethodRe.FindAllString(clause, -1)...)
			}
			continue
		}
		words := coverageTextWords(clause)
		sawMatch := false
		sawOther := false
		var direct []string
		for i, word := range words {
			matched, other := s.wordMatchesEndpoint(word, true)
			if other {
				sawOther = true
			}
			if !matched {
				continue
			}
			sawMatch = true
			if i > 0 {
				prev := strings.Trim(words[i-1], ".:")
				if coverageMethodRe.FindString(prev) == prev {
					direct = append(direct, prev)
				}
			}
		}
		if !sawMatch {
			continue
		}
		if sawOther || len(direct) > 0 {
			out = append(out, direct...)
		} else {
			out = append(out, coverageMethodRe.FindAllString(clause, -1)...)
		}
	}
	return out
}

// containsToken reports whether text contains token on its own and not as a part
// of a longer name.
func containsToken(text, token string) bool {
	if len(token) < 3 {
		return false
	}
	part := func(c byte) bool {
		return c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_'
	}
	for from := 0; ; {
		i := strings.Index(text[from:], token)
		if i < 0 {
			return false
		}
		i += from
		end := i + len(token)
		before := i == 0 || !part(text[i-1]) && text[i-1] != '.'
		after := end == len(text) || !part(text[end]) && (text[end] != '.' || end+1 == len(text) || !part(text[end+1]))
		if before && after {
			return true
		}
		from = i + 1
	}
}

// proveCoverage says whether something recorded in this task shows the result e:
// a cited exchange that requested the surface with the method of the cell, a cited
// fact that prove_goal would accept and that is about the surface, or, for a
// reported vulnerability, a finding about it. It returns e with the answer, and
// what to tell the worker when a cell stays open. In goal mode there are no cells,
// and nothing is looked up. extra is text of the call that can cite ids too.
func (t *ToolSet) proveCoverage(ctx context.Context, e db.CoverageEntry, extra string) (db.CoverageEntry, string) {
	switch e.Outcome {
	case db.OutcomeNoIssueFound, db.OutcomeRuledOut, db.OutcomeNotApplicable, db.OutcomeReported:
	default:
		return e, ""
	}
	mode, _, _, err := t.as.TaskCoverageConfigContext(ctx, t.taskID)
	if err != nil {
		return e, "proof was skipped because the task mode could not be read"
	}
	if mode != db.TaskModeCoverage {
		return e, ""
	}
	e.Surface = db.NormalizeCoverageField(e.Surface)
	e.Vector = db.NormalizeCoverageField(e.Vector)
	address, method := db.SplitMethodSurface(e.Surface)
	vector := db.CoverageMethodVector(cmp.Or(e.Vector, method), e.RiskArea)
	want := strings.ToUpper(strings.TrimPrefix(vector, db.HTTPVectorPrefix))
	surface := parseCoverageSurface(address, vector)
	cited := e.Evidence + " " + e.Reason + " " + extra
	var methods []string
	otherMethod := false
	// add takes a proof that shows the given methods; none means it does not say.
	add := func(shown []string, silent bool) {
		if want != "" && !slices.Contains(shown, want) && (len(shown) > 0 || !silent) {
			otherMethod = true
			return
		}
		e.Proven = true
		methods = append(methods, shown...)
	}
	if e.Outcome != db.OutcomeReported {
		for _, target := range t.citedExchanges(ctx, cited) {
			if surface.requestedBy(target.url, isRouteDiscoveryRiskArea(e.RiskArea)) {
				add([]string{strings.ToUpper(target.method)}, false)
			}
		}
	}
	for _, n := range t.citedCoverageNodes(ctx, cited, e.Outcome == db.OutcomeReported) {
		var p struct {
			Name, Summary, Evidence string
		}
		_ = json.Unmarshal(n.Payload, &p)
		text := p.Name + "\n" + p.Summary + "\n" + p.Evidence
		info := compactHeaderFactInfo(compactFact(n))
		scope := factScopeFromNode(n, info)
		if !surface.namedIn(scope, text) {
			continue
		}
		var shown []string
		if scope.hasScope && scope.method != "" {
			shown = []string{scope.method}
		} else {
			shown = surface.surfaceMethodsInText(text)
		}
		add(shown, n.Kind == db.KindFinding)
	}
	unreachable := t.coverageUnreachable(ctx, e, surface)
	if unreachable != "" {
		e.Proven = true
		methods = append(methods, t.unreachableMethods(ctx, e, want)...)
	}
	slices.Sort(methods)
	e.ProvenMethods = slices.Compact(methods)

	proof := "the id of a recorded exchange of this task that requested this surface"
	if want != "" {
		proof += " with " + want
	}
	proof += ", or of an observed fact about it that is tied to recorded tool output"
	if e.Outcome == db.OutcomeReported {
		proof = "the node id of the finding registered for this surface with report_finding"
	}
	switch {
	case !e.Proven && otherMethod:
		return e, "its coverage cell stays open: what it cites is about another HTTP method. Cite " + proof
	case !e.Proven:
		return e, "its coverage cell stays open: nothing recorded in this task shows the result. Cite " + proof
	case vector != "":
		return e, unreachable
	}
	open, err := t.as.OpenCoverageMethodsContext(ctx, t.taskID, e.Surface, e.RiskArea)
	if err != nil {
		slog.Warn("[coverage] open methods not read", "err", err)
		return e, unreachable
	}
	open = slices.DeleteFunc(open, func(v string) bool {
		return slices.Contains(e.ProvenMethods, strings.ToUpper(strings.TrimPrefix(v, db.HTTPVectorPrefix)))
	})
	if len(open) == 0 {
		return e, unreachable
	}
	return e, "it covers only the HTTP methods its evidence shows. Still open on this surface: " + strings.Join(open, ", ") + " (pass one as vector)"
}

type exchangeTarget struct{ method, url string }

// citedExchanges returns the exchanges of this task that text cites.
func (t *ToolSet) citedExchanges(ctx context.Context, text string) []exchangeTarget {
	reader, ok := t.findingRecorder.(ExchangeTargetReader)
	if !ok {
		return nil
	}
	ids := coverageTrafficIDRe.FindAllString(text, -1)
	slices.Sort(ids)
	var out []exchangeTarget
	for i, id := range slices.Compact(ids) {
		if i == maxCoverageCitations {
			break
		}
		method, target, ok, err := reader.ExchangeTarget(ctx, t.taskID, id)
		if err != nil {
			slog.Warn("[coverage] cited exchange not read", "id", id, "err", err)
			continue
		}
		if ok {
			out = append(out, exchangeTarget{method, target})
		}
	}
	return out
}

// citedCoverageNodes returns the nodes of this task that can prove a coverage
// result: for a reported vulnerability the findings that text cites or that this
// intent registered, for any other result the facts that text cites.
func (t *ToolSet) citedCoverageNodes(ctx context.Context, text string, reported bool) []*db.Node {
	if t.ts == nil {
		return nil
	}
	var ids []int64
	for _, m := range coverageNodeRe.FindAllStringSubmatch(text, -1) {
		for _, raw := range coverageNumberRe.FindAllString(m[1], -1) {
			if id, err := strconv.ParseInt(raw, 10, 64); err == nil {
				ids = append(ids, id)
			}
		}
	}
	ids = ids[:min(len(ids), maxCoverageCitations)]
	if reported && t.ownerNode > 0 {
		if edges, err := t.ts.EdgesTouchingContext(ctx, []int64{t.ownerNode}); err == nil {
			for _, edge := range edges {
				if edge.From == t.ownerNode && edge.Rel == db.RelYields {
					ids = append(ids, edge.To)
				}
			}
		}
	}
	slices.Sort(ids)
	var out []*db.Node
	for _, id := range slices.Compact(ids) {
		n, err := t.ts.GetNodeContext(ctx, id)
		if err != nil || n == nil || isInactiveChainNode(n) {
			continue
		}
		switch {
		case reported && n.Kind == db.KindFinding && !findingTriageBlocksGoal(findingPayloadStatus(n)):
			out = append(out, n)
		case !reported && n.Kind == db.KindFact && func() bool { reason, _ := t.validateGoalEvidenceNode(ctx, 0, n); return reason == "" }():
			out = append(out, n)
		}
	}
	return out
}
