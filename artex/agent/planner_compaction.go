package agent

import (
	"encoding/json"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

const (
	plannerCompactionFinishedIntentsThreshold = 12
	plannerCompactionFactsThreshold           = 24
	plannerCompactionKeepRecentIntents        = 4
	plannerCompactionSummaryMax               = 160
)

// EndpointStateDigest is the deterministic long-horizon summary of older
// finished intents and redundant intermediate facts on one
// (host, route_template) surface. It is rendered inside the planner data
// envelope; all target-derived strings are redacted before assembly.
type EndpointStateDigest struct {
	Host             string          `json:"host,omitempty"`
	RouteTemplate    string          `json:"route_template"`
	Attempts         int             `json:"attempts"`
	Observed         []string        `json:"observed,omitempty"`
	TestedNegative   []string        `json:"tested_negative,omitempty"`
	TestedScopes     []VerifiedScope `json:"tested_scopes,omitempty"`
	LatestSummary    string          `json:"latest_summary,omitempty"`
	CompactedIntents int             `json:"compacted_intents,omitempty"`
	CompactedFacts   int             `json:"compacted_facts,omitempty"`
}

type plannerSurfaceAccum struct {
	host         string
	route        string
	attempts     int
	observed     map[string]bool
	tested       map[string]bool
	testedScopes map[string]VerifiedScope
	latest       string
	latestAuth   bool // latest is of an authenticated fact
	intents      int
	facts        int
}

type plannerFactSurfaceInfo struct {
	host     string
	route    string
	method   string
	status   int
	summary  string
	scopes   []VerifiedScope
	outcome  string
	negative bool
	preserve bool
	auth     bool // authenticatedEntry
}

// plannerSummaryPathChars matches the rest of a path: its ASCII characters,
// ";name=value" matrix parameters, and non-ASCII text up to the next '/'.
const plannerSummaryPathChars = `(?:[A-Za-z0-9._~/{}%@+\-!$&*=\[\]]|;[A-Za-z0-9._~\-]+=[A-Za-z0-9._~%\-]*|[^\x00-\x7F]+/)*`

// plannerSummaryHostRune matches a non-ASCII letter, digit or mark of a host name, not
// punctuation such as "，" or "→" that ends a URL in prose.
const plannerSummaryHostRune = `(?:[^\x00-\x7F\P{L}]|[^\x00-\x7F\P{Nd}]|\p{M})`

var (
	plannerSummaryURLRe    = regexp.MustCompile(`(?i)https?://([A-Za-z0-9.\-:\[\]]+)(/[^\s"'<>|,;)]*)?`)
	plannerSummaryPathRe   = regexp.MustCompile(`(?:^|[\s"'` + "`" + `(])(/[A-Za-z0-9._~/{}\-]+)`)
	plannerSummaryMethodRe = regexp.MustCompile(`\b(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\b`)
	plannerSummaryStatusRe = regexp.MustCompile(`\b([1-5][0-9]{2})\b`)
	// Request targets (URL, host, port, path), removed before the status is read. A path stops at ':',
	// ',' and non-ASCII text that no '/' follows, so "/admin:403" and "/admin返回403" keep it.
	// Non-ASCII letters and digits after "://" are part of the host only if a letter, '.', '-', port or path follows.
	plannerSummaryTargetURLRe  = regexp.MustCompile(`(?i)[a-z][a-z0-9+.\-]*://(?:` + plannerSummaryHostRune + `*\.` + plannerSummaryHostRune + `+:\d+|\[[0-9a-f:.]*(?:%[a-z0-9._~%\-]+)?\]|[a-z0-9._~%@:\-]|` + plannerSummaryHostRune + `+[a-z.\-])*(?:` + plannerSummaryHostRune + `*(?::\d+)?/` + plannerSummaryPathChars + `)?([?#][^\s"'<>|]*)?`)
	plannerSummaryTargetHostRe = regexp.MustCompile(`(?i)(\b\d{1,3}(\.\d{1,3}){3}(:\d+)?|\[[0-9a-f.]*:[0-9a-f:.]*(%[a-z0-9._~%\-]+)?\](:\d+)?|\b([a-z0-9\-]+(\.[a-z0-9\-]+)+|localhost):\d+|\b[a-z0-9\-]+(\.[a-z0-9\-]+)+/|\bport\s+\d+)`)
	plannerSummaryTargetPathRe = regexp.MustCompile(`(^|[\s"'` + "`" + `(\[=:])/` + plannerSummaryPathChars + `([?#][^\s"'<>|]*)?`)
)

func plannerMapSlice(v any) ([]map[string]any, bool) {
	switch x := v.(type) {
	case []map[string]any:
		return x, true
	case []any:
		out := make([]map[string]any, 0, len(x))
		for _, item := range x {
			m, ok := item.(map[string]any)
			if !ok {
				return nil, false
			}
			out = append(out, m)
		}
		return out, true
	default:
		return nil, false
	}
}

func plannerInt(v any) int {
	switch n := v.(type) {
	case int:
		return n
	case int64:
		return int(n)
	case float64:
		return int(n)
	case json.Number:
		iv, _ := n.Int64()
		return int(iv)
	case string:
		iv, _ := strconv.Atoi(strings.TrimSpace(n))
		return iv
	default:
		return 0
	}
}

func plannerTruncateRedacted(s string, max int) string {
	s = redactDebriefText(foldScopeLine(s, 4096))
	if max <= 0 {
		return s
	}
	r := []rune(s)
	if len(r) <= max {
		return s
	}
	if max <= 1 {
		return string(r[:max])
	}
	return string(r[:max-1]) + "…"
}

// compactHeaderRouteFromText extracts a canonical host/route pair from an
// intent or fact summary without treating free-form target text as trusted.
func compactHeaderRouteFromText(summary string) (host, route, method string, status int) {
	text := foldScopeLine(summary, 2048)
	if m := plannerSummaryURLRe.FindStringSubmatch(text); len(m) >= 2 {
		host = canonicalWireHost(m[1])
		if len(m) >= 3 && m[2] != "" {
			route = canonicalRouteTemplate(m[2])
		}
	}
	if route == "" {
		if m := plannerSummaryPathRe.FindStringSubmatch(text); len(m) == 2 {
			route = canonicalRouteTemplate(m[1])
		}
	}
	if m := plannerSummaryMethodRe.FindStringSubmatch(text); len(m) == 2 {
		method = strings.ToUpper(m[1])
	}
	rest := plannerSummaryTargetURLRe.ReplaceAllString(text, " ")
	// Paths first: "admin.json:403" at the end of a path is not a host and port.
	rest = plannerSummaryTargetPathRe.ReplaceAllString(rest, "$1 ")
	// A host before a path leaves its "/" for the path pattern.
	rest = plannerSummaryTargetHostRe.ReplaceAllStringFunc(rest, func(m string) string {
		if strings.HasSuffix(m, "/") {
			return " /"
		}
		return " "
	})
	rest = plannerSummaryTargetPathRe.ReplaceAllString(rest, "$1 ")
	if m := plannerSummaryStatusRe.FindStringSubmatch(rest); len(m) == 2 {
		status, _ = strconv.Atoi(m[1])
	}
	return host, route, method, status
}

func factObservationScopeFromMap(m map[string]any) *FactObservationScope {
	if m == nil {
		return nil
	}
	if scope, ok := m["observation_scope"].(*FactObservationScope); ok {
		return scope
	}
	raw, ok := m["observation_scope"]
	if !ok || raw == nil {
		return nil
	}
	js, err := json.Marshal(raw)
	if err != nil {
		return nil
	}
	var scope FactObservationScope
	if json.Unmarshal(js, &scope) != nil {
		return nil
	}
	return &scope
}

func compactHeaderFactInfo(m map[string]any) plannerFactSurfaceInfo {
	rawSummary := stringish(m["summary"])
	info := plannerFactSurfaceInfo{
		summary:  plannerTruncateRedacted(rawSummary, plannerCompactionSummaryMax),
		outcome:  strings.ToLower(strings.TrimSpace(stringish(m["outcome"]))),
		preserve: stateBearingFactRe.MatchString(rawSummary) || isPositiveBypassOrSuccessText(rawSummary),
		auth:     authenticatedEntry(m),
	}
	var labeledScope *VerifiedScope
	if raw, ok := m["verified_scope"].(string); ok && strings.TrimSpace(raw) != "" {
		if parsed, ok := parseVerifiedScopeLabel(raw); ok {
			labeledScope = &parsed
		}
	}
	scope := factObservationScopeFromMap(m)
	if scope != nil {
		vs := verifiedScopeFromObservation(scope)
		info.host = vs.Host
		info.route = vs.RouteTemplate
		info.method = vs.Method
		info.status = vs.Status
		if labeledScope == nil && (info.method != "" || info.status > 0 || info.host != "" || info.route != "") {
			info.scopes = append(info.scopes, vs)
		}
	}
	if labeledScope != nil {
		info.scopes = append(info.scopes, *labeledScope)
		if info.method == "" {
			info.method = labeledScope.Method
		}
		if info.status == 0 {
			info.status = labeledScope.Status
		}
		if info.host == "" {
			info.host = labeledScope.Host
		}
		if info.route == "" {
			info.route = labeledScope.RouteTemplate
		}
	}
	if info.host == "" || info.route == "" || info.method == "" || info.status == 0 {
		h, r, meth, st := compactHeaderRouteFromText(rawSummary)
		if info.host == "" {
			info.host = h
		}
		if info.route == "" {
			info.route = r
		}
		if info.method == "" {
			info.method = meth
		}
		if info.status == 0 {
			info.status = st
		}
	}
	info.negative = info.outcome == "negative" ||
		(info.outcome == "" && !info.preserve && (labeledScope != nil || info.status >= 400))
	return info
}

func stringish(v any) string {
	s, _ := v.(string)
	return s
}

func scopeKey(s VerifiedScope) string {
	st := "-"
	if s.Status > 0 {
		st = strconv.Itoa(s.Status)
	}
	method := strings.ToUpper(strings.TrimSpace(s.Method))
	if method != "" {
		return s.Principal + "/" + s.Mode + "/" + method + ":" + st
	}
	return s.Principal + "/" + s.Mode + ":" + st
}

func observedTag(method string, status int) string {
	method = strings.ToUpper(strings.TrimSpace(method))
	if status <= 0 && method == "" {
		return ""
	}
	if status <= 0 {
		return method
	}
	if method == "" {
		return ":" + strconv.Itoa(status)
	}
	return method + ":" + strconv.Itoa(status)
}

func (a *plannerSurfaceAccum) ensureMaps() {
	if a.observed == nil {
		a.observed = map[string]bool{}
	}
	if a.tested == nil {
		a.tested = map[string]bool{}
	}
	if a.testedScopes == nil {
		a.testedScopes = map[string]VerifiedScope{}
	}
}

func (a *plannerSurfaceAccum) addFact(info plannerFactSurfaceInfo, compacted bool) {
	a.ensureMaps()
	if compacted {
		a.facts++
		a.attempts++
		// The newest one, but an unverified one only when no other was folded.
		if info.summary != "" && (a.latest == "" || info.auth && !a.latestAuth) {
			a.latest, a.latestAuth = info.summary, info.auth
		}
	}
	if tag := observedTag(info.method, info.status); tag != "" {
		a.observed[tag] = true
	}
	if !info.negative {
		return
	}
	for _, s := range info.scopes {
		if s.Principal == "" {
			continue
		}
		a.tested[scopeKey(s)] = true
		k := scopeKey(s) + "|" + strings.ToUpper(strings.TrimSpace(s.Method))
		a.testedScopes[k] = s
	}
}

func (a *plannerSurfaceAccum) addIntent(summary, method string, status int, compacted bool) {
	a.ensureMaps()
	if compacted {
		a.intents++
		a.attempts++
	}
	if tag := observedTag(method, status); tag != "" {
		a.observed[tag] = true
	}
	if compacted && a.latest == "" && summary != "" {
		a.latest = summary
	}
}

func (a *plannerSurfaceAccum) digest() EndpointStateDigest {
	observed := make([]string, 0, len(a.observed))
	for v := range a.observed {
		observed = append(observed, v)
	}
	sort.Strings(observed)
	tested := make([]string, 0, len(a.tested))
	for v := range a.tested {
		tested = append(tested, v)
	}
	sort.Strings(tested)
	scopeKeys := make([]string, 0, len(a.testedScopes))
	for k := range a.testedScopes {
		scopeKeys = append(scopeKeys, k)
	}
	sort.Strings(scopeKeys)
	testedScopes := make([]VerifiedScope, 0, len(scopeKeys))
	for _, k := range scopeKeys {
		testedScopes = append(testedScopes, a.testedScopes[k])
	}
	return EndpointStateDigest{
		Host:             a.host,
		RouteTemplate:    a.route,
		Attempts:         a.attempts,
		Observed:         observed,
		TestedNegative:   tested,
		TestedScopes:     testedScopes,
		LatestSummary:    a.latest,
		CompactedIntents: a.intents,
		CompactedFacts:   a.facts,
	}
}

func plannerIntentTerminal(state string) bool {
	switch strings.ToLower(strings.TrimSpace(state)) {
	case "done", "failed", "cancelled", "exhausted", "stopped":
		return true
	}
	return false
}

func plannerFactOutcomePreserved(outcome string) bool {
	switch strings.ToLower(strings.TrimSpace(outcome)) {
	case "verified", "blocked", "incomplete":
		return true
	}
	return false
}

// compactPlannerOverviewHistory applies the long-horizon blackboard
// compaction to a planner overview copy. Small graphs (<=12 finished intents
// and <=24 facts) are returned unchanged. Above the threshold, older finished
// intents (past the 4 most recent) and redundant older facts sharing a
// (host, route_template) surface with a newer fact are folded into
// endpoint_state_digests. Active intents, findings, the exact fields preserved
// by renderOverviewSections (credentials, observed deltas, causal/topology
// blocks) and small-graph rendering are never touched.
func compactPlannerOverviewHistory(data map[string]any) map[string]any {
	if data == nil {
		return nil
	}
	recentIntents, _ := plannerMapSlice(data["recent_done_intents"])
	recentFacts, _ := plannerMapSlice(data["recent_facts"])
	doneTotal := plannerInt(data["done_intents_total"])
	if doneTotal < len(recentIntents) {
		doneTotal = len(recentIntents)
	}
	factsTotal := plannerInt(data["facts"])
	if factsTotal < len(recentFacts) {
		factsTotal = len(recentFacts)
	}
	if doneTotal <= plannerCompactionFinishedIntentsThreshold && factsTotal <= plannerCompactionFactsThreshold {
		return data
	}

	factInfos := make([]plannerFactSurfaceInfo, len(recentFacts))
	factOrder := make([]string, len(recentFacts))
	surfaceByIntent := map[int64]string{}
	surfaceAccum := map[string]*plannerSurfaceAccum{}
	keyFor := func(host, route string) string { return host + "|" + route }
	getAccum := func(host, route string) *plannerSurfaceAccum {
		k := keyFor(host, route)
		a := surfaceAccum[k]
		if a == nil {
			a = &plannerSurfaceAccum{host: host, route: route}
			surfaceAccum[k] = a
		}
		return a
	}
	for i, fm := range recentFacts {
		info := compactHeaderFactInfo(fm)
		factInfos[i] = info
		if info.host != "" || info.route != "" {
			factOrder[i] = keyFor(info.host, info.route)
			if from := plannerInt(fm["from_intent"]); from > 0 {
				surfaceByIntent[int64(from)] = factOrder[i]
			}
		}
	}

	keepFact := make([]bool, len(recentFacts))
	compactedFacts := 0
	seenSurface := map[string]bool{}
	for i := range recentFacts {
		info := factInfos[i]
		if info.host == "" && info.route == "" {
			keepFact[i] = true
			continue
		}
		k := factOrder[i]
		// An unverified fact takes a place of its own on the surface: a newer one
		// must not fold the verified one away.
		seat := k
		if !info.auth {
			seat += "|unverified"
		}
		if plannerFactOutcomePreserved(info.outcome) || info.preserve {
			keepFact[i] = true
			getAccum(info.host, info.route).addFact(info, false)
			seenSurface[seat] = true
			continue
		}
		if !seenSurface[k] && !seenSurface[seat] {
			seenSurface[seat] = true
			keepFact[i] = true
			getAccum(info.host, info.route).addFact(info, false)
			continue
		}
		keepFact[i] = false
		compactedFacts++
		getAccum(info.host, info.route).addFact(info, true)
	}

	newIntents := make([]map[string]any, 0, len(recentIntents))
	terminalSeen := 0
	compactedIntents := 0
	for _, im := range recentIntents {
		state := stringish(im["state"])
		if !plannerIntentTerminal(state) {
			newIntents = append(newIntents, im)
			continue
		}
		terminalSeen++
		if terminalSeen <= plannerCompactionKeepRecentIntents {
			newIntents = append(newIntents, im)
			continue
		}
		summary := plannerTruncateRedacted(stringish(im["summary"]), plannerCompactionSummaryMax)
		intentID := int64(plannerInt(im["id"]))
		host, route, method, status := compactHeaderRouteFromText(stringish(im["summary"]))
		key := surfaceByIntent[intentID]
		if key == "" && (host != "" || route != "") {
			key = keyFor(host, route)
		}
		if key == "" {
			newIntents = append(newIntents, im)
			continue
		}
		h, r, _ := strings.Cut(key, "|")
		if host == "" {
			host = h
		}
		if route == "" {
			route = r
		}
		acc := getAccum(host, route)
		acc.addIntent(summary, method, status, true)
		compactedIntents++
	}

	if compactedIntents == 0 && compactedFacts == 0 {
		return data
	}
	newFacts := make([]map[string]any, 0, len(recentFacts))
	for i, fm := range recentFacts {
		if keepFact[i] {
			newFacts = append(newFacts, fm)
		}
	}
	keys := make([]string, 0, len(surfaceAccum))
	for k := range surfaceAccum {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	digests := make([]EndpointStateDigest, 0, len(keys))
	for _, k := range keys {
		acc := surfaceAccum[k]
		if acc == nil || acc.attempts == 0 {
			continue
		}
		digests = append(digests, acc.digest())
	}
	out := make(map[string]any, len(data)+3)
	for k, v := range data {
		out[k] = v
	}
	out["recent_done_intents"] = newIntents
	out["recent_facts"] = newFacts
	if len(digests) > 0 {
		if existing, ok := data["endpoint_state_digests"].([]EndpointStateDigest); ok && len(existing) > 0 {
			merged := append(append([]EndpointStateDigest(nil), existing...), digests...)
			out["endpoint_state_digests"] = merged
		} else {
			out["endpoint_state_digests"] = digests
		}
	}
	return out
}
