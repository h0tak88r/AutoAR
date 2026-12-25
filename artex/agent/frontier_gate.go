package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"path"
	"regexp"
	"slices"
	"sort"
	"strings"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/traffic"
)

const (
	// Every unprobed route is asked about once, five at a time, so a target that
	// keeps showing new routes could hold the end of a task for ever. Only the
	// routes known when an epoch starts hold it, for this many epochs.
	frontierGateMaxRouteEpochs = db.MaxCoverageEpochs

	frontierGateMaxItems     = 5
	frontierGateMaxEndpoints = 250
	frontierGateField        = "uncovered_frontier_gate"
)

// FrontierBlindSpot is one deterministic uncovered surface cell computed in pure
// Go from structured task state (in-scope endpoints, verified scopes, passive
// causal leads, and proxy-stack topology). All target-derived strings are
// sanitized before rendering and wrapped in dataEnvelope.
type FrontierBlindSpot struct {
	Key           string `json:"key"`
	Kind          string `json:"kind"` // unprobed_route | anon_only_sensitive | unconsumed_causal_lead | untested_candidate_vhost
	Host          string `json:"host"`
	Route         string `json:"route"`
	MissingVector string `json:"missing_vector"`
	Priority      int    `json:"-"`
	decoyHost     bool   // a fact calls the host a decoy without naming a route
}

// FrontierCompletenessVetoError is returned by planOnce when the planner tries
// to conclude without proving a goal while deterministic uncovered blind spots
// remain and have not yet been retried.
type FrontierCompletenessVetoError struct {
	Spots   []FrontierBlindSpot
	Payload string
}

func (e *FrontierCompletenessVetoError) Error() string {
	return fmt.Sprintf("frontier completeness gate vetoed early stop: %d uncovered blind spot(s)", len(e.Spots))
}

// FrontierEndpoint describes one in-scope endpoint known to the task asset store.
type FrontierEndpoint struct {
	Host   string
	Route  string
	Method string
}

// FrontierGateInput bundles the structured, deterministic state evaluated by
// ComputeUncoveredBlindSpots.
type FrontierGateInput struct {
	Endpoints      []FrontierEndpoint
	Facts          []map[string]any
	Digests        []EndpointStateDigest
	SessionScopes  []VerifiedScope
	PassiveSignals []PassiveSignalSummary
	ProxyStacks    []traffic.ProxyStack
	UnhealthyHosts map[string]bool
	DecoyRoutes    map[string]bool // canonical "host|route"
	StalledKeys    map[string]bool
}

var staticAssetExtensions = map[string]bool{
	".css":   true,
	".js":    true,
	".mjs":   true,
	".cjs":   true,
	".map":   true,
	".png":   true,
	".jpg":   true,
	".jpeg":  true,
	".gif":   true,
	".svg":   true,
	".ico":   true,
	".webp":  true,
	".avif":  true,
	".bmp":   true,
	".woff":  true,
	".woff2": true,
	".ttf":   true,
	".eot":   true,
	".otf":   true,
	".mp4":   true,
	".webm":  true,
	".mp3":   true,
	".wav":   true,
}

func isStaticNonAppPath(route string) bool {
	r := strings.ToLower(strings.TrimSpace(route))
	if r == "" {
		return true
	}
	switch r {
	case "/favicon.ico", "/robots.txt", "/sitemap.xml", "/manifest.json", "/site.webmanifest":
		return true
	}
	for _, prefix := range []string{"/static/", "/assets/", "/_next/static/", "/public/static/", "/dist/assets/"} {
		if strings.HasPrefix(r, prefix) {
			return true
		}
	}
	ext := strings.ToLower(path.Ext(r))
	return staticAssetExtensions[ext]
}

var sensitiveRouteKeywords = []string{
	"admin", "api", "account", "user", "users", "profile", "setting", "settings",
	"billing", "order", "orders", "invoice", "invoices", "payment", "payments",
	"transfer", "wallet", "role", "roles", "permission", "permissions", "internal",
	"debug", "config", "export", "import", "upload", "download", "secret", "key",
	"token", "dashboard", "manage", "staff", "org", "tenant", "team", "project",
	"report", "audit", "webhook", "graphql", "delete", "update", "create", "edit",
	"reset", "invite", "member", "members", "billing", "vault", "console",
}

func isMutatingMethod(method string) bool {
	switch strings.ToUpper(strings.TrimSpace(method)) {
	case "POST", "PUT", "PATCH", "DELETE":
		return true
	}
	return false
}

func isSensitiveOrMutatingRoute(route string, methods map[string]bool) bool {
	for m := range methods {
		if isMutatingMethod(m) {
			return true
		}
	}
	lower := strings.ToLower(strings.TrimSpace(route))
	if lower == "" || lower == "/" {
		return false
	}
	for _, seg := range strings.Split(lower, "/") {
		if seg == "" || seg == "{id}" || seg == scopeRedactedValue {
			continue
		}
		for _, kw := range sensitiveRouteKeywords {
			if seg == kw || strings.HasPrefix(seg, kw+"-") || strings.HasPrefix(seg, kw+"_") || strings.HasSuffix(seg, "-"+kw) || strings.HasSuffix(seg, "_"+kw) {
				return true
			}
		}
	}
	return false
}

func isDecoySignalKind(kind string) bool {
	u := strings.ToUpper(strings.TrimSpace(kind))
	return u == "SUSPECTED_DECOY_TRAP" || strings.Contains(u, "DECOY_TRAP")
}

var decoyDetailRoutesRe = regexp.MustCompile(`(?i)\broutes=([^\s;]+)`)

func decoyRoutesFromDetail(detail string) []string {
	m := decoyDetailRoutesRe.FindStringSubmatch(detail)
	if len(m) != 2 {
		return nil
	}
	var out []string
	for _, part := range strings.Split(m[1], ",") {
		if r := canonicalRouteTemplate(part); r != "" {
			out = append(out, r)
		}
	}
	return out
}

// decoyRef is what a fact calls a decoy. An empty route means the host as a
// whole, an empty host that the fact names none.
type decoyRef struct{ host, route string }

var (
	decoyMentionRe = regexp.MustCompile(`(?i)suspected_decoy_trap`)
	// What takes the mention back. Not every negation around it does: "did not
	// follow the SUSPECTED_DECOY_TRAP" still names a decoy.
	decoyDeniedBeforeRe = regexp.MustCompile(`(?i)(?:\b(?:no|not|never|without)|n't)\s+(?:(?:signs?|evidence|traces?|indications?)\s+of\s+)?(?:an?\s+|any\s+)?$`)
	decoyDeniedAfterRe  = regexp.MustCompile(`(?i)^(?:\s*[=:]\s*(?:false|no|none)\b|\W*(?:[^\s,]+\s+){0,5}?(?:false positive|ruled out|refuted|disproved|not confirmed|cleared|not an? (?:decoy|trap))\b)`)
	decoyTargetRe       = regexp.MustCompile("(?i)https?://[^\\s\"'`<>|,;)]+|(?:^|[\\s\"'`(=,])(/[A-Za-z0-9._~/{}%\\-]+)")
	decoyListRe         = regexp.MustCompile("^[\\s,&\"'`)]*(?:(?:and|or)[\\s\"'`(]*)?$")
	decoyHostPathRe     = regexp.MustCompile("(?i)^[\\s,:\"'`)]*(?:(?:at|on|path|route)[\\s\"'`(]*)?$")
)

// decoysInFact returns what the summary of a fact affirms to be a decoy. The
// routes are those named right after the mention, else the one the fact was
// observed on, else the last one named before it. info is called when needed.
func decoysInFact(summary string, info func() plannerFactSurfaceInfo) []decoyRef {
	if !decoyMentionRe.MatchString(summary) {
		return nil
	}
	fact := info()
	var out []decoyRef
	affirmed := false
	for _, clause := range clauseEndRe.Split(summary, -1) {
		for _, at := range decoyMentionRe.FindAllStringIndex(clause, -1) {
			head, tail := clause[:at[0]], clause[at[1]:]
			if decoyDeniedBeforeRe.MatchString(head) || decoyDeniedAfterRe.MatchString(tail) {
				continue
			}
			affirmed = true
			if after := decoyTargets(tail); len(after) > 0 {
				out = append(out, after...)
				continue
			}
			ref := decoyRef{host: fact.host, route: fact.route}
			if before := decoyTargets(head); len(fact.scopes) == 0 && len(before) > 0 {
				ref = before[len(before)-1]
			}
			out = append(out, ref)
		}
	}
	if affirmed {
		for _, route := range decoyRoutesFromDetail(summary) {
			out = append(out, decoyRef{route: route})
		}
	}
	for i := range out {
		if out[i].host == "" {
			out[i].host = fact.host
		}
	}
	return out
}

// decoyTargets returns the first host or route of text, with the ones listed
// right after it ("/a, /b and /c").
func decoyTargets(text string) []decoyRef {
	var out []decoyRef
	end := 0
	for _, m := range decoyTargetRe.FindAllStringSubmatchIndex(text, -1) {
		start := m[0]
		if m[2] >= 0 {
			start = m[2]
		}
		if between := text[end:start]; len(out) > 0 && !decoyListRe.MatchString(between) {
			last := &out[len(out)-1]
			if last.route != "" || m[2] < 0 || !decoyHostPathRe.MatchString(between) {
				break
			}
			// "https://host at /path"
			last.route, end = strings.TrimRight(text[start:m[1]], "."), m[1]
			continue
		}
		raw := strings.TrimRight(text[start:m[1]], ".:")
		end = m[1]
		if m[2] >= 0 {
			out = append(out, decoyRef{route: raw})
		} else if u, err := url.Parse(raw); err == nil {
			ref := decoyRef{host: u.Host, route: u.Path}
			if ref.route == "/" {
				ref.route = "" // the address of the site, not of a page
			}
			out = append(out, ref)
		}
	}
	return out
}

func hostUnhealthy(host string, unhealthy map[string]bool) bool {
	if len(unhealthy) == 0 {
		return false
	}
	raw := strings.ToLower(strings.TrimSpace(host))
	if raw != "" && unhealthy[raw] {
		return true
	}
	canon := canonicalWireHost(host)
	return canon != "" && unhealthy[canon]
}

// ComputeUncoveredBlindSpots deterministically computes the bounded, ordered
// set of uncovered frontier blind spots from structured planner state.
// Unhealthy hosts, static assets, SUSPECTED_DECOY_TRAP routes, and already
// stalled blind-spot keys are excluded.
func ComputeUncoveredBlindSpots(in FrontierGateInput) []FrontierBlindSpot {
	unhealthy := make(map[string]bool, len(in.UnhealthyHosts)*2)
	for h, bad := range in.UnhealthyHosts {
		if !bad {
			continue
		}
		raw := strings.ToLower(strings.TrimSpace(h))
		if raw != "" {
			unhealthy[raw] = true
		}
		if c := canonicalWireHost(h); c != "" {
			unhealthy[c] = true
		}
	}

	decoys := make(map[string]bool, len(in.DecoyRoutes))
	decoyHosts := map[string]bool{} // marks the spots, never removes them
	for k, v := range in.DecoyRoutes {
		if v {
			decoys[k] = true
		}
	}
	markDecoy := func(host, route string) {
		h := canonicalWireHost(host)
		r := canonicalRouteTemplate(route)
		if h == "" && r == "" {
			return
		}
		if r == "" {
			if h != "" {
				decoyHosts[h] = true
			}
			return
		}
		decoys[h+"|"+r] = true
	}
	for _, sig := range in.PassiveSignals {
		if isDecoySignalKind(sig.Kind) {
			markDecoy(sig.Host, sig.Template)
			for _, extraRoute := range decoyRoutesFromDetail(sig.Detail) {
				markDecoy(sig.Host, extraRoute)
			}
		}
	}
	for _, fm := range in.Facts {
		rawSummary := stringish(fm["summary"])
		for _, d := range decoysInFact(rawSummary, func() plannerFactSurfaceInfo { return compactHeaderFactInfo(fm) }) {
			markDecoy(d.host, d.route)
		}
	}
	routeHosts := map[string]map[string]bool{}
	for _, ep := range in.Endpoints {
		r := canonicalRouteTemplate(ep.Route)
		if routeHosts[r] == nil {
			routeHosts[r] = map[string]bool{}
		}
		routeHosts[r][canonicalWireHost(ep.Host)] = true
	}
	isDecoy := func(host, route string) bool {
		h := canonicalWireHost(host)
		r := canonicalRouteTemplate(route)
		// A route named without its host is hidden only when one host has it.
		return decoys[h+"|"+r] || (r != "" && decoys["|"+r] && len(routeHosts[r]) <= 1)
	}

	probedSurfaces := map[string]bool{}
	validAuthByHost := map[string]map[string]bool{}
	anonTestedMethods := map[string]map[string]bool{}
	authTestedSurface := map[string]bool{}
	surfaceHost := map[string]string{}
	surfaceRoute := map[string]string{}

	recordAuthPrincipal := func(host, principal string) {
		h := canonicalWireHost(host)
		if h == "" || !strings.HasPrefix(principal, "auth:") {
			return
		}
		if validAuthByHost[h] == nil {
			validAuthByHost[h] = map[string]bool{}
		}
		validAuthByHost[h][principal] = true
	}

	recordScope := func(sc VerifiedScope, fallbackHost, fallbackRoute string, verifiedOutcome bool) {
		h := canonicalWireHost(sc.Host)
		if h == "" {
			h = canonicalWireHost(fallbackHost)
		}
		r := canonicalRouteTemplate(sc.RouteTemplate)
		if r == "" {
			r = canonicalRouteTemplate(fallbackRoute)
		}
		if h != "" && r != "" {
			k := h + "|" + r
			probedSurfaces[k] = true
			surfaceHost[k] = h
			surfaceRoute[k] = r
			if strings.HasPrefix(sc.Principal, "auth:") {
				authTestedSurface[k] = true
			} else if sc.Principal == "" || sc.Principal == "anon" {
				if anonTestedMethods[k] == nil {
					anonTestedMethods[k] = map[string]bool{}
				}
				if m := strings.ToUpper(strings.TrimSpace(sc.Method)); m != "" {
					anonTestedMethods[k][m] = true
				}
			}
		}
		if strings.HasPrefix(sc.Principal, "auth:") {
			validStatus := sc.Status >= 200 && sc.Status < 300
			if validStatus || (sc.Status == 0 && verifiedOutcome) {
				recordAuthPrincipal(h, sc.Principal)
			}
		}
	}

	for _, sc := range in.SessionScopes {
		recordScope(sc, sc.Host, sc.RouteTemplate, false)
	}

	for _, fm := range in.Facts {
		info := compactHeaderFactInfo(fm)
		// Only structured scope observations (verified_scope or observation_scope)
		// prove an executed probe; text-only discovery facts such as
		// "Discovered /api/admin in JS; 200 links" must not mark a route covered.
		if info.host != "" && info.route != "" && len(info.scopes) > 0 {
			k := info.host + "|" + info.route
			probedSurfaces[k] = true
			surfaceHost[k] = info.host
			surfaceRoute[k] = info.route
		}
		verifiedOutcome := info.outcome == "verified"
		if len(info.scopes) > 0 {
			for _, sc := range info.scopes {
				recordScope(sc, info.host, info.route, verifiedOutcome)
			}
		} else if info.host != "" && info.route != "" && info.negative {
			k := info.host + "|" + info.route
			if anonTestedMethods[k] == nil {
				anonTestedMethods[k] = map[string]bool{}
			}
			if info.method != "" {
				anonTestedMethods[k][strings.ToUpper(info.method)] = true
			}
		}
	}

	for _, dg := range in.Digests {
		h := canonicalWireHost(dg.Host)
		r := canonicalRouteTemplate(dg.RouteTemplate)
		// Require concrete tested scopes (not raw compacted-fact counts or
		// text-parsed Observed strings) before treating a digest as a probe.
		if h != "" && r != "" && (len(dg.TestedScopes) > 0 || len(dg.TestedNegative) > 0) {
			k := h + "|" + r
			probedSurfaces[k] = true
			surfaceHost[k] = h
			surfaceRoute[k] = r
		}
		for _, sc := range dg.TestedScopes {
			recordScope(sc, h, r, false)
		}
	}

	// Track known endpoint methods too so a POST endpoint tested as anon still
	// counts as mutating even if the negative fact omitted method.
	endpointMethods := map[string]map[string]bool{}
	for _, ep := range in.Endpoints {
		h := canonicalWireHost(ep.Host)
		r := canonicalRouteTemplate(ep.Route)
		if h == "" || r == "" {
			continue
		}
		k := h + "|" + r
		if endpointMethods[k] == nil {
			endpointMethods[k] = map[string]bool{}
		}
		if m := strings.ToUpper(strings.TrimSpace(ep.Method)); m != "" {
			endpointMethods[k][m] = true
		}
	}

	byKey := map[string]FrontierBlindSpot{}
	addSpot := func(bs FrontierBlindSpot) {
		if bs.Key == "" || in.StalledKeys[bs.Key] {
			return
		}
		if hostUnhealthy(bs.Host, unhealthy) {
			return
		}
		if isDecoy(bs.Host, bs.Route) {
			return
		}
		if prev, exists := byKey[bs.Key]; exists && prev.Priority >= bs.Priority {
			return
		}
		bs.decoyHost = decoyHosts[bs.Host]
		byKey[bs.Key] = bs
	}

	// 1. High-priority unconsumed causal leads (#1837).
	for _, sig := range in.PassiveSignals {
		if !passiveIsUnconsumedCausalDirty(sig) {
			continue
		}
		h := canonicalWireHost(sig.Host)
		r := canonicalRouteTemplate(sig.Template)
		if h == "" {
			continue
		}
		if r == "" {
			r = "/"
		}
		if strings.EqualFold(strings.TrimSpace(sig.Kind), "OOB_INTERACTION_CONFIRMED") {
			addSpot(FrontierBlindSpot{
				Key:           "causal|" + h + "|" + r + "|oob",
				Kind:          "unconsumed_causal_lead",
				Host:          h,
				Route:         r,
				MissingVector: "worker verification of OOB_INTERACTION_CONFIRMED / origin_exchange_id (UNCONSUMED_CAUSAL_LEAD)",
				Priority:      3,
			})
			continue
		}
		addSpot(FrontierBlindSpot{
			Key:           "causal|" + h + "|" + r + "|race",
			Kind:          "unconsumed_causal_lead",
			Host:          h,
			Route:         r,
			MissingVector: "RaceHTTP rounds+between_rounds (UNCONSUMED_CAUSAL_LEAD)",
			Priority:      3,
		})
	}

	// 2. Untested candidate vhosts on active proxy stacks (#1837).
	for _, st := range in.ProxyStacks {
		if st.VhostCoverageUnknown || len(st.CandidateVhosts) == 0 {
			continue
		}
		h := canonicalWireHost(st.Asset)
		if h == "" || hostUnhealthy(st.Asset, unhealthy) || hostUnhealthy(h, unhealthy) {
			continue
		}
		tested := make(map[string]bool, len(st.TestedVhosts))
		for _, v := range st.TestedVhosts {
			tested[strings.ToLower(strings.TrimSpace(v))] = true
		}
		for _, cand := range st.CandidateVhosts {
			cleanCand := canonicalWireHost(cand)
			if cleanCand == "" || tested[strings.ToLower(strings.TrimSpace(cand))] || tested[cleanCand] {
				continue
			}
			addSpot(FrontierBlindSpot{
				Key:           "vhost|" + h + "|" + cleanCand + "|desync",
				Kind:          "untested_candidate_vhost",
				Host:          h,
				Route:         "vhost:" + cleanCand,
				MissingVector: "RawHTTP desync_probe/raw_wire (UNTESTED_CANDIDATE_VHOST)",
				Priority:      3,
			})
		}
	}

	// 3. Sensitive or mutating routes tested only under principal=anon while a
	// valid auth:<8-hex> principal exists on the same host.
	for k, anonMethods := range anonTestedMethods {
		if authTestedSurface[k] {
			continue
		}
		h := surfaceHost[k]
		r := surfaceRoute[k]
		if h == "" || r == "" || isStaticNonAppPath(r) {
			continue
		}
		authSet := validAuthByHost[h]
		if len(authSet) == 0 {
			continue
		}
		combinedMethods := map[string]bool{}
		for m := range anonMethods {
			combinedMethods[m] = true
		}
		for m := range endpointMethods[k] {
			combinedMethods[m] = true
		}
		if !isSensitiveOrMutatingRoute(r, combinedMethods) {
			continue
		}
		authList := make([]string, 0, len(authSet))
		for p := range authSet {
			authList = append(authList, p)
		}
		sort.Strings(authList)
		firstAuth := authList[0]
		addSpot(FrontierBlindSpot{
			Key:           "anon_only|" + h + "|" + r + "|" + firstAuth,
			Kind:          "anon_only_sensitive",
			Host:          h,
			Route:         r,
			MissingVector: "tested only as anon; re-test with authenticated " + firstAuth,
			Priority:      2,
		})
	}

	// 4. Known non-static in-scope application routes with zero verified probes.
	for _, ep := range in.Endpoints {
		h := canonicalWireHost(ep.Host)
		r := canonicalRouteTemplate(ep.Route)
		if h == "" || r == "" || isStaticNonAppPath(r) {
			continue
		}
		k := h + "|" + r
		if probedSurfaces[k] {
			continue
		}
		vec := "no verified active probe yet"
		if m := strings.ToUpper(strings.TrimSpace(ep.Method)); m != "" {
			vec = m + " route has no verified active probe yet"
		}
		addSpot(FrontierBlindSpot{
			Key:           "unprobed|" + h + "|" + r + "|probe",
			Kind:          "unprobed_route",
			Host:          h,
			Route:         r,
			MissingVector: vec,
			Priority:      1,
		})
	}

	out := make([]FrontierBlindSpot, 0, len(byKey))
	for _, bs := range byKey {
		out = append(out, bs)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Priority != out[j].Priority {
			return out[i].Priority > out[j].Priority
		}
		if out[i].Host != out[j].Host {
			return out[i].Host < out[j].Host
		}
		if out[i].Route != out[j].Route {
			return out[i].Route < out[j].Route
		}
		return out[i].Key < out[j].Key
	})
	return out
}

// gateRouteEpochs is the frozen set of unprobed routes of one task.
type gateRouteEpochs struct {
	n      int
	frozen map[string]bool // blind-spot keys of the current epoch
}

// split parts the spots in those that may hold the task and those found after the
// last epoch. asked reports whether a spot was already put to the planner. Only
// unprobed routes have epochs: the other kinds rest on something observed.
func (e *gateRouteEpochs) split(spots []FrontierBlindSpot, asked func(FrontierBlindSpot) bool) (held, late []FrontierBlindSpot) {
	isRoute := func(s FrontierBlindSpot) bool { return s.Kind == "unprobed_route" }
	open := slices.ContainsFunc(spots, func(s FrontierBlindSpot) bool { return isRoute(s) && e.frozen[s.Key] && !asked(s) })
	found := slices.ContainsFunc(spots, func(s FrontierBlindSpot) bool { return isRoute(s) && !e.frozen[s.Key] })
	if !open && found && e.n < frontierGateMaxRouteEpochs {
		e.n++
		e.frozen = map[string]bool{}
		for _, s := range spots {
			if isRoute(s) {
				e.frozen[s.Key] = true
			}
		}
	}
	for _, s := range spots {
		if isRoute(s) && !e.frozen[s.Key] {
			late = append(late, s)
		} else {
			held = append(held, s)
		}
	}
	return held, late
}

func formatFrontierGatePayload(spots []FrontierBlindSpot) string {
	if len(spots) == 0 {
		return ""
	}
	if len(spots) > frontierGateMaxItems {
		spots = spots[:frontierGateMaxItems]
	}
	var b strings.Builder
	for i, s := range spots {
		if i > 0 {
			b.WriteByte('\n')
		}
		host := redactDebriefText(foldScopeLine(s.Host, 200))
		route := redactDebriefText(foldScopeLine(s.Route, 240))
		vec := redactDebriefText(foldScopeLine(s.MissingVector, 180))
		fmt.Fprintf(&b, "- [%s] %s %s -> %s", s.Kind, host, route, vec)
	}
	return b.String()
}

// SetUnhealthyHosts wires an optional resolver returning currently offline or
// unhealthy target hosts for a task so the frontier completeness gate skips
// them instead of retrying dead assets.
func (p *Planner) SetUnhealthyHosts(fn func(taskID int64) map[string]bool) {
	p.unhealthyHosts = fn
}

func collectEndpointsForFrontierGate(as *db.AssetStore, taskID int64) []FrontierEndpoint {
	if as == nil || taskID <= 0 {
		return nil
	}
	assets, err := as.FoundInScope("endpoint", taskID, frontierGateMaxEndpoints)
	if err != nil || len(assets) == 0 {
		return nil
	}
	out := make([]FrontierEndpoint, 0, len(assets))
	for _, a := range assets {
		if a == nil {
			continue
		}
		host := a.Domain
		if host == "" {
			host = a.IP
		}
		route := ""
		if u, err := url.Parse(strings.TrimSpace(a.URL)); err == nil {
			if host == "" && u.Host != "" {
				host = u.Host
			}
			if u.EscapedPath() != "" {
				route = u.EscapedPath()
			} else {
				route = u.Path
			}
		}
		host = canonicalWireHost(host)
		route = canonicalRouteTemplate(route)
		if host == "" || route == "" {
			continue
		}
		out = append(out, FrontierEndpoint{
			Host:   host,
			Route:  route,
			Method: strings.ToUpper(strings.TrimSpace(a.Method)),
		})
	}
	return out
}

var targetHealthHintHostRe = regexp.MustCompile(`(?i)\btarget\s+host\s+([A-Za-z0-9.\-:\[\]]+)`)

func collectUnhealthyHostsForTask(p *Planner, taskID int64, ts *db.ExplorationStore, triggers []TriggerEvent) map[string]bool {
	out := map[string]bool{}
	addHost := func(raw string) {
		raw = strings.ToLower(strings.TrimSpace(raw))
		if raw == "" {
			return
		}
		out[raw] = true
		if c := canonicalWireHost(raw); c != "" {
			out[c] = true
		}
	}
	if p != nil && p.unhealthyHosts != nil && taskID > 0 {
		for h, bad := range p.unhealthyHosts(taskID) {
			if bad {
				addHost(h)
			}
		}
	}
	for _, ev := range triggers {
		if ev.Kind == "hint" && ev.HintOrigin == "target_health" {
			addHost(ev.HealthHost)
			for _, h := range ev.Hints {
				if m := targetHealthHintHostRe.FindStringSubmatch(h); len(m) == 2 {
					addHost(m[1])
				}
				if host, _, _, _ := compactHeaderRouteFromText(h); host != "" {
					addHost(host)
				}
			}
		}
	}
	if ts != nil {
		if hints, err := ts.ListByKind(db.KindHint, 100); err == nil {
			for _, h := range hints {
				if h == nil || len(h.Payload) == 0 {
					continue
				}
				var payload struct {
					Origin string `json:"origin"`
					Source string `json:"source"`
					Text   string `json:"text"`
					Host   string `json:"host"`
				}
				if json.Unmarshal(h.Payload, &payload) != nil {
					continue
				}
				if h.Origin != "target_health" && payload.Origin != "target_health" && payload.Source != "target_health" {
					continue
				}
				addHost(payload.Host)
				if m := targetHealthHintHostRe.FindStringSubmatch(payload.Text); len(m) == 2 {
					addHost(m[1])
				}
				if host, _, _, _ := compactHeaderRouteFromText(payload.Text); host != "" {
					addHost(host)
				}
			}
		}
	}
	return out
}

// evaluateFrontierCompletenessGate checks whether deterministic blind spots
// remain when the planner attempts to conclude without proving a goal.
// Each exact blind-spot key is vetoed at most once: if it remains unresolved on
// a subsequent check, it is marked stalled and no longer blocks termination.
// Unprobed routes found after the last route epoch are never vetoed.
func (p *Planner) evaluateFrontierCompletenessGate(
	ctx context.Context,
	taskID int64,
	as *db.AssetStore,
	ts *db.ExplorationStore,
	overview map[string]any,
	passiveAll []PassiveSignalSummary,
	stacksAll []traffic.ProxyStack,
	triggers []TriggerEvent,
) (*FrontierCompletenessVetoError, []FrontierBlindSpot) {
	if p == nil || ts == nil || ctfModeFrom(ctx) {
		return nil, nil
	}
	stateKey := taskID
	if stateKey <= 0 {
		stateKey = ts.ID()
	}

	p.frontierGateMu.Lock()
	stalledCopy := make(map[string]bool, len(p.frontierGateStalled[stateKey]))
	for k, v := range p.frontierGateStalled[stateKey] {
		if v {
			stalledCopy[k] = true
		}
	}
	p.frontierGateMu.Unlock()

	// Every fact counts, not the few the overview shows: a route covered long ago
	// is still covered. This runs only when a round ends without work left.
	facts, _ := plannerMapSlice(overview["recent_facts"])
	if nodes, err := db.CollectKindPages(func(before int64) ([]*db.Node, bool, error) {
		return ts.ListByKindPage(db.KindFact, before, 1000)
	}); err == nil {
		facts = make([]map[string]any, 0, len(nodes))
		for _, n := range nodes {
			m := compactFact(n)
			var full struct {
				Summary string `json:"summary"`
			}
			if json.Unmarshal(n.Payload, &full) == nil && decoyMentionRe.MatchString(full.Summary) {
				m["summary"] = full.Summary // the routes may stand after the cut
			}
			facts = append(facts, m)
		}
	}
	var digests []EndpointStateDigest
	if ds, ok := overview["endpoint_state_digests"].([]EndpointStateDigest); ok {
		digests = ds
	}
	var sessionScopes []VerifiedScope
	for _, ob := range sessionScopeObservationsFromStore(ts, 400) {
		sessionScopes = append(sessionScopes, ob.Scope)
	}

	spots := ComputeUncoveredBlindSpots(FrontierGateInput{
		Endpoints:      collectEndpointsForFrontierGate(as, taskID),
		Facts:          facts,
		Digests:        digests,
		SessionScopes:  sessionScopes,
		PassiveSignals: passiveAll,
		ProxyStacks:    stacksAll,
		UnhealthyHosts: collectUnhealthyHostsForTask(p, taskID, ts, triggers),
		StalledKeys:    stalledCopy,
	})
	if len(spots) == 0 {
		return nil, nil
	}

	p.frontierGateMu.Lock()
	defer p.frontierGateMu.Unlock()
	if p.frontierGatePrompted == nil {
		p.frontierGatePrompted = map[int64]map[string]bool{}
	}
	if p.frontierGateStalled == nil {
		p.frontierGateStalled = map[int64]map[string]bool{}
	}
	prompted := p.frontierGatePrompted[stateKey]
	if prompted == nil {
		prompted = map[string]bool{}
		p.frontierGatePrompted[stateKey] = prompted
	}
	stalled := p.frontierGateStalled[stateKey]
	if stalled == nil {
		stalled = map[string]bool{}
		p.frontierGateStalled[stateKey] = stalled
	}

	promptedHosts := map[string]bool{}
	for key := range prompted {
		if parts := strings.SplitN(key, "|", 3); len(parts) == 3 {
			promptedHosts[parts[1]] = true
		}
	}

	// A host said to be a decoy as a whole gets one veto, not one per batch of
	// its routes.
	asked := func(s FrontierBlindSpot) bool {
		return prompted[s.Key] || s.decoyHost && promptedHosts[s.Host]
	}
	if p.frontierGateRoutes == nil {
		p.frontierGateRoutes = map[int64]*gateRouteEpochs{}
	}
	epochs := p.frontierGateRoutes[stateKey]
	if epochs == nil {
		epochs = &gateRouteEpochs{}
		p.frontierGateRoutes[stateKey] = epochs
	}
	spots, late := epochs.split(spots, asked)

	var fresh []FrontierBlindSpot
	var newlyStalled []FrontierBlindSpot
	for _, s := range spots {
		if stalled[s.Key] {
			continue
		}
		if asked(s) {
			stalled[s.Key] = true
			newlyStalled = append(newlyStalled, s)
			continue
		}
		fresh = append(fresh, s)
	}
	if len(fresh) == 0 {
		if epochs.n == frontierGateMaxRouteEpochs {
			for _, s := range late {
				if stalled[s.Key] {
					continue // reported before
				}
				stalled[s.Key] = true
				s.MissingVector = db.DispositionUntestedAtFinish + ": found after the last epoch, " + s.MissingVector
				newlyStalled = append(newlyStalled, s)
			}
		}
		return nil, newlyStalled
	}
	if len(fresh) > frontierGateMaxItems {
		fresh = fresh[:frontierGateMaxItems]
	}
	for _, s := range fresh {
		prompted[s.Key] = true
	}
	return &FrontierCompletenessVetoError{
		Spots:   fresh,
		Payload: formatFrontierGatePayload(fresh),
	}, newlyStalled
}

// ResetFrontierGate clears per-task in-memory completeness-gate state (route
// epochs, prompted keys, and stalled keys) so a revived run or operator-updated
// scope/accounts starts fresh rather than inheriting exhausted route epochs or
// previously skipped route keys.
func (p *Planner) ResetFrontierGate(taskID int64) {
	if p == nil || taskID <= 0 {
		return
	}
	p.frontierGateMu.Lock()
	defer p.frontierGateMu.Unlock()
	delete(p.frontierGateRoutes, taskID)
	delete(p.frontierGatePrompted, taskID)
	delete(p.frontierGateStalled, taskID)
}

// unmarkFrontierSpotsPrompted rolls back prompted state for blind spots whose
// retry guidance was never delivered (for example, when a second batch of
// uncovered cells surfaces after the first batch stalls on attempt 1), so they
// remain eligible on the next planning round rather than being silently dropped.
func (p *Planner) unmarkFrontierSpotsPrompted(taskID int64, ts *db.ExplorationStore, spots []FrontierBlindSpot) {
	if p == nil || len(spots) == 0 {
		return
	}
	stateKey := taskID
	if stateKey <= 0 && ts != nil {
		stateKey = ts.ID()
	}
	p.frontierGateMu.Lock()
	defer p.frontierGateMu.Unlock()
	prompted := p.frontierGatePrompted[stateKey]
	if prompted == nil {
		return
	}
	for _, s := range spots {
		delete(prompted, s.Key)
	}
}
