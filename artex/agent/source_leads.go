package agent

import (
	"cmp"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"unicode"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/sourceintel"
)

// What the source that the agents of a task read says about its live endpoints. A
// dangerous call behind a route, or a route without the login check of its
// neighbours, is offered to the planner as a thing to confirm on the running
// application (AXE, arXiv:2602.14345). Source alone proves nothing: this file writes
// no node, and only recorded traffic makes a finding.

const (
	sourceLeadPrefix   = "source_confirm_"
	sourceLeadPriority = 60 // below every chain, above the sweeps
	maxSourceLeads     = 3  // offered at a time
	maxLeadSources     = 10 // per task
	maxLeadsPerSource  = 60
	// A source that no target was given for is taken for the one of a host when the
	// routes recorded there share this many words with its own: /api/orders, or
	// /login and /search. One that has fewer needs them all.
	minWordsOfSource = 2
	maxMounted       = 8   // segments in front of a route that takes the rest of a path
	maxLeadPath      = 512 // bytes of a declared route. A longer one is no real route
)

// leadClass is what a kind of lead is called, and how it is confirmed.
type leadClass struct {
	kind, name, cwe string
	about           *regexp.Regexp // how a text speaks of the class, with spaces for _ and -
	hint            string
}

var leadClasses = []leadClass{
	{sourceintel.SinkRCE, "rce", "CWE-78", regexp.MustCompile(`\b(?:rce|cmdi|cwe (?:77|78|94))\b|\b(?:command|code)s? (?:injection|execution)\b`),
		"verify_timing on the parameter with a short delay, then one harmless command whose output comes back"},
	{sourceintel.SinkDeserialization, "deserialization", "CWE-502", regexp.MustCompile(`\b(?:de|un)seriali[sz]\w*\b|\bobject injection\b|\bcwe 502\b`),
		"py_exec to build a harmless value in the format the code loads, then RawHTTP to send it"},
	{sourceintel.SinkSSTI, "ssti", "CWE-1336", regexp.MustCompile(`\bssti\b|\btemplate injection\b|\bcwe 1336\b`),
		"batch_probe on the parameter with a harmless arithmetic expression, then RawHTTP for the request that proves it"},
	{sourceintel.SinkSQLi, "sqli", "CWE-89", regexp.MustCompile(`\bsqli\b|\bsql injection\b|\bcwe 89\b`),
		"verify_sqli on the parameter"},
	{sourceintel.SinkPathTraversal, "path_traversal", "CWE-22", regexp.MustCompile(`\b[lr]fi\b|\b(?:path|directory) traversal\b|\bfile (?:read|inclusion|disclosure)\b|\bcwe (?:22|73|98)\b`),
		"batch_probe on the parameter with a normal value and a file every system has"},
	{sourceintel.SinkSSRF, "ssrf", "CWE-918", regexp.MustCompile(`\bssrf\b|\bserver side request forgery\b|\bcwe 918\b`),
		"RawHTTP with an address inside the scope that answers in a way you know, or oob_probe when the worker has it"},
	{sourceintel.SinkXSS, "xss", "CWE-79", regexp.MustCompile(`\bxss\b|\bcross site scripting\b|\bcwe 79\b`),
		"batch_probe on the parameter with a unique marker to see how it comes back, and a browser when the sink is in a script"},
	{sourceintel.SinkOpenRedirect, "open_redirect", "CWE-601", regexp.MustCompile(`\bopen redirect\w*\b|\bunvalidated redirect\w*\b|\bcwe 601\b`),
		"RawHTTP, and read the Location header of the answer"},
	{sourceintel.LeadMissingGuard, "missing_authorization", "CWE-862",
		regexp.MustCompile(`\b(?:bola|idor|bac|unauthenticated|unauthori[sz]ed|broken object|cwe (?:284|285|287|306|639|862|863))\b|\b(?:auth\w*|access control|login) (?:bypass|check)|\b(?:missing|no|without|broken|lacks) (?:auth\w*|access control|login)\b`),
		"AuthMatrix on an exchange of the route recorded with a login, to repeat it without one and as another account"},
}

var (
	// The tools that need the parameter in the request they repeat, and the ones that
	// change data only when they are told to.
	reProbeTool    = regexp.MustCompile(`\b(?:verify_\w+|batch_probe)\b`)
	reMutationTool = regexp.MustCompile(`\b(?:verify_\w+|batch_probe|probe_body_contract|AuthMatrix)\b`)
	// What a test of a missing login or role check is filed under.
	reAccessTest = regexp.MustCompile(`^auth|\baccess control\b`)
)

func leadClassOf(kind string) *leadClass {
	for i := range leadClasses {
		if leadClasses[i].kind == kind {
			return &leadClasses[i]
		}
	}
	return nil
}

// isSourceLeadRule reports whether rule is the rule of a source lead.
func isSourceLeadRule(rule string) bool {
	name, ok := strings.CutPrefix(rule, sourceLeadPrefix)
	return ok && slices.ContainsFunc(leadClasses, func(c leadClass) bool { return c.name == name })
}

// confirmationLead is what a source lead tells about the place to confirm.
type confirmationLead struct {
	Route            string `json:"route"`
	Method           string `json:"method"`
	Param            string `json:"param,omitempty"`
	VulnClass        string `json:"vuln_class"`
	CWE              string `json:"cwe"`
	Source           string `json:"source"`        // file:line
	AuthRequired     string `json:"auth_required"` // yes, no or unknown
	VerificationHint string `json:"verification_hint"`
}

// leadSource is a source of a task: what a scan of a working directory found, or
// what was ingested for a target.
type leadSource struct {
	key        string
	dir        string     // what stands in front of its file names, seen from the working directory
	host, base string     // the target and the path it is served under, for an ingested one
	routes     [][]string // patterns of every path it serves
	leads      []sourceintel.Lead
}

// surfaceKey names the source of a surface. workOf is the directory that its root is seen from.
func surfaceKey(baseURL, workOf string, surf *sourceintel.Surface) string {
	return strings.Join([]string{baseURL, workOf, cmp.Or(surf.RootHint, surf.RepoName, surf.SurfaceHash())}, "\x00")
}

// noteLeads keeps the leads of a surface, instead of the ones an earlier scan of the
// same source gave.
func (e *sourceExposure) noteLeads(task int64, s leadSource, surf *sourceintel.Surface, keep func(rel string) bool) {
	if surf == nil || task <= 0 {
		return
	}
	s.leads = slices.DeleteFunc(surf.Leads(), func(l sourceintel.Lead) bool {
		// A route with a space or a character that does not print is a text, not a route.
		return !keep(l.File) || strings.ContainsFunc(l.Router+l.Path, notShown) || len(l.Router+l.Path) > maxLeadPath
	})
	for _, path := range surf.Paths(keep) {
		if p := routePattern(path); countWords(p) > 0 && len(path) <= maxLeadPath {
			s.routes = append(s.routes, p)
		}
	}
	e.keepLeads(task, s)
}

// keepLeads keeps the leads of a source instead of its earlier ones, so that a route that
// has its check now is no lead any more.
func (e *sourceExposure) keepLeads(task int64, s leadSource) {
	s.leads = s.leads[:min(len(s.leads), maxLeadsPerSource)]
	if s.dir != "" && s.dir != "." {
		for i := range s.leads {
			s.leads[i].File = s.dir + "/" + s.leads[i].File
		}
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	t := e.task(task)
	t.sources = slices.DeleteFunc(slices.Clone(t.sources), func(o leadSource) bool { return o.key == s.key })
	if len(s.leads) > 0 {
		t.sources = append(t.sources, s)
	}
	t.sources = t.sources[max(0, len(t.sources)-maxLeadSources):]
}

func notShown(r rune) bool { return r == ' ' || !unicode.IsPrint(r) }

// hasLeads reports whether any task has a source with leads, so that a server
// without one reads no endpoint for them.
func (e *sourceExposure) hasLeads() bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	for _, t := range e.tasks {
		if len(t.sources) > 0 {
			return true
		}
	}
	return false
}

func (e *sourceExposure) leadSources(task int64) []leadSource {
	e.mu.Lock()
	defer e.mu.Unlock()
	if t := e.tasks[task]; t != nil {
		return t.sources // replaced as a whole, never changed in place
	}
	return nil
}

const (
	anySegment = "*"
	anyRest    = "**"
)

func splitPath(path string) []string {
	return strings.FieldsFunc(path, func(r rune) bool { return r == '/' })
}

// pathSegments splits a path for a comparison without case.
func pathSegments(path string) []string { return splitPath(strings.ToLower(path)) }

// openSegments splits an escaped path as canonicalRouteTemplate reads it, but hides
// nothing. It is only compared, never shown.
func openSegments(path string) []string {
	if i := strings.IndexAny(path, "?#;"); i >= 0 {
		path = path[:i]
	}
	if plain, err := url.PathUnescape(path); err == nil {
		path = plain
	}
	return pathSegments(path)
}

// plainRoute takes out what a regular expression has for the rest of a segment.
func plainRoute(route string) string { return strings.ReplaceAll(route, "[^/]", "") }

// routePattern reads a declared route: {id}, :id, <int:id>, [id] and what
// canonicalRouteTemplate replaces in a recorded path stand for any segment, and a
// last one like *, {path...}, [...slug] or <path:p> for the rest.
func routePattern(route string) []string {
	pattern := pathSegments(plainRoute(route))
	for i, seg := range pattern {
		switch {
		case !strings.HasPrefix(seg, ":") && !strings.ContainsAny(seg, "{}<>[]()*") && !isDynamicRouteSegment(seg):
		case i == len(pattern)-1 && (strings.Contains(seg, "*") || strings.Contains(seg, "...") || strings.Contains(seg, "path:") || strings.Contains(seg, ":path")):
			pattern[i] = anyRest
		default:
			pattern[i] = anySegment
		}
	}
	return pattern
}

func countWords(pattern []string) int {
	n := 0
	for _, seg := range pattern {
		if seg != anySegment && seg != anyRest {
			n++
		}
	}
	return n
}

// matchesPath reports whether a route with this pattern answers a path. A segment
// that was stored redacted can be any.
func matchesPath(pattern, path []string) bool {
	for i, seg := range pattern {
		if seg == anyRest {
			return true
		}
		if i >= len(path) || seg != anySegment && seg != path[i] && path[i] != scopeRedactedValue {
			return false
		}
	}
	return len(path) == len(pattern)
}

// isScript reports whether a pattern is the place of a script in the source. The
// server can show it without the directories in front.
func isScript(pattern []string) bool {
	return len(pattern) > 0 && strings.HasSuffix(pattern[len(pattern)-1], ".php")
}

// fitRoute lays the pattern of a declared route over a recorded path and returns how
// many segments are mounted in front of it there. That is below zero for a script
// that lies deeper in the source than on the server.
func fitRoute(pattern, path []string) (mounted int, ok bool) {
	if countWords(pattern) == 0 {
		return 0, len(pattern) == 0 && len(path) == 0
	}
	if pattern[len(pattern)-1] == anyRest {
		for n := range min(len(path), maxMounted+1) {
			if matchesPath(pattern, path[n:]) {
				return n, true
			}
		}
		return 0, false
	}
	n := len(path) - len(pattern) // both end at the same place
	if n < 0 {
		return n, isScript(pattern) && len(path) > 0 && matchesPath(pattern[-n:], path)
	}
	return n, matchesPath(pattern, path[n:])
}

// sourceLead is a lead placed on a host of the task.
type sourceLead struct {
	sourceintel.Lead
	source          leadSource
	host, method    string
	route           string // as recorded, else as the source declares it
	recorded        bool
	whole, declared []string // patterns, with and without what is mounted in front
}

// place names the code in the source: a script by its file, whatever directory it was
// scanned from, and any other lead by its route.
func (l sourceLead) place() string {
	if isScript(l.declared) && strings.HasSuffix("/"+l.File, l.Path) {
		return "/" + l.File
	}
	return "/" + strings.Join(l.declared, "/")
}

// shown puts the words that the source itself declares back into a route that
// canonicalRouteTemplate redacted, unless a word is a secret by its own look. The route
// has n segments, and the declared ones start at the segment at.
func (l sourceLead) shown(route string, n, at int) string {
	words, segs := splitPath(plainRoute(l.Router+"/"+l.Path)), strings.Split(route, "/")
	i := -at
	for k, seg := range segs {
		if seg == "" {
			continue
		}
		if seg == scopeRedactedValue && i >= 0 && i < len(words) && countWords(l.declared[i:i+1]) == 1 && canonicalRouteTemplate("/"+words[i]) == "/"+words[i] {
			segs[k] = words[i]
		}
		i++
	}
	if i+at != n {
		return route
	}
	return strings.Join(segs, "/")
}

// wordsAtEnd counts the words among the last n segments of a pattern.
func wordsAtEnd(pattern []string, n int) int { return countWords(pattern[max(len(pattern)-n, 0):]) }

// closest returns the route of the source that says most about a path: the one that names
// the most of its segments, and of those the shortest. A route that takes the rest of a
// path often only wraps the others, so it is not asked.
func (s leadSource) closest(path []string) []string {
	var best []string
	most := 0
	for _, p := range s.routes {
		if _, ok := fitRoute(p, path); !ok || p[len(p)-1] == anyRest {
			continue
		}
		if n := wordsAtEnd(p, len(path)); best == nil || n > most || n == most && len(p) < len(best) {
			best, most = p, n
		}
	}
	return best
}

// belongs reports whether a path that the pattern fits is a request for that route, and
// not for best, the closest one of the source: /users/me is no user of /users/:id when the
// source declares both. best is closer when it names more of the path, else more of the
// segments that both have, else when the server hides fewer directories of its script.
func belongs(path, pattern, best []string) bool {
	if best == nil || slices.Contains(path, scopeRedactedValue) {
		return true
	}
	n := len(path)
	both := min(n, len(best), len(pattern))
	return cmp.Or(wordsAtEnd(best, n)-wordsAtEnd(pattern, n), wordsAtEnd(best, both)-wordsAtEnd(pattern, both), max(len(pattern), n)-max(len(best), n)) <= 0
}

// serves reports whether a route of the source answers a path.
func (s leadSource) serves(path []string) bool {
	return slices.ContainsFunc(s.routes, func(p []string) bool { _, ok := fitRoute(p, path); return ok })
}

// hostsOf returns the hosts of the task that can run a source, the one with the most
// of its routes first.
func (s leadSource) hostsOf(routes []sweepRoute) []string {
	shared := map[string]int{} // host -> words of the routes that were recorded there
	for _, r := range routes {
		if s.host == "" || s.host == r.host {
			shared[r.host] = 0
		}
	}
	words := 0
	for _, p := range s.routes {
		if isScript(p) {
			words++
		} else {
			words += countWords(p)
		}
		on := map[string]bool{}
		for _, r := range routes {
			if _, ok := shared[r.host]; !ok || on[r.host] {
				continue
			}
			if mounted, ok := fitRoute(p, r.path); ok {
				on[r.host] = true
				shared[r.host] += countWords(p[max(-mounted, 0):])
			}
		}
	}
	var hosts []string
	for host, n := range shared {
		if s.host != "" || n > 0 && n >= min(minWordsOfSource, words) {
			hosts = append(hosts, host)
		}
	}
	slices.SortFunc(hosts, func(a, b string) int { return cmp.Or(cmp.Compare(shared[b], shared[a]), cmp.Compare(a, b)) })
	return hosts
}

// placeLeads finds the live route of each lead, the ones to offer first in front. A
// lead goes to one host. One whose route was never recorded goes to the first host of
// its source, as the source declares it.
func placeLeads(sources []leadSource, routes []sweepRoute) []sourceLead {
	var all []sourceLead
	for _, s := range sources {
		hosts := s.hostsOf(routes)
		if len(hosts) == 0 {
			continue
		}
		closest := make([][]string, len(routes))
		for i, r := range routes {
			closest[i] = s.closest(r.path)
		}
		for _, l := range s.leads {
			p := sourceLead{Lead: l, source: s, method: l.Method, declared: routePattern(l.Router + "/" + l.Path)}
			p.recorded = slices.ContainsFunc(hosts, func(host string) bool { return p.find(host, routes, closest) })
			if !p.recorded {
				if countWords(p.declared) == 0 {
					continue
				}
				path := s.base + "/" + l.Router + "/" + l.Path
				p.host, p.whole = hosts[0], routePattern(path)
				segs := splitPath(path)
				p.route = p.shown(canonicalRouteTemplate("/"+strings.Join(segs, "/")), len(segs), len(splitPath(s.base)))
			}
			if p.route != "" {
				all = append(all, p)
			}
		}
	}
	slices.SortStableFunc(all, func(a, b sourceLead) int {
		if a.recorded != b.recorded {
			if a.recorded {
				return -1
			}
			return 1
		}
		return cmp.Or(sourceintel.CompareLeads(a.Lead, b.Lead), cmp.Compare(a.host, b.host), cmp.Compare(a.route, b.route))
	})
	return all
}

// find places l on the recorded route of host that fits it best: the least mounted in
// front, then the same method, then the first by name. closest has the route of the source
// that is closest to each recorded one.
func (l *sourceLead) find(host string, routes []sweepRoute, closest [][]string) bool {
	best := -1
	var bestOff [2]int
	for i, r := range routes {
		if r.host != host {
			continue
		}
		mounted, ok := fitRoute(l.declared, r.path)
		if !ok || !belongs(r.path, l.declared, closest[i]) {
			continue
		}
		off := [2]int{max(mounted, -mounted), 1}
		if l.Method == "ANY" || slices.Contains(strings.Split(l.Method, ","), r.method) {
			off[1] = 0
		}
		if best >= 0 && cmp.Or(cmp.Compare(off[0], bestOff[0]), cmp.Compare(off[1], bestOff[1]),
			cmp.Compare(r.route, routes[best].route), cmp.Compare(r.method, routes[best].method)) >= 0 {
			continue
		}
		best, bestOff = i, off
		l.host, l.route = host, l.shown(r.route, len(r.path), mounted)
		if l.whole = l.declared[max(-mounted, 0):]; mounted > 0 {
			l.whole = append(routePattern(strings.Join(r.path[:mounted], "/")), l.declared...)
		}
	}
	if best >= 0 && l.Method == "ANY" {
		l.method = cmp.Or(routes[best].method, l.Method)
	}
	return best >= 0
}

// chain is the entry of unlocked_chains for l. Apart from the host its ID comes from
// the source, so on the same host it stays the same when the route is recorded later.
func (l sourceLead) chain() UnlockedChain {
	class := leadClassOf(l.Kind)
	var file strings.Builder
	for _, r := range l.File {
		if notShown(r) {
			file.WriteString(url.PathEscape(string(r)))
		} else {
			file.WriteRune(r)
		}
	}
	at := fmt.Sprintf("%s:%d", clipRunes(file.String(), 200), l.Line)
	confirm := &confirmationLead{
		Route: clipRunes(l.route, 200), Method: l.method, Param: l.Param, VulnClass: class.name, CWE: class.cwe, Source: at,
		AuthRequired:     map[string]string{sourceintel.AuthHintProtected: "yes", sourceintel.AuthHintPublic: "no"}[l.AuthHint],
		VerificationHint: class.hint,
	}
	confirm.AuthRequired = cmp.Or(confirm.AuthRequired, "unknown")
	if l.Param != "" && reProbeTool.MatchString(class.hint) {
		confirm.VerificationHint = "send a request that carries the parameter first (for one in the path use in=path and give its present value as param), then " + class.hint
	}
	methods := strings.Split(l.method, ",")
	hasBody := slices.ContainsFunc(methods, func(m string) bool { return m == "POST" || m == "PUT" || m == "PATCH" })
	if hasBody && l.Param == "" && l.Kind != sourceintel.LeadMissingGuard {
		confirm.VerificationHint = "probe_body_contract to learn the body, then " + confirm.VerificationHint
	}
	if (hasBody || slices.Contains(methods, "DELETE")) && reMutationTool.MatchString(confirm.VerificationHint) {
		confirm.VerificationHint += ". A method that changes data needs allow_mutations and test data of your own"
	}
	action := fmt.Sprintf("confirm %s on %s %s, starting from the code at %s", class.name, confirm.Method, confirm.Route, at)
	if !l.recorded {
		action += ". This task has not recorded the route: request it first, it may be served under another prefix"
	}
	if l.Unsure {
		action += ". The source does not show for certain that this route reaches that code: check it first"
	}
	id := sha256.Sum256([]byte(l.place() + " " + l.Param))
	return UnlockedChain{
		ID:     fmt.Sprintf("%s%s@%s:%x", sourceLeadPrefix, class.name, l.host, id[:4]),
		RuleID: sourceLeadPrefix + class.name, Priority: sourceLeadPriority, Host: l.host, assumed: true,
		Preconditions: []string{fmt.Sprintf("source_read(%s, %s)", class.name, at)},
		NextAction:    action,
		Confirm:       confirm,
	}
}

// sourceLeads returns the source leads worth an intent. recorded reads the endpoints
// of the task: without one nothing is live, and there is nothing to confirm.
func sourceLeads(facts, findings, open []*db.Node, history chainHistory, room int, recorded func() []sweepRoute) []UnlockedChain {
	if room <= 0 || !sourceExposures.hasLeads() {
		return nil
	}
	routes := recorded()
	if len(routes) == 0 {
		return nil
	}
	leads := placeLeads(sourceExposures.leadSources(routes[0].task), routes)
	if len(leads) == 0 {
		return nil
	}
	done := whatSettles(facts, findings, slices.Concat(open, history.intents))
	var out []UnlockedChain
	// Two sources can hold the same code, two routes of one the same live one, and a
	// handler two weak parameters. One is offered at a time.
	taken := map[string]bool{}
	for _, l := range leads {
		if len(out) >= min(room, maxSourceLeads) {
			break
		}
		c, at, as := l.chain(), l.Kind+" "+l.host+" "+l.route, l.Kind+" "+l.host+" in "+l.place()
		if taken[at] || taken[as] || history.sweptSince(c, open) || slices.ContainsFunc(done, l.settledBy) {
			continue
		}
		taken[at], taken[as] = true, true
		out = append(out, c)
	}
	return out
}

// settled is an intent, a finding or a negative fact, which can answer a lead.
type settled struct {
	class, about string // lower case: what it is filed under, and what it says
	texts        []placedText
	tested       bool // about one try, which can have been on another parameter
}

// placedText is a text and the places that it names, in its order.
type placedText struct {
	text   string
	places []place
}

type place struct {
	host, method string // "" when the text does not say
	path         []string
}

// settledBy reports whether s answers what l asks. The first text of s that names a route
// of the source tells which one it is about: the last one in it, since the login comes
// before the exploit, or one that it names together with the parameter. A path that is no
// route of the source is a file of the server or the place of some code.
func (l sourceLead) settledBy(s settled) bool {
	param := strings.ToLower(l.Param)
	says := func(text string) bool { return slices.Contains(reParamWord.FindAllString(text, -1), param) }
	on := func(p place) bool {
		return (p.host == "" || p.host == l.host) && (matchesPath(l.whole, p.path) || matchesPath(l.declared, p.path)) &&
			(p.method == "" || l.Method == "ANY" || slices.Contains(strings.Split(l.Method, ","), p.method))
	}
	served := func(p place) bool { return l.source.serves(p.path) }
	n := slices.IndexFunc(s.texts, func(t placedText) bool { return slices.ContainsFunc(t.places, on) })
	if n < 0 || slices.ContainsFunc(s.texts[:n], func(t placedText) bool { return slices.ContainsFunc(t.places, served) }) {
		return false
	}
	places := slices.DeleteFunc(slices.Clone(s.texts[n].places), func(p place) bool { return !on(p) && !served(p) })
	last := places[len(places)-1]
	if !slices.ContainsFunc(places, func(p place) bool {
		return on(p) && (p.host == last.host && slices.Equal(p.path, last.path) || says(rePathOnly.ReplaceAllString(strings.ToLower(s.texts[n].text), " "))) &&
			belongs(p.path, l.declared, l.source.closest(p.path))
	}) {
		return false
	}
	// The source is worth most where a test of the visible parameter found nothing.
	if s.tested && param != "" && namesParam(s.about) && !says(s.about) {
		return false
	}
	return leadClassOf(l.Kind).about.MatchString(classWordsReplacer.Replace(s.about)) ||
		l.Kind == sourceintel.LeadMissingGuard && reAccessTest.MatchString(classWordsReplacer.Replace(s.class))
}

// namesParam reports whether text speaks of a parameter by its name.
func namesParam(text string) bool {
	if reQueryName.MatchString(text) {
		return true
	}
	for _, m := range reNamedParam.FindAllStringSubmatch(text, -1) {
		switch m[1] {
		case "every", "each", "all", "any", "no":
			continue // it speaks of all of them
		}
		if m[1] != "" && !notParamNames[m[1]] || m[2] != "" && !notParamNames[m[2]] {
			return true
		}
	}
	return false
}

// whatSettles reads what the task did about its routes. An intent settles a lead once it
// is under way, unless it was stopped or could not run. A finding does even when it was
// dismissed: the question was answered. A fact does when it is negative, left nothing
// untested, and the server tied it to recorded activity or the operator said it. A
// positive one does not: it can come from reading the code.
func whatSettles(facts, findings, intents []*db.Node) []settled {
	var out []settled
	add := func(class, about, host string, tested bool, texts ...string) {
		s := settled{class: strings.ToLower(strings.TrimSpace(class)), about: strings.ToLower(about), tested: tested}
		for _, text := range texts {
			t := placedText{text: text, places: placesIn(text)}
			for i := range t.places {
				t.places[i].host = cmp.Or(t.places[i].host, host)
			}
			s.texts = append(s.texts, t)
		}
		out = append(out, s)
	}
	for _, n := range intents {
		if isInactiveChainNode(n) || n.State == "blocked" || n.State == "stopped" {
			continue
		}
		var raw map[string]any
		_ = json.Unmarshal(n.Payload, &raw)
		summary, _ := raw["summary"].(string)
		host := canonicalWireHost(extractIntentHost(raw, summary))
		// A clause can be about one route and the next about another class.
		parts := clauseEndRe.Split(summary, -1)
		if len(placesIn(summary)) == 1 {
			parts = []string{summary}
		}
		for _, part := range parts {
			add("", part, host, true, part)
		}
	}
	for _, n := range findings {
		var raw map[string]any
		var p struct {
			VulnClass string `json:"vulnclass"`
			Name      string `json:"name"`
			Summary   string `json:"summary"`
			Evidence  struct {
				PoC string `json:"poc"`
			} `json:"evidence"`
		}
		if n == nil || json.Unmarshal(n.Payload, &raw) != nil || json.Unmarshal(n.Payload, &p) != nil {
			continue
		}
		about := p.VulnClass + "\n" + p.Name
		if vc := strings.ToLower(strings.TrimSpace(p.VulnClass)); vc == "" || genericVulnClasses[vc] {
			about += "\n" + p.Summary
		}
		// The steps of a PoC say where the flaw is only when nothing else does.
		add(p.VulnClass, about, canonicalWireHost(extractFindingHost(raw, p.Summary)), false, p.Name, p.Summary, p.Evidence.PoC)
	}
	for _, n := range facts {
		var raw map[string]any
		var p struct {
			Summary       string                `json:"summary"`
			TestDimension string                `json:"test_dimension"`
			Outcome       string                `json:"outcome"`
			Confidence    string                `json:"confidence"`
			Provenance    string                `json:"provenance"`
			Scope         *FactObservationScope `json:"observation_scope"`
		}
		if isInactiveChainNode(n) || json.Unmarshal(n.Payload, &p) != nil || json.Unmarshal(n.Payload, &raw) != nil ||
			p.Outcome != "negative" || p.Scope == nil || len(p.Scope.UntestedDimensions) > 0 ||
			p.Provenance != factProvenanceRecorded && p.Provenance != factProvenanceOperator ||
			strings.EqualFold(strings.TrimSpace(p.Confidence), "inferred") || isUntrustedFactProvenance(n, raw) {
			continue
		}
		path := pathSegments(canonicalRouteTemplate(p.Scope.Path))
		if slices.Contains(path, scopeRedactedValue) {
			// The summary can still name what the scope hides.
			for _, named := range placesIn(p.Summary) {
				if matchesPath(named.path, path) {
					path = named.path
					break
				}
			}
		}
		at := place{host: canonicalWireHost(p.Scope.Host), method: strings.ToUpper(strings.TrimSpace(p.Scope.Method)), path: path}
		out = append(out, settled{
			class: strings.ToLower(strings.TrimSpace(p.TestDimension)), about: strings.ToLower(p.TestDimension + "\n" + p.Summary), tested: true,
			texts: []placedText{{places: []place{at}}},
		})
	}
	return out
}

var (
	reParamWord = regexp.MustCompile(`[a-z_$][\w$\-\[\]]*(?:\.[\w$\-\[\]]+)*`)
	// A URL, a method and a path, or a path alone.
	rePlace = regexp.MustCompile("(?i)(?:^|[\\s\"'`(\\[,;:=])(?:(GET|HEAD|POST|PUT|PATCH|DELETE|OPTIONS)\\s+)?" +
		"(https?://(?:\\[[0-9a-f:.]+\\])?[^\\s\"'`<>\\])]*|/[^\\s\"'`<>)\\],;]*)")
	rePathArg  = regexp.MustCompile(`/(?:<[^<>\s/]{1,60}>|\[[^\[\]\s/]{1,60}\])`)
	rePathOnly = regexp.MustCompile("(?:^|\\W)/[^\\s?#\"'`]*")
	// A name in a query, and the words around the word parameter.
	reQueryName  = regexp.MustCompile(`[?&][^=&?#\s"']+=`)
	reNamedParam = regexp.MustCompile("(?:([\\w$\\[\\]-]+)[\"'`]?[ \\t]+)?\\b(?:param(?:eter)?s?|fields?)\\b(?:[ \\t]*[=:(]?[ \\t]*[\"'`]?([a-z_$][\\w$-]*))?")
)

// notParamNames are words beside the word parameter that name none.
var notParamNames = map[string]bool{
	"a": true, "an": true, "the": true, "this": true, "that": true, "these": true, "those": true, "its": true, "other": true,
	"is": true, "are": true, "was": true, "were": true, "has": true, "have": true, "can": true, "cannot": true, "does": true, "did": true, "not": true,
	"and": true, "or": true, "of": true, "in": true, "on": true, "to": true, "from": true, "for": true, "with": true, "without": true, "by": true, "as": true, "at": true, "via": true,
	"path": true, "url": true, "query": true, "body": true, "request": true, "form": true, "json": true, "get": true, "post": true,
}

// placesIn returns the paths and URLs that a text names.
func placesIn(text string) []place {
	var out []place
	// Escaped, a redacted segment is not taken for the name of an argument.
	text = strings.ReplaceAll(text, "/"+scopeRedactedValue, "/"+url.PathEscape(scopeRedactedValue))
	for _, m := range rePlace.FindAllStringSubmatch(rePathArg.ReplaceAllString(text, "/{id}"), 20) {
		at := strings.TrimRight(m[2], ".,;:!?)")
		u, err := url.Parse(at)
		if err != nil || at == "/" && m[1] == "" { // a slash between two words
			continue
		}
		out = append(out, place{host: canonicalWireHost(u.Host), method: strings.ToUpper(m[1]), path: openSegments(u.EscapedPath())})
	}
	return out
}
