package traffic

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"net"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/db"
)

// The recording proxy stores every exchange of the shared browser. A request that
// gives none (stopped by CORS, CSP or the scope, answered by the cache or a service
// worker, failed) shows only in the DevTools events of the browser. The store here
// keeps the shape of the requests those events name, and traffic_surface and
// traffic_signals report the ones that have no recorded exchange.

const (
	browserMaxTasks         = 128
	browserMaxRoutesPerTask = 256
	browserMaxURL           = 16 << 10
	browserMaxTemplate      = 512
	browserMaxPostData      = 64 << 10
	browserMaxOperation     = 64
	// Bounds of the browser_only list of traffic_surface.
	browserSurfaceRoutes = 40
	browserSurfaceBytes  = 8 << 10
)

// browserRecordedScan is how many of the newest exchanges of a host are compared with
// the routes of the browser. Tests lower it.
var browserRecordedScan = 20000

const browserOnlyNote = "requested by the browser, but no exchange is recorded (blocked by CORS, CSP or the scope, failed, cached, or still running): there is no sample_id to open. A ws:// connection is recorded under the path / of its host"

// BrowserRequest is one request as a DevTools event names it. Only its shape is
// kept: no header, body, parameter value, user info or fragment.
type BrowserRequest struct {
	Type     string // resource type of the event, or WebSocket
	URL      string
	Method   string
	Page     string // URL of the document that asked, "" when it is not to be kept
	PostData string // read for the GraphQL operation only
	At       time.Time
}

// BrowserOnlyRoute is a route that the browser asked for and that has no recorded
// exchange.
type BrowserOnlyRoute struct {
	Kind        string   `json:"kind"` // xhr | fetch | eventsource | websocket | script
	Method      string   `json:"method"`
	Origin      string   `json:"origin"`
	Template    string   `json:"template"`
	QueryParams []string `json:"query_params,omitempty"`
	Operation   string   `json:"graphql_operation,omitempty"`
	Page        string   `json:"page,omitempty"`
	Count       int      `json:"count"`
	FirstSeen   string   `json:"first_seen"`
	LastSeen    string   `json:"last_seen"`
}

type browserRouteKey struct {
	kind, scheme, host, port, method, template, operation string
}

type browserRoute struct {
	browserRouteKey
	page        string
	params      map[string]bool
	count       int
	first, last time.Time
	seq         uint64
}

type browserTask struct {
	routes map[browserRouteKey]*browserRoute
	seq    uint64
}

// browserRoutes is part of the causal analyzer, so that it is dropped with it when
// recorded traffic is deleted. The zero value is ready for use.
type browserRoutes struct {
	mu    sync.Mutex
	seq   uint64
	tasks map[int64]*browserTask
}

// RecordBrowserRequest keeps the shape of one request of the shared browser. The
// caller has checked that the host belongs to the scope of the task.
func (t *Traffic) RecordBrowserRequest(taskID int64, r BrowserRequest) {
	route := newBrowserRoute(r)
	if a := t.CausalAnalyzer(); a != nil && taskID > 0 && route != nil {
		a.browser.record(taskID, route)
	}
}

func newBrowserRoute(r BrowserRequest) *browserRoute {
	u := parseBrowserURL(r.URL)
	if u == nil {
		return nil
	}
	var kind string
	switch r.Type {
	case "XHR", "Fetch", "EventSource", "WebSocket":
		kind = strings.ToLower(r.Type)
	case "Script":
		if !isBuildManifestPath(u.Path) {
			return nil
		}
		kind = "script"
	default:
		return nil
	}
	host, port, err := net.SplitHostPort(canonicalURLHostPort(u))
	template := browserTemplate(u)
	if err != nil || len(template) > browserMaxTemplate {
		return nil
	}
	query := u.Query()
	route := &browserRoute{
		browserRouteKey: browserRouteKey{
			kind: kind, scheme: u.Scheme, host: strings.Clone(host), port: strings.Clone(port),
			method: canonicalMethod(r.Method), template: template,
		},
		params: map[string]bool{}, count: 1, first: r.At, last: r.At,
	}
	for _, name := range slices.Sorted(maps.Keys(query)) {
		// "?<token>" without a value puts the token where a name stands.
		if masked := sanitizeSignalPathSegment(name, name, ""); masked != "" {
			name = masked
		}
		addParamName(route.params, strings.Clone(name))
	}
	switch route.method {
	case "GET":
		route.operation = graphQLOperation(query.Get("query"), query.Get("operationName"))
	case "POST":
		if len(r.PostData) <= browserMaxPostData && strings.HasPrefix(strings.TrimSpace(r.PostData), "{") {
			var body struct {
				Query         string `json:"query"`
				OperationName string `json:"operationName"`
			}
			if json.Unmarshal([]byte(r.PostData), &body) == nil {
				route.operation = graphQLOperation(body.Query, body.OperationName)
			}
		}
	}
	if p := parseBrowserURL(r.Page); p != nil {
		if h, port, err := net.SplitHostPort(canonicalURLHostPort(p)); err == nil {
			if tmpl := browserTemplate(p); len(tmpl) <= browserMaxTemplate {
				route.page = browserOrigin(p.Scheme, h, port) + tmpl
			}
		}
	}
	return route
}

func parseBrowserURL(raw string) *url.URL {
	if raw == "" || len(raw) > browserMaxURL {
		return nil
	}
	u, err := url.Parse(raw)
	if err != nil {
		return nil
	}
	switch u.Scheme {
	case "http", "https", "ws", "wss":
		return u
	}
	return nil
}

func browserTemplate(u *url.URL) string {
	return strings.Clone(sanitizeSignalTemplate(db.TemplatePath(u.EscapedPath())))
}

func browserOrigin(scheme, host, port string) string {
	authority := net.JoinHostPort(host, port)
	if signalURLPort(scheme+"://x") == port {
		authority = strings.TrimSuffix(authority, ":"+port)
	}
	return scheme + "://" + authority
}

var (
	graphQLDocumentRe  = regexp.MustCompile(`^(?:[\s,]|#[^\n]*\n)*(?:\{|(query|mutation|subscription)\b\s*([_A-Za-z][_0-9A-Za-z]*)?\s*[({@])`)
	graphQLOperationRe = regexp.MustCompile(`^[_0-9A-Za-z]+$`)
)

// graphQLOperation names the operation of a GraphQL request, as "mutation AddUser".
// The type comes from the start of the document and is left out when that names
// another operation. A search text in a field called query is no document.
func graphQLOperation(document, name string) string {
	kind := ""
	if len(document) <= browserMaxPostData {
		if m := graphQLDocumentRe.FindStringSubmatch(document); m != nil {
			if name == "" || name == m[2] {
				kind, name = m[1], m[2]
				if kind == "" {
					kind = "query"
				}
			}
		}
	}
	if len(name) > browserMaxOperation || !graphQLOperationRe.MatchString(name) || sanitizeSignalPathSegment(name, name, "") != "" {
		name = ""
	}
	return strings.Clone(strings.TrimSpace(kind + " " + name))
}

func (s *browserRoutes) record(taskID int64, r *browserRoute) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.tasks == nil {
		s.tasks = map[int64]*browserTask{}
	}
	s.seq++
	task := s.tasks[taskID]
	if task == nil {
		if len(s.tasks) >= browserMaxTasks {
			evictOldest(s.tasks, func(v *browserTask) uint64 { return v.seq })
		}
		task = &browserTask{routes: map[browserRouteKey]*browserRoute{}}
		s.tasks[taskID] = task
	}
	task.seq = s.seq
	cur := task.routes[r.browserRouteKey]
	if cur == nil {
		if len(task.routes) >= browserMaxRoutesPerTask {
			evictOldest(task.routes, func(v *browserRoute) uint64 { return v.seq })
		}
		cur = r
		task.routes[r.browserRouteKey] = r
	} else {
		cur.merge(r)
	}
	cur.seq = s.seq
}

func (r *browserRoute) merge(o *browserRoute) {
	r.count += o.count
	if r.page == "" {
		r.page = o.page
	}
	if o.first.Before(r.first) {
		r.first = o.first
	}
	if o.last.After(r.last) {
		r.last = o.last
	}
	for _, name := range slices.Sorted(maps.Keys(o.params)) {
		addParamName(r.params, name)
	}
}

func (s *browserRoutes) reset() {
	s.mu.Lock()
	s.tasks = nil
	s.mu.Unlock()
}

// list returns copies of the routes of the tasks (of all when none is given) on a
// host, joined over the tasks, the most requested first.
func (s *browserRoutes) list(taskIDs []int64, hostName, port string, includeSub bool) []*browserRoute {
	s.mu.Lock()
	ids := positiveTaskIDs(taskIDs)
	if len(taskIDs) == 0 {
		ids = slices.Collect(maps.Keys(s.tasks))
	}
	slices.Sort(ids)
	merged := map[browserRouteKey]*browserRoute{}
	for _, id := range ids {
		task := s.tasks[id]
		if task == nil {
			continue
		}
		for key, r := range task.routes {
			if key.host != hostName && !(includeSub && strings.HasSuffix(key.host, "."+hostName)) || port != "" && key.port != port {
				continue
			}
			if merged[key] == nil {
				cp := *r
				cp.params = maps.Clone(r.params)
				merged[key] = &cp
			} else {
				merged[key].merge(r)
			}
		}
	}
	s.mu.Unlock()
	return slices.SortedFunc(maps.Values(merged), func(a, b *browserRoute) int {
		if a.count != b.count {
			return b.count - a.count
		}
		return slices.Compare(a.order(), b.order())
	})
}

func (k browserRouteKey) order() []string {
	return []string{k.host, k.template, k.method, k.operation, k.kind, k.scheme, k.port}
}

// browserOnlyRoutes returns the routes that the browser of the tasks asked for on a
// host and that no recorded exchange of these tasks has. partial is set when the
// oldest exchanges were not compared.
func (t *Traffic) browserOnlyRoutes(ctx context.Context, hostName, port string, includeSub bool, taskIDs []int64) (routes []*browserRoute, partial bool, err error) {
	routes = t.CausalAnalyzer().browser.list(taskIDs, hostName, port, includeSub)
	if len(routes) == 0 {
		return nil, false, nil
	}
	type routeID struct{ host, port, method, template string }
	missing := map[routeID]bool{}
	for _, r := range routes {
		missing[routeID{r.host, r.port, r.method, r.template}] = true
	}
	where, args := buildSignalWhere(hostName, port, includeSub)
	cond, taskArgs := taskFilterSQL("e.task_id", taskIDs)
	args = append(append(args, taskArgs...), browserRecordedScan+1)
	rows, err := t.db.QueryContext(ctx, `SELECT lower(e.host), e.method, COALESCE(e.url_template, ''), e.url FROM exchanges e WHERE `+where+cond+` ORDER BY e.ts DESC LIMIT ?`, args...)
	if err != nil {
		return nil, false, err
	}
	defer rows.Close()
	templates := map[string]string{} // most exchanges share few
	for scanned := 0; len(missing) > 0 && rows.Next(); scanned++ {
		if scanned == browserRecordedScan {
			partial = true
			break
		}
		var host, method, tmpl, rawURL string
		if err := rows.Scan(&host, &method, &tmpl, &rawURL); err != nil {
			return nil, false, err
		}
		tmpl = templateOrPath(tmpl, rawURL)
		clean, ok := templates[tmpl]
		if !ok {
			clean = sanitizeSignalTemplate(tmpl)
			templates[tmpl] = clean
		}
		delete(missing, routeID{host, signalURLPort(rawURL), canonicalMethod(method), clean})
	}
	if err := rows.Err(); err != nil {
		return nil, false, err
	}
	return slices.DeleteFunc(routes, func(r *browserRoute) bool {
		return !missing[routeID{r.host, r.port, r.method, r.template}]
	}), partial, nil
}

// addBrowserOnly fills the browser_only list of a surface report. A report without
// such a route stays as it is.
func (t *Traffic) addBrowserOnly(ctx context.Context, sum *SurfaceSummary, hostName, port string, taskIDs []int64) error {
	routes, partial, err := t.browserOnlyRoutes(ctx, hostName, port, false, taskIDs)
	if err != nil || len(routes) == 0 {
		return err
	}
	size := 0
	for _, r := range routes[:min(len(routes), browserSurfaceRoutes)] {
		out := BrowserOnlyRoute{
			Kind: r.kind, Method: r.method, Origin: browserOrigin(r.scheme, r.host, r.port), Template: r.template,
			QueryParams: sortedCappedStrings(r.params, surfaceMaxParams), Operation: r.operation, Page: r.page, Count: r.count,
			FirstSeen: r.first.UTC().Format(time.RFC3339), LastSeen: r.last.UTC().Format(time.RFC3339),
		}
		raw, _ := json.Marshal(out)
		if size += len(raw); size > browserSurfaceBytes {
			break
		}
		sum.BrowserOnly = append(sum.BrowserOnly, out)
	}
	sum.BrowserOnlyTotal = len(routes)
	sum.BrowserOnlyTruncated = len(sum.BrowserOnly) < len(routes)
	sum.BrowserOnlyNote = browserOnlyNote
	if partial {
		sum.BrowserOnlyNote += fmt.Sprintf("; only the newest %d exchanges of the host were compared", browserRecordedScan)
	}
	return nil
}

// browserOnlySignals gives one lead per host for the routes without an exchange.
func (t *Traffic) browserOnlySignals(ctx context.Context, hostName, port string, includeSub bool, taskIDs []int64) ([]PassiveSignal, error) {
	routes, partial, err := t.browserOnlyRoutes(ctx, hostName, port, includeSub, taskIDs)
	if err != nil {
		return nil, err
	}
	byHost := map[string][]string{}
	for _, r := range routes {
		name := strings.TrimSpace(r.method + " " + r.template + " " + r.operation)
		if r.scheme == "ws" {
			name += " (ws, may be recorded as /)"
		}
		byHost[r.host] = append(byHost[r.host], name)
	}
	var out []PassiveSignal
	for _, host := range slices.Sorted(maps.Keys(byHost)) {
		names := byHost[host]
		upTo := ""
		if partial {
			upTo = "up to "
		}
		out = append(out, PassiveSignal{
			Key: "browser_only_routes|" + host, Kind: "browser_only_routes", Severity: "low", Host: host, Context: "no_exchange", Count: len(names),
			Detail: joinWithin(fmt.Sprintf("browser-only routes: %s%d, no exchange id (blocked, failed, cached or still running): ", upTo, len(names)), names),
		})
	}
	return out, nil
}

// joinWithin appends as many names to text as a signal detail holds, and "..." for
// the rest.
func joinWithin(text string, names []string) string {
	const more = ", ..."
	for i, name := range names {
		if i > 0 {
			name = ", " + name
		}
		if len(text)+len(name)+len(more) > signalMaxDetailLen {
			return strings.TrimSuffix(text, ": ") + more
		}
		text += name
	}
	return text
}
