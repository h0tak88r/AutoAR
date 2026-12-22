package traffic

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"slices"
	"sort"
	"strings"

	"github.com/Autumn-27/norma/permission"
	actool "github.com/Autumn-27/norma/tool"
)

const (
	surfaceDefaultLimit = 50
	surfaceMaxLimit     = 200
	surfaceScanLimit    = 2000
	surfaceMaxParams    = 32
	surfaceMaxParamLen  = 128
	surfaceMaxBodyParse = 64 << 10
)

// SurfaceRoute summarizes already-recorded HTTP exchanges grouped by
// (method, url_template) for one host. Only structural metadata (parameter
// names, header names, status codes, MIME types) is returned; no parameter,
// cookie, or credential values are ever included.
type SurfaceRoute struct {
	Method           string   `json:"method"`
	Template         string   `json:"template"`
	Count            int      `json:"count"`
	Statuses         []int    `json:"statuses,omitempty"`
	ContentTypes     []string `json:"content_types,omitempty"`
	QueryParams      []string `json:"query_params,omitempty"`
	BodyParams       []string `json:"body_params,omitempty"`
	AuthHeaders      []string `json:"auth_headers,omitempty"`
	SampleID         string   `json:"sample_id"`
	Provenance       string   `json:"provenance"`
	Quarantined      bool     `json:"quarantined,omitempty"`
	QuarantineReason string   `json:"quarantine_reason,omitempty"`
}

// SurfaceSummary is the bounded read-only route inventory returned by Surface.
type SurfaceSummary struct {
	Host                    string         `json:"host"`
	Scanned                 int            `json:"scanned"`
	ScanTruncated           bool           `json:"scan_truncated,omitempty"`
	RouteCount              int            `json:"route_count"`
	QuarantinedRoutes       int            `json:"quarantined_routes,omitempty"`
	QuarantinedRouteDetails []SurfaceRoute `json:"quarantined_route_details,omitempty"`
	RouteTruncated          bool           `json:"route_truncated,omitempty"`
	Routes                  []SurfaceRoute `json:"routes"`
}

type surfaceAcc struct {
	method       string
	template     string
	count        int
	sampleID     string
	statuses     map[int]bool
	contentTypes map[string]bool
	queryParams  map[string]bool
	bodyParams   map[string]bool
	authHeaders  map[string]bool
}

// Surface aggregates up to surfaceScanLimit most recent recorded exchanges for
// host into deduplicated (method, url_template) route summaries. Read-only:
// sends no network requests and emits no header/parameter values.
func (t *Traffic) Surface(ctx context.Context, host string, limit int) (SurfaceSummary, error) {
	return t.surface(ctx, host, limit, nil)
}

// SurfaceForTasks is Surface restricted to exchanges captured by taskIDs.
func (t *Traffic) SurfaceForTasks(ctx context.Context, host string, limit int, taskIDs []int64) (SurfaceSummary, error) {
	return t.surface(ctx, host, limit, taskIDs)
}

func (t *Traffic) surface(ctx context.Context, host string, limit int, taskIDs []int64) (SurfaceSummary, error) {
	if strings.TrimSpace(host) == "" {
		return SurfaceSummary{}, errors.New("host is required: pass a bare host, host:port, or URL")
	}
	if t == nil || t.db == nil {
		return SurfaceSummary{}, errors.New("traffic store is not initialized")
	}
	hostName, port, err := normalizeSearchHost(host)
	if err != nil {
		return SurfaceSummary{}, err
	}
	if limit <= 0 {
		limit = surfaceDefaultLimit
	}
	if limit > surfaceMaxLimit {
		limit = surfaceMaxLimit
	}

	q := `SELECT e.id, COALESCE(e.task_id, ''), e.method, COALESCE(e.url_template, ''), e.url, e.status, COALESCE(e.content_type, ''),
COALESCE(b.req_head, ''), substr(b.req_body, 1, ?), COALESCE(b.resp_head, ''), substr(b.resp_body, 1, ?)
FROM exchanges e
LEFT JOIN exchange_bodies b ON b.id = e.id
WHERE lower(e.host) = ?`
	// Read at most surfaceMaxBodyParse+1 bytes in SQL so oversized inline bodies
	// are not transferred across the driver and still trip the <= limit check.
	args := []any{surfaceMaxBodyParse + 1, surfaceMaxBodyParse + 1, hostName}
	if port != "" {
		authority := net.JoinHostPort(hostName, port)
		var prefixes []string
		for _, scheme := range []string{"http", "https", "ws", "wss"} {
			prefixes = append(prefixes, scheme+"://"+authority)
		}
		bare := strings.TrimSuffix(authority, ":"+port)
		switch port {
		case "80":
			prefixes = append(prefixes, "http://"+bare, "ws://"+bare)
		case "443":
			prefixes = append(prefixes, "https://"+bare, "wss://"+bare)
		}
		var conds []string
		for _, p := range prefixes {
			conds = append(conds, `e.url LIKE ? OR e.url LIKE ? OR e.url LIKE ?`)
			args = append(args, p+"/%", p+"?%", p)
		}
		q += ` AND (` + strings.Join(conds, ` OR `) + `)`
	}
	if cond, taskArgs := taskFilterSQL("e.task_id", taskIDs); cond != "" {
		q += cond
		args = append(args, taskArgs...)
	}
	q += ` ORDER BY e.ts DESC, e.rowid DESC LIMIT ?`
	args = append(args, surfaceScanLimit+1)

	rows, err := t.db.QueryContext(ctx, q, args...)
	if err != nil {
		return SurfaceSummary{}, err
	}
	defer rows.Close()

	type routeKey struct {
		method   string
		template string
	}
	byRoute := make(map[routeKey]*surfaceAcc)
	deceptionRecords := make([]deceptionRecord, 0, 64)
	scanned := 0
	scanTruncated := false

	for rows.Next() {
		if scanned == surfaceScanLimit {
			scanTruncated = true
			break
		}
		var (
			id, taskID, method, tmpl, rawURL, ctype, reqHead, respHead string
			status                                                     int
			reqBody, respBody                                          []byte
		)
		if err := rows.Scan(&id, &taskID, &method, &tmpl, &rawURL, &status, &ctype, &reqHead, &reqBody, &respHead, &respBody); err != nil {
			return SurfaceSummary{}, err
		}
		scanned++
		method = strings.ToUpper(strings.TrimSpace(method))
		if method == "" {
			method = "GET"
		}
		tmpl = strings.TrimSpace(tmpl)
		if tmpl == "" {
			if u, perr := url.Parse(rawURL); perr == nil && u.Path != "" {
				tmpl = u.Path
			} else {
				tmpl = "/"
			}
		}
		key := routeKey{method: method, template: tmpl}
		acc := byRoute[key]
		if acc == nil {
			acc = &surfaceAcc{
				method:       method,
				template:     tmpl,
				sampleID:     id,
				statuses:     make(map[int]bool),
				contentTypes: make(map[string]bool),
				queryParams:  make(map[string]bool),
				bodyParams:   make(map[string]bool),
				authHeaders:  make(map[string]bool),
			}
			byRoute[key] = acc
		}
		acc.count++
		if status > 0 {
			acc.statuses[status] = true
		}
		if mime := shortContentType(ctype); mime != "" {
			acc.contentTypes[mime] = true
		}
		extractQueryParamNames(rawURL, acc.queryParams)
		reqCT := ""
		if reqHead != "" {
			_, headers := parseStoredRequestHead(reqHead)
			for _, h := range headers {
				ln := strings.ToLower(strings.TrimSpace(h.Name))
				switch ln {
				case "authorization", "cookie", "x-api-key":
					if strings.TrimSpace(h.Value) != "" {
						acc.authHeaders[ln] = true
					}
				case "content-type":
					reqCT = strings.ToLower(strings.TrimSpace(h.Value))
				}
			}
		}
		if len(reqBody) > 0 && len(reqBody) <= surfaceMaxBodyParse {
			extractBodyParamNames(reqCT, reqBody, acc.bodyParams)
		}
		respHeaders := []HARHeader(nil)
		if respHead != "" {
			_, _, respHeaders = parseStoredResponseHead(respHead)
		}
		respEncoding := ""
		for _, h := range respHeaders {
			if strings.EqualFold(strings.TrimSpace(h.Name), "content-encoding") {
				respEncoding = strings.TrimSpace(h.Value)
				break
			}
		}
		decodedResp := []byte(nil)
		if len(respBody) > 0 {
			decodedResp = decodeSignalBodyPrefix(respBody, respEncoding, surfaceMaxBodyParse)
		}
		deceptionRecords = append(deceptionRecords, deceptionRecord{
			ID: id, TaskID: taskID, Host: hostName, Method: method, Template: tmpl,
			URL: rawURL, Status: status, RespHeader: harHeadersToHTTP(respHeaders), RespBody: decodedResp,
		})
	}
	if err := rows.Err(); err != nil {
		return SurfaceSummary{}, err
	}

	deception := analyzeDeception(deceptionRecords)
	routes := make([]SurfaceRoute, 0, len(byRoute))
	for _, acc := range byRoute {
		cp := deceptionCanonicalPath(acc.template)
		prov := deception.Provenance[cp]
		if prov == "" {
			prov = RouteProvenanceActive
		}
		reason := deception.Quarantined[cp]
		routes = append(routes, SurfaceRoute{
			Method:           acc.method,
			Template:         acc.template,
			Count:            acc.count,
			Statuses:         sortedInts(acc.statuses),
			ContentTypes:     sortedCappedStrings(acc.contentTypes, 8),
			QueryParams:      sortedCappedStrings(acc.queryParams, surfaceMaxParams),
			BodyParams:       sortedCappedStrings(acc.bodyParams, surfaceMaxParams),
			AuthHeaders:      sortedCappedStrings(acc.authHeaders, 8),
			SampleID:         acc.sampleID,
			Provenance:       string(prov),
			Quarantined:      reason != "",
			QuarantineReason: reason,
		})
	}
	sort.Slice(routes, func(i, j int) bool {
		if routes[i].Quarantined != routes[j].Quarantined {
			return !routes[i].Quarantined
		}
		if routes[i].Count != routes[j].Count {
			return routes[i].Count > routes[j].Count
		}
		if routes[i].Template != routes[j].Template {
			return routes[i].Template < routes[j].Template
		}
		return routes[i].Method < routes[j].Method
	})

	routeCount := len(routes)
	quarantinedRoutes := 0
	for _, r := range routes {
		if r.Quarantined {
			quarantinedRoutes++
		}
	}
	routeTruncated := false
	var quarantinedDetails []SurfaceRoute
	if len(routes) > limit {
		for _, r := range routes[limit:] {
			if r.Quarantined {
				quarantinedDetails = append(quarantinedDetails, r)
			}
		}
		routes = routes[:limit]
		routeTruncated = true
	}
	displayHost := hostName
	if port != "" {
		displayHost = net.JoinHostPort(hostName, port)
	}
	return SurfaceSummary{
		Host:                    displayHost,
		Scanned:                 scanned,
		ScanTruncated:           scanTruncated,
		RouteCount:              routeCount,
		QuarantinedRoutes:       quarantinedRoutes,
		QuarantinedRouteDetails: quarantinedDetails,
		RouteTruncated:          routeTruncated,
		Routes:                  routes,
	}, nil
}

func shortContentType(raw string) string {
	mime, _, _ := strings.Cut(strings.ToLower(strings.TrimSpace(raw)), ";")
	return strings.TrimSpace(mime)
}

func addParamName(dst map[string]bool, name string) {
	if len(dst) >= surfaceMaxParams {
		return
	}
	name = strings.TrimSpace(name)
	if name == "" {
		return
	}
	if len(name) > surfaceMaxParamLen {
		name = truncateUTF8([]byte(name), surfaceMaxParamLen)
	}
	dst[name] = true
}

func extractQueryParamNames(rawURL string, dst map[string]bool) {
	u, err := url.Parse(rawURL)
	if err != nil || u.RawQuery == "" {
		return
	}
	vals, _ := url.ParseQuery(u.RawQuery)
	for k := range vals {
		addParamName(dst, k)
	}
}

func extractBodyParamNames(contentType string, body []byte, dst map[string]bool) {
	switch {
	case strings.Contains(contentType, "json"):
		var obj map[string]json.RawMessage
		if json.Unmarshal(body, &obj) == nil {
			for k := range obj {
				addParamName(dst, k)
			}
		}
	case strings.Contains(contentType, "application/x-www-form-urlencoded"):
		vals, _ := url.ParseQuery(string(body))
		for k := range vals {
			addParamName(dst, k)
		}
	}
}

func sortedInts(m map[int]bool) []int {
	if len(m) == 0 {
		return nil
	}
	out := make([]int, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}

func sortedCappedStrings(m map[string]bool, capN int) []string {
	if len(m) == 0 {
		return nil
	}
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	slices.Sort(out)
	if len(out) > capN {
		out = out[:capN]
	}
	return out
}

func (t *Traffic) surfaceTool(scope TaskScope) actool.CoreTool {
	return actool.Build(actool.Spec{
		Name: "traffic_surface",
		Description: "Summarize already-recorded HTTP traffic for a host grouped by (method, url_template). " +
			"Returns deduplicated routes, hit counts, HTTP status codes, content types, query/body parameter names, " +
			"observed auth header names (Authorization, Cookie, X-API-Key), and a sample exchange ID per route. " +
			"Read-only: sends no network requests and never returns parameter, cookie, or credential values.",
		Schema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"host":  map[string]any{"type": "string", "description": "Filter by host (required; bare host, host:port, or full URL)"},
				"limit": map[string]any{"type": "integer", "description": "Maximum number of routes to return (default 50, max 200)"},
			},
			"required": []any{"host"},
		},
		ReadOnly: func(json.RawMessage) bool { return true },
		Permissions: func(context.Context, json.RawMessage, permission.Context) permission.Decision {
			return permission.Allowed()
		},
		Run: func(ctx context.Context, in json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			var args struct {
				Host  string `json:"host"`
				Limit int    `json:"limit"`
			}
			if err := json.Unmarshal(in, &args); err != nil {
				return actool.Errorf("decode arguments: " + err.Error()), nil
			}
			taskIDs, err := t.scopeTaskIDs(scope, ctx)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			summary, err := t.SurfaceForTasks(ctx, args.Host, args.Limit, taskIDs)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if len(summary.Routes) == 0 {
				return actool.Text(fmt.Sprintf("No recorded traffic for host %s.", summary.Host)), nil
			}
			raw, _ := json.Marshal(summary)
			return actool.Text(string(raw)), nil
		},
	})
}
