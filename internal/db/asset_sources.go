package db

// What the other tables know about routes and scripts: the endpoints of the JS monitor and
// of the hunts, the captured traffic.

import (
	"encoding/json"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/publicsuffix"
)

// AssetDomains returns a function that says which root domain a host belongs to: the
// nearest one that is stored, or the domain it was registered under.
func AssetDomains() (func(host string) (domain string, stored bool), error) {
	list, err := ListDomains()
	if err != nil {
		return nil, err
	}
	has := map[string]string{}
	for _, d := range list {
		has[strings.ToLower(d)] = d
	}
	type answer struct {
		domain string
		stored bool
	}
	known := map[string]answer{}
	return func(host string) (string, bool) {
		a, ok := known[host]
		if ok {
			return a.domain, a.stored
		}
		a.domain = host
		if d, err := publicsuffix.EffectiveTLDPlusOne(host); err == nil {
			a.domain = d
		}
		for _, d := range ParentDomains(host) {
			if has[d] != "" {
				a = answer{has[d], true}
				break
			}
		}
		known[host] = a
		return a.domain, a.stored
	}, nil
}

// domainsMu keeps a root domain from being deleted while rows that belong to it are written:
// they would stay for good, or the two would wait for each other.
var domainsMu sync.RWMutex

// HoldDomains is AssetDomains, and nobody deletes a domain until release is called.
func HoldDomains() (domainOf func(host string) (domain string, stored bool), release func(), err error) {
	domainsMu.RLock()
	if domainOf, err = AssetDomains(); err != nil {
		domainsMu.RUnlock()
		return nil, nil, err
	}
	return domainOf, domainsMu.RUnlock, nil
}

// assetLateRows is how many rows before the last known one are read again: of two writers
// the one with the lower id may be the later one.
const assetLateRows = 100

// CollectJSEndpoints stores the routes in the next rows of js_endpoints after an id, and the
// scripts they were found in. It returns the last id, or the same one when there is no more.
// The rows of a domain that was deleted are still there, and stay out.
func CollectJSEndpoints(after int64) (last int64, err error) {
	c, err := ensureAssetTables()
	if err != nil {
		return after, err
	}
	domainOf, release, err := HoldDomains()
	if err != nil {
		return after, err
	}
	defer release()
	last = after
	var routes []AssetRoute
	err = c.query(`SELECT id, domain, endpoint, COALESCE(source_js, ''), COALESCE(EXTRACT(EPOCH FROM first_seen_at::timestamptz)::bigint, 0) FROM js_endpoints WHERE id > ? ORDER BY id LIMIT 600`, func(r rowScanner) error {
		var domain, endpoint, script string
		var seen int64
		if err := r.Scan(&last, &domain, &endpoint, &script, &seen); err != nil {
			return err
		}
		if _, stored := domainOf(strings.ToLower(domain)); stored {
			routes = append(routes, scriptRoutes(domainOf, domain, script, seen, endpoint)...)
		}
		return nil
	}, after-assetLateRows)
	if err != nil || last <= after {
		return after, err
	}
	return last, SaveAssetRoutes(routes)
}

// scriptRoutes returns the script and the routes that were found in it. For what a hunt
// reported, script is the word hunt and the method of the request.
func scriptRoutes(domainOf func(string) (string, bool), domain, script string, seen int64, endpoints ...string) (routes []AssetRoute) {
	domain = strings.ToLower(domain)
	source, origin := "js", "https://"+domain
	add := func(address, method string) (r AssetRoute, ok bool) {
		if r, ok = NewAssetRoute(address, method, nil); !ok {
			return r, false
		}
		if r.Domain, ok = domainOf(r.Host); !ok && r.Host != domain && !strings.HasSuffix(r.Host, "."+domain) {
			return r, false // somebody else's
		}
		r.Source, r.Seen = source, seen
		routes = append(routes, r)
		return r, true
	}
	method, hunt := strings.CutPrefix(script, "hunt ")
	if hunt {
		source = "hunt"
	} else {
		method = ""
		if _, ok := add(script, ""); ok {
			u, _ := url.Parse(script)
			origin = u.Scheme + "://" + u.Host
		}
	}
	for _, e := range endpoints {
		switch {
		case strings.HasPrefix(e, "//"):
			e = "https:" + e
		case strings.HasPrefix(e, "/"):
			e = origin + e
		}
		add(e, method)
	}
	return routes
}

// saveScriptFile stores a file of the JS monitor and the routes in it.
func saveScriptFile(f JSMonitorFile) error {
	domainOf, err := AssetDomains()
	if err != nil {
		return err
	}
	var endpoints []string
	_ = json.Unmarshal([]byte(f.Endpoints), &endpoints)
	return SaveAssetRoutes(scriptRoutes(domainOf, f.Domain, f.URL, time.Now().Unix(), endpoints...))
}

// CollectTraffic stores the routes of the next captured requests after an id, and returns
// the last id like CollectJSEndpoints. Up to the id again they were read once before.
func CollectTraffic(after, again int64) (last int64, err error) {
	domainOf, release, err := HoldDomains()
	if err != nil {
		return after, err
	}
	defer release()
	routes, last, err := trafficRoutes(domainOf, max(after, again), `id > ?`, after-assetLateRows)
	if err != nil || last <= after {
		return after, err
	}
	return last, SaveAssetRoutes(routes)
}

// CollectScanTraffic goes once more through the captured requests of a scan up to an id: the
// scan was made private after they were read, or is private no longer. It returns whether
// there were any.
func CollectScanTraffic(scanID string, private bool, upTo int64) (found bool, err error) {
	domainOf, release, err := HoldDomains()
	if err != nil {
		return false, err
	}
	defer release()
	again := upTo
	if private {
		again = 0 // all have to go
	}
	for after := int64(0); ; found = true {
		routes, last, err := trafficRoutes(domainOf, again, `scan_id = ? AND id <= ? AND id > ?`, scanID, upTo, after)
		if err != nil || last == 0 {
			return found, err
		}
		if private {
			err = HideAssetRoutes(routes)
		} else {
			err = SaveAssetRoutes(routes)
		}
		if err != nil {
			return found, err
		}
		after = last
	}
}

// trafficRoutes returns the routes of the first 200 captured requests that where finds, and
// the last id, 0 when there is none. The proxy records whatever goes through it, so only
// requests to a stored domain or for a program count. Up to the id again they were read
// before, and only a stored domain counts: the others may have been deleted since.
func trafficRoutes(domainOf func(string) (string, bool), again int64, where string, args ...any) (routes []AssetRoute, last int64, err error) {
	c, err := capturedTrafficDB()
	if err != nil {
		return nil, 0, err
	}
	private, err := PrivateScanIDs()
	if err != nil {
		return nil, 0, err
	}
	err = c.query(`SELECT id, created_at, method, url, req_headers, req_body, scan_id, program FROM captured_traffic WHERE `+where+` ORDER BY id LIMIT 200`, func(r rowScanner) error {
		var e CapturedExchange
		var headers string
		if err := r.Scan(&last, &e.CreatedAt, &e.Method, &e.URL, &headers, &e.ReqBody, &e.ScanID, &e.Program); err != nil {
			return err
		}
		contentType := ""
		for name, values := range decodeHeaders(headers) {
			if strings.EqualFold(name, "Content-Type") {
				contentType = strings.ToLower(strings.Join(values, ""))
			}
		}
		route, ok := NewAssetRoute(e.URL, e.Method, bodyParams(contentType, e.ReqBody))
		domain, stored := domainOf(route.Host)
		if ok && (stored || e.Program != "" && last > again) {
			route.Domain, route.Source, route.Private, route.Seen = domain, "traffic", private[e.ScanID], e.CreatedAt
			routes = append(routes, route)
		}
		return nil
	}, args...)
	return routes, last, err
}

var formName = regexp.MustCompile(`(?i)content-disposition:[^\r\n]*?[; ]name="([^"\r\n]*)"`)

// bodyParams returns the names of the parameters in the body of a request.
func bodyParams(contentType, body string) (names []string) {
	switch {
	case strings.Contains(contentType, "form-urlencoded"):
		for part := range strings.SplitSeq(body, "&") {
			name, _, _ := strings.Cut(part, "=")
			names = append(names, name)
		}
	case strings.Contains(contentType, "form-data"):
		for _, m := range formName.FindAllStringSubmatch(body, 100) {
			names = append(names, m[1])
		}
	case strings.Contains(contentType, "json"):
		d := json.NewDecoder(strings.NewReader(body)) // the end of a long body is not stored
		if t, _ := d.Token(); t != json.Delim('{') {
			return nil
		}
		for d.More() {
			name, _ := d.Token()
			s, ok := name.(string)
			if !ok {
				break
			}
			names = append(names, s)
			var value json.RawMessage
			if d.Decode(&value) != nil {
				break
			}
		}
	}
	return names
}
