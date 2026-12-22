package agent

import (
	"encoding/json"
	"net"
	"net/url"
	"strconv"
	"strings"
)

const (
	wireCoverageMaxDepth  = 8
	wireCoverageMaxRoutes = 2048
	wireCoverageMaxVhosts = 1024
)

// WireRouteCoverage is one HTTP route a recorded RawHTTP/RaceHTTP call sent.
type WireRouteCoverage struct {
	Method string
	Host   string
	Path   string
}

// WireVhostObservation ties a tested virtual host to the pinned target
// authority that request actually connected to. Two assets exposing the same
// virtual host must not consume each other's lead.
type WireVhostObservation struct {
	Vhost string
	Asset string
}

// WireCallCoverage is the routing information extracted from one recorded
// RawHTTP/RaceHTTP tool call. It is used only to decide whether a passive
// causal lead was already exercised; no value is ever rendered as an
// instruction outside the planner's data envelope.
type WireCallCoverage struct {
	Tool              string
	Routes            []WireRouteCoverage
	Vhosts            []string
	VhostObservations []WireVhostObservation
}

type wireCoverageHeader struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

type wireCoveragePart struct {
	Method          string               `json:"method"`
	URL             string               `json:"url"`
	Headers         []wireCoverageHeader `json:"headers"`
	RawWire         string               `json:"raw_wire"`
	Requests        []wireCoveragePart   `json:"requests"`
	DesyncProbe     *wireCoverageDesync  `json:"desync_probe"`
	WAFDifferential *wireCoverageWAF     `json:"waf_differential"`
}

type wireCoverageWAF struct {
	BenignBaseline *wireCoveragePart `json:"benign_baseline"`
	BlockedProbe   *wireCoveragePart `json:"blocked_probe"`
}

type wireCoverageDesync struct {
	Carrier      *wireCoveragePart `json:"carrier"`
	Smuggled     *wireCoveragePart `json:"smuggled"`
	Follower     *wireCoveragePart `json:"follower"`
	SmuggledHost string            `json:"smuggled_host"`
}

type wireCoverageRace struct {
	Requests      []wireCoveragePart `json:"requests"`
	Single        *wireCoveragePart  `json:"single"`
	BetweenRounds *wireCoveragePart  `json:"between_rounds"`
}

func stripWireToolPrefix(tool, raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" || strings.HasPrefix(raw, "{") || strings.HasPrefix(raw, "[") {
		return raw
	}
	t := strings.TrimSpace(tool)
	if t != "" && len(raw) >= len(t) && strings.EqualFold(raw[:len(t)], t) {
		return strings.TrimSpace(raw[len(t):])
	}
	return raw
}

// ParseWireCallCoverage parses the JSON input recorded for a RawHTTP or
// RaceHTTP tool call. Summary-only activity rows carry the tool name as a
// prefix, which is stripped before parsing. Malformed or unsupported input
// yields an empty coverage value rather than an error.
func ParseWireCallCoverage(tool, input string) WireCallCoverage {
	out := WireCallCoverage{Tool: strings.TrimSpace(tool)}
	raw := stripWireToolPrefix(tool, input)
	if raw == "" {
		return out
	}
	switch {
	case strings.EqualFold(strings.TrimSpace(tool), "RaceHTTP"):
		var root wireCoverageRace
		if json.Unmarshal([]byte(raw), &root) != nil {
			return out
		}
		for i := range root.Requests {
			parseWireCoverageLeaf(root.Requests[i], nil, 0, "", "", &out)
		}
		if root.Single != nil {
			parseWireCoverageLeaf(*root.Single, nil, 0, "", "", &out)
		}
		if root.BetweenRounds != nil {
			parseWireCoverageLeaf(*root.BetweenRounds, nil, 0, "", "", &out)
		}
	case strings.EqualFold(strings.TrimSpace(tool), "RawHTTP"):
		var root wireCoveragePart
		if json.Unmarshal([]byte(raw), &root) != nil {
			return out
		}
		parseWireCoveragePart(root, nil, 0, "", "", &out)
	default:
		var root wireCoveragePart
		if json.Unmarshal([]byte(raw), &root) == nil &&
			(root.URL != "" || root.Method != "" || root.RawWire != "" || len(root.Requests) > 0 || root.DesyncProbe != nil || root.WAFDifferential != nil) {
			parseWireCoveragePart(root, nil, 0, "", "", &out)
			return out
		}
		var race wireCoverageRace
		if json.Unmarshal([]byte(raw), &race) == nil {
			for i := range race.Requests {
				parseWireCoverageLeaf(race.Requests[i], nil, 0, "", "", &out)
			}
			if race.Single != nil {
				parseWireCoverageLeaf(*race.Single, nil, 0, "", "", &out)
			}
			if race.BetweenRounds != nil {
				parseWireCoverageLeaf(*race.BetweenRounds, nil, 0, "", "", &out)
			}
		}
	}
	return out
}

// ParseExecutedWireCallCoverage keeps only the coverage of a wire call that
// actually executed. A successful tool result proves every compiled request
// executed. A failed or partial result contributes only the routes/vhosts
// whose per-request exchange IDs were recorded; rejected, hook-blocked or
// unsent requests contribute nothing.
func ParseExecutedWireCallCoverage(tool, input, result string, isError bool) WireCallCoverage {
	out := WireCallCoverage{Tool: strings.TrimSpace(tool)}
	if !isError {
		return ParseWireCallCoverage(tool, input)
	}
	rawInput := stripWireToolPrefix(tool, input)
	rawResult := stripWireToolPrefix(tool, result)
	if rawInput == "" || rawResult == "" {
		return out
	}
	switch {
	case strings.EqualFold(strings.TrimSpace(tool), "RaceHTTP"):
		var root wireCoverageRace
		if json.Unmarshal([]byte(rawInput), &root) != nil {
			return out
		}
		var rr struct {
			Attempts []struct {
				ExchangeID string `json:"exchange_id"`
			} `json:"attempts"`
			BetweenAttempts []struct {
				ExchangeID string `json:"exchange_id"`
			} `json:"between_attempts"`
		}
		if json.Unmarshal([]byte(rawResult), &rr) != nil {
			return out
		}
		if len(root.Requests) > 0 {
			for i, attempt := range rr.Attempts {
				if strings.TrimSpace(attempt.ExchangeID) == "" {
					continue
				}
				parseWireCoverageLeaf(root.Requests[i%len(root.Requests)], nil, 0, "", "", &out)
			}
		} else if root.Single != nil {
			for _, attempt := range rr.Attempts {
				if strings.TrimSpace(attempt.ExchangeID) != "" {
					parseWireCoverageLeaf(*root.Single, nil, 0, "", "", &out)
					break
				}
			}
		}
		if root.BetweenRounds != nil {
			for _, attempt := range rr.BetweenAttempts {
				if strings.TrimSpace(attempt.ExchangeID) != "" {
					parseWireCoverageLeaf(*root.BetweenRounds, nil, 0, "", "", &out)
					break
				}
			}
		}
	case strings.EqualFold(strings.TrimSpace(tool), "RawHTTP"):
		var root wireCoveragePart
		if json.Unmarshal([]byte(rawInput), &root) != nil {
			return out
		}
		if root.DesyncProbe != nil {
			parseExecutedRawDesync(&root, rawResult, &out)
			return out
		}
		if root.WAFDifferential != nil {
			parseExecutedRawWAF(&root, rawResult, &out)
			return out
		}
		if len(root.Requests) > 0 {
			var rr struct {
				Responses []struct {
					ExchangeID string `json:"exchange_id"`
				} `json:"responses"`
			}
			if json.Unmarshal([]byte(rawResult), &rr) != nil {
				return out
			}
			for i, response := range rr.Responses {
				if i >= len(root.Requests) || strings.TrimSpace(response.ExchangeID) == "" {
					continue
				}
				parseWireCoverageLeaf(root.Requests[i], nil, 0, "", "", &out)
			}
			return out
		}
		var rr struct {
			ExchangeID string `json:"exchange_id"`
		}
		if json.Unmarshal([]byte(rawResult), &rr) == nil && strings.TrimSpace(rr.ExchangeID) != "" {
			parseWireCoverageLeaf(root, nil, 0, "", "", &out)
		}
	default:
		return ParseWireCallCoverage(tool, input)
	}
	return out
}

func parseExecutedRawDesync(root *wireCoveragePart, rawResult string, out *WireCallCoverage) {
	if root == nil || root.DesyncProbe == nil || out == nil {
		return
	}
	var rr struct {
		Baseline struct {
			ExchangeID string `json:"exchange_id"`
		} `json:"baseline"`
		Variants []struct {
			CarrierExchangeID  string `json:"carrier_exchange_id"`
			SmuggledExchangeID string `json:"smuggled_exchange_id"`
			FollowerExchangeID string `json:"follower_exchange_id"`
		} `json:"variants"`
	}
	if json.Unmarshal([]byte(rawResult), &rr) != nil {
		return
	}
	d := root.DesyncProbe
	dbase := resolveWireCoverageURL(root.URL, nil)
	if d.Carrier != nil {
		if u := resolveWireCoverageURL(d.Carrier.URL, dbase); u != nil {
			dbase = u
		}
	}
	carrierAsset := wireURLAuthority(dbase)
	if strings.TrimSpace(rr.Baseline.ExchangeID) != "" && d.Follower != nil {
		parseWireCoverageLeaf(*d.Follower, dbase, 0, carrierAsset, "", out)
	}
	carrierRan, smuggledRan, followerRan := false, false, false
	for _, v := range rr.Variants {
		if strings.TrimSpace(v.CarrierExchangeID) != "" {
			carrierRan = true
		}
		if strings.TrimSpace(v.SmuggledExchangeID) != "" {
			smuggledRan = true
		}
		if strings.TrimSpace(v.FollowerExchangeID) != "" {
			followerRan = true
		}
	}
	if carrierRan && d.Carrier != nil {
		parseWireCoverageLeaf(*d.Carrier, dbase, 0, carrierAsset, "", out)
	}
	if smuggledRan && d.Smuggled != nil {
		parseWireCoverageLeaf(*d.Smuggled, dbase, 0, carrierAsset, d.SmuggledHost, out)
	}
	if followerRan && d.Follower != nil {
		parseWireCoverageLeaf(*d.Follower, dbase, 0, carrierAsset, "", out)
	}
}

func parseExecutedRawWAF(root *wireCoveragePart, rawResult string, out *WireCallCoverage) {
	if root == nil || root.WAFDifferential == nil || out == nil {
		return
	}
	var rr struct {
		Baseline struct {
			Status     int    `json:"status"`
			ExchangeID string `json:"exchange_id"`
		} `json:"baseline"`
		BlockedProbe struct {
			Status     int    `json:"status"`
			ExchangeID string `json:"exchange_id"`
		} `json:"blocked_probe"`
	}
	if json.Unmarshal([]byte(rawResult), &rr) != nil {
		return
	}
	w := root.WAFDifferential
	base := resolveWireCoverageURL(root.URL, nil)
	if w.BlockedProbe != nil {
		if u := resolveWireCoverageURL(w.BlockedProbe.URL, base); u != nil {
			base = u
		}
	}
	asset := wireURLAuthority(base)
	if strings.TrimSpace(rr.Baseline.ExchangeID) != "" && w.BenignBaseline != nil {
		parseWireCoverageLeaf(*w.BenignBaseline, base, 0, asset, "", out)
	}
	if strings.TrimSpace(rr.BlockedProbe.ExchangeID) != "" && w.BlockedProbe != nil {
		parseWireCoverageLeaf(*w.BlockedProbe, base, 0, asset, "", out)
	}
}

func resolveWireCoverageURL(raw string, base *url.URL) *url.URL {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil
	}
	u, err := url.Parse(raw)
	if err != nil {
		return nil
	}
	if !u.IsAbs() && base != nil {
		u = base.ResolveReference(u)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return nil
	}
	return u
}

// parseWireCoverageLeaf records one request leaf of a RawHTTP/RaceHTTP call.
// Execution ignores nested execution-mode fields on a leaf (requests,
// desync_probe, waf_differential), so coverage must not credit them either.
func parseWireCoverageLeaf(in wireCoveragePart, base *url.URL, depth int, pinnedAsset, overrideHost string, out *WireCallCoverage) {
	in.Requests = nil
	in.DesyncProbe = nil
	in.WAFDifferential = nil
	parseWireCoveragePart(in, base, depth, pinnedAsset, overrideHost, out)
}

func parseWireCoveragePart(in wireCoveragePart, base *url.URL, depth int, pinnedAsset, overrideHost string, out *WireCallCoverage) {
	if out == nil || depth > wireCoverageMaxDepth {
		return
	}
	if len(out.Routes) >= wireCoverageMaxRoutes && len(out.Vhosts) >= wireCoverageMaxVhosts {
		return
	}
	method := strings.ToUpper(strings.TrimSpace(in.Method))
	urlAuth, urlPath := "", "/"
	var resolved *url.URL
	if u := resolveWireCoverageURL(in.URL, base); u != nil {
		resolved = u
		if u.Host != "" {
			urlAuth = wireURLAuthority(u)
		}
		if p := u.EscapedPath(); p != "" {
			urlPath = p
		}
	}
	rawMethod, rawPath, rawHosts := "", "", []string(nil)
	rawMode := strings.TrimSpace(in.RawWire) != ""
	if rawMode {
		rawMethod, rawPath, rawHosts = parseRawWireCoverage(in.RawWire)
	}
	effectiveAsset := pinnedAsset
	if effectiveAsset == "" {
		effectiveAsset = urlAuth
	}
	if rawMethod != "" {
		method = rawMethod
	}
	if method == "" {
		method = "GET"
	}
	path := urlPath
	if rawPath != "" {
		path = rawPath
	}
	overrideAuth := canonicalWireAuthority(overrideHost)
	routeHost := ""
	if overrideAuth != "" {
		// The send path replaces every Host header (structured and raw_wire)
		// with smuggled_host, so decoy Host sources must not be recorded.
		addWireCoverageVhost(out, overrideAuth, effectiveAsset)
		routeHost = overrideAuth
	} else {
		if !rawMode {
			// BuildRequest ignores structured headers when raw_wire replaces them.
			for _, h := range in.Headers {
				if !strings.EqualFold(strings.TrimSpace(h.Name), "host") {
					continue
				}
				if auth := canonicalWireAuthority(h.Value); auth != "" {
					addWireCoverageVhost(out, auth, effectiveAsset)
				}
			}
		}
		for _, h := range rawHosts {
			addWireCoverageVhost(out, h, effectiveAsset)
		}
		if urlAuth != "" {
			addWireCoverageVhost(out, urlAuth, effectiveAsset)
		}
		routeHost = urlAuth
		if routeHost == "" && len(rawHosts) > 0 {
			routeHost = rawHosts[0]
		}
	}
	if routeHost != "" && path != "" {
		addWireCoverageRoute(out, WireRouteCoverage{Method: method, Host: routeHost, Path: path})
	}
	if d := in.DesyncProbe; d != nil {
		dbase := resolved
		if dbase == nil {
			dbase = base
		}
		if d.Carrier != nil {
			if u := resolveWireCoverageURL(d.Carrier.URL, dbase); u != nil {
				dbase = u
			}
		}
		carrierAsset := wireURLAuthority(dbase)
		if carrierAsset == "" {
			carrierAsset = pinnedAsset
		}
		if d.Carrier != nil {
			parseWireCoverageLeaf(*d.Carrier, dbase, depth+1, carrierAsset, "", out)
		}
		if d.Smuggled != nil {
			parseWireCoverageLeaf(*d.Smuggled, dbase, depth+1, carrierAsset, d.SmuggledHost, out)
		}
		if d.Follower != nil {
			parseWireCoverageLeaf(*d.Follower, dbase, depth+1, carrierAsset, "", out)
		}
	}
	if w := in.WAFDifferential; w != nil {
		wbase := resolved
		if wbase == nil {
			wbase = base
		}
		if w.BlockedProbe != nil {
			if u := resolveWireCoverageURL(w.BlockedProbe.URL, wbase); u != nil {
				wbase = u
			}
		}
		asset := wireURLAuthority(wbase)
		if asset == "" {
			asset = pinnedAsset
		}
		if w.BenignBaseline != nil {
			parseWireCoverageLeaf(*w.BenignBaseline, wbase, depth+1, asset, "", out)
		}
		if w.BlockedProbe != nil {
			parseWireCoverageLeaf(*w.BlockedProbe, wbase, depth+1, asset, "", out)
		}
	}
	for i := range in.Requests {
		parseWireCoverageLeaf(in.Requests[i], base, depth+1, pinnedAsset, "", out)
	}
}

func addWireCoverageRoute(out *WireCallCoverage, route WireRouteCoverage) {
	if out == nil || len(out.Routes) >= wireCoverageMaxRoutes || route.Host == "" || route.Path == "" {
		return
	}
	for _, have := range out.Routes {
		if have.Method == route.Method && wireAuthoritiesMatch(have.Host, route.Host) && have.Path == route.Path {
			return
		}
	}
	out.Routes = append(out.Routes, route)
}

func addWireCoverageVhost(out *WireCallCoverage, vhost, asset string) {
	auth := canonicalWireAuthority(vhost)
	if out == nil || auth == "" || len(out.Vhosts) >= wireCoverageMaxVhosts {
		return
	}
	seen := false
	for _, have := range out.Vhosts {
		if wireAuthoritiesMatch(have, auth) {
			seen = true
			break
		}
	}
	if !seen {
		out.Vhosts = append(out.Vhosts, auth)
	}
	assetAuth := canonicalWireAuthority(asset)
	if assetAuth == "" {
		assetAuth = auth
	}
	for _, have := range out.VhostObservations {
		if wireAuthoritiesMatch(have.Vhost, auth) && wireAuthoritiesMatch(have.Asset, assetAuth) {
			return
		}
	}
	out.VhostObservations = append(out.VhostObservations, WireVhostObservation{Vhost: auth, Asset: assetAuth})
}

func parseRawWireCoverage(raw string) (method, path string, hosts []string) {
	normalized := strings.ReplaceAll(raw, "\r\n", "\n")
	lines := strings.Split(normalized, "\n")
	if len(lines) == 0 {
		return "", "", nil
	}
	fields := strings.Fields(lines[0])
	if len(fields) >= 2 {
		method = strings.ToUpper(fields[0])
		path = fields[1]
		if u := resolveWireCoverageURL(path, nil); u != nil {
			if p := u.EscapedPath(); p != "" {
				path = p
			} else {
				path = "/"
			}
		}
	}
	for _, line := range lines[1:] {
		line = strings.TrimRight(line, "\r")
		if strings.TrimSpace(line) == "" {
			break
		}
		name, value, ok := strings.Cut(line, ":")
		if !ok || !strings.EqualFold(strings.TrimSpace(name), "host") {
			continue
		}
		if auth := canonicalWireAuthority(strings.TrimSpace(value)); auth != "" {
			hosts = append(hosts, auth)
		}
	}
	return method, path, hosts
}

func wireURLAuthority(u *url.URL) string {
	if u == nil {
		return ""
	}
	host := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(u.Hostname()), "."))
	if host == "" {
		return ""
	}
	port := strings.TrimSpace(u.Port())
	if port == "" {
		switch strings.ToLower(strings.TrimSpace(u.Scheme)) {
		case "https":
			port = "443"
		case "http":
			port = "80"
		default:
			return ""
		}
	}
	port = normalizeWirePort(port)
	if port == "" {
		return ""
	}
	return net.JoinHostPort(host, port)
}

func canonicalWireAuthority(raw string) string {
	s := strings.TrimSpace(raw)
	s = strings.Trim(s, "\"'<>")
	if s == "" || strings.ContainsAny(s, " \t\r\n/?#@") {
		return ""
	}
	if strings.Contains(s, "://") {
		u, err := url.Parse(s)
		if err != nil || u == nil || u.Host == "" {
			return ""
		}
		return wireURLAuthority(u)
	}
	host, port := wireSplitAuthority(s)
	if host == "" {
		return ""
	}
	if strings.Contains(host, ":") {
		if port != "" {
			return net.JoinHostPort(host, port)
		}
		return "[" + host + "]"
	}
	if port != "" {
		return host + ":" + port
	}
	return host
}

func normalizeWirePort(raw string) string {
	n, err := strconv.Atoi(strings.TrimSpace(raw))
	if err != nil || n <= 0 || n > 65535 {
		return ""
	}
	return strconv.Itoa(n)
}

func wireSplitAuthority(raw string) (host, port string) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", ""
	}
	if strings.HasPrefix(s, "[") {
		end := strings.IndexByte(s, ']')
		if end <= 1 {
			return "", ""
		}
		host = strings.ToLower(strings.TrimSuffix(s[1:end], "."))
		rest := s[end+1:]
		if rest != "" {
			if !strings.HasPrefix(rest, ":") {
				return "", ""
			}
			port = normalizeWirePort(rest[1:])
			if port == "" {
				return "", ""
			}
		}
		return host, port
	}
	if strings.Count(s, ":") == 1 {
		h, p, ok := strings.Cut(s, ":")
		if !ok {
			return "", ""
		}
		host = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(h), "."))
		port = normalizeWirePort(p)
		if host == "" || port == "" {
			return "", ""
		}
		return host, port
	}
	if strings.Contains(s, ":") {
		host = strings.ToLower(strings.TrimSuffix(s, "."))
		if net.ParseIP(host) == nil {
			return "", ""
		}
		return host, ""
	}
	return strings.ToLower(strings.TrimSuffix(s, ".")), ""
}

func wireAuthoritiesMatch(a, b string) bool {
	ah, ap := wireSplitAuthority(a)
	bh, bp := wireSplitAuthority(b)
	if ah == "" || bh == "" || ah != bh {
		return false
	}
	if ap == bp {
		return true
	}
	if ap == "" {
		return bp == "80" || bp == "443"
	}
	if bp == "" {
		return ap == "80" || ap == "443"
	}
	return false
}

func wireMethodsMatch(a, b string) bool {
	a = strings.ToUpper(strings.TrimSpace(a))
	b = strings.ToUpper(strings.TrimSpace(b))
	if a == "" || b == "" {
		return true
	}
	return a == b
}

func wirePathClean(raw string) string {
	s := strings.TrimSpace(raw)
	if i := strings.IndexAny(s, "?#"); i >= 0 {
		s = s[:i]
	}
	if s == "" {
		return "/"
	}
	return s
}

func wirePathMatchesTemplate(path, template string) bool {
	path = wirePathClean(path)
	template = wirePathClean(template)
	if path == template {
		return true
	}
	if decoded, err := url.PathUnescape(path); err == nil {
		path = decoded
	}
	if decoded, err := url.PathUnescape(template); err == nil {
		template = decoded
	}
	if path == template {
		return true
	}
	if !strings.Contains(template, "{") {
		return false
	}
	ts := strings.Split(strings.TrimPrefix(template, "/"), "/")
	ps := strings.Split(strings.TrimPrefix(path, "/"), "/")
	if len(ts) != len(ps) {
		return false
	}
	for i := range ts {
		if strings.HasPrefix(ts[i], "{") && strings.HasSuffix(ts[i], "}") {
			if ps[i] == "" {
				return false
			}
			continue
		}
		if ts[i] != ps[i] {
			return false
		}
	}
	return true
}

// CoversRoute reports whether the recorded wire call targeted the same host,
// HTTP method and path template.
func (c WireCallCoverage) CoversRoute(host, method, template string) bool {
	targetHost := canonicalWireAuthority(host)
	if targetHost == "" {
		return false
	}
	for _, route := range c.Routes {
		if !wireAuthoritiesMatch(route.Host, targetHost) {
			continue
		}
		if !wireMethodsMatch(route.Method, method) {
			continue
		}
		if wirePathMatchesTemplate(route.Path, template) {
			return true
		}
	}
	return false
}

// TestsVhost reports whether the recorded wire call used the candidate virtual
// host via smuggled_host, an explicit Host header, a raw_wire Host line or its
// request URL.
func (c WireCallCoverage) TestsVhost(vhost string) bool {
	target := canonicalWireAuthority(vhost)
	if target == "" {
		return false
	}
	for _, have := range c.Vhosts {
		if wireAuthoritiesMatch(have, target) {
			return true
		}
	}
	return false
}

// TestsVhostOnAsset reports whether the candidate virtual host was exercised
// through a request pinned to asset (the declared target authority).
func (c WireCallCoverage) TestsVhostOnAsset(vhost, asset string) bool {
	target := canonicalWireAuthority(vhost)
	wantAsset := canonicalWireAuthority(asset)
	if target == "" || wantAsset == "" {
		return false
	}
	for _, have := range c.VhostObservations {
		if wireAuthoritiesMatch(have.Vhost, target) && wireAuthoritiesMatch(have.Asset, wantAsset) {
			return true
		}
	}
	return false
}
