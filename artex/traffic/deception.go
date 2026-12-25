package traffic

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"path"
	"regexp"
	"sort"
	"strings"

	"github.com/Autumn-27/artex/db"
	"golang.org/x/net/html"
)

// RouteProvenance classifies where a route/path hint came from in a recorded
// response. Public visible links/forms/scripts/headers/API specs are
// active_or_rendered; vectors that a human browser does not render (HTML
// comments, hidden elements, templates and non-navigation head links) are
// unrendered_only until the same path is also seen through an active vector.
type RouteProvenance string

const (
	RouteProvenanceActive     RouteProvenance = "active_or_rendered"
	RouteProvenanceUnrendered RouteProvenance = "unrendered_only"
)

// RouteHint is one redacted path hint extracted from a response.
type RouteHint struct {
	Path       string          `json:"path"`
	Provenance RouteProvenance `json:"provenance"`
	host       string          // absolute URL authority, "" for relative/local hints
	identity   string          // unredacted template path used only for route matching
}

var (
	deceptionHiddenStyleRe = regexp.MustCompile(`(?i)(?:^|;)\s*(?:display\s*:\s*none|visibility\s*:\s*hidden)(?:\s*!important)?\s*(?:;|$)`)
	deceptionPathTokenRe   = regexp.MustCompile(`(?:^|[\s"'` + "`" + `(<={,:])(/[A-Za-z0-9._-][A-Za-z0-9._~/-]{0,199})`)
	deceptionJSPathRe      = regexp.MustCompile(`["'` + "`" + `](/[A-Za-z0-9._~!$&()*+,;=:@%{}?/-]{1,199})["'` + "`" + `]`)
	deceptionStaticExt     = map[string]bool{
		".css": true, ".js": true, ".mjs": true, ".map": true, ".json": true,
		".png": true, ".jpg": true, ".jpeg": true, ".gif": true, ".svg": true,
		".ico": true, ".webp": true, ".avif": true, ".woff": true, ".woff2": true,
		".ttf": true, ".eot": true, ".otf": true, ".mp4": true, ".webm": true,
		".mp3": true, ".wav": true, ".pdf": true,
	}
	deceptionUnrenderedLinkRels = map[string]bool{
		"alternate": true, "prefetch": true, "prerender": true,
		"next": true, "prev": true, "modulepreload": true,
	}
	// decoyFingerprintHeaders are the recurring upstream headers that identify
	// a real backend response. A static front proxy mock usually drops them.
	decoyFingerprintHeaders = []string{
		"server", "set-cookie", "x-powered-by", "x-request-id",
		"x-correlation-id", "x-trace-id", "content-security-policy",
	}
)

// ExtractDeceptionRouteHints passively extracts path hints from one HTTP
// response body and headers with their rendering provenance. It never returns
// raw query values or credentials; Path is redacted for display while the
// unredacted route identity stays internal for matching.
func ExtractDeceptionRouteHints(body []byte, headers http.Header) []RouteHint {
	return extractDeceptionRouteHintsAt(body, headers, nil)
}

// ExtractDeceptionRouteHintsAt is ExtractDeceptionRouteHints with a response
// URL used to resolve relative references before path canonicalization.
func ExtractDeceptionRouteHintsAt(body []byte, headers http.Header, responseURL string) []RouteHint {
	var base *url.URL
	if strings.TrimSpace(responseURL) != "" {
		base, _ = url.Parse(strings.TrimSpace(responseURL))
	}
	return extractDeceptionRouteHintsAt(body, headers, base)
}

func extractDeceptionRouteHintsAt(body []byte, headers http.Header, base *url.URL) []RouteHint {
	hints := map[string]RouteHint{}
	add := func(raw string, prov RouteProvenance) {
		clean, host, ok := deceptionResolveHint(raw, base)
		if !ok {
			return
		}
		identity := db.TemplatePath(scriptHoleRe.ReplaceAllString(clean, "0"))
		if identity == "" {
			return
		}
		key := identity + "\x00" + host
		prev, exists := hints[key]
		if exists && prev.Provenance == RouteProvenanceActive && prov != RouteProvenanceActive {
			return
		}
		hints[key] = RouteHint{
			Path:       redactDeceptionPath(clean),
			Provenance: prov,
			host:       host,
			identity:   identity,
		}
	}
	if headers != nil {
		for name, values := range headers {
			switch strings.ToLower(strings.TrimSpace(name)) {
			case "location", "content-location":
				for _, v := range values {
					add(v, RouteProvenanceActive)
				}
			}
		}
	}
	if len(body) == 0 {
		return sortedRouteHints(hints)
	}
	text := strings.ToValidUTF8(string(body), "?")
	lower := strings.ToLower(text)
	contentType := ""
	if headers != nil {
		for name, values := range headers {
			if strings.EqualFold(name, "content-type") && len(values) > 0 {
				contentType = strings.ToLower(values[0])
				break
			}
		}
	}
	isHTML := strings.Contains(contentType, "html") || strings.Contains(contentType, "xhtml") ||
		(contentType == "" && (strings.Contains(lower, "<html") || strings.Contains(lower, "<head") || strings.Contains(lower, "<body") || strings.Contains(lower, "<!doctype")))
	if isHTML {
		doc, err := html.Parse(bytes.NewReader([]byte(text)))
		if err == nil && doc != nil {
			deceptionWalkHTML(doc, deceptionHTMLContext{}, add)
		} else {
			deceptionExtractCommentsFallback(text, add)
		}
		isJS := strings.Contains(contentType, "javascript") || strings.Contains(contentType, "ecmascript")
		if isJS {
			for _, m := range deceptionJSPathRe.FindAllStringSubmatch(text, -1) {
				if len(m) == 2 {
					add(m[1], RouteProvenanceActive)
				}
			}
		}
	} else if strings.Contains(contentType, "javascript") || strings.Contains(contentType, "ecmascript") {
		for _, m := range deceptionJSPathRe.FindAllStringSubmatch(text, -1) {
			if len(m) == 2 {
				add(m[1], RouteProvenanceActive)
			}
		}
	} else if strings.Contains(contentType, "json") || looksLikeJSONObject(text) {
		deceptionExtractJSONPaths(text, add)
	}
	return sortedRouteHints(hints)
}

type deceptionHTMLContext struct {
	hidden   bool
	template bool
	inHead   bool
	inScript bool
}

func deceptionWalkHTML(n *html.Node, ctx deceptionHTMLContext, add func(string, RouteProvenance)) {
	if n == nil {
		return
	}
	switch n.Type {
	case html.DocumentNode:
		for c := n.FirstChild; c != nil; c = c.NextSibling {
			deceptionWalkHTML(c, ctx, add)
		}
	case html.ElementNode:
		tag := strings.ToLower(strings.TrimSpace(n.Data))
		attrs := map[string]string{}
		rel := ""
		for _, a := range n.Attr {
			k := strings.ToLower(strings.TrimSpace(a.Key))
			if k == "" {
				continue
			}
			attrs[k] = a.Val
			if k == "rel" {
				rel += " " + strings.ToLower(a.Val)
			}
		}
		_, hasHidden := attrs["hidden"]
		ariaHidden := strings.EqualFold(strings.TrimSpace(attrs["aria-hidden"]), "true")
		styleHidden := deceptionHiddenStyleRe.MatchString(attrs["style"])
		hidden := ctx.hidden || hasHidden || ariaHidden || styleHidden
		template := ctx.template || tag == "template"
		inHead := ctx.inHead || tag == "head"
		if hidden || template {
			for _, v := range attrs {
				for _, p := range deceptionPathTokens(v) {
					add(p, RouteProvenanceUnrendered)
				}
			}
		}
		switch tag {
		case "a":
			if href := strings.TrimSpace(attrs["href"]); href != "" {
				prov := RouteProvenanceActive
				if hidden || template {
					prov = RouteProvenanceUnrendered
				}
				add(href, prov)
			}
		case "form":
			if action := strings.TrimSpace(attrs["action"]); action != "" {
				prov := RouteProvenanceActive
				if hidden || template {
					prov = RouteProvenanceUnrendered
				}
				add(action, prov)
			}
		case "script":
			if src := strings.TrimSpace(attrs["src"]); src != "" && !template {
				add(src, RouteProvenanceActive)
			}
		case "link":
			if inHead && deceptionUnrenderedLinkRel(rel) {
				if href := strings.TrimSpace(attrs["href"]); href != "" && !deceptionStaticAssetPath(href) {
					add(href, RouteProvenanceUnrendered)
				}
			}
		}
		nextCtx := deceptionHTMLContext{
			hidden:   hidden,
			template: template,
			inHead:   inHead,
			inScript: ctx.inScript || tag == "script",
		}
		for c := n.FirstChild; c != nil; c = c.NextSibling {
			deceptionWalkHTML(c, nextCtx, add)
		}
	case html.TextNode:
		if ctx.inScript && !ctx.template {
			for _, m := range deceptionJSPathRe.FindAllStringSubmatch(n.Data, -1) {
				if len(m) == 2 {
					add(m[1], RouteProvenanceActive)
				}
			}
		} else if ctx.hidden || ctx.template {
			for _, p := range deceptionPathTokens(n.Data) {
				add(p, RouteProvenanceUnrendered)
			}
		}
	case html.CommentNode:
		for _, p := range deceptionPathTokens(n.Data) {
			add(p, RouteProvenanceUnrendered)
		}
	}
}

func deceptionUnrenderedLinkRel(rel string) bool {
	for _, f := range strings.Fields(strings.ToLower(strings.TrimSpace(rel))) {
		if deceptionUnrenderedLinkRels[f] {
			return true
		}
	}
	return false
}

func deceptionStaticAssetPath(raw string) bool {
	p := deceptionNormalizeHintPath(raw)
	if p == "" {
		return false
	}
	ext := strings.ToLower(path.Ext(p))
	return deceptionStaticExt[ext]
}

func deceptionExtractCommentsFallback(text string, add func(string, RouteProvenance)) {
	re := regexp.MustCompile(`(?s)<!--(.*?)-->`)
	for _, m := range re.FindAllStringSubmatch(text, -1) {
		if len(m) == 2 {
			for _, p := range deceptionPathTokens(m[1]) {
				add(p, RouteProvenanceUnrendered)
			}
		}
	}
}

func looksLikeJSONObject(text string) bool {
	t := strings.TrimSpace(text)
	return strings.HasPrefix(t, "{") || strings.HasPrefix(t, "[")
}

func deceptionExtractJSONPaths(text string, add func(string, RouteProvenance)) {
	var root any
	if json.Unmarshal([]byte(text), &root) != nil {
		return
	}
	var walk func(any)
	walk = func(v any) {
		switch x := v.(type) {
		case map[string]any:
			for k, val := range x {
				if strings.HasPrefix(strings.TrimSpace(k), "/") {
					add(k, RouteProvenanceActive)
				}
				walk(val)
			}
		case []any:
			for _, item := range x {
				walk(item)
			}
		case string:
			s := strings.TrimSpace(x)
			if strings.HasPrefix(s, "/") && !deceptionStaticAssetPath(s) {
				add(s, RouteProvenanceActive)
			}
		}
	}
	walk(root)
}

func deceptionPathTokens(text string) []string {
	var out []string
	for _, m := range deceptionPathTokenRe.FindAllStringSubmatch(text, -1) {
		if len(m) == 2 {
			out = append(out, m[1])
		}
	}
	return out
}

func deceptionResolveHint(raw string, base *url.URL) (string, string, bool) {
	s := strings.TrimSpace(raw)
	s = strings.Trim(s, `"'`+"`")
	if s == "" || strings.HasPrefix(s, "#") {
		return "", "", false
	}
	lower := strings.ToLower(s)
	for _, prefix := range []string{"javascript:", "mailto:", "data:", "tel:", "about:", "blob:"} {
		if strings.HasPrefix(lower, prefix) {
			return "", "", false
		}
	}
	if strings.HasPrefix(s, "//") {
		return "", "", false
	}
	u, err := url.Parse(s)
	if err != nil {
		return "", "", false
	}
	if u.Scheme != "" && u.Scheme != "http" && u.Scheme != "https" {
		return "", "", false
	}
	host := ""
	p := u.Path
	if u.IsAbs() {
		host = strings.ToLower(strings.TrimSpace(u.Host))
	} else if base != nil {
		resolved := base.ResolveReference(u)
		if resolved != nil {
			p = resolved.Path
		}
	} else if !strings.HasPrefix(s, "/") {
		p = u.Path
	}
	if u.Host != "" && !u.IsAbs() {
		host = strings.ToLower(strings.TrimSpace(u.Host))
	}
	if p == "" {
		return "", "", false
	}
	p = strings.ToValidUTF8(p, "?")
	if strings.ContainsAny(p, "\r\n\t ") {
		return "", "", false
	}
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	if len(p) > 512 {
		p = p[:512]
	}
	clean := path.Clean(p)
	if clean == "." || clean == "" {
		clean = "/"
	}
	if !strings.HasPrefix(clean, "/") {
		clean = "/" + clean
	}
	return clean, host, true
}

func deceptionNormalizeHintPath(raw string) string {
	clean, _, ok := deceptionResolveHint(raw, nil)
	if !ok {
		return ""
	}
	return clean
}

// redactDeceptionPath masks the path segments that carry a credential. A
// segment is one when it names one itself, or when the segment before it is a
// label that announces one: a reset token, an invitation, a magic link and a
// verification code all sit at /<label>/<value>, and the value is the
// credential. sanitizeSignalPathSegment applies the same rule to a signal
// template, so the two paths that leave the package agree on what a credential
// is; only the label set is shared, because a route hint is a path, not prose.
func redactDeceptionPath(p string) string {
	parts := strings.Split(p, "/")
	prevLabel := ""
	for i, seg := range parts {
		if seg == "" {
			prevLabel = ""
			continue
		}
		// The label keeps announcing a value even when the label itself is
		// masked: /api/v1/token/<value> masks "token" as a key name and the
		// value that follows it is the credential.
		label := normalizeSegmentLabel(seg)
		if hasSensitiveKeyName(seg) || looksLikeSecretKVSegment(seg) || matchesSecretValue(seg) || looksLikeJWTSegment(seg) {
			parts[i] = "[redacted]"
			prevLabel = label
			continue
		}
		if prevLabel != "" && sensitiveParentSegments[prevLabel] && len(seg) >= 6 && !benignSubRouteActions[strings.ToLower(seg)] {
			// The masked segment keeps announcing a value when its own name is a
			// label too: /invite/recovery/<value> masks "recovery", and the value
			// that follows it is still the credential the chain leads to.
			parts[i] = "[redacted]"
			prevLabel = label
			continue
		}
		prevLabel = label
	}
	return strings.Join(parts, "/")
}

func deceptionCanonicalPath(raw string) string {
	if !strings.Contains(raw, "://") && !strings.HasPrefix(raw, "/") {
		raw = "/" + strings.TrimSpace(raw)
	}
	clean, _, ok := deceptionResolveHint(raw, nil)
	if !ok || clean == "" {
		return ""
	}
	return db.TemplatePath(clean)
}

func sortedRouteHints(m map[string]RouteHint) []RouteHint {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := make([]RouteHint, 0, len(keys))
	for _, k := range keys {
		out = append(out, m[k])
	}
	return out
}

// deceptionRecord is one already-recorded exchange handed to the passive
// decoy analyzer.
type deceptionRecord struct {
	ID         string
	TaskID     string
	Host       string
	Method     string
	Template   string
	URL        string
	Status     int
	RespHeader http.Header
	RespBody   []byte
	Facts      honeypotFacts
}

type deceptionAnalysis struct {
	Provenance  map[string]RouteProvenance
	Quarantined map[string]string
	Signals     []PassiveSignal
	// Marks has every exchange, with why it proves nothing or "".
	Marks map[string]string
	// BaselineHosts records each authority whose scanned records supplied a
	// guessed-decoy baseline (at least guessedMinBaseline responses across
	// guessedMinRoutes confirmed routes with a non-empty header fingerprint).
	BaselineHosts map[string]bool
}

func harHeadersToHTTP(headers []HARHeader) http.Header {
	out := make(http.Header)
	for _, h := range headers {
		out.Add(h.Name, h.Value)
	}
	return out
}

func loweredHTTPHeaders(h http.Header) map[string][]string {
	out := map[string][]string{}
	for k, vals := range h {
		lk := strings.ToLower(strings.TrimSpace(k))
		for _, v := range vals {
			if strings.TrimSpace(v) != "" {
				out[lk] = append(out[lk], v)
			}
		}
	}
	return out
}

func deceptionRecordPath(rec deceptionRecord) string {
	tmpl := strings.TrimSpace(rec.Template)
	if tmpl == "" && strings.TrimSpace(rec.URL) != "" {
		if u, err := url.Parse(rec.URL); err == nil {
			tmpl = u.Path
		}
	}
	return deceptionCanonicalPath(tmpl)
}

func deceptionAddEdge(edges map[string]map[string]bool, parent, child string) {
	if parent == "" || child == "" || parent == child {
		return
	}
	m := edges[parent]
	if m == nil {
		m = map[string]bool{}
		edges[parent] = m
	}
	m[child] = true
}

// analyzeDeception classifies route provenance, detects static front-proxy
// decoys decoupled from an asset's recurring upstream response headers and
// hosts whose answers look generated, and returns task-scoped
// SUSPECTED_DECOY_TRAP and SUSPECTED_LLM_HONEYPOT signals plus quarantine markers.
// Provenance, graph edges and baseline state are isolated per (task, asset
// authority including effective port), so one task or port cannot promote or
// suppress another's routes.
func analyzeDeception(records []deceptionRecord) deceptionAnalysis {
	res := deceptionAnalysis{
		Provenance:    map[string]RouteProvenance{},
		Quarantined:   map[string]string{},
		Marks:         map[string]string{},
		BaselineHosts: map[string]bool{},
	}
	if len(records) == 0 {
		return res
	}
	groups := map[string][]deceptionRecord{}
	for _, rec := range records {
		key := strings.TrimSpace(rec.TaskID) + "\x00" + deceptionRecordAuthority(rec)
		groups[key] = append(groups[key], rec)
	}
	keys := make([]string, 0, len(groups))
	for k := range groups {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		prov, quar, sigs, hasBaseline := analyzeDeceptionGroup(groups[k], res.Marks)
		if hasBaseline {
			res.BaselineHosts[deceptionRecordAuthority(groups[k][0])] = true
		}
		for p, v := range prov {
			if prev, ok := res.Provenance[p]; !ok || v == RouteProvenanceActive || prev != RouteProvenanceActive {
				if v == RouteProvenanceActive || !ok {
					res.Provenance[p] = v
				}
			}
		}
		for p, reason := range quar {
			res.Quarantined[p] = reason
		}
		res.Signals = append(res.Signals, sigs...)
	}
	sort.SliceStable(res.Signals, func(i, j int) bool {
		if res.Signals[i].Host != res.Signals[j].Host {
			return res.Signals[i].Host < res.Signals[j].Host
		}
		return res.Signals[i].Template < res.Signals[j].Template
	})
	return res
}

func analyzeDeceptionGroup(records []deceptionRecord, marks map[string]string) (map[string]RouteProvenance, map[string]string, []PassiveSignal, bool) {
	prov := map[string]RouteProvenance{}
	quar := map[string]string{}
	if len(records) == 0 {
		return prov, quar, nil, false
	}
	active := map[string]bool{}
	unrendered := map[string]bool{}
	edges := map[string]map[string]bool{}
	recordPaths := make([]string, len(records))
	hintsByRecord := make([][]RouteHint, len(records))
	localAuthority := deceptionRecordAuthority(records[0])
	hostDisplay := strings.TrimSpace(records[0].Host)
	if hostDisplay == "" {
		hostDisplay = localAuthority
	}
	for i, rec := range records {
		cp := deceptionRecordPath(rec)
		recordPaths[i] = cp
		hints := ExtractDeceptionRouteHintsAt(rec.RespBody, rec.RespHeader, rec.URL)
		hintsByRecord[i] = hints
		for _, h := range hints {
			if !deceptionHintLocal(h.host, localAuthority) {
				continue
			}
			child := h.identity
			if child == "" {
				child = deceptionCanonicalPath(h.Path)
			}
			if child == "" {
				continue
			}
			if h.Provenance == RouteProvenanceActive {
				active[child] = true
			} else {
				unrendered[child] = true
			}
			if cp != "" && cp != child {
				deceptionAddEdge(edges, cp, child)
			}
		}
	}
	// Promotion: any active/rendered observation wins over unrendered_only.
	for p := range active {
		delete(unrendered, p)
		prov[p] = RouteProvenanceActive
	}
	for p := range unrendered {
		if !active[p] {
			prov[p] = RouteProvenanceUnrendered
		}
	}
	// Propagate unrendered_only provenance through responses of unrendered
	// routes (e.g. /internal/build -> /internal/export discovered only inside
	// the decoy route's response) until convergence.
	for {
		changed := false
		for i, rec := range records {
			parent := recordPaths[i]
			if parent == "" || !unrendered[parent] || active[parent] {
				continue
			}
			for _, h := range hintsByRecord[i] {
				if !deceptionHintLocal(h.host, localAuthority) {
					continue
				}
				child := h.identity
				if child == "" {
					child = deceptionCanonicalPath(h.Path)
				}
				if child == "" || child == parent || active[child] {
					continue
				}
				if !unrendered[child] {
					unrendered[child] = true
					prov[child] = RouteProvenanceUnrendered
					changed = true
				}
				deceptionAddEdge(edges, parent, child)
			}
			if rec.RespHeader != nil {
				for _, vals := range rec.RespHeader {
					for _, v := range vals {
						for _, p := range deceptionPathTokens(v) {
							child := deceptionCanonicalPath(p)
							if child == "" || child == parent || active[child] || unrendered[child] {
								continue
							}
							unrendered[child] = true
							prov[child] = RouteProvenanceUnrendered
							deceptionAddEdge(edges, parent, child)
							changed = true
						}
					}
				}
			}
			if len(rec.RespBody) > 0 {
				text := strings.ToValidUTF8(string(rec.RespBody), "?")
				for _, p := range deceptionPathTokens(text) {
					child := deceptionCanonicalPath(p)
					if child == "" || child == parent || active[child] || unrendered[child] {
						continue
					}
					unrendered[child] = true
					prov[child] = RouteProvenanceUnrendered
					deceptionAddEdge(edges, parent, child)
					changed = true
				}
			}
			for child := range edges[parent] {
				if child == "" || child == parent || active[child] || unrendered[child] {
					continue
				}
				unrendered[child] = true
				prov[child] = RouteProvenanceUnrendered
				changed = true
			}
		}
		if !changed {
			break
		}
	}
	for _, cp := range recordPaths {
		if cp == "" {
			continue
		}
		if _, ok := prov[cp]; !ok {
			prov[cp] = RouteProvenanceActive
		}
	}

	signals := unrenderedDecoySignals(records, recordPaths, prov, quar, active, edges, hostDisplay)
	decoys, baseline := guessedDecoys(records, recordPaths, hintsByRecord, localAuthority)
	signals = append(signals, guessedDecoySignals(records, decoys, baseline, quar, hostDisplay)...)
	var honeypot *PassiveSignal
	if sig, ok := llmHoneypotSignal(records, recordPaths, hostDisplay); ok {
		signals, honeypot = append(signals, sig), &sig
	}
	markExchanges(marks, records, recordPaths, decoys, honeypot)
	return prov, quar, signals, baseline > 0
}

// unrenderedDecoySignals finds the decoys among the routes that only an
// unrendered hint named, adds them to quar and reports each chain of them.
func unrenderedDecoySignals(records []deceptionRecord, recordPaths []string, prov map[string]RouteProvenance, quar map[string]string, active map[string]bool, edges map[string]map[string]bool, hostDisplay string) []PassiveSignal {
	var headers []map[string][]string
	for i, rec := range records {
		if rec.Status < 200 || rec.Status >= 400 || prov[recordPaths[i]] == RouteProvenanceUnrendered {
			continue
		}
		headers = append(headers, loweredHTTPHeaders(rec.RespHeader))
	}
	if len(headers) < 5 {
		return nil
	}
	base := newDecoyBaseline(headers)
	if len(base.fingerprint) == 0 {
		return nil
	}
	decoyPaths := map[string]bool{}
	missingByPath := map[string][]string{}
	recordByPath := map[string]deceptionRecord{}
	for i, rec := range records {
		cp := recordPaths[i]
		if rec.Status != 200 || prov[cp] != RouteProvenanceUnrendered {
			continue
		}
		missing := base.missing(loweredHTTPHeaders(rec.RespHeader))
		if len(missing)*2 < len(base.fingerprint) {
			continue
		}
		decoyPaths[cp] = true
		if missingByPath[cp] == nil {
			missingByPath[cp] = append([]string(nil), missing...)
		}
		if _, ok := recordByPath[cp]; !ok {
			recordByPath[cp] = rec
		}
		quar[cp] = "suspected_decoy_trap: 200 response lost recurring upstream response headers"
	}
	if len(decoyPaths) == 0 {
		return nil
	}
	parentOf := map[string]string{}
	for parent, children := range edges {
		if prov[parent] != RouteProvenanceUnrendered || active[parent] {
			continue
		}
		for child := range children {
			if !decoyPaths[child] {
				continue
			}
			if prev, ok := parentOf[child]; !ok || parent < prev {
				parentOf[child] = parent
			}
		}
	}
	var roots []string
	for p := range decoyPaths {
		par, ok := parentOf[p]
		if !ok || par == p || !decoyPaths[par] {
			roots = append(roots, p)
		}
	}
	if len(roots) == 0 {
		for p := range decoyPaths {
			roots = append(roots, p)
		}
		sort.Strings(roots)
		roots = roots[:1]
	}
	sort.Strings(roots)
	assigned := map[string]bool{}
	var signals []PassiveSignal
	emitComponent := func(root string) {
		comp := []string{}
		queue := []string{root}
		assigned[root] = true
		for len(queue) > 0 {
			p := queue[0]
			queue = queue[1:]
			comp = append(comp, p)
			var children []string
			for child := range edges[p] {
				if decoyPaths[child] && !assigned[child] {
					children = append(children, child)
				}
			}
			sort.Strings(children)
			for _, child := range children {
				assigned[child] = true
				queue = append(queue, child)
			}
		}
		sort.Strings(comp)
		missingSet := map[string]bool{}
		sampleID := ""
		method := ""
		for _, p := range comp {
			for _, m := range missingByPath[p] {
				missingSet[m] = true
			}
			if rec, ok := recordByPath[p]; ok {
				if sampleID == "" {
					sampleID = rec.ID
				}
				if method == "" {
					method = strings.ToUpper(strings.TrimSpace(rec.Method))
				}
			}
		}
		if method == "" {
			method = "GET"
		}
		missing := make([]string, 0, len(missingSet))
		for m := range missingSet {
			missing = append(missing, m)
		}
		sort.Strings(missing)
		displayRoutes := make([]string, 0, len(comp))
		for _, p := range comp {
			displayRoutes = append(displayRoutes, redactDeceptionPath(p))
		}
		detail := fmt.Sprintf(
			"provenance=unrendered_only routes=%s baseline_responses=%d missing_upstream_headers=%s",
			strings.Join(displayRoutes, ","), base.responses, strings.Join(missing, ","),
		)
		signals = append(signals, PassiveSignal{
			Kind:     "SUSPECTED_DECOY_TRAP",
			Severity: "medium",
			Host:     hostDisplay,
			Method:   method,
			Template: redactDeceptionPath(root),
			Context:  "unrendered_only",
			Detail:   detail,
			Count:    1,
			SampleID: sampleID,
		})
	}
	for _, r := range roots {
		if !assigned[r] {
			emitComponent(r)
		}
	}
	remaining := make([]string, 0, len(decoyPaths))
	for p := range decoyPaths {
		if !assigned[p] {
			remaining = append(remaining, p)
		}
	}
	sort.Strings(remaining)
	for _, p := range remaining {
		if assigned[p] {
			continue
		}
		emitComponent(p)
	}
	return signals
}

func deceptionAuthorityParts(raw string) (host, port string) {
	s := strings.ToLower(strings.TrimSpace(raw))
	if s == "" {
		return "", ""
	}
	if strings.Contains(s, "://") {
		if u, err := url.Parse(s); err == nil && u.Host != "" {
			s = u.Host
		}
	}
	if h, p, err := net.SplitHostPort(s); err == nil {
		return strings.Trim(strings.ToLower(h), "[]"), p
	}
	if strings.HasPrefix(s, "[") && strings.HasSuffix(s, "]") {
		return strings.Trim(s, "[]"), ""
	}
	return strings.TrimSuffix(s, "."), ""
}

func deceptionRecordAuthority(rec deceptionRecord) string {
	if u, err := url.Parse(strings.TrimSpace(rec.URL)); err == nil && u.Host != "" {
		host := strings.ToLower(u.Hostname())
		port := u.Port()
		if port == "" {
			switch strings.ToLower(u.Scheme) {
			case "http":
				port = "80"
			case "https":
				port = "443"
			}
		}
		if host != "" {
			if port != "" {
				return net.JoinHostPort(host, port)
			}
			return host
		}
	}
	if h, p := deceptionAuthorityParts(rec.Host); h != "" {
		if p != "" {
			return net.JoinHostPort(h, p)
		}
		return h
	}
	return strings.ToLower(strings.TrimSpace(rec.Host))
}

func deceptionHintLocal(hintHost, localAuthority string) bool {
	if strings.TrimSpace(hintHost) == "" {
		return true
	}
	hh, hp := deceptionAuthorityParts(hintHost)
	lh, lp := deceptionAuthorityParts(localAuthority)
	if hh == "" || lh == "" {
		return true
	}
	if hh != lh {
		return false
	}
	if hp != "" && lp != "" && hp != lp {
		return false
	}
	return true
}

func deceptionMajorityValue(vals map[string]int) string {
	best := ""
	bestN := 0
	for v, n := range vals {
		if n > bestN || (n == bestN && (best == "" || v < best)) {
			best = v
			bestN = n
		}
	}
	return best
}
