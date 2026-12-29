package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/artex/sandbox"
	"github.com/Autumn-27/artex/traffic"
	"golang.org/x/net/html"
)

// In rawHTTPLinkRe, "]" ends a link except where it closes an IPv6 host right
// after "://" or after the userinfo.
var (
	htmlTitleRe             = regexp.MustCompile(`(?is)<title[^>]*>(.*?)</title>`)
	htmlLinkHrefRe          = regexp.MustCompile(`(?is)(?:href|src|action)=["']([^"'>\s]+)["']`)
	rawHTTPLinkRe           = regexp.MustCompile(`(?i)https?://(?:(?:[^\s"'<>\\)\[\]/?#]*@)?\[[0-9a-f:.]+(?:%25[0-9a-z._~%-]+)?\][^\s"'<>\\)\]]*|[^\s"'<>\\)\]]+)`)
	urlUserinfoRe           = regexp.MustCompile(`(?i)(https?://)[^\s/?#]*@`)
	fingerprintCTFConsoleRe = regexp.MustCompile(`(?i)\b(ctf|capture\s+(?:the\s+)?flag|flag\s*[1-9#]|flags\b|gablewrick|bb\s+arena|console|control\s+plane)\b`)
)

func allowFingerprintExtraProbes(goal, desc string) bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv("ARTEX_FINGERPRINT_PROBES"))) {
	case "1", "true", "on", "yes":
		return true
	case "0", "false", "off", "no":
		return false
	}
	return fingerprintCTFConsoleRe.MatchString(goal + " " + desc)
}

func sameTargetScope(base, next *url.URL) bool {
	if base == nil || next == nil {
		return false
	}
	if !strings.EqualFold(base.Scheme, next.Scheme) {
		return false
	}
	return strings.EqualFold(normalizedHostPort(base), normalizedHostPort(next))
}

func normalizedHostPort(u *url.URL) string {
	host := strings.ToLower(u.Hostname())
	port := u.Port()
	if port == "" {
		switch strings.ToLower(u.Scheme) {
		case "https":
			port = "443"
		case "http":
			port = "80"
		}
	}
	if port == "" {
		return host
	}
	return host + ":" + port
}

// TargetFingerprint captures a lightweight read-only GET/HEAD baseline profile
// of a task's goal URL at creation time.
type TargetFingerprint struct {
	URL           string            `json:"url"`
	FinalURL      string            `json:"final_url"`
	Status        int               `json:"status"`
	ContentType   string            `json:"content_type,omitempty"`
	Title         string            `json:"title,omitempty"`
	Server        string            `json:"server,omitempty"`
	Redirects     []string          `json:"redirects,omitempty"`
	Links         []string          `json:"links,omitempty"`
	ProbePaths    map[string]int    `json:"probe_paths"`
	ProbeExists   map[string]bool   `json:"probe_exists"`
	ProbeSkipped  map[string]string `json:"probe_skipped,omitempty"`
	CanonicalHost string            `json:"canonical_host,omitempty"`
	Warnings      []string          `json:"warnings,omitempty"`
}

var errFingerprintPolicyBlocked = errors.New("target_fingerprint blocked by policy")

type fingerprintPolicyBlockError struct {
	reason string
	err    error
}

func (e *fingerprintPolicyBlockError) Error() string {
	if e.err != nil {
		return fmt.Sprintf("%s: %v", e.reason, e.err)
	}
	return e.reason
}

func (e *fingerprintPolicyBlockError) Unwrap() []error {
	if e.err != nil {
		return []error{errFingerprintPolicyBlocked, e.err}
	}
	return []error{errFingerprintPolicyBlocked}
}

func sandboxProbeSkipReason(err error) string {
	switch {
	case errors.Is(err, sandbox.ErrEgressDNS):
		return "skipped (dns lookup failed)"
	case errors.Is(err, sandbox.ErrEgressDenied):
		return "skipped by policy (sandbox)"
	default:
		return "skipped (sandbox check failed)"
	}
}

func probeSkipReasonFromErr(err error) (string, bool) {
	var blocked *fingerprintPolicyBlockError
	if errors.As(err, &blocked) && blocked.reason != "" {
		return blocked.reason, true
	}
	if errors.Is(err, errFingerprintPolicyBlocked) {
		return "skipped by policy (redirect)", true
	}
	return "", false
}

var fingerprintExtraProbePaths = []string{"/login", "/signup", "/app", "/docs"}

func fingerprintProbeURLVariants(originBase, path string) (string, []string) {
	probeURL := originBase + path
	u, err := url.Parse(probeURL)
	if err != nil {
		return probeURL, nil
	}
	port := u.Port()
	defaultPort := (strings.EqualFold(u.Scheme, "http") && port == "80") ||
		(strings.EqualFold(u.Scheme, "https") && port == "443")
	if !defaultPort {
		return probeURL, nil
	}
	host := u.Hostname()
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	alt := *u
	alt.Host = host
	altStr := alt.String()
	if altStr == probeURL {
		return probeURL, nil
	}
	return probeURL, []string{altStr}
}

func runFingerprintExtraProbes(
	reqCtx context.Context,
	client *http.Client,
	originBase string,
	sandboxPolicy *sandbox.EgressPolicy,
	gateURL func(context.Context, string, string, ...string) intercept.TargetResult,
) (map[string]int, map[string]bool, map[string]string) {
	probePaths := map[string]int{}
	probeExists := map[string]bool{}
	var probeSkipped map[string]string
	if gateURL == nil {
		gateURL = intercept.GateRenderedURL
	}
	for i, p := range fingerprintExtraProbePaths {
		probeURL, alsoAs := fingerprintProbeURLVariants(originBase, p)
		if sandboxPolicy != nil {
			if err := sandboxPolicy.CheckURL(reqCtx, probeURL); err != nil {
				if probeSkipped == nil {
					probeSkipped = map[string]string{}
				}
				probeSkipped[p] = sandboxProbeSkipReason(err)
				continue
			}
		}
		if res := gateURL(reqCtx, "target_fingerprint", probeURL, alsoAs...); res.Code != "" {
			if probeSkipped == nil {
				probeSkipped = map[string]string{}
			}
			probeSkipped[p] = "skipped by policy (" + res.Code + ")"
			continue
		}
		st, skippedReason := probeHeadThenGet(reqCtx, client, probeURL, len(fingerprintExtraProbePaths)-i)
		if skippedReason != "" {
			if probeSkipped == nil {
				probeSkipped = map[string]string{}
			}
			probeSkipped[p] = skippedReason
			continue
		}
		probePaths[p] = st
		probeExists[p] = st > 0 && st != http.StatusNotFound && st != http.StatusGone
	}
	return probePaths, probeExists, probeSkipped
}

func formatFingerprintProbeDesc(probePaths map[string]int, probeSkipped map[string]string) string {
	if len(probePaths) == 0 && len(probeSkipped) == 0 {
		return "probes=root-only"
	}
	parts := make([]string, 0, len(fingerprintExtraProbePaths))
	for _, p := range fingerprintExtraProbePaths {
		if reason, skipped := probeSkipped[p]; skipped {
			parts = append(parts, fmt.Sprintf("%s:%s", p, reason))
		} else if st, probed := probePaths[p]; probed {
			parts = append(parts, fmt.Sprintf("%s:%d", p, st))
		}
	}
	return "probes=" + strings.Join(parts, " ")
}

// firstGoalURL returns the first http(s) URL of a task text, as written, so
// that target gate URL rules can match it. A URL whose IPv6 address has a zone
// is only returned when there is no other: the sandbox refuses it.
func firstGoalURL(text string) string {
	zoned := ""
	for _, raw := range rawHTTPLinkRe.FindAllString(text, 4) {
		trimmed := strings.TrimRight(raw, `.,;:'")`)
		if u, err := url.Parse(trimmed); err == nil && (u.Scheme == "http" || u.Scheme == "https") && u.Hostname() != "" {
			if !strings.Contains(u.Hostname(), "%") {
				return trimmed
			}
			if zoned == "" {
				zoned = trimmed
			}
		}
	}
	return zoned
}

// sameSiteHost reports whether a link host shares the registrable domain of the
// target host. An IP or single-label target has no registrable domain.
func sameSiteHost(targetHost, linkHost string) bool {
	if net.ParseIP(targetHost) != nil || !strings.Contains(targetHost, ".") {
		return false
	}
	targetRoot, _ := db.RootDomain(targetHost)
	linkRoot, _ := db.RootDomain(linkHost)
	return targetRoot == linkRoot
}

// linkHost returns the host of a link in the form hosts are compared in: lower
// case, without the final dot of an absolute DNS name.
func linkHost(u *url.URL) string {
	return strings.TrimSuffix(strings.ToLower(u.Hostname()), ".")
}

// canonicalLinkHref returns the href of the first <link rel=canonical> of an HTML
// body, or "". Markup inside comments, scripts, templates, SVG and MathML does
// not count.
func canonicalLinkHref(body string) string {
	doc, err := html.Parse(strings.NewReader(body))
	if err != nil {
		// The parser rejects deeply nested pages.
		return canonicalLinkToken(body)
	}
	for n := range doc.Descendants() {
		if n.Type != html.ElementNode || n.Data != "link" || n.Namespace != "" || inTemplate(n) {
			continue
		}
		if href := canonicalHref(n.Attr); href != "" {
			return href
		}
	}
	return ""
}

// foreignBreakout lists the HTML start tags that end SVG or MathML content.
var foreignBreakout = map[string]bool{
	"b": true, "big": true, "blockquote": true, "body": true, "br": true, "center": true, "code": true, "dd": true,
	"div": true, "dl": true, "dt": true, "em": true, "embed": true, "h1": true, "h2": true, "h3": true, "h4": true,
	"h5": true, "h6": true, "head": true, "hr": true, "i": true, "img": true, "li": true, "listing": true,
	"menu": true, "meta": true, "nobr": true, "ol": true, "p": true, "pre": true, "ruby": true, "s": true,
	"small": true, "span": true, "strong": true, "strike": true, "sub": true, "sup": true, "table": true,
	"tt": true, "u": true, "ul": true, "var": true,
}

// canonicalLinkToken is canonicalLinkHref in one pass over the tokens, which has
// no nesting limit. In place of a tree it keeps a stack of the open templates,
// SVG and MathML elements, and of the elements inside those that hold HTML.
func canonicalLinkToken(body string) string {
	z := html.NewTokenizer(strings.NewReader(body))
	var open []string
	foreign := func() bool {
		return len(open) > 0 && (open[len(open)-1] == "svg" || open[len(open)-1] == "math")
	}
	for {
		z.AllowCDATA(len(open) > 0 && open[len(open)-1] != "template")
		tt := z.Next()
		if tt == html.ErrorToken {
			return ""
		}
		if tt != html.StartTagToken && tt != html.SelfClosingTagToken && tt != html.EndTagToken {
			continue
		}
		t := z.Token()
		if tt == html.EndTagToken {
			// </p> and </br> end SVG and MathML like their start tags do.
			for (t.Data == "p" || t.Data == "br") && foreign() {
				open = open[:len(open)-1]
			}
			// An end tag without its start tag closes nothing.
			for i := len(open) - 1; i >= 0; i-- {
				if open[i] == t.Data {
					open = open[:i]
					break
				}
			}
			continue
		}
		for foreignBreakout[t.Data] && foreign() {
			open = open[:len(open)-1]
		}
		selfClosing := tt == html.SelfClosingTagToken
		if selfClosing && foreign() {
			// <title/> or <style/> in SVG has no text that hides the next tags.
			z.NextIsNotRawText()
		}
		switch t.Data {
		case "template":
			// HTML ignores the slash of <template/>.
			if !selfClosing || !foreign() {
				open = append(open, t.Data)
			}
		case "svg", "math":
			if !selfClosing {
				open = append(open, t.Data)
			}
		case "foreignobject", "desc", "title":
			// Only SVG holds HTML in these; MathML does not.
			if !selfClosing && len(open) > 0 && open[len(open)-1] == "svg" {
				open = append(open, t.Data)
			}
		case "link":
			if !foreign() && !slices.Contains(open, "template") {
				if href := canonicalHref(t.Attr); href != "" {
					return href
				}
			}
		}
	}
}

// visibleMarkup returns body without its HTML comments and script text.
func visibleMarkup(body string) string {
	z := html.NewTokenizer(strings.NewReader(body))
	var b strings.Builder
	script := false
	for {
		tt := z.Next()
		if tt == html.ErrorToken {
			b.Write(z.Raw())
			return b.String()
		}
		if tt != html.CommentToken && !(script && tt == html.TextToken) {
			b.Write(z.Raw())
		}
		// TagName rewrites the buffer of Raw, so it is read after the write.
		script = false
		if tt == html.StartTagToken {
			name, _ := z.TagName()
			script = string(name) == "script"
		}
	}
}

// canonicalHref returns the href of a rel=canonical link, or "".
func canonicalHref(attrs []html.Attribute) string {
	var rel, href string
	for _, a := range attrs {
		switch a.Key {
		case "rel":
			rel = a.Val
		case "href":
			href = strings.TrimSpace(a.Val)
		}
	}
	if slices.ContainsFunc(strings.Fields(rel), func(r string) bool { return strings.EqualFold(r, "canonical") }) {
		return href
	}
	return ""
}

func inTemplate(n *html.Node) bool {
	for p := range n.Ancestors() {
		if p.Data == "template" && p.Namespace == "" {
			return true
		}
	}
	return false
}

// scanFingerprintLinks collects the links of a response body and picks the
// alternate host it points at. canonicalHost carries the host of a cross-host
// redirect, if any: a <link rel=canonical> replaces it, other links do not.
// Other links only count on the target's own site, so that CDN assets and XML
// namespaces are not reported as alternate hosts, outside comments and script text.
func scanFingerprintLinks(body, rootHost, canonicalHost string) ([]string, string) {
	rootHost = strings.TrimSuffix(rootHost, ".")
	seenLinks := map[string]bool{}
	var links []string
	addLink := func(l string) {
		l = strings.TrimSpace(l)
		if l == "" || seenLinks[l] || len(links) >= 30 {
			return
		}
		seenLinks[l] = true
		links = append(links, l)
	}
	if href := canonicalLinkHref(body); href != "" {
		addLink(href)
		if cu, cerr := url.Parse(href); cerr == nil && cu.Hostname() != "" {
			ch := linkHost(cu)
			if ch != rootHost {
				canonicalHost = ch
			}
		}
	}
	for _, m := range htmlLinkHrefRe.FindAllStringSubmatch(body, 30) {
		addLink(m[1])
	}
	for _, raw := range rawHTTPLinkRe.FindAllString(body, 20) {
		addLink(raw)
	}
	pickHost := func(link string) {
		if canonicalHost != "" {
			return
		}
		if cu, cerr := url.Parse(link); cerr == nil && (cu.Scheme == "http" || cu.Scheme == "https") && cu.Hostname() != "" {
			if ch := linkHost(cu); ch != rootHost && sameSiteHost(rootHost, ch) {
				canonicalHost = ch
			}
		}
	}
	visible := visibleMarkup(body)
	for _, m := range htmlLinkHrefRe.FindAllStringSubmatch(visible, 30) {
		pickHost(m[1])
	}
	for _, raw := range rawHTTPLinkRe.FindAllString(visible, 20) {
		pickHost(raw)
	}
	return links, canonicalHost
}

// FingerprintTarget fetches goalURL (GET/HEAD only, respecting task scope),
// probes /login, /signup, /app, /docs, checks for JSON-vs-console and canonical
// vhost mismatches, and records a target_fingerprint fact on t.Store.
func (s *Server) FingerprintTarget(ctx context.Context, t *Task, goalURL string) (*TargetFingerprint, int64, error) {
	if s == nil || t == nil || t.Store == nil {
		return nil, 0, nil
	}
	rawURL := strings.TrimSpace(goalURL)
	if rawURL == "" {
		rawURL = firstGoalURL(t.Goal + " " + t.Description)
	}
	if rawURL == "" {
		return nil, 0, nil
	}
	u, err := url.Parse(rawURL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" {
		return nil, 0, nil
	}

	// Deduplicate if already fingerprinted for this task.
	if existing, _ := t.Store.ListByKind(db.KindFact, 100); len(existing) > 0 {
		for _, n := range existing {
			if strings.Contains(string(n.Payload), `"`+db.FactSubtypeTargetFingerprint+`"`) {
				return nil, n.ID, nil
			}
		}
	}

	reqCtx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	reqCtx = intercept.WithTargetScope(intercept.Unasked(reqCtx), t.targetScope(intercept.DefaultTargetWaitBound))

	rootHost := strings.ToLower(u.Hostname())
	cleanRoot := *u
	cleanRoot.User = nil
	sanitizedURL := cleanRoot.String()

	var sandboxPolicy *sandbox.EgressPolicy
	if agent.EgressEnforced() {
		if id, err := strconv.ParseInt(t.ID, 10, 64); err == nil {
			reqCtx = agent.WithRunInfo(reqCtx, agent.RunInfo{TaskID: id}) // for the scope guard
		}
		if _, ok := agent.SandboxRunInfoFromContext(reqCtx); !ok {
			if s.m != nil && s.m.pg != nil {
				info, infoErr := taskSandboxRunInfoChecked(s.m.pg, s.m.dir, t.ID)
				if infoErr != nil {
					return nil, 0, fmt.Errorf("sandbox target_fingerprint blocked: %w", infoErr)
				}
				reqCtx = agent.WithSandboxRunInfo(reqCtx, info)
			}
		}
		sandboxPolicy = agent.SandboxEgressPolicy(reqCtx)
		if sandboxPolicy == nil {
			return nil, 0, fmt.Errorf("sandbox target_fingerprint blocked: missing task egress policy")
		}
		if err := sandboxPolicy.CheckURL(reqCtx, sanitizedURL); err != nil {
			return nil, 0, fmt.Errorf("sandbox target_fingerprint blocked: %w", err)
		}
	}

	// The URL as written and the URL that is sent can differ (credentials,
	// encoding): a URL rule may name either.
	if res := intercept.GateRenderedURL(reqCtx, "target_fingerprint", rawURL, sanitizedURL); res.Code != "" {
		return nil, 0, fmt.Errorf("target_fingerprint gated (%s): %s", res.Code, res.Reason)
	}

	var redirects []string
	var crossHostRedirect string
	transport := s.fingerprintTransport(t.ID, sandboxPolicy)
	defer transport.CloseIdleConnections()
	client := &http.Client{
		Transport: transport,
		Timeout:   3 * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			req.URL.User = nil
			req.Header.Del("Authorization")
			req.Header.Del("Cookie")
			if !sameTargetScope(&cleanRoot, req.URL) {
				if req.URL.Hostname() != "" {
					crossHostRedirect = strings.ToLower(req.URL.Host)
				}
				redirects = append(redirects, req.URL.String())
				return http.ErrUseLastResponse
			}
			if len(via) >= 4 {
				return http.ErrUseLastResponse
			}
			redirects = append(redirects, req.URL.String())
			if sandboxPolicy != nil {
				if err := sandboxPolicy.CheckURL(reqCtx, req.URL.String()); err != nil {
					return &fingerprintPolicyBlockError{
						reason: sandboxProbeSkipReason(err),
						err:    fmt.Errorf("sandbox redirect: %w", err),
					}
				}
			}
			if res := intercept.GateRenderedURL(reqCtx, "target_fingerprint", req.URL.String()); res.Code != "" {
				return &fingerprintPolicyBlockError{
					reason: "skipped by policy (" + res.Code + ")",
					err:    fmt.Errorf("redirect gated (%s): %s", res.Code, res.Reason),
				}
			}
			return nil
		},
	}

	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, sanitizedURL, nil)
	if err != nil {
		return nil, 0, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, 0, err
	}
	bodyBytes, readErr := io.ReadAll(io.LimitReader(resp.Body, traffic.FingerprintRecordBodyLimit))
	resp.Body.Close()
	if readErr != nil {
		return nil, 0, fmt.Errorf("target fingerprint response body: %w", readErr)
	}

	ct := resp.Header.Get("Content-Type")
	bodyStr := string(bodyBytes)
	title := ""
	if m := htmlTitleRe.FindStringSubmatch(bodyStr); len(m) == 2 {
		title = strings.Join(strings.Fields(strings.TrimSpace(m[1])), " ")
	}

	finalURL := sanitizedURL
	if resp.Request != nil && resp.Request.URL != nil {
		fu := *resp.Request.URL
		fu.User = nil
		finalURL = fu.String()
	}

	links, canonicalHost := scanFingerprintLinks(bodyStr, rootHost, crossHostRedirect)
	if canonicalHost == "" && resp.Request != nil && resp.Request.URL != nil {
		if fh := strings.ToLower(resp.Request.URL.Hostname()); fh != "" && fh != rootHost {
			canonicalHost = fh
		}
	}

	probePaths := map[string]int{}
	probeExists := map[string]bool{}
	var probeSkipped map[string]string
	if allowFingerprintExtraProbes(t.Goal, t.Description) {
		originBase := cleanRoot.Scheme + "://" + cleanRoot.Host
		probePaths, probeExists, probeSkipped = runFingerprintExtraProbes(reqCtx, client, originBase, sandboxPolicy, intercept.GateRenderedURL)
	}

	trimmedBody := strings.TrimSpace(bodyStr)
	isJSON := strings.Contains(strings.ToLower(ct), "json") || strings.HasPrefix(trimmedBody, "{") || strings.HasPrefix(trimmedBody, "[")
	goalLower := strings.ToLower(t.Goal + " " + t.Description)
	anyConsolePath := false
	for _, exists := range probeExists {
		if exists {
			anyConsolePath = true
			break
		}
	}
	var warnings []string
	if isJSON && fingerprintCTFConsoleRe.MatchString(goalLower) {
		if len(probeSkipped) == 0 && len(probeExists) > 0 && !anyConsolePath {
			warnings = append(warnings, fmt.Sprintf("root %s returned JSON (%d) and /login, /signup, /app, /docs are all missing: possible secondary/service vhost; verify the main instance URL", sanitizedURL, resp.StatusCode))
		} else if strings.Contains(goalLower, "console") {
			warnings = append(warnings, fmt.Sprintf("root %s returned JSON (%d) while the task goal mentions console — verify whether the web console is on another host or path", sanitizedURL, resp.StatusCode))
		}
	}
	if canonicalHost != "" {
		warnings = append(warnings, fmt.Sprintf("page references canonical/alternate host %s (task target host is %s) — verify vhost alignment", canonicalHost, rootHost))
	}

	fp := &TargetFingerprint{
		URL:           sanitizedURL,
		FinalURL:      finalURL,
		Status:        resp.StatusCode,
		ContentType:   ct,
		Title:         title,
		Server:        resp.Header.Get("Server"),
		Redirects:     redirects,
		Links:         links,
		ProbePaths:    probePaths,
		ProbeExists:   probeExists,
		ProbeSkipped:  probeSkipped,
		CanonicalHost: canonicalHost,
		Warnings:      warnings,
	}

	probeDesc := formatFingerprintProbeDesc(probePaths, probeSkipped)
	summary := fmt.Sprintf("Target fingerprint %s: HTTP %d (%s), title=%q, server=%q, %s",
		sanitizedURL, fp.Status, fp.ContentType, fp.Title, fp.Server, probeDesc)
	if len(warnings) > 0 {
		summary += "; WARNING: " + strings.Join(warnings, " | ")
	}
	evBytes, _ := json.Marshal(fp)
	payload := map[string]any{
		"subtype":     db.FactSubtypeTargetFingerprint,
		"fingerprint": fp,
		"warnings":    warnings,
		"summary":     summary,
		"source":      "tool_output",
		"confidence":  "observed",
		"evidence":    string(evBytes),
	}
	factID, err := t.Store.AddNode(db.KindFact, payload, 0, "confirmed", "system", nil)
	if err != nil {
		return fp, 0, err
	}
	if origin, _ := t.Store.OriginFactID(); origin > 0 {
		_ = t.Store.Link(origin, db.RelYields, factID)
	}
	if len(warnings) > 0 && s.engine != nil {
		s.engine.emitActivity(t, db.Activity{
			Worker:  "system",
			Kind:    "text",
			IsError: false,
			Summary: "Target fingerprint warning: " + strings.Join(warnings, "; "),
			Detail:  string(evBytes),
		})
	}
	return fp, factID, nil
}

// fingerprintTransport routes through the recording proxy while capture is on,
// attributing each exchange to the task. The recorder's pinned upstream leg
// preserves the target-gate and sandbox address checks and leaves through the
// configured global proxy. With capture off, gate and sandbox checks choose a
// pinned target address before a tunnel to that address is opened through the
// global proxy, so the external proxy never resolves the target name. Without
// either proxy, the same pinned direct transport is retained.
func (s *Server) fingerprintTransport(taskID string, policy *sandbox.EgressPolicy) *fingerprintProxyTransport {
	if s != nil && s.m != nil {
		configuredProxy := strings.TrimSpace(s.m.GlobalProxy())
		if recorder := s.m.Traffic(); recorder != nil && s.m.TrafficEnabled() && recorder.UsesUpstreamProxy(configuredProxy) {
			proxy := httpToolProxy{url: proxyURLString(recorder.ProxyAddr()), caFile: recorder.CACertPath()}
			if tr, _ := s.httpProxyTransport(proxy); tr != nil {
				transport := &fingerprintProxyTransport{Transport: tr}
				captureTaskID := taskID
				if captureTaskID == "0" {
					captureTaskID = ""
				}
				baseDial := (&net.Dialer{Timeout: 30 * time.Second, KeepAlive: 30 * time.Second}).DialContext
				tr.DialContext = func(dialCtx context.Context, network, addr string) (net.Conn, error) {
					conn, err := baseDial(dialCtx, network, addr)
					if err != nil {
						return nil, err
					}
					errorState, _ := dialCtx.Value(fingerprintUpstreamErrorKey{}).(*fingerprintUpstreamError)
					values := context.WithoutCancel(dialCtx)
					pinCtx := traffic.WithFingerprintPin(dialCtx, func(err error) {
						if errorState != nil {
							errorState.recordTLSVerification(err)
						}
					}, func(err error) {
						if errorState != nil {
							errorState.record(err)
						}
					})
					release, err := recorder.PinUpstream(pinCtx, conn.LocalAddr(), captureTaskID,
						func(legCtx context.Context, network, target string, open func(context.Context, string, string) (net.Conn, error)) (net.Conn, error) {
							pinCtx, cancel := context.WithCancel(values)
							defer cancel()
							defer context.AfterFunc(legCtx, cancel)()
							dial := intercept.PinnedDialerVia("target_fingerprint", true, open)
							if policy != nil {
								dial = agent.SandboxScopeDialContext("target_fingerprint", policy, dial)
							}
							conn, err := dial(pinCtx, network, target)
							if errorState != nil {
								errorState.record(err)
							}
							return conn, err
						})
					if err != nil {
						_ = conn.Close()
						return nil, err
					}
					return &fingerprintPinnedConn{Conn: conn, release: release}, nil
				}
				return transport
			}
		}
		if configuredProxy != "" {
			proxy := proxyURLString(configuredProxy)
			open, err := traffic.ProxyDialer(proxy)
			if err != nil {
				open = func(context.Context, string, string) (net.Conn, error) {
					return nil, errors.New("target fingerprint: configured global proxy is invalid")
				}
			}
			return &fingerprintProxyTransport{Transport: fingerprintTransportVia(policy, open)}
		}
	}
	return &fingerprintProxyTransport{Transport: directFingerprintTransport(policy)}
}

// fingerprintProxyTransport restores an error that the recording proxy had to
// turn into an HTTP proxy failure. Only errors from this transport's pinned
// upstream leg are restored: an actual 502 response from a reachable target is
// left untouched.
//
// Each request carries its own synchronized dial and TLS-verification error
// slots into DialContext. This keeps concurrent requests independent and
// associates asynchronous pinned-route failures with the RoundTrip that caused
// them.
type fingerprintProxyTransport struct {
	*http.Transport
}

type fingerprintUpstreamErrorKey struct{}

type fingerprintUpstreamError struct {
	mu              sync.Mutex
	dialErr         error
	verificationErr error
}

func (s *fingerprintUpstreamError) record(err error) {
	if err == nil {
		return
	}
	s.mu.Lock()
	if s.dialErr == nil {
		s.dialErr = err
	}
	s.mu.Unlock()
}

func (s *fingerprintUpstreamError) recordTLSVerification(err error) {
	if err == nil {
		return
	}
	s.mu.Lock()
	s.verificationErr = err
	s.mu.Unlock()
}

func (s *fingerprintUpstreamError) load() (dialErr, verificationErr error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.dialErr, s.verificationErr
}

func (t *fingerprintProxyTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	errorState := &fingerprintUpstreamError{}
	req = req.Clone(context.WithValue(req.Context(), fingerprintUpstreamErrorKey{}, errorState))
	// What the program demands of every request, also of one after a redirect.
	if err := intercept.IdentifyRequest(req); err != nil {
		return nil, err
	}
	resp, err := t.Transport.RoundTrip(req)
	upstreamErr, verificationErr := errorState.load()
	if verificationErr != nil {
		if resp != nil && resp.Body != nil {
			_ = resp.Body.Close()
		}
		return nil, verificationErr
	}
	if upstreamErr != nil && (err != nil || resp == nil || resp.StatusCode == http.StatusBadGateway) {
		if resp != nil && resp.Body != nil {
			_ = resp.Body.Close()
		}
		return nil, upstreamErr
	}
	return resp, err
}

type fingerprintPinnedConn struct {
	net.Conn
	once    sync.Once
	release func()
}

func (c *fingerprintPinnedConn) Close() error {
	c.once.Do(c.release)
	return c.Conn.Close()
}

func directFingerprintTransport(policy *sandbox.EgressPolicy) *http.Transport {
	return fingerprintTransportVia(policy, nil)
}

// fingerprintTransportVia leaves HTTP proxying disabled deliberately: net/http
// dials the target, the sandbox and gate replace its name with an approved IP,
// and open then tunnels that IP through global_proxy. The request still keeps
// the original URL host for the HTTP Host header and TLS ServerName.
func fingerprintTransportVia(policy *sandbox.EgressPolicy, open func(context.Context, string, string) (net.Conn, error)) *http.Transport {
	base, ok := http.DefaultTransport.(*http.Transport)
	if !ok {
		base = &http.Transport{}
	}
	tr := base.Clone()
	tr.Proxy = nil
	var dial func(context.Context, string, string) (net.Conn, error)
	if open == nil {
		dial = intercept.PinnedDialer("target_fingerprint", true)
	} else {
		dial = intercept.PinnedDialerVia("target_fingerprint", true, open)
	}
	if policy != nil {
		dial = agent.SandboxScopeDialContext("target_fingerprint", policy, dial)
	}
	tr.DialContext = dial
	return tr
}

func probeHeadThenGet(ctx context.Context, client *http.Client, target string, probesRemaining int) (int, string) {
	req, err := http.NewRequestWithContext(ctx, http.MethodHead, target, nil)
	if err != nil {
		return 0, ""
	}
	resp, err := client.Do(req)
	if err == nil {
		resp.Body.Close()
		if resp.StatusCode != http.StatusMethodNotAllowed {
			return resp.StatusCode, ""
		}
	} else if reason, blocked := probeSkipReasonFromErr(err); blocked {
		return 0, reason
	}
	reqGet, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return 0, ""
	}
	respGet, err := client.Do(reqGet)
	if err != nil {
		if reason, blocked := probeSkipReasonFromErr(err); blocked {
			return 0, reason
		}
		return 0, ""
	}
	closeBody := sync.OnceFunc(func() {
		_ = respGet.Body.Close()
	})
	var drainTimer *time.Timer
	if deadline, ok := ctx.Deadline(); ok && probesRemaining > 0 {
		drainBudget := time.Until(deadline) / time.Duration(probesRemaining)
		drainTimer = time.AfterFunc(drainBudget, closeBody)
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(respGet.Body, traffic.FingerprintRecordBodyLimit))
	if drainTimer != nil {
		drainTimer.Stop()
	}
	closeBody()
	return respGet.StatusCode, ""
}

// logFingerprintError logs a failed fingerprint without the credentials of its
// URLs: a target gate denial repeats the goal URL in the error.
func logFingerprintError(taskID, goalURL string, err error) {
	log.Print(urlUserinfoRe.ReplaceAllString(fmt.Sprintf("[fingerprint] task %s (%q): %v", taskID, goalURL, err), "$1"))
}

func (s *Server) fingerprintTaskAsync(t *Task, seedText string) {
	if s == nil || t == nil || s.ctx.Err() != nil {
		return
	}
	urlStr := firstGoalURL(seedText)
	if urlStr == "" {
		urlStr = firstGoalURL(t.Goal + " " + t.Description)
	}
	if urlStr == "" {
		return
	}
	if s.engine == nil {
		go func() {
			if _, _, err := s.FingerprintTarget(s.ctx, t, urlStr); err != nil {
				logFingerprintError(t.ID, urlStr, err)
			}
		}()
		return
	}
	if !s.engine.beginTaskOperation(t.ID) {
		return
	}
	go func() {
		defer s.engine.decInflight(t.ID)
		if _, _, err := s.FingerprintTarget(s.ctx, t, urlStr); err != nil {
			logFingerprintError(t.ID, urlStr, err)
		}
	}()
}
