package api

// The report of a scan's hit (internal/writeup/hit.go): title, Summary, Steps to reproduce,
// PoC, Impact. Until an AI wrote one, the page and the agents see the same parts made of
// what the scan stored.

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"path"
	"slices"
	"strconv"
	"strings"

	"github.com/h0tak88r/AutoAR/internal/brain"
	"github.com/h0tak88r/AutoAR/internal/db"
	"github.com/h0tak88r/AutoAR/internal/triage"
	"github.com/h0tak88r/AutoAR/internal/writeup"
)

// How many hits of one scan an AI looks at and writes up unasked, the worst first: with an
// AI that is paid by the call, and with an unlimited plan. Hits of a template that nobody
// judged yet have further turns: only they tell whether it is any good.
const (
	hitReportsPerScan   = 30
	hitReportsNew       = 30
	hitReportsUnlimited = 500
)

// unlimitedAI tells whether AutoAR's AI is a plan where a call costs nothing.
func unlimitedAI() bool { return onlyPlanKeys(brain.Active()) }

// onlyPlanKeys tells whether every saved key of p is one of an OpenScale Unlimited plan. A key
// of the balance among them can be the next one in use, and costs.
func onlyPlanKeys(p brain.Provider) bool {
	keys := p.Keys()
	return len(keys) > 0 && !slices.ContainsFunc(keys, func(k string) bool { return !p.WithKey(k).UnlimitedPlan() })
}

// severe tells whether a finding has this severity or a worse one.
func severe(f *db.Finding, least string) bool {
	return triage.SeverityRank(f.Severity) >= triage.SeverityRank(least)
}

// hitWanted tells whether an AI looks at a new hit unasked: at what a template found, of
// medium severity and up, and on an unlimited plan at every hit that is more than information.
func hitWanted(f *db.Finding, unlimited bool) bool {
	if !unlimited {
		return f.Module == "nuclei" && severe(f, "medium")
	}
	hit, _ := scanHitOf(f)
	return hit != nil && severe(f, "low")
}

// scanHitOf is what a scan stored about a finding, nil when no scan found it. curl is the
// request it sent, "" when it kept the whole one or none.
func scanHitOf(f *db.Finding) (hit *writeup.Hit, curl string) {
	if !strings.HasPrefix(f.Source, "scan:") || f.Module == "hunt" || f.Module == "platform-report" {
		return nil, ""
	}
	var ev triage.Finding
	if json.Unmarshal([]byte(f.Evidence), &ev) != nil {
		ev = triage.Finding{Description: f.Evidence} // somebody wrote it anew
	}
	h := &writeup.Hit{Name: firstNonEmptyStr(ev.Name, f.Title), CVE: f.CVE, URL: firstNonEmptyStr(f.MatchedAt, ev.MatchedAt), Host: firstNonEmptyStr(f.Host, ev.Host),
		About: ev.Description, Impact: ev.Impact, Found: ev.Extracted, Severity: f.Severity}
	if !strings.HasPrefix(ev.Response, "HTTP/") {
		h.Record = strings.TrimSpace(ev.Response)
	}
	if strings.TrimSpace(ev.Request) == "" {
		curl = ev.Curl
	}
	return h, curl
}

// curlExchange is the request of a curl command as it goes over the wire.
func curlExchange(curl string) (e writeup.Exchange, ok bool) {
	spec, ok := parseCurl(curl)
	if !ok {
		return e, false
	}
	u, err := url.Parse(spec.URL)
	if err != nil || u.Host == "" {
		return e, false
	}
	host := firstNonEmptyStr(spec.Header.Get("Host"), u.Host)
	spec.Header.Del("Host")
	var b strings.Builder
	b.WriteString(spec.Method + " " + u.RequestURI() + " HTTP/1.1\r\nHost: " + host + "\r\n")
	_ = spec.Header.Write(&b)
	e, ok = rawExchange(b.String()+"\r\n"+spec.Body, "", u.Scheme)
	e.Kind = writeup.KindExploit
	return e, ok
}

// hitDraft is the report of a scan's hit that has none yet, "" for any other finding.
func hitDraft(f *db.Finding) string {
	hit, curl := scanHitOf(f)
	if hit == nil || strings.TrimSpace(f.ReportMD) != "" {
		return ""
	}
	list, _ := storedExchanges(f)
	if len(list) == 0 {
		if e, ok := curlExchange(curl); ok {
			list = append(list, e)
		}
	}
	return writeup.HitReport(*hit, list)
}

// hitClient takes the answer of a hit's own address and follows no redirect.
func hitClient() *http.Client {
	c := retestClient()
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return c
}

// withAnswer sends a hit's request once more when the scan did not keep the answer: a report
// needs both. Only a GET without a body, and not on a host that a program leaves out.
func withAnswer(ctx context.Context, f *db.Finding, list []writeup.Exchange) []writeup.Exchange {
	at := slices.IndexFunc(list, func(e writeup.Exchange) bool { return e.Kind == writeup.KindExploit })
	if at < 0 || list[at].Method != http.MethodGet || list[at].ReqBody != "" || list[at].RespHead+list[at].RespBody != "" || writeup.HasSecrets(list[at].ReqHead) {
		return list
	}
	if sc := triageScopeFor(f.Host); sc.Status == "out" || sc.Status == "paused" {
		return list
	}
	head, body, code, err := getAgain(ctx, list[at])
	if err != nil {
		log.Printf("[reports] finding %d: the hit's request again: %v", f.ID, err)
		return list
	}
	list = slices.Clone(list)
	e := &list[at]
	e.Status, e.RespHead, e.RespBody, e.RespSize = code, head, body, int64(len(body))
	if len(body) >= writeupBodyMax {
		e.RespCut = true
	}
	return list
}

// hitRule is what AutoAR knows about a template that matches more than its bug.
type hitRule struct {
	never   []string // no hit counts on these domains and what is under them
	control string   // the path to ask instead, without the payload
	is      string   // what that is
	open    string   // why it is not the bug when the control is answered like a page of the site
}

var hitRules = map[string]hitRule{
	// It takes every 200 for a bypass, so a site with one page for all addresses matches.
	"cve-2026-162896": {
		never:   []string{"taobao.com", "aliexpress.com", "alibaba.com"},
		control: "/protected/admin",
		is:      "The protected address itself, without the trick in the path. OAuth2 Proxy has to refuse it, or there is nothing to get around.",
		open:    "GET /protected/admin without the trick is answered with status %d and not refused, so no login was bypassed.",
	},
}

// falseHost tells whether a template's hits on this host are known to be nothing.
func falseHost(template, host string) bool {
	host = strings.ToLower(db.HostOf(host))
	return slices.ContainsFunc(hitRules[strings.ToLower(template)].never, func(d string) bool {
		return host == d || strings.HasSuffix(host, "."+d)
	})
}

// controlName is an address that no site has.
var controlName = func() string { return strings.ToLower(rand.Text()[:14]) }

// controlOf is a hit's request without its payload, and what it is.
func controlOf(e writeup.Exchange, rule hitRule) (c writeup.Exchange, is string, ok bool) {
	u, err := url.Parse(e.URL)
	if err != nil || u.Host == "" {
		return c, "", false
	}
	at := u.EscapedPath()
	switch {
	case rule.control != "":
		at, is = rule.control, rule.is
	case u.RawQuery != "":
		is = "The same address without what follows the question mark."
	case strings.Trim(at, "/") == "":
		return c, "", false // the page itself is the hit
	default:
		dir, ext := at[:strings.LastIndexByte(at, '/')+1], path.Ext(at)
		if low := strings.ToLower(at); strings.Contains(low, "..") || strings.Contains(low, "%2e") || strings.ContainsAny(low, ";\\") || strings.Contains(low, "//") {
			dir = "/" // the payload is in the folders
		}
		if len(ext) > 6 || strings.ContainsAny(ext, "%;") {
			ext = ""
		}
		at, is = dir+controlName()+ext, "An address that does not exist, asked with the same headers."
	}
	_, rest, _ := strings.Cut(e.ReqHead, "\n")
	return writeup.Exchange{Kind: writeup.KindControl, Method: http.MethodGet, URL: u.Scheme + "://" + u.Host + at, ReqHead: strings.TrimSpace("GET " + at + " HTTP/1.1\n" + rest)}, is, true
}

// withControl asks a hit's host without the payload, for the AI to compare both answers. The
// same limits as for withAnswer.
func withControl(ctx context.Context, f *db.Finding, h *writeup.Hit, list []writeup.Exchange) {
	at := slices.IndexFunc(list, func(e writeup.Exchange) bool { return e.Kind == writeup.KindExploit })
	if at < 0 || list[at].Method != http.MethodGet || list[at].ReqBody != "" || writeup.HasSecrets(list[at].ReqHead) {
		return
	}
	rule := hitRules[strings.ToLower(f.TemplateID)]
	if rule.control == "" && list[at].RespHead+list[at].RespBody == "" { // nothing to compare it with
		return
	}
	if sc := triageScopeFor(f.Host); sc.Status == "out" || sc.Status == "paused" {
		return
	}
	c, is, ok := controlOf(list[at], rule)
	if !ok {
		return
	}
	head, body, code, err := getAgain(ctx, c)
	if err != nil || code == http.StatusTooManyRequests || code >= 500 { // that says nothing about the site
		log.Printf("[reports] finding %d: its control request: status %d, %v", f.ID, code, err)
		return
	}
	c.Status, c.RespHead, c.RespBody, c.RespSize, c.RespCut = code, head, body, int64(len(body)), len(body) >= writeupBodyMax
	h.Control, h.ControlIs = &c, is
	if rule.open != "" && (code < 300 || code == http.StatusNotFound) {
		h.RuledOut = fmt.Sprintf(rule.open, code)
	}
}

func getAgain(ctx context.Context, e writeup.Exchange) (head, body string, code int, err error) {
	if err := retestValidateURL(e.URL); err != nil {
		return "", "", 0, err
	}
	ctx, cancel := context.WithTimeout(ctx, retestTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, e.URL, nil)
	if err != nil {
		return "", "", 0, err
	}
	for _, line := range strings.Split(e.ReqHead, "\n")[1:] {
		if k, v, ok := strings.Cut(strings.TrimSpace(line), ":"); ok && !strings.EqualFold(k, "Host") && !strings.EqualFold(k, "Accept-Encoding") {
			req.Header.Add(k, strings.TrimSpace(v))
		}
	}
	resp, err := hitClient().Do(req)
	if err != nil {
		return "", "", 0, err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, writeupBodyMax))
	if err != nil && len(raw) == 0 {
		return "", "", 0, err
	}
	var b strings.Builder
	b.WriteString("HTTP/1.1 " + resp.Status + "\n")
	_ = resp.Header.Write(&b)
	return headText(b.String()), strings.ReplaceAll(strings.ToValidUTF8(string(raw), "."), "\x00", ""), resp.StatusCode, nil
}

// hitsOfNewTemplates are the first hits of templates without a judged hit, at most that many.
func hitsOfNewTemplates(list []*db.Finding, most int) (out []*db.Finding) {
	judged := map[string]bool{}
	for _, f := range list {
		id := strings.ToLower(f.TemplateID)
		if _, asked := judged[id]; !asked {
			yes, err := db.TemplateJudged(f.TemplateID)
			if err != nil {
				log.Printf("[reports] template %s: %v", f.TemplateID, err)
			}
			judged[id] = yes || err != nil || id == ""
		}
		if !judged[id] && len(out) < most {
			out = append(out, f)
		}
	}
	return out
}

// queueHitReports has an AI look at a scan's new hits and write their reports (hitWanted).
// The rest keep the plain one until somebody asks.
func queueHitReports(scanID string, created []*db.Finding) {
	unlimited, most := unlimitedAI(), hitReportsPerScan
	if unlimited {
		most = hitReportsUnlimited
	}
	list := slices.DeleteFunc(slices.Clone(created), func(f *db.Finding) bool { return !hitWanted(f, unlimited) })
	slices.SortStableFunc(list, func(a, b *db.Finding) int {
		return triage.SeverityRank(b.Severity) - triage.SeverityRank(a.Severity)
	})
	if all := len(list); all > most {
		rest := list[most:]
		if list = list[:most:most]; !unlimited {
			list = append(list, hitsOfNewTemplates(rest, hitReportsNew)...)
		}
		log.Printf("[reports] %s: %d of %d hits get a written report, the worst ones", scanID, len(list), all)
	}
	for _, f := range list {
		if err := askWriteup(f.ID, db.WriteupHit, false); err != nil {
			log.Printf("[reports] finding %s: %v", strconv.FormatInt(f.ID, 10), err)
		}
	}
}
