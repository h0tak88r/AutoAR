package api

// The report of a scan's hit (internal/writeup/hit.go): title, Summary, Steps to reproduce,
// PoC, Impact. Until an AI wrote one, the page and the agents see the same parts made of
// what the scan stored.

import (
	"context"
	"encoding/json"
	"io"
	"log"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"github.com/h0tak88r/AutoAR/internal/brain"
	"github.com/h0tak88r/AutoAR/internal/db"
	"github.com/h0tak88r/AutoAR/internal/triage"
	"github.com/h0tak88r/AutoAR/internal/writeup"
)

// How many hits of one scan an AI looks at and writes up unasked, the worst first: with an
// AI that is paid by the call, and with an unlimited plan.
const (
	hitReportsPerScan   = 30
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
	if len(list) > most {
		log.Printf("[reports] %s: %d of %d hits get a written report, the worst ones", scanID, most, len(list))
		list = list[:most]
	}
	for _, f := range list {
		if err := askWriteup(f.ID, db.WriteupHit, false); err != nil {
			log.Printf("[reports] finding %s: %v", strconv.FormatInt(f.ID, 10), err)
		}
	}
}
