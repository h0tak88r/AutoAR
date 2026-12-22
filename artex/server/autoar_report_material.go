package server

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/evidence"
	"github.com/Autumn-27/artex/sandbox"
	"github.com/Autumn-27/artex/scopeguard"
	"github.com/Autumn-27/artex/traffic"
)

// What the report writer works with in AutoAR mode: everything it needs about a
// finding in one text, and the proof request sent once more before a report counts
// as ready to submit.

const (
	materialText       = 5000 // the worker's evidence
	materialHead       = 1200
	materialBody       = 2400 // the body of a proof
	materialSideBody   = 700  // any other body
	materialAround     = 500  // around a value of the request further down a long body
	materialOthers     = 40
	materialCandidates = 8
	materialPerRoute   = 60 // captured exchanges of one route that are looked at
	materialReadCap    = 1 << 20

	materialChecks    = 5 // later checks of the finding, see pickLaterChecks
	materialCheckText = 1500

	proofReplayTimeout = 30 * time.Second
)

var (
	materialURL       = regexp.MustCompile(`(?:\b(GET|POST|PUT|PATCH|DELETE|HEAD) +)?(https?://[^\s"'<>\x60]+)`)
	materialPath      = regexp.MustCompile(`\b(GET|POST|PUT|PATCH|DELETE|HEAD) (/[^\s"'<>\x60]*)`)
	materialWord      = regexp.MustCompile(`[\pL\pN][\pL\pN@._:+-]+[\pL\pN]`)
	materialVariable  = regexp.MustCompile(`\\\{[^/]*?\\\}|:[a-zA-Z_]+`)
	triggerFindingID  = regexp.MustCompile(`"finding_id":\s*"?(\d+)`)
	replayChangesPath = regexp.MustCompile(`(?i)(?:delete|remove|destroy|logout|signout|sign-out|unsubscribe|deactivate|cancel|confirm|approve|purchase|checkout|transfer|withdraw|reset|revoke)`)
	replayLoginPath   = regexp.MustCompile(`(?i)login|log-in|signin|sign-in|auth|sso`)
	replayDenied      = regexp.MustCompile(`(?i)"errors?"\s*:|\b(?:forbidden|unauthori[sz]ed|access denied|permission|not (?:allowed|authori[sz]ed|permitted|found|shared))\b`)
	replayGraphQLRead = regexp.MustCompile(`(?s)^\s*\{.*"query"\s*:\s*"\s*(?:query\b|\{)`)
)

// reportFindings names the findings a run of the report writer is about. The names
// and texts of a finding are escaped in the trigger data, so they add none.
func (s *Server) reportFindings(agentKey, msg string) []int64 {
	if s.autoar == nil || agentKey != reportRetryAgent {
		return nil
	}
	var ids []int64
	for _, m := range triggerFindingID.FindAllStringSubmatch(msg, -1) {
		if id, err := strconv.ParseInt(m[1], 10, 64); err == nil && !slices.Contains(ids, id) {
			ids = append(ids, id)
		}
	}
	return ids
}

type reportFindingsKey struct{}

func withReportFindings(ctx context.Context, ids []int64) context.Context {
	if len(ids) == 0 {
		return ctx
	}
	return context.WithValue(ctx, reportFindingsKey{}, ids)
}

// reportTarget is the finding a run of the report writer means by id. Findings and
// nodes are numbered apart, so the wrong one of the two numbers is often another
// finding: a run writes only to the findings it was started for.
func (s *Server) reportTarget(ctx context.Context, id int64) (*db.DBFinding, error) {
	ids, _ := ctx.Value(reportFindingsKey{}).([]int64)
	if len(ids) == 0 {
		return nil, nil // not such a run
	}
	var byNode *db.DBFinding
	for _, own := range ids {
		f, err := s.m.pg.GetFinding(own)
		if err != nil {
			return nil, err
		}
		if f != nil && f.ID == id {
			return f, nil
		}
		if f != nil && ptrInt64(f.NodeID) == id {
			byNode = f
		}
	}
	if byNode == nil {
		return nil, fmt.Errorf("this run is about finding_id %s only", strings.Trim(fmt.Sprint(ids), "[]"))
	}
	return byNode, nil
}

// addReportMaterial puts the material of the findings a run is about into its
// first message, so that the writer does not collect it call by call.
func (s *Server) addReportMaterial(ctx context.Context, ids []int64, msg string) string {
	if len(ids) == 0 {
		return msg
	}
	var all []string
	for _, id := range ids {
		f, err := s.m.pg.GetFinding(id)
		if err != nil || f == nil {
			return msg
		}
		s.autoar.reports.end(id) // one that broke off
		text, run, err := s.reportMaterial(ctx, f)
		if err != nil {
			log.Printf("[autoar] material for the report of finding %d: %v", id, err)
			return msg // get_finding_traffic answers with the same text
		}
		all = append(all, text+s.startReportRun(f, run))
	}
	// The general instructions ask for the calls the material replaces.
	if head, _, ok := strings.Cut(msg, reporterToolCallMessage); ok {
		msg = head + "A worker registered this finding. Judge it and save its report."
	}
	return msg + agent.FrameTriggerData(strings.Join(all, "\n\n"))
}

// startReportRun notes what the run that starts now goes by. A finding that is
// proven and reported can only gain by what is new, and the run is told so.
func (s *Server) startReportRun(f *db.DBFinding, run reportRun) string {
	closed := strings.HasPrefix(f.Report, "Not reported: ") || strings.HasPrefix(f.Report, "Duplicate: ")
	news := run.version > f.ReportEvidenceVersion || len(run.checks) > 0
	run.lead = f.ReportLead
	run.proven = f.VerificationStatus == db.VerificationVerified && f.Report != "" && !closed && (run.lead || run.proven && news)
	s.autoar.reports.start(f.ID, run)
	switch {
	case !run.proven:
		return ""
	case run.lead:
		return "\nTHIS FINDING IS PROVEN, but its report is still the one of a lead. Bind the exchange that proves it and save the full report with verdict submit. When no captured exchange proves it, answer \"saved\" without a call.\n"
	}
	return fmt.Sprintf("\nTHIS FINDING IS PROVEN AND REPORTED (CVSS %.1f, %s), and there is something new: a later check or bound traffic. When that shows more harm of this same bug, bind its exchange as proof and save the stronger report with verdict submit. "+
		"A different bug has a finding of its own and does not belong here. When nothing shows more harm, answer \"saved\" without a call.\n", savedScore(f), f.Name)
}

// reportRunDone closes a run that ended well: a proven finding for which it saved
// nothing keeps the report it has. A run that broke off is started again.
func (s *Server) reportRunDone(ctx context.Context) {
	ids, _ := ctx.Value(reportFindingsKey{}).([]int64)
	for _, id := range ids {
		if run, _ := s.autoar.reports.run(id); run.proven {
			if err := s.m.pg.KeepFindingReport(id, run.version, run.checks); err != nil {
				log.Printf("[autoar] finding %d: %v", id, err)
				continue
			}
			s.autoar.reports.saved(id)
		}
		s.autoar.reports.end(id)
	}
}

// pickLaterChecks chooses the later checks a writer is shown: the new ones that show
// something, the other new ones, then the known ones in the same order. news are the
// new ones that count as shown. One that shows something and has no room waits for
// another run.
func pickLaterChecks(all []db.LaterCheck) (show []db.LaterCheck, news []int64) {
	order := make([]int, len(all))
	for i := range order {
		order[i] = i
	}
	rank := func(c db.LaterCheck) (n int) {
		if c.Outcome != "verified" {
			n++
		}
		if c.Seen {
			n += 2
		}
		return n
	}
	slices.SortFunc(order, func(a, b int) int { return cmp.Or(rank(all[a])-rank(all[b]), b-a) })
	for n, i := range order {
		if !all[i].Seen && (n < materialChecks || rank(all[i]) > 0) {
			news = append(news, all[i].ID)
		}
	}
	order = order[:min(len(order), materialChecks)]
	slices.Sort(order)
	for _, i := range order {
		show = append(show, all[i])
	}
	return show, news
}

// reportMaterial is all a report about f is written from, and what a run that reads
// it has seen. proven only says that there is proof traffic.
func (s *Server) reportMaterial(ctx context.Context, f *db.DBFinding) (string, reportRun, error) {
	tr, err := s.m.pg.GetFindingTraffic(ctx, f.ID)
	if err != nil {
		return "", reportRun{}, err
	}
	hide := newSessionNames(tr.Bindings)
	var b strings.Builder
	fmt.Fprintf(&b, "FINDING finding_id %d, evidence_version %d\n", f.ID, tr.Version)
	fmt.Fprintf(&b, "Class: %s\nName: %s\nWorker's severity: %s\nSummary: %s\nWorker's evidence:\n%s\n", f.VulnClass, f.Name, f.Severity, f.Summary, clipBytes(f.Evidence, materialText))
	for _, x := range [][2]string{{"Counterevidence", f.Counterevidence}, {"Confidence", f.ConfidenceRationale}, {"Last verdict", f.VerificationNote}} {
		if strings.TrimSpace(x[1]) != "" {
			fmt.Fprintf(&b, "%s: %s\n", x[0], clipBytes(x[1], 1000))
		}
	}
	if f.Status != "" && f.Status != db.FindingPending {
		fmt.Fprintf(&b, "Status set by a person: %s\n", f.Status)
	}

	b.WriteString("\nBOUND TRAFFIC")
	if len(tr.Bindings) == 0 {
		b.WriteString(": none\n")
	}
	store, bodies := s.evidenceStore(), map[string]string{}
	for _, x := range tr.Bindings {
		fmt.Fprintf(&b, "\n--- %s, binding_id %d", x.Role, x.ID)
		if x.Note != "" {
			b.WriteString(", note: " + clipBytes(x.Note, 300))
		}
		limit := materialSideBody
		if x.Role == "proof" {
			limit = materialBody
		}
		b.WriteString("\n" + clipBytes(leanHeaders(strings.TrimSpace(x.Snapshot.ReqHead)), materialHead) + "\n")
		if x.Snapshot.ReqLen > 0 {
			b.WriteString("\n" + materialBodyText(store, x.Snapshot, "request", materialSideBody) + "\n")
		}
		b.WriteString("\n" + clipBytes(leanHeaders(statusLine(strings.TrimSpace(x.Snapshot.RespHead))), materialHead) + "\n")
		body := materialBodyText(store, x.Snapshot, "response", limit)
		if first, ok := bodies[x.Snapshot.RespHash]; ok && len(body) > 200 {
			body = "[the same body as " + first + "]"
		} else {
			bodies[x.Snapshot.RespHash] = fmt.Sprintf("binding_id %d", x.ID)
		}
		b.WriteString("\n" + body + "\n")
	}
	later, err := s.m.pg.LaterChecks(ctx, f.ID)
	if err != nil {
		return "", reportRun{}, err
	}
	checks, news := pickLaterChecks(later)
	told := ""
	if !hasProof(tr) {
		told = f.Evidence + "\n" + f.Summary + "\n" + f.Counterevidence
	}
	if len(checks) > 0 {
		b.WriteString("\nLATER CHECKS OF THIS FINDING, by the workers who followed it up\n")
		for _, c := range checks {
			text := c.Summary + "\n" + clipBytes(c.Detail, materialCheckText) + "\n" + clipBytes(c.Evidence, materialCheckText/2)
			fmt.Fprintf(&b, "--- %s\n%s\n", cmp.Or(c.Outcome, "observed"), strings.TrimSpace(text))
			told += "\n" + c.Summary + "\n" + c.Detail + "\n" + c.Evidence
		}
	}
	if told != "" {
		b.WriteString(s.materialCandidates(f, told, tr.Bindings, hide))
	}
	b.WriteString(s.materialCallbacks(ctx, f, tr.Bindings))

	others, err := s.m.pg.ListFindingsFiltered(db.FindingFilter{TaskID: strconv.FormatInt(ptrInt64(f.TaskID), 10)}, materialOthers+1)
	if err != nil {
		return "", reportRun{}, err
	}
	b.WriteString("\nOTHER FINDINGS OF THIS TASK\n")
	n := 0
	for _, o := range others {
		if o.ID == f.ID {
			continue
		}
		n++
		fmt.Fprintf(&b, "- finding_id %d [%s] %s: %s", o.ID, materialState(o), o.VulnClass, clipBytes(o.Name, 200))
		if t, err := s.m.pg.GetFindingTraffic(ctx, o.ID); err == nil {
			for _, x := range t.Bindings {
				if x.Role == "proof" {
					fmt.Fprintf(&b, "; proof: %s %s", x.Snapshot.Method, clipBytes(x.Snapshot.URL, 200))
				}
			}
		}
		b.WriteString("\n")
	}
	if n == 0 {
		b.WriteString("none\n")
	}
	b.WriteString(s.materialSessions(hide))
	return hide.replace(b.String()), reportRun{version: tr.Version, checks: news, proven: hasProof(tr)}, nil
}

// materialSessions shows the captured answers that handed out the sessions of the
// bound requests: they say whose session it is and how to get one.
func (s *Server) materialSessions(hide *sessionNames) string {
	tr := s.m.Traffic()
	if tr == nil {
		return ""
	}
	var out strings.Builder
	for i, v := range hide.values {
		if len(v) < 12 || i >= 6 {
			continue
		}
		rows, _, err := tr.Page(traffic.PageQuery{Body: v, RespMin: -1, RespMax: -1, Order: "asc"}, 0, 5)
		if err != nil {
			continue
		}
		for _, m := range rows {
			req, resp, err := tr.Get(m.ID)
			if err != nil || strings.Contains(req, v) || !strings.Contains(resp, v) {
				continue
			}
			line, _, _ := strings.Cut(strings.TrimSpace(req), "\n")
			fmt.Fprintf(&out, "- <SESSION_%d>: %s %s -> %s\n", i+1, strings.TrimSpace(line), clipBytes(bodyOf(req), 300), clipBytes(bodyOf(resp), 400))
			break
		}
	}
	if out.Len() == 0 {
		return ""
	}
	return "\nWHERE THE SESSIONS COME FROM\n" + out.String()
}

func bodyOf(raw string) string {
	_, body, _ := strings.Cut(strings.ReplaceAll(raw, "\r\n", "\n"), "\n\n")
	return strings.TrimSpace(body)
}

// trimSentence takes off what follows a URL in a text and is not part of it.
func trimSentence(u string) string {
	for u != "" {
		last := u[len(u)-1]
		open, closing := map[byte]string{')': "(", ']': "[", '}': "{"}[last]
		if !strings.ContainsRune(".,;:", rune(last)) && (!closing || strings.Count(u, open) >= strings.Count(u, string(last))) {
			break
		}
		u = u[:len(u)-1]
	}
	return u
}

func ptrInt64(p *int64) int64 {
	if p == nil {
		return 0
	}
	return *p
}

func materialState(f *db.DBFinding) string {
	switch note := f.VerificationNote; {
	case f.Status != "" && f.Status != db.FindingPending:
		return f.Status
	case strings.HasPrefix(note, "Duplicate: "):
		return clipBytes(note, 30)
	case f.VerificationStatus == db.VerificationFalsePositive:
		return "rejected"
	case f.ReportHash == "":
		return "no report yet"
	case strings.HasPrefix(note, leadNotePrefix):
		return "lead"
	}
	return "reported"
}

// materialCandidates shows the captured exchanges that text tells about, in the
// order they were sent: the evidence while no proof is bound yet, and later checks. A
// busy route has many: first come those whose request and answer the worker quotes,
// and of requests that differ only in time one is enough.
func (s *Server) materialCandidates(f *db.DBFinding, text string, bound []db.FindingTrafficBinding, hide *sessionNames) string {
	tr := s.m.Traffic()
	if tr == nil {
		return ""
	}
	said := materialWords(text)
	seen := map[string]bool{}
	for _, b := range bound {
		seen[b.Snapshot.SourceTrafficID] = true
	}
	var all []materialExchange
	for _, w := range materialRoutes(text) {
		all = append(all, w.exchanges(tr, strconv.FormatInt(ptrInt64(f.TaskID), 10), said, seen)...)
	}
	// The best of every route before the second best of one.
	slices.SortStableFunc(all, func(a, b materialExchange) int {
		return cmp.Or(cmp.Compare(a.rank, b.rank), cmp.Compare(b.said, a.said))
	})
	all = all[:min(len(all), materialCandidates)]
	slices.SortStableFunc(all, func(a, b materialExchange) int {
		return cmp.Or(cmp.Compare(a.ts, b.ts), cmp.Compare(a.id, b.id))
	})
	if len(all) == 0 {
		return "\nNo captured exchange has a URL of the evidence.\n"
	}
	var out strings.Builder
	for _, x := range all {
		hide.learn(x.req)
		fmt.Fprintf(&out, "\n--- traffic_id %s\n%s\n\n%s\n", x.id, clipBytes(leanHeaders(x.req), materialHead), clipBytes(leanHeaders(statusLine(x.resp)), materialHead+materialSideBody))
	}
	return "\nCAPTURED, NOT BOUND YET, in the order they were sent (bind what proves the bug with bind_finding_traffic)\n" + out.String()
}

// materialRoute is a request the evidence names. Without a method any will do.
type materialRoute struct {
	method, host, search string
	path                 *regexp.Regexp
}

// materialExchange is a captured exchange of a route. said is how much of it the
// evidence quotes, rank its place among those of the route.
type materialExchange struct {
	id, req, resp string
	ts            int64
	said          float64
	rank          int
}

func materialRoutes(text string) []materialRoute {
	var out []materialRoute
	seen := map[string]bool{}
	add := func(method, host, path string) {
		if key := method + " " + host + path; host+path != "/" && !seen[key] && len(out) < 20 {
			seen[key] = true
			search, _, _ := strings.Cut(path, "{")
			search, _, _ = strings.Cut(search, "/:")
			out = append(out, materialRoute{method, host, search,
				regexp.MustCompile("^" + materialVariable.ReplaceAllString(regexp.QuoteMeta(path), "[^/]+") + "$")})
		}
	}
	for _, m := range materialURL.FindAllStringSubmatch(text, -1) {
		if u, err := url.Parse(trimSentence(m[2])); err == nil {
			add(m[1], u.Hostname(), cmp.Or(u.Path, "/"))
		}
	}
	for _, m := range materialPath.FindAllStringSubmatch(text, -1) {
		path, _, _ := strings.Cut(trimSentence(m[2]), "?")
		add(m[1], "", path)
	}
	return out
}

func (w materialRoute) exchanges(tr *traffic.Traffic, task string, said, seen map[string]bool) []materialExchange {
	q := traffic.PageQuery{Host: w.host, Method: w.method, Query: w.search, TaskID: task, RespMin: -1, RespMax: -1}
	rows, _, err := tr.Page(q, 0, 500)
	if err == nil && len(rows) == 0 { // recorded by a browser or by hand
		q.TaskID = ""
		rows, _, err = tr.Page(q, 0, 500)
	}
	if err != nil {
		return nil
	}
	best, looked := map[string]int{}, 0
	var out []materialExchange
	for _, m := range rows {
		u, err := url.Parse(m.URL)
		if err != nil || seen[m.ID] || looked == materialPerRoute || !w.path.MatchString(u.Path) && !w.path.MatchString(u.EscapedPath()) {
			continue
		}
		looked++
		seen[m.ID] = true
		req, resp, err := tr.Get(m.ID)
		if err != nil {
			continue
		}
		x := materialExchange{id: m.ID, ts: m.TS, req: strings.TrimSpace(req), resp: strings.TrimSpace(resp)}
		query, _ := url.QueryUnescape(u.RawQuery)
		x.said = quotedShare(said, query+"\n"+bodyOf(req)) + quotedShare(said, bodyOf(resp))
		if said[strconv.Itoa(m.Status)] {
			x.said += 0.2
		}
		// The same request of the same session with the same outcome.
		key := fmt.Sprint(m.Method, m.URL, m.Status, boundSecrets([]db.FindingTrafficBinding{{Snapshot: db.TrafficEvidenceSnapshot{ReqHead: req}}}), bodyOf(req))
		if i, ok := best[key]; !ok {
			best[key] = len(out)
			out = append(out, x)
		} else if x.said > out[i].said {
			out[i] = x
		}
	}
	slices.SortStableFunc(out, func(a, b materialExchange) int { return cmp.Compare(b.said, a.said) })
	for i := range out {
		out[i].rank = i
	}
	return out
}

func materialWords(text string) map[string]bool {
	out := map[string]bool{}
	for _, w := range materialWord.FindAllString(text, -1) {
		out[w] = true
	}
	return out
}

// quotedShare is how much of a text the evidence repeats: ids, times and names say
// which of many equal requests the worker means.
func quotedShare(said map[string]bool, text string) float64 {
	words := materialWords(clipBytes(text, 20_000))
	if len(words) == 0 {
		return 0
	}
	n := 0
	for w := range words {
		if said[w] {
			n++
		}
	}
	return float64(n) / float64(len(words))
}

// materialNoise are headers that say nothing about a bug; every exchange has a
// dozen of them.
var materialNoise = map[string]bool{"accept-encoding": true, "accept-language": true, "connection": true, "keep-alive": true,
	"proxy-connection": true, "user-agent": true, "content-length": true, "transfer-encoding": true, "date": true, "server": true,
	"x-powered-by": true, "x-frame-options": true, "x-content-type-options": true, "x-xss-protection": true, "referrer-policy": true,
	"permissions-policy": true, "strict-transport-security": true, "report-to": true, "nel": true, "alt-svc": true}

func leanHeaders(raw string) string {
	head, body, found := strings.Cut(strings.ReplaceAll(raw, "\r\n", "\n"), "\n\n")
	html := strings.Contains(strings.ToLower(head), "text/html")
	var keep []string
	for line := range strings.SplitSeq(head, "\n") {
		name, value, _ := strings.Cut(line, ":")
		name = strings.ToLower(strings.TrimSpace(name))
		if materialNoise[name] || name == "accept" && strings.TrimSpace(value) == "*/*" || strings.HasPrefix(name, "cross-origin-") ||
			!html && strings.HasPrefix(name, "content-security-policy") {
			continue
		}
		keep = append(keep, line)
	}
	head = strings.TrimSpace(strings.Join(keep, "\n"))
	if found {
		head += "\n\n" + body
	}
	return head
}

// materialBodyText is the start of a captured body and, in a long one, the place
// where a value of the request comes back.
func materialBodyText(store *evidence.Store, snap db.TrafficEvidenceSnapshot, side string, limit int) string {
	file, total, err := store.OpenBody(snap, side)
	if err != nil {
		return "[the body cannot be read: " + err.Error() + "]"
	}
	defer file.Close()
	raw, err := io.ReadAll(io.LimitReader(file, materialReadCap))
	if err == nil && side == "response" {
		raw, _, err = decodeEvidenceBody(snap.RespHead, raw, materialReadCap)
	}
	if err != nil {
		return "[the body cannot be read: " + err.Error() + "]"
	}
	if !utf8.Valid(raw) && int64(len(raw)) >= total || slices.Contains(raw, 0) {
		return fmt.Sprintf("[binary body, %d bytes]", total)
	}
	body := strings.ToValidUTF8(string(raw), "")
	if len(body) <= limit {
		return body
	}
	out := clipBytes(body, limit)
	if u, err := url.Parse(snap.URL); err == nil && side == "response" {
		for _, vs := range u.Query() {
			for _, v := range vs {
				if at := strings.Index(body, v); len(v) > 3 && at >= limit {
					from, to := at-materialAround, min(at+len(v)+materialAround, len(body))
					return out + fmt.Sprintf("\n[at offset %d:]\n", from) + strings.ToValidUTF8(body[from:to], "")
				}
			}
		}
	}
	return out
}

func clipBytes(s string, max int) string {
	if len(s) <= max {
		return s
	}
	return strings.ToValidUTF8(s[:max], "") + fmt.Sprintf(" [... %d more bytes]", len(s)-max)
}

var bareStatusLine = regexp.MustCompile(`(?m)^HTTP(?:/[0-9.]+)? ([1-5][0-9]{2})[ \t]*$`)

// statusLine completes the captured "HTTP 200".
func statusLine(head string) string {
	return bareStatusLine.ReplaceAllStringFunc(head, func(l string) string {
		code, _ := strconv.Atoi(bareStatusLine.FindStringSubmatch(l)[1])
		return strings.TrimSpace(fmt.Sprintf("HTTP/1.1 %d %s", code, http.StatusText(code)))
	})
}

// sessionNames replaces session values by names, the same value by the same name:
// the writer sees which requests share a session and has no value it could copy.
type sessionNames struct{ values []string }

func newSessionNames(bindings []db.FindingTrafficBinding) *sessionNames {
	n := &sessionNames{}
	for _, b := range bindings {
		n.learn(b.Snapshot.ReqHead)
	}
	return n
}

func (n *sessionNames) learn(reqHead string) {
	for _, v := range boundSecrets([]db.FindingTrafficBinding{{Snapshot: db.TrafficEvidenceSnapshot{ReqHead: reqHead}}}) {
		if !slices.Contains(n.values, v) {
			n.values = append(n.values, v)
		}
	}
}

func (n *sessionNames) replace(s string) string {
	order := make([]int, len(n.values))
	for i := range order {
		order[i] = i
	}
	slices.SortFunc(order, func(a, b int) int { return len(n.values[b]) - len(n.values[a]) })
	for _, i := range order {
		s = strings.ReplaceAll(s, n.values[i], fmt.Sprintf("<SESSION_%d>", i+1))
	}
	return maskReportSecrets(s, nil)
}

// proofReplay is the result of sending a proof request once more.
type proofReplay struct {
	problem string // the answer is no longer the proof
	refused bool   // and it is a refusal, not other data
	note    string // what a person reads about it otherwise
}

// replayProof sends the proof request a report shows once more and compares the
// answer. Only requests that read are sent, inside the scope and at the rate of
// the hunt. An ended session or a target that does not answer is no
// contradiction: the note says that the proof was not repeated.
func (s *Server) replayProof(ctx context.Context, f *db.DBFinding, bindings []db.FindingTrafficBinding, code string, quotes []string) proofReplay {
	not := func(why string) proofReplay {
		return proofReplay{note: "The proof request was not sent again: " + why + "."}
	}
	proof := s.reportedProof(bindings, code, quotes)
	tr := s.m.Traffic()
	switch {
	case proof == nil:
		return not("no captured request is bound")
	case tr == nil || !s.m.TrafficEnabled():
		return not("traffic capture is off")
	}
	snap := proof.Snapshot
	u, err := url.Parse(snap.URL)
	if err != nil {
		return not("its URL cannot be read")
	}
	store := s.evidenceStore()
	var body []byte
	if snap.ReqLen > 0 {
		file, _, err := store.OpenBody(snap, "request")
		if err != nil {
			return not("its body cannot be read")
		}
		body, err = io.ReadAll(io.LimitReader(file, materialReadCap+1))
		file.Close()
		if err != nil || len(body) > materialReadCap {
			return not("its body cannot be read or is too long")
		}
	}
	read := snap.Method == http.MethodGet || snap.Method == http.MethodHead || snap.Method == http.MethodPost && replayGraphQLRead.Match(body)
	if !read || replayChangesPath.MatchString(u.Path) {
		return not("it changes data")
	}
	policy, err := s.replayPolicy(ptrInt64(f.TaskID))
	if err != nil {
		return not(err.Error())
	}
	if err := policy.CheckURL(ctx, snap.URL); err != nil {
		return not("it is not in the scope now (" + err.Error() + ")")
	}
	req := traffic.ReplayRequest{Method: snap.Method, URL: snap.URL, Body: body, ApplyRules: true,
		Dial: func(ctx context.Context, network, target string, open traffic.DialFunc) (net.Conn, error) {
			host, ps, err := net.SplitHostPort(target)
			if err != nil {
				return nil, err
			}
			port, err := strconv.Atoi(ps)
			if err != nil {
				return nil, err
			}
			addr, err := policy.ResolveAndCheckPort(ctx, host, port)
			if err != nil {
				return nil, err
			}
			return open(ctx, network, net.JoinHostPort(addr.String(), ps))
		}}
	for i, line := range strings.Split(snap.ReqHead, "\n") {
		name, value, ok := strings.Cut(strings.TrimRight(line, "\r"), ":")
		if i == 0 || !ok {
			continue
		}
		switch strings.ToLower(strings.TrimSpace(name)) {
		case "host", "accept-encoding", "if-none-match", "if-modified-since", "range", "upgrade":
		default:
			req.Headers = append(req.Headers, traffic.ReplayHeader{Name: strings.TrimSpace(name), Value: strings.TrimSpace(value)})
		}
	}
	ctx, cancel := context.WithTimeout(ctx, proofReplayTimeout)
	defer cancel()
	if err := guardPace(ctx, u.Hostname()); err != nil {
		return not("the rate limit of the hunt left no room")
	}
	res, err := tr.Replay(ctx, req)
	if err != nil {
		log.Printf("[autoar] finding %d: send the proof again: %v", f.ID, err)
		return not("the target did not answer")
	}
	_, answer, _ := strings.Cut(res.Raw, "\n")
	if _, b, ok := strings.Cut(answer, "\n\n"); ok {
		answer = b
	}
	return compareReplay(snap.Status, res, answer, quotes, boundSecrets(bindings))
}

// reportedProof is the bound proof the report is written from: the one whose answer
// holds its quotes, then one whose request it shows, then the newest. Proof found
// later is bound beside the first one, often from the same URL.
func (s *Server) reportedProof(bindings []db.FindingTrafficBinding, code string, quotes []string) (proof *db.FindingTrafficBinding) {
	best, store := 0, s.evidenceStore()
	for i, b := range bindings {
		if b.Role != "proof" {
			continue
		}
		fits := 0
		if body, err := readBoundResponse(store, b.Snapshot); err == nil {
			for _, q := range quotes {
				if q = normalizeEvidenceText(q); q != "" && quoteInBodies(q, []boundBody{body}) {
					fits += 2
				}
			}
		}
		if reportShowsURL(code, b.Snapshot.URL) {
			fits++
		}
		if proof == nil || fits >= best {
			proof, best = &bindings[i], fits
		}
	}
	return proof
}

// compareReplay judges the second answer to a proof request.
func compareReplay(want int, res traffic.ReplayResult, body string, quotes, secrets []string) proofReplay {
	was, now := normalizeEvidenceText(strings.Join(quotes, " ")), normalizeEvidenceText(body)
	switch location := replayLocation(res); {
	case res.Status == want:
		if was == "" || slices.ContainsFunc(quotes, func(q string) bool {
			q = normalizeEvidenceText(q)
			return q != "" && strings.Contains(now, q)
		}) {
			return proofReplay{note: fmt.Sprintf("The proof request was sent again before the report was saved: the same answer, HTTP %d.", res.Status)}
		}
	case res.Status == http.StatusUnauthorized, res.Status >= 300 && res.Status < 400 && replayLoginPath.MatchString(location):
		return proofReplay{note: fmt.Sprintf("The proof request was sent again, but its session has ended (HTTP %d). Send it with a new session before you submit.", res.Status)}
	case res.Status == http.StatusTooManyRequests, res.Status >= 500:
		return proofReplay{note: fmt.Sprintf("The proof request was sent again, but the target answered HTTP %d. Repeat it before you submit.", res.Status)}
	}
	return proofReplay{refused: res.Status != want || replayDenied.MatchString(now) && !replayDenied.MatchString(was), problem: fmt.Sprintf("the server sent the proof request again just now and the answer no longer shows the bug: it was HTTP %d with the quoted evidence, now it is HTTP %d, body: %s. Quote a part of the proof that does not change with each answer, or use verdict lead",
		want, res.Status, clipBytes(maskReportSecrets(strings.TrimSpace(body), secrets), 500))}
}

// after is r in the light of what the hunt changed since the proof.
func (r proofReplay) after(u undoing) proofReplay {
	switch {
	case r.problem == "" || u.by == "":
	case !r.refused || u.whole:
		return proofReplay{note: "The proof request was sent again and its answer has changed: after the proof the hunt sent " + u.by + ". Follow the steps from the start before you submit."}
	case u.given != "":
		r.problem += ". Before the proof the hunt sent " + u.given + ", which is not in the evidence, and " + u.by + " took it back afterwards. " +
			"If it gave the account the right to this answer, it is not a bug: use verdict reject. If the bug needs it, bind it as supporting and write it into the steps"
	}
	return r
}

func replayLocation(res traffic.ReplayResult) string {
	for _, h := range res.Headers {
		if strings.EqualFold(h.Name, "Location") {
			return h.Value
		}
	}
	return ""
}

// replayPolicy is what a hunt may reach, also after its end: the report of a last
// finding is written when the hunt is over. A paused hunt sends nothing.
func (s *Server) replayPolicy(taskID int64) (*sandbox.EgressPolicy, error) {
	id := strconv.FormatInt(taskID, 10)
	t := s.m.ResolveTask(id)
	if t == nil || s.engine.IsDeleting(id) {
		return nil, errors.New("its hunt no longer exists")
	}
	if !db.IsTerminal(t.lifecycleSnapshot().Status) && s.engine.IsPaused(id) {
		return nil, errors.New("the hunt is paused")
	}
	info, rules, err := readTaskScope(s.m.pg, s.m.dir, id, false)
	if err != nil {
		return nil, errors.New("the scope cannot be read")
	}
	pins, err := s.m.pg.ListTargetPins(db.TargetScopeRef{TaskID: taskID})
	if err != nil {
		return nil, errors.New("the scope cannot be read")
	}
	return buildScopePolicy(id, info, rules, pins, nil, scopeguard.Never(s.ownAddrs()...))
}
