package api

// Retester. Re-runs a finding's stored PoC by replaying its captured request /
// curl, compares the new response against the stored evidence signal, and
// records a timestamped verdict (still_reproducible / fixed / cannot_confirm)
// with a reproduction count (attempts N, reproduced M). The original finding
// evidence is never overwritten — the retest is appended to finding_retests —
// and a finding that no longer reproduces is auto-moved to the fixed state.
//
// Safety: every replay goes through the SSRF-guarded public client, the URL is
// re-validated per hop, attempts are capped, and a per-request timeout applies.

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/h0tak88r/AutoAR/internal/db"
	"github.com/h0tak88r/AutoAR/internal/utils"
)

const (
	retestDefaultAttempts = 3
	retestMaxAttempts     = 10
	retestTimeout         = 20 * time.Second
	retestBodyBytes       = 8000
	retestSnippetBytes    = 500
)

// retestActiveStatuses are the states a finding is auto-moved out of when a
// retest finds it fixed. A finding already filed or closed keeps its status —
// the retest verdict is still recorded.
var retestActiveStatuses = map[string]bool{
	"discovered": true, "validated": true, "drafted": true, "approved": true,
}

// Seams for tests: in production the replay validates the URL against the SSRF
// guard and uses the public client; tests point these at a fake target.
var (
	retestValidateURL = utils.ValidatePublicHTTPURL
	retestClient      = func() *http.Client { return utils.NewPublicHTTPClient(retestTimeout) }
)

// retestSignal is what a reproduced hit looks like, derived from the stored
// evidence: any of the needles present in the new response, or (when there is
// no needle) the stored response's status code recurring.
type retestSignal struct {
	Needles   []string `json:"needles,omitempty"`
	Status    int      `json:"status,omitempty"`
	HasStatus bool     `json:"-"`
}

func (s retestSignal) usable() bool { return len(s.Needles) > 0 || s.HasStatus }

// retestAttempt is one replay's outcome.
type retestAttempt struct {
	Status  int    `json:"status"`
	Matched bool   `json:"matched"`
	Snippet string `json:"snippet,omitempty"`
	Error   string `json:"error,omitempty"`
}

// retestRequest is the replayable request recovered from the stored PoC.
type retestRequest struct {
	Method string      `json:"method"`
	URL    string      `json:"url"`
	Header http.Header `json:"-"`
	Body   string      `json:"-"`
}

// decideRetestVerdict maps the attempts against the signal to a verdict and the
// reproduced count. reproduced>0 => still_reproducible; zero reproductions with
// every attempt actually run and a usable signal => fixed; anything else (no
// usable signal, a replay that could not run, nothing to replay) => cannot
// confirm, which never silently reads as fixed.
func decideRetestVerdict(sig retestSignal, attempts []retestAttempt) (verdict string, reproduced int) {
	ran := 0
	for _, a := range attempts {
		if a.Error == "" {
			ran++
		}
		if a.Matched {
			reproduced++
		}
	}
	switch {
	case reproduced > 0:
		return db.RetestReproducible, reproduced
	case len(attempts) > 0 && ran == len(attempts) && sig.usable():
		return db.RetestFixed, 0
	default:
		return db.RetestCannotConfirm, reproduced
	}
}

// retestFinding re-runs finding id's stored PoC up to maxAttempts times and
// records the verdict. It returns the saved retest record and the refreshed
// finding.
func retestFinding(id int64, maxAttempts int) (*db.FindingRetest, *db.Finding, error) {
	f, err := db.GetFinding(id)
	if err != nil {
		return nil, nil, err
	}
	if maxAttempts <= 0 {
		maxAttempts = retestDefaultAttempts
	}
	if maxAttempts > retestMaxAttempts {
		maxAttempts = retestMaxAttempts
	}

	ev := parseEvidenceObject(f.Evidence)
	sig := retestSignalFrom(ev)
	spec, replayable := buildRetestRequest(f, ev)

	rec := &db.FindingRetest{FindingID: id}
	evObj := map[string]any{"signal": sig}

	if !replayable {
		rec.Verdict = db.RetestCannotConfirm
		rec.Summary = "no replayable request in the stored PoC (need a captured request, curl, or matched URL)"
		evObj["note"] = rec.Summary
		rec.Evidence = mustJSON(evObj)
		if err := db.SaveFindingRetest(rec); err != nil {
			return nil, nil, err
		}
		out, _ := db.GetFinding(id)
		return rec, out, nil
	}

	attempts := make([]retestAttempt, 0, maxAttempts)
	ctx := context.Background()
	for i := 0; i < maxAttempts; i++ {
		attempts = append(attempts, runRetestAttempt(ctx, spec, sig))
	}
	verdict, reproduced := decideRetestVerdict(sig, attempts)

	rec.Verdict = verdict
	rec.Attempts = len(attempts)
	rec.Reproduced = reproduced
	rec.Summary = fmt.Sprintf("replayed %s %s: %s (reproduced %d/%d)",
		spec.Method, spec.URL, strings.ReplaceAll(verdict, "_", " "), reproduced, len(attempts))
	evObj["replayed"] = spec
	evObj["attempts"] = attempts
	rec.Evidence = mustJSON(evObj)

	if err := db.SaveFindingRetest(rec); err != nil {
		return nil, nil, err
	}

	// Auto-move to the fixed state when it no longer reproduces, but only from an
	// active state — a filed or already-closed finding keeps its status.
	if verdict == db.RetestFixed && retestActiveStatuses[f.Status] {
		if err := db.UpdateFindingStatus(id, "fixed", "", ""); err != nil {
			rec.Summary += " (note: could not auto-move to fixed: " + err.Error() + ")"
		}
	}
	out, _ := db.GetFinding(id)
	return rec, out, nil
}

// runRetestAttempt sends one replay and scores it against the signal.
func runRetestAttempt(ctx context.Context, spec retestRequest, sig retestSignal) retestAttempt {
	if err := retestValidateURL(spec.URL); err != nil {
		return retestAttempt{Error: "blocked: " + clipStr(err.Error(), 200)}
	}
	reqCtx, cancel := context.WithTimeout(ctx, retestTimeout)
	defer cancel()
	var bodyReader io.Reader
	if spec.Body != "" {
		bodyReader = strings.NewReader(spec.Body)
	}
	req, err := http.NewRequestWithContext(reqCtx, spec.Method, spec.URL, bodyReader)
	if err != nil {
		return retestAttempt{Error: clipStr(err.Error(), 200)}
	}
	for k, vs := range spec.Header {
		for _, v := range vs {
			req.Header.Add(k, v)
		}
	}
	if req.Header.Get("User-Agent") == "" {
		req.Header.Set("User-Agent", "Mozilla/5.0 (compatible; AutoAR-retest)")
	}
	resp, err := retestClient().Do(req)
	if err != nil {
		return retestAttempt{Error: clipStr(err.Error(), 200)}
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, retestBodyBytes))
	full := retestResponseText(resp, body)
	return retestAttempt{
		Status:  resp.StatusCode,
		Matched: signalMatches(sig, full, resp.StatusCode),
		Snippet: clipStr(strings.TrimSpace(string(body)), retestSnippetBytes),
	}
}

// retestResponseText rebuilds a status line + headers + body string to match
// needles against (a token can live in a header as easily as the body).
func retestResponseText(resp *http.Response, body []byte) string {
	var b strings.Builder
	b.WriteString(resp.Proto + " " + resp.Status + "\n")
	for k, vs := range resp.Header {
		for _, v := range vs {
			b.WriteString(k + ": " + v + "\n")
		}
	}
	b.WriteString("\n")
	b.Write(body)
	return b.String()
}

// signalMatches reports whether a response reproduces the finding: a needle is
// present, or (needle-less) the stored status code recurs.
func signalMatches(sig retestSignal, full string, status int) bool {
	if len(sig.Needles) > 0 {
		for _, n := range sig.Needles {
			if n != "" && strings.Contains(full, n) {
				return true
			}
		}
		return false
	}
	if sig.HasStatus {
		return status == sig.Status
	}
	return false
}

// retestSignalFrom extracts the reproduction signal from stored evidence.
func retestSignalFrom(ev map[string]any) retestSignal {
	var sig retestSignal
	for _, s := range evStringSlice(ev["extracted"]) {
		if t := strings.TrimSpace(s); t != "" {
			sig.Needles = append(sig.Needles, t)
		}
	}
	if len(sig.Needles) == 0 {
		for _, k := range []string{"body", "match", "needle"} {
			if v := strings.TrimSpace(evString(ev[k])); v != "" {
				sig.Needles = append(sig.Needles, v)
				break
			}
		}
	}
	if st, ok := statusFromResponseLine(evString(ev["response"])); ok {
		sig.Status, sig.HasStatus = st, true
	}
	return sig
}

// buildRetestRequest recovers the request to replay from the stored PoC, in
// order of fidelity: the captured curl, the raw HTTP request, then the matched
// URL as a plain GET. ok is false when none yields a URL.
func buildRetestRequest(f *db.Finding, ev map[string]any) (retestRequest, bool) {
	if curl := evString(ev["curl"]); strings.TrimSpace(curl) != "" {
		if spec, ok := parseCurl(curl); ok {
			return spec, true
		}
	}
	scheme := "https"
	matched := firstNonEmptyStr(evString(ev["matched_at"]), f.MatchedAt)
	if strings.HasPrefix(strings.ToLower(matched), "http://") {
		scheme = "http"
	}
	if raw := evString(ev["request"]); strings.TrimSpace(raw) != "" {
		if spec, ok := parseRawRequest(raw, scheme, matched); ok {
			return spec, true
		}
	}
	if u := strings.TrimSpace(matched); u != "" && (strings.HasPrefix(strings.ToLower(u), "http://") || strings.HasPrefix(strings.ToLower(u), "https://")) {
		return retestRequest{Method: http.MethodGet, URL: u, Header: http.Header{}}, true
	}
	return retestRequest{}, false
}

// parseCurl pulls method, URL, headers and body out of a captured curl command.
func parseCurl(curl string) (retestRequest, bool) {
	toks := tokenizeShell(curl)
	spec := retestRequest{Method: "", Header: http.Header{}}
	for i := 0; i < len(toks); i++ {
		t := toks[i]
		next := func() string {
			if i+1 < len(toks) {
				i++
				return toks[i]
			}
			return ""
		}
		switch {
		case t == "-X" || t == "--request":
			spec.Method = strings.ToUpper(next())
		case t == "-H" || t == "--header":
			if k, v, ok := strings.Cut(next(), ":"); ok {
				spec.Header.Add(strings.TrimSpace(k), strings.TrimSpace(v))
			}
		case t == "-d" || t == "--data" || t == "--data-raw" || t == "--data-binary" || t == "--data-urlencode":
			spec.Body = next()
		case strings.HasPrefix(strings.ToLower(t), "http://") || strings.HasPrefix(strings.ToLower(t), "https://"):
			if spec.URL == "" {
				spec.URL = t
			}
		}
	}
	if spec.URL == "" {
		return retestRequest{}, false
	}
	if spec.Method == "" {
		if spec.Body != "" {
			spec.Method = http.MethodPost
		} else {
			spec.Method = http.MethodGet
		}
	}
	return spec, true
}

// parseRawRequest turns a captured raw HTTP request into a replayable spec,
// combining its request-line path with the scheme + host of the matched URL (or
// the Host header).
func parseRawRequest(raw, scheme, matched string) (retestRequest, bool) {
	raw = strings.ReplaceAll(raw, "\r\n", "\n")
	head, body, _ := strings.Cut(raw, "\n\n")
	lines := strings.Split(head, "\n")
	if len(lines) == 0 || strings.TrimSpace(lines[0]) == "" {
		return retestRequest{}, false
	}
	parts := strings.Fields(strings.TrimSpace(lines[0]))
	if len(parts) < 2 {
		return retestRequest{}, false
	}
	method, path := strings.ToUpper(parts[0]), parts[1]
	header := http.Header{}
	host := "" // request authority (host[:port]) — the Host header wins
	for _, ln := range lines[1:] {
		k, v, ok := strings.Cut(ln, ":")
		if !ok {
			continue
		}
		k, v = strings.TrimSpace(k), strings.TrimSpace(v)
		if strings.EqualFold(k, "Host") {
			host = v
			continue
		}
		// Hop-by-hop / length headers are recomputed by the client.
		if strings.EqualFold(k, "Content-Length") || strings.EqualFold(k, "Connection") {
			continue
		}
		header.Add(k, v)
	}
	// No Host header: take the authority (host:port) from the matched URL, so the
	// replay keeps the original port instead of defaulting to 80/443.
	if host == "" {
		if u, err := url.Parse(strings.TrimSpace(matched)); err == nil && u.Host != "" {
			host = u.Host
		} else {
			host = db.HostOf(matched)
		}
	}
	if host == "" {
		return retestRequest{}, false
	}
	var target string
	if strings.HasPrefix(strings.ToLower(path), "http://") || strings.HasPrefix(strings.ToLower(path), "https://") {
		target = path
	} else {
		if !strings.HasPrefix(path, "/") {
			path = "/" + path
		}
		target = scheme + "://" + host + path
	}
	return retestRequest{Method: method, URL: target, Header: header, Body: strings.TrimSpace(body)}, true
}

// tokenizeShell is a minimal shell-style splitter: whitespace-separated, with
// single/double quotes grouping and a backslash escaping the next byte. Enough
// to recover a curl's flags and arguments; it runs nothing.
func tokenizeShell(s string) []string {
	var toks []string
	var cur strings.Builder
	var quote byte
	quoted := false // '' is a token too: nuclei writes -d ''
	flush := func() {
		if cur.Len() > 0 || quoted {
			toks = append(toks, cur.String())
			cur.Reset()
			quoted = false
		}
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case quote != 0:
			if c == quote {
				quote = 0
			} else {
				cur.WriteByte(c)
			}
		case c == '\'' || c == '"':
			quote, quoted = c, true
		case c == '\\' && i+1 < len(s):
			if i++; s[i] != '\n' { // the command goes on in the next line
				cur.WriteByte(s[i])
			}
		case c == ' ' || c == '\t' || c == '\n' || c == '\r':
			flush()
		default:
			cur.WriteByte(c)
		}
	}
	flush()
	return toks
}

// statusFromResponseLine reads the numeric status code out of a raw response's
// first line ("HTTP/1.1 200 OK" -> 200).
func statusFromResponseLine(resp string) (int, bool) {
	resp = strings.TrimSpace(resp)
	if resp == "" {
		return 0, false
	}
	first, _, _ := strings.Cut(resp, "\n")
	fields := strings.Fields(first)
	if len(fields) < 2 || !strings.HasPrefix(strings.ToUpper(fields[0]), "HTTP") {
		return 0, false
	}
	n, err := strconv.Atoi(fields[1])
	if err != nil || n < 100 || n > 599 {
		return 0, false
	}
	return n, true
}

// parseEvidenceObject reads stored finding evidence into a flat map. Evidence is
// JSON (scanner findings store a triage.Finding, MCP findings store a traffic
// object); plain-text evidence yields an empty map.
func parseEvidenceObject(evidence string) map[string]any {
	out := map[string]any{}
	if strings.TrimSpace(evidence) == "" {
		return out
	}
	_ = json.Unmarshal([]byte(evidence), &out)
	return out
}

func evString(v any) string {
	if s, ok := v.(string); ok {
		return s
	}
	return ""
}

func evStringSlice(v any) []string {
	switch x := v.(type) {
	case []string:
		return x
	case []any:
		out := make([]string, 0, len(x))
		for _, e := range x {
			if s, ok := e.(string); ok {
				out = append(out, s)
			}
		}
		return out
	case string:
		if strings.TrimSpace(x) != "" {
			return []string{x}
		}
	}
	return nil
}

func mustJSON(v any) string {
	b, err := json.Marshal(v)
	if err != nil {
		return "{}"
	}
	return string(b)
}
