package traffic

import (
	"bytes"
	"database/sql"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/egress"
)

// WireExchange is one raw HTTP exchange captured outside the MITM proxy
// (RawHTTP / RaceHTTP). RequestHead and ResponseHead are the exact wire
// headers, including duplicates and non-canonical casing, so deliberately
// ambiguous framing stays readable in the SQLite body row.
type WireExchange struct {
	TaskID string
	// LoginAdmission, when set, carries the login-guard account identity
	// admitted before the request was sent (from AdmitWireLogin). When present,
	// RecordWireExchange reports the response status against that admitted
	// account (ignoring stale outcomes after a password rotation) instead of
	// reconstructing a fresh attempt from refreshed credentials.
	LoginAdmission *WireLoginAdmission
	// PolicyStart, when set, holds the task's committed constraint policy
	// snapshot captured before the outbound request started.
	PolicyStart  *db.ConstraintPolicySnapshot
	IntentID     int64 // intent whose tool call sent it; 0 when unknown
	Method       string
	URL          string
	Status       int
	RequestHead  []byte
	RequestBody  []byte
	ResponseHead []byte
	ResponseBody []byte
	DurationMS   int64
	// Incomplete marks a capture whose response did not arrive completely
	// (framing error, truncation, timeout or transport failure). It is stored
	// with the exchange for diagnosis but does not satisfy record_coverage.
	Incomplete bool
	Error      string
}

// RecordWireExchange stores one raw exchange through the same SQLite tables,
// blob store, full-text index and observer path as proxy-recorded exchanges.
// It returns the exchange id used by traffic_get, record_coverage and findings.
func (t *Traffic) RecordWireExchange(w WireExchange) (string, error) {
	if t == nil || t.db == nil {
		return "", fmt.Errorf("traffic store unavailable")
	}
	u, err := url.Parse(strings.TrimSpace(w.URL))
	if err != nil || u.Host == "" {
		return "", fmt.Errorf("invalid url %q", w.URL)
	}
	method := strings.TrimSpace(w.Method)
	if method == "" {
		method = rawRequestMethod(w.RequestHead)
	}
	if method == "" {
		return "", fmt.Errorf("empty method for %q", w.URL)
	}
	status := w.Status
	if status == 0 {
		status = rawResponseStatus(w.ResponseHead)
	}
	if w.LoginAdmission != nil {
		w.LoginAdmission.observe(status)
	} else if g := t.logins.Load(); g != nil {
		g.observe(g.wireAttempt(w), status)
	}
	contentType := rawContentType(w.ResponseHead)
	reqHead := string(w.RequestHead)
	respHead := string(w.ResponseHead)
	durationMS := w.DurationMS
	if durationMS < 0 {
		durationMS = 0
	}
	taskID := strings.TrimSpace(w.TaskID)

	reqHeader := rawHeadHeader(w.RequestHead)
	respHeader := rawHeadHeader(w.ResponseHead)
	reqView := wireBodyView(reqHeader, w.RequestBody)
	respView := wireBodyView(respHeader, w.ResponseBody)
	if !w.Incomplete { // AutoAR
		t.walls.observe(taskID, boundedOneLine(egress.HostKey(u), 120), method, status, func() []byte { return observedBody(respHeader, respView) })
	}
	reqIdx := wireIndexText(reqHeader.Get("Content-Type"), reqHeader, reqView)
	respIdx := wireIndexText(respHeader.Get("Content-Type"), respHeader, respView)

	incomplete := 0
	if w.Incomplete {
		incomplete = 1
	}
	wireErr := strings.TrimSpace(w.Error)
	if len(wireErr) > 1024 {
		wireErr = wireErr[:1024]
	}
	storedTaskID := taskID
	if incomplete != 0 {
		// Diagnostic-only partial capture: leave it unowned so both the
		// current reader and a pre-incomplete-aware reader refuse to treat
		// its id as task coverage evidence after a rollback.
		storedTaskID = ""
	}
	reqStaged, respStaged := t.stageBlob(w.RequestBody), t.stageBlob(w.ResponseBody)
	defer reqStaged.discard()
	defer respStaged.discard()
	var (
		now         time.Time
		id          string
		reqB, respB storedBody
		job         *ftsJob
	)
	causalGen, err := t.write(func() {
		now = time.Now()
		id = t.newExchangeID(now)
		reqB = t.spillStaged(w.RequestBody, reqHeader.Get("Content-Type"), maxInlineBody, reqStaged)
		respB = t.spillStaged(w.ResponseBody, respHeader.Get("Content-Type"), maxInlineBody, respStaged)
		reqB.index, respB.index = reqIdx, respIdx
	}, func(tx *sql.Tx) error {
		if reqB.err != nil {
			return fmt.Errorf("spilling request body: %w", reqB.err)
		}
		if respB.err != nil {
			return fmt.Errorf("spilling response body: %w", respB.err)
		}
		if _, err := tx.Exec(`DELETE FROM exchange_rewrites WHERE exchange_id=?`, id); err != nil {
			return fmt.Errorf("clearing rewrite trace: %w", err)
		}
		res, err := tx.Exec(`INSERT OR REPLACE INTO exchanges(id,ts,host,method,url_template,url,status,content_type,req_len,resp_len,path,task_id,duration_ms,incomplete,wire_error)
VALUES(?,?,?,?,?,?,?,?,?,?,'',?,?,?,?)`,
			id, now.Unix(), u.Hostname(), method, db.TemplatePath(u.EscapedPath()), u.String(), status, contentType,
			len(w.RequestBody), len(w.ResponseBody), storedTaskID, durationMS, incomplete, wireErr)
		if err != nil {
			return fmt.Errorf("writing index: %w", err)
		}
		rowid, err := res.LastInsertId()
		if err != nil {
			return fmt.Errorf("fetching rowid: %w", err)
		}
		if _, err := tx.Exec(`INSERT OR REPLACE INTO exchange_bodies(id,req_head,req_body,req_blob,resp_head,resp_body,resp_blob)
VALUES(?,?,?,?,?,?,?)`,
			id, reqHead, reqB.inline, nullIfEmpty(reqB.hash), respHead, respB.inline, nullIfEmpty(respB.hash)); err != nil {
			return fmt.Errorf("writing body: %w", err)
		}
		for _, h := range []string{reqB.hash, respB.hash} {
			if h == "" {
				continue
			}
			if _, err := tx.Exec(`INSERT OR IGNORE INTO blob_refs(hash,exchange_id) VALUES(?,?)`, h, id); err != nil {
				return fmt.Errorf("registering blob reference: %w", err)
			}
		}
		if t.fts {
			idx := strings.Join([]string{u.String(), reqHead, reqB.index, respHead, respB.index}, "\n")
			if t.ftsq != nil {
				if _, err := tx.Exec(`INSERT OR REPLACE INTO ex_fts_pending(rowid,id,content) VALUES(?,?,?)`, rowid, id, idx); err != nil {
					return fmt.Errorf("queueing full-text index: %w", err)
				}
				job = &ftsJob{rowid: rowid, id: id, size: len(idx)}
			} else if _, err := tx.Exec(`INSERT INTO ex_fts(rowid,content) VALUES(?,?)`, rowid, idx); err != nil {
				return fmt.Errorf("writing full-text index: %w", err)
			}
		}
		return nil
	})
	if err != nil {
		return "", err
	}
	var policyStart db.ConstraintPolicySnapshot
	if storedTaskID != "" && w.PolicyStart != nil {
		policyStart = *w.PolicyStart
	}
	t.recordPolicyStart(id, policyStart)
	if job != nil {
		t.ftsq.add(*job)
	}
	if storedTaskID != "" {
		if rq, rs, ok := wireObserverViews(u, method, reqHead, reqView, respHead, status, respView); ok {
			t.observeHints(id, storedTaskID, "", rq, rs)
			t.observeForIntent(id, storedTaskID, w.IntentID, rq, rs, nil, w.DurationMS, causalGen)
		}
	}
	return id, nil
}

// wireChunked reports whether the final transfer coding is chunked.
func wireChunked(header http.Header) bool {
	last := ""
	for _, value := range header.Values("Transfer-Encoding") {
		for _, token := range strings.Split(value, ",") {
			if token = strings.ToLower(strings.TrimSpace(token)); token != "" {
				last = token
			}
		}
	}
	return last == "chunked"
}

// wireBodyView returns a bounded dechunked view of a wire body for indexing
// and observation. The raw bytes stay untouched for raw storage.
func wireBodyView(header http.Header, body []byte) []byte {
	if len(body) == 0 || !wireChunked(header) {
		return body
	}
	return dechunkBodyPrefix(body, maxIndexBody)
}

// dechunkBodyPrefix decodes up to limit bytes of a chunked body. Malformed or
// truncated input yields the valid decoded prefix.
func dechunkBodyPrefix(body []byte, limit int) []byte {
	out := make([]byte, 0, min(len(body), limit))
	for i := 0; i < len(body) && len(out) < limit; {
		nl := bytes.IndexByte(body[i:], '\n')
		if nl < 0 {
			break
		}
		line := body[i : i+nl]
		i += nl + 1
		if len(line) > 0 && line[len(line)-1] == '\r' {
			line = line[:len(line)-1]
		}
		sizeText := string(line)
		if semi := strings.IndexByte(sizeText, ';'); semi >= 0 {
			sizeText = sizeText[:semi]
		}
		sizeText = strings.TrimSpace(sizeText)
		if sizeText == "" {
			break
		}
		size, err := strconv.ParseUint(sizeText, 16, 63)
		if err != nil || size == 0 {
			break
		}
		chunk := body[i:]
		whole := size <= uint64(len(chunk))
		if whole {
			chunk = chunk[:size]
		}
		out = append(out, chunk[:min(len(chunk), limit-len(out))]...)
		if !whole || len(out) >= limit {
			break
		}
		i += len(chunk)
		if i < len(body) && body[i] == '\r' {
			i++
			if i < len(body) && body[i] == '\n' {
				i++
			}
		} else if i < len(body) && body[i] == '\n' {
			i++
		} else {
			break
		}
	}
	return out
}

// wireIndexText derives full-text index content from a dechunked view, then
// applies content decoding.
func wireIndexText(contentType string, header http.Header, view []byte) string {
	if len(view) == 0 {
		return ""
	}
	if text, ok := indexBody(header, view); ok {
		return text
	}
	if isBinaryBody(contentType, view) {
		return ""
	}
	return string(clipBytes(view, maxIndexBody))
}

func rawHeadHeader(head []byte) http.Header {
	_, lines := parseRawHeadLines(head)
	h := make(http.Header, len(lines))
	for _, line := range lines {
		h.Add(line.Name, line.Value)
	}
	return h
}

// rawRequestMethod reads the method from the first line of a raw request head.
func rawRequestMethod(head []byte) string {
	line := firstRawLine(head)
	fields := strings.Fields(line)
	if len(fields) >= 1 {
		return fields[0]
	}
	return ""
}

// rawResponseStatus reads the numeric status from the first line of a raw response head.
func rawResponseStatus(head []byte) int {
	line := firstRawLine(head)
	fields := strings.Fields(line)
	if len(fields) >= 2 {
		if n, err := strconv.Atoi(fields[1]); err == nil {
			return n
		}
	}
	return 0
}

func rawContentType(head []byte) string {
	_, headers := parseRawHeadLines(head)
	for _, h := range headers {
		if strings.EqualFold(h.Name, "content-type") {
			return h.Value
		}
	}
	return ""
}

// firstRawLine returns the first line of a raw HTTP head, accepting CRLF or LF.
func firstRawLine(raw []byte) string {
	s := string(raw)
	s = strings.TrimPrefix(s, "\r\n")
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		s = s[:i]
	}
	return strings.TrimSuffix(s, "\r")
}

// parseRawHeadLines parses the first line and header lines of a raw head,
// preserving duplicates and original names. It splits on \r\n\r\n or \n\n.
func parseRawHeadLines(raw []byte) (string, []WireRawHeader) {
	if len(raw) == 0 {
		return "", nil
	}
	s := string(raw)
	head := s
	if i := strings.Index(head, "\r\n\r\n"); i >= 0 {
		head = head[:i]
	} else if i := strings.Index(head, "\n\n"); i >= 0 {
		head = head[:i]
	}
	lines := strings.Split(strings.ReplaceAll(head, "\r\n", "\n"), "\n")
	if len(lines) == 0 {
		return "", nil
	}
	first := lines[0]
	var out []WireRawHeader
	for _, line := range lines[1:] {
		if line == "" {
			continue
		}
		name, value, ok := strings.Cut(line, ":")
		if !ok || strings.TrimSpace(name) == "" {
			continue
		}
		out = append(out, WireRawHeader{Name: strings.TrimSpace(name), Value: strings.TrimSpace(value)})
	}
	return first, out
}

// WireRawHeader is one header line of a raw HTTP head.
type WireRawHeader struct {
	Name, Value string
}

// wireObserverViews parses a stored raw exchange only for the observer, when
// the heads are structurally parseable as ordinary HTTP. The raw bytes remain
// the authoritative record in SQLite even when this returns ok=false.
func wireObserverViews(u *url.URL, method, reqHead string, reqBody []byte, respHead string, status int, respBody []byte) (requestView, responseView, bool) {
	reqFirst, reqHeaders := parseRawHeadLines([]byte(reqHead))
	if reqFirst == "" {
		return requestView{}, responseView{}, false
	}
	fields := strings.Fields(reqFirst)
	if len(fields) < 3 || !strings.HasPrefix(strings.ToUpper(fields[len(fields)-1]), "HTTP/") {
		return requestView{}, responseView{}, false
	}
	proto := fields[len(fields)-1]
	reqHeader := make(http.Header, len(reqHeaders))
	rawHost := ""
	for _, h := range reqHeaders {
		if strings.EqualFold(h.Name, "host") && rawHost == "" {
			rawHost = h.Value
		}
		reqHeader.Add(h.Name, h.Value)
	}
	respFirst, respHeaders := parseRawHeadLines([]byte(respHead))
	if !strings.HasPrefix(strings.ToUpper(respFirst), "HTTP/") {
		return requestView{}, responseView{}, false
	}
	respHeader := make(http.Header, len(respHeaders))
	for _, h := range respHeaders {
		respHeader.Add(h.Name, h.Value)
	}
	reqView := requestView{
		method: method, url: u, proto: proto, header: reqHeader, rawHost: rawHost, body: reqBody,
	}
	respView := responseView{
		status: status, header: respHeader, body: respBody,
	}
	return reqView, respView, true
}
