package wire

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"mime/multipart"
	"net"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"golang.org/x/text/encoding/charmap"
	"golang.org/x/text/encoding/unicode"
)

type wafTestRequest struct {
	rawBody     []byte
	decodedBody []byte
	headers     map[string]string
	blocked     bool
	chunked     bool
	charset     string
}

type wafTestServer struct {
	ln       net.Listener
	addr     string
	keyword  []byte
	mu       sync.Mutex
	requests []wafTestRequest
	wg       sync.WaitGroup
}

func startNaiveWAFServer(t *testing.T, keyword string) *wafTestServer {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s := &wafTestServer{ln: ln, addr: ln.Addr().String(), keyword: []byte(keyword)}
	acceptDone := make(chan struct{})
	go func() {
		defer close(acceptDone)
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			s.wg.Add(1)
			go func() {
				defer s.wg.Done()
				s.handle(conn)
			}()
		}
	}()
	t.Cleanup(func() {
		_ = ln.Close()
		<-acceptDone
		s.wg.Wait()
	})
	return s
}

func (s *wafTestServer) handle(conn net.Conn) {
	defer conn.Close()
	data := readSent(conn)
	if len(data) == 0 {
		return
	}
	headEnd := bytes.Index(data, []byte("\r\n\r\n"))
	if headEnd < 0 {
		_, _ = io.WriteString(conn, wafTestHTTPResponse(400, "Bad Request", "bad request"))
		return
	}
	head := string(data[:headEnd])
	rawBody := data[headEnd+4:]
	rec := wafTestRequest{rawBody: append([]byte(nil), rawBody...), headers: map[string]string{}}
	for i, line := range strings.Split(head, "\r\n") {
		if i == 0 {
			continue
		}
		name, value, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		rec.headers[strings.ToLower(strings.TrimSpace(name))] = strings.TrimSpace(value)
	}
	decoded := append([]byte(nil), rawBody...)
	if strings.Contains(strings.ToLower(rec.headers["transfer-encoding"]), "chunked") {
		rec.chunked = true
		d, derr := decodeTestChunked(rawBody)
		if derr != nil {
			s.record(rec)
			_, _ = io.WriteString(conn, wafTestHTTPResponse(400, "Bad Request", "bad chunked"))
			return
		}
		decoded = d
	}
	if ct := rec.headers["content-type"]; ct != "" {
		if _, params, perr := mime.ParseMediaType(ct); perr == nil {
			for _, key := range []string{"charset"} {
				if cs := strings.ToLower(strings.TrimSpace(params[key])); cs != "" {
					rec.charset = cs
					if cs != "utf-8" && cs != "us-ascii" && cs != "iso-8859-1" {
						if d, derr := decodeTestWAFCharset(decoded, cs); derr == nil {
							decoded = d
						}
					}
					break
				}
			}
		}
	}
	rec.decodedBody = append([]byte(nil), decoded...)
	if bytes.Contains(rawBody, s.keyword) {
		rec.blocked = true
		s.record(rec)
		_, _ = io.WriteString(conn, wafTestHTTPResponse(403, "Forbidden", "WAF blocked"))
		return
	}
	s.record(rec)
	_, _ = io.WriteString(conn, wafTestHTTPResponse(200, "OK", "baseline-ok"))
}

func (s *wafTestServer) record(rec wafTestRequest) {
	s.mu.Lock()
	s.requests = append(s.requests, rec)
	s.mu.Unlock()
}

func (s *wafTestServer) requestsSnapshot() []wafTestRequest {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]wafTestRequest, len(s.requests))
	copy(out, s.requests)
	return out
}

func wafTestHTTPResponse(status int, reason, body string) string {
	return fmt.Sprintf("HTTP/1.1 %d %s\r\nContent-Type: text/plain\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s",
		status, reason, len(body), body)
}

func decodeTestChunked(body []byte) ([]byte, error) {
	var out bytes.Buffer
	for {
		lineEnd := bytes.Index(body, []byte("\r\n"))
		if lineEnd < 0 {
			return nil, errors.New("chunk size line missing CRLF")
		}
		line := string(body[:lineEnd])
		body = body[lineEnd+2:]
		sizePart := line
		if i := strings.IndexByte(sizePart, ';'); i >= 0 {
			sizePart = sizePart[:i]
		}
		n, err := strconv.ParseInt(strings.TrimSpace(sizePart), 16, 32)
		if err != nil || n < 0 {
			return nil, fmt.Errorf("invalid chunk size %q", sizePart)
		}
		if n == 0 {
			if len(body) != 0 && !bytes.HasPrefix(body, []byte("\r\n")) {
				return nil, errors.New("invalid chunked trailer terminator")
			}
			return out.Bytes(), nil
		}
		if len(body) < int(n)+2 {
			return nil, errors.New("truncated chunk")
		}
		out.Write(body[:n])
		body = body[n:]
		if !bytes.HasPrefix(body, []byte("\r\n")) {
			return nil, errors.New("chunk missing CRLF")
		}
		body = body[2:]
	}
}

func decodeTestWAFCharset(body []byte, charset string) ([]byte, error) {
	switch charset {
	case "ibm037":
		return charmap.CodePage037.NewDecoder().Bytes(body)
	case "ibm500":
		var b strings.Builder
		for _, c := range body {
			b.WriteRune(ibm500Decode[c])
		}
		return []byte(b.String()), nil
	case "utf-16be":
		return unicode.UTF16(unicode.BigEndian, unicode.IgnoreBOM).NewDecoder().Bytes(body)
	case "utf-16le":
		return unicode.UTF16(unicode.LittleEndian, unicode.IgnoreBOM).NewDecoder().Bytes(body)
	default:
		return nil, fmt.Errorf("unsupported charset %q", charset)
	}
}

func wafTestCompiledMap(t *testing.T, req WAFDifferentialRequest) map[string]WAFCompiledVariant {
	t.Helper()
	compiled, err := CompileWAFDifferential(req)
	if err != nil {
		t.Fatal(err)
	}
	if len(compiled) == 0 || len(compiled) > MaxWAFVariants {
		t.Fatalf("compiled count = %d, want 1..%d", len(compiled), MaxWAFVariants)
	}
	m := map[string]WAFCompiledVariant{}
	for _, c := range compiled {
		if c.Variant == "" || c.Category == "" || len(c.RequestHead) == 0 || len(c.Wire) != len(c.RequestHead)+len(c.RequestBody) {
			t.Fatalf("invalid compiled variant %+v", c)
		}
		if _, dup := m[c.Variant]; dup {
			t.Fatalf("duplicate variant %q", c.Variant)
		}
		m[c.Variant] = c
	}
	return m
}

func TestCompileWAFDifferentialFormVariantsBoundedAndDeterministic(t *testing.T) {
	t.Parallel()
	const blockedBody = "q=UNION+SELECT&x=1"
	const benignBody = "q=hello&x=1"
	blocked := RawHTTPRequest{
		Method: "POST", URL: "http://app.example.test/search?q=UNION+SELECT",
		Headers: []Header{{Name: "Content-Type", Value: "application/x-www-form-urlencoded"}},
		Body:    []byte(blockedBody),
	}
	benign := RawHTTPRequest{
		Method: "POST", URL: "http://app.example.test/search?q=hello",
		Headers: []Header{{Name: "Content-Type", Value: "application/x-www-form-urlencoded"}},
		Body:    []byte(benignBody),
	}
	req := WAFDifferentialRequest{BenignBaseline: benign, BlockedProbe: blocked}
	first, err := CompileWAFDifferential(req)
	if err != nil {
		t.Fatal(err)
	}
	second, err := CompileWAFDifferential(req)
	if err != nil {
		t.Fatal(err)
	}
	if len(first) > MaxWAFVariants || len(second) > MaxWAFVariants {
		t.Fatalf("unbounded compile: %d/%d", len(first), len(second))
	}
	if len(first) != len(second) {
		t.Fatalf("non-deterministic count: %d vs %d", len(first), len(second))
	}
	for i := range first {
		if first[i].Variant != second[i].Variant || !bytes.Equal(first[i].Wire, second[i].Wire) {
			t.Fatalf("non-deterministic variant %d: %q vs %q", i, first[i].Variant, second[i].Variant)
		}
	}
	m := wafTestCompiledMap(t, req)

	for _, name := range []string{WAFCharsetIBM037, WAFCharsetIBM500, WAFCharsetUTF16BE, WAFCharsetUTF16LE} {
		c, ok := m[name]
		if !ok {
			t.Fatalf("missing charset variant %s", name)
		}
		ct, _ := wafHeaderValue(c.Request.Headers, "Content-Type")
		encName := map[string]string{
			WAFCharsetIBM037: "ibm037", WAFCharsetIBM500: "ibm500",
			WAFCharsetUTF16BE: "utf-16be", WAFCharsetUTF16LE: "utf-16le",
		}[name]
		if ct != "application/x-www-form-urlencoded; charset="+encName {
			t.Fatalf("%s Content-Type = %q", name, ct)
		}
		if bytes.Contains(c.RequestBody, []byte("UNION+SELECT")) {
			t.Fatalf("%s body still contains raw keyword", name)
		}
		decoded, err := decodeTestWAFCharset(c.RequestBody, encName)
		if err != nil || string(decoded) != blockedBody {
			t.Fatalf("%s decoded body = %q err=%v, want %q", name, decoded, err, blockedBody)
		}
	}
	if _, ok := m[WAFContentTypeQuotedCharset]; !ok {
		t.Fatal("missing quoted charset Content-Type variant")
	}
	if _, ok := m[WAFContentTypeExtraParam]; !ok {
		t.Fatal("missing extra Content-Type parameter variant")
	}

	for _, name := range []string{WAFChunkedSplit, WAFChunkedExtensions} {
		c, ok := m[name]
		if !ok {
			t.Fatalf("missing chunked variant %s", name)
		}
		te, hasTE := wafHeaderValue(c.Request.Headers, "Transfer-Encoding")
		if !hasTE || !strings.EqualFold(strings.TrimSpace(te), "chunked") {
			t.Fatalf("%s Transfer-Encoding = %q", name, te)
		}
		if _, hasCL := wafHeaderValue(c.Request.Headers, "Content-Length"); hasCL {
			t.Fatalf("%s must not include Content-Length with Transfer-Encoding", name)
		}
		if bytes.Contains(c.RequestBody, []byte("UNION+SELECT")) {
			t.Fatalf("%s raw body still contains keyword", name)
		}
		decoded, err := decodeTestChunked(c.RequestBody)
		if err != nil {
			t.Fatalf("%s chunked body invalid: %v", name, err)
		}
		if string(decoded) != blockedBody {
			t.Fatalf("%s decoded body = %q, want %q", name, decoded, blockedBody)
		}
		if name == WAFChunkedExtensions && !bytes.Contains(c.RequestBody, []byte(";x=1\r\n")) {
			t.Fatalf("%s missing chunk extension", name)
		}
	}

	bodyBenignFirst, ok := m[WAFHPPBodyBenignFirst]
	if !ok {
		t.Fatal("missing hpp_body_benign_first")
	}
	bodyBlockedFirst, ok := m[WAFHPPBodyBlockedFirst]
	if !ok {
		t.Fatal("missing hpp_body_blocked_first")
	}
	if got := string(bodyBenignFirst.RequestBody); got != "q=hello&q=UNION+SELECT&x=1" {
		t.Fatalf("hpp_body_benign_first = %q", got)
	}
	if got := string(bodyBlockedFirst.RequestBody); got != "q=UNION+SELECT&q=hello&x=1" {
		t.Fatalf("hpp_body_blocked_first = %q", got)
	}
	qBenignFirst, ok := m[WAFHPPQueryBenignFirst]
	if !ok {
		t.Fatal("missing hpp_query_benign_first")
	}
	qBlockedFirst, ok := m[WAFHPPQueryBlockedFirst]
	if !ok {
		t.Fatal("missing hpp_query_blocked_first")
	}
	for _, c := range []WAFCompiledVariant{qBenignFirst, qBlockedFirst} {
		u, err := url.Parse(c.Request.URL)
		if err != nil {
			t.Fatal(err)
		}
		if u.RawQuery != "q=hello&q=UNION+SELECT" && u.RawQuery != "q=UNION+SELECT&q=hello" {
			t.Fatalf("%s query = %q", c.Variant, u.RawQuery)
		}
	}

	subsetReq := req
	subsetReq.Variants = []string{WAFChunkedSplit}
	subset := wafTestCompiledMap(t, subsetReq)
	if len(subset) != 1 || subset[WAFChunkedSplit].Variant != WAFChunkedSplit {
		t.Fatalf("subset compile = %+v", subset)
	}
	badReq := req
	badReq.Variants = []string{"not_a_variant"}
	if _, err := CompileWAFDifferential(badReq); err == nil {
		t.Fatal("unknown variant must be rejected")
	}
	mismatch := req
	mismatch.BenignBaseline.URL = "http://other.example.test/search"
	if _, err := CompileWAFDifferential(mismatch); err == nil {
		t.Fatal("different baseline/probe origin must be rejected")
	}
}

func TestCompileWAFDifferentialJSONUnicodeAndMultipartVariants(t *testing.T) {
	t.Parallel()
	blockedJSON := `{"q":"UNION SELECT","safe":"ok","nested":{"cmd":"cat /etc/passwd"}}`
	benignJSON := `{"q":"hello","safe":"ok","nested":{"cmd":"ls"}}`
	req := WAFDifferentialRequest{
		BenignBaseline: RawHTTPRequest{
			Method: "POST", URL: "http://app.example.test/api/item",
			Headers: []Header{{Name: "Content-Type", Value: "application/json"}},
			Body:    []byte(benignJSON),
		},
		BlockedProbe: RawHTTPRequest{
			Method: "POST", URL: "http://app.example.test/api/item",
			Headers: []Header{{Name: "Content-Type", Value: "application/json"}},
			Body:    []byte(blockedJSON),
		},
	}
	m := wafTestCompiledMap(t, req)
	jsonVariant, ok := m[WAFJSONUnicodeEscape]
	if !ok {
		t.Fatal("missing json_unicode_escape variant")
	}
	body := string(jsonVariant.RequestBody)
	if strings.Contains(body, "UNION SELECT") || strings.Contains(body, "cat /etc/passwd") {
		t.Fatalf("JSON escape left sensitive text raw: %s", body)
	}
	if !strings.Contains(body, `\u`) {
		t.Fatalf("JSON escape has no unicode escape: %s", body)
	}
	var parsed map[string]any
	if err := json.Unmarshal(jsonVariant.RequestBody, &parsed); err != nil {
		t.Fatalf("escaped JSON invalid: %v (%s)", err, body)
	}
	if parsed["q"] != "UNION SELECT" || parsed["safe"] != "ok" {
		t.Fatalf("escaped JSON semantics changed: %#v", parsed)
	}
	nested, _ := parsed["nested"].(map[string]any)
	if nested["cmd"] != "cat /etc/passwd" {
		t.Fatalf("nested sensitive value changed: %#v", parsed)
	}

	const boundary = "wafbnd"
	multipartBody := "--wafbnd\r\nContent-Disposition: form-data; name=\"q\"\r\n\r\nUNION SELECT\r\n--wafbnd--\r\n"
	mpReq := WAFDifferentialRequest{
		BenignBaseline: RawHTTPRequest{
			Method: "POST", URL: "http://app.example.test/upload",
			Headers: []Header{{Name: "Content-Type", Value: "multipart/form-data; boundary=" + boundary}},
			Body:    []byte(strings.ReplaceAll(multipartBody, "UNION SELECT", "hello")),
		},
		BlockedProbe: RawHTTPRequest{
			Method: "POST", URL: "http://app.example.test/upload",
			Headers: []Header{{Name: "Content-Type", Value: "multipart/form-data; boundary=" + boundary}},
			Body:    []byte(multipartBody),
		},
	}
	mp := wafTestCompiledMap(t, mpReq)
	quoted, ok := mp[WAFMultipartQuotedBoundary]
	if !ok {
		t.Fatal("missing multipart_quoted_boundary")
	}
	ct, _ := wafHeaderValue(quoted.Request.Headers, "Content-Type")
	mediaType, params, err := mime.ParseMediaType(ct)
	if err != nil || mediaType != "multipart/form-data" || params["boundary"] != boundary || !strings.Contains(ct, `boundary="wafbnd"`) {
		t.Fatalf("quoted boundary Content-Type = %q err=%v params=%v", ct, err, params)
	}
	for _, name := range []string{WAFMultipartDispositionCase, WAFMultipartDispositionWhitespace} {
		c, ok := mp[name]
		if !ok {
			t.Fatalf("missing %s", name)
		}
		mr := multipart.NewReader(bytes.NewReader(c.RequestBody), boundary)
		part, err := mr.NextPart()
		if err != nil {
			t.Fatalf("%s multipart invalid: %v body=%q", name, err, c.RequestBody)
		}
		value, err := io.ReadAll(part)
		if err != nil || string(value) != "UNION SELECT" {
			t.Fatalf("%s part = %q err=%v", name, value, err)
		}
	}
}

func TestWAFDifferentialBypassesNaiveWAFWithPinnedDialAndSendCheck(t *testing.T) {
	t.Parallel()
	srv := startNaiveWAFServer(t, "UNION+SELECT")
	baseline := RawHTTPRequest{
		Method: "POST", URL: "http://" + srv.addr + "/search",
		Headers: []Header{{Name: "Content-Type", Value: "application/x-www-form-urlencoded"}},
		Body:    []byte("q=hello&x=1"),
	}
	blocked := RawHTTPRequest{
		Method: "POST", URL: "http://" + srv.addr + "/search",
		Headers: []Header{{Name: "Content-Type", Value: "application/x-www-form-urlencoded"}},
		Body:    []byte("q=UNION+SELECT&x=1"),
	}
	var dials, checks atomic.Int32
	var ordered atomic.Bool
	ordered.Store(true)
	dial := func(ctx context.Context, network, addr string) (net.Conn, error) {
		if addr != srv.addr {
			return nil, fmt.Errorf("dialed %q, want pinned authority %q", addr, srv.addr)
		}
		dials.Add(1)
		return (&net.Dialer{}).DialContext(ctx, network, addr)
	}
	sendCheck := func() error {
		c := checks.Add(1)
		if dials.Load() != c {
			ordered.Store(false)
		}
		return nil
	}
	req := WAFDifferentialRequest{
		BenignBaseline: baseline,
		BlockedProbe:   blocked,
		SendCheck:      sendCheck,
	}
	res, err := WAFDifferential(context.Background(), req, dial)
	if err != nil {
		t.Fatalf("WAFDifferential error: %v", err)
	}
	if res.BenignBaseline.StatusCode != 200 || res.BlockedProbe.StatusCode != 403 {
		t.Fatalf("calibration statuses = %d/%d, want 200/403", res.BenignBaseline.StatusCode, res.BlockedProbe.StatusCode)
	}
	var gotBypass = map[string]bool{}
	for _, v := range res.Variants {
		if v.BypassCandidate {
			gotBypass[v.Variant] = true
			if !v.MatchesBenign || v.MatchesBlocked || v.StatusCode != 200 {
				t.Fatalf("bypass variant %s comparison = %+v", v.Variant, v)
			}
		}
	}
	for _, want := range []string{
		WAFCharsetIBM037, WAFCharsetIBM500, WAFCharsetUTF16BE, WAFCharsetUTF16LE,
		WAFChunkedSplit, WAFChunkedExtensions,
	} {
		if !gotBypass[want] {
			t.Fatalf("variant %s did not bypass naive WAF; bypass=%v", want, res.BypassCandidates)
		}
	}
	wantRequests := 2 + len(res.Variants)
	if int(checks.Load()) != wantRequests || int(dials.Load()) != wantRequests {
		t.Fatalf("dials=%d checks=%d, want %d", dials.Load(), checks.Load(), wantRequests)
	}
	if !ordered.Load() {
		t.Fatal("SendCheck was not invoked after dial for every request")
	}
	received := srv.requestsSnapshot()
	if len(received) != wantRequests {
		t.Fatalf("server received %d requests, want %d", len(received), wantRequests)
	}
	for i, v := range res.Variants {
		rec := received[2+i]
		if v.BypassCandidate {
			if !bytes.Contains(rec.decodedBody, []byte("UNION+SELECT")) {
				t.Fatalf("upstream for %s got %q, want decoded keyword", v.Variant, rec.decodedBody)
			}
		}
		if v.Variant == WAFChunkedSplit || v.Variant == WAFChunkedExtensions {
			if !rec.chunked || rec.headers["content-length"] != "" || !bytes.Contains(rec.rawBody, []byte(";x=1")) && v.Variant == WAFChunkedExtensions {
				t.Fatalf("chunked upstream metadata for %s = %+v", v.Variant, rec)
			}
		}
	}
	for _, rec := range received[:2] {
		if rec.headers["content-length"] == "" {
			t.Fatal("calibration request missing Content-Length after normalization")
		}
	}
}

func TestWAFDifferentialJSONBypass(t *testing.T) {
	t.Parallel()
	srv := startNaiveWAFServer(t, "UNION SELECT")
	baseline := RawHTTPRequest{
		Method: "POST", URL: "http://" + srv.addr + "/api/item",
		Headers: []Header{{Name: "Content-Type", Value: "application/json"}},
		Body:    []byte(`{"q":"hello"}`),
	}
	blocked := RawHTTPRequest{
		Method: "POST", URL: "http://" + srv.addr + "/api/item",
		Headers: []Header{{Name: "Content-Type", Value: "application/json"}},
		Body:    []byte(`{"q":"UNION SELECT"}`),
	}
	res, err := WAFDifferential(context.Background(), WAFDifferentialRequest{
		BenignBaseline: baseline,
		BlockedProbe:   blocked,
	}, (&net.Dialer{}).DialContext)
	if err != nil {
		t.Fatalf("WAFDifferential error: %v", err)
	}
	bypass := map[string]bool{}
	for _, name := range res.BypassCandidates {
		bypass[name] = true
	}
	if !bypass[WAFJSONUnicodeEscape] {
		t.Fatalf("json_unicode_escape did not bypass; candidates=%v", res.BypassCandidates)
	}
	if !bypass[WAFChunkedSplit] || !bypass[WAFChunkedExtensions] {
		t.Fatalf("chunked variants did not bypass; candidates=%v", res.BypassCandidates)
	}
	received := srv.requestsSnapshot()
	if len(received) != 2+len(res.Variants) {
		t.Fatalf("server received %d, want %d", len(received), 2+len(res.Variants))
	}
	for i, v := range res.Variants {
		if v.Variant != WAFJSONUnicodeEscape {
			continue
		}
		var parsed struct {
			Q string `json:"q"`
		}
		if err := json.Unmarshal(received[2+i].decodedBody, &parsed); err != nil || parsed.Q != "UNION SELECT" {
			t.Fatalf("upstream JSON decoded = %q err=%v", received[2+i].decodedBody, err)
		}
	}
}

func TestWAFDifferentialSendCheckFailureStopsRemainingVariants(t *testing.T) {
	t.Parallel()
	srv := startNaiveWAFServer(t, "UNION+SELECT")
	baseline := RawHTTPRequest{
		Method: "POST", URL: "http://" + srv.addr + "/search",
		Headers: []Header{{Name: "Content-Type", Value: "application/x-www-form-urlencoded"}},
		Body:    []byte("q=hello"),
	}
	blocked := RawHTTPRequest{
		Method: "POST", URL: "http://" + srv.addr + "/search",
		Headers: []Header{{Name: "Content-Type", Value: "application/x-www-form-urlencoded"}},
		Body:    []byte("q=UNION+SELECT"),
	}
	var dials, checks atomic.Int32
	dial := func(ctx context.Context, network, addr string) (net.Conn, error) {
		dials.Add(1)
		return (&net.Dialer{}).DialContext(ctx, network, addr)
	}
	sendCheck := func() error {
		n := checks.Add(1)
		if n == 3 {
			return errors.New("lease lost")
		}
		return nil
	}
	res, err := WAFDifferential(context.Background(), WAFDifferentialRequest{
		BenignBaseline: baseline,
		BlockedProbe:   blocked,
		Variants:       []string{WAFChunkedSplit, WAFChunkedExtensions},
		SendCheck:      sendCheck,
	}, dial)
	if err == nil || !strings.Contains(err.Error(), "lease lost") {
		t.Fatalf("error = %v, want lease lost", err)
	}
	if res.Aborted != "send_check" {
		t.Fatalf("aborted = %q, want send_check", res.Aborted)
	}
	if checks.Load() != 3 || dials.Load() != 3 {
		t.Fatalf("checks=%d dials=%d, want 3/3", checks.Load(), dials.Load())
	}
	if len(res.Variants) != 1 || !strings.Contains(res.Variants[0].Error, "lease lost") || res.Variants[0].StatusCode != 0 {
		t.Fatalf("variants = %+v", res.Variants)
	}
	received := srv.requestsSnapshot()
	if len(received) != 2 {
		t.Fatalf("server received %d requests after SendCheck refusal, want 2", len(received))
	}
}

func TestWAFDifferentialPreservesBlockedProbeSendCheckOnVariants(t *testing.T) {
	t.Parallel()
	srv := startNaiveWAFServer(t, "UNION+SELECT")
	var checks atomic.Int32
	baseline := RawHTTPRequest{
		Method: "POST", URL: "http://" + srv.addr + "/search",
		Headers: []Header{{Name: "Content-Type", Value: "application/x-www-form-urlencoded"}},
		Body:    []byte("q=hello"),
	}
	blocked := RawHTTPRequest{
		Method: "POST", URL: "http://" + srv.addr + "/search",
		Headers: []Header{{Name: "Content-Type", Value: "application/x-www-form-urlencoded"}},
		Body:    []byte("q=UNION+SELECT"),
		SendCheck: func() error {
			if checks.Add(1) > 1 {
				return errors.New("blocked probe authorization revoked")
			}
			return nil
		},
	}
	res, err := WAFDifferential(context.Background(), WAFDifferentialRequest{
		BenignBaseline: baseline,
		BlockedProbe:   blocked,
		Variants:       []string{WAFChunkedSplit, WAFChunkedExtensions},
	}, (&net.Dialer{}).DialContext)
	if err == nil || !strings.Contains(err.Error(), "blocked probe authorization revoked") {
		t.Fatalf("error = %v, want blocked probe SendCheck failure", err)
	}
	if res.Aborted != "send_check" {
		t.Fatalf("aborted = %q, want send_check", res.Aborted)
	}
	if checks.Load() != 2 {
		t.Fatalf("blocked probe SendCheck calls = %d, want 2 (blocked probe + first variant)", checks.Load())
	}
	if len(res.Variants) != 1 || !strings.Contains(res.Variants[0].Error, "authorization revoked") {
		t.Fatalf("variants = %+v", res.Variants)
	}
	if got := len(srv.requestsSnapshot()); got != 2 {
		t.Fatalf("server received %d requests after variant SendCheck failure, want 2", got)
	}
}

func TestWAFDifferentialRequiresBlockedProbe403Or406(t *testing.T) {
	t.Parallel()
	srv := startNaiveWAFServer(t, "NEVER-BLOCKED")
	var dials atomic.Int32
	dial := func(ctx context.Context, network, addr string) (net.Conn, error) {
		dials.Add(1)
		return (&net.Dialer{}).DialContext(ctx, network, addr)
	}
	res, err := WAFDifferential(context.Background(), WAFDifferentialRequest{
		BenignBaseline: RawHTTPRequest{
			Method: "POST", URL: "http://" + srv.addr + "/a",
			Headers: []Header{{Name: "Content-Type", Value: "application/x-www-form-urlencoded"}},
			Body:    []byte("q=hello"),
		},
		BlockedProbe: RawHTTPRequest{
			Method: "POST", URL: "http://" + srv.addr + "/b",
			Headers: []Header{{Name: "Content-Type", Value: "application/x-www-form-urlencoded"}},
			Body:    []byte("q=UNION+SELECT"),
		},
	}, dial)
	if err == nil || !strings.Contains(err.Error(), "expected 403 or 406") {
		t.Fatalf("error = %v, want status validation", err)
	}
	if res.BenignBaseline.StatusCode != 200 || res.BlockedProbe.StatusCode != 200 || len(res.Variants) != 0 {
		t.Fatalf("result = %+v", res)
	}
	if dials.Load() != 2 {
		t.Fatalf("dials = %d, want 2", dials.Load())
	}
}
