package traffic

import (
	"bytes"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/traffic/rewrite"
)

// maxObservedBody is how much of each decoded body an observer is handed.
const maxObservedBody = 64 << 10

// Observed is one exchange recorded for a task, as an observer receives it:
// the request the client sent and the response the target sent. The headers
// and the bodies are copies that belong to the observer. A body is its first
// maxObservedBody bytes, decoded when the proxy knows its Content-Encoding.
type Observed struct {
	ID                string // id of the recorded exchange
	TaskID            string
	IntentID          int64 // intent whose tool call sent it; 0 when unknown
	Method            string
	URL               string
	Host              string // host of the URL, with its port when the URL names one
	Template          string // path of the URL with its variable parts folded
	Status            int
	DurationMS        int64  // proxy-observed duration; 0 when untimed
	ReqHost           string // raw Host header the client sent, when known
	ReqHeader         http.Header
	ReqBody           []byte
	RespHeader        http.Header
	RespBody          []byte
	RespBodyTruncated bool
	// Transport is true for a failure reported on the transport path (wire tool,
	// recording proxy CONNECT/request error, or egress audit), never an HTTP
	// response from the target. Source names that path and At is its event time.
	Transport bool
	Source    string
	At        time.Time
}

// SetObserver installs fn, called once for each exchange recorded for a
// task, after the exchange is stored. nil removes it. fn runs on the capture
// path: it must return at once and never block.
//
// An exchange without a task is not observed. Neither is one whose original
// request was not kept, nor one a rewrite rule or hook changed: there the
// recorded request is not the request the target answered.
func (t *Traffic) SetObserver(fn func(Observed)) {
	if fn == nil {
		t.observer.Store(nil)
		return
	}
	t.observer.Store(&fn)
}

// observe hands a recorded exchange to the observer. id is "" when the
// exchange was not recorded.
// AddObserver adds an observer without replacing the primary one. It runs on
// the capture path after the primary observer and must return at once and
// never block. Passing nil does nothing.
func (t *Traffic) AddObserver(fn func(Observed)) {
	if fn == nil {
		return
	}
	t.observerMu.Lock()
	t.extraObservers = append(t.extraObservers, fn)
	t.observerMu.Unlock()
}

// AddTransportObserver adds an observer for task-attributed transport failures
// that produced no HTTP response (for example a wire tool dial/read error). It
// runs on the capture path and must return at once and never block.
func (t *Traffic) AddTransportObserver(fn func(Observed)) {
	if fn == nil {
		return
	}
	t.observerMu.Lock()
	t.transportObservers = append(t.transportObservers, fn)
	t.observerMu.Unlock()
}

// ObserveTransportError notifies transport observers of a request that failed
// without any response bytes. Nothing is stored, so the failure never counts
// as recorded traffic or coverage evidence.
func (t *Traffic) ObserveTransportError(taskID, method, rawURL string) {
	t.ObserveTransportFailure(taskID, method, rawURL, 0, "wire", "", time.Now())
}

// ObserveTransportFailure notifies transport observers of a task-attributed
// transport failure with its status (0 for a dial/read error, 502 for the
// recording proxy's synthetic response), source and event id. Nothing is
// stored: the failure never counts as recorded traffic or coverage evidence.
func (t *Traffic) ObserveTransportFailure(taskID, method, rawURL string, status int, source, eventID string, at time.Time) {
	if t == nil {
		return
	}
	taskID = strings.TrimSpace(taskID)
	if taskID == "" {
		return
	}
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || u.Host == "" {
		return
	}
	host := canonicalURLHostPort(u)
	if host == "" {
		return
	}
	method = strings.TrimSpace(method)
	if method == "" {
		method = "GET"
	}
	o := Observed{
		ID: eventID, TaskID: taskID, Method: method, URL: u.String(), Host: host,
		Template: db.TemplatePath(u.EscapedPath()), Status: status,
		Transport: true, Source: strings.TrimSpace(source), At: at,
	}
	t.observerMu.Lock()
	observers := append([]func(Observed){}, t.transportObservers...)
	t.observerMu.Unlock()
	for _, fn := range observers {
		fn(o)
	}
}

// canonicalURLHostPort returns the lower-case host:port of an absolute URL,
// using the scheme's default port when the URL names none. IPv4-mapped IPv6
// addresses and IPv6 literals are canonicalized via netip.ParseAddr.
func canonicalURLHostPort(u *url.URL) string {
	if u == nil {
		return ""
	}
	host := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(u.Hostname())), ".")
	port := strings.TrimSpace(u.Port())
	if port == "" {
		switch strings.ToLower(u.Scheme) {
		case "http", "ws":
			port = "80"
		case "https", "wss":
			port = "443"
		}
	}
	if host == "" || port == "" {
		return ""
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		host = addr.Unmap().String()
	}
	n, err := strconv.Atoi(port)
	if err != nil || n <= 0 || n > 65535 {
		return ""
	}
	return net.JoinHostPort(host, strconv.Itoa(n))
}

func (t *Traffic) observe(id, taskID string, rq requestView, rs responseView, lines []rewrite.TraceLine, durationMs int64) {
	t.observeWithGen(id, taskID, rq, rs, lines, durationMs, t.causalGen.Load())
}

func requestPhaseRewritten(lines []rewrite.TraceLine) bool {
	for _, l := range lines {
		if l.Phase == rewrite.PhaseRequest && l.Outcome == rewrite.OutcomeApplied {
			return true
		}
	}
	return false
}

func (t *Traffic) indexOOB(taskID, id string, rq requestView) {
	if rq.url == nil {
		return
	}
	st := t.oob.Load()
	if st == nil {
		return
	}
	originHost := rq.url.Host
	if originHost != "" && rq.url.Port() == "" {
		port := "80"
		if strings.EqualFold(rq.url.Scheme, "https") || strings.EqualFold(rq.url.Scheme, "wss") {
			port = "443"
		}
		originHost = net.JoinHostPort(rq.url.Hostname(), port)
	}
	st.IndexOutgoing(taskID, id, rq.method, rq.url.String(), originHost, db.TemplatePath(rq.url.EscapedPath()), rq.header, rq.body)
}

func (t *Traffic) observeWithGen(id, taskID string, rq requestView, rs responseView, lines []rewrite.TraceLine, durationMs int64, causalGen uint64) {
	t.observeForIntent(id, taskID, 0, rq, rs, lines, durationMs, causalGen)
}

// observeForIntent is observeWithGen for an exchange that a tool call of intentID
// sent (0 when unknown).
func (t *Traffic) observeForIntent(id, taskID string, intentID int64, rq requestView, rs responseView, lines []rewrite.TraceLine, durationMs int64, causalGen uint64) {
	if id == "" || taskID == "" || rq.url == nil || rq.unavailable {
		return
	}
	if rewritten, _ := appliedRules(lines); rewritten {
		// Response-only rules do not alter the request the target received, so
		// OOB token correlation still has a known, unchanged emitting exchange.
		if !requestPhaseRewritten(lines) {
			t.indexOOB(taskID, id, rq)
		}
		return
	}
	reqHost := strings.TrimSpace(rq.rawHost)
	if reqHost == "" {
		reqHost = strings.TrimSpace(rq.header.Get("Host"))
	}
	makeObserved := func() Observed {
		respBody, respTruncated := observedBodyWithTruncation(rs.header, rs.body)
		return Observed{
			ID: id, TaskID: taskID, IntentID: intentID, Method: rq.method, URL: rq.url.String(),
			Host: rq.url.Host, Template: db.TemplatePath(rq.url.EscapedPath()), Status: rs.status,
			DurationMS: durationMs, ReqHost: reqHost, At: time.Now(),
			ReqHeader: reqHeaderClone(rq.header), ReqBody: observedBody(rq.header, rq.body),
			RespHeader: respHeaderClone(rs.header), RespBody: respBody, RespBodyTruncated: respTruncated,
		}
	}
	if fn := t.observer.Load(); fn != nil {
		(*fn)(makeObserved())
	}
	t.observerMu.Lock()
	extra := append([]func(Observed){}, t.extraObservers...)
	t.observerMu.Unlock()
	for _, fn := range extra {
		fn(makeObserved())
	}
	if a := t.causal.Load(); a != nil {
		t.causalPublishMu.Lock()
		if t.causalGen.Load() == causalGen {
			a.Observe(makeObserved())
		}
		t.causalPublishMu.Unlock()
	}
	t.indexOOB(taskID, id, rq)
}

func reqHeaderClone(h http.Header) http.Header {
	if h == nil {
		return nil
	}
	return h.Clone()
}

func respHeaderClone(h http.Header) http.Header {
	if h == nil {
		return nil
	}
	return h.Clone()
}

// observedBody copies the first bytes of a body, decoded when it is compressed.
func observedBody(header http.Header, body []byte) []byte {
	out, _ := observedBodyWithTruncation(header, body)
	return out
}

func observedBodyWithTruncation(header http.Header, body []byte) ([]byte, bool) {
	if out, ok := decodeBody(header, body, maxObservedBody+1); ok {
		if len(out) > maxObservedBody {
			return out[:maxObservedBody], true
		}
		return out, false
	}
	if len(body) > maxObservedBody {
		return bytes.Clone(body[:maxObservedBody]), true
	}
	return bytes.Clone(body), false
}
