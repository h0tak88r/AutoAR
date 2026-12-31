package agent

import (
	"context"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/traffic"
	"github.com/Autumn-27/artex/wire"
	actool "github.com/Autumn-27/norma/tool"
)

// The session of a worker can end in the middle of its run. When the target refuses one
// that a recorded login or a browser session handed out, twice in a row, RawHTTP first
// asks for pages that the session could read before. Is one refused as well, the session
// is over: the current browser session of the same label, or else the recorded login sent
// again for the same account and origin, takes its place, and the request goes out again
// with it. A session that still works, a value that no login handed out, a login attempt
// and a session that was logged out are left alone, so that a refusal under test stays
// what it is. The worker is told each time. No model is called.
const (
	sessionRefusals      = 2 // in a row
	sessionRefreshMax    = 2 // in one window, whatever they lead to
	sessionRefreshWindow = 15 * time.Minute
	sessionRefreshTime   = 30 * time.Second // for the requests of one refresh
)

// sessionStore is what *traffic.Traffic offers for a refresh.
type sessionStore interface {
	sessionVaultReader
	Sessions() *traffic.SessionVault
	SessionHistory(ctx context.Context, taskID int64, rawURL string, headers []traffic.HARHeader) (traffic.SessionHistory, error)
}

// sessionRefresh holds the sessions of one run of an intent, over the reruns after a model
// error. A call waits while another one refreshes.
type sessionRefresh struct {
	mu       sync.Mutex
	sessions map[string]*runSession // by origin and credential, the old ones and the new
}

type runSession struct {
	refused int
	spent   []time.Time
	label   string               // the browser session that took its place
	swap    *traffic.SessionSwap // or what a repeated login gave
	loginID string
}

type sessionRefreshKey struct{}

// WithSessionRefresh lets RawHTTP replace a session that ends during the run.
func WithSessionRefresh(ctx context.Context) context.Context {
	return context.WithValue(ctx, sessionRefreshKey{}, &sessionRefresh{sessions: map[string]*runSession{}})
}

// refreshNote is what the worker reads about its session. It holds no credential.
type refreshNote struct {
	Result             string `json:"result"`
	Source             string `json:"source,omitempty"`
	OriginalStatus     int    `json:"original_status,omitempty"`
	OriginalExchangeID string `json:"original_exchange_id,omitempty"`
	ControlExchangeID  string `json:"control_exchange_id,omitempty"`
	LoginExchangeID    string `json:"login_exchange_id,omitempty"`
	Next               string `json:"next,omitempty"`
}

const (
	refreshNextSent           = "The session of this request had ended. The request was sent again with a new session of the same account, and the answer is that one. RawHTTP puts it in place of the old cookie or token from now on; raw_wire and the other tools send what you give them."
	refreshNextNotSent        = "The session of this request had ended, and RawHTTP puts a new one of the same account in its place from now on. This request was not sent again: it may have been applied, holds an anti-forgery token of the old session, or could not be sent. Repeat it if needed, with the token of a form that you read again."
	refreshNextBrowserSent    = "The session of this request had ended. The request was sent again with the browser label's current session (its account is not verified), and the answer is that one. RawHTTP puts it in place of the old cookie or token from now on; raw_wire and the other tools send what you give them."
	refreshNextBrowserNotSent = "The session of this request had ended, and RawHTTP puts the browser label's current session in its place from now on (its account is not verified). This request was not sent again: it may have been applied, holds an anti-forgery token of the old session, or could not be sent. Repeat it if needed, with the token of a form that you read again."
	refreshNextFailed         = "The session of this request has ended and could not be renewed, so the refusal says nothing about your test. Log in again."
	refreshNextAlive          = "The session still reads a page that is not open to everybody, so this refusal is the answer of the target to the request."
	refreshNextToken          = "The session still works: the target refuses the anti-forgery token of the request. Unless that is your test, read the form again and send its token."
)

func refreshNextSentFor(browser bool) string {
	if browser {
		return refreshNextBrowserSent
	}
	return refreshNextSent
}

func refreshNextNotSentFor(browser bool) string {
	if browser {
		return refreshNextBrowserNotSent
	}
	return refreshNextNotSent
}

func sessionRefreshFrom(ctx context.Context) (*sessionRefresh, sessionStore) {
	r, _ := ctx.Value(sessionRefreshKey{}).(*sessionRefresh)
	store, ok := WireRecorderFrom(ctx).(sessionStore)
	if r == nil || !ok {
		return nil, nil
	}
	return r, store
}

// sessionSend is a request as RawHTTP sends it.
type sessionSend struct {
	req     wire.RawHTTPRequest
	blind   bool // it holds a browser session, which is neither recorded nor shown
	note    *refreshNote
	release func()
}

// text returns an error as the worker may read it.
func (s sessionSend) text(ctx context.Context, err error) string {
	vault, ok := WireRecorderFrom(ctx).(sessionVaultReader)
	switch {
	case !s.blind:
		return err.Error()
	case !ok:
		return "the request with the browser session failed"
	}
	return string(vault.RedactSessionBytes([]byte(err.Error())))
}

func harHeaders(headers []wire.Header) []traffic.HARHeader {
	out := make([]traffic.HARHeader, len(headers))
	for i, h := range headers {
		out[i] = traffic.HARHeader(h)
	}
	return out
}

func sessionKey(rawURL string, c traffic.SessionCredential) string {
	return strings.Join([]string{traffic.AccessOrigin(rawURL), c.Header, c.Cookie, c.Value}, "\x00")
}

// find returns the known session that the request sends. The caller holds mu.
func (r *sessionRefresh) find(req wire.RawHTTPRequest) (*runSession, traffic.SessionCredential) {
	for _, c := range traffic.SessionCredentials(harHeaders(req.Headers)) {
		if s := r.sessions[sessionKey(req.URL, c)]; s != nil {
			return s, c
		}
	}
	return nil, traffic.SessionCredential{}
}

// isLoginAttempt reports whether req is a login request that must be left untouched.
func isLoginAttempt(req wire.RawHTTPRequest) bool {
	if traffic.LoginRoute(req.URL) {
		return true
	}
	x := traffic.AccessExchange{
		Method:  strings.ToUpper(wireRequestMethod(req)),
		URL:     req.URL,
		Headers: harHeaders(req.Headers),
		Body:    req.Body,
	}
	return slices.ContainsFunc(traffic.SentValues(x), traffic.SentValue.Password)
}

// withLiveSession returns the request with the new session when the one it sends was
// replaced earlier in the run. Login attempts are left alone.
func withLiveSession(ctx context.Context, req wire.RawHTTPRequest) sessionSend {
	send := sessionSend{req: req, release: func() {}}
	r, store := sessionRefreshFrom(ctx)
	if r == nil || len(req.RawWire) > 0 {
		return send
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if s, held := r.find(req); s != nil && !isLoginAttempt(req) {
		send = s.put(store, req, held)
	}
	return send
}

// put returns the request with the session that took the place of held, unchanged when
// there is none, held is that session, or req is a login attempt.
func (s *runSession) put(store sessionStore, req wire.RawHTTPRequest, held traffic.SessionCredential) sessionSend {
	send := sessionSend{req: req, release: func() {}}
	if isLoginAttempt(req) {
		return send
	}
	swap, source := s.swap, "login"
	if s.label != "" {
		found, release, err := store.ResolveSessionCredentials(s.label, []string{req.URL})
		if err != nil {
			return send
		}
		now, ok := traffic.SessionHistory{Session: held}.FromBrowser(store.Sessions(), s.label, found[req.URL])
		if !ok {
			release()
			return send
		}
		swap, source, send.blind, send.release = &now, "browser session "+s.label, true, release
	}
	if swap == nil {
		send.release()
		return sessionSend{req: req, release: func() {}}
	}
	replacement := swap.Session(held).Value
	if replacement == "" || replacement == held.Value {
		send.release()
		return sessionSend{req: req, release: func() {}}
	}
	origHeaders := harHeaders(req.Headers)
	rewritten := swap.Apply(origHeaders, held)
	if slices.Equal(rewritten, origHeaders) {
		send.release()
		return sessionSend{req: req, release: func() {}}
	}
	send.req.Headers = nil
	for _, h := range rewritten {
		send.req.Headers = append(send.req.Headers, wire.Header(h))
	}
	send.note = &refreshNote{Result: "sent_with_new_session", Source: source, LoginExchangeID: s.loginID}
	return send
}

// sessionRefused reports whether an answer refuses the session: a 401, or a redirect to
// the login page.
func sessionRefused(rawURL string, a traffic.AccessAnswer) bool {
	return a.Status == http.StatusUnauthorized || traffic.LoginRedirect(rawURL, a)
}

// tokenRefused reports whether an answer refuses the anti-forgery token of a request. An
// ended session shows like this too, because its tokens end with it.
func tokenRefused(a traffic.AccessAnswer) bool {
	switch a.Status {
	case 419: // "page expired" of a web framework, no other use
		return true
	case http.StatusBadRequest, http.StatusForbidden, http.StatusUnprocessableEntity:
		return traffic.RefusesToken(a)
	}
	return false
}

// refreshSession looks at the answer to a request of RawHTTP. It returns a note when it
// checked or replaced the session, and with resend the request to send again.
func refreshSession(ctx context.Context, sent sessionSend, res wire.RawHTTPResult) (next sessionSend, resend bool, note *refreshNote) {
	r, store := sessionRefreshFrom(ctx)
	taskID, _ := strconv.ParseInt(wireTaskID(ctx), 10, 64)
	if r == nil || taskID <= 0 || len(sent.req.RawWire) > 0 || res.ExchangeID == "" || sent.blind {
		return next, false, nil
	}
	x := traffic.AccessExchange{Method: strings.ToUpper(wireRequestMethod(sent.req)), URL: sent.req.URL, Headers: harHeaders(sent.req.Headers), Body: sent.req.Body,
		Answer: traffic.NewAccessAnswer(res.StatusCode, harHeaders(res.Headers), res.ResponseBody, !res.Truncated)}
	r.mu.Lock()
	defer r.mu.Unlock()
	s, held := r.find(sent.req)
	noToken := tokenRefused(x.Answer)
	if !noToken && !sessionRefused(x.URL, x.Answer) {
		if s != nil && x.Answer.Status < 300 {
			s.refused = 0
		}
		return next, false, nil
	}
	values := traffic.SentValues(x)
	if traffic.LoginRoute(x.URL) || slices.ContainsFunc(values, traffic.SentValue.Password) {
		return next, false, nil // a login attempt
	}
	if s == nil {
		h, err := store.SessionHistory(ctx, taskID, x.URL, x.Headers)
		if err != nil || h.Label == "" && h.Login == nil {
			return next, false, nil
		}
		s, held = &runSession{}, h.Session
		r.sessions[sessionKey(x.URL, held)] = s
	}
	if s.refused++; s.refused < sessionRefusals {
		return next, false, nil
	}
	s.refused = 0
	now := time.Now()
	s.spent = slices.DeleteFunc(s.spent, func(t time.Time) bool { return now.Sub(t) > sessionRefreshWindow })
	if len(s.spent) >= sessionRefreshMax {
		return next, false, nil
	}
	h, err := store.SessionHistory(ctx, taskID, x.URL, sessionCredentialHeaders(held))
	if err != nil || h.LoggedOut || len(h.Pages) == 0 {
		return next, false, nil
	}
	s.spent = append(s.spent, now)
	note = s.renew(ctx, store, h, x.URL)
	note.OriginalStatus, note.OriginalExchangeID = x.Answer.Status, res.ExchangeID
	if note.Result == "session_still_valid" && noToken {
		note.Next = refreshNextToken
	}
	if note.Result != "refreshed" {
		return next, false, note
	}
	if s.swap != nil {
		r.sessions[sessionKey(x.URL, s.swap.Session(held))] = s
	}
	refusal, mutates := traffic.AccessReplayRefusal(x, nil)
	reads := !mutates && refusal != "method_override" && refusal != "logout_route" &&
		(x.Method == http.MethodGet || x.Method == http.MethodHead || x.Method == http.MethodOptions)
	if !reads && x.Answer.Status != http.StatusUnauthorized ||
		slices.ContainsFunc(values, func(v traffic.SentValue) bool {
			return v.AntiForgery() && v.In != traffic.ProbeInHeader && v.In != traffic.ProbeInCookie
		}) {
		note.Next = refreshNextNotSentFor(s.label != "")
		return next, false, note
	}
	next = s.put(store, sent.req, held)
	if next.note == nil {
		next.release()
		if s.label != "" {
			s.label = ""
		}
		note.Result, note.Source, note.Next = "session_ended", "", refreshNextFailed
		return sessionSend{}, false, note
	}
	note.Next = refreshNextSentFor(s.label != "")
	return next, true, note
}

// sessionCredentialHeaders constructs the minimal header carrying only c so a
// SessionHistory lookup binds exclusively to the tracked credential.
func sessionCredentialHeaders(c traffic.SessionCredential) []traffic.HARHeader {
	if c.Cookie != "" {
		return []traffic.HARHeader{{Name: "Cookie", Value: c.Cookie + "=" + c.Value}}
	}
	if c.Header != "" {
		return []traffic.HARHeader{{Name: c.Header, Value: c.Value}}
	}
	return nil
}

// withoutSessionCredential returns credentials with only target removed, keeping all
// other cookies and credential headers fixed.
func withoutSessionCredential(credentials []traffic.HARHeader, target traffic.SessionCredential) []traffic.HARHeader {
	var out []traffic.HARHeader
	for _, h := range credentials {
		name := strings.ToLower(strings.TrimSpace(h.Name))
		switch {
		case target.Cookie != "" && name == "cookie":
			var kept []string
			for pair := range strings.SplitSeq(h.Value, ";") {
				trimmed := strings.TrimSpace(pair)
				if trimmed == "" {
					continue
				}
				k, v, _ := strings.Cut(trimmed, "=")
				if k == target.Cookie && v == target.Value {
					continue
				}
				kept = append(kept, trimmed)
			}
			if len(kept) > 0 {
				out = append(out, traffic.HARHeader{Name: h.Name, Value: strings.Join(kept, "; ")})
			}
		case target.Header != "" && name == target.Header && slices.Contains(traffic.SessionCredentials([]traffic.HARHeader{h}), target):
			continue
		default:
			out = append(out, h)
		}
	}
	return out
}

// renew checks that the session is over and replaces it.
func (s *runSession) renew(ctx context.Context, store sessionStore, h traffic.SessionHistory, rawURL string) *refreshNote {
	ctx, cancel := context.WithTimeout(ctx, sessionRefreshTime)
	defer cancel()
	note := &refreshNote{Result: "session_check_failed"}
	sender := &authMatrixSender{ctx: ctx, tool: "RawHTTP"}
	send := func(x traffic.AccessExchange, credentials ...traffic.HARHeader) (traffic.AccessAnswer, string, bool) {
		req := (&authMatrixRow{source: x, carried: x.Headers}).request(authMatrixIdentity{credentials: credentials})
		if validateWireRequests(ctx, "RawHTTP", []wire.RawHTTPRequest{req}) != nil {
			return traffic.AccessAnswer{}, "", false
		}
		answer, shown := sender.deliver(req, false)
		return answer, shown.ExchangeID, shown.Error == ""
	}
	ended := false
	for _, page := range h.Pages {
		var credentials []traffic.HARHeader
		credentials, page.Headers = traffic.SplitAccessHeaders(page.Headers)
		control, id, ok := send(page, credentials...)
		if note.ControlExchangeID = id; !ok {
			return note
		}
		if ended = sessionRefused(page.URL, control) || traffic.AsksForLogin(control); ended {
			break
		}
		without := withoutSessionCredential(credentials, h.Session)
		if baseline, _, ok := send(page, without...); !ok {
			return note
		} else if control.Status/100 == 2 && !traffic.NormalAnswer(baseline, control, "", "") {
			if sessionRefused(page.URL, baseline) || traffic.AsksForLogin(baseline) {
				note.Result, note.Next = "session_still_valid", refreshNextAlive
				return note
			}
			baseline2, _, ok := send(page, without...)
			if !ok {
				return note
			}
			if traffic.NormalAnswer(baseline2, baseline, "", "") {
				note.Result, note.Next = "session_still_valid", refreshNextAlive
				return note
			}
		}
	}
	if !ended {
		return note
	}
	note.Result, note.Next = "session_ended", refreshNextFailed
	if h.Label != "" {
		found, release, err := store.ResolveSessionCredentials(h.Label, []string{rawURL})
		if err != nil {
			return note
		}
		defer release()
		if _, ok := h.FromBrowser(store.Sessions(), h.Label, found[rawURL]); ok {
			s.label = h.Label
			note.Result, note.Source = "refreshed", "browser session "+h.Label
		}
		return note
	}
	var page traffic.AccessAnswer
	if x, needed := h.LoginPage(); needed {
		var ok bool
		if page, _, ok = send(x); !ok {
			return note
		}
	}
	answer, id, ok := send(h.LoginRequest(page))
	note.LoginExchangeID = id
	if !ok {
		return note
	}
	if swap, ok := h.AfterLogin(page, answer); ok {
		swap = swap.With(s.swap)
		s.swap, s.loginID = &swap, id
		note.Result, note.Source = "refreshed", "login"
	}
	return note
}

// sendRawHTTP sends one request of RawHTTP and records it. A nil summary means that
// nothing was sent. What a blind request brings is redacted like its record.
func sendRawHTTP(ctx context.Context, sent sessionSend) (out map[string]any, res wire.RawHTTPResult, err error) {
	req := sent.req
	policyStart := captureWirePolicyStart(ctx)
	res, err = wire.DoRawHTTP(ctx, req, wirePolicyDial(ctx, "RawHTTP"))
	if err != nil && len(res.RequestHead) == 0 {
		if res.TransportError {
			notifyWireTransportError(ctx, req)
		}
		return nil, res, err
	}
	failure := ""
	if err != nil {
		failure = err.Error()
	} else if res.Error != "" {
		failure = res.Error
	}
	if res.TransportError {
		notifyWireTransportError(ctx, req)
	}
	record, shown := recordWireExchange, res
	bodyOmitted := false
	if sent.blind {
		record = recordBlindWireExchange
		shown, bodyOmitted = blindResult(ctx, res)
	}
	var id string
	var rerr error
	if len(res.ResponseHead) > 0 && res.StatusCode > 0 {
		id, rerr = record(ctx, req, res, failure, policyStart)
		if rerr == nil {
			res.ExchangeID = id
		}
	}
	if bodyOmitted {
		shown.Truncated = true
		res.Truncated = true
		if strings.TrimSpace(shown.Error) == "" && err == nil {
			if string(shown.ResponseBody) == blindOmittedTruncatedBodyMarker {
				shown.Error = "truncated response body omitted: could not be fully checked for redaction"
			} else {
				shown.Error = "encoded response body omitted: could not be decoded for redaction"
			}
		}
		if strings.TrimSpace(res.Error) == "" {
			res.Error = shown.Error
		}
	}
	out = rawHTTPResponseSummary(shown, id)
	if rerr != nil {
		out["recording_error"] = sent.text(ctx, rerr)
	}
	if err != nil {
		msg := sent.text(ctx, err)
		if shown.Error != "" {
			msg = shown.Error
		}
		out["error"] = msg
	} else if shown.Error != "" {
		out["error"] = shown.Error
	}
	return out, res, err
}

// blindResult returns the answer without the values of browser sessions or fresh
// credentials issued in the response, and whether an undecodable body was omitted.
func blindResult(ctx context.Context, res wire.RawHTTPResult) (wire.RawHTTPResult, bool) {
	vault, ok := WireRecorderFrom(ctx).(sessionVaultReader)
	if !ok {
		return wire.RawHTTPResult{StatusCode: res.StatusCode, DurationMS: res.DurationMS, Truncated: true}, true
	}
	redacted, _, bodyOmitted := redactBlindResponse(vault, res, nil)
	return redacted, bodyOmitted
}

// runRawHTTPSingle sends one request, with the live session in place of an ended one.
func runRawHTTPSingle(ctx context.Context, req wire.RawHTTPRequest) actool.Result {
	sent := withLiveSession(ctx, req)
	defer func() { sent.release() }()
	out, res, err := sendRawHTTP(ctx, sent)
	if out == nil {
		return actool.Errorf(sent.text(ctx, err))
	}
	note := sent.note
	if next, resend, refreshed := refreshSession(ctx, sent, res); refreshed != nil {
		note = refreshed
		if resend {
			sent.release()
			// AutoAR: guardedWire asked the guard for the first sending only.
			refused := guardRefuses(ctx, &next.req)
			sent = next
			if refused {
				note.Next = refreshNextNotSentFor(next.blind)
			} else if again, answer, againErr := sendRawHTTP(ctx, next); again != nil {
				out, res, err = again, answer, againErr
			} else {
				note.Next = refreshNextNotSentFor(next.blind)
			}
		}
	}
	if note != nil {
		out["session_refresh"] = note
	}
	// Keep the diagnostic JSON, but mark failed/incomplete reads
	// as errors so the post-tool baseline hook never credits a
	// host with a completed read that did not happen.
	return wireJSONResult(out, err != nil || res.Truncated || res.Error != "")
}
