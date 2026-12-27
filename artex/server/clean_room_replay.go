package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/egress"
	"github.com/Autumn-27/artex/sourceintel"
	"github.com/Autumn-27/artex/traffic"
	"github.com/Autumn-27/artex/wire"
)

// Before a clean-room session takes a slot and a model, the server sends the
// recorded requests of a simple finding again by itself: the baseline, the
// proof, and the baseline once more. When the answers show the same thing as the
// recorded ones, the retest is over. This can only confirm. Whatever is
// unsuitable, refused, different or in doubt writes nothing, and the model
// session decides as it does without this step.

const (
	cleanRoomReplayPerRole      = 3 // baselines, and proofs, sent again
	cleanRoomReplayWriteTimeout = 30 * time.Second
	cleanRoomReplayShownQuotes  = 10
	cleanRoomReplayDetail       = "deterministic HTTP replay, no model"
)

// Variables for the tests.
var (
	cleanRoomReplayTimeout        = 30 * time.Second // of all requests together
	cleanRoomReplayRequestTimeout = 10 * time.Second
)

// cleanRoomReplaySlots bounds the replays that run at the same time. They use no
// model, so they do not wait for a clean-room session to end.
var cleanRoomReplaySlots = make(chan struct{}, 2)

var (
	// What two or three independent requests cannot show, whatever they answer.
	cleanRoomReplayClassRe = regexp.MustCompile(`(?i)\brace\b|\btim(?:e|ing)\b|\bblind\b|out[-_ ]of[-_ ]band|\boob\b|callback|\bchain|multi[-_ ]?step|second[-_ ]order|\bstored\b|persistent`)
	// A payload that changes the target, or makes it ask a service that does. A call
	// can be of any function, and no effect that the replay confirms needs one.
	cleanRoomReplayActsRe   = regexp.MustCompile(`(?i)\b(?:insert|update|delete|replace|set\s|copy\s|attach|drop|alter|create|truncate|rename|grant|merge|remove|destroy|reset|revoke|cancel|disable|shutdown|reboot|restart|stop|quit|kill|purge|flush|install|call\s|unlink|file_put|\w*write|into\s+(?:out|dump)file|exec|(?:xp|lo|pg|dbms|utl|dblink)_\w|popen|system|subprocess|processbuilder|(?:gopher|dict|expect):)|\w\(|\x60`)
	cleanRoomReplayEscapeRe = regexp.MustCompile(`%[0-9a-fA-F]{2}`)
	// Names of headers and parameters whose value is accepted once.
	cleanRoomReplayOnceRe = regexp.MustCompile(`(?i)csrf|xsrf|nonce|one[-_]?time|ticket|signature|dpop|idempoten|(?:^|[-_])t?otp(?:$|[-_])|^code$`)
)

// replayExchange is one recorded exchange that can be sent again as it was.
type replayExchange struct {
	role string
	snap db.TrafficEvidenceSnapshot
	url  *url.URL
	req  wire.RawHTTPRequest
}

// replayReply is a fresh answer to one of them.
type replayReply struct {
	replayExchange
	id     string // the exchange as it was recorded now
	answer traffic.AccessAnswer
	body   boundBody
}

// replayCleanRoom tries to confirm a reserved clean-room retest without a model.
// It returns true when the retest is over, and then the conversation is released
// as well. After false the retest is still pending and the caller goes on.
func (s *Server) replayCleanRoom(ctx context.Context, cancel context.CancelCauseFunc, retest *db.FindingRetest, conv *db.Conversation, busyKey string) bool {
	select {
	case cleanRoomReplaySlots <- struct{}{}:
		defer func() { <-cleanRoomReplaySlots }()
	case <-ctx.Done():
		return false
	}
	rctx, stop := context.WithTimeout(ctx, cleanRoomReplayTimeout)
	defer stop()
	quotes, replies, err := s.runCleanRoomReplay(rctx, retest.ID, conv.ID)
	if err != nil {
		log.Printf("[clean-room] retest %d: not confirmed by a replay: %v", retest.ID, err)
		return false
	}
	if ctx.Err() != nil || !s.settleReplayedCleanRoom(ctx, retest, conv, quotes, replies) {
		return false
	}
	cancel(agent.AbortChatTurnFinished)
	s.chatMu.Lock()
	delete(s.chatBusy, busyKey)
	delete(s.chatCancel, busyKey)
	s.chatMu.Unlock()
	return true
}

// runCleanRoomReplay sends the exchanges of a retest again and judges the
// answers. An error says why they do not confirm the finding. It stands in the
// log, so it names no URL, header or answer.
func (s *Server) runCleanRoomReplay(ctx context.Context, retestID, conversationID int64) ([]string, []replayReply, error) {
	if s.m.traffic == nil || !s.m.TrafficEnabled() {
		return nil, nil, errors.New("traffic capture is off")
	}
	r, err := s.m.pg.FindingRetestForConversation(ctx, conversationID)
	if err != nil {
		return nil, nil, err
	}
	record := r.CleanRoom()
	if record == nil || record.Outcome != "" || len(record.Quotes) == 0 {
		return nil, nil, errors.New("the retest has no open clean-room record")
	}
	f, err := s.m.pg.GetFinding(r.FindingID)
	if err != nil {
		return nil, nil, err
	}
	if f == nil || f.TaskID == nil || db.FindingStatusInvalidatesGoal(f.Status) || f.Status == db.FindingFixed || f.Status == db.FindingResolved {
		return nil, nil, errors.New("the finding is closed or has no task")
	}
	if agent.FindingRunsInBrowser(f.VulnClass, f.Name+" "+f.Summary) || cleanRoomReplayClassRe.MatchString(strings.ReplaceAll(f.VulnClass+" "+f.Name, "_", " ")) {
		return nil, nil, errors.New("the class needs more than single requests")
	}
	list, err := s.m.pg.GetFindingTraffic(ctx, r.FindingID)
	if err != nil {
		return nil, nil, err
	}
	if list.Version != record.EvidenceVersion {
		return nil, nil, errors.New("the evidence changed")
	}
	baselines, proofs, err := s.replayExchanges(f, list.Bindings)
	if err != nil {
		return nil, nil, err
	}
	// Not the owner of the session (retest-<conversation>): what is sent here must
	// not count as a request of a session that starts later.
	owner := "cleanroom-replay-" + strconv.FormatInt(retestID, 10)
	var replies []replayReply
	for _, x := range slices.Concat(baselines, proofs, baselines[:1]) {
		reply, err := s.sendReplay(ctx, *f.TaskID, owner, x)
		if err != nil {
			return nil, nil, err
		}
		replies = append(replies, reply)
	}
	return record.Quotes, replies, judgeReplay(f, record.Quotes, replies)
}

// replayExchanges picks the bound exchanges that are sent again. Every one of
// them has to be suitable, and the recorded answers have to show the effect of
// the claimed class: if they do not, answers like them will not either, and
// nothing is sent.
func (s *Server) replayExchanges(f *db.DBFinding, bindings []db.FindingTrafficBinding) (baselines, proofs []replayExchange, err error) {
	var recorded []agent.ImpactExchange
	for _, b := range bindings {
		into := &proofs
		switch b.Role {
		case "baseline":
			into = &baselines
		case "proof", "verification":
		default:
			continue
		}
		if len(*into) == cleanRoomReplayPerRole {
			continue
		}
		x, err := newReplayExchange(b)
		if err != nil {
			return nil, nil, err
		}
		answer, err := s.recordedAnswer(x.snap)
		if err != nil {
			return nil, nil, err
		}
		*into = append(*into, x)
		recorded = append(recorded, x.impact(x.snap.SourceTrafficID, answer))
	}
	if len(baselines) == 0 || len(proofs) == 0 {
		return nil, nil, errors.New("a baseline and a proof exchange are needed")
	}
	if _, shown := agent.ImpactShown(f.VulnClass, f.Name, recorded); !shown {
		return nil, nil, errors.New("the recorded answers alone do not show the claimed effect")
	}
	return baselines, proofs, nil
}

// newReplayExchange refuses an exchange that is not one plain read, or that would
// not reach the target as it was recorded.
func newReplayExchange(b db.FindingTrafficBinding) (replayExchange, error) {
	x := replayExchange{role: b.Role, snap: b.Snapshot}
	contentType := strings.ToLower(x.snap.ContentType)
	switch {
	case b.SnapshotID != x.snap.ID || db.TrafficSnapshotID(x.snap) != x.snap.ID:
		return x, errors.New("the snapshot of an exchange does not match its identity")
	case x.snap.Rewritten || len(x.snap.RewriteRuleIDs) != 0:
		return x, errors.New("an exchange was rewritten")
	case x.snap.Method != http.MethodGet && x.snap.Method != http.MethodHead || x.snap.ReqLen != 0:
		return x, errors.New("an exchange is not a read without a body")
	case db.ResponseStatus(x.snap.Status, x.snap.RespHead) < 200, contentType == "websocket", strings.Contains(contentType, "text/event-stream"):
		return x, errors.New("an exchange is a stream or has no complete answer")
	}
	var err error
	if x.url, err = url.Parse(x.snap.URL); err != nil || x.url.Scheme != "http" && x.url.Scheme != "https" || x.url.Hostname() == "" {
		return x, errors.New("an exchange has no usable URL")
	}
	line, headers, ok := replayHead(x.snap.ReqHead)
	// PostgreSQL stores text only: a replaced byte would change the request.
	if !ok || strings.ContainsRune(x.snap.ReqHead, utf8.RuneError) {
		return x, errors.New("a request head cannot be sent as it was recorded")
	}
	start := strings.Split(line, " ")
	if len(start) != 3 || start[0] != x.snap.Method || start[1] != x.url.RequestURI() || start[2] != "HTTP/1.1" && !strings.HasPrefix(start[2], "HTTP/2") {
		return x, errors.New("a request line cannot be sent as it was recorded")
	}
	request := x.impact("", traffic.AccessAnswer{}).AccessExchange
	credentials, _ := traffic.SplitAccessHeaders(headers)
	if refusal, mutates := traffic.AccessReplayRefusal(request, credentials); refusal != "" || mutates {
		return x, errors.New("a request may change something or carries a credential in its URL")
	}
	values, complete := traffic.RequestValues(request)
	if !complete || slices.ContainsFunc(values, replayActs) {
		return x, errors.New("the payload of a request may change something")
	}
	for name := range x.url.Query() {
		if cleanRoomReplayOnceRe.MatchString(name) {
			return x, errors.New("a request holds a single-use value")
		}
	}
	x.req = wire.RawHTTPRequest{Method: x.snap.Method, URL: x.snap.URL, TimeoutMS: int(cleanRoomReplayRequestTimeout / time.Millisecond)}
	hosts := 0
	for _, h := range headers {
		name := strings.ToLower(h.Name)
		// The values above are without these.
		if (name == "host" || strings.HasPrefix(name, "sec-")) && (strings.Contains(h.Value, "'") || cleanRoomReplayActsRe.MatchString(h.Value)) {
			return x, errors.New("the payload of a request may change something")
		}
		switch name {
		case "connection", "keep-alive", "proxy-connection", "te":
			continue // of the recorded connection
		case "content-length":
			if h.Value != "0" {
				return x, errors.New("a request announces a body")
			}
			continue
		case "upgrade", "transfer-encoding", "trailer", "expect":
			return x, errors.New("a request is not a plain one")
		case "host":
			hosts++
		case "authorization":
			// The login guard counts failures only for the task itself.
			if db.ResponseStatus(x.snap.Status, x.snap.RespHead) == http.StatusUnauthorized {
				return x, errors.New("an exchange is a refused login")
			}
		}
		if cleanRoomReplayOnceRe.MatchString(name) {
			return x, errors.New("a request holds a single-use value")
		}
		x.req.Headers = append(x.req.Headers, wire.Header{Name: h.Name, Value: h.Value})
	}
	if hosts > 1 {
		return x, errors.New("a request names two hosts")
	}
	x.req.Headers = append(x.req.Headers, wire.Header{Name: "Connection", Value: "close"})
	return x, nil
}

// replayActs reports a value, or the name of one, that may change something. An
// application can decode them more often than their place needs.
func replayActs(v traffic.RequestValue) bool {
	decode := func(s string) string {
		return cleanRoomReplayEscapeRe.ReplaceAllStringFunc(s, func(e string) string { s, _ := url.PathUnescape(e); return s })
	}
	const signs = ";(|&\n" // of a call, or of a second statement or command
	for range 5 {
		// A browser sends them in its headers too, but no quote with them.
		if cleanRoomReplayActsRe.MatchString(v.Name+"\n"+v.Value) || strings.ContainsAny(v.Name, signs) ||
			strings.ContainsAny(v.Value, signs) && (!v.InHead() || strings.ContainsAny(v.Value, `'"`)) {
			return true
		}
		next := traffic.RequestValue{Place: v.Place, Name: decode(v.Name), Value: decode(v.Value)}
		if next == v {
			return false
		}
		v = next
	}
	return true
}

// impact is the exchange as the impact check reads it, with the given answer.
func (x replayExchange) impact(id string, answer traffic.AccessAnswer) agent.ImpactExchange {
	_, headers, _ := replayHead(x.snap.ReqHead)
	return agent.ImpactExchange{Role: x.role, AccessExchange: traffic.AccessExchange{ID: id, Method: x.snap.Method, URL: x.snap.URL, Headers: headers, Answer: answer}}
}

// replayHead splits a stored head into its first line and its headers. ok is
// false when a line is not a plain header, a folded one for example.
func replayHead(head string) (first string, headers []traffic.HARHeader, ok bool) {
	lines := strings.Split(strings.TrimRight(strings.ReplaceAll(head, "\r\n", "\n"), "\n"), "\n")
	for _, line := range lines[1:] {
		name, value, found := strings.Cut(line, ":")
		if !found || name == "" || strings.TrimSpace(name) != name {
			return "", nil, false
		}
		headers = append(headers, traffic.HARHeader{Name: name, Value: strings.TrimSpace(value)})
	}
	return lines[0], headers, true
}

func (s *Server) recordedAnswer(snap db.TrafficEvidenceSnapshot) (traffic.AccessAnswer, error) {
	f, _, err := s.evidenceStore().OpenBody(snap, "response")
	if err != nil {
		return traffic.AccessAnswer{}, errors.New("a recorded answer could not be read")
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, verificationReadCap+1))
	_, headers, ok := replayHead(snap.RespHead)
	answer := traffic.NewAccessAnswer(db.ResponseStatus(snap.Status, snap.RespHead), headers, raw, len(raw) <= verificationReadCap)
	if err != nil || !ok || !answer.Whole {
		return traffic.AccessAnswer{}, errors.New("a recorded answer could not be read in full")
	}
	return answer, nil
}

// replayAllowed applies to a request of the replay what holds for a request of an
// agent of the task. It reads the current state, opens no approval request, and
// treats a call that an agent could make only after an approval as refused.
// When pinned is valid (inside SendCheck on the already-opened socket), the
// concrete connected destination IP is checked against current egress, block,
// and target-gate rules together with the original hostname and URL.
func (s *Server) replayAllowed(ctx context.Context, tid int64, x replayExchange, pinned netip.Addr) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	taskID := strconv.FormatInt(tid, 10)
	task, ok := s.m.Task(taskID)
	if !ok || s.engine != nil && s.engine.IsDeleting(taskID) {
		return errors.New("the task is gone")
	}
	host, port := x.endpoint()
	if s.m.stagnation != nil {
		if bans, _ := s.m.stagnation.health.Bans(taskID); (&banHold{bans: bans}).banned(host, port) {
			return errors.New("the host has banned the task")
		}
	}
	// Free-text prohibitions can only be interpreted by the clean-room session.
	// Replay is allowed past a deny constraint only when trustworthy
	// request-start provenance proves the committed prohibition already
	// applied before the original request started.
	start, hasStart := s.m.traffic.ExchangePolicyStart(x.snap.SourceTrafficID)
	if err := task.Store.CheckDenyConstraintsForStart(ctx, start, hasStart); err != nil {
		return err
	}
	pol := agent.SandboxEgressPolicy(agent.WithSandboxRunInfo(ctx, taskSandboxRunInfo(s.m.pg, s.m.dir, taskID)))
	if pol == nil {
		return errors.New("the egress policy of the task does not allow the request")
	}
	if pinned.IsValid() {
		if err := pol.CheckURLPinned(ctx, x.snap.URL, pinned); err != nil {
			return errors.New("the egress policy of the task does not allow the request")
		}
	} else if err := pol.CheckURL(ctx, x.snap.URL); err != nil {
		return errors.New("the egress policy of the task does not allow the request")
	}
	rules, _, err := s.m.pg.Assets().HuntRules(tid) // AutoAR: as every place that decides
	if err != nil {
		return err
	}
	domains, ips := []string{host}, []string(nil)
	if net.ParseIP(host) != nil {
		domains, ips = nil, domains
	}
	if pinned.IsValid() {
		p := pinned.Unmap().WithZone("").String()
		if !slices.Contains(ips, p) {
			ips = append(ips, p)
		}
	}
	if _, _, hit := db.MatchAssetInterceptRules(rules, domains, ips, []string{x.snap.URL}); hit {
		return errors.New("a block rule covers the request")
	}
	if pinned.IsValid() {
		if !s.probeTargetGateAllowedPinned(ctx, taskID, host, port, x.url.Scheme, x.snap.URL, pinned) {
			return errors.New("the target gate does not cover the request")
		}
	} else if !s.probeTargetGateAllowed(ctx, taskID, host, port, x.url.Scheme) {
		return errors.New("the target gate does not cover the request")
	}
	const tool = "RawHTTP" // what an agent would send it with
	if s.m.interceptor != nil && s.m.interceptor.IsToolEnabled(tool) {
		input, _ := json.Marshal(map[string]any{"method": x.req.Method, "url": x.req.URL, "headers": x.req.Headers})
		dec, matched := s.m.interceptor.Match(tool, input)
		if matched && dec.Action != "allow" || !matched && s.m.interceptor.GetJudgeConfig().Enabled {
			return errors.New("the call needs a review")
		}
	}
	return nil
}

func (x replayExchange) endpoint() (string, int) {
	origin, _ := url.Parse(traffic.AccessOrigin(x.snap.URL))
	port, _ := strconv.Atoi(origin.Port())
	return origin.Hostname(), port
}

// sendReplay sends one exchange again through the pinned dialer of the task,
// records it under owner and reads the answer. Redirects are not followed.
func (s *Server) sendReplay(ctx context.Context, tid int64, owner string, x replayExchange) (replayReply, error) {
	if err := s.replayAllowed(ctx, tid, x, netip.Addr{}); err != nil {
		return replayReply{}, err
	}
	taskID := strconv.FormatInt(tid, 10)
	host, port := x.endpoint()
	dial, _, ok := s.targetProbeDialPinned(ctx, traffic.TargetHealthEvent{TaskID: taskID, Host: net.JoinHostPort(host, strconv.Itoa(port)), Scheme: x.url.Scheme})
	if !ok {
		return replayReply{}, errors.New("the target cannot be reached the way the task may")
	}
	head, _, _, err := x.req.BuildRequest()
	if err != nil {
		return replayReply{}, errors.New("a request cannot be built from its recording")
	}
	adm, err := s.m.traffic.AdmitWireLogin(traffic.WireExchange{TaskID: taskID, URL: x.snap.URL, RequestHead: head})
	if err != nil {
		return replayReply{}, errors.New("the login guard holds the request")
	}
	defer adm.Release()
	var (
		pinnedMu   sync.Mutex
		pinnedAddr netip.Addr
	)
	req := x.req
	// The state can change while the connection is opened; recheck the concrete
	// pinned destination selected by dial together with the hostname and URL.
	req.SendCheck = func() error {
		pinnedMu.Lock()
		addr := pinnedAddr
		pinnedMu.Unlock()
		if !addr.IsValid() {
			return errors.New("the connection has no pinned destination address")
		}
		return s.replayAllowed(ctx, tid, x, addr)
	}
	res, sendErr := wire.DoRawHTTP(ctx, req, func(dctx context.Context, _, _ string) (net.Conn, error) {
		conn, addr, err := dial(dctx, host, port)
		if err != nil {
			return nil, err
		}
		pinnedMu.Lock()
		pinnedAddr = addr
		pinnedMu.Unlock()
		return conn, nil
	})
	reply := replayReply{replayExchange: x}
	incomplete := sendErr != nil || res.Truncated || res.Error != "" || res.FramingAnomaly != ""
	if res.MaybeSent {
		reqHead := res.RequestHead
		if len(reqHead) == 0 {
			reqHead = head
		}
		if reply.id, err = s.m.traffic.RecordWireExchange(traffic.WireExchange{
			TaskID: owner, LoginAdmission: adm, Method: req.Method, URL: req.URL, Status: res.StatusCode, RequestHead: reqHead,
			ResponseHead: res.ResponseHead, ResponseBody: res.ResponseBody, DurationMS: res.DurationMS, Incomplete: incomplete,
		}); err != nil {
			return replayReply{}, errors.New("a request could not be recorded")
		}
	}
	if incomplete {
		return replayReply{}, errors.New("a request got no complete answer")
	}
	return reply, reply.read(res)
}

// read takes the answer over and refuses one that is no answer of the
// application, or of another class than the recorded one.
func (r *replayReply) read(res wire.RawHTTPResult) error {
	headers, fields := make([]traffic.HARHeader, 0, len(res.Headers)), http.Header{}
	for _, h := range res.Headers {
		headers = append(headers, traffic.HARHeader{Name: h.Name, Value: h.Value})
		fields.Add(h.Name, h.Value)
	}
	r.answer = traffic.NewAccessAnswer(res.StatusCode, headers, res.ResponseBody, true)
	if r.answer.Status/100 != db.ResponseStatus(r.snap.Status, r.snap.RespHead)/100 {
		return errors.New("the target answers with another status than recorded")
	}
	if egress.RateLimited(r.answer.Status, fields, r.answer.Body) {
		return errors.New("the target limits the requests")
	}
	if !r.answer.Whole || bytes.IndexByte(r.answer.Body, 0) >= 0 || !utf8.Valid(r.answer.Body) {
		return errors.New("an answer could not be read as text")
	}
	// The same fields as readBoundResponse gives a stored answer.
	lines := headLines(string(res.ResponseHead))
	r.body = boundBody{status: r.answer.Status, head: lines[1:], text: normalizeEvidenceText(string(r.answer.Body))}
	_, r.body.reason = statusLine(lines[0])
	return nil
}

// judgeReplay compares the fresh answers. The last one is the first baseline,
// sent a second time after the proofs.
func judgeReplay(f *db.DBFinding, quotes []string, replies []replayReply) error {
	page := func(r replayReply) traffic.ProbePage { return traffic.NewProbePage(r.answer, "", "") }
	if !traffic.NewProbeBaseline(page(replies[0]), page(replies[len(replies)-1])).Stable {
		return errors.New("the baseline changes by itself")
	}
	var proofs []boundBody
	var cited []agent.ImpactExchange
	for _, r := range replies {
		cited = append(cited, r.impact(r.id, r.answer))
		if r.role != "baseline" {
			claim := classifyBoundBody(db.TrafficEvidenceSnapshot{URL: r.snap.URL, Status: r.answer.Status, ContentType: r.snap.ContentType}, r.body)
			r.body.claimOnly, r.body.outputs, r.body.restrictOutput = claim.note, claim.outputs, claim.restrictOutput
			proofs = append(proofs, r.body)
			continue
		}
		for _, q := range quotes {
			if quoteInBodies(normalizeEvidenceText(q), []boundBody{r.body}) || quoteInHead(q, r.body) {
				return errors.New("a quote stands in the baseline too")
			}
		}
	}
	if status, _ := assessBoundQuotes(quotes, proofs); status != db.VerificationVerified {
		return errors.New("a quote is not in the fresh proof")
	}
	if _, shown := agent.ImpactShown(f.VulnClass, f.Name, cited); !shown {
		return errors.New("the fresh answers do not show the claimed effect")
	}
	return nil
}

// settleReplayedCleanRoom stores a confirmation the way a session that reproduced
// the finding does. It returns false only while the retest was not started here.
// A write that fails ends the retest without a confirmation, because the row must
// not stay running, and a session may not start on it.
func (s *Server) settleReplayedCleanRoom(ctx context.Context, retest *db.FindingRetest, conv *db.Conversation, quotes []string, replies []replayReply) bool {
	// A stop that comes now is too late: half of the writes would leave the row open.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), cleanRoomReplayWriteTimeout)
	defer cancel()
	started, err := s.m.pg.StartFindingRetest(ctx, retest.ID)
	if err == nil && !started {
		return false
	}
	passed, detail := true, cleanRoomReplayDetail
	if err == nil {
		const summary = "The server sent the recorded requests again, without a model. The proof shows again what was recorded, and the baseline does not show it."
		evidence, control := replayEvidence(quotes, replies)
		if err = s.m.pg.RecordFindingRetestResult(ctx, conv.ID, "reproduced", summary, evidence, control); err == nil {
			if _, aerr := s.m.pg.AppendConvActivity(conv.ID, db.Activity{Worker: conv.AgentKey, Kind: "text", Summary: summary, Detail: evidence + "\n\n" + control}); aerr != nil {
				log.Printf("[conv %d] append activity failed: %v", conv.ID, aerr)
			}
			_ = s.m.pg.TouchConversation(conv.ID)
			err = s.m.pg.FinishFindingRetest(retest.ID, "completed", "")
		}
	}
	if err != nil {
		log.Printf("[clean-room] retest %d: replay not stored: %v", retest.ID, err)
		passed, detail = false, "the result of the replay could not be stored"
		s.finishRetest(retest.ID, "failed", detail)
	}
	confirmed, err := s.m.pg.SettleCleanRoom(ctx, retest.ID, passed, detail)
	if err != nil {
		log.Printf("[clean-room] retest %d: result not stored: %v", retest.ID, err)
		return true
	}
	log.Printf("[clean-room] retest %d of finding %d: confirmed=%t by a replay", retest.ID, retest.FindingID, confirmed)
	return true
}

// replayEvidence describes a confirmation by exchange ids, statuses and the start
// of the quotes, without secrets.
func replayEvidence(quotes []string, replies []replayReply) (evidence, control string) {
	var proof, baseline strings.Builder
	for _, r := range replies {
		into := &proof
		if r.role == "baseline" {
			into = &baseline
		}
		fmt.Fprintf(into, "- %s: exchange %s sent again as %s, status %d (recorded %d)\n", r.role, r.snap.SourceTrafficID, r.id,
			r.answer.Status, db.ResponseStatus(r.snap.Status, r.snap.RespHead))
	}
	proof.WriteString("Found again in the proof:\n")
	for _, q := range quotes[:min(len(quotes), cleanRoomReplayShownQuotes)] {
		// The page renders this text as Markdown, and the target wrote the quote.
		line := strings.Join(strings.Fields(strings.ReplaceAll(sourceintel.RedactSecrets(q), "`", "'")), " ")
		fmt.Fprintf(&proof, "- `%s`\n", shortQuote(line))
	}
	if more := len(quotes) - cleanRoomReplayShownQuotes; more > 0 {
		fmt.Fprintf(&proof, "- and %d more\n", more)
	}
	return proof.String(), "None of the quotes stands in the baseline, which was sent before and after the proof:\n" + baseline.String()
}
