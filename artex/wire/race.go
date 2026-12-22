package wire

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"
)

// Race modes.
const (
	ModeLastByteH1     = "last_byte_h1"
	ModeH2SinglePacket = "h2_single_packet"
)

const (
	maxH2FrameSize       = 16384
	h2InitialWindow      = 65535
	maxH2HeaderPerStream = 64 << 10
	maxH2HeaderPerRace   = 256 << 10
	maxH2BodyPerStream   = 8 << 20
	maxH2BodyPerRace     = 16 << 20
)

// RaceHTTPRequest describes a synchronized burst. Requests holds 2..32
// distinct requests released on one barrier. Single is the shortcut for Count
// identical copies of one request. Rounds repeats the barrier 1..25 times;
// BetweenRounds is an optional sequential request sent on a fresh connection
// between consecutive barriers to reset or switch session state.
type RaceHTTPRequest struct {
	Requests      []RawHTTPRequest `json:"requests,omitempty"`
	Single        *RawHTTPRequest  `json:"single,omitempty"`
	Count         int              `json:"count,omitempty"`
	Mode          string           `json:"mode,omitempty"`
	Rounds        int              `json:"rounds,omitempty"`
	BetweenRounds *RawHTTPRequest  `json:"between_rounds,omitempty"`
	// SendCheck is the batch-level authorization check invoked immediately
	// before staged request frames are written; every per-request SendCheck
	// in Requests/Single is also invoked in that check.
	SendCheck func() error `json:"-"`
}

const (
	MaxRaceRounds         = 25
	MaxRaceTotalRequests  = 256
	maxRaceTotalBodyBytes = 32 << 20
)

func applyRaceBodyBudget(attempts []RawHTTPResult, total *int64, limit int64) {
	for i := range attempts {
		a := &attempts[i]
		n := int64(len(a.ResponseBody))
		if n == 0 {
			continue
		}
		if *total+n <= limit {
			*total += n
			continue
		}
		keep := int(limit - *total)
		if keep < 0 {
			keep = 0
		}
		*total += int64(keep)
		if keep == 0 {
			a.ResponseBody = nil
		} else {
			a.ResponseBody = append([]byte(nil), a.ResponseBody[:keep]...)
		}
		if len(a.Body) > maxShapeBodyBytes {
			a.Body = append([]byte(nil), a.Body[:maxShapeBodyBytes]...)
		} else if len(a.Body) > 0 {
			a.Body = append([]byte(nil), a.Body...)
		}
		a.Truncated = true
	}
}

func combinedSendChecks(batch func() error, requests []RawHTTPRequest) func() error {
	var checks []func() error
	if batch != nil {
		checks = append(checks, batch)
	}
	for _, r := range requests {
		if r.SendCheck != nil {
			checks = append(checks, r.SendCheck)
		}
	}
	if len(checks) == 0 {
		return nil
	}
	return func() error {
		for _, check := range checks {
			if err := check(); err != nil {
				return err
			}
		}
		return nil
	}
}

// RaceHTTPResult is the compact race summary plus per-attempt details.
type RaceHTTPResult struct {
	Mode               string          `json:"mode"`
	Rounds             int             `json:"rounds,omitempty"`
	Count              int             `json:"count"`
	StatusDistribution map[int]int     `json:"status_distribution"`
	HeaderSignatures   []string        `json:"header_signatures"`
	Buckets            []RaceBucket    `json:"buckets,omitempty"`
	TimeWindowMS       int64           `json:"time_window_ms"`
	ExchangeIDs        []string        `json:"exchange_ids,omitempty"`
	Attempts           []RawHTTPResult `json:"attempts,omitempty"`
	BetweenAttempts    []RawHTTPResult `json:"-"`
	// TransportError marks a batch-level dial/TLS/write/read failure against
	// the target, as opposed to local request validation.
	TransportError bool `json:"-"`
}

// ExpandRaceRequests resolves the requests/single shortcut into the exact
// 2..32 requests RaceHTTP will send.
func ExpandRaceRequests(req RaceHTTPRequest) ([]RawHTTPRequest, error) {
	return expandRaceRequests(req)
}

func expandRaceRequests(req RaceHTTPRequest) ([]RawHTTPRequest, error) {
	if len(req.Requests) > 0 && req.Single != nil {
		return nil, errors.New("race requests: pass either requests or single, not both")
	}
	if len(req.Requests) > 0 {
		if len(req.Requests) < 2 || len(req.Requests) > 32 {
			return nil, fmt.Errorf("race requests must contain 2..32 requests, got %d", len(req.Requests))
		}
		return append([]RawHTTPRequest(nil), req.Requests...), nil
	}
	if req.Single == nil {
		return nil, errors.New("race requests: requests or single is required")
	}
	n := req.Count
	if n == 0 {
		n = 2
	}
	if n < 2 || n > 32 {
		return nil, fmt.Errorf("race count must be 2..32, got %d", n)
	}
	out := make([]RawHTTPRequest, n)
	for i := range out {
		out[i] = *req.Single
	}
	return out, nil
}

// RaceHTTP releases 2..32 requests together. In last_byte_h1 each request is
// sent up to its penultimate byte on its own pre-connected socket (TCP_NODELAY
// and TLS handshake done), then all last bytes are written at the barrier. In
// h2_single_packet all requests share one TLS/HTTP2 connection; initial frames
// carry no END_STREAM and all final END_STREAM frames are written in one Write.
func RaceHTTP(ctx context.Context, req RaceHTTPRequest, dial DialContext) (RaceHTTPResult, error) {
	requests, err := expandRaceRequests(req)
	if err != nil {
		return RaceHTTPResult{}, err
	}
	mode := strings.TrimSpace(req.Mode)
	if mode == "" {
		mode = ModeLastByteH1
	}
	if mode != ModeLastByteH1 && mode != ModeH2SinglePacket {
		return RaceHTTPResult{}, fmt.Errorf("unknown race mode %q (use %s or %s)", mode, ModeLastByteH1, ModeH2SinglePacket)
	}
	rounds := req.Rounds
	if rounds == 0 {
		rounds = 1
	}
	if rounds < 1 || rounds > MaxRaceRounds {
		return RaceHTTPResult{}, fmt.Errorf("RaceHTTP rounds must be 1..%d, got %d", MaxRaceRounds, rounds)
	}
	if req.BetweenRounds != nil && rounds < 2 {
		return RaceHTTPResult{}, fmt.Errorf("RaceHTTP between_rounds requires rounds >= 2")
	}
	totalRequests := rounds * len(requests)
	if req.BetweenRounds != nil {
		totalRequests += rounds - 1
	}
	if totalRequests > MaxRaceTotalRequests {
		return RaceHTTPResult{}, fmt.Errorf("RaceHTTP total requests (%d rounds x %d + between) exceed %d", rounds, len(requests), MaxRaceTotalRequests)
	}
	var between *RawHTTPRequest
	if req.BetweenRounds != nil {
		b := *req.BetweenRounds
		if _, _, _, err := b.BuildRequest(); err != nil {
			return RaceHTTPResult{}, fmt.Errorf("RaceHTTP between_rounds: %w", err)
		}
		between = &b
	}
	sendCheck := combinedSendChecks(req.SendCheck, requests)
	allAttempts := make([]RawHTTPResult, 0, totalRequests)
	betweenAttempts := make([]RawHTTPResult, 0, max(0, rounds-1))
	var firstErr error
	var maxWindow int64
	var totalBodyBytes int64
	anyTransport := false
	for round := 0; round < rounds; round++ {
		if err := ctx.Err(); err != nil {
			if firstErr == nil {
				firstErr = err
			}
			break
		}
		remainingBudget := int64(maxRaceTotalBodyBytes) - totalBodyBytes
		if remainingBudget < 0 {
			remainingBudget = 0
		}
		var r RaceHTTPResult
		var roundErr error
		switch mode {
		case ModeLastByteH1:
			perAttemptCap := int64(maxRawBodyBytes)
			if remainingBudget < perAttemptCap {
				perAttemptCap = remainingBudget
			}
			if perAttemptCap < maxShapeBodyBytes {
				perAttemptCap = maxShapeBodyBytes
			}
			r, roundErr = raceLastByteH1(ctx, requests, dial, sendCheck, int(perAttemptCap))
		case ModeH2SinglePacket:
			h2Limit := int64(maxH2BodyPerRace)
			minShapeBudget := int64(len(requests)) * maxShapeBodyBytes
			if remainingBudget < h2Limit {
				h2Limit = remainingBudget
				if h2Limit < minShapeBudget {
					h2Limit = minShapeBudget
				}
				if h2Limit > maxH2BodyPerRace {
					h2Limit = maxH2BodyPerRace
				}
			}
			r, roundErr = raceH2SinglePacket(ctx, requests, dial, sendCheck, h2Limit)
		}
		applyRaceBodyBudget(r.Attempts, &totalBodyBytes, maxRaceTotalBodyBytes)
		allAttempts = append(allAttempts, r.Attempts...)
		if r.TransportError {
			anyTransport = true
		}
		if r.TimeWindowMS > maxWindow {
			maxWindow = r.TimeWindowMS
		}
		if roundErr != nil {
			if firstErr == nil {
				firstErr = roundErr
			}
			break
		}
		if between != nil && round < rounds-1 {
			if err := ctx.Err(); err != nil {
				if firstErr == nil {
					firstErr = err
				}
				break
			}
			b := *between
			b.SendCheck = combinedSendChecks(req.SendCheck, []RawHTTPRequest{b})
			br, berr := DoRawHTTP(ctx, b, dial)
			betweenAttempts = append(betweenAttempts, br)
			applyRaceBodyBudget(betweenAttempts[len(betweenAttempts)-1:], &totalBodyBytes, maxRaceTotalBodyBytes)
			if berr != nil {
				// Between-round failures stay on their own result
				// (BetweenAttempts[i].TransportError); the batch flag describes
				// only the raced requests, so tool attribution names the right
				// request.
				if firstErr == nil {
					firstErr = berr
				}
				break
			}
		}
	}
	out := buildRaceSummary(mode, allAttempts)
	out.Rounds = rounds
	out.TimeWindowMS = maxWindow
	out.BetweenAttempts = betweenAttempts
	out.Buckets = BuildRaceBuckets(allAttempts)
	out.TransportError = anyTransport
	if firstErr != nil {
		return out, firstErr
	}
	return out, nil
}

type h1Prepared struct {
	req        RawHTTPRequest
	ti         targetInfo
	conn       net.Conn
	head       []byte
	body       []byte
	full       []byte
	last       []byte
	timeout    time.Duration
	deadline   time.Time
	stopCancel func()
}

func h1SetupFailure(requests []RawHTTPRequest, prepared []h1Prepared, failedAt int, duringWrite, transport bool, msg string) RaceHTTPResult {
	results := make([]RawHTTPResult, len(requests))
	for i := range results {
		results[i] = RawHTTPResult{
			RequestHead: append([]byte(nil), prepared[i].head...),
			RequestBody: append([]byte(nil), prepared[i].body...),
		}
		switch {
		case i < failedAt:
			results[i].Error = "batch setup failed after this request's bytes were sent; send outcome unknown (do not resubmit blindly): " + msg
			results[i].Truncated = true
		case i == failedAt && duringWrite:
			results[i].Error = "batch setup failed during this request's pre-write; partial request bytes may have been sent: " + msg
			results[i].Truncated = true
			results[i].TransportError = transport
		case i == failedAt && transport:
			results[i].Error = "batch setup failed before this request was sent: " + msg
			results[i].TransportError = true
		default:
			results[i].Error = "batch setup failed before this request was sent: " + msg
		}
	}
	return buildRaceSummary(ModeLastByteH1, results)
}

func raceLastByteH1(ctx context.Context, requests []RawHTTPRequest, dial DialContext, sendCheck func() error, maxBodyBytes int) (RaceHTTPResult, error) {
	prepared := make([]h1Prepared, len(requests))
	for i, r := range requests {
		head, body, ti, err := r.BuildRequest()
		if err != nil {
			return RaceHTTPResult{}, fmt.Errorf("request %d: %w", i, err)
		}
		full := make([]byte, 0, len(head)+len(body))
		full = append(full, head...)
		full = append(full, body...)
		if len(full) < 1 {
			return RaceHTTPResult{}, fmt.Errorf("request %d assembled to an empty request", i)
		}
		prepared[i] = h1Prepared{
			req: r, ti: ti, head: append([]byte(nil), head...), body: append([]byte(nil), body...),
			full: full, last: full[len(full)-1:], timeout: timeoutDuration(r),
			deadline: requestDeadline(ctx, r, time.Now()),
		}
	}
	cleanup := func() {
		for i := range prepared {
			if prepared[i].stopCancel != nil {
				prepared[i].stopCancel()
			}
			if prepared[i].conn != nil {
				abortConn(prepared[i].conn)
			}
		}
	}
	for i := range prepared {
		p := &prepared[i]
		if err := runSendCheck(sendCheck); err != nil {
			cleanup()
			msg := fmt.Sprintf("send authorization failed before pre-write: %v", err)
			return h1SetupFailure(requests, prepared, i, false, false, msg), fmt.Errorf("%s", msg)
		}
		conn, err := dialRaw(ctx, p.req, p.ti, dial, "http/1.1")
		if err != nil {
			cleanup()
			msg := fmt.Sprintf("request %d: %v", i, err)
			return h1SetupFailure(requests, prepared, i, false, !IsLocalError(err), msg), fmt.Errorf("%s", msg)
		}
		p.conn = conn
		p.stopCancel = interruptConnOnCancel(ctx, conn)
		_ = conn.SetDeadline(p.deadline)
		if err := writeAll(conn, p.full[:len(p.full)-1]); err != nil {
			cleanup()
			msg := fmt.Sprintf("request %d pre-write: %v", i, err)
			return h1SetupFailure(requests, prepared, i, true, true, msg), fmt.Errorf("%s", msg)
		}
	}

	if err := runSendCheck(sendCheck); err != nil {
		cleanup()
		msg := fmt.Sprintf("send authorization failed before final byte: %v", err)
		results := make([]RawHTTPResult, len(requests))
		for i := range results {
			results[i] = RawHTTPResult{
				RequestHead: append([]byte(nil), prepared[i].head...),
				RequestBody: append([]byte(nil), prepared[i].body...),
				Error:       "batch send authorization failed before final byte; prewritten request bytes may have reached target: " + err.Error(),
				Truncated:   true,
			}
		}
		return buildRaceSummary(ModeLastByteH1, results), fmt.Errorf("%s", msg)
	}
	release := make(chan struct{})
	results := make([]RawHTTPResult, len(prepared))
	sent := make([]time.Time, len(prepared))
	var wg sync.WaitGroup
	for i := range prepared {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			p := &prepared[i]
			defer p.stopCancel()
			defer abortConn(p.conn)
			<-release
			sent[i] = time.Now()
			if _, err := p.conn.Write(p.last); err != nil {
				results[i] = RawHTTPResult{
					RequestHead: p.head, RequestBody: p.body, Error: fmt.Sprintf("final write: %v", err),
					TransportError: true,
				}
				return
			}
			closeWrite(p.conn)
			_ = p.conn.SetReadDeadline(p.deadline)
			res, err := readRawResponseWithLimit(p.conn, requestMethodForWire(p.req, p.head), maxBodyBytes)
			res.RequestHead = p.head
			res.RequestBody = p.body
			res.DurationMS = time.Since(sent[i]).Milliseconds()
			if err != nil {
				res.Error = err.Error()
				if len(res.ResponseHead) == 0 {
					res.TransportError = !IsLocalError(err)
				}
			}
			results[i] = res
		}(i)
	}
	close(release)
	wg.Wait()

	summary := buildRaceSummary(ModeLastByteH1, results)
	minSent, maxSent := time.Time{}, time.Time{}
	for _, t := range sent {
		if t.IsZero() {
			continue
		}
		if minSent.IsZero() || t.Before(minSent) {
			minSent = t
		}
		if maxSent.IsZero() || t.After(maxSent) {
			maxSent = t
		}
	}
	if !minSent.IsZero() {
		summary.TimeWindowMS = maxSent.Sub(minSent).Milliseconds()
	}
	return summary, nil
}

func sameWireTLS(a, b RawHTTPRequest, aHost, bHost string) bool {
	asni := a.TLSServerName
	if asni == "" {
		asni = aHost
	}
	bsni := b.TLSServerName
	if bsni == "" {
		bsni = bHost
	}
	return asni == bsni &&
		a.TLSInsecure == b.TLSInsecure &&
		a.TLSRootCAs == b.TLSRootCAs &&
		reflect.DeepEqual(a.TLSCertificates, b.TLSCertificates)
}

type h2Req struct {
	req       RawHTTPRequest
	ti        targetInfo
	authority string
	head      []byte
	body      []byte
	headers   []hpack.HeaderField
	streamID  uint32
}

func raceH2SinglePacket(ctx context.Context, requests []RawHTTPRequest, dial DialContext, sendCheck func() error, maxBodyPerRace int64) (RaceHTTPResult, error) {
	start := time.Now()
	reqs := make([]h2Req, len(requests))
	var firstAuthority string
	var firstTimeout time.Duration
	var totalBody int64
	for i, r := range requests {
		ti, u, err := parseRequestURL(r.URL)
		if err != nil {
			return RaceHTTPResult{}, fmt.Errorf("request %d: %w", i, err)
		}
		if ti.scheme != "https" {
			return RaceHTTPResult{}, fmt.Errorf("h2_single_packet requires https for request %d; use last_byte_h1 for plaintext", i)
		}
		if err := validateTLSServerName(r.TLSServerName, ti); err != nil {
			return RaceHTTPResult{}, fmt.Errorf("request %d: %w", i, err)
		}
		authority := ti.scheme + "://" + net.JoinHostPort(strings.ToLower(ti.host), strconv.Itoa(ti.port))
		timeout := timeoutDuration(r)
		if i == 0 {
			firstAuthority = authority
			firstTimeout = timeout
		} else {
			if authority != firstAuthority {
				return RaceHTTPResult{}, fmt.Errorf("h2_single_packet requires all requests to share one scheme://host:port (got %s and %s); use last_byte_h1 for heterogeneous endpoints", firstAuthority, authority)
			}
			if !sameWireTLS(reqs[0].req, r, reqs[0].ti.host, ti.host) {
				return RaceHTTPResult{}, fmt.Errorf("h2_single_packet requires identical effective TLS options for shared connections; request %d differs from request 0 (use last_byte_h1 for different TLS settings)", i)
			}
			if timeout != firstTimeout {
				return RaceHTTPResult{}, fmt.Errorf("h2_single_packet requires equal per-request timeout_ms on a shared connection (request %d has %s, request 0 has %s); use last_byte_h1 for different timeouts", i, timeout, firstTimeout)
			}
		}
		method := requestMethod(r.Method)
		if !validToken(method) {
			return RaceHTTPResult{}, fmt.Errorf("request %d: invalid method %q", i, r.Method)
		}
		fields := make([]hpack.HeaderField, 0, 4+len(r.Headers))
		fields = append(fields,
			hpack.HeaderField{Name: ":method", Value: method},
			hpack.HeaderField{Name: ":scheme", Value: ti.scheme},
			hpack.HeaderField{Name: ":authority", Value: u.Host},
			hpack.HeaderField{Name: ":path", Value: ti.path},
		)
		var hb bytes.Buffer
		fmt.Fprintf(&hb, "%s %s HTTP/2\r\n", method, ti.path)
		for _, h := range r.Headers {
			name := strings.TrimSpace(h.Name)
			if !validToken(name) {
				return RaceHTTPResult{}, fmt.Errorf("request %d: invalid header name %q", i, h.Name)
			}
			if !validHeaderText(h.Value) {
				return RaceHTTPResult{}, fmt.Errorf("request %d: header %s contains a line break", i, name)
			}
			lname := strings.ToLower(name)
			if lname == "host" {
				if err := validateHostHeaderValue(h.Value, ti); err != nil {
					return RaceHTTPResult{}, fmt.Errorf("request %d: %w", i, err)
				}
				continue
			}
			switch lname {
			case "connection", "proxy-connection", "keep-alive", "transfer-encoding", "upgrade":
				return RaceHTTPResult{}, fmt.Errorf("request %d: header %s is not valid in HTTP/2; use last_byte_h1", i, name)
			case "te":
				if !strings.EqualFold(strings.TrimSpace(h.Value), "trailers") {
					return RaceHTTPResult{}, fmt.Errorf("request %d: TE header %q is not valid in HTTP/2; use last_byte_h1", i, h.Value)
				}
			}
			fmt.Fprintf(&hb, "%s: %s\r\n", name, h.Value)
			fields = append(fields, hpack.HeaderField{Name: lname, Value: h.Value})
		}
		hb.WriteString("\r\n")
		body := append([]byte(nil), r.Body...)
		totalBody += int64(len(body))
		if totalBody > h2InitialWindow {
			return RaceHTTPResult{}, fmt.Errorf("h2_single_packet request bodies total %d bytes, exceeding the default %d-byte HTTP/2 flow-control window; use last_byte_h1", totalBody, h2InitialWindow)
		}
		reqs[i] = h2Req{
			req: r, ti: ti, authority: u.Host, head: append([]byte(nil), hb.Bytes()...), body: body,
			headers: fields, streamID: uint32(2*i + 1),
		}
	}

	deadline := requestDeadline(ctx, reqs[0].req, start)
	conn, err := dialRawWithDeadline(ctx, reqs[0].req, reqs[0].ti, dial, deadline, "h2")
	if err != nil {
		return RaceHTTPResult{TransportError: !IsLocalError(err)}, err
	}
	graceful := true
	stopCancel := interruptConnOnCancel(ctx, conn)
	defer func() {
		stopCancel()
		if graceful {
			_ = conn.Close()
		} else {
			abortConn(conn)
		}
	}()
	if tc, ok := conn.(*tls.Conn); ok {
		if got := tc.ConnectionState().NegotiatedProtocol; got != "h2" {
			graceful = false
			return RaceHTTPResult{}, fmt.Errorf("server did not negotiate HTTP/2 (ALPN %q)", got)
		}
	}
	_ = conn.SetDeadline(deadline)
	results := make([]RawHTTPResult, len(reqs))
	for i := range reqs {
		results[i] = RawHTTPResult{
			RequestHead: append([]byte(nil), reqs[i].head...),
			RequestBody: append([]byte(nil), reqs[i].body...),
		}
	}
	failH2Batch := func(msg string) (RaceHTTPResult, error) {
		for i := range results {
			results[i].Error = msg
			results[i].Truncated = true
		}
		summary := buildRaceSummary(ModeH2SinglePacket, results)
		summary.TransportError = true
		return summary, errors.New(msg)
	}

	var setupBuf bytes.Buffer
	setupBuf.WriteString(http2.ClientPreface)
	setupFramer := http2.NewFramer(&setupBuf, nil)
	if err := setupFramer.WriteSettings(); err != nil {
		graceful = false
		return RaceHTTPResult{}, fmt.Errorf("h2 settings: %w", err)
	}
	// Stage every request-bearing frame (HEADERS, CONTINUATION, DATA and
	// END_STREAM) for the authorized release; only connection setup goes out
	// before the send-authorization check.
	var requestBuf bytes.Buffer
	requestFramer := http2.NewFramer(&requestBuf, nil)
	frameEnds := make([]int, len(reqs))
	var hpackBuf bytes.Buffer
	enc := hpack.NewEncoder(&hpackBuf)
	for i := range reqs {
		hpackBuf.Reset()
		for _, f := range reqs[i].headers {
			if err := enc.WriteField(f); err != nil {
				graceful = false
				return RaceHTTPResult{}, fmt.Errorf("h2 header encode: %w", err)
			}
		}
		block := append([]byte(nil), hpackBuf.Bytes()...)
		first := len(block)
		if first > maxH2FrameSize {
			first = maxH2FrameSize
		}
		if err := requestFramer.WriteHeaders(http2.HeadersFrameParam{
			StreamID: reqs[i].streamID, BlockFragment: block[:first], EndHeaders: first == len(block),
		}); err != nil {
			graceful = false
			return failH2Batch(fmt.Sprintf("h2 headers: %v", err))
		}
		for rest := block[first:]; len(rest) > 0; {
			n := len(rest)
			if n > maxH2FrameSize {
				n = maxH2FrameSize
			}
			if err := requestFramer.WriteContinuation(reqs[i].streamID, n == len(rest), rest[:n]); err != nil {
				graceful = false
				return failH2Batch(fmt.Sprintf("h2 continuation: %v", err))
			}
			rest = rest[n:]
		}
		for off := 0; off < len(reqs[i].body); {
			end := off + maxH2FrameSize
			if end > len(reqs[i].body) {
				end = len(reqs[i].body)
			}
			if err := requestFramer.WriteData(reqs[i].streamID, false, reqs[i].body[off:end]); err != nil {
				graceful = false
				return failH2Batch(fmt.Sprintf("h2 request data: %v", err))
			}
			off = end
		}
		if err := requestFramer.WriteData(reqs[i].streamID, true, nil); err != nil {
			graceful = false
			return failH2Batch(fmt.Sprintf("h2 request end frame: %v", err))
		}
		frameEnds[i] = requestBuf.Len()
	}
	if _, err := conn.Write(setupBuf.Bytes()); err != nil {
		graceful = false
		return failH2Batch(fmt.Sprintf("h2 setup frames write failed; no request frames were sent: %v", err))
	}
	sendStart := time.Now()
	if err := runSendCheck(sendCheck); err != nil {
		graceful = false
		for i := range results {
			results[i].Error = "send authorization failed before request frames; no request-bearing frames were sent: " + err.Error()
			results[i].Truncated = true
		}
		summary := buildRaceSummary(ModeH2SinglePacket, results)
		return summary, fmt.Errorf("send authorization failed before request frames: %v", err)
	}
	n, err := conn.Write(requestBuf.Bytes())
	releaseMS := time.Since(sendStart).Milliseconds()
	if err != nil || n != requestBuf.Len() {
		graceful = false
		cause := "short write"
		if err != nil {
			cause = err.Error()
		} else {
			cause = fmt.Sprintf("short write %d of %d bytes", n, requestBuf.Len())
		}
		prev := 0
		for i, end := range frameEnds {
			switch {
			case n >= end:
				results[i].Error = "h2 request frames write failed after this stream's frames were written; request may have been sent (do not resubmit blindly): " + cause
			case n > prev:
				results[i].Error = "h2 request frames write failed partway through this stream's frames; send outcome unknown (do not resubmit blindly): " + cause
			default:
				results[i].Error = "h2 request frames write failed before this stream's frames; request was not sent: " + cause
			}
			results[i].Truncated = true
			prev = end
		}
		summary := buildRaceSummary(ModeH2SinglePacket, results)
		summary.TimeWindowMS = releaseMS
		summary.TransportError = true
		return summary, fmt.Errorf("h2 request frames write: %v", cause)
	}
	type streamState struct {
		idx         int
		status      int
		body        []byte
		hdrs        []Header
		done        bool
		err         string
		localErr    bool
		gotHead     bool
		settled     time.Time
		headerBytes int
		bodyBytes   int64
	}
	byStream := make(map[uint32]*streamState, len(reqs))
	for i := range reqs {
		byStream[reqs[i].streamID] = &streamState{idx: i}
	}
	reader := bufio.NewReader(conn)
	fr := http2.NewFramer(nil, reader)
	fr.ReadMetaHeaders = hpack.NewDecoder(4096, nil)
	fr.MaxHeaderListSize = 1 << 20
	out := http2.NewFramer(conn, nil)
	remaining := len(reqs)
	headerTotal := 0
	var bodyTotal int64
	finish := func(st *streamState, msg string) {
		if st == nil || st.done {
			return
		}
		st.done = true
		st.settled = time.Now()
		st.err = msg
		remaining--
	}
	finishLocal := func(st *streamState, msg string) {
		if st == nil || st.done {
			return
		}
		st.localErr = true
		finish(st, msg)
	}
	failUnfinished := func(msg string) {
		for _, st := range byStream {
			if !st.done {
				finish(st, msg)
			}
		}
	}
readLoop:
	for remaining > 0 {
		frame, err := fr.ReadFrame()
		if err != nil {
			graceful = false
			failUnfinished(fmt.Sprintf("reading HTTP/2 response: %v", err))
			break
		}
		switch f := frame.(type) {
		case *http2.SettingsFrame:
			if !f.IsAck() {
				if err := out.WriteSettingsAck(); err != nil {
					graceful = false
					failUnfinished(fmt.Sprintf("h2 settings ack: %v", err))
					break readLoop
				}
			}
		case *http2.PingFrame:
			if !f.IsAck() {
				if err := out.WritePing(true, f.Data); err != nil {
					graceful = false
					failUnfinished(fmt.Sprintf("h2 ping ack: %v", err))
					break readLoop
				}
			}
		case *http2.MetaHeadersFrame:
			st := byStream[f.Header().StreamID]
			if st == nil || st.done {
				continue
			}
			if f.Truncated {
				finishLocal(st, "response headers truncated")
				continue
			}
			fields := f.RegularFields()
			fieldBytes := 0
			for _, hf := range fields {
				fieldBytes += len(hf.Name) + len(hf.Value)
			}
			st.headerBytes += fieldBytes
			headerTotal += fieldBytes
			if st.headerBytes > maxH2HeaderPerStream || headerTotal > maxH2HeaderPerRace {
				finishLocal(st, "response headers exceed capture limit")
				continue
			}
			code := f.PseudoValue("status")
			if code == "" {
				// Trailers or an informational block without status: trailers only
				// finish the stream and never become final response headers.
				if f.StreamEnded() {
					finish(st, "")
				}
				continue
			}
			status, err := strconv.Atoi(code)
			if err != nil {
				finish(st, fmt.Sprintf("invalid HTTP/2 status %q", code))
				continue
			}
			if status >= 100 && status < 200 && status != 101 {
				// Interim headers: keep reading for the final header block.
				continue
			}
			st.status = status
			st.gotHead = true
			st.hdrs = nil
			for _, hf := range fields {
				st.hdrs = append(st.hdrs, Header{Name: hf.Name, Value: hf.Value})
			}
			if f.StreamEnded() {
				finish(st, "")
			}
		case *http2.DataFrame:
			st := byStream[f.Header().StreamID]
			flow := int(f.Header().Length)
			if flow > 0 {
				if err := out.WriteWindowUpdate(0, uint32(flow)); err != nil {
					graceful = false
					failUnfinished(fmt.Sprintf("h2 window update: %v", err))
					break readLoop
				}
				if !f.StreamEnded() {
					if err := out.WriteWindowUpdate(f.Header().StreamID, uint32(flow)); err != nil {
						graceful = false
						failUnfinished(fmt.Sprintf("h2 stream window update: %v", err))
						break readLoop
					}
				}
			}
			if st == nil || st.done {
				continue
			}
			data := f.Data()
			if st.bodyBytes+int64(len(data)) > maxH2BodyPerStream || bodyTotal+int64(len(data)) > maxBodyPerRace {
				finishLocal(st, "response body exceeds capture limit")
				continue
			}
			st.body = append(st.body, data...)
			st.bodyBytes += int64(len(data))
			bodyTotal += int64(len(data))
			if f.StreamEnded() {
				finish(st, "")
			}
		case *http2.RSTStreamFrame:
			st := byStream[f.Header().StreamID]
			if st != nil && !st.done {
				finish(st, fmt.Sprintf("stream reset: %v", f.ErrCode))
			}
		case *http2.GoAwayFrame:
			if f.ErrCode == http2.ErrCodeNo {
				for id, st := range byStream {
					if !st.done && id > f.LastStreamID {
						finish(st, "GOAWAY: stream not processed")
					}
				}
				continue
			}
			failUnfinished(fmt.Sprintf("GOAWAY: %v", f.ErrCode))
			break readLoop
		}
	}
	end := time.Now()
	for _, st := range byStream {
		res := &results[st.idx]
		settled := st.settled
		if settled.IsZero() {
			settled = end
		}
		res.DurationMS = settled.Sub(sendStart).Milliseconds()
		if res.DurationMS < 0 {
			res.DurationMS = 0
		}
		if st.gotHead {
			res.StatusCode = st.status
			res.StatusLine = fmt.Sprintf("HTTP/2 %d", st.status)
			res.Headers = st.hdrs
			bodyCopy := append([]byte(nil), st.body...)
			res.Body = bodyCopy
			res.ResponseBody = bodyCopy
			var rh bytes.Buffer
			fmt.Fprintf(&rh, "HTTP/2 %d\r\n", st.status)
			for _, h := range st.hdrs {
				fmt.Fprintf(&rh, "%s: %s\r\n", h.Name, h.Value)
			}
			rh.WriteString("\r\n")
			res.ResponseHead = rh.Bytes()
		}
		res.Error = st.err
		if st.err != "" {
			res.Truncated = true
			if len(res.ResponseHead) == 0 && !st.localErr {
				res.TransportError = true
			}
			graceful = false
		}
	}
	summary := buildRaceSummary(ModeH2SinglePacket, results)
	summary.TimeWindowMS = releaseMS
	return summary, nil
}

func buildRaceSummary(mode string, attempts []RawHTTPResult) RaceHTTPResult {
	out := RaceHTTPResult{
		Mode: mode, Count: len(attempts), Attempts: attempts,
		StatusDistribution: map[int]int{},
	}
	sigs := map[string]struct{}{}
	for _, a := range attempts {
		out.StatusDistribution[a.StatusCode]++
		names := make([]string, 0, len(a.Headers))
		seen := map[string]struct{}{}
		for _, h := range a.Headers {
			name := strings.ToLower(strings.TrimSpace(h.Name))
			if name == "" {
				continue
			}
			if _, ok := seen[name]; ok {
				continue
			}
			seen[name] = struct{}{}
			names = append(names, name)
		}
		sort.Strings(names)
		sig := fmt.Sprintf("%d|%s", a.StatusCode, strings.Join(names, ","))
		sigs[sig] = struct{}{}
	}
	for s := range sigs {
		out.HeaderSignatures = append(out.HeaderSignatures, s)
	}
	sort.Strings(out.HeaderSignatures)
	return out
}
