package traffic

import (
	"context"
	"database/sql"
	"hash/maphash"
	"net"
	"sort"
	"strings"
	"unique"
)

// The passive signals of a host are computed in two steps. parseSignalRow reads the
// heads and bodies of one recorded exchange and keeps what it contributes, and
// foldSignalRows joins the rows of a scan into signals. traffic_signals does both on
// each scan; the planner keeps the rows and parses each exchange once
// (observer_state.go).

// signalRow is what one recorded exchange contributes. It holds no body and no
// credential. The host is left out of its signals: a report can name it with a port.
type signalRow struct {
	ts, rowID int64
	id        string
	host      string // as recorded, lower case
	port      string // of the URL, the default of its scheme when it names none
	method    string
	tmpl      string
	refusing  bool // answered 401 or 403
	signals   []unique.Handle[PassiveSignal]
	stream    rowStream
	access    accessExchange
	decoy     decoyRow
	leads     rowLeads // left empty for a scan that does not report them
	stateTwin *stParsedRow
	// The blob of the answer could not be read, so only its preview was.
	blobMissing bool
}

var rowSeed = maphash.MakeSeed()

// rowHash stands for a value of the traffic that is only compared. The key is of
// this process, so it does not give away a short secret either.
func rowHash(s string) uint64 { return maphash.String(rowSeed, s) }

func rowHashes(ss []string) []uint64 {
	var out []uint64
	for _, s := range ss {
		out = append(out, rowHash(s))
	}
	return out
}

// signalRowColumns are the columns that scanSignalExchange reads. Their two
// placeholders bound the bodies.
const signalRowColumns = `e.rowid, COALESCE(e.ts, 0), e.id, COALESCE(e.task_id, ''), lower(e.host), e.method, COALESCE(e.url_template, ''), e.url, e.status, COALESCE(e.content_type, ''),
COALESCE(b.req_head, ''), substr(b.req_body, 1, ?), COALESCE(b.resp_head, ''), substr(b.resp_body, 1, ?), COALESCE(b.resp_blob, ''), e.duration_ms`

type signalExchange struct {
	rowID, ts                                                               int64
	id, taskID, host, method, tmpl, url, ctype, reqHead, respHead, respBlob string
	status                                                                  int
	reqBody, respBody                                                       []byte
	durationMS                                                              int64
}

func scanSignalExchange(rows *sql.Rows) (x signalExchange, err error) {
	err = rows.Scan(&x.rowID, &x.ts, &x.id, &x.taskID, &x.host, &x.method, &x.tmpl, &x.url, &x.status, &x.ctype, &x.reqHead, &x.reqBody, &x.respHead, &x.respBody, &x.respBlob, &x.durationMS)
	return x, err
}

// signalHostLabel is the host that the signals of a row show: the scanned one when
// the exchange has none, and with its port when one was asked for.
func signalHostLabel(rowHost, displayHost, port string) string {
	if rowHost == "" {
		rowHost = displayHost
	}
	if port != "" && !strings.Contains(rowHost, ":") {
		rowHost = net.JoinHostPort(rowHost, port)
	}
	return rowHost
}

// rowSignal is a signal as a row holds it: redacted, and without the exchange, which
// the row names once.
func rowSignal(sig PassiveSignal) unique.Handle[PassiveSignal] {
	sig.SampleID = ""
	return unique.Make(cleanPassiveSignal(sig))
}

// parseSignalRow runs the detectors on one exchange. host stands in for the
// authority of an exchange whose URL has none. leads adds what the planner's own
// leads need. jsBudget is what may be decoded to reach the end of a long script. It
// is nil for the planner: what stands there is a low lead, which it does not list.
func (t *Traffic) parseSignalRow(ctx context.Context, x signalExchange, host string, leads bool, jsBudget *signalJSBudget) *signalRow {
	id, rawURL, status := x.id, x.url, x.status
	method := canonicalMethod(x.method)
	rawTmpl := templateOrPath(x.tmpl, rawURL)
	tmpl := strings.Clone(sanitizeSignalTemplate(rawTmpl))
	row := &signalRow{ts: x.ts, rowID: x.rowID, id: id, host: x.host, port: signalURLPort(rawURL), method: method, tmpl: tmpl, refusing: status == 401 || status == 403}

	var reqHeaders, respHeaders []HARHeader
	if x.reqHead != "" {
		_, reqHeaders = parseStoredRequestHead(x.reqHead)
	}
	if x.respHead != "" {
		_, _, respHeaders = parseStoredResponseHead(x.respHead)
	}

	var reqCT, reqOrigin, respEncoding, respCT string
	for _, h := range reqHeaders {
		switch strings.ToLower(strings.TrimSpace(h.Name)) {
		case "content-type":
			reqCT = strings.ToLower(strings.TrimSpace(h.Value))
		case "origin":
			reqOrigin = strings.TrimSpace(h.Value)
		}
	}
	for _, h := range respHeaders {
		switch strings.ToLower(strings.TrimSpace(h.Name)) {
		case "content-encoding":
			respEncoding = strings.TrimSpace(h.Value)
		case "content-type":
			respCT = strings.ToLower(strings.TrimSpace(h.Value))
		}
	}
	if respCT == "" {
		respCT = strings.ToLower(strings.TrimSpace(x.ctype))
	}
	mime := strings.Clone(shortContentType(respCT)) // the row must not hold the head
	isHTTPS := strings.HasPrefix(strings.ToLower(rawURL), "https://")

	emit := func(sig PassiveSignal) { row.signals = append(row.signals, rowSignal(sig)) }
	if streamProtocol(mime) != "" {
		row.stream.ref = &streamRef{id: id, method: method, template: tmpl, mime: mime, status: status}
	}

	// Header-level detectors run regardless of response body MIME type.
	detectCORSMisconfig(id, method, tmpl, rawURL, reqOrigin, respHeaders, emit)
	detectWeakJWTs(id, method, tmpl, status, reqHeaders, respHeaders, emit)
	detectCookieFlags(id, method, tmpl, isHTTPS, respHeaders, emit)

	// Inspect the first signalMaxBodyParse bytes of response bodies (never
	// dropping bodies > 128 KiB outright; skip binary MIME types).
	// A body above maxInlineBody lives in the blob store and resp_body holds
	// only its preview (or, for a compressed body, a binary tag), so the
	// prefix is read from the blob instead.
	var decodedResp []byte
	// If the blob cannot be opened or yields nothing, fall back to the
	// inline preview so the exchange is scanned no worse than before.
	// Only an unavailable blob (a storage condition that can clear) marks the
	// row; a blob that opens but decodes to nothing (e.g. an unsupported
	// Content-Encoding) is deterministic.
	if !isBinarySignalMIME(mime) {
		blobRead := false
		if x.respBlob != "" {
			decodedResp, blobRead = t.signalBlobPrefix(x.respBlob, respEncoding, signalMaxBodyParse)
			row.blobMissing = !blobRead
		}
		if (!blobRead || len(decodedResp) == 0) && len(x.respBody) > 0 {
			decodedResp = decodeSignalBodyPrefix(x.respBody, respEncoding, signalMaxBodyParse)
		}
	}

	respText := ""
	if len(decodedResp) > 0 && !looksBinaryBytes(decodedResp) {
		respText = string(decodedResp)
	}
	rec := deceptionRecord{
		ID: id, TaskID: x.taskID, Host: host, Method: method, Template: rawTmpl,
		URL: rawURL, Status: status, RespHeader: harHeadersToHTTP(respHeaders), RespBody: decodedResp,
		Facts: honeypotFactsOf(x.durationMS, x.reqHead, rawURL, x.reqBody),
	}
	row.decoy = newDecoyRow(rec, deceptionRecordAuthority(rec))
	row.access = newAccessExchange(method, tmpl, id, rawURL, status, mime, reqCT, reqHeaders, respHeaders, x.reqBody, respText)
	if eligible, _ := stRowEligibleForPassive(x); eligible {
		row.stateTwin = stParseSignalRow(x, reqHeaders, respHeaders, decodedResp, t.Sessions())
	}

	jsTail, jsText := "", respText
	if jsBudget != nil {
		var decoded string
		jsTail, decoded = t.signalJSTail(ctx, id, mime, tmpl, status, respText, x.respBlob, respEncoding, x.respBody, jsBudget)
		if len(decoded) > len(jsText) {
			jsText = decoded
		}
	}
	detectSourceMaps(id, method, tmpl, rawURL, status, mime, respText, jsTail, emit)
	detectScriptLeads(id, method, tmpl, status, mime, jsText, emit)
	if respText != "" {
		detectSecretLeaks(id, method, tmpl, respText, emit)
		detectErrorDisclosure(id, method, tmpl, status, respText, emit)
	}
	if len(x.reqBody) <= signalMaxBodyParse {
		params := extractReflectableParams(rawURL, reqCT, x.reqBody)
		if len(params) > 0 {
			detectReflectedParams(id, method, tmpl, mime, params, respHeaders, respText, emit)
		}
	}
	if leads {
		row.leads = newRowLeads(x, method, mime, tmpl, reqHeaders, respHeaders, decodedResp, respText)
	}
	return row
}

// signalURLPort returns the port of a recorded URL, the default of its scheme when it
// names none. A probe can have a URL that does not parse.
func signalURLPort(rawURL string) string {
	scheme, rest, ok := strings.Cut(rawURL, "://")
	if !ok {
		return ""
	}
	if i := strings.IndexAny(rest, "/?#"); i >= 0 {
		rest = rest[:i]
	}
	rest = rest[strings.LastIndexByte(rest, '@')+1:] // a password can stand in front of it
	if i := strings.LastIndexByte(rest, ':'); i > strings.LastIndexByte(rest, ']') {
		return strings.Clone(rest[i+1:])
	}
	switch strings.ToLower(scheme) {
	case "http", "ws":
		return "80"
	case "https", "wss":
		return "443"
	}
	return ""
}

// cleanPassiveSignal redacts what a detector took from the traffic.
func cleanPassiveSignal(sig PassiveSignal) PassiveSignal {
	sig.Template = sanitizeSignalTemplate(sig.Template)
	sig.Detail = cleanSignalDetail(redactSignalText(sig.Detail))
	return sig
}

// signalFold is what the rows of one scan say together.
type signalFold struct {
	signals   []PassiveSignal
	deception deceptionAnalysis
	access    *accessObserver
}

// foldSignalRows joins the rows of a scan, given newest first, into deduplicated
// signals. partial is set for a scan that was cut short: it leaves out what is read
// from the absence of an exchange.
func foldSignalRows(rows []*signalRow, displayHost, port string, partial bool, oobSignals []PassiveSignal, vault *SessionVault) signalFold {
	byKey := make(map[string]*signalAcc)
	record := func(sig PassiveSignal) {
		sig.Key = sig.Kind + "|" + sig.Host + "|" + sig.Method + "|" + sig.Template + "|" + sig.Param + "|" + sig.Context
		if acc := byKey[sig.Key]; acc != nil {
			acc.sig.Count++
			if severityRank(sig.Severity) < severityRank(acc.sig.Severity) {
				acc.sig.Severity = sig.Severity
				acc.sig.Detail = sig.Detail
				acc.sig.SampleID = sig.SampleID
			}
			return
		}
		sig.Count = 1
		byKey[sig.Key] = &signalAcc{sig: sig}
	}
	// Routes seen answering 401/403: the evidence that a route checks credentials.
	refusing := make(map[string]bool)
	fold := signalFold{access: newAccessObserver()}
	decoys := make([]decoyRow, 0, len(rows))
	for _, row := range rows {
		host := signalHostLabel(row.host, displayHost, port)
		if row.refusing {
			refusing[host+"|"+row.method+"|"+row.tmpl] = true
		}
		for _, list := range [][]unique.Handle[PassiveSignal]{row.signals, row.stream.signals} {
			for _, h := range list {
				sig := h.Value()
				sig.Host, sig.SampleID = host, row.id
				record(sig)
			}
		}
		decoy, access := row.decoy, row.access
		decoy.host, access.host = host, host
		decoys = append(decoys, decoy)
		fold.access.exchanges = append(fold.access.exchanges, access)
	}

	if !partial {
		fold.deception = analyzeDecoyRows(decoys)
		for _, sig := range fold.deception.Signals {
			record(cleanPassiveSignal(sig))
		}
		for _, sig := range stateTwinPassiveSignals(rows, displayHost, port, vault) {
			byKey[sig.Key] = &signalAcc{sig: sig}
		}
	}
	for _, sig := range oobSignals {
		byKey[sig.Key] = &signalAcc{sig: sig}
	}
	signals := make([]PassiveSignal, 0, len(byKey))
	for _, acc := range byKey {
		// Request-side Authorization JWT signals (reported low by detectWeakJWTs)
		// are real leads only on a route that refuses other requests.
		if s := &acc.sig; s.Kind == "weak_jwt" && s.Param == "Authorization" && s.Severity == "low" && refusing[s.Host+"|"+s.Method+"|"+s.Template] {
			upgradeRefusedRequestJWT(s)
		}
		signals = append(signals, acc.sig)
	}
	if !partial {
		// "Never requested" cannot be read from a scan the deadline cut short.
		signals = append(signals, fold.access.gaps()...)
	}
	sort.Slice(signals, func(i, j int) bool {
		ri, rj := severityRank(signals[i].Severity), severityRank(signals[j].Severity)
		if ri != rj {
			return ri < rj
		}
		if signals[i].Count != signals[j].Count {
			return signals[i].Count > signals[j].Count
		}
		if signals[i].Kind != signals[j].Kind {
			return signals[i].Kind < signals[j].Kind
		}
		if signals[i].Host != signals[j].Host {
			return signals[i].Host < signals[j].Host
		}
		if signals[i].Template != signals[j].Template {
			return signals[i].Template < signals[j].Template
		}
		if signals[i].Param != signals[j].Param {
			return signals[i].Param < signals[j].Param
		}
		if signals[i].Context != signals[j].Context {
			return signals[i].Context < signals[j].Context
		}
		return signals[i].Method < signals[j].Method
	})
	fold.signals = signals
	return fold
}
