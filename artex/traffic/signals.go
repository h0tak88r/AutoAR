package traffic

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/Autumn-27/norma/permission"
	actool "github.com/Autumn-27/norma/tool"
	"github.com/andybalholm/brotli"
)

const (
	signalDefaultLimit    = 30
	signalMaxLimit        = 100
	signalScanLimit       = 1000
	signalMaxBodyParse    = 128 << 10
	signalMaxParamValue   = 256
	signalMinReflectedLen = 6
	signalMaxDetailLen    = 200
	signalCacheMaxEntries = 64
)

// PassiveSignal is one deduplicated, zero-request vulnerability lead extracted
// deterministically from already-recorded HTTP exchanges. Raw secrets, cookies,
// and credentials are never emitted.
type PassiveSignal struct {
	Key      string `json:"key"`
	Kind     string `json:"kind"`
	Severity string `json:"severity"` // high | medium | low | info
	Host     string `json:"host"`
	Method   string `json:"method"`
	Template string `json:"template"`
	Param    string `json:"param,omitempty"`
	Context  string `json:"context,omitempty"`
	Detail   string `json:"detail"`
	Count    int    `json:"count"`
	SampleID string `json:"sample_id"`
}

// SignalReport is the bounded read-only passive analysis summary returned by Signals.
type SignalReport struct {
	Host            string          `json:"host"`
	Scanned         int             `json:"scanned"`
	ScanTruncated   bool            `json:"scan_truncated,omitempty"`
	SignalCount     int             `json:"signal_count"`
	SignalTruncated bool            `json:"signal_truncated,omitempty"`
	Signals         []PassiveSignal `json:"signals"`
}

// SignalOptions configures a passive traffic signal scan.
type SignalOptions struct {
	Host              string
	IncludeSubdomains bool
	Limit             int
}

type signalCacheEntry struct {
	maxRowID      int64
	rowCount      int64
	scanned       int
	scanTruncated bool
	signals       []PassiveSignal
}

type signalAcc struct {
	sig PassiveSignal
}

func (t *Traffic) clearSignalCache() {
	if t == nil {
		return
	}
	t.sigCacheMu.Lock()
	t.sigCacheGen++
	clear(t.sigCache)
	t.sigCacheMu.Unlock()
}

// Signals runs deterministic, read-only passive detectors over up to
// signalScanLimit most recent recorded exchanges for an exact host.
func (t *Traffic) Signals(ctx context.Context, host string, limit int) (SignalReport, error) {
	return t.SignalsWithOptions(ctx, SignalOptions{Host: host, Limit: limit})
}

// SignalsWithOptions runs deterministic, read-only passive detectors over up to
// signalScanLimit most recent recorded exchanges matching opts.Host (optionally
// including subdomains when opts.IncludeSubdomains is true). It sends no network
// requests, never exposes credential/cookie/secret values, caches completed scans
// per (host, scope, latest rowid+count), and returns partial results if ctx
// expires mid-scan.
func (t *Traffic) SignalsWithOptions(ctx context.Context, opts SignalOptions) (SignalReport, error) {
	return t.signalsWithOptions(ctx, opts, nil, false)
}

// SignalsForTasks is SignalsWithOptions restricted to exchanges captured by
// taskIDs.
func (t *Traffic) SignalsForTasks(ctx context.Context, opts SignalOptions, taskIDs []int64) (SignalReport, error) {
	return t.signalsWithOptions(ctx, opts, taskIDs, false)
}

// SignalsForTaskWithUnowned restricts signals to taskIDs plus exchanges with no
// task attribution, for the planner's declared-scope feed. Agent traffic tools
// use SignalsForTasks so unowned captures stay hidden there.
func (t *Traffic) SignalsForTaskWithUnowned(ctx context.Context, opts SignalOptions, taskIDs []int64) (SignalReport, error) {
	return t.signalsWithOptions(ctx, opts, taskIDs, true)
}

func (t *Traffic) signalsWithOptions(ctx context.Context, opts SignalOptions, taskIDs []int64, includeUnowned bool) (SignalReport, error) {
	if strings.TrimSpace(opts.Host) == "" {
		return SignalReport{}, errors.New("host is required: pass a bare host, host:port, or URL")
	}
	if t == nil || t.db == nil {
		return SignalReport{}, errors.New("traffic store is not initialized")
	}
	hostName, port, err := normalizeSearchHost(opts.Host)
	if err != nil {
		return SignalReport{}, err
	}
	limit := opts.Limit
	if limit <= 0 {
		limit = signalDefaultLimit
	}
	if limit > signalMaxLimit {
		limit = signalMaxLimit
	}

	// Subdomain matching only makes sense for DNS hostnames (not IP literals).
	includeSub := opts.IncludeSubdomains && net.ParseIP(hostName) == nil && port == ""

	whereSQL, whereArgs := buildSignalWhere(hostName, port, includeSub)
	if cond, taskArgs := taskFilterSQL("e.task_id", taskIDs); cond != "" {
		if includeUnowned {
			cond = " AND (" + strings.TrimPrefix(cond, " AND ") + " OR e.task_id = '')"
		}
		whereSQL += cond
		whereArgs = append(whereArgs, taskArgs...)
	}
	displayHost := hostName
	if port != "" {
		displayHost = net.JoinHostPort(hostName, port)
	}
	cacheKey := displayHost + "|" + fmt.Sprintf("%v", includeSub)
	if len(taskIDs) > 0 {
		cacheKey += "|tasks:" + fmt.Sprint(taskIDs)
	}
	if includeUnowned {
		cacheKey += "|unowned"
	}
	if st := t.oob.Load(); st != nil {
		cacheKey += "|oob:" + strconv.FormatUint(st.Generation(), 10)
	}

	t.sigCacheMu.Lock()
	cacheGen := t.sigCacheGen
	t.sigCacheMu.Unlock()

	var maxRowID, rowCount int64
	if err := t.db.QueryRowContext(ctx, `SELECT COALESCE(MAX(e.rowid), 0), COUNT(*) FROM exchanges e WHERE `+whereSQL, whereArgs...).Scan(&maxRowID, &rowCount); err == nil {
		t.sigCacheMu.Lock()
		cached, hit := t.sigCache[cacheKey]
		sameGen := t.sigCacheGen == cacheGen
		t.sigCacheMu.Unlock()
		if sameGen && hit && cached.maxRowID == maxRowID && cached.rowCount == rowCount {
			return sliceSignalReport(displayHost, cached.scanned, cached.scanTruncated, cached.signals, limit), nil
		}
	}

	q := `SELECT e.id, COALESCE(e.task_id, ''), lower(e.host), e.method, COALESCE(e.url_template, ''), e.url, e.status, COALESCE(e.content_type, ''),
COALESCE(b.req_head, ''), substr(b.req_body, 1, ?), COALESCE(b.resp_head, ''), substr(b.resp_body, 1, ?)
FROM exchanges e
LEFT JOIN exchange_bodies b ON b.id = e.id
WHERE ` + whereSQL + ` ORDER BY e.ts DESC, e.rowid DESC LIMIT ?`
	args := make([]any, 0, 2+len(whereArgs)+1)
	args = append(args, signalMaxBodyParse, signalMaxBodyParse)
	args = append(args, whereArgs...)
	args = append(args, signalScanLimit+1)

	rows, err := t.db.QueryContext(ctx, q, args...)
	if err != nil {
		return SignalReport{}, err
	}
	defer rows.Close()

	byKey := make(map[string]*signalAcc)
	record := func(sig PassiveSignal) {
		sig.Template = sanitizeSignalTemplate(sig.Template)
		sig.Detail = cleanSignalDetail(redactSignalText(sig.Detail))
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
	access := newAccessObserver()

	scanned := 0
	scanTruncated := false
	timedOut := false
	deceptionRecords := make([]deceptionRecord, 0, 128)
	for rows.Next() {
		if ctx.Err() != nil {
			scanTruncated = true
			timedOut = true
			break
		}
		if scanned == signalScanLimit {
			scanTruncated = true
			break
		}
		var (
			id, taskID, rowHost, method, tmpl, rawURL, ctype, reqHead, respHead string
			status                                                              int
			reqBody, respBody                                                   []byte
		)
		if err := rows.Scan(&id, &taskID, &rowHost, &method, &tmpl, &rawURL, &status, &ctype, &reqHead, &reqBody, &respHead, &respBody); err != nil {
			if ctx.Err() != nil {
				scanTruncated = true
				timedOut = true
				break
			}
			return SignalReport{}, err
		}
		scanned++
		sigHost := rowHost
		if sigHost == "" {
			sigHost = displayHost
		}
		if port != "" && !strings.Contains(sigHost, ":") {
			sigHost = net.JoinHostPort(sigHost, port)
		}
		method = strings.ToUpper(strings.TrimSpace(method))
		if method == "" {
			method = "GET"
		}
		tmpl = strings.TrimSpace(tmpl)
		if tmpl == "" {
			if u, perr := url.Parse(rawURL); perr == nil && u.Path != "" {
				tmpl = u.Path
			} else {
				tmpl = "/"
			}
		}
		tmpl = sanitizeSignalTemplate(tmpl)

		var reqHeaders, respHeaders []HARHeader
		if reqHead != "" {
			_, reqHeaders = parseStoredRequestHead(reqHead)
		}
		if respHead != "" {
			_, _, respHeaders = parseStoredResponseHead(respHead)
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
			respCT = strings.ToLower(strings.TrimSpace(ctype))
		}
		mime := shortContentType(respCT)
		isHTTPS := strings.HasPrefix(strings.ToLower(rawURL), "https://")

		emit := func(sig PassiveSignal) {
			sig.Host = sigHost
			record(sig)
		}
		if status == 401 || status == 403 {
			refusing[sigHost+"|"+method+"|"+tmpl] = true
		}

		// Header-level detectors run regardless of response body MIME type.
		detectCORSMisconfig(id, method, tmpl, rawURL, reqOrigin, respHeaders, emit)
		detectWeakJWTs(id, method, tmpl, status, reqHeaders, respHeaders, emit)
		detectCookieFlags(id, method, tmpl, isHTTPS, respHeaders, emit)

		// Inspect the first signalMaxBodyParse bytes of response bodies (never
		// dropping bodies > 128 KiB outright; skip binary MIME types).
		var decodedResp []byte
		if len(respBody) > 0 && !isBinarySignalMIME(mime) {
			decodedResp = decodeSignalBodyPrefix(respBody, respEncoding, signalMaxBodyParse)
		}

		respText := ""
		if len(decodedResp) > 0 && !looksBinaryBytes(decodedResp) {
			respText = string(decodedResp)
		}
		deceptionRecords = append(deceptionRecords, deceptionRecord{
			ID: id, TaskID: taskID, Host: sigHost, Method: method, Template: tmpl,
			URL: rawURL, Status: status, RespHeader: harHeadersToHTTP(respHeaders), RespBody: decodedResp,
		})

		access.observe(sigHost, method, tmpl, id, rawURL, status, mime, reqCT, reqHeaders, respHeaders, reqBody, respText)
		detectSourceMaps(id, method, tmpl, rawURL, status, mime, respText, emit)
		if respText != "" {
			detectSecretLeaks(id, method, tmpl, respText, emit)
			detectErrorDisclosure(id, method, tmpl, status, respText, emit)
		}
		if len(reqBody) <= signalMaxBodyParse {
			params := extractReflectableParams(rawURL, reqCT, reqBody)
			if len(params) > 0 {
				detectReflectedParams(id, method, tmpl, mime, params, respHeaders, respText, emit)
			}
		}
	}
	if err := rows.Err(); err != nil && !timedOut {
		if ctx.Err() != nil {
			scanTruncated = true
			timedOut = true
		} else {
			return SignalReport{}, err
		}
	}

	if !timedOut {
		deception := analyzeDeception(deceptionRecords)
		for _, sig := range deception.Signals {
			record(sig)
		}
	}
	if st := t.oob.Load(); st != nil {
		for _, sig := range oobPassiveSignals(st, taskIDs, hostName, port, includeSub, displayHost) {
			byKey[sig.Key] = &signalAcc{sig: sig}
		}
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
	if !timedOut {
		// "Never requested" cannot be read from a scan the deadline cut short.
		signals = append(signals, access.gaps()...)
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

	if hook := t.sigScanBeforeCache; hook != nil {
		hook()
	}

	if !timedOut {
		t.sigCacheMu.Lock()
		if t.sigCacheGen == cacheGen {
			if t.sigCache == nil {
				t.sigCache = make(map[string]signalCacheEntry)
			}
			if len(t.sigCache) >= signalCacheMaxEntries {
				clear(t.sigCache)
			}
			t.sigCache[cacheKey] = signalCacheEntry{
				maxRowID:      maxRowID,
				rowCount:      rowCount,
				scanned:       scanned,
				scanTruncated: scanTruncated,
				signals:       signals,
			}
		}
		t.sigCacheMu.Unlock()
	}

	return sliceSignalReport(displayHost, scanned, scanTruncated, signals, limit), nil
}

func buildSignalWhere(hostName, port string, includeSub bool) (string, []any) {
	if includeSub {
		return `(lower(e.host) = ? OR lower(e.host) LIKE ?)`, []any{hostName, "%." + hostName}
	}
	where := `lower(e.host) = ?`
	args := []any{hostName}
	if port != "" {
		authority := net.JoinHostPort(hostName, port)
		var prefixes []string
		for _, scheme := range []string{"http", "https", "ws", "wss"} {
			prefixes = append(prefixes, scheme+"://"+authority)
		}
		bare := strings.TrimSuffix(authority, ":"+port)
		switch port {
		case "80":
			prefixes = append(prefixes, "http://"+bare, "ws://"+bare)
		case "443":
			prefixes = append(prefixes, "https://"+bare, "wss://"+bare)
		}
		var conds []string
		for _, p := range prefixes {
			conds = append(conds, `e.url LIKE ? OR e.url LIKE ? OR e.url LIKE ?`)
			args = append(args, p+"/%", p+"?%", p)
		}
		where += ` AND (` + strings.Join(conds, ` OR `) + `)`
	}
	return where, args
}

func sliceSignalReport(displayHost string, scanned int, scanTruncated bool, all []PassiveSignal, limit int) SignalReport {
	total := len(all)
	truncated := false
	out := all
	if len(out) > limit {
		out = out[:limit]
		truncated = true
	}
	copied := make([]PassiveSignal, len(out))
	copy(copied, out)
	return SignalReport{
		Host:            displayHost,
		Scanned:         scanned,
		ScanTruncated:   scanTruncated,
		SignalCount:     total,
		SignalTruncated: truncated,
		Signals:         copied,
	}
}

// decodeSignalBodyPrefix decodes at most maxBytes of a possibly compressed
// inline response body prefix, tolerating truncated compressed tails when a
// large response was cut at signalMaxBodyParse in SQL.
func decodeSignalBodyPrefix(body []byte, encoding string, maxBytes int) []byte {
	enc := strings.ToLower(strings.TrimSpace(encoding))
	if enc == "" || enc == "identity" {
		if len(body) > maxBytes {
			return body[:maxBytes]
		}
		return body
	}
	var r io.Reader
	switch enc {
	case "gzip", "x-gzip":
		gr, err := gzip.NewReader(bytes.NewReader(body))
		if err != nil {
			return nil
		}
		defer gr.Close()
		r = gr
	case "deflate":
		dr, err := newDeflateReader(bytes.NewReader(body))
		if err != nil {
			return nil
		}
		if c, ok := dr.(io.Closer); ok {
			defer c.Close()
		}
		r = dr
	case "br":
		r = brotli.NewReader(bytes.NewReader(body))
	default:
		return nil
	}
	out, _ := io.ReadAll(io.LimitReader(r, int64(maxBytes)))
	return out
}

func severityRank(sev string) int {
	switch strings.ToLower(strings.TrimSpace(sev)) {
	case "high":
		return 0
	case "medium":
		return 1
	case "low":
		return 2
	default:
		return 3
	}
}

func cleanSignalDetail(s string) string {
	return cleanSignalDetailLimit(s, signalMaxDetailLen)
}

func cleanSignalDetailLimit(s string, maxLen int) string {
	s = strings.TrimSpace(strings.ReplaceAll(strings.ReplaceAll(s, "\r", " "), "\n", " "))
	if maxLen > 0 && len(s) > maxLen {
		s = truncateUTF8([]byte(s), maxLen)
	}
	return s
}

var (
	reSigNumeric           = regexp.MustCompile(`^\d+$`)
	reSigUUID              = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
	reSigHex               = regexp.MustCompile(`^[0-9a-fA-F]{16,}$`)
	reSigBase64URL         = regexp.MustCompile(`^[A-Za-z0-9_-]+$`)
	reSigReadableKebabPart = regexp.MustCompile(`^[a-z]{2,}[0-9]{0,4}$`)
	reSigReadableVersion   = regexp.MustCompile(`^v[0-9]{1,2}$`)
	reSigUpperSnakeWord    = regexp.MustCompile(`^[A-Z]{2,}$`)
	reSigCamelIdentifier   = regexp.MustCompile(`^(?:[a-z]{2,})?(?:[A-Z][a-z]{2,}){2,}$`)
	reSigExtraKeys         = []*regexp.Regexp{
		regexp.MustCompile(`(?i)\b(?:sk|pk|rk)_(?:live|test)_[0-9A-Za-z_-]{8,}\b`),
		regexp.MustCompile(`\bsk-[A-Za-z0-9_-]{16,}\b`),
		regexp.MustCompile(`\bglpat-[A-Za-z0-9_-]{12,}\b`),
		regexp.MustCompile(`\bya29\.[A-Za-z0-9._-]{12,}\b`),
		regexp.MustCompile(`\bnpm_[A-Za-z0-9]{16,}\b`),
		regexp.MustCompile(`\bhf_[A-Za-z0-9]{16,}\b`),
		regexp.MustCompile(`(?i)\b(?:bearer|basic)[\s+:_-]+[A-Za-z0-9._~+/=-]{6,}`),
	}
	reSigJWTInline   = regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]*\b`)
	reSigJWTInlineCI = regexp.MustCompile(`(?i)\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b`)
	// A cookie field carries several pairs, and only the first key is one of the
	// names above, so the whole field value goes. The field starts a line or
	// follows a ';' separator: inside an object literal the rest of the line is
	// other fields, not a cookie value.
	reSigCookieField       = regexp.MustCompile(`(?im)^[ \t]*(cookie|set-cookie)[ \t]*:[ \t]*[^\s][^\r\n]*`)
	reSigCookieInlineStart = regexp.MustCompile(`(?i)[;\s](cookie|set-cookie)[ \t]*:[ \t]*[^\s]`)
	// The value must carry something other than digits: "token:8080" is a host
	// and port, not an assignment.
	reSigKVRedact = regexp.MustCompile(`(?i)\b(password|passwd|pwd|secret|api[-_]?key|access_?key|auth_?token|refresh_?token|access_?token|session(?:_?id)?|token|credential|cookie|jwt|csrf(?:_?token)?|xsrf(?:_?token)?)[ \t]*[:=][ \t]*([^\s&;|,"')]*[^\s&;|,"')\d][^\s&;|,"')]*|\d{6,})`)
	// A quoted value may sit on the line below its label. Only a quote can follow,
	// so this cannot swallow the next field. The value is a capture group of its
	// own so that redactQuotedAssignments can tell a value from a quoted fragment.
	reSigQuotedKV  = regexp.MustCompile(`(?i)\b(password|passwd|pwd|secret|api[-_]?key|access_?key|auth_?token|refresh_?token|access_?token|session(?:_?id)?|token|credential|cookie|jwt|csrf(?:_?token)?|xsrf(?:_?token)?)[ \t]*[:=][ \t]*(?:\r?\n[ \t]*)?("(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*')`)
	reSigJSONField = regexp.MustCompile(`(?i)"([a-z0-9_-]*(?:password|passwd|pwd|secret|api[-_]?key|access_?key|auth_?token|refresh_?token|access_?token|session(?:_?id)?|token|credential|authorization|cookie|jwt|csrf|xsrf)[a-z0-9_-]*)"\s*:\s*"(?:[^"\\]|\\.)*"`)
)

var sensitiveSegmentKeywords = []string{
	"key", "token", "secret", "pass", "pwd", "auth", "sig", "signature",
	"session", "sess", "sid", "jwt", "cred", "cookie", "bearer", "oauth", "nonce",
}

var sensitiveParentSegments = map[string]bool{
	"token": true, "tokens": true, "secret": true, "secrets": true,
	"apikey": true, "accesskey": true, "jwt": true, "bearer": true,
	"sessionid": true, "accesstoken": true, "refreshtoken": true,
	"reset": true, "resettoken": true, "passwordreset": true, "resetpassword": true,
	"record": true, "records": true, "verify": true, "confirm": true,
	"activate": true, "invite": true, "invites": true, "invitation": true, "invitations": true,
	"unsubscribe": true, "callback": true, "magic": true, "magiclink": true,
	"recovery": true, "recover": true, "password": true,
	"authcode": true, "credential": true, "credentials": true,
}

var benignSubRouteActions = map[string]bool{
	"list": true, "create": true, "new": true, "delete": true, "revoke": true,
	"refresh": true, "verify": true, "validate": true, "status": true,
	"info": true, "rotate": true, "issue": true, "exchange": true,
	"introspect": true, "check": true, "confirm": true, "password": true,
	"request": true, "complete": true, "submit": true, "cancel": true,
	"export": true, "search": true, "upload": true, "download": true,
	"forgot": true, "change": true, "update": true, "account": true,
	"google": true, "github": true, "microsoft": true, "apple": true,
	"okta": true, "oidc": true, "saml": true, "oauth": true,
	"accept": true, "decline": true, "manager": true, "health": true,
	"summary": true, "count": true, "schema": true, "types": true,
	"all": true, "edit": true, "view": true, "settings": true,
	"config": true, "profile": true, "help": true, "login": true,
	"logout": true, "register": true, "signup": true, "start": true,
	"finish": true, "send": true, "resend": true, "email": true,
	"phone": true, "sms": true, "totp": true, "mfa": true,
	"sso": true, "webhook": true, "webhooks": true,
}

func normalizeSegmentLabel(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	s = strings.ReplaceAll(s, "-", "")
	s = strings.ReplaceAll(s, "_", "")
	return s
}

func matchesSecretValue(s string) bool {
	if s == "" {
		return false
	}
	for _, pat := range passiveSecretPatterns {
		if hasAnyNeedle(s, pat.needles, false) && pat.re.MatchString(s) {
			return true
		}
	}
	for _, re := range reSigExtraKeys {
		if re.MatchString(s) {
			return true
		}
	}
	return false
}

func looksLikeJWTSegment(s string) bool {
	parts := strings.Split(s, ".")
	if len(parts) != 3 || len(parts[0]) < 4 || len(parts[1]) < 4 {
		return false
	}
	if !reSigBase64URL.MatchString(parts[0]) || !reSigBase64URL.MatchString(parts[1]) {
		return false
	}
	if parts[2] != "" && !reSigBase64URL.MatchString(parts[2]) {
		return false
	}
	if strings.HasPrefix(parts[0], "eyJ") {
		return true
	}
	hdrBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return false
	}
	var hdr map[string]any
	return json.Unmarshal(hdrBytes, &hdr) == nil
}

func hasSensitiveKeyName(k string) bool {
	lk := strings.ToLower(strings.TrimSpace(k))
	if lk == "" {
		return false
	}
	for _, kw := range sensitiveSegmentKeywords {
		if strings.Contains(lk, kw) {
			return true
		}
	}
	return false
}

func looksLikeSecretKVSegment(s string) bool {
	// Check matrix parameters (e.g. "page;jsessionid=SECRET") as well as direct k=v.
	for _, part := range strings.Split(s, ";") {
		if k, v, ok := strings.Cut(part, "="); ok && strings.TrimSpace(v) != "" && hasSensitiveKeyName(k) {
			return true
		}
		if k, v, ok := strings.Cut(part, ":"); ok && strings.TrimSpace(v) != "" && hasSensitiveKeyName(k) {
			return true
		}
	}
	return false
}

var sensitiveRouteSegmentWords = map[string]bool{
	"secret": true, "secrets": true,
	"token": true, "tokens": true,
	"cookie": true, "cookies": true,
	"passwd": true, "password": true, "passwords": true,
	"credential": true, "credentials": true, "cred": true, "creds": true,
	"apikey": true, "apikeys": true,
	"private": true,
	"bearer":  true,
	"jwt":     true,
	"session": true, "sessions": true,
	"sig": true, "signature": true, "signatures": true,
	"nonce": true, "nonces": true,
	"csrf": true, "xsrf": true,
}

var sensitiveKeyPairWords = map[string]bool{
	"secret": true, "val": true, "value": true,
	"token": true, "priv": true, "private": true,
	"api": true, "access": true, "auth": true, "oauth": true,
}

func splitSegmentWords(s string) []string {
	var words []string
	for _, chunk := range strings.FieldsFunc(s, func(r rune) bool {
		return r == '_' || r == '-'
	}) {
		if chunk == "" {
			continue
		}
		start := 0
		for i := 1; i < len(chunk); i++ {
			prev := chunk[i-1]
			cur := chunk[i]
			prevLowerOrDigit := (prev >= 'a' && prev <= 'z') || (prev >= '0' && prev <= '9')
			curUpper := cur >= 'A' && cur <= 'Z'
			prevUpper := prev >= 'A' && prev <= 'Z'
			nextLower := i+1 < len(chunk) && chunk[i+1] >= 'a' && chunk[i+1] <= 'z'
			if (prevLowerOrDigit && curUpper) || (prevUpper && curUpper && nextLower) {
				words = append(words, strings.ToLower(chunk[start:i]))
				start = i
			}
		}
		words = append(words, strings.ToLower(chunk[start:]))
	}
	return words
}

func segmentContainsSensitiveWord(s string) bool {
	words := splitSegmentWords(s)
	if len(words) == 0 {
		return false
	}
	hasKey := false
	hasKeyPair := false
	for _, w := range words {
		if sensitiveRouteSegmentWords[w] {
			return true
		}
		if w == "key" || w == "keys" {
			hasKey = true
		}
		if sensitiveKeyPairWords[w] {
			hasKeyPair = true
		}
	}
	return hasKey && hasKeyPair
}

func looksLikeReadableRouteSegment(s string) bool {
	if segmentContainsSensitiveWord(s) {
		return false
	}
	if reSigCamelIdentifier.MatchString(s) {
		return true
	}
	if strings.Contains(s, "_") && !strings.ContainsAny(s, "-.=+~") {
		parts := strings.Split(s, "_")
		if len(parts) >= 2 {
			allUpperWords := true
			for _, p := range parts {
				if !reSigUpperSnakeWord.MatchString(p) {
					allUpperWords = false
					break
				}
			}
			if allUpperWords {
				return true
			}
		}
	}
	if strings.ContainsAny(s, "-_") && !strings.ContainsAny(s, ".=+~") {
		var sep string
		switch {
		case strings.Contains(s, "-") && !strings.Contains(s, "_"):
			sep = "-"
		case strings.Contains(s, "_") && !strings.Contains(s, "-"):
			sep = "_"
		default:
			return false
		}
		parts := strings.Split(s, sep)
		if len(parts) >= 2 {
			hasAlphaWord := false
			for _, p := range parts {
				if !reSigReadableKebabPart.MatchString(p) && !reSigReadableVersion.MatchString(p) {
					return false
				}
				if len(p) >= 4 && !strings.ContainsAny(p, "0123456789") {
					hasAlphaWord = true
				}
			}
			if hasAlphaWord {
				return true
			}
		}
	}
	return false
}

func looksLikeOpaqueTokenSegment(s string) bool {
	if len(s) < 16 || looksLikeReadableRouteSegment(s) {
		return false
	}
	var hasLower, hasUpper, hasDigit, hasBase64Mark bool
	caseSwitches := 0
	prevCase := 0 // 1=lower, 2=upper
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'a' && c <= 'z':
			hasLower = true
			if prevCase == 2 {
				caseSwitches++
			}
			prevCase = 1
		case c >= 'A' && c <= 'Z':
			hasUpper = true
			if prevCase == 1 {
				caseSwitches++
			}
			prevCase = 2
		case c >= '0' && c <= '9':
			hasDigit = true
		case c == '=' || c == '+':
			hasBase64Mark = true
		case c == '-' || c == '_' || c == '.' || c == '~':
		default:
			return false
		}
	}
	if hasDigit && (hasLower || hasUpper) {
		return true
	}
	if hasBase64Mark {
		return true
	}
	if hasUpper && !hasLower {
		return true
	}
	if hasUpper && hasLower && (len(s) >= 20 || caseSwitches >= 3) {
		return true
	}
	return false
}

func sanitizeSignalPathSegment(rawSeg, decoded, prevLabel string) string {
	if matchesSecretValue(rawSeg) || matchesSecretValue(decoded) {
		return "{secret}"
	}
	if looksLikeJWTSegment(rawSeg) || looksLikeJWTSegment(decoded) {
		return "{token}"
	}
	if looksLikeSecretKVSegment(rawSeg) || looksLikeSecretKVSegment(decoded) {
		return "{secret}"
	}
	if reSigNumeric.MatchString(decoded) {
		return "{id}"
	}
	if reSigUUID.MatchString(decoded) {
		return "{uuid}"
	}
	if reSigHex.MatchString(decoded) {
		return "{hex}"
	}
	if looksLikeOpaqueTokenSegment(rawSeg) || looksLikeOpaqueTokenSegment(decoded) {
		return "{token}"
	}
	if prevLabel != "" && sensitiveParentSegments[prevLabel] && len(decoded) >= 6 && !benignSubRouteActions[strings.ToLower(decoded)] {
		return "{token}"
	}
	return ""
}

func sanitizeSignalPathSegments(path string) string {
	segs := strings.Split(path, "/")
	prevLabel := ""
	for i, seg := range segs {
		if seg == "" || (strings.HasPrefix(seg, "{") && strings.HasSuffix(seg, "}")) {
			prevLabel = ""
			continue
		}
		decoded := seg
		if u, err := url.PathUnescape(seg); err == nil {
			decoded = u
		}
		if ph := sanitizeSignalPathSegment(seg, decoded, prevLabel); ph != "" {
			segs[i] = ph
			prevLabel = ""
			continue
		}
		prevLabel = normalizeSegmentLabel(decoded)
	}
	return strings.Join(segs, "/")
}

func sanitizeSignalTemplate(tmpl string) string {
	tmpl = strings.TrimSpace(tmpl)
	if idx := strings.IndexAny(tmpl, "?#"); idx >= 0 {
		tmpl = tmpl[:idx]
	}
	if tmpl == "" {
		return "/"
	}
	return sanitizeSignalPathSegments(tmpl)
}

func sanitizeSourceMapTarget(raw string) string {
	target := strings.TrimSpace(raw)
	if target == "" {
		return ""
	}
	if strings.HasPrefix(strings.ToLower(target), "data:") {
		return "data:inline"
	}
	if idx := strings.IndexAny(target, "?#"); idx >= 0 {
		target = target[:idx]
	}
	if u, err := url.Parse(target); err == nil && (u.Scheme != "" || u.Host != "" || u.User != nil) {
		cleanPath := sanitizeSignalPathSegments(u.Path)
		switch {
		case u.Scheme != "" && u.Host != "":
			target = u.Scheme + "://" + u.Host + cleanPath
		case u.Host != "":
			target = "//" + u.Host + cleanPath
		case u.Scheme != "":
			target = u.Scheme + ":" + cleanPath
		default:
			target = cleanPath
		}
	} else {
		target = sanitizeSignalPathSegments(target)
	}
	if len(target) > 120 {
		target = truncateUTF8([]byte(target), 120)
	}
	return target
}

// redactInlineCookieFields redacts a cookie field that starts mid-line. The
// value ends at the line end, at '}', or at a ',' that begins another key, so an
// object literal's later fields survive while a Set-Cookie value keeps its
// "Expires=Wed, 21 Oct ..." date. A field with no value on its own line is left
// alone, so the quoted pass can redact a value on the line below.
func redactInlineCookieFields(s string) string {
	var b strings.Builder
	for {
		loc := reSigCookieInlineStart.FindStringSubmatchIndex(s)
		if loc == nil {
			b.WriteString(s)
			return b.String()
		}
		name := s[loc[2]:loc[3]]
		valueStart := loc[1] - 1
		end := cookieFieldEnd(s, valueStart)
		b.WriteString(s[:loc[0]+1])
		b.WriteString(name)
		b.WriteString("=[REDACTED]")
		s = s[end:]
	}
}

// cookieFieldEnd returns the index just past the cookie value that starts at
// valueStart.
func cookieFieldEnd(s string, valueStart int) int {
	for j := valueStart; j < len(s); j++ {
		switch s[j] {
		case '\r', '\n', '}':
			return j
		case ',':
			k := j + 1
			for k < len(s) && (s[k] == ' ' || s[k] == '\t') {
				k++
			}
			m := k
			for m < len(s) && isCookieKeyByte(s[m]) {
				m++
			}
			for m < len(s) && (s[m] == ' ' || s[m] == '\t') {
				m++
			}
			if m > k && m < len(s) && (s[m] == ':' || s[m] == '=') {
				return j
			}
		}
	}
	return len(s)
}

func isCookieKeyByte(c byte) bool {
	return c == '_' || c == '-' || (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
}

// portThenPath reports whether value is a port with an optional path, the shape
// a URL authority leaves behind ("8080/api"). A secret that merely contains a
// slash, such as "abc/def", is not that shape and is still redacted.
func portThenPath(value string) bool {
	i := 0
	for i < len(value) && value[i] >= '0' && value[i] <= '9' {
		i++
	}
	// A port has at most five digits; a longer run of digits is a secret.
	return i > 0 && i <= 5 && (i == len(value) || value[i] == '/')
}

// redactKeyValueAssignments redacts "key=value" and "key: value" pairs, and
// leaves alone the shapes where the key is only a word that happens to appear:
// a URL authority ("http://token:8080/api"), a value that carries a path, and a
// diagnostic that quotes a fragment ("unrecognized token: \"'foo"). Those are
// context a reader needs, and none of them is an assignment.
func redactKeyValueAssignments(s string) string {
	var b strings.Builder
	last := 0
	for _, m := range reSigKVRedact.FindAllStringSubmatchIndex(s, -1) {
		key, value := s[m[2]:m[3]], s[m[4]:m[5]]
		if m[0] > 0 && s[m[0]-1] == '/' {
			continue
		}
		if portThenPath(value) || strings.ContainsAny(value, "\"'") {
			continue
		}
		b.WriteString(s[last:m[0]])
		b.WriteString(key)
		b.WriteString("=[REDACTED]")
		last = m[1]
	}
	if last == 0 {
		return s
	}
	b.WriteString(s[last:])
	return b.String()
}

// redactQuotedAssignments redacts a quoted value that follows a secret label.
// A quoted span whose own text opens with a quote is a quoted fragment, the
// shape an SQL error leaves behind ("unrecognized token: \"'foo\""), not a
// value: it names the offending token, so it stays readable.
func redactQuotedAssignments(s string) string {
	var b strings.Builder
	last := 0
	for _, m := range reSigQuotedKV.FindAllStringSubmatchIndex(s, -1) {
		value := s[m[4]:m[5]]
		if len(value) > 2 && (value[1] == '\'' || value[1] == '"') {
			continue
		}
		b.WriteString(s[last:m[2]])
		b.WriteString(s[m[2]:m[3]])
		b.WriteString("=[REDACTED]")
		last = m[1]
	}
	if last == 0 {
		return s
	}
	b.WriteString(s[last:])
	return b.String()
}

func redactSignalText(s string) string {
	if s == "" {
		return ""
	}
	for _, pat := range passiveSecretPatterns {
		if pat.name == "private_key_pem" {
			continue
		}
		if hasAnyNeedle(s, pat.needles, false) {
			s = pat.re.ReplaceAllString(s, "[REDACTED]")
		}
	}
	for _, re := range reSigExtraKeys {
		s = re.ReplaceAllString(s, "[REDACTED]")
	}
	s = reSigJSONField.ReplaceAllString(s, `"$1":"[REDACTED]"`)
	s = reSigCookieField.ReplaceAllString(s, "$1=[REDACTED]")
	s = redactInlineCookieFields(s)
	s = redactQuotedAssignments(s)
	if strings.Contains(s, "eyJ") {
		s = reSigJWTInline.ReplaceAllString(s, "[REDACTED]")
	}
	if containsASCIIFold(s, "eyj") {
		s = reSigJWTInlineCI.ReplaceAllString(s, "[REDACTED]")
	}
	if strings.ContainsAny(s, "=:") {
		s = redactKeyValueAssignments(s)
	}
	return s
}

func isBinarySignalMIME(mime string) bool {
	if mime == "" {
		return false
	}
	for _, pfx := range []string{"image/", "video/", "audio/", "font/"} {
		if strings.HasPrefix(mime, pfx) {
			return true
		}
	}
	switch mime {
	case "application/octet-stream", "application/pdf", "application/zip",
		"application/gzip", "application/wasm", "application/protobuf":
		return true
	}
	return false
}

func looksBinaryBytes(b []byte) bool {
	n := min(len(b), 512)
	for i := 0; i < n; i++ {
		if b[i] == 0 {
			return true
		}
	}
	return false
}

// containsASCIIFold reports whether s contains lowercase ASCII needle ignoring
// ASCII case, without allocating.
func containsASCIIFold(s, needle string) bool {
	if len(needle) == 0 || len(s) < len(needle) {
		return false
	}
	first := needle[0]
	limit := len(s) - len(needle)
	for i := 0; i <= limit; i++ {
		c := s[i]
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		if c != first {
			continue
		}
		match := true
		for j := 1; j < len(needle); j++ {
			cj := s[i+j]
			if cj >= 'A' && cj <= 'Z' {
				cj += 'a' - 'A'
			}
			if cj != needle[j] {
				match = false
				break
			}
		}
		if match {
			return true
		}
	}
	return false
}

func detectCORSMisconfig(id, method, tmpl, rawURL, reqOrigin string, respHeaders []HARHeader, emit func(PassiveSignal)) {
	var acao, acac string
	for _, h := range respHeaders {
		switch strings.ToLower(strings.TrimSpace(h.Name)) {
		case "access-control-allow-origin":
			acao = strings.TrimSpace(h.Value)
		case "access-control-allow-credentials":
			acac = strings.ToLower(strings.TrimSpace(h.Value))
		}
	}
	if acac != "true" || acao == "" {
		return
	}
	if acao == "*" {
		// Browsers reject ACAO=* with ACAC=true by spec; keep as low signal so it
		// indicates misconfigured CORS middleware without polluting high leads.
		emit(PassiveSignal{
			Kind: "cors_misconfig", Severity: "low", Method: method, Template: tmpl,
			Param: "Access-Control-Allow-Origin", Context: "wildcard_with_credentials",
			Detail: "ACAO=* paired with ACAC=true (blocked by browsers; check if Origin reflection is enabled)", SampleID: id,
		})
		return
	}
	if strings.EqualFold(acao, "null") {
		emit(PassiveSignal{
			Kind: "cors_misconfig", Severity: "high", Method: method, Template: tmpl,
			Param: "Access-Control-Allow-Origin", Context: "null_origin_with_credentials",
			Detail: "ACAO=null paired with ACAC=true", SampleID: id,
		})
		return
	}
	if reqOrigin != "" && strings.EqualFold(acao, reqOrigin) && !sameOriginURL(rawURL, reqOrigin) {
		emit(PassiveSignal{
			Kind: "cors_misconfig", Severity: "high", Method: method, Template: tmpl,
			Param: "Access-Control-Allow-Origin", Context: "reflected_origin_with_credentials",
			Detail: "cross-origin Origin reflected in ACAO with ACAC=true", SampleID: id,
		})
	}
}

func normalizedOriginHostPort(u *url.URL) (scheme, host, port string, ok bool) {
	scheme = strings.ToLower(strings.TrimSpace(u.Scheme))
	host = strings.ToLower(strings.TrimSpace(u.Hostname()))
	if scheme == "" || host == "" {
		return "", "", "", false
	}
	port = u.Port()
	if port == "" {
		switch scheme {
		case "https", "wss":
			port = "443"
		case "http", "ws":
			port = "80"
		}
	}
	return scheme, host, port, true
}

func sameOriginURL(rawURL, origin string) bool {
	u1, err1 := url.Parse(rawURL)
	u2, err2 := url.Parse(origin)
	if err1 != nil || err2 != nil {
		return false
	}
	s1, h1, p1, ok1 := normalizedOriginHostPort(u1)
	s2, h2, p2, ok2 := normalizedOriginHostPort(u2)
	if !ok1 || !ok2 {
		return false
	}
	return s1 == s2 && h1 == h2 && p1 == p2
}

const (
	unverifiedJWTSuffix = "; route never seen answering 401/403, acceptance unverified"
	verifiedJWTSuffix   = " on a route that answers 401/403 to other requests"
)

func upgradeRefusedRequestJWT(s *PassiveSignal) {
	switch s.Context {
	case "alg_none", "header_jku", "header_x5u", "suspicious_kid":
		s.Severity = "high"
	case "missing_exp":
		s.Severity = "medium"
	default:
		return
	}
	s.Detail = strings.Replace(s.Detail, unverifiedJWTSuffix, verifiedJWTSuffix, 1)
}

func detectWeakJWTs(id, method, tmpl string, status int, reqHeaders, respHeaders []HARHeader, emit func(PassiveSignal)) {
	inspectJWT := func(source, param, token string) {
		parts := strings.Split(strings.TrimSpace(token), ".")
		if len(parts) != 3 || len(parts[0]) < 4 || len(parts[1]) < 4 {
			return
		}
		hdrBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
		if err != nil {
			return
		}
		var hdr map[string]any
		if json.Unmarshal(hdrBytes, &hdr) != nil {
			return
		}
		alg, _ := hdr["alg"].(string)
		alg = strings.TrimSpace(alg)
		if alg == "" {
			return
		}
		algDisplay := truncateUTF8([]byte(alg), 32)
		isReq := source == "Authorization"
		if strings.EqualFold(alg, "none") {
			sev, detail := "high", source+" JWT issued with alg=none"
			if isReq {
				// A 2xx answer alone does not show the token was checked: a
				// public route answers a forged token the same way. The scan
				// raises this to high when the route also refuses requests.
				sev = "low"
				detail = "Authorization JWT with alg=none answered 2xx" + unverifiedJWTSuffix
			}
			emit(PassiveSignal{
				Kind: "weak_jwt", Severity: sev, Method: method, Template: tmpl,
				Param: param, Context: "alg_none",
				Detail: detail, SampleID: id,
			})
		}
		for _, urlHeader := range []string{"jku", "x5u"} {
			if v, ok := hdr[urlHeader].(string); ok && strings.TrimSpace(v) != "" {
				sev, detail := "high", source+" JWT header contains "+urlHeader+" parameter"
				if isReq {
					sev = "low"
					detail = "Authorization JWT header contains " + urlHeader + " parameter" + unverifiedJWTSuffix
				}
				emit(PassiveSignal{
					Kind: "weak_jwt", Severity: sev, Method: method, Template: tmpl,
					Param: param, Context: "header_" + urlHeader,
					Detail: detail, SampleID: id,
				})
			}
		}
		if kid, ok := hdr["kid"].(string); ok && (strings.Contains(kid, "..") || strings.ContainsAny(kid, `\'`+"\"`$;|")) {
			sev, detail := "high", source+" JWT header kid contains traversal or injection metacharacters"
			if isReq {
				sev = "low"
				detail = "Authorization JWT header kid contains traversal or injection metacharacters" + unverifiedJWTSuffix
			}
			emit(PassiveSignal{
				Kind: "weak_jwt", Severity: sev, Method: method, Template: tmpl,
				Param: param, Context: "suspicious_kid",
				Detail: detail, SampleID: id,
			})
		}
		if isReq {
			payBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
			if err != nil {
				return
			}
			var claims map[string]any
			if json.Unmarshal(payBytes, &claims) == nil {
				if _, hasExp := claims["exp"]; !hasExp {
					emit(PassiveSignal{
						Kind: "weak_jwt", Severity: "low", Method: method, Template: tmpl,
						Param: param, Context: "missing_exp",
						Detail: "Authorization JWT payload has no exp claim (alg=" + algDisplay + ")" + unverifiedJWTSuffix, SampleID: id,
					})
				}
			}
		}
	}

	// Only inspect client-sent Authorization JWTs when the server answered 2xx,
	// so rejected probes (401/403) and redirects to login (302/303/307) do not
	// count as accepted JWTs.
	if status >= 200 && status < 300 {
		for _, h := range reqHeaders {
			if strings.EqualFold(strings.TrimSpace(h.Name), "authorization") {
				val := strings.TrimSpace(h.Value)
				if len(val) > 7 && strings.EqualFold(val[:7], "bearer ") {
					inspectJWT("Authorization", "Authorization", strings.TrimSpace(val[7:]))
				}
			}
		}
	}
	if status > 0 && status < 500 {
		for _, h := range respHeaders {
			if strings.EqualFold(strings.TrimSpace(h.Name), "set-cookie") {
				first, _, _ := strings.Cut(h.Value, ";")
				name, val, ok := strings.Cut(strings.TrimSpace(first), "=")
				if ok && strings.Count(val, ".") == 2 {
					inspectJWT("Set-Cookie", strings.TrimSpace(name), val)
				}
			}
		}
	}
}

func isSessionCookieName(name string) bool {
	n := strings.ToLower(strings.TrimSpace(name))
	if n == "" || strings.Contains(n, "csrf") || strings.Contains(n, "xsrf") {
		return false
	}
	for _, sub := range []string{"session", "sess", "sid", "token", "auth", "jwt", "phpsessid", "jsessionid"} {
		if strings.Contains(n, sub) {
			return true
		}
	}
	return false
}

func detectCookieFlags(id, method, tmpl string, isHTTPS bool, respHeaders []HARHeader, emit func(PassiveSignal)) {
	for _, h := range respHeaders {
		if !strings.EqualFold(strings.TrimSpace(h.Name), "set-cookie") {
			continue
		}
		parts := strings.Split(h.Value, ";")
		if len(parts) == 0 {
			continue
		}
		name, _, ok := strings.Cut(strings.TrimSpace(parts[0]), "=")
		name = strings.TrimSpace(name)
		if !ok || !isSessionCookieName(name) {
			continue
		}
		var hasHTTPOnly, hasSecure, sameSiteNone bool
		for _, attr := range parts[1:] {
			a := strings.ToLower(strings.TrimSpace(attr))
			switch {
			case a == "httponly":
				hasHTTPOnly = true
			case a == "secure":
				hasSecure = true
			case strings.HasPrefix(a, "samesite="):
				if strings.TrimSpace(strings.TrimPrefix(a, "samesite=")) == "none" {
					sameSiteNone = true
				}
			}
		}
		var missing []string
		if !hasHTTPOnly {
			missing = append(missing, "HttpOnly")
		}
		if isHTTPS && !hasSecure {
			missing = append(missing, "Secure")
		}
		if sameSiteNone && !hasSecure {
			missing = append(missing, "Secure(with SameSite=None)")
		}
		if len(missing) > 0 {
			emit(PassiveSignal{
				Kind: "cookie_flags", Severity: "low", Method: method, Template: tmpl,
				Param: name, Context: "missing_flags",
				Detail: "session-like Set-Cookie missing " + strings.Join(missing, ", "), SampleID: id,
			})
		}
	}
}

var sourceMapDirectiveRe = regexp.MustCompile(`(?m)//[#@]\s*sourceMappingURL=([^\s"'<>]+)`)

func detectSourceMaps(id, method, tmpl, rawURL string, status int, mime, respText string, emit func(PassiveSignal)) {
	if status >= 400 || respText == "" {
		return
	}
	if strings.Contains(mime, "javascript") || strings.HasSuffix(strings.ToLower(tmpl), ".js") {
		if !strings.Contains(respText, "sourceMappingURL=") {
			return
		}
		if m := sourceMapDirectiveRe.FindStringSubmatch(respText); len(m) == 2 {
			target := sanitizeSourceMapTarget(m[1])
			// A directive alone is common in modern bundles even when the .map file
			// is 404/unpublished; keep as low and reserve medium for served .map files.
			emit(PassiveSignal{
				Kind: "sourcemap_exposed", Severity: "low", Method: method, Template: tmpl,
				Context: "js_directive", Detail: "sourceMappingURL reference: " + target, SampleID: id,
			})
		}
		return
	}
	if strings.HasSuffix(strings.ToLower(tmpl), ".map") || strings.Contains(strings.ToLower(rawURL), ".js.map") {
		if strings.Contains(respText, `"mappings"`) && strings.Contains(respText, `"sources"`) {
			emit(PassiveSignal{
				Kind: "sourcemap_exposed", Severity: "medium", Method: method, Template: tmpl,
				Context: "map_file", Detail: "JavaScript source map served with sources and mappings", SampleID: id,
			})
		}
	}
}

type secretPattern struct {
	name     string
	severity string
	needles  []string // case-sensitive fast prefilter: at least one must appear before regex runs
	re       *regexp.Regexp
}

var passiveSecretPatterns = []secretPattern{
	{"aws_access_key", "high", []string{"AKIA"}, regexp.MustCompile(`\bAKIA[0-9A-Z]{16}\b`)},
	{"github_token", "high", []string{"ghp_", "gho_", "ghu_", "ghs_", "github_pat_"}, regexp.MustCompile(`\b(?:ghp|gho|ghu|ghs)_[A-Za-z0-9]{36}\b|\bgithub_pat_[A-Za-z0-9_]{22,}\b`)},
	{"stripe_live_key", "high", []string{"sk_live_"}, regexp.MustCompile(`\bsk_live_[0-9A-Za-z]{16,}\b`)},
	{"slack_token", "high", []string{"xoxb-", "xoxa-", "xoxp-", "xoxr-", "xoxs-"}, regexp.MustCompile(`\bxox[baprs]-[0-9A-Za-z-]{10,}\b`)},
	{"google_api_key", "info", []string{"AIza"}, regexp.MustCompile(`\bAIza[0-9A-Za-z_\-]{35}\b`)},
	{"private_key_pem", "high", []string{"PRIVATE KEY-----"}, regexp.MustCompile(`-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----`)},
}

func hasAnyNeedle(s string, needles []string, fold bool) bool {
	for _, n := range needles {
		if fold {
			if containsASCIIFold(s, n) {
				return true
			}
		} else if strings.Contains(s, n) {
			return true
		}
	}
	return false
}

func redactSecretMatch(raw string) string {
	if strings.HasPrefix(raw, "-----BEGIN ") {
		return raw
	}
	if len(raw) <= 10 {
		return "****"
	}
	return raw[:4] + "****" + raw[len(raw)-4:]
}

func detectSecretLeaks(id, method, tmpl, respText string, emit func(PassiveSignal)) {
	for _, pat := range passiveSecretPatterns {
		if !hasAnyNeedle(respText, pat.needles, false) {
			continue
		}
		if m := pat.re.FindString(respText); m != "" {
			emit(PassiveSignal{
				Kind: "secret_leak", Severity: pat.severity, Method: method, Template: tmpl,
				Param: pat.name, Context: "response_body",
				Detail: "response contains " + pat.name + " (" + redactSecretMatch(m) + ")", SampleID: id,
			})
		}
	}
}

type errorPattern struct {
	ctx     string
	name    string
	fold    bool
	needles []string // fast prefilter: at least one must match before regex runs
	re      *regexp.Regexp
}

var passiveErrorPatterns = []errorPattern{
	{"sql_error", "mysql_syntax", true, []string{"sql syntax", "mysql"}, regexp.MustCompile(`(?i)you have an error in your sql syntax|warning:\s*mysqli?_`)},
	{"sql_error", "postgres_error", true, []string{"pg_query(", "syntax error at or near", "unterminated quoted string", "psqlexception"}, regexp.MustCompile(`(?i)pg_query\(\):|ERROR:\s+syntax error at or near|unterminated quoted string at or near|org\.postgresql\.util\.PSQLException`)},
	{"sql_error", "sqlite_error", true, []string{"sqlite", "unrecognized token:", ": syntax error"}, regexp.MustCompile(`(?i)SQLite3::|SQLITE_ERROR:|unrecognized token:|near "[^"]{1,40}": syntax error`)},
	{"sql_error", "mssql_oracle_error", true, []string{"unclosed quotation mark", "ole db provider", "ora-"}, regexp.MustCompile(`(?i)Unclosed quotation mark after the character string|Microsoft OLE DB Provider for SQL Server|ORA-\d{5}:`)},
	{"template_error", "template_engine", true, []string{"jinja2.", "templatesyntaxerror:", "twig\\error\\", "freemarker.core.", "velocity.exception."}, regexp.MustCompile(`(?i)jinja2\.exceptions\.|TemplateSyntaxError:|Twig\\Error\\|freemarker\.core\.|org\.apache\.velocity\.exception\.`)},
	{"stack_trace", "python_traceback", false, []string{"Traceback (most recent call last):"}, regexp.MustCompile(`Traceback \(most recent call last\):`)},
	{"stack_trace", "java_exception", false, []string{".java:"}, regexp.MustCompile(`(?m)^\s*at [a-zA-Z0-9_$.]+\([A-Za-z0-9_]+\.java:\d+\)`)},
	{"stack_trace", "php_fatal", true, []string{"on line "}, regexp.MustCompile(`(?i)(?:Fatal error|Parse error|Uncaught [A-Za-z0-9_\\]+):\s+.{1,120}\sin\s+/\S+\s+on line\s+\d+`)},
	{"stack_trace", "go_panic", false, []string{"goroutine "}, regexp.MustCompile(`(?m)^panic: .+\ngoroutine \d+ \[`)},
	{"stack_trace", "node_stack", false, []string{"Error: "}, regexp.MustCompile(`(?m)(?:TypeError|ReferenceError|SyntaxError|Error): .{1,100}\n\s+at .+:\d+:\d+`)},
}

func detectErrorDisclosure(id, method, tmpl string, status int, respText string, emit func(PassiveSignal)) {
	for _, pat := range passiveErrorPatterns {
		if !hasAnyNeedle(respText, pat.needles, pat.fold) {
			continue
		}
		if m := pat.re.FindString(respText); m != "" {
			sev := "medium"
			if pat.ctx == "sql_error" || pat.ctx == "template_error" {
				sev = "high"
			}
			emit(PassiveSignal{
				Kind: "error_disclosure", Severity: sev, Method: method, Template: tmpl,
				Param: pat.name, Context: pat.ctx,
				Detail: fmt.Sprintf("HTTP %d %s (%s)", status, pat.ctx, pat.name), SampleID: id,
			})
		}
	}
}

type paramPair struct {
	name  string
	value string
}

var skipReflectParamNames = map[string]bool{
	"password": true, "passwd": true, "pwd": true, "secret": true, "token": true,
	"access_token": true, "refresh_token": true, "id_token": true, "jwt": true,
	"api_key": true, "apikey": true, "authorization": true, "cookie": true,
	"csrf": true, "csrf_token": true, "xsrf": true, "_csrf": true,
}

var boringReflectValues = map[string]bool{
	"true": true, "false": true, "null": true, "none": true, "undefined": true,
	"application/json": true, "text/html": true, "text/plain": true,
	"utf-8": true, "en-us": true, "localhost": true, "default": true,
	"submit": true, "search": true, "active": true, "pending": true, "enabled": true,
}

func reflectableValue(name, val string) bool {
	ln := strings.ToLower(strings.TrimSpace(name))
	if ln == "" || skipReflectParamNames[ln] || strings.Contains(ln, "pass") || strings.Contains(ln, "secret") || strings.Contains(ln, "token") {
		return false
	}
	v := strings.TrimSpace(val)
	if len(v) < signalMinReflectedLen || len(v) > signalMaxParamValue {
		return false
	}
	if boringReflectValues[strings.ToLower(v)] {
		return false
	}
	allDigit := true
	for i := 0; i < len(v); i++ {
		if v[i] < '0' || v[i] > '9' {
			allDigit = false
			break
		}
	}
	return !allDigit
}

func extractReflectableParams(rawURL, reqCT string, reqBody []byte) []paramPair {
	var out []paramPair
	seen := map[string]bool{}
	add := func(k, v string) {
		if len(out) >= 16 || !reflectableValue(k, v) {
			return
		}
		key := k + "\x00" + v
		if seen[key] {
			return
		}
		seen[key] = true
		out = append(out, paramPair{name: k, value: strings.TrimSpace(v)})
	}
	addQueryValues := func(vals url.Values) {
		keys := make([]string, 0, len(vals))
		for k := range vals {
			keys = append(keys, k)
		}
		slices.Sort(keys)
		for _, k := range keys {
			for _, v := range vals[k] {
				add(k, v)
			}
		}
	}
	if u, err := url.Parse(rawURL); err == nil && u.RawQuery != "" {
		if vals, err := url.ParseQuery(u.RawQuery); err == nil {
			addQueryValues(vals)
		}
	}
	if len(reqBody) > 0 {
		switch {
		case strings.Contains(reqCT, "application/x-www-form-urlencoded"):
			if vals, err := url.ParseQuery(string(reqBody)); err == nil {
				addQueryValues(vals)
			}
		case strings.Contains(reqCT, "json"):
			var obj map[string]any
			if json.Unmarshal(reqBody, &obj) == nil {
				keys := make([]string, 0, len(obj))
				for k := range obj {
					keys = append(keys, k)
				}
				slices.Sort(keys)
				for _, k := range keys {
					if s, ok := obj[k].(string); ok {
						add(k, s)
					}
				}
			}
		}
	}
	return out
}

func classifyBodyReflection(mime, body, val string) (ctx string, unescapedMeta bool) {
	idx := strings.Index(body, val)
	if idx < 0 {
		return "", false
	}
	unescapedMeta = strings.ContainsAny(val, `<>'"`)
	if strings.Contains(mime, "json") {
		return "json_body", unescapedMeta
	}
	if !strings.Contains(mime, "html") && !strings.Contains(mime, "xml") {
		return "", false
	}
	before := strings.ToLower(body[:idx])
	lastScriptOpen := strings.LastIndex(before, "<script")
	lastScriptClose := strings.LastIndex(before, "</script")
	if lastScriptOpen > lastScriptClose {
		return "script_block", unescapedMeta
	}
	lastLT := strings.LastIndexByte(before, '<')
	lastGT := strings.LastIndexByte(before, '>')
	if lastLT > lastGT {
		return "html_attr", unescapedMeta
	}
	return "html_body", unescapedMeta
}

func detectReflectedParams(id, method, tmpl, mime string, params []paramPair, respHeaders []HARHeader, respText string, emit func(PassiveSignal)) {
	for _, p := range params {
		for _, h := range respHeaders {
			hn := strings.ToLower(strings.TrimSpace(h.Name))
			if hn == "set-cookie" || hn == "date" || hn == "etag" || hn == "content-length" {
				continue
			}
			if strings.Contains(h.Value, p.value) {
				ctx := "response_header"
				detail := "request param reflected in response header " + h.Name
				if hn == "location" {
					ctx = "redirect_header"
					detail = "request param reflected in Location redirect header"
				}
				emit(PassiveSignal{
					Kind: "reflected_param", Severity: "medium", Method: method, Template: tmpl,
					Param: p.name, Context: ctx, Detail: detail, SampleID: id,
				})
				break
			}
		}
		if respText == "" {
			continue
		}
		if rctx, unescapedMeta := classifyBodyReflection(mime, respText, p.value); rctx != "" {
			sev := "medium"
			if rctx == "json_body" {
				sev = "low"
			}
			detail := "request param reflected verbatim in " + rctx
			if unescapedMeta {
				detail += " (HTML/quote metacharacters unescaped)"
				if rctx != "json_body" {
					sev = "high"
				}
			}
			emit(PassiveSignal{
				Kind: "reflected_param", Severity: sev, Method: method, Template: tmpl,
				Param: p.name, Context: rctx, Detail: detail, SampleID: id,
			})
		}
	}
}

func (t *Traffic) signalsTool(scope TaskScope) actool.CoreTool {
	return actool.Build(actool.Spec{
		Name: "traffic_signals",
		Description: "Run deterministic passive vulnerability detectors over already-recorded HTTP traffic for a host. " +
			"Surfaces deduplicated high-signal leads (reflected parameters and context, SQL/template/stack-trace error disclosures, " +
			"served JS source maps, CORS with credentials misconfigurations, accepted/issued weak JWTs, missing session cookie flags, " +
			"redacted secret leaks, causal dirty-state mutations, timing anomalies, passive proxy-stack topology, and access gaps: " +
			"routes refused to one identity that other recorded identities never requested, " +
			"object routes answered to a single identity) with sample exchange IDs for direct inspection via traffic_get. " +
			"Read-only: sends no network requests and never exposes cookie, JWT, or secret values.",
		Schema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"host":               map[string]any{"type": "string", "description": "Filter by host (required; bare host, host:port, or full URL)"},
				"include_subdomains": map[string]any{"type": "boolean", "description": "Also match recorded traffic for subdomains of host (default false)"},
				"limit":              map[string]any{"type": "integer", "description": "Maximum number of signals to return (default 30, max 100)"},
			},
			"required": []any{"host"},
		},
		ReadOnly: func(json.RawMessage) bool { return true },
		Permissions: func(context.Context, json.RawMessage, permission.Context) permission.Decision {
			return permission.Allowed()
		},
		Run: func(ctx context.Context, in json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			var args struct {
				Host              string `json:"host"`
				IncludeSubdomains bool   `json:"include_subdomains"`
				Limit             int    `json:"limit"`
			}
			if err := json.Unmarshal(in, &args); err != nil {
				return actool.Errorf("decode arguments: " + err.Error()), nil
			}
			taskIDs, err := t.scopeTaskIDs(scope, ctx)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			rep, err := t.SignalsForTasks(ctx, SignalOptions{
				Host:              args.Host,
				IncludeSubdomains: args.IncludeSubdomains,
				Limit:             args.Limit,
			}, taskIDs)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			hostName, port, err := normalizeSearchHost(args.Host)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			includeSub := args.IncludeSubdomains && net.ParseIP(hostName) == nil && port == ""
			rep = mergeCausalSignalReport(rep, t.causalSignalsForSignalTool(taskIDs, hostName, port, includeSub), args.Limit)
			if len(rep.Signals) == 0 {
				return actool.Text(fmt.Sprintf("No passive signals detected in recorded traffic for host %s (%d exchange(s) scanned).", rep.Host, rep.Scanned)), nil
			}
			raw, _ := json.Marshal(rep)
			return actool.Text(string(raw)), nil
		},
	})
}
