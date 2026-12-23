package api

// captured_traffic MCP tool — the recording proxy's exchanges over MCP.
//
// A recorded exchange can hold live session secrets (Authorization headers,
// cookies, tokens in bodies). So, like found_secrets:
//   - list / get are REDACTED for everyone: header values and bodies become a
//     prefix+length preview, never the raw value.
//   - reveal returns the raw exchange and is ADMIN-ONLY and audited.
//   - replay re-sends a recorded request server-side and stores the new
//     response; the caller never sees the raw secret, only the redacted result.
//   - attach folds the exchange onto a finding as a replayable PoC through the
//     existing update_finding traffic fields, with auth headers redacted so no
//     live token is ever written into evidence.
//
// The role is decided by mcpHandle from the bearer token, never from arguments.

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/h0tak88r/AutoAR/internal/db"
)

var mcpCapturedTrafficTool = mcpTool{
	Name: "captured_traffic",
	Description: "Recorded request/response exchanges from the operator's recording proxy, one tool by `action`: " +
		"list (filters: target = a host and everything under it, program, method, status, scan_id, finding_id, limit, offset — header values and bodies are redacted) | " +
		"get (id: one exchange, redacted) | " +
		"reveal (id: the raw request and response, headers and bodies in full — ADMIN ONLY, audited) | " +
		"replay (id: re-send the recorded request and store the new response as a replay exchange; returns the redacted result and its new id) | " +
		"attach (id, finding_id: fold this exchange onto the finding as a replayable PoC via its captured-traffic fields; auth headers are redacted in the evidence, for a member token every header value and body) | " +
		"delete (id — ADMIN ONLY). Member tokens see every exchange redacted and cannot reveal or delete.",
	InputSchema: obj(map[string]any{
		"action":     strProp("list | get | reveal | replay | attach | delete"),
		"id":         intProp("exchange id (get/reveal/replay/attach/delete)"),
		"finding_id": intProp("attach: the finding to attach this exchange to"),
		"target":     strProp("list: a host and everything under it"),
		"program":    strProp("list: program handle"),
		"method":     strProp("list: HTTP method"),
		"status":     intProp("list: HTTP status code"),
		"scan_id":    strProp("list: only exchanges tagged with this scan"),
		"note":       strProp("attach: optional note kept alongside the captured traffic on the finding"),
		"limit":      intProp("list: page size (default 50, max 1000)"),
		"offset":     intProp("list: skip this many"),
	}, "action"),
}

func init() {
	mcpTools = append(mcpTools, mcpCapturedTrafficTool)
	mcpMemberTools["captured_traffic"] = true
	mcpRoleTools["captured_traffic"] = mcpCapturedTraffic
}

// sensitiveHeaders carry auth material; their values are redacted wherever a
// captured exchange is shown or folded into a finding.
var sensitiveHeaders = map[string]bool{
	"authorization": true, "proxy-authorization": true, "cookie": true, "set-cookie": true,
	"x-api-key": true, "api-key": true, "x-auth-token": true, "x-access-token": true,
	"x-csrf-token": true, "x-xsrf-token": true, "authentication": true, "x-session-token": true,
}

// redactTrafficValue previews a value as prefix+length, never the whole value.
func redactTrafficValue(v string) string {
	n := len(v)
	if n == 0 {
		return ""
	}
	if n <= 8 {
		return fmt.Sprintf("(%d chars)", n)
	}
	return fmt.Sprintf("%s…(%d chars)", v[:4], n)
}

func redactHeaders(h map[string][]string) map[string]string {
	if len(h) == 0 {
		return nil
	}
	out := make(map[string]string, len(h))
	for k, vs := range h {
		out[k] = redactTrafficValue(strings.Join(vs, ", "))
	}
	return out
}

func redactBody(s string) string {
	if s == "" {
		return ""
	}
	return redactTrafficValue(s)
}

// redactExchange cuts e down to what redactedExchangeView shows of it.
func redactExchange(e *db.CapturedExchange) {
	for _, h := range []map[string][]string{e.ReqHeaders, e.RespHeaders} {
		for k, v := range redactHeaders(h) {
			h[k] = []string{v}
		}
	}
	e.ReqBody, e.RespBody = redactBody(e.ReqBody), redactBody(e.RespBody)
}

// redactedExchangeView is the shape list/get return — metadata in full, every
// header value and body reduced to a prefix+length preview.
func redactedExchangeView(e *db.CapturedExchange) map[string]any {
	return map[string]any{
		"id": e.ID, "created_at": e.CreatedAt, "source": e.Source,
		"method": e.Method, "url": e.URL, "host": e.Host, "status": e.Status,
		"duration_ms": e.DurationMS, "program": e.Program, "platform": e.Platform,
		"scan_id": e.ScanID, "finding_id": e.FindingID, "replay_of": e.ReplayOf, "note": e.Note,
		"req_headers": redactHeaders(e.ReqHeaders), "req_body": redactBody(e.ReqBody),
		"resp_headers": redactHeaders(e.RespHeaders), "resp_body": redactBody(e.RespBody),
		"redacted": "header values and bodies are redacted (prefix+length) — reveal (admin only) returns the raw exchange",
	}
}

// renderHeaders writes headers in sorted order; sensitive values are redacted
// when redactSecrets is set (so no auth token is echoed into evidence).
func renderHeaders(b *strings.Builder, h map[string][]string, redactSecrets bool) {
	keys := make([]string, 0, len(h))
	for k := range h {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		for _, v := range h[k] {
			if redactSecrets && sensitiveHeaders[strings.ToLower(k)] {
				v = redactTrafficValue(v)
			}
			fmt.Fprintf(b, "%s: %s\r\n", k, v)
		}
	}
}

// rawRequestText reconstructs the request as text for a finding's PoC.
func rawRequestText(e *db.CapturedExchange, redactSecrets bool) string {
	var b strings.Builder
	path := e.URL
	fmt.Fprintf(&b, "%s %s\r\n", e.Method, path)
	renderHeaders(&b, e.ReqHeaders, redactSecrets)
	if e.ReqBody != "" {
		b.WriteString("\r\n")
		b.WriteString(e.ReqBody)
	}
	return strings.TrimRight(b.String(), "\r\n")
}

func rawResponseText(e *db.CapturedExchange, redactSecrets bool) string {
	var b strings.Builder
	fmt.Fprintf(&b, "HTTP %d\r\n", e.Status)
	renderHeaders(&b, e.RespHeaders, redactSecrets)
	if e.RespBody != "" {
		b.WriteString("\r\n")
		b.WriteString(e.RespBody)
	}
	return strings.TrimRight(b.String(), "\r\n")
}

// collectSecretValues gathers the values of every sensitive header across the
// request and response, so they can be scrubbed wherever they are reflected
// (e.g. a session token echoed back in a body), not only on their header line.
func collectSecretValues(e *db.CapturedExchange) []string {
	var out []string
	add := func(h map[string][]string) {
		for k, vs := range h {
			if !sensitiveHeaders[strings.ToLower(k)] {
				continue
			}
			for _, v := range vs {
				if len(v) >= 8 {
					out = append(out, v)
				}
			}
		}
	}
	add(e.ReqHeaders)
	add(e.RespHeaders)
	return out
}

// scrubSecrets replaces each known secret substring with its prefix+length
// preview, so no live auth token is echoed into a finding's evidence.
func scrubSecrets(s string, secrets []string) string {
	for _, sec := range secrets {
		if sec == "" {
			continue
		}
		s = strings.ReplaceAll(s, sec, redactTrafficValue(sec))
	}
	return s
}

// curlText builds a ready-to-run curl with auth headers redacted.
func curlText(e *db.CapturedExchange) string {
	var b strings.Builder
	fmt.Fprintf(&b, "curl -i -X %s '%s'", e.Method, strings.ReplaceAll(e.URL, "'", "'\\''"))
	keys := make([]string, 0, len(e.ReqHeaders))
	for k := range e.ReqHeaders {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		if strings.EqualFold(k, "Host") || strings.EqualFold(k, "Content-Length") {
			continue
		}
		for _, v := range e.ReqHeaders[k] {
			if sensitiveHeaders[strings.ToLower(k)] {
				v = redactTrafficValue(v)
			}
			fmt.Fprintf(&b, " -H '%s: %s'", k, strings.ReplaceAll(v, "'", "'\\''"))
		}
	}
	if e.ReqBody != "" {
		fmt.Fprintf(&b, " --data-raw '%s'", strings.ReplaceAll(e.ReqBody, "'", "'\\''"))
	}
	return b.String()
}

func mcpCapturedTraffic(role, actor, _ string, args map[string]any) map[string]any {
	action := strings.ToLower(argStr(args, "action"))
	id := int64(argInt(args, "id", 0))

	switch action {
	case "list":
		rows, total, err := db.ListCapturedTraffic(db.CapturedTrafficFilter{
			Target: argStr(args, "target"), Program: argStr(args, "program"), Method: argStr(args, "method"),
			Status: argInt(args, "status", 0), ScanID: argStr(args, "scan_id"),
			FindingID: int64(argInt(args, "finding_id", 0)),
			Limit:     argInt(args, "limit", 50), Offset: argInt(args, "offset", 0),
		})
		if err != nil {
			return mcpErr(err)
		}
		out := make([]map[string]any, 0, len(rows))
		for _, e := range rows {
			out = append(out, redactedExchangeView(e))
		}
		return mcpText(fmt.Sprintf("%d exchange(s) (total %d), headers and bodies redacted — reveal one by id (admin):\n%s", len(out), total, mcpJSON(out)))

	case "get":
		e, err := db.GetCapturedExchange(id)
		if err != nil {
			return mcpErr(err)
		}
		return mcpText(mcpJSON(redactedExchangeView(e)))

	case "reveal":
		if role != mcpRoleAdmin {
			return mcpErr(fmt.Errorf("reveal is not available to this MCP token (captured traffic may hold live secrets; admin only)"))
		}
		e, err := db.GetCapturedExchange(id)
		if err != nil {
			return mcpErr(err)
		}
		auditActor(actor, "captured_traffic.reveal", fmt.Sprintf("#%d", id), e.Host)
		return mcpText(mcpJSON(e))

	case "replay":
		return mcpReplayExchange(role, actor, id)

	case "attach":
		return mcpAttachExchange(role, actor, id, int64(argInt(args, "finding_id", 0)), argStr(args, "note"))

	case "delete":
		if role != mcpRoleAdmin {
			return mcpErr(fmt.Errorf("delete is not available to this MCP token (admin only)"))
		}
		if err := db.DeleteCapturedExchange(id); err != nil {
			return mcpErr(err)
		}
		auditActor(actor, "captured_traffic.delete", fmt.Sprintf("#%d", id), "")
		return mcpText(fmt.Sprintf("captured exchange #%d deleted", id))

	default:
		return mcpErr(fmt.Errorf("action must be one of attach | delete | get | list | replay | reveal"))
	}
}

// replayHTTPClient re-sends recorded requests. It does not follow redirects, so
// a replay records exactly the response the stored request produced.
var replayHTTPClient = &http.Client{
	Timeout:       30 * time.Second,
	CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
}

const replayBodyMax = 256 * 1024

// mcpReplayExchange re-sends a recorded request with its original method,
// headers and body, and stores the new response as a replay exchange linked to
// the original. The secret is never returned to the caller — the result is the
// redacted view of the stored replay.
func mcpReplayExchange(role, actor string, id int64) map[string]any {
	orig, err := db.GetCapturedExchange(id)
	if err != nil {
		return mcpErr(err)
	}
	if orig.Method == "" || orig.URL == "" {
		return mcpErr(fmt.Errorf("exchange #%d has no method/url to replay", id))
	}
	var body io.Reader
	if orig.ReqBody != "" {
		body = strings.NewReader(orig.ReqBody)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, orig.Method, orig.URL, body)
	if err != nil {
		return mcpErr(err)
	}
	for k, vs := range orig.ReqHeaders {
		if strings.EqualFold(k, "Content-Length") {
			continue
		}
		for _, v := range vs {
			req.Header.Add(k, v)
		}
	}
	started := time.Now()
	resp, err := replayHTTPClient.Do(req)
	if err != nil {
		return mcpErr(fmt.Errorf("replay failed: %w", err))
	}
	defer resp.Body.Close()
	respBody, _ := io.ReadAll(io.LimitReader(resp.Body, replayBodyMax))

	newEx := db.CapturedExchange{
		Source: "replay", Method: orig.Method, URL: orig.URL, Host: orig.Host,
		ReqHeaders: orig.ReqHeaders, ReqBody: orig.ReqBody,
		Status: resp.StatusCode, RespHeaders: resp.Header, RespBody: string(respBody),
		DurationMS: time.Since(started).Milliseconds(), Program: orig.Program, Platform: orig.Platform,
		ScanID: orig.ScanID, ReplayOf: orig.ID,
	}
	newID, err := db.AddCapturedExchange(newEx)
	if err != nil {
		return mcpErr(err)
	}
	newEx.ID = newID
	newEx.CreatedAt = time.Now().UTC().Unix()
	auditActor(actor, "captured_traffic.replay", fmt.Sprintf("#%d→#%d", id, newID), fmt.Sprintf("status %d", resp.StatusCode))
	return mcpText(fmt.Sprintf("replayed #%d → stored as #%d (status %d); result redacted:\n%s",
		id, newID, resp.StatusCode, mcpJSON(redactedExchangeView(&newEx))))
}

// mcpAttachExchange folds a captured exchange onto a finding as a replayable
// PoC, reusing update_finding's captured-traffic fields. Auth headers are
// redacted in the evidence so no live token is written to the finding.
func mcpAttachExchange(role, actor string, id, findingID int64, note string) map[string]any {
	if findingID <= 0 {
		return mcpErr(fmt.Errorf("finding_id is required"))
	}
	if role != mcpRoleAdmin && db.FindingIsPrivate(findingID) {
		return mcpErr(fmt.Errorf("finding %d not found", findingID))
	}
	e, err := db.GetCapturedExchange(id)
	if err != nil {
		return mcpErr(err)
	}
	if role != mcpRoleAdmin {
		redactExchange(e) // members read findings: attach must not reveal what reveal refuses
	}
	// Preserve any evidence already on the finding by passing it through the
	// same traffic-folding helper update_finding uses. Scrub auth values so a
	// token echoed in a body is not written into evidence either.
	secrets := collectSecretValues(e)
	updArgs := map[string]any{
		"id":       float64(findingID),
		"request":  scrubSecrets(rawRequestText(e, true), secrets),
		"response": scrubSecrets(rawResponseText(e, true), secrets),
		"curl":     scrubSecrets(curlText(e), secrets),
	}
	if f, ferr := db.GetFinding(findingID); ferr == nil && f != nil && strings.TrimSpace(f.Evidence) != "" {
		updArgs["evidence"] = f.Evidence
	} else if strings.TrimSpace(note) != "" {
		updArgs["evidence"] = note
	}
	if err := db.SetCapturedExchangeFinding(id, findingID); err != nil { // first: the report takes the whole request from there
		return mcpErr(err)
	}
	res := mcpCallToolRole(role, "update_finding", updArgs)
	if isErr, _ := res["isError"].(bool); isErr {
		_ = db.SetCapturedExchangeFinding(id, e.FindingID)
		return res
	}
	auditActor(actor, "captured_traffic.attach", fmt.Sprintf("#%d", id), fmt.Sprintf("finding #%d", findingID))
	return mcpText(fmt.Sprintf("attached captured exchange #%d to finding #%d as a replayable PoC (auth headers redacted in evidence, whole in the report that an admin copies)", id, findingID))
}
