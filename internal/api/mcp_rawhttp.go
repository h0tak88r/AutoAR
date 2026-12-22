package api

import (
	"context"
	"fmt"
	"strings"
	"syscall"
	"time"

	"github.com/h0tak88r/AutoAR/internal/rawhttp"
	"github.com/h0tak88r/AutoAR/internal/utils"
)

// ─────────────────────────────────────────────────────────────────────────────
// raw_http / race_http MCP tools — request smuggling and race-condition testing.
//
// These are the only tools that send live traffic from AutoAR to a target, so
// they are gated hard:
//
//   - SCOPE: every target host must resolve to an in-scope program (the same
//     scope_check verdict the dashboard shows). Anything out / paused / unknown
//     is refused before a single packet leaves. One Client is bound to one
//     scope-checked host — that binding is the per-host limit.
//   - CAP: a race run may plan at most rawhttp.MaxTotalRequests (256) wire
//     requests across rawhttp.MaxRounds (25) rounds; 257 is refused.
//   - These are for authorized smuggling/race verification, NOT load or
//     volumetric testing, and there is no evasion or stealth behavior.
//
// Both are member-allowed (standard hunting) and role-aware only so the actor
// is recorded in the audit log.
// ─────────────────────────────────────────────────────────────────────────────

const (
	mcpRawHTTPBodyExcerpt = 8000  // response body bytes echoed back to the caller
	mcpRawHTTPReqEcho     = 16000 // raw-request bytes echoed back
	mcpRaceDefaultTimeout = 15 * time.Second
	mcpRaceMaxTimeout     = 30 * time.Second
)

var mcpRawHTTPTool = mcpTool{
	Name: "raw_http",
	Description: "Send a raw HTTP/1.1 request to an IN-SCOPE host with NO net/http normalization — header order, casing and duplicates are preserved and framing (Content-Length / Transfer-Encoding) is yours to set, so desync framing is expressible. The target host must be in scope (scope_check verdict `in`) or the call is refused. " +
		"Default mode sends one request and returns the raw response (status, headers, body excerpt, elapsed, timed_out). " +
		"With smuggle=true it instead runs the compiled request-smuggling probe suite (CL.TE, TE.CL, obfuscated-TE, dual Content-Length) and returns a baseline-vs-variant deviation report (status / length / timing deltas; a probe that hangs while the baseline is prompt is flagged). Timing/differential detection only — confirm a flagged probe by hand. For authorized testing, not load testing; no stealth.",
	InputSchema: obj(map[string]any{
		"url":         strProp("target URL or host:port (http/https). Its hostname must be in scope"),
		"method":      strProp("HTTP method (default GET; smuggle mode uses POST probes)"),
		"path":        strProp("request-target override, e.g. /login?x=1 (default: the URL path)"),
		"headers":     strArrProp("header lines in order, each \"Name: Value\"; duplicates and casing are kept. With raw_framing=true each entry is sent verbatim (use for a space before the colon, a tab, etc.)"),
		"body":        strProp("request body (sent as-is)"),
		"raw_framing": boolProp("send exactly the headers given — add no Host, Connection or Content-Length (default false: a conventional Host/Connection/Content-Length is filled in when absent)"),
		"smuggle":     boolProp("run the request-smuggling probe suite and return the deviation report instead of a single request"),
		"timeout_ms":  intProp("per-request read timeout in ms (default 15000, max 30000)"),
	}, "url"),
}

var mcpRaceHTTPTool = mcpTool{
	Name:        "race_http",
	Description: "Barrier-synchronized concurrent bursts against an IN-SCOPE host — the race-condition primitive (limit-overrun, double-spend, coupon/quota reuse, TOCTOU). Each round pre-dials `parallel` connections and releases them at once; `rounds` repeats that (1..25). HARD CAP: at most 256 total wire requests (parallel*rounds, plus one between-round request per gap) — 257 is refused. Responses are bucketed by (status, body-skeleton, header fingerprint, Set-Cookie presence); more than one bucket for identical concurrent requests is the race signal to confirm by hand. The target host must be in scope or the call is refused. For authorized race testing, NOT load/DoS testing; no stealth.",
	InputSchema: obj(map[string]any{
		"url":            strProp("target URL or host:port (http/https). Its hostname must be in scope"),
		"method":         strProp("HTTP method for the raced request (default GET)"),
		"path":           strProp("request-target override (default: the URL path)"),
		"headers":        strArrProp("header lines in order, each \"Name: Value\" (duplicates/casing kept)"),
		"body":           strProp("request body for the raced request"),
		"raw_framing":    boolProp("send exactly the headers given (default false)"),
		"parallel":       intProp("concurrent requests per round (default 20); parallel*rounds must stay within the 256 cap"),
		"rounds":         intProp("number of rounds, 1..25 (default 1)"),
		"between_method": strProp("optional: method of a single request sent between rounds (default GET when between_path is set)"),
		"between_path":   strProp("optional: request-target of a request sent once between consecutive rounds (e.g. to reset or re-read state)"),
		"between_body":   strProp("optional: body for the between-rounds request"),
		"timeout_ms":     intProp("per-request read timeout in ms (default 15000, max 30000)"),
	}, "url"),
}

func init() {
	mcpTools = append(mcpTools, mcpRawHTTPTool, mcpRaceHTTPTool)
	mcpMemberTools["raw_http"] = true
	mcpMemberTools["race_http"] = true
	mcpRoleTools["raw_http"] = mcpRawHTTP
	mcpRoleTools["race_http"] = mcpRaceHTTP
}

// mcpScopeChecker returns a rawhttp.ScopeChecker that admits a host only when
// scope_check reports it IN scope. out / paused / unknown are all refused.
func mcpScopeChecker() rawhttp.ScopeChecker {
	return func(host string) (bool, string) {
		sc := triageScopeFor(host)
		detail := sc.Status
		if sc.Program != "" {
			detail = sc.Status + " " + sc.Program
		}
		return strings.EqualFold(sc.Status, "in"), strings.TrimSpace(detail)
	}
}

// mcpRawHeaders parses the ordered `headers` argument. In raw_framing mode each
// line is kept verbatim (so odd byte sequences survive); otherwise each line is
// split into a Name/Value pair, which still preserves casing, order and dupes.
func mcpRawHeaders(args map[string]any, rawFraming bool) []rawhttp.Header {
	raw, _ := args["headers"].([]any)
	out := make([]rawhttp.Header, 0, len(raw))
	for _, x := range raw {
		s, ok := x.(string)
		if !ok {
			continue
		}
		s = strings.TrimRight(s, "\r\n")
		if strings.TrimSpace(s) == "" || len(out) >= 100 {
			continue
		}
		if rawFraming {
			out = append(out, rawhttp.Header{Raw: s})
			continue
		}
		if i := strings.IndexByte(s, ':'); i >= 0 {
			out = append(out, rawhttp.Header{Name: strings.TrimSpace(s[:i]), Value: strings.TrimSpace(s[i+1:])})
		} else {
			out = append(out, rawhttp.Header{Raw: s})
		}
	}
	return out
}

// mcpMemberDial refuses the addresses of AutoAR's own server and network. A
// member can add a program that names them, which makes them "in scope".
var mcpMemberDial = utils.PublicDialControl

// mcpDialControl is what a request of role may connect to: anything for the
// admin, public addresses for everyone else.
func mcpDialControl(role string) func(network, address string, c syscall.RawConn) error {
	if role == mcpRoleAdmin {
		return nil
	}
	return mcpMemberDial
}

// mcpRawHTTPOptions builds the client options from the optional timeout arg.
func mcpRawHTTPOptions(role string, timeoutMS int) rawhttp.ClientOptions {
	to := mcpRaceDefaultTimeout
	if timeoutMS > 0 {
		to = time.Duration(timeoutMS) * time.Millisecond
		if to > mcpRaceMaxTimeout {
			to = mcpRaceMaxTimeout
		}
	}
	return rawhttp.ClientOptions{Timeout: to, DialControl: mcpDialControl(role)}
}

// mcpResponseView renders a RawResponse for a tool result, capping the body.
func mcpResponseView(resp *rawhttp.RawResponse) map[string]any {
	headers := make([]map[string]string, 0, len(resp.Headers))
	for _, h := range resp.Headers {
		headers = append(headers, map[string]string{"name": h.Name, "value": h.Value})
	}
	body := string(resp.Body)
	truncated := resp.Truncated
	if len(body) > mcpRawHTTPBodyExcerpt {
		body = body[:mcpRawHTTPBodyExcerpt]
		truncated = true
	}
	return map[string]any{
		"status_line": resp.StatusLine,
		"status_code": resp.StatusCode,
		"headers":     headers,
		"body":        body,
		"body_len":    len(resp.Body),
		"truncated":   truncated,
		"elapsed_ms":  resp.Elapsed.Milliseconds(),
		"timed_out":   resp.TimedOut,
		"error":       resp.Err,
	}
}

func mcpRawEcho(req *rawhttp.RawRequest) string {
	s := string(req.Encode())
	if len(s) > mcpRawHTTPReqEcho {
		return s[:mcpRawHTTPReqEcho] + "\n...(truncated)"
	}
	return s
}

// mcpRawHTTP runs the raw_http tool.
func mcpRawHTTP(role, actor, base string, args map[string]any) map[string]any {
	getStr := func(k string) string { s, _ := args[k].(string); return strings.TrimSpace(s) }
	getInt := func(k string) int {
		if f, ok := args[k].(float64); ok {
			return int(f)
		}
		return 0
	}
	getBool := func(k string) bool { b, _ := args[k].(bool); return b }

	url := getStr("url")
	if url == "" {
		return mcpErr(fmt.Errorf("url is required"))
	}
	client, err := rawhttp.NewClient(url, mcpScopeChecker(), mcpRawHTTPOptions(role, getInt("timeout_ms")))
	if err != nil {
		return mcpErr(err)
	}

	if getBool("smuggle") {
		report, rerr := client.RunSmugglingProbes(context.Background())
		if rerr != nil {
			return mcpErr(rerr)
		}
		auditActor(actor, "rawhttp.smuggle", client.Host(), fmt.Sprintf("%d probes, %d suspicious", len(report.Deviations), report.SuspiciousCount))
		return mcpText(mcpJSON(map[string]any{
			"mode":   "smuggle",
			"target": map[string]any{"host": client.Host(), "scheme": client.Scheme(), "addr": client.Addr()},
			"report": report,
			"safety": "scope-gated, differential/timing detection only — confirm any flagged probe manually",
		}))
	}

	rawFraming := getBool("raw_framing")
	target := getStr("path")
	if target == "" {
		target = client.DefaultPath()
	}
	req := rawhttp.BuildRequest(rawhttp.RequestSpec{
		Method:     getStr("method"),
		Target:     target,
		Host:       client.Host(),
		Headers:    mcpRawHeaders(args, rawFraming),
		Body:       []byte(getStr("body")),
		RawFraming: rawFraming,
	})
	resp, serr := client.Send(context.Background(), req)
	if serr != nil {
		return mcpErr(serr)
	}
	auditActor(actor, "rawhttp.send", client.Host(), req.Method+" "+req.Target)
	return mcpText(mcpJSON(map[string]any{
		"mode":     "send",
		"target":   map[string]any{"host": client.Host(), "scheme": client.Scheme(), "addr": client.Addr()},
		"request":  mcpRawEcho(req),
		"response": mcpResponseView(resp),
	}))
}

// mcpRaceHTTP runs the race_http tool.
func mcpRaceHTTP(role, actor, base string, args map[string]any) map[string]any {
	getStr := func(k string) string { s, _ := args[k].(string); return strings.TrimSpace(s) }
	getInt := func(k string, def int) int {
		if f, ok := args[k].(float64); ok {
			return int(f)
		}
		return def
	}
	getBool := func(k string) bool { b, _ := args[k].(bool); return b }

	url := getStr("url")
	if url == "" {
		return mcpErr(fmt.Errorf("url is required"))
	}
	client, err := rawhttp.NewClient(url, mcpScopeChecker(), mcpRawHTTPOptions(role, getInt("timeout_ms", 0)))
	if err != nil {
		return mcpErr(err)
	}

	rawFraming := getBool("raw_framing")
	target := getStr("path")
	if target == "" {
		target = client.DefaultPath()
	}
	raced := rawhttp.BuildRequest(rawhttp.RequestSpec{
		Method:     getStr("method"),
		Target:     target,
		Host:       client.Host(),
		Headers:    mcpRawHeaders(args, rawFraming),
		Body:       []byte(getStr("body")),
		RawFraming: rawFraming,
	})

	cfg := rawhttp.RaceConfig{
		Request:  raced,
		Parallel: getInt("parallel", 20),
		Rounds:   getInt("rounds", 1),
	}
	if bp := getStr("between_path"); bp != "" {
		bm := getStr("between_method")
		if bm == "" {
			bm = "GET"
		}
		cfg.BetweenReq = rawhttp.BuildRequest(rawhttp.RequestSpec{
			Method: bm, Target: bp, Host: client.Host(), Body: []byte(getStr("between_body")),
		})
	}
	// Validate first so a cap/bounds violation is refused before anything dials.
	if verr := cfg.Validate(); verr != nil {
		return mcpErr(verr)
	}

	result, rerr := client.Race(context.Background(), cfg)
	if rerr != nil {
		return mcpErr(rerr)
	}
	auditActor(actor, "racehttp.run", client.Host(), fmt.Sprintf("parallel=%d rounds=%d sent=%d buckets=%d", cfg.Parallel, cfg.Rounds, result.TotalSent, len(result.Buckets)))
	return mcpText(mcpJSON(map[string]any{
		"target":  map[string]any{"host": client.Host(), "scheme": client.Scheme(), "addr": client.Addr()},
		"request": mcpRawEcho(raced),
		"result":  result,
	}))
}
