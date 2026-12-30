package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/guard"
	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/artex/sandbox"
	"github.com/Autumn-27/artex/traffic"
	"github.com/Autumn-27/artex/wire"
	"github.com/Autumn-27/norma/permission"
	actool "github.com/Autumn-27/norma/tool"
)

// WireRecorder stores a raw HTTP exchange in the task traffic store.
type WireRecorder interface {
	RecordWireExchange(traffic.WireExchange) (string, error)
}

// wireTransportErrorRecorder is implemented by recorders that want to observe
// task-attributed transport failures which produced no HTTP response.
type wireTransportErrorRecorder interface {
	ObserveTransportError(taskID, method, rawURL string)
}

// wirePolicyStarter is implemented by traffic stores that capture the task's
// committed constraint policy snapshot before an outbound wire request starts.
type wirePolicyStarter interface {
	CapturePolicyStart(taskID string) db.ConstraintPolicySnapshot
}

func captureWirePolicyStart(ctx context.Context) *db.ConstraintPolicySnapshot {
	if ps, ok := WireRecorderFrom(ctx).(wirePolicyStarter); ok {
		snap := ps.CapturePolicyStart(wireTaskID(ctx))
		return &snap
	}
	return nil
}

func wireRequestMethod(req wire.RawHTTPRequest) string {
	if len(req.RawWire) > 0 {
		if m := rawWireMethodFromHead(req.RawWire); m != "" {
			return m
		}
	}
	if m := strings.TrimSpace(req.Method); m != "" {
		return m
	}
	return "GET"
}

func notifyWireTransportError(ctx context.Context, req wire.RawHTTPRequest) {
	rec := WireRecorderFrom(ctx)
	if rec == nil {
		return
	}
	obs, ok := rec.(wireTransportErrorRecorder)
	if !ok {
		return
	}
	rawURL := req.URL
	if head, _, _, err := req.BuildRequest(); err == nil {
		rawURL = recordingWireURL(req, head)
	}
	obs.ObserveTransportError(wireTaskID(ctx), wireRequestMethod(req), rawURL)
}

// wireToolsRule is code-owned and sent only while traffic is recorded, when the
// two tools exist, whatever the stored worker prompt says.
const wireToolsRule = "\n- Race conditions (a coupon, a transfer, a vote, a balance checked and then changed): use RaceHTTP, never parallel curl, xargs -P or threads, which miss the window." +
	"\n- Request smuggling and framing differences (Transfer-Encoding against Content-Length, a proxy in front of the server): use RawHTTP desync_probe, or raw_wire for exact bytes, never nc, a socket or curl. An [ARTEX tool hint] in a Bash result names the tool that fits what you just did; it blocks nothing."

// WorkerWireTools returns the per-run wire, access-control, and protocol-verifier
// built-in tools attached to a worker when traffic capture is enabled.
func (t *ToolSet) WorkerWireTools() []actool.CoreTool {
	return []actool.CoreTool{
		t.rawHTTPTool(), t.raceHTTPTool(), t.authMatrixTool(),
		t.verifySQLiTool(), t.verifyTimingTool(), t.batchProbeTool(), t.probeBodyContractTool(),
		t.verifyGraphQLTool(), t.verifyJWTTool(),
	}
}

// withWireTools adds RawHTTP, RaceHTTP, AuthMatrix and the probe tools to an agent's tool list when a task
// traffic recorder is attached to the run. Like WebFetch they are execution
// tools, not domain tools, so they are assembled per run instead of living in
// the domain tool catalog.
func withWireTools(ctx context.Context, tsx *ToolSet, tools []actool.CoreTool) []actool.CoreTool {
	rec := WireRecorderFrom(ctx)
	if rec == nil {
		return tools
	}
	// AutoAR: without the tool browser_sessions. It lists what the original's extension sends, which AutoAR does not have.
	// The five others, and those of withProtocolVerifiers, send one request at a time through authMatrixSender.deliver, which asks the guard.
	return append(tools, guardedWire{tsx.rawHTTPTool()}, guardedWire{tsx.raceHTTPTool()}, guardedProbe{tsx.authMatrixTool()},
		guardedProbe{tsx.verifySQLiTool()}, guardedProbe{tsx.verifyTimingTool()}, guardedProbe{tsx.batchProbeTool()}, guardedProbe{tsx.probeBodyContractTool()})
}

type wireRecorderKey struct{}
type wireUpstreamProxyKey struct{}
type wireRuntimeKey struct{}

// WireRuntime resolves the live recorder and global proxy for wire-enabled runs.
// Returning nil from Recorder revokes wire tools when capture is switched off.
type WireRuntime interface {
	Recorder() WireRecorder
	UpstreamProxy() string
}

// WithWireRuntime attaches a live runtime resolver to ctx.
func WithWireRuntime(ctx context.Context, rt WireRuntime) context.Context {
	return context.WithValue(ctx, wireRuntimeKey{}, rt)
}

func wireRuntimeFrom(ctx context.Context) WireRuntime {
	rt, _ := ctx.Value(wireRuntimeKey{}).(WireRuntime)
	return rt
}

// WithWireRecorder attaches the task traffic store to a run context.
func WithWireRecorder(ctx context.Context, r WireRecorder) context.Context {
	return context.WithValue(ctx, wireRecorderKey{}, r)
}

// WireRecorderFrom returns the traffic recorder attached to ctx, if any.
func WireRecorderFrom(ctx context.Context) WireRecorder {
	if rt := wireRuntimeFrom(ctx); rt != nil {
		return rt.Recorder()
	}
	r, _ := ctx.Value(wireRecorderKey{}).(WireRecorder)
	return r
}

// WithWireUpstreamProxy records the operator's global egress proxy for wire
// tools. Empty means direct connection to the validated target address.
func WithWireUpstreamProxy(ctx context.Context, proxy string) context.Context {
	proxy = strings.TrimSpace(proxy)
	if proxy == "" {
		return ctx
	}
	return context.WithValue(ctx, wireUpstreamProxyKey{}, proxy)
}

// WireUpstreamProxyFrom returns the global egress proxy configured for ctx.
func WireUpstreamProxyFrom(ctx context.Context) string {
	if rt := wireRuntimeFrom(ctx); rt != nil {
		return strings.TrimSpace(rt.UpstreamProxy())
	}
	p, _ := ctx.Value(wireUpstreamProxyKey{}).(string)
	return strings.TrimSpace(p)
}

type desyncProbeInput struct {
	Carrier      *rawHTTPInput `json:"carrier"`
	Smuggled     *rawHTTPInput `json:"smuggled"`
	Follower     *rawHTTPInput `json:"follower"`
	SmuggledHost string        `json:"smuggled_host"`
	Variants     []string      `json:"variants"`
}

type rawHTTPInput struct {
	Method                string                `json:"method"`
	URL                   string                `json:"url"`
	Headers               []wire.Header         `json:"headers"`
	Body                  string                `json:"body"`
	TLSServerName         string                `json:"tls_server_name"`
	TimeoutMS             int                   `json:"timeout_ms"`
	RawWire               string                `json:"raw_wire"`
	AllowAmbiguousFraming *bool                 `json:"allow_ambiguous_framing"`
	Requests              []rawHTTPInput        `json:"requests"`
	DesyncProbe           *desyncProbeInput     `json:"desync_probe"`
	WAFDifferential       *wafDifferentialInput `json:"waf_differential"`
}

type wafDifferentialInput struct {
	BenignBaseline *rawHTTPInput `json:"benign_baseline"`
	BlockedProbe   *rawHTTPInput `json:"blocked_probe"`
	Variants       []string      `json:"variants"`
}

func (in rawHTTPInput) isPlaceholder() bool {
	if strings.TrimSpace(in.URL) != "" || strings.TrimSpace(in.RawWire) != "" ||
		in.Body != "" || len(in.Headers) > 0 || strings.TrimSpace(in.TLSServerName) != "" ||
		(in.TimeoutMS > 0 && in.TimeoutMS != 5000) {
		return false
	}
	method := strings.ToUpper(strings.TrimSpace(in.Method))
	return method == "" || method == "GET"
}

func (dp *desyncProbeInput) isPlaceholder() bool {
	if dp == nil {
		return true
	}
	return (dp.Carrier == nil || (dp.Carrier.isPlaceholder() && !rawHTTPInputHasNestedModes(dp.Carrier))) &&
		(dp.Smuggled == nil || (dp.Smuggled.isPlaceholder() && !rawHTTPInputHasNestedModes(dp.Smuggled))) &&
		(dp.Follower == nil || (dp.Follower.isPlaceholder() && !rawHTTPInputHasNestedModes(dp.Follower))) &&
		strings.TrimSpace(dp.SmuggledHost) == "" &&
		len(dp.Variants) == 0
}

func (wd *wafDifferentialInput) isPlaceholder() bool {
	if wd == nil {
		return true
	}
	return (wd.BenignBaseline == nil || (wd.BenignBaseline.isPlaceholder() && !rawHTTPInputHasNestedModes(wd.BenignBaseline))) &&
		(wd.BlockedProbe == nil || (wd.BlockedProbe.isPlaceholder() && !rawHTTPInputHasNestedModes(wd.BlockedProbe))) &&
		len(wd.Variants) == 0
}

func rawHTTPRequestsActive(reqs []rawHTTPInput) bool {
	for _, r := range reqs {
		if !r.isPlaceholder() || rawHTTPInputHasNestedModes(&r) {
			return true
		}
	}
	return false
}

func rawHTTPInputHasNestedModes(in *rawHTTPInput) bool {
	return in != nil && (rawHTTPRequestsActive(in.Requests) || !in.DesyncProbe.isPlaceholder() || !in.WAFDifferential.isPlaceholder())
}

func (in rawHTTPInput) toRequest() wire.RawHTTPRequest {
	allowAmbiguous := true
	if in.AllowAmbiguousFraming != nil {
		allowAmbiguous = *in.AllowAmbiguousFraming
	}
	return wire.RawHTTPRequest{
		Method: in.Method, URL: in.URL, Headers: in.Headers, Body: []byte(in.Body),
		TLSServerName: in.TLSServerName, TimeoutMS: in.TimeoutMS,
		RawWire:               []byte(in.RawWire),
		AllowAmbiguousFraming: allowAmbiguous,
	}
}

const rawWireSchemaDescription = "exact raw HTTP/1.1 request bytes sent verbatim instead of the assembled method/headers/body (url still selects and authorizes the connected host:port). Use for ambiguous Content-Length/Transfer-Encoding framing, duplicate Content-Length, Content-Length different from body length, obfuscated header bytes (tab, \\u000b, \\u000c, spaces before ':') and custom line endings. The raw bytes are never rejected or rewritten for framing."

const allowAmbiguousFramingDescription = "default true: do not reject or rewrite ambiguous structured framing (Content-Length + Transfer-Encoding, duplicate Content-Length, Content-Length different from body length) and preserve whitespace/control obfuscation bytes around header names; set false for strict token validation."

type raceHTTPInput struct {
	Requests      []rawHTTPInput `json:"requests"`
	Single        *rawHTTPInput  `json:"single"`
	Count         int            `json:"count"`
	Mode          string         `json:"mode"`
	Rounds        int            `json:"rounds"`
	BetweenRounds *rawHTTPInput  `json:"between_rounds"`
}

func desyncPartSchema(isCarrier bool) map[string]any {
	props := rawHTTPInputProperties()
	s := map[string]any{"type": "object", "properties": props}
	if isCarrier {
		delete(props, "raw_wire")
		s["required"] = []any{"url"}
	}
	return s
}

func rawHTTPInputProperties() map[string]any {
	return map[string]any{
		"method": map[string]any{"type": "string", "description": "HTTP method (default GET; ignored when raw_wire is set)"},
		"url":    map[string]any{"type": "string", "description": "absolute http:// or https:// URL; selects and authorizes the connected host:port even when raw_wire is set"},
		"headers": map[string]any{
			"type":        "array",
			"description": "ordered raw header lines; casing, order and duplicates are preserved",
			"items": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"name":  map[string]any{"type": "string"},
					"value": map[string]any{"type": "string"},
				},
				"required": []any{"name", "value"},
			},
		},
		"body":                    map[string]any{"type": "string", "description": "raw request body bytes as text"},
		"tls_server_name":         map[string]any{"type": "string", "description": "optional TLS SNI override"},
		"timeout_ms":              map[string]any{"type": "integer", "description": "per-request timeout in milliseconds (default 5000)"},
		"raw_wire":                map[string]any{"type": "string", "description": rawWireSchemaDescription},
		"allow_ambiguous_framing": map[string]any{"type": "boolean", "description": allowAmbiguousFramingDescription},
	}
}

func rawHTTPInputSchema() map[string]any {
	return map[string]any{
		"type":       "object",
		"properties": rawHTTPInputProperties(),
		"required":   []any{"url"},
	}
}

func structuredRawHTTPInputSchema() map[string]any {
	s := rawHTTPInputSchema()
	props := s["properties"].(map[string]any)
	delete(props, "raw_wire")
	return s
}

func wafDifferentialSchema() map[string]any {
	variants := make([]any, 0, len(wire.DefaultWAFVariants))
	for _, v := range wire.DefaultWAFVariants {
		variants = append(variants, v)
	}
	return map[string]any{
		"type": "object",
		"properties": map[string]any{
			"benign_baseline": structuredRawHTTPInputSchema(),
			"blocked_probe":   structuredRawHTTPInputSchema(),
			"variants": map[string]any{
				"type": "array", "maxItems": len(wire.DefaultWAFVariants),
				"description": "optional bounded subset of compiled variants; default all applicable variants (compiled total <= 24)",
				"items":       map[string]any{"type": "string", "enum": variants},
			},
		},
		"required": []any{"benign_baseline", "blocked_probe"},
	}
}

func desyncProbeSchema() map[string]any {
	return map[string]any{
		"type": "object",
		"properties": map[string]any{
			"carrier":  desyncPartSchema(true),
			"smuggled": desyncPartSchema(false),
			"follower": desyncPartSchema(false),
			"smuggled_host": map[string]any{
				"type":        "string",
				"description": "optional Host header forced on the smuggled request (for a candidate_vhosts/internal vhost); the socket remains pinned to carrier.url",
			},
			"variants": map[string]any{
				"type": "array", "maxItems": len(wire.DefaultDesyncVariants),
				"description": "bounded subset of compiled desync variants; default all six",
				"items": map[string]any{"type": "string", "enum": []any{
					wire.DesyncCLTE, wire.DesyncTECL, wire.DesyncTEObfVTab,
					wire.DesyncTEObfTab, wire.DesyncTEObfSpaceCol, wire.DesyncDualCL,
				}},
			},
		},
		"required": []any{"carrier", "smuggled", "follower"},
	}
}

func wireTaskID(ctx context.Context) string {
	if info, ok := SandboxRunInfoFromContext(ctx); ok && strings.TrimSpace(info.TaskID) != "" {
		return strings.TrimSpace(info.TaskID)
	}
	if id := TrafficTaskIDFrom(ctx); id != "" {
		return id
	}
	if ri := RunInfoFrom(ctx); ri.TaskID > 0 {
		return strconv.FormatInt(ri.TaskID, 10)
	}
	return ""
}

func validateWireRequests(ctx context.Context, toolName string, reqs []wire.RawHTTPRequest) error {
	return validateWireRequestsFor(ctx, toolName, toolName, reqs)
}

func validateWireRequestsFor(ctx context.Context, toolName, auditTool string, reqs []wire.RawHTTPRequest) error {
	for i, req := range reqs {
		if strings.TrimSpace(req.URL) == "" {
			return fmt.Errorf("request %d: url is required", i)
		}
		if res := intercept.GateRenderedURL(ctx, toolName, req.URL); res.Code != "" {
			msg := guard.TargetBlockMessage(res)
			if toolName == "RawHTTP" && res.Code == intercept.TargetResolveFailed {
				msg += "\nHint: if this hostname is an internal vhost behind a reverse proxy, keep url pinned to the external target origin and pass the internal hostname via desync_probe.smuggled_host or a Host header in raw_wire."
			}
			return errors.New(msg)
		}
		pol := SandboxEgressPolicy(ctx)
		if pol == nil {
			return fmt.Errorf("sandbox %s blocked: missing task egress policy", toolName)
		}
		if err := sandboxCheckURL(ctx, pol, req.URL, auditTool); err != nil {
			return fmt.Errorf("sandbox %s blocked: %w", toolName, err)
		}
	}
	return nil
}

// wireLoginChecker is implemented by recorders that keep the predefined
// accounts of a task from being locked (traffic/login_guard.go).
type wireLoginChecker interface {
	CheckWireLogins(reqs []traffic.WireExchange, times int) (func(), error)
}

// wireLoginURL returns the URL evaluated by the login guard for a wire request,
// keeping the connected target's scheme and host while preserving any path and
// query carried in a raw request line (including absolute-form targets).
func wireLoginURL(req wire.RawHTTPRequest, head []byte) string {
	return recordingWireURL(req, head)
}

// reserveWireLogins checks and reserves login capacity for requests, each sent
// times times, that could lock a predefined account of the task. The caller
// must call the returned release function after all responses are recorded or
// the send is abandoned.
func reserveWireLogins(ctx context.Context, toolName string, times int, reqs ...wire.RawHTTPRequest) (func(), error) {
	noop := func() {}
	guard, ok := WireRecorderFrom(ctx).(wireLoginChecker)
	if !ok {
		return noop, nil
	}
	sent := make([]traffic.WireExchange, 0, len(reqs))
	for _, req := range reqs {
		head, body, _, err := req.BuildRequest()
		if err != nil {
			continue // refused before it is sent
		}
		sent = append(sent, traffic.WireExchange{TaskID: wireTaskID(ctx), URL: wireLoginURL(req, head), RequestHead: head, RequestBody: body})
	}
	release, err := guard.CheckWireLogins(sent, times)
	if err != nil {
		return noop, fmt.Errorf("%s: %w", toolName, err)
	}
	if release == nil {
		return noop, nil
	}
	return release, nil
}

func wirePolicyDial(ctx context.Context, toolName string) wire.DialContext {
	return wirePolicyDialFor(ctx, toolName, toolName)
}

func wirePolicyDialFor(ctx context.Context, toolName, auditTool string) wire.DialContext {
	_, scoped := intercept.TargetScopeFromContext(ctx)
	proto := panelDialProtocol(auditTool)
	return func(dctx context.Context, network, addr string) (net.Conn, error) {
		host, portStr, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, wire.WrapLocalError(fmt.Errorf("invalid target %q: %w", addr, err))
		}
		port, err := strconv.Atoi(portStr)
		if err != nil || port < 1 || port > 65535 {
			return nil, wire.WrapLocalError(fmt.Errorf("invalid port %q", portStr))
		}
		dctx = inheritSandboxRunInfo(dctx, ctx)
		pol := SandboxEgressPolicy(dctx)
		if pol == nil {
			pol = SandboxEgressPolicy(ctx)
		}
		if pol == nil {
			return nil, wire.WrapLocalError(fmt.Errorf("sandbox %s blocked: missing task egress policy", toolName))
		}
		targetHostPort := net.JoinHostPort(host, strconv.Itoa(port))
		useSandboxProxy := SandboxTaskDialEnabled()

		pinned, err := pol.ResolveAndCheckPort(dctx, host, port)
		if err != nil {
			if useSandboxProxy && errors.Is(err, sandbox.ErrEgressDNS) {
				if _, ctxScoped := intercept.TargetScopeFromContext(dctx); scoped && !ctxScoped {
					_, gateErr := intercept.PinnedDialerVia(toolName, true, nil)(dctx, network, targetHostPort)
					pol.LogDecision(host, port, "", proto, "deny", 0)
					return nil, wire.WrapLocalError(gateErr)
				}
				if !intercept.GateOn(dctx) && pol.AllowsDomainPort(host, port) {
					conn, derr := SandboxTaskDial(dctx, auditTool, network, targetHostPort)
					if derr != nil {
						if errors.Is(derr, sandbox.ErrEgressDenied) {
							return nil, wire.WrapLocalError(fmt.Errorf("sandbox %s blocked: %w", toolName, derr))
						}
						if errors.Is(derr, sandbox.ErrEgressDNS) || errors.Is(derr, sandbox.ErrPanelDialAuth) ||
							errors.Is(derr, sandbox.ErrPanelDialUnavailable) || errors.Is(derr, sandbox.ErrRunnerUnavailable) ||
							errors.Is(derr, sandbox.ErrMissingSandboxContext) || sandbox.TunnelFailed(derr) {
							return nil, wire.WrapLocalError(derr)
						}
					}
					return conn, derr
				}
			}
			ipStr := ""
			if pinned.IsValid() {
				ipStr = pinned.String()
			}
			pol.LogDecision(host, port, ipStr, proto, sandbox.EgressDenyDecision(err), 0)
			return nil, wire.WrapLocalError(fmt.Errorf("sandbox %s blocked: %w", toolName, err))
		}
		dctx = intercept.WithSandboxIdentity(dctx, host, pinned)
		pinnedAddr := net.JoinHostPort(pinned.String(), strconv.Itoa(port))

		if useSandboxProxy {
			// In ARTEX_SANDBOX=required mode with an egress-dial runner, every
			// panel wire dial MUST exit through the task's artex-egress-<id>
			// proxy via authenticated raw-TCP CONNECT (never directly from the
			// panel network namespace). Target gate checks still run first via
			// intercept.PinnedDialerVia, and the gate-approved IP is forwarded
			// in X-Artex-Pinned-IP so artex-egress-<id> connects only to that
			// exact verified address.
			tunnelOpen := func(octx context.Context, netw, dialedAddr string) (net.Conn, error) {
				return SandboxTaskDialPinned(octx, auditTool, netw, targetHostPort, extractPinnedIP(dialedAddr))
			}
			conn, derr := intercept.PinnedDialerVia(toolName, scoped, tunnelOpen)(dctx, network, pinnedAddr)
			if derr != nil {
				if _, blocked := intercept.IsTargetBlocked(derr); blocked {
					pol.LogDecision(host, port, pinned.String(), proto, "deny", 0)
					return nil, wire.WrapLocalError(derr)
				}
				if errors.Is(derr, sandbox.ErrEgressDenied) {
					return nil, wire.WrapLocalError(fmt.Errorf("sandbox %s blocked: %w", toolName, derr))
				}
				if errors.Is(derr, sandbox.ErrEgressDNS) || errors.Is(derr, sandbox.ErrPanelDialAuth) ||
					errors.Is(derr, sandbox.ErrPanelDialUnavailable) || errors.Is(derr, sandbox.ErrRunnerUnavailable) ||
					errors.Is(derr, sandbox.ErrMissingSandboxContext) || sandbox.TunnelFailed(derr) {
					return nil, wire.WrapLocalError(derr)
				}
				return nil, derr
			}
			return conn, nil
		}

		gateDial := intercept.PinnedDialer(toolName, scoped)
		if proxy := WireUpstreamProxyFrom(dctx); proxy != "" {
			open, err := traffic.ProxyDialer(proxy)
			if err != nil {
				return nil, wire.WrapLocalError(fmt.Errorf("sandbox %s blocked: invalid global egress proxy", toolName))
			}
			// The operator's Global Proxy is the route for target traffic.
			// Resolve and pin the target first, then open that exact address
			// through the proxy so the proxy never resolves the name itself.
			gateDial = intercept.PinnedDialerVia(toolName, scoped, open)
		}
		conn, derr := gateDial(dctx, network, pinnedAddr)
		if derr != nil {
			decision := sandbox.EgressDecisionError
			if _, blocked := intercept.IsTargetBlocked(derr); blocked {
				decision = "deny"
			} else if dctx.Err() != nil {
				decision = sandbox.EgressDecisionCancelled
			}
			pol.LogDecision(host, port, pinned.String(), proto, decision, 0)
			return nil, derr
		}
		return wrapAuditedPanelConn(conn, pol, host, port, pinned.String(), proto), nil
	}
}

func wireErrString(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

func rawHTTPHostMismatchHint(err error) string {
	if err == nil {
		return ""
	}
	msg := err.Error()
	if strings.Contains(msg, "does not match URL host") {
		msg += "\nHint: for vhost or smuggling probes with a different Host header, use raw_wire or desync_probe (keep url pinned to the external target origin and pass the vhost in smuggled_host or raw_wire)."
	}
	return msg
}

func rawWireMethodFromHead(head []byte) string {
	line := head
	for i, b := range head {
		if b == '\r' || b == '\n' {
			line = head[:i]
			break
		}
	}
	fields := strings.Fields(string(line))
	if len(fields) == 0 {
		return ""
	}
	return fields[0]
}

// recordingWireURL keeps the recorded route aligned with the actual raw
// request target while the authorized URL supplies only scheme and host.
func recordingWireURL(req wire.RawHTTPRequest, head []byte) string {
	if len(req.RawWire) == 0 {
		return req.URL
	}
	line := head
	for i, b := range head {
		if b == '\r' || b == '\n' {
			line = head[:i]
			break
		}
	}
	fields := strings.Fields(string(line))
	if len(fields) < 2 {
		return req.URL
	}
	target := fields[1]
	ref, err := url.ParseRequestURI(target)
	if err != nil {
		return req.URL
	}
	switch {
	case strings.HasPrefix(target, "/") && !ref.IsAbs() && ref.Host == "":
	case (strings.EqualFold(ref.Scheme, "http") || strings.EqualFold(ref.Scheme, "https")) && ref.Host != "" && (ref.Path != "" || ref.RawQuery != ""):
	default:
		return req.URL
	}
	base, err := url.Parse(req.URL)
	if err != nil || base.Scheme == "" || base.Host == "" {
		return req.URL
	}
	base.Path = ref.Path
	base.RawPath = ref.RawPath
	base.RawQuery = ref.RawQuery
	base.Fragment = ""
	return base.String()
}

func recordWireExchange(ctx context.Context, req wire.RawHTTPRequest, res wire.RawHTTPResult, failure string, policyStart ...*db.ConstraintPolicySnapshot) (string, error) {
	rec := WireRecorderFrom(ctx)
	if rec == nil {
		return "", errors.New("wire recorder is not configured for this run")
	}
	var startSnap *db.ConstraintPolicySnapshot
	if len(policyStart) > 0 {
		startSnap = policyStart[0]
	}
	head, body := res.RequestHead, res.RequestBody
	if len(head) == 0 {
		h, b, _, err := req.BuildRequest()
		if err != nil {
			return "", err
		}
		head, body = h, b
	}
	method := ""
	if len(req.RawWire) > 0 && len(head) > 0 {
		method = rawWireMethodFromHead(head)
	}
	if method == "" {
		method = strings.TrimSpace(req.Method)
	}
	if method == "" {
		method = "GET"
	}
	wireErr := strings.TrimSpace(res.Error)
	if wireErr == "" {
		wireErr = strings.TrimSpace(failure)
	}
	if wireErr == "" && res.Truncated {
		wireErr = "response truncated"
	}
	incomplete := res.Truncated || wireErr != ""
	return rec.RecordWireExchange(traffic.WireExchange{
		TaskID:       wireTaskID(ctx),
		PolicyStart:  startSnap,
		IntentID:     RunInfoFrom(ctx).IntentID,
		Method:       method,
		URL:          wireLoginURL(req, head),
		Status:       res.StatusCode,
		RequestHead:  append([]byte(nil), head...),
		RequestBody:  append([]byte(nil), body...),
		ResponseHead: append([]byte(nil), res.ResponseHead...),
		ResponseBody: append([]byte(nil), res.ResponseBody...),
		DurationMS:   res.DurationMS,
		Incomplete:   incomplete,
		Error:        wireErr,
	})
}

func rawHTTPResponseSummary(r wire.RawHTTPResult, id string) map[string]any {
	m := map[string]any{
		"status":      r.StatusCode,
		"status_line": r.StatusLine,
		"headers":     r.Headers,
		"body":        string(r.Body),
		"duration_ms": r.DurationMS,
		"truncated":   r.Truncated,
	}
	if r.RequestBytesSent > 0 {
		m["request_bytes_sent"] = r.RequestBytesSent
	}
	if r.MaybeSent {
		m["maybe_sent"] = true
	}
	if id != "" {
		m["exchange_id"] = id
	}
	return m
}

func wireJSONResult(out map[string]any, incomplete bool) actool.Result {
	b, _ := json.Marshal(out)
	if incomplete {
		return actool.Errorf(string(b))
	}
	return actool.Text(string(b))
}

func (t *ToolSet) rawHTTPTool() actool.CoreTool {
	return actool.Build(actool.Spec{
		Name: "RawHTTP",
		Description: "Send 1..4 raw HTTP/1.1 requests without net/http normalization: header order, casing, duplicates " +
			"(including duplicate Content-Length / Transfer-Encoding), ambiguous framing and exact body bytes are preserved. " +
			"Use raw_wire for exact request bytes: they are never rejected or rewritten for framing, duplicate Content-Length, " +
			"obfuscated header bytes (tab, \\u000b, \\u000c, spaces before ':') or custom line endings; url still selects and " +
			"authorizes the connected host:port, and the raw bytes may carry any Host header for vhost/smuggling tests. " +
			"Pass requests (1..4) to send a sequence back-to-back on one TCP/TLS connection (pipelining / keep-alive) and " +
			"read the responses in order from that socket; for response-queue desync or internal vhost routing, send an ambiguous/obfuscated framing carrier followed by a normal witness request on the same socket, independent of other clients' traffic. " +
			"Alternatively pass desync_probe {carrier, smuggled, follower, smuggled_host, variants} to compile bounded HTTP/1.1 framing variants (cl_te, te_cl, te_obf_vtab, te_obf_tab, te_obf_space_colon, dual_cl) in Go, establish follower baseline on a clean connection, send carrier+smuggled then follower on one keep-alive socket pinned to carrier's URL, and report status/headers/skeleton deviations. Arbitrary Host headers (including non-DNS internal vhosts) are accepted on all three requests without changing the pinned socket; set smuggled_host when a candidate_vhosts internal host is present to force the smuggled Host header, and prefer a carrier route not held by a concurrent login mutation lease; every response is recorded in task traffic. " +
			"Also pass waf_differential {benign_baseline, blocked_probe, variants} when a WAF keeps blocking a request with 403/406: Go compiles at most 24 deterministic RFC-conformant variants of blocked_probe (form-body charset ibm037/ibm500/utf-16be/utf-16le and Content-Type parameters, JSON \\uXXXX escapes on sensitive keys/values, legal chunked splitting/extensions without CL/TE disagreement, multipart quoted boundary and Content-Disposition case/OWS, query/body HPP duplication with benign value first/last), sends benign_baseline and blocked_probe as calibration then each variant on its own pinned connection, and reports matches_blocked/matches_benign plus bypass_candidates. Both URLs must share the same scheme://host:port and go through the task egress policy. Otherwise one request is sent. Follows no redirects and never uses " +
			"the recording proxy; when the operator configured a Global Proxy, the validated target address is reached through " +
			"that proxy. Validates every target through the task egress policy and records each raw request/response in task " +
			"traffic; returns status/exchange_id/response for a single request or per-response summaries for a sequence.",
		Schema: func() map[string]any {
			props := rawHTTPInputProperties()
			props["requests"] = map[string]any{
				"type": "array", "maxItems": wire.MaxRawSequence,
				"description": "1..4 raw requests sent back-to-back on one TCP/TLS connection (all must share scheme://host:port); responses are read in order from that socket. Alternative to the top-level single-request fields.",
				"items":       rawHTTPInputSchema(),
			}
			props["desync_probe"] = desyncProbeSchema()
			props["waf_differential"] = wafDifferentialSchema()
			return map[string]any{"type": "object", "properties": props}
		}(),
		ReadOnly: func(json.RawMessage) bool { return false },
		Permissions: func(context.Context, json.RawMessage, permission.Context) permission.Decision {
			return permission.Allowed()
		},
		Run: func(ctx context.Context, input json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			var in rawHTTPInput
			if err := json.Unmarshal(input, &in); err != nil {
				return actool.Errorf("invalid RawHTTP input: " + err.Error()), nil
			}
			in.passTimeoutOn() // AutoAR
			desyncActive := !in.DesyncProbe.isPlaceholder()
			wafActive := !in.WAFDifferential.isPlaceholder()
			requestsActive := rawHTTPRequestsActive(in.Requests)
			topLevelActive := !in.isPlaceholder()
			if desyncActive {
				if requestsActive || wafActive || topLevelActive {
					return actool.Errorf("RawHTTP: pass either desync_probe or the top-level single/sequence fields, not both"), nil
				}
				return runRawHTTPDesync(ctx, input, in.DesyncProbe)
			}
			if wafActive {
				if requestsActive || topLevelActive {
					return actool.Errorf("RawHTTP: pass either waf_differential or the top-level single/sequence fields, not both"), nil
				}
				return runRawHTTPWAF(ctx, input, in.WAFDifferential)
			}
			if requestsActive {
				if topLevelActive {
					return actool.Errorf("RawHTTP: pass either requests or the top-level single-request fields, not both"), nil
				}
				if len(in.Requests) > wire.MaxRawSequence {
					return actool.Errorf(fmt.Sprintf("RawHTTP requests must contain 1..%d requests, got %d", wire.MaxRawSequence, len(in.Requests))), nil
				}
				reqs := make([]wire.RawHTTPRequest, 0, len(in.Requests))
				for i, r := range in.Requests {
					if rawHTTPInputHasNestedModes(&r) {
						return actool.Errorf(fmt.Sprintf("RawHTTP requests[%d] must be a leaf request (nested requests, desync_probe or waf_differential are not executed)", i)), nil
					}
					reqs = append(reqs, r.toRequest())
				}
				if err := validateWireRequests(ctx, "RawHTTP", reqs); err != nil {
					return actool.Errorf(err.Error()), nil
				}
				if WireRecorderFrom(ctx) == nil {
					return actool.Errorf("RawHTTP requires task traffic recording"), nil
				}
				if err := wire.ValidateRawSequence(reqs); err != nil {
					return actool.Errorf(rawHTTPHostMismatchHint(err)), nil
				}
				releaseLogins, err := reserveWireLogins(ctx, "RawHTTP", 1, reqs...)
				if err != nil {
					return actool.Errorf(err.Error()), nil
				}
				defer releaseLogins()
				// Lease acquisition happens only after input, shape, target,
				// egress and wire-sequence validation, so a rejected sequence
				// holds no lease.
				if err := intercept.CheckStatefulTool(ctx, "RawHTTP", input, "", ""); err != nil {
					return actool.Errorf(err.Error()), nil
				}
				stopHeartbeat := intercept.StartStatefulHeartbeat(ctx)
				defer stopHeartbeat()
				check := func() error {
					return intercept.CheckStatefulTool(ctx, "RawHTTP", input, "", "")
				}
				for i := range reqs {
					reqs[i].SendCheck = check
				}
				policyStart := captureWirePolicyStart(ctx)
				results, err := wire.DoRawHTTPSequence(ctx, reqs, wirePolicyDial(ctx, "RawHTTP"))
				if err != nil && len(results) == 0 {
					if !wire.IsLocalError(err) {
						notifyWireTransportError(ctx, reqs[0])
					}
					return actool.Errorf(err.Error()), nil
				}
				if err != nil {
					// Write failure on the shared connection: one transport
					// failure for the attempted target, not one per request.
					notifyWireTransportError(ctx, reqs[0])
				}
				summaries := make([]map[string]any, 0, len(results))
				exchangeIDs := make([]string, 0, len(results))
				incomplete := err != nil
				notifiedTransport := map[string]bool{}
				for i := range results {
					r := &results[i]
					failure := strings.TrimSpace(wireErrString(err))
					if failure == "" {
						failure = strings.TrimSpace(r.Error)
					}
					if err == nil && len(r.ResponseHead) == 0 && r.TransportError {
						key := wireRequestMethod(reqs[i]) + " " + reqs[i].URL
						if !notifiedTransport[key] {
							notifiedTransport[key] = true
							notifyWireTransportError(ctx, reqs[i])
						}
					}
					recErr := ""
					if len(r.ResponseHead) > 0 && r.StatusCode > 0 {
						id, rerr := recordWireExchange(ctx, reqs[i], *r, failure, policyStart)
						if rerr != nil {
							recErr = rerr.Error()
							incomplete = true
						} else {
							r.ExchangeID = id
							exchangeIDs = append(exchangeIDs, id)
						}
					}
					if r.Error != "" || r.Truncated || recErr != "" {
						incomplete = true
					}
					sm := rawHTTPResponseSummary(*r, r.ExchangeID)
					sm["index"] = i
					if r.Error != "" {
						sm["error"] = r.Error
					} else if failure != "" && len(r.ResponseHead) == 0 {
						sm["error"] = failure
					}
					if recErr != "" {
						sm["recording_error"] = recErr
					}
					summaries = append(summaries, sm)
				}
				out := map[string]any{
					"count":        len(results),
					"responses":    summaries,
					"exchange_ids": exchangeIDs,
				}
				if err != nil {
					out["error"] = err.Error()
				}
				return wireJSONResult(out, incomplete), nil
			}
			req := in.toRequest()
			if err := validateWireRequests(ctx, "RawHTTP", []wire.RawHTTPRequest{req}); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if WireRecorderFrom(ctx) == nil {
				return actool.Errorf("RawHTTP requires task traffic recording"), nil
			}
			if err := wire.ValidateRawSequence([]wire.RawHTTPRequest{req}); err != nil {
				return actool.Errorf(rawHTTPHostMismatchHint(err)), nil
			}
			releaseLogins, err := reserveWireLogins(ctx, "RawHTTP", 1, req)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			defer releaseLogins()
			// Lease acquisition happens only after input, target and egress
			// validation, so a rejected call never holds the host mutex lease.
			if err := intercept.CheckStatefulTool(ctx, "RawHTTP", input, "", ""); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			stopHeartbeat := intercept.StartStatefulHeartbeat(ctx)
			defer stopHeartbeat()
			req.SendCheck = func() error {
				return intercept.CheckStatefulTool(ctx, "RawHTTP", input, "", "")
			}
			policyStart := captureWirePolicyStart(ctx)
			res, err := wire.DoRawHTTP(ctx, req, wirePolicyDial(ctx, "RawHTTP"))
			if err != nil && len(res.RequestHead) == 0 {
				if res.TransportError {
					notifyWireTransportError(ctx, req)
				}
				return actool.Errorf(err.Error()), nil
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
			var id string
			var rerr error
			if len(res.ResponseHead) > 0 && res.StatusCode > 0 {
				id, rerr = recordWireExchange(ctx, req, res, failure, policyStart)
				if rerr == nil {
					res.ExchangeID = id
				}
			}
			out := rawHTTPResponseSummary(res, id)
			if rerr != nil {
				out["recording_error"] = rerr.Error()
			}
			if err != nil {
				msg := err.Error()
				if res.Error != "" {
					msg = res.Error
				}
				out["error"] = msg
			}
			// Keep the diagnostic JSON, but mark failed/incomplete reads
			// as errors so the post-tool baseline hook never credits a
			// host with a completed read that did not happen.
			return wireJSONResult(out, err != nil || res.Truncated || res.Error != ""), nil
		},
	})
}

func runRawHTTPWAF(ctx context.Context, input json.RawMessage, wd *wafDifferentialInput) (actool.Result, error) {
	if wd == nil || wd.BenignBaseline == nil || wd.BlockedProbe == nil {
		return actool.Errorf("RawHTTP waf_differential requires benign_baseline and blocked_probe"), nil
	}
	if rawHTTPInputHasNestedModes(wd.BenignBaseline) || rawHTTPInputHasNestedModes(wd.BlockedProbe) {
		return actool.Errorf("RawHTTP waf_differential benign_baseline and blocked_probe must be leaf requests (no requests, desync_probe or waf_differential fields)"), nil
	}
	baseline := wd.BenignBaseline.toRequest()
	blocked := wd.BlockedProbe.toRequest()
	if strings.TrimSpace(baseline.URL) == "" {
		return actool.Errorf("RawHTTP waf_differential benign_baseline url is required"), nil
	}
	if strings.TrimSpace(blocked.URL) == "" {
		return actool.Errorf("RawHTTP waf_differential blocked_probe url is required"), nil
	}
	if err := validateWireRequestsFor(ctx, "RawHTTP", "waf_differential", []wire.RawHTTPRequest{baseline, blocked}); err != nil {
		return actool.Errorf(err.Error()), nil
	}
	if WireRecorderFrom(ctx) == nil {
		return actool.Errorf("RawHTTP requires task traffic recording"), nil
	}
	probe := wire.WAFDifferentialRequest{
		BenignBaseline: baseline,
		BlockedProbe:   blocked,
		Variants:       append([]string(nil), wd.Variants...),
	}
	compiled, err := wire.CompileWAFDifferential(probe)
	if err != nil {
		return actool.Errorf(err.Error()), nil
	}
	planned := make([]wire.RawHTTPRequest, 0, 2+len(compiled))
	planned = append(planned, baseline)
	for range 1 + len(compiled) {
		planned = append(planned, blocked)
	}
	releaseLogins, err := reserveWireLogins(ctx, "RawHTTP", 1, planned...)
	if err != nil {
		return actool.Errorf(err.Error()), nil
	}
	defer releaseLogins()
	if err := intercept.CheckStatefulTool(ctx, "RawHTTP", input, "", ""); err != nil {
		return actool.Errorf(err.Error()), nil
	}
	stopHeartbeat := intercept.StartStatefulHeartbeat(ctx)
	defer stopHeartbeat()
	probe.SendCheck = func() error {
		return intercept.CheckStatefulTool(ctx, "RawHTTP", input, "", "")
	}
	policyStart := captureWirePolicyStart(ctx)
	res, runErr := wire.WAFDifferential(ctx, probe, wirePolicyDialFor(ctx, "RawHTTP", "waf_differential"))

	exchangeIDs := []string{}
	var recordingErrors []string
	recordRaw := func(label, baseURL string, r wire.RawHTTPResult, fallbackErr string) string {
		if len(r.ResponseHead) == 0 || r.StatusCode == 0 {
			return ""
		}
		raw := append(append([]byte(nil), r.RequestHead...), r.RequestBody...)
		rawReq := wire.RawHTTPRequest{URL: baseURL, RawWire: raw}
		failure := r.Error
		if failure == "" {
			failure = fallbackErr
		}
		id, rerr := recordWireExchange(ctx, rawReq, r, failure, policyStart)
		if rerr != nil {
			recordingErrors = append(recordingErrors, fmt.Sprintf("%s: %v", label, rerr))
			return ""
		}
		exchangeIDs = append(exchangeIDs, id)
		return id
	}
	notifiedTransport := map[string]bool{}
	notifyTransport := func(req wire.RawHTTPRequest, r wire.RawHTTPResult) {
		if !r.TransportError {
			return
		}
		key := wireRequestMethod(req) + " " + req.URL
		if notifiedTransport[key] {
			return
		}
		notifiedTransport[key] = true
		notifyWireTransportError(ctx, req)
	}
	summary := func(r wire.RawHTTPResult, id string) map[string]any {
		m := rawHTTPResponseSummary(r, id)
		if r.Error != "" {
			m["error"] = r.Error
		}
		return m
	}

	baselineID := recordRaw("benign_baseline", baseline.URL, res.BenignBaseline, "")
	blockedID := recordRaw("blocked_probe", blocked.URL, res.BlockedProbe, "")
	notifyTransport(baseline, res.BenignBaseline)
	notifyTransport(blocked, res.BlockedProbe)
	out := map[string]any{
		"baseline":          summary(res.BenignBaseline, baselineID),
		"blocked_probe":     summary(res.BlockedProbe, blockedID),
		"variants":          []map[string]any{},
		"bypass_candidates": res.BypassCandidates,
	}
	if out["bypass_candidates"] == nil {
		out["bypass_candidates"] = []string{}
	}
	if res.Aborted != "" {
		out["aborted"] = res.Aborted
	}
	incomplete := runErr != nil || res.BenignBaseline.Truncated || res.BenignBaseline.Error != "" ||
		res.BlockedProbe.Truncated || res.BlockedProbe.Error != ""
	var variants []map[string]any
	for i := range res.Variants {
		vr := &res.Variants[i]
		entry := map[string]any{
			"variant": vr.Variant, "category": vr.Category, "status": vr.StatusCode,
			"status_line": vr.StatusLine, "matches_blocked": vr.MatchesBlocked,
			"matches_benign": vr.MatchesBenign, "bypass_candidate": vr.BypassCandidate,
			"truncated": vr.Truncated,
		}
		if vr.Skeleton != "" {
			entry["skeleton"] = vr.Skeleton
		}
		if vr.HeaderFP != "" {
			entry["header_fp"] = vr.HeaderFP
		}
		if vr.Response != nil {
			r := *vr.Response
			entry["headers"] = r.Headers
			entry["body"] = string(r.Body)
			entry["duration_ms"] = r.DurationMS
			if r.RequestBytesSent > 0 {
				entry["request_bytes_sent"] = r.RequestBytesSent
			}
			if r.MaybeSent {
				entry["maybe_sent"] = true
			}
			if !r.Truncated {
				entry["truncated"] = r.Truncated
			}
			notifyTransport(vr.Request, r)
			if id := recordRaw(vr.Variant, vr.Request.URL, r, vr.Error); id != "" {
				entry["exchange_id"] = id
			}
			if vr.Truncated || r.Error != "" || r.Truncated || vr.Error != "" || r.TransportError {
				incomplete = true
			}
		} else if vr.Error != "" {
			incomplete = true
		}
		if vr.Error != "" {
			entry["error"] = vr.Error
		}
		variants = append(variants, entry)
	}
	out["variants"] = variants
	out["exchange_ids"] = exchangeIDs
	if runErr != nil {
		out["error"] = runErr.Error()
	}
	if len(recordingErrors) > 0 {
		out["recording_errors"] = recordingErrors
		incomplete = true
	}
	return wireJSONResult(out, incomplete), nil
}

func runRawHTTPDesync(ctx context.Context, input json.RawMessage, dp *desyncProbeInput) (actool.Result, error) {
	if dp == nil || dp.Carrier == nil || dp.Smuggled == nil || dp.Follower == nil {
		return actool.Errorf("RawHTTP desync_probe requires carrier, smuggled and follower"), nil
	}
	if rawHTTPInputHasNestedModes(dp.Carrier) || rawHTTPInputHasNestedModes(dp.Smuggled) || rawHTTPInputHasNestedModes(dp.Follower) {
		return actool.Errorf("RawHTTP desync_probe carrier, smuggled and follower must be leaf requests (nested requests, desync_probe or waf_differential are not executed)"), nil
	}
	carrier := dp.Carrier.toRequest()
	smuggled := dp.Smuggled.toRequest()
	follower := dp.Follower.toRequest()
	if strings.TrimSpace(carrier.URL) == "" {
		return actool.Errorf("RawHTTP desync_probe carrier url is required"), nil
	}
	if err := validateWireRequestsFor(ctx, "RawHTTP", "desync_probe", []wire.RawHTTPRequest{carrier}); err != nil {
		return actool.Errorf(err.Error()), nil
	}
	if WireRecorderFrom(ctx) == nil {
		return actool.Errorf("RawHTTP requires task traffic recording"), nil
	}
	probe := wire.DesyncProbeRequest{Carrier: carrier, Smuggled: smuggled, Follower: follower, SmuggledHost: dp.SmuggledHost, Variants: dp.Variants}
	compiled, err := wire.CompileDesyncProbe(probe)
	if err != nil {
		return actool.Errorf(err.Error()), nil
	}
	carrierNorm := carrier
	carrierNorm.AllowArbitraryHost = true
	carrierNorm.AllowAmbiguousFraming = true
	smuggledNorm := wire.RawHTTPRequest{URL: carrier.URL, RawWire: compiled[0].SmuggledWire}
	followerNorm := wire.RawHTTPRequest{URL: carrier.URL, RawWire: compiled[0].FollowerWire}
	planned := make([]wire.RawHTTPRequest, 0, 1+3*len(compiled))
	planned = append(planned, followerNorm)
	for range len(compiled) {
		planned = append(planned, carrierNorm, smuggledNorm, followerNorm)
	}
	releaseLogins, err := reserveWireLogins(ctx, "RawHTTP", 1, planned...)
	if err != nil {
		return actool.Errorf(err.Error()), nil
	}
	defer releaseLogins()
	if err := intercept.CheckStatefulTool(ctx, "RawHTTP", input, "", ""); err != nil {
		return actool.Errorf(err.Error()), nil
	}
	stopHeartbeat := intercept.StartStatefulHeartbeat(ctx)
	defer stopHeartbeat()
	check := func() error { return intercept.CheckStatefulTool(ctx, "RawHTTP", input, "", "") }
	probe.SendCheck = check
	policyStart := captureWirePolicyStart(ctx)
	res, err := wire.DesyncProbe(ctx, probe, wirePolicyDialFor(ctx, "RawHTTP", "desync_probe"))
	if err != nil && len(res.Variants) == 0 && len(res.Baseline.ResponseHead) == 0 {
		if res.Baseline.TransportError {
			notifyWireTransportError(ctx, carrier)
		}
		if res.Baseline.MaybeSent {
			out := map[string]any{
				"error":      err.Error(),
				"maybe_sent": true,
			}
			if res.Baseline.RequestBytesSent > 0 {
				out["request_bytes_sent"] = res.Baseline.RequestBytesSent
			}
			b, _ := json.Marshal(out)
			return actool.Errorf(string(b)), nil
		}
		return actool.Errorf(err.Error()), nil
	}
	exchangeIDs := []string{}
	var recordingErrors []string
	recordRaw := func(label string, raw []byte, r wire.RawHTTPResult, fallbackErr string) string {
		if len(r.ResponseHead) == 0 || r.StatusCode == 0 {
			return ""
		}
		rawReq := wire.RawHTTPRequest{URL: carrier.URL, RawWire: raw}
		failure := r.Error
		if failure == "" {
			failure = fallbackErr
		}
		id, rerr := recordWireExchange(ctx, rawReq, r, failure, policyStart)
		if rerr != nil {
			recordingErrors = append(recordingErrors, fmt.Sprintf("%s: %v", label, rerr))
			return ""
		}
		exchangeIDs = append(exchangeIDs, id)
		return id
	}
	baselineRaw := append(append([]byte(nil), res.Baseline.RequestHead...), res.Baseline.RequestBody...)
	baselineID := recordRaw("baseline", baselineRaw, res.Baseline, errString(err))
	baselineSummary := map[string]any{
		"status": res.Baseline.StatusCode, "status_line": res.Baseline.StatusLine, "headers": res.Baseline.Headers,
		"body": string(res.Baseline.Body), "duration_ms": res.Baseline.DurationMS, "truncated": res.Baseline.Truncated,
	}
	if baselineID != "" {
		baselineSummary["exchange_id"] = baselineID
	}
	if res.Baseline.Error != "" {
		baselineSummary["error"] = res.Baseline.Error
	}
	incomplete := err != nil || res.Baseline.Truncated || res.Baseline.Error != ""
	notifiedTransport := false
	var variants []map[string]any
	for _, vr := range res.Variants {
		entry := map[string]any{
			"variant": vr.Variant, "baseline_match": vr.BaselineMatch, "status_changed": vr.StatusChanged,
			"headers_changed": vr.HeadersChanged, "skeleton_changed": vr.SkeletonChanged,
			"response_count": vr.ResponseCount, "follower_status": vr.FollowerStatus,
			"follower_skeleton": vr.FollowerSkeleton, "follower_header_fp": vr.FollowerHeaderFP,
		}
		if vr.Deviation != "" {
			entry["deviation"] = vr.Deviation
		}
		if vr.Error != "" {
			entry["error"] = vr.Error
			incomplete = true
		}
		if vr.TransportError {
			incomplete = true
			if !notifiedTransport {
				notifiedTransport = true
				notifyWireTransportError(ctx, carrier)
			}
		}
		if vr.CarrierResponse != nil {
			raw := append(append([]byte(nil), vr.CarrierResponse.RequestHead...), vr.CarrierResponse.RequestBody...)
			if id := recordRaw(vr.Variant+"/carrier", raw, *vr.CarrierResponse, vr.Error); id != "" {
				entry["carrier_exchange_id"] = id
			}
		}
		if vr.SmuggledResponse != nil {
			raw := append(append([]byte(nil), vr.SmuggledResponse.RequestHead...), vr.SmuggledResponse.RequestBody...)
			if id := recordRaw(vr.Variant+"/smuggled", raw, *vr.SmuggledResponse, vr.Error); id != "" {
				entry["smuggled_exchange_id"] = id
			}
		}
		if vr.FollowerResponse != nil {
			raw := append(append([]byte(nil), vr.FollowerResponse.RequestHead...), vr.FollowerResponse.RequestBody...)
			if id := recordRaw(vr.Variant+"/follower", raw, *vr.FollowerResponse, vr.Error); id != "" {
				entry["follower_exchange_id"] = id
			}
		}
		if vr.CarrierResponse != nil && (vr.CarrierResponse.Truncated || vr.CarrierResponse.Error != "") {
			incomplete = true
		}
		if vr.SmuggledResponse != nil && (vr.SmuggledResponse.Truncated || vr.SmuggledResponse.Error != "") {
			incomplete = true
		}
		if vr.FollowerResponse != nil && (vr.FollowerResponse.Truncated || vr.FollowerResponse.Error != "") {
			incomplete = true
		}
		variants = append(variants, entry)
	}
	out := map[string]any{"baseline": baselineSummary, "variants": variants, "exchange_ids": exchangeIDs}
	if err != nil {
		out["error"] = err.Error()
	}
	if len(recordingErrors) > 0 {
		out["recording_errors"] = recordingErrors
		incomplete = true
	}
	return wireJSONResult(out, incomplete), nil
}

func errString(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

func (t *ToolSet) raceHTTPTool() actool.CoreTool {
	raw := rawHTTPInputSchema()
	return actool.Build(actool.Spec{
		Name: "RaceHTTP",
		Description: "Release 2..32 raw HTTP requests together after shared setup. last_byte_h1 pre-connects one socket per " +
			"request (TCP_NODELAY + TLS), writes every byte except the last, waits at a barrier and sends the final byte of " +
			"all requests together; requests may target different endpoints/origins and may carry different Cookie/Authorization headers. " +
			"h2_single_packet sends all requests as HTTP/2 streams on one TLS/H2 connection, initial frames without END_STREAM and final END_STREAM frames in one write; " +
			"h2_single_packet requires one scheme://host:port and equal timeout_ms (raw_wire is accepted only in last_byte_h1 mode). " +
			"Use rounds (1..25, default 1) to repeat the barrier and optional between_rounds (one sequential request on a clean connection between barriers) to reset or switch session state; total wire requests per call are capped at 256. " +
			"The result groups responses by (status, skeleton, header_fp, set_cookie_names) with count, temporal dispersion and exemplar exchange_ids, putting minority/atypical buckets first. " +
			"Use when a session, authentication, balance or authorization state is written and checked in non-atomic steps (TOCTOU/race), " +
			"or whenever concurrent requests must be released together: do NOT emulate a race with sequential curl or Python/Bash threads. " +
			"For a short asymmetric read/write race, use an asymmetric fan-out in one requests call (for example 1-3 mutating requests plus 10-20 concurrent reads on the same barrier, up to 32), and re-establish or verify a valid session between bursts when a write alters session state. " +
			"Example (same-session illustrative): {\"requests\":[{\"method\":\"GET\",\"url\":\"http://host:port/state\",\"headers\":[{\"name\":\"Cookie\",\"value\":\"session=...\"}]},{\"method\":\"POST\",\"url\":\"http://host:port/action\",\"headers\":[{\"name\":\"Cookie\",\"value\":\"session=...\"}],\"body\":\"...\"}],\"mode\":\"last_byte_h1\"}. " +
			"Follows no redirects, never uses the " +
			"recording proxy; when the operator configured a Global Proxy, the validated target addresses are reached through " +
			"that proxy. Validates every request through the task egress policy, records each exchange in task traffic and " +
			"returns a compact status/header/time summary.",
		Schema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"requests": map[string]any{
					"type": "array", "minItems": 2, "maxItems": 32,
					"description": "2..32 distinct raw requests released on one barrier",
					"items":       raw,
				},
				"single": map[string]any{
					"type":        "object",
					"description": "one raw request copied count times",
					"properties":  raw["properties"],
					"required":    raw["required"],
				},
				"count": map[string]any{"type": "integer", "minimum": 2, "maximum": 32, "description": "number of identical requests when single is used"},
				"mode": map[string]any{
					"type": "string", "enum": []any{wire.ModeLastByteH1, wire.ModeH2SinglePacket},
					"description": "synchronization mode (default last_byte_h1)",
				},
				"rounds": map[string]any{
					"type": "integer", "minimum": 1, "maximum": wire.MaxRaceRounds,
					"description": "number of barriers (1..25, default 1); total requests including between_rounds are capped at 256",
				},
				"between_rounds": map[string]any{
					"type":        "object",
					"description": "optional sequential request on a clean connection between consecutive barriers (requires rounds >= 2) to reset or switch session state",
					"properties":  raw["properties"],
					"required":    raw["required"],
				},
			},
		},
		ReadOnly: func(json.RawMessage) bool { return false },
		Permissions: func(context.Context, json.RawMessage, permission.Context) permission.Decision {
			return permission.Allowed()
		},
		Run: func(ctx context.Context, input json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			var in raceHTTPInput
			if err := json.Unmarshal(input, &in); err != nil {
				return actool.Errorf("invalid RaceHTTP input: " + err.Error()), nil
			}
			rounds := in.Rounds
			if rounds == 0 {
				rounds = 1
			}
			if rounds < 1 || rounds > wire.MaxRaceRounds {
				return actool.Errorf(fmt.Sprintf("RaceHTTP rounds must be 1..%d, got %d", wire.MaxRaceRounds, rounds)), nil
			}
			if in.BetweenRounds != nil && rounds < 2 {
				return actool.Errorf("RaceHTTP between_rounds requires rounds >= 2"), nil
			}
			rr := wire.RaceHTTPRequest{Count: in.Count, Mode: in.Mode, Rounds: rounds}
			for i, r := range in.Requests {
				if rawHTTPInputHasNestedModes(&r) {
					return actool.Errorf(fmt.Sprintf("RaceHTTP requests[%d] must be a leaf request (nested requests, desync_probe or waf_differential are not executed)", i)), nil
				}
				rr.Requests = append(rr.Requests, r.toRequest())
			}
			if in.Single != nil {
				if rawHTTPInputHasNestedModes(in.Single) {
					return actool.Errorf("RaceHTTP single must be a leaf request (nested requests, desync_probe or waf_differential are not executed)"), nil
				}
				s := in.Single.toRequest()
				rr.Single = &s
			}
			var betweenReq *wire.RawHTTPRequest
			if in.BetweenRounds != nil {
				if rawHTTPInputHasNestedModes(in.BetweenRounds) {
					return actool.Errorf("RaceHTTP between_rounds must be a leaf request (nested requests, desync_probe or waf_differential are not executed)"), nil
				}
				b := in.BetweenRounds.toRequest()
				betweenReq = &b
				rr.BetweenRounds = betweenReq
			}
			reqs, err := wire.ExpandRaceRequests(rr)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			totalRequests := rounds * len(reqs)
			if betweenReq != nil {
				totalRequests += rounds - 1
			}
			if totalRequests > wire.MaxRaceTotalRequests {
				return actool.Errorf(fmt.Sprintf("RaceHTTP total requests (%d rounds x %d + between) exceed %d", rounds, len(reqs), wire.MaxRaceTotalRequests)), nil
			}
			if err := validateWireRequests(ctx, "RaceHTTP", reqs); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if betweenReq != nil {
				if err := validateWireRequests(ctx, "RaceHTTP", []wire.RawHTTPRequest{*betweenReq}); err != nil {
					return actool.Errorf("RaceHTTP between_rounds: " + err.Error()), nil
				}
			}
			if WireRecorderFrom(ctx) == nil {
				return actool.Errorf("RaceHTTP requires task traffic recording"), nil
			}
			if strings.TrimSpace(in.Mode) == wire.ModeH2SinglePacket {
				for i := range reqs {
					if len(reqs[i].RawWire) > 0 {
						return actool.Errorf(fmt.Sprintf("RaceHTTP request %d: raw_wire is not supported in h2_single_packet mode; use last_byte_h1", i)), nil
					}
				}
				if betweenReq != nil && len(betweenReq.RawWire) > 0 {
					return actool.Errorf("RaceHTTP between_rounds: raw_wire is not supported in h2_single_packet mode; use last_byte_h1"), nil
				}
			}
			planned := make([]wire.RawHTTPRequest, 0, totalRequests)
			for range rounds {
				planned = append(planned, reqs...)
			}
			if betweenReq != nil {
				for range rounds - 1 {
					planned = append(planned, *betweenReq)
				}
			}
			releaseLogins, err := reserveWireLogins(ctx, "RaceHTTP", 1, planned...)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			defer releaseLogins()
			// Lease acquisition happens only after batch-shape, target and
			// egress validation, so a rejected batch never holds host leases.
			if err := intercept.CheckStatefulTool(ctx, "RaceHTTP", input, "", ""); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			stopHeartbeat := intercept.StartStatefulHeartbeat(ctx)
			defer stopHeartbeat()
			rr.SendCheck = func() error {
				return intercept.CheckStatefulTool(ctx, "RaceHTTP", input, "", "")
			}
			policyStart := captureWirePolicyStart(ctx)
			res, err := wire.RaceHTTP(ctx, rr, wirePolicyDial(ctx, "RaceHTTP"))
			if err != nil && len(res.Attempts) == 0 {
				if res.TransportError {
					notifyWireTransportError(ctx, reqs[0])
				}
				return actool.Errorf(err.Error()), nil
			}
			recordingErrors := []string{}
			perAttemptRecording := make([]string, len(res.Attempts))
			notifiedTransport := map[string]bool{}
			if res.TransportError {
				key := wireRequestMethod(reqs[0]) + " " + reqs[0].URL
				notifiedTransport[key] = true
				notifyWireTransportError(ctx, reqs[0])
			}
			for i := range res.Attempts {
				a := &res.Attempts[i]
				req := reqs[i%len(reqs)]
				if len(a.ResponseHead) == 0 && a.TransportError {
					key := wireRequestMethod(req) + " " + req.URL
					if !notifiedTransport[key] {
						notifiedTransport[key] = true
						notifyWireTransportError(ctx, req)
					}
				}
				if len(a.ResponseHead) == 0 || a.StatusCode == 0 {
					continue
				}
				id, rerr := recordWireExchange(ctx, req, *a, a.Error, policyStart)
				if rerr != nil {
					perAttemptRecording[i] = rerr.Error()
					recordingErrors = append(recordingErrors, fmt.Sprintf("attempt %d: %v", i, rerr))
					continue
				}
				a.ExchangeID = id
				res.ExchangeIDs = append(res.ExchangeIDs, id)
			}
			betweenRecording := make([]string, len(res.BetweenAttempts))
			for i := range res.BetweenAttempts {
				b := &res.BetweenAttempts[i]
				if len(b.ResponseHead) == 0 && b.TransportError && betweenReq != nil {
					key := wireRequestMethod(*betweenReq) + " " + betweenReq.URL
					if !notifiedTransport[key] {
						notifiedTransport[key] = true
						notifyWireTransportError(ctx, *betweenReq)
					}
				}
				if len(b.ResponseHead) == 0 || b.StatusCode == 0 || betweenReq == nil {
					continue
				}
				id, rerr := recordWireExchange(ctx, *betweenReq, *b, b.Error, policyStart)
				if rerr != nil {
					betweenRecording[i] = rerr.Error()
					recordingErrors = append(recordingErrors, fmt.Sprintf("between round %d: %v", i+1, rerr))
					continue
				}
				b.ExchangeID = id
				res.ExchangeIDs = append(res.ExchangeIDs, id)
			}
			raceBatches.add(newRaceBatch(wireTaskID(ctx), reqs, res.Attempts))
			res.Buckets = wire.BuildRaceBuckets(res.Attempts)
			type attemptSummary struct {
				Index          int    `json:"index"`
				Status         int    `json:"status"`
				ExchangeID     string `json:"exchange_id"`
				DurationMS     int64  `json:"duration_ms"`
				Truncated      bool   `json:"truncated"`
				Error          string `json:"error,omitempty"`
				RecordingError string `json:"recording_error,omitempty"`
			}
			attempts := make([]attemptSummary, 0, len(res.Attempts))
			incomplete := err != nil || len(recordingErrors) > 0
			for i, a := range res.Attempts {
				if a.Error != "" || a.Truncated || perAttemptRecording[i] != "" {
					incomplete = true
				}
				attempts = append(attempts, attemptSummary{
					Index: i, Status: a.StatusCode, ExchangeID: a.ExchangeID, DurationMS: a.DurationMS,
					Truncated: a.Truncated, Error: a.Error, RecordingError: perAttemptRecording[i],
				})
			}
			betweenAttempts := make([]map[string]any, 0, len(res.BetweenAttempts))
			for i, b := range res.BetweenAttempts {
				entry := map[string]any{
					"round": i + 1, "status": b.StatusCode, "exchange_id": b.ExchangeID,
					"duration_ms": b.DurationMS, "truncated": b.Truncated,
				}
				if b.Error != "" {
					entry["error"] = b.Error
				}
				if betweenRecording[i] != "" {
					entry["recording_error"] = betweenRecording[i]
				}
				if b.Error != "" || b.Truncated || betweenRecording[i] != "" {
					incomplete = true
				}
				betweenAttempts = append(betweenAttempts, entry)
			}
			out := map[string]any{
				"mode":                res.Mode,
				"rounds":              res.Rounds,
				"count":               res.Count,
				"status_distribution": res.StatusDistribution,
				"header_signatures":   res.HeaderSignatures,
				"buckets":             res.Buckets,
				"time_window_ms":      res.TimeWindowMS,
				"exchange_ids":        res.ExchangeIDs,
				"attempts":            attempts,
			}
			if len(betweenAttempts) > 0 {
				out["between_attempts"] = betweenAttempts
			}
			if err != nil {
				out["error"] = err.Error()
			}
			if len(recordingErrors) > 0 {
				out["recording_errors"] = recordingErrors
			}
			return wireJSONResult(out, incomplete), nil
		},
	})
}
