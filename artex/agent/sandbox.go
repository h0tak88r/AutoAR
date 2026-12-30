package agent

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/artex/landlock"
	"github.com/Autumn-27/artex/sandbox"
	actool "github.com/Autumn-27/norma/tool"
)

// SandboxRunner is the minimal execution interface the agent package needs from
// the runner client (*sandbox.Client in production, fakes in unit tests).
type SandboxRunner interface {
	Exec(ctx context.Context, taskID string, req sandbox.ExecRequest) (sandbox.ExecResponse, error)
	CancelExec(ctx context.Context, taskID, execID string) error
}

// sandboxHealthRunner is an optional Health extension implemented by
// *sandbox.Client (and test stubs) to report infrastructure NeverCIDRs.
type sandboxHealthRunner interface {
	Health(ctx context.Context) (sandbox.HealthResponse, error)
}

// sandboxEgressDialRunner is an optional EnsureEgressDial extension implemented
// by *sandbox.Client (and test stubs) so panel-executed target dialers route
// through the task's per-task egress proxy (artex-egress-<id>) instead of
// dialling target hosts directly from the panel network namespace.
type sandboxEgressDialRunner interface {
	EnsureEgressDial(ctx context.Context, taskID string, req sandbox.EgressDialRequest) (sandbox.EgressDialResponse, error)
}

const (
	sandboxNeverCacheTTL             = time.Minute
	sandboxNeverRetryBackoff         = 5 * time.Second
	sandboxEgressDialCacheTTL        = 10 * time.Second
	sandboxEgressDialCacheMaxEntries = 256
)

type egressDialCacheEntry struct {
	fingerprint string
	addr        string
	token       string
	fetchedAt   time.Time
	fetching    bool
	wait        chan struct{}
	lastErr     error
}

// sandboxNeverHealthTimeout bounds each detached runner Health probe used to
// discover infrastructure NeverCIDRs. Var so unit tests can exercise timeouts
// without waiting a full second.
var sandboxNeverHealthTimeout = time.Second

const sandboxNeverUndiscoveredReason = "runner infrastructure never-list unavailable; failing closed until runner health discovery succeeds"

// SandboxExecutor wires the panel's sandbox mode and runner client into agent tools.
type SandboxExecutor struct {
	Mode          string
	Runner        SandboxRunner
	OnUnavailable func(taskID string, err error)
	// CaptureCACert returns the recording proxy's CA certificate path while
	// traffic capture is on, "" while it is off (Manager.ProxyCACert). Each
	// exec request then carries the CA, so the runner can record the task's
	// proxied traffic and the worker can trust the re-signed certificates.
	CaptureCACert func() string
	// CaptureToken returns the recording proxy's capture token
	// (Manager.ProxyCaptureToken). Each exec request with a capture state
	// carries it to the task's egress proxy, the only client the recording
	// proxy opens the capture chain for.
	CaptureToken func() string
	// NeverCIDRs optionally seeds infrastructure hard-deny CIDRs known to the
	// panel before the first runner health check completes.
	NeverCIDRs []string

	neverMu         sync.Mutex
	neverCached     []netip.Prefix
	neverFetched    time.Time
	neverHasValue   bool
	neverDiscovered bool
	neverLastFailed bool
	neverVersion    uint64
	neverFetching   bool
	neverWait       chan struct{}

	egressDialMu    sync.Mutex
	egressDialCache map[string]*egressDialCacheEntry
}

// UpdateNeverCIDRs replaces the cached runner infrastructure hard-deny prefixes
// when cidrs contains at least one valid CIDR/IP entry. Empty or unparseable
// lists preserve any previously cached prefixes so transient runner lookup
// failures never weaken panel egress enforcement.
func (ex *SandboxExecutor) UpdateNeverCIDRs(cidrs []string) {
	if ex == nil {
		return
	}
	parsed := parseNeverPrefixes(cidrs)
	if len(parsed) == 0 {
		return
	}
	ex.neverMu.Lock()
	ex.neverCached = parsed
	ex.neverFetched = time.Now()
	ex.neverHasValue = true
	ex.neverDiscovered = true
	ex.neverLastFailed = false
	ex.neverVersion++
	ex.neverMu.Unlock()
}

// NeverPrefixes returns the infrastructure hard-deny prefixes configured on ex
// merged with runner-reported HealthResponse.NeverCIDRs (lazily fetched and
// cached in required mode).
func (ex *SandboxExecutor) NeverPrefixes(ctx context.Context) []netip.Prefix {
	prefixes, _ := ex.neverPrefixesState(ctx)
	return prefixes
}

func (ex *SandboxExecutor) hasHealthRunner() bool {
	if ex == nil || ex.Mode != sandbox.ModeRequired {
		return false
	}
	_, ok := ex.Runner.(sandboxHealthRunner)
	return ok
}

func (ex *SandboxExecutor) hasEgressDialRunner() bool {
	if ex == nil || ex.Mode != sandbox.ModeRequired {
		return false
	}
	_, ok := ex.Runner.(sandboxEgressDialRunner)
	return ok
}

// SandboxTaskDialEnabled reports whether panel-executed target dialers must
// route through the per-task egress proxy (ARTEX_SANDBOX=required with a
// runner implementing EnsureEgressDial).
func SandboxTaskDialEnabled() bool {
	return activeSandboxExecutor.Load().hasEgressDialRunner()
}

func egressDialPolicyFingerprint(req sandbox.EgressDialRequest) string {
	domains := slices.Clone(req.ScopeDomains)
	cidrs := slices.Clone(req.ScopeCIDRs)
	sort.Strings(domains)
	sort.Strings(cidrs)
	deny := slices.Clone(req.DenyRules)
	sort.Slice(deny, func(i, j int) bool {
		if deny[i].Kind != deny[j].Kind {
			return deny[i].Kind < deny[j].Kind
		}
		return deny[i].Pattern < deny[j].Pattern
	})
	var b strings.Builder
	writeList := func(items []string) {
		b.WriteString(strconv.Itoa(len(items)))
		b.WriteByte(';')
		for _, it := range items {
			b.WriteString(strconv.Itoa(len(it)))
			b.WriteByte(':')
			b.WriteString(it)
		}
	}
	writeList(domains)
	writeList(cidrs)
	b.WriteString(strconv.Itoa(len(deny)))
	b.WriteByte(';')
	for _, r := range deny {
		b.WriteString(strconv.Itoa(len(r.Kind)))
		b.WriteByte(':')
		b.WriteString(r.Kind)
		b.WriteString(strconv.Itoa(len(r.Pattern)))
		b.WriteByte(':')
		b.WriteString(r.Pattern)
	}
	if req.Capture != nil {
		b.WriteString("|cap=1|")
		b.WriteString(strconv.Itoa(len(req.Capture.Token)))
		b.WriteByte(':')
		b.WriteString(req.Capture.Token)
		sum := sha256.Sum256([]byte(req.Capture.CACertPEM))
		b.WriteByte('|')
		b.WriteString(hex.EncodeToString(sum[:]))
	}
	return b.String()
}

func (ex *SandboxExecutor) invalidateEgressDial(taskID, addr, token string) {
	if ex == nil || taskID == "" {
		return
	}
	ex.egressDialMu.Lock()
	if cur := ex.egressDialCache[taskID]; cur != nil && !cur.fetching && cur.addr == addr && cur.token == token {
		delete(ex.egressDialCache, taskID)
	}
	ex.egressDialMu.Unlock()
}

func (ex *SandboxExecutor) resolveEgressDial(ctx context.Context, info SandboxRunInfo, forceRefresh bool) (sandbox.EgressDialResponse, error) {
	if ex == nil || ex.Mode != sandbox.ModeRequired {
		return sandbox.EgressDialResponse{}, errors.New("sandbox executor not in required mode")
	}
	dr, ok := ex.Runner.(sandboxEgressDialRunner)
	if !ok {
		return sandbox.EgressDialResponse{}, fmt.Errorf("%w: runner does not support panel egress dial", sandbox.ErrRunnerUnavailable)
	}
	if strings.TrimSpace(info.TaskID) == "" {
		return sandbox.EgressDialResponse{}, fmt.Errorf("%w: no task sandbox run info in context (no direct panel fallback)", sandbox.ErrMissingSandboxContext)
	}
	req := sandbox.EgressDialRequest{
		ScopeDomains: info.ScopeDomains,
		ScopeCIDRs:   info.ScopeCIDRs,
		DenyRules:    info.DenyRules,
		Capture:      sandboxCapture(ex),
	}
	fp := egressDialPolicyFingerprint(req)

	for {
		if err := ctx.Err(); err != nil {
			return sandbox.EgressDialResponse{}, err
		}
		ex.egressDialMu.Lock()
		if ex.egressDialCache == nil {
			ex.egressDialCache = make(map[string]*egressDialCacheEntry)
		}
		cur := ex.egressDialCache[info.TaskID]
		if !forceRefresh && cur != nil && !cur.fetching && cur.fingerprint == fp &&
			cur.addr != "" && sandbox.IsValidPanelDialToken(cur.token) &&
			time.Since(cur.fetchedAt) < sandboxEgressDialCacheTTL {
			out := sandbox.EgressDialResponse{Addr: cur.addr, Token: cur.token}
			ex.egressDialMu.Unlock()
			return out, nil
		}
		if !forceRefresh && cur != nil && cur.fetching && cur.fingerprint == fp {
			wait := cur.wait
			ex.egressDialMu.Unlock()
			select {
			case <-wait:
			case <-ctx.Done():
				return sandbox.EgressDialResponse{}, ctx.Err()
			}
			ex.egressDialMu.Lock()
			if cur.lastErr == nil && cur.addr != "" && sandbox.IsValidPanelDialToken(cur.token) {
				out := sandbox.EgressDialResponse{Addr: cur.addr, Token: cur.token}
				ex.egressDialMu.Unlock()
				return out, nil
			}
			err := cur.lastErr
			ex.egressDialMu.Unlock()
			if err != nil && !errors.Is(err, context.Canceled) && !errors.Is(err, context.DeadlineExceeded) {
				return sandbox.EgressDialResponse{}, err
			}
			// Initiating caller was cancelled or entry was cleared; try ourselves.
			continue
		}
		if len(ex.egressDialCache) >= sandboxEgressDialCacheMaxEntries {
			var oldestKey string
			var oldestTime time.Time
			for k, v := range ex.egressDialCache {
				if v.fetching {
					continue
				}
				if oldestKey == "" || v.fetchedAt.Before(oldestTime) {
					oldestKey, oldestTime = k, v.fetchedAt
				}
			}
			if oldestKey != "" {
				delete(ex.egressDialCache, oldestKey)
			}
		}
		entry := &egressDialCacheEntry{
			fingerprint: fp,
			fetching:    true,
			wait:        make(chan struct{}),
		}
		ex.egressDialCache[info.TaskID] = entry
		ex.egressDialMu.Unlock()

		resp, err := dr.EnsureEgressDial(ctx, info.TaskID, req)
		if err == nil {
			resp.Addr = strings.TrimSpace(resp.Addr)
			resp.Token = strings.TrimSpace(resp.Token)
			if _, _, splitErr := net.SplitHostPort(resp.Addr); splitErr != nil || !sandbox.IsValidPanelDialToken(resp.Token) {
				err = fmt.Errorf("%w: runner returned invalid egress-dial endpoint metadata", sandbox.ErrRunnerUnavailable)
			}
		}

		ex.egressDialMu.Lock()
		entry.fetching = false
		if err == nil {
			entry.addr = resp.Addr
			entry.token = resp.Token
			entry.fetchedAt = time.Now()
			entry.lastErr = nil
		} else {
			entry.lastErr = err
			if ex.egressDialCache[info.TaskID] == entry {
				delete(ex.egressDialCache, info.TaskID)
			}
		}
		close(entry.wait)
		ex.egressDialMu.Unlock()

		if err != nil && ctx.Err() == nil && sandbox.IsUnavailable(err) && ex.OnUnavailable != nil {
			ex.OnUnavailable(info.TaskID, err)
		}
		return resp, err
	}
}

// panelDialToolName normalizes a panel tool name into the strict lowercase
// X-Artex-Tool token sent to the task's egress proxy (and recorded in
// egress.jsonl as "panel-<tool>").
func panelDialToolName(toolName string) string {
	switch strings.TrimSpace(toolName) {
	case "RawHTTP", "rawhttp":
		return "rawhttp"
	case "RaceHTTP", "racehttp":
		return "racehttp"
	case "DesyncProbe", "desync_probe":
		return "desync_probe"
	case "WAFDifferential", "waf_differential":
		return "waf_differential"
	case "AuthMatrix", "auth_matrix":
		return "auth_matrix"
	case "WebFetch", "webfetch":
		return "webfetch"
	}
	s := strings.ToLower(strings.TrimSpace(toolName))
	s = strings.ReplaceAll(s, " ", "_")
	return sandbox.SanitizePanelDialTool(s)
}

func panelDialProtocol(toolName string) string {
	return sandbox.PanelDialProtocol(panelDialToolName(toolName))
}

func inheritSandboxRunInfo(ctx, fallback context.Context) context.Context {
	if _, ok := SandboxRunInfoFromContext(ctx); ok {
		return ctx
	}
	if info, ok := SandboxRunInfoFromContext(fallback); ok {
		return context.WithValue(ctx, sandboxCtxKey{}, info)
	}
	return ctx
}

func sandboxCheckURL(ctx context.Context, pol *sandbox.EgressPolicy, rawURL, auditTool string) error {
	proto := panelDialProtocol(auditTool)
	if SandboxTaskDialEnabled() && !intercept.GateOn(ctx) {
		return pol.CheckURLDeferDNS(ctx, rawURL, proto)
	}
	return pol.CheckURLProtocol(ctx, rawURL, proto)
}

var panelDialStartupBackoffs = []time.Duration{
	50 * time.Millisecond,
	150 * time.Millisecond,
	300 * time.Millisecond,
	400 * time.Millisecond,
}

func extractPinnedIP(addr string) string {
	host, _, err := net.SplitHostPort(strings.TrimSpace(addr))
	if err != nil {
		return ""
	}
	parsed, err := netip.ParseAddr(host)
	if err != nil || parsed.Zone() != "" {
		return ""
	}
	return parsed.Unmap().String()
}

// SandboxTaskDial opens a raw TCP connection to addr ("host:port") through the
// task's per-task egress proxy (artex-egress-<id>:3130) via authenticated HTTP
// CONNECT. In ARTEX_SANDBOX=required mode it fails closed and never falls back
// to dialling target hosts directly from the panel network namespace.
func SandboxTaskDial(ctx context.Context, toolName, network, addr string) (net.Conn, error) {
	return SandboxTaskDialPinned(ctx, toolName, network, addr, "")
}

// SandboxTaskDialPinned is SandboxTaskDial carrying an optional panel-checked
// pinned IP (sent in X-Artex-Pinned-IP) so artex-egress-<id> dials the exact
// address approved by the target gate (or fails closed with 403 if DNS drifted
// or the IP is not approved).
func SandboxTaskDialPinned(ctx context.Context, toolName, network, addr, pinnedIP string) (net.Conn, error) {
	switch network {
	case "tcp", "tcp4", "tcp6":
	default:
		return nil, fmt.Errorf("sandbox %s blocked: unsupported network %q (want tcp)", toolName, network)
	}
	ex := activeSandboxExecutor.Load()
	if !ex.hasEgressDialRunner() {
		return nil, fmt.Errorf("%w: sandbox egress dial is not active", sandbox.ErrRunnerUnavailable)
	}
	info, err := CurrentSandboxRunInfo(ctx)
	if err != nil {
		return nil, fmt.Errorf("sandbox %s blocked: %w", toolName, err)
	}
	ep, err := ex.resolveEgressDial(ctx, info, false)
	if err != nil {
		return nil, fmt.Errorf("sandbox %s egress proxy unavailable: %w", toolName, err)
	}
	tool := panelDialToolName(toolName)
	refreshed := false
	refreshEndpoint := func() error {
		refreshed = true
		ex.invalidateEgressDial(info.TaskID, ep.Addr, ep.Token)
		ep2, rerr := ex.resolveEgressDial(ctx, info, true)
		if rerr != nil {
			return fmt.Errorf("sandbox %s egress proxy unavailable: %w", toolName, rerr)
		}
		ep = ep2
		return nil
	}

	conn, err := sandbox.DialPanelProxyPinned(ctx, ep.Addr, ep.Token, tool, addr, pinnedIP)
	if err == nil {
		return conn, nil
	}
	// Policy denials, DNS failures, upstream target errors, and context
	// cancellation must NEVER be retried.
	if ctx.Err() != nil || (!errors.Is(err, sandbox.ErrPanelDialAuth) && !errors.Is(err, sandbox.ErrPanelDialUnavailable)) {
		return nil, err
	}

	// Token rotation or proxy container replacement: refresh once from the
	// runner and retry immediately.
	if err := refreshEndpoint(); err != nil {
		return nil, err
	}
	conn, err = sandbox.DialPanelProxyPinned(ctx, ep.Addr, ep.Token, tool, addr, pinnedIP)
	if err == nil {
		return conn, nil
	}
	if ctx.Err() != nil || !errors.Is(err, sandbox.ErrPanelDialUnavailable) {
		return nil, err
	}

	// Bounded startup readiness retry for a freshly started artex-egress-<id>
	// container still binding :3130 (e.g. while resolving an upstream proxy).
	// Total wait stays <= 1s and stops immediately on ctx.Done() or any
	// non-unavailable error such as HTTP 403 policy denial.
	for _, wait := range panelDialStartupBackoffs {
		timer := time.NewTimer(wait)
		select {
		case <-timer.C:
		case <-ctx.Done():
			timer.Stop()
			return nil, ctx.Err()
		}
		conn, err = sandbox.DialPanelProxyPinned(ctx, ep.Addr, ep.Token, tool, addr, pinnedIP)
		if err == nil {
			return conn, nil
		}
		if errors.Is(err, sandbox.ErrPanelDialAuth) && !refreshed && ctx.Err() == nil {
			if rerr := refreshEndpoint(); rerr != nil {
				return nil, rerr
			}
			conn, err = sandbox.DialPanelProxyPinned(ctx, ep.Addr, ep.Token, tool, addr, pinnedIP)
			if err == nil {
				return conn, nil
			}
		}
		if ctx.Err() != nil || !errors.Is(err, sandbox.ErrPanelDialUnavailable) {
			return nil, err
		}
	}
	return nil, err
}

// neverPrefixesState returns the effective infrastructure hard-deny prefixes on
// ex together with whether runner discovery has completed (always true when no
// health-capable runner is attached or sandbox mode is not required).
func (ex *SandboxExecutor) neverPrefixesState(ctx context.Context) ([]netip.Prefix, bool) {
	if ex == nil {
		return nil, true
	}
	var cached []netip.Prefix
	ready := true
	if ex.Mode == sandbox.ModeRequired {
		cached, ready = ex.refreshNeverPrefixes(ctx)
	} else {
		ex.neverMu.Lock()
		cached = slices.Clone(ex.neverCached)
		ex.neverMu.Unlock()
	}
	out := parseNeverPrefixes(ex.NeverCIDRs)
	for _, pfx := range cached {
		out = appendUniquePrefix(out, pfx)
	}
	return out, ready
}

func (ex *SandboxExecutor) refreshNeverPrefixes(ctx context.Context) ([]netip.Prefix, bool) {
	hr, hasHealth := ex.Runner.(sandboxHealthRunner)
	ex.neverMu.Lock()
	if !hasHealth {
		out := slices.Clone(ex.neverCached)
		ex.neverMu.Unlock()
		return out, true
	}
	now := time.Now()
	fresh := false
	if ex.neverDiscovered && !ex.neverFetched.IsZero() {
		ttl := sandboxNeverRetryBackoff
		if ex.neverHasValue && !ex.neverLastFailed {
			ttl = sandboxNeverCacheTTL
		}
		fresh = now.Sub(ex.neverFetched) < ttl
	}
	if fresh {
		out := slices.Clone(ex.neverCached)
		ex.neverMu.Unlock()
		return out, true
	}
	if ctx != nil && ctx.Err() != nil {
		out := slices.Clone(ex.neverCached)
		discovered := ex.neverDiscovered
		ex.neverMu.Unlock()
		return out, discovered
	}
	var wait chan struct{}
	if ex.neverFetching {
		wait = ex.neverWait
	} else {
		wait = make(chan struct{})
		ex.neverFetching = true
		ex.neverWait = wait
		startVersion := ex.neverVersion
		timeout := sandboxNeverHealthTimeout
		go ex.fetchNeverPrefixes(hr, wait, startVersion, timeout)
	}
	ex.neverMu.Unlock()

	if ctx != nil {
		select {
		case <-wait:
		case <-ctx.Done():
			ex.neverMu.Lock()
			out := slices.Clone(ex.neverCached)
			discovered := ex.neverDiscovered
			ex.neverMu.Unlock()
			return out, discovered
		}
	} else {
		<-wait
	}

	ex.neverMu.Lock()
	out := slices.Clone(ex.neverCached)
	discovered := ex.neverDiscovered
	ex.neverMu.Unlock()
	return out, discovered
}

func (ex *SandboxExecutor) fetchNeverPrefixes(hr sandboxHealthRunner, wait chan struct{}, startVersion uint64, timeout time.Duration) {
	completed := false
	defer func() {
		if !completed {
			ex.neverMu.Lock()
			ex.neverFetching = false
			ex.neverWait = nil
			ex.neverMu.Unlock()
		}
		close(wait)
	}()

	// Detach shared discovery from the initiating caller's cancellation so a
	// cancelling caller only aborts its own wait and cannot starve concurrent
	// or subsequent callers.
	hctx, cancel := context.WithTimeout(context.Background(), timeout)
	h, err := hr.Health(hctx)
	cancel()

	var parsed []netip.Prefix
	discoveryOK := err == nil && !h.NeverCIDRsUnavailable
	if discoveryOK && len(h.NeverCIDRs) > 0 {
		parsed = parseNeverPrefixes(h.NeverCIDRs)
	}

	ex.neverMu.Lock()
	if ex.neverVersion == startVersion {
		if discoveryOK {
			ex.neverDiscovered = true
			ex.neverLastFailed = false
			if len(parsed) > 0 {
				ex.neverCached = parsed
				ex.neverHasValue = true
			}
			ex.neverFetched = time.Now()
		} else {
			ex.neverLastFailed = true
			if ex.neverDiscovered {
				ex.neverFetched = time.Now()
			}
		}
	}
	ex.neverFetching = false
	ex.neverWait = nil
	completed = true
	ex.neverMu.Unlock()
}

var activeSandboxExecutor atomic.Pointer[SandboxExecutor]

// SetSandboxExecutor installs (or clears when nil) the process-wide sandbox executor.
func SetSandboxExecutor(ex *SandboxExecutor) {
	activeSandboxExecutor.Store(ex)
}

// CurrentSandboxExecutor returns the installed sandbox executor, if any.
func CurrentSandboxExecutor() *SandboxExecutor {
	return activeSandboxExecutor.Load()
}

// SandboxRequired reports whether the process-wide sandbox executor is in required mode.
func SandboxRequired() bool {
	ex := activeSandboxExecutor.Load()
	return ex != nil && ex.Mode == sandbox.ModeRequired
}

// SandboxContextMissing reports a required-mode run with no task sandbox to execute in, such as a standalone chat (#805).
func SandboxContextMissing(ctx context.Context) bool {
	_, ok := SandboxRunInfoFromContext(ctx)
	return SandboxRequired() && !ok
}

// SandboxRunInfo carries per-task sandbox metadata on context.Context.
type SandboxRunInfo struct {
	TaskID       string
	TaskDir      string // panel host path for /app/data/tasks/<id>
	AuditLogPath string // optional explicit path for egress.jsonl (defaults to ARTEX_AUDIT_ROOT/<id>/egress.jsonl or <dataDir>/egress-audit/<id>/egress.jsonl)
	ScopeDomains []string
	ScopeCIDRs   []string
	// ResolveScope, when non-nil, refreshes ScopeDomains and ScopeCIDRs on each
	// sandbox execution or policy check so operator scope approvals and
	// revocations apply immediately inside an already-running intent or round.
	ResolveScope func() (domains, cidrs []string)
	// RefreshScope reads approved scope before subsequent commands and dials.
	RefreshScope func(context.Context) ([]string, []string, error)
	// PinPathGrants reads and protects live approvals during a direct
	// dispatch. No callback means base policy only. Never cache these rights.
	PinPathGrants func(context.Context) ([]sandbox.PathGrant, func(), error)
	// ReviewPathAccess asks the configured LLM fallback judge whether a
	// path_access request may be auto-approved. nil, disabled, or any non-allow
	// verdict leaves the request pending for an operator.
	ReviewPathAccess func(context.Context, string, json.RawMessage) (intercept.Decision, bool)
	// PathAccessReviewCurrent verifies inside the settlement transaction that
	// the judge configuration and model profile which produced an automatic
	// allow are still enabled and unchanged, locking them until commit. nil,
	// false or an error declines the automatic approval for an operator.
	PathAccessReviewCurrent func(context.Context, *sql.Tx, intercept.Decision) (bool, error)
	// NetworkAccessRules only checks declarations. Existing target gates still enforce block rules.
	NetworkAccessRules NetworkAccessRuleReader
	// ResolveDeny, when non-nil, refreshes DenyRules on each sandbox execution
	// or policy check, so a block rule saved mid-task applies to calls already
	// in flight instead of waiting for a new run. An error means the rules
	// could not be read: the run info is then unavailable, never the last
	// rules read and never an empty list.
	ResolveDeny func(context.Context) ([]sandbox.DenyRule, error)
	// DenyRules are the block rules layered over the allowlists.
	DenyRules []sandbox.DenyRule
	// NeverCIDRs are additional infrastructure hard-deny CIDRs that override
	// ScopeCIDRs on panel-side egress checks.
	NeverCIDRs []string
	// WorkerMemoryProfile carries the task's immutable worker memory profile.
	WorkerMemoryProfile sandbox.WorkerMemoryProfile
}

type sandboxCtxKey struct{}

// WithSandboxRunInfo attaches per-task sandbox metadata to ctx.
func WithSandboxRunInfo(ctx context.Context, info SandboxRunInfo) context.Context {
	if SandboxRequired() && info.TaskID != "" {
		ctx = intercept.WithRuntimeEgress(ctx)
		recordSandboxProxyName(info.TaskID, sandbox.ProxyName(info.TaskID))
		ctx = intercept.WithOwnProxyHosts(ctx, sandboxProxyHosts)
	}
	return context.WithValue(ctx, sandboxCtxKey{}, info)
}

// CurrentSandboxRunInfo never falls back to a stale grant after a refresh error.
func CurrentSandboxRunInfo(ctx context.Context) (SandboxRunInfo, error) {
	info, ok := SandboxRunInfoFromContext(ctx)
	if !ok {
		return info, errors.New("missing task sandbox context")
	}
	if info.RefreshScope != nil {
		var err error
		info.ScopeDomains, info.ScopeCIDRs, err = info.RefreshScope(ctx)
		if err != nil {
			return SandboxRunInfo{}, fmt.Errorf("NETWORK_POLICY_UNAVAILABLE: cannot read task scope: %w", err)
		}
	} else if info.ResolveScope != nil {
		info.ScopeDomains, info.ScopeCIDRs = info.ResolveScope()
	}
	// Block rules refresh on the same path as scope, so a rule saved while a
	// task is running applies to the next policy check instead of the next run.
	if info.ResolveDeny != nil {
		deny, err := info.ResolveDeny(ctx)
		if err != nil {
			return SandboxRunInfo{}, fmt.Errorf("NETWORK_POLICY_UNAVAILABLE: cannot read block rules: %w", err)
		}
		info.DenyRules = deny
	}
	return info, nil
}

// SandboxRunInfoFromContext retrieves per-task sandbox metadata from ctx.
func SandboxRunInfoFromContext(ctx context.Context) (SandboxRunInfo, bool) {
	if ctx == nil {
		return SandboxRunInfo{}, false
	}
	v, ok := ctx.Value(sandboxCtxKey{}).(SandboxRunInfo)
	return v, ok && v.TaskID != ""
}

// ResolveSandboxRunInfo retrieves per-task sandbox metadata from ctx and, when
// either scope callback is set, refreshes ScopeDomains and ScopeCIDRs.
// RefreshScope takes precedence and a read error never returns stale grants.
func ResolveSandboxRunInfo(ctx context.Context) (SandboxRunInfo, bool) {
	info, err := CurrentSandboxRunInfo(ctx)
	return info, err == nil
}

// containerWorkdir maps a panel WorkingDir under TaskDir onto /workspace inside the worker.
func containerWorkdir(taskDir, workingDir string) string {
	if strings.TrimSpace(workingDir) == "" || strings.TrimSpace(taskDir) == "" {
		return "/workspace"
	}
	rel, err := filepath.Rel(filepath.Clean(taskDir), filepath.Clean(workingDir))
	if err != nil || rel == "." || !filepath.IsLocal(rel) {
		return "/workspace"
	}
	return path.Clean("/workspace/" + filepath.ToSlash(rel))
}

// ExecInSandbox runs argv inside the task's worker container via the configured runner.
// In ARTEX_SANDBOX=required mode it fails closed (no local fallback) and notifies
// OnUnavailable when the runner cannot be reached so the engine pauses the task.
func ExecInSandbox(ctx context.Context, argv []string, workingDir string, timeoutMS int, env []string) (sandbox.ExecResponse, error) {
	return execInSandbox(ctx, argv, workingDir, timeoutMS, env, true)
}

// execInSandbox is ExecInSandbox with the runner-unavailable notification made
// optional. Best-effort callers (the advisory tool availability probe) pass
// false so a missing runner cannot pause the task on a path that would
// otherwise have made no sandbox request.
func execInSandbox(ctx context.Context, argv []string, workingDir string, timeoutMS int, env []string, notifyUnavailable bool) (sandbox.ExecResponse, error) {
	if err := ctx.Err(); err != nil {
		return sandbox.ExecResponse{}, err
	}
	ex := activeSandboxExecutor.Load()
	if ex == nil || ex.Mode != sandbox.ModeRequired {
		return sandbox.ExecResponse{}, errors.New("sandbox executor not in required mode")
	}
	info, ok := SandboxRunInfoFromContext(ctx)
	if !ok || info.TaskID == "" {
		return sandbox.ExecResponse{}, fmt.Errorf("%w: no task sandbox run info in context (no local fallback)", sandbox.ErrMissingSandboxContext)
	}
	if notifyUnavailable && bashSandboxExecMetaFrom(ctx).tunnels == nil {
		repairPivots(ctx, info.TaskID)
	}
	var scopeErr error
	info, scopeErr = CurrentSandboxRunInfo(ctx)
	if scopeErr != nil {
		return sandbox.ExecResponse{}, scopeErr
	}
	if ex.Runner == nil {
		err := fmt.Errorf("%w: runner client is not configured", sandbox.ErrRunnerUnavailable)
		if notifyUnavailable && ex.OnUnavailable != nil {
			ex.OnUnavailable(info.TaskID, err)
		}
		return sandbox.ExecResponse{}, err
	}
	meta := bashSandboxExecMetaFrom(ctx)
	capCfg := sandboxCapture(ex)
	if capCfg != nil && meta.callToken != "" {
		capCfg.CallToken = meta.callToken
	}
	req := sandbox.ExecRequest{
		Argv:                argv,
		ExecID:              meta.execID,
		Workdir:             containerWorkdir(info.TaskDir, workingDir),
		TimeoutMS:           timeoutMS,
		Env:                 sandbox.FilterPanelEnv(env),
		ScopeDomains:        info.ScopeDomains,
		ScopeCIDRs:          info.ScopeCIDRs,
		DenyRules:           info.DenyRules,
		Tunnels:             meta.tunnels,
		Capture:             capCfg,
		WorkerMemoryProfile: sandbox.WireWorkerMemoryProfile(info.WorkerMemoryProfile),
	}
	if info.PinPathGrants != nil {
		grants, release, err := info.PinPathGrants(ctx)
		if err != nil {
			return sandbox.ExecResponse{}, fmt.Errorf("cannot read approved path grants: %w", err)
		}
		if len(grants) > 0 && release == nil {
			return sandbox.ExecResponse{}, errors.New("unprotected path grants")
		}
		if release != nil {
			defer release()
		}
		if err := ctx.Err(); err != nil {
			return sandbox.ExecResponse{}, err
		}
		req.PathGrants = grants
	}
	resp, err := ex.Runner.Exec(ctx, info.TaskID, req)
	if err == nil {
		recordSandboxProxy(info.TaskID, resp.ProxyRevision, resp.ProxyHosts...)
	}
	// A run deadline or task cancellation says nothing about runner health.
	// Keep this guard even for runner implementations that wrap cancellation.
	if err != nil && ctx.Err() == nil && sandbox.IsUnavailable(err) && notifyUnavailable && ex.OnUnavailable != nil {
		ex.OnUnavailable(info.TaskID, err)
	}
	return resp, err
}

// sandboxCapture is the capture state of an exec request: nil while capture is
// off. A CA that cannot be read, or a missing capture token, sends no capture
// state, so the runner keeps the proxy unchained instead of failing the
// command.
func sandboxCapture(ex *SandboxExecutor) *sandbox.ExecCapture {
	if ex.CaptureCACert == nil || ex.CaptureToken == nil {
		return nil
	}
	path, token := ex.CaptureCACert(), ex.CaptureToken()
	if path == "" || token == "" {
		return nil
	}
	pem, err := os.ReadFile(path)
	if err != nil || len(pem) == 0 || len(pem) > sandbox.MaxCaptureCAPEMBytes {
		return nil
	}
	return &sandbox.ExecCapture{CACertPEM: string(pem), Token: token}
}

// CaptureState returns the current traffic-capture state for a runner request
// (nil while capture is off). MCP requests carry it too, so an MCP container's
// headless browser trusts the recording CA and routes HTTPS through the task's
// chained egress proxy.
func (ex *SandboxExecutor) CaptureState() *sandbox.ExecCapture {
	return sandboxCapture(ex)
}

// sandboxBashTool wraps the SDK Bash tool so all Bash invocations route through
// artex-runner when ARTEX_SANDBOX=required (CONTRACT.md §§3, 6).
type sandboxBashTool struct {
	actool.CoreTool
}

var bashPreemptCancelGrace = 5 * time.Second

// sandboxBashDefaultTimeoutMS is the timeout of a sandboxed Bash call that
// names none. It is the default the Bash tool states in its schema and prompt
// ("default 120000"): without it the runner applies sandbox.DefaultTimeoutMS,
// five times longer, to a command the model believes is bounded at two minutes.
const sandboxBashDefaultTimeoutMS = 120000

func (t *sandboxBashTool) Call(ctx context.Context, input json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
	var in struct {
		Command string `json:"command"`
	}
	_ = json.Unmarshal(input, &in)
	return withBashLoop(ctx, tc, in.Command, func(ctx context.Context, tc *actool.ToolContext, preempted *atomic.Bool) (actool.Result, error) {
		return t.callBash(ctx, input, tc, preempted)
	})
}

// withBashLoop runs a Bash or py_exec call as an active call of the recording
// proxy: command is the text the proxy reads, run gets the context and the
// environment that carry the call's own proxy token, and preempted is set when the
// proxy stopped the call. Without hooks run gets ctx and tc as they are and nil.
func withBashLoop(ctx context.Context, tc *actool.ToolContext, command string, run func(ctx context.Context, tc *actool.ToolContext, preempted *atomic.Bool) (actool.Result, error)) (actool.Result, error) {
	hooks, _ := bashLoopHooksFrom(ctx)
	if hooks.Begin == nil {
		return run(ctx, tc, nil)
	}
	taskID := bashLoopTaskID(ctx)
	if taskID == "" {
		return run(ctx, tc, nil)
	}

	subCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	var preempted atomic.Bool
	sandboxReq := SandboxRequired()
	execID := ""
	if sandboxReq {
		execID = newBashExecID()
	}

	var cancelOnce sync.Once
	onPreempt := func() {
		cancelOnce.Do(func() {
			preempted.Store(true)
			if !sandboxReq {
				cancel()
				return
			}
			ex := activeSandboxExecutor.Load()
			info, ok := SandboxRunInfoFromContext(ctx)
			if ex == nil || ex.Runner == nil || !ok || info.TaskID == "" || execID == "" {
				cancel()
				return
			}
			go func() {
				if subCtx.Err() != nil {
					return
				}
				cctx, ccancel := context.WithTimeout(context.WithoutCancel(ctx), bashPreemptCancelGrace)
				defer ccancel()
				if err := ex.Runner.CancelExec(cctx, info.TaskID, execID); err != nil {
					cancel()
					return
				}
				timer := time.NewTimer(bashPreemptCancelGrace)
				defer timer.Stop()
				select {
				case <-subCtx.Done():
				case <-timer.C:
					cancel()
				}
			}()
		})
	}

	session := hooks.Begin(taskID, RunInfoFrom(ctx).IntentID, onPreempt)
	var finishOnce sync.Once
	finish := func() string {
		var digest string
		finishOnce.Do(func() {
			if session.Finish != nil {
				digest = session.Finish()
			}
		})
		return digest
	}
	defer finish()
	if session.Command != nil {
		session.Command(command)
	}

	callCtx := subCtx
	callTC := tc
	if sandboxReq {
		callCtx = withBashSandboxExecMeta(subCtx, bashSandboxExecMeta{
			callToken: session.CallToken,
			execID:    execID,
		})
	} else if tc != nil && session.ProxyURL != nil {
		tcCopy := *tc
		tcCopy.Env = rewriteBashProxyEnv(tc.Env, session.ProxyURL)
		callTC = &tcCopy
	}

	res, err := run(callCtx, callTC, &preempted)
	res = appendBashLoopDigest(res, finish())
	return res, err
}

func (t *sandboxBashTool) callBash(ctx context.Context, input json.RawMessage, tc *actool.ToolContext, preempted *atomic.Bool) (actool.Result, error) {
	if !SandboxRequired() {
		start := time.Now()
		res, err := t.CoreTool.Call(ctx, input, tc)
		return noteRefusals(ctx, start, input, res), err
	}
	var in struct {
		Command   string `json:"command"`
		TimeoutMS int    `json:"timeout_ms"`
	}
	if err := json.Unmarshal(input, &in); err != nil {
		return actool.Errorf(fmt.Sprintf("Error: invalid Bash arguments: %v", err)), nil
	}
	if strings.TrimSpace(in.Command) == "" {
		return actool.Errorf("Error: command is required"), nil
	}
	workDir := ""
	var env []string
	if tc != nil {
		workDir = tc.WorkingDir
		env = tc.Env
	}
	timeoutMS := in.TimeoutMS
	if timeoutMS == 0 {
		timeoutMS = sandboxBashDefaultTimeoutMS
	}
	resp, err := ExecInSandbox(ctx, []string{"bash", "-c", in.Command}, workDir, timeoutMS, env)
	if err != nil {
		return sandboxExecError("Bash", err, preempted), nil
	}
	if preempted != nil && preempted.Load() {
		return formatPreemptedSandboxExecResult(resp, tc), nil
	}
	return formatSandboxExecResult(resp, tc), nil
}

// sandboxExecError is the result of a Bash or py_exec call whose sandbox execution
// returned an error.
func sandboxExecError(tool string, err error, preempted *atomic.Bool) actool.Result {
	if preempted != nil && preempted.Load() {
		return actool.Text("(command stopped by proxy loop preemption)")
	}
	if errors.Is(err, sandbox.ErrWorkerReplaced) {
		return actool.Errorf("Error: this command was stopped before it finished: the worker container of the task was replaced while it ran, because another command of the task timed out or was cancelled. The sandbox itself is fine and the files of the work directory are kept. Run the command again if you still need its result.")
	}
	if errors.Is(err, sandbox.ErrMissingSandboxContext) {
		// Standalone chat agents carry no task sandbox context (#805): say so,
		// name the supported workflow, and stop the model from retrying the tool
		// (the retry loop only burns LLM turns).
		return actool.Errorf("Error: " + tool + " cannot run here: this standalone conversation has no sandbox execution context, and ARTEX_SANDBOX=required allows no local fallback. Do not retry " + tool + " in this conversation; ask the operator to run this work as a task (or set ARTEX_SANDBOX=off).")
	}
	return actool.Errorf(fmt.Sprintf("Error: sandbox execution failed (ARTEX_SANDBOX=required, no local fallback): %v", err))
}

func formatPreemptedSandboxExecResult(resp sandbox.ExecResponse, tc *actool.ToolContext) actool.Result {
	var b strings.Builder
	if resp.Stdout != "" {
		b.WriteString(resp.Stdout)
	}
	if resp.Stderr != "" {
		if b.Len() > 0 && !strings.HasSuffix(b.String(), "\n") {
			b.WriteByte('\n')
		}
		b.WriteString(resp.Stderr)
	}
	if resp.Truncated {
		b.WriteString("\n[output truncated at 1 MiB]")
	}
	out := b.String()
	if tc != nil {
		out = actool.Capture(tc, out)
	}
	if strings.TrimSpace(out) == "" {
		out = "(command stopped by proxy loop preemption)"
	}
	return actool.Text(out)
}

// FormatSandboxOutput joins a command's stdout and stderr the way tool results
// have always shown them and moves the worker's policy diagnostics to the front.
// actool.Capture keeps only the head of an oversized result, so a chatty command
// would otherwise hide the one line that says what the policy did.
//
// Only stderr is inspected, and only for the wrapper's own notices and the
// runner's "[sandbox]" hint: a command that prints "[sandbox] ..." on stdout is
// ordinary output and keeps its order.
func FormatSandboxOutput(stdout, stderr string) string {
	diag, rest := splitPolicyDiagnostics(stderr)
	var b strings.Builder
	appendPart := func(part string) {
		if part == "" {
			return
		}
		if b.Len() > 0 && !strings.HasSuffix(b.String(), "\n") {
			b.WriteByte('\n')
		}
		b.WriteString(part)
	}
	appendPart(strings.Join(diag, "\n"))
	appendPart(stdout)
	appendPart(strings.Join(rest, "\n"))
	return b.String()
}

// splitPolicyDiagnostics separates the worker's policy lines from the rest of a
// stderr stream.
func splitPolicyDiagnostics(stderr string) (diag, rest []string) {
	if stderr == "" {
		return nil, nil
	}
	for _, line := range strings.Split(stderr, "\n") {
		if strings.Contains(line, landlock.DegradedNotice) || strings.Contains(line, landlock.RefusedNotice) || strings.HasPrefix(line, "[sandbox] ") {
			diag = append(diag, line)
			continue
		}
		rest = append(rest, line)
	}
	return diag, rest
}

func formatSandboxExecResult(resp sandbox.ExecResponse, tc *actool.ToolContext) actool.Result {
	// FormatSandboxOutput already joins the streams and moves the worker's own
	// policy line (warning, refusal or hint) to the front, which keeps that one
	// diagnostic visible when actool.Capture cuts an oversized result to its head.
	out := FormatSandboxOutput(resp.Stdout, resp.Stderr)
	if resp.Truncated {
		out += "\n[output truncated at 1 MiB]"
	}
	if tc != nil {
		out = actool.Capture(tc, out)
	}
	if resp.TimedOut {
		return actool.Errorf(fmt.Sprintf("%s\n\n[command timed out (exit code %d)]", out, resp.ExitCode))
	}
	if resp.ExitCode != 0 {
		if strings.TrimSpace(out) == "" {
			out = "(no output)"
		}
		return actool.Errorf(fmt.Sprintf("%s\n\n[exit code %d]", out, resp.ExitCode))
	}
	if strings.TrimSpace(out) == "" {
		out = "(command produced no output)"
	}
	return actool.Text(out)
}

var (
	panelIPv4Loopback = netip.MustParsePrefix("127.0.0.0/8")
	panelIPv6Loopback = netip.MustParsePrefix("::1/128")
)

// panelCommonNeverPrefixes returns sandbox.CommonNeverPrefixes() excluding the
// bare loopback prefixes (127.0.0.0/8, ::1/128). Broad scopes such as 0.0.0.0/0
// and ::/0 still cannot open loopback (sandbox.EgressPolicy requires an
// explicit loopback scope CIDR), preserving explicit 127.0.0.1/32 and ::1/128
// test seams when no live runner is attached. When a live runner reports
// HealthResponse.NeverCIDRs (which includes loopback alongside Docker/K8s
// infrastructure subnets), those runner-reported prefixes are enforced verbatim.
func panelCommonNeverPrefixes() []netip.Prefix {
	common := sandbox.CommonNeverPrefixes()
	out := make([]netip.Prefix, 0, len(common))
	for _, pfx := range common {
		m := pfx.Masked()
		if m == panelIPv4Loopback || m == panelIPv6Loopback {
			continue
		}
		out = appendUniquePrefix(out, m)
	}
	return out
}

func parseNeverPrefix(raw string) (netip.Prefix, bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return netip.Prefix{}, false
	}
	var pfx netip.Prefix
	if strings.IndexByte(s, '/') >= 0 {
		var err error
		pfx, err = netip.ParsePrefix(s)
		if err != nil {
			return netip.Prefix{}, false
		}
	} else {
		addr, err := netip.ParseAddr(s)
		if err != nil {
			return netip.Prefix{}, false
		}
		addr = addr.Unmap().WithZone("")
		pfx = netip.PrefixFrom(addr, addr.BitLen())
	}
	addr := pfx.Addr().WithZone("")
	// Only unmap strictly narrower IPv4-mapped IPv6 prefixes (bits > 96);
	// unmapping ::ffff:0:0/96 would produce 0.0.0.0/0 and block all IPv4.
	if addr.Is4In6() && pfx.Bits() > 96 {
		pfx = netip.PrefixFrom(addr.Unmap(), pfx.Bits()-96)
	} else {
		pfx = netip.PrefixFrom(addr, pfx.Bits())
	}
	return pfx.Masked(), true
}

func parseNeverPrefixes(raw []string) []netip.Prefix {
	if len(raw) == 0 {
		return nil
	}
	out := make([]netip.Prefix, 0, len(raw))
	for _, s := range raw {
		if pfx, ok := parseNeverPrefix(s); ok {
			out = appendUniquePrefix(out, pfx)
		}
	}
	return out
}

func appendUniquePrefix(dst []netip.Prefix, pfx netip.Prefix) []netip.Prefix {
	if slices.Contains(dst, pfx) {
		return dst
	}
	return append(dst, pfx)
}

func sandboxNeverPrefixes(ctx context.Context, info SandboxRunInfo) ([]netip.Prefix, bool) {
	out := panelCommonNeverPrefixes()
	ready := true
	if ex := activeSandboxExecutor.Load(); ex != nil {
		prefixes, ok := ex.neverPrefixesState(ctx)
		if !ok {
			ready = false
		}
		for _, pfx := range prefixes {
			out = appendUniquePrefix(out, pfx)
		}
	}
	for _, pfx := range parseNeverPrefixes(info.NeverCIDRs) {
		out = appendUniquePrefix(out, pfx)
	}
	return out, ready
}

// panelAuditLogCache caches shared per-task append-mode *sandbox.EgressLogger
// instances so concurrent panel dials serialize writes to the same task's
// egress.jsonl while holding zero file descriptors at rest and bounding cache
// memory strictly to panelAuditCacheMax entries.
const panelAuditCacheMax = 64

type panelAuditCacheEntry struct {
	logger   *sandbox.EgressLogger
	lastUsed time.Time
}

var (
	panelAuditCacheMu sync.Mutex
	panelAuditCache   = make(map[string]*panelAuditCacheEntry)
)

func panelAuditLogPath(info SandboxRunInfo) string {
	taskID := strings.TrimSpace(info.TaskID)
	if taskID == "" || sandbox.ValidateTaskID(taskID) != nil {
		return ""
	}
	if p := strings.TrimSpace(info.AuditLogPath); p != "" {
		return filepath.Clean(p)
	}
	if sandbox.ValidateTaskID(taskID) != nil {
		return ""
	}
	if root := strings.TrimSpace(os.Getenv(sandbox.EnvAuditRoot)); root != "" {
		return filepath.Join(filepath.Clean(root), taskID, "egress.jsonl")
	}
	if taskDir := strings.TrimSpace(info.TaskDir); taskDir != "" {
		clean := filepath.Clean(taskDir)
		parent := filepath.Dir(clean)
		if filepath.Base(parent) == "tasks" {
			dataDir := filepath.Dir(parent)
			if fi, err := os.Stat(dataDir); err == nil && fi.IsDir() {
				return filepath.Join(dataDir, "egress-audit", taskID, "egress.jsonl")
			}
		}
	}
	return ""
}

func panelAuditLoggerFor(info SandboxRunInfo) *sandbox.EgressLogger {
	logPath := panelAuditLogPath(info)
	if logPath == "" {
		return nil
	}
	taskID := strings.TrimSpace(info.TaskID)
	key := taskID + "\x00" + logPath
	now := time.Now()
	panelAuditCacheMu.Lock()
	defer panelAuditCacheMu.Unlock()
	if e, ok := panelAuditCache[key]; ok {
		e.lastUsed = now
		return e.logger
	}
	if len(panelAuditCache) >= panelAuditCacheMax {
		var oldestKey string
		var oldestTime time.Time
		for k, v := range panelAuditCache {
			if oldestKey == "" || v.lastUsed.Before(oldestTime) {
				oldestKey, oldestTime = k, v.lastUsed
			}
		}
		if oldestKey != "" {
			panelAuditCache[oldestKey].logger.Close()
			delete(panelAuditCache, oldestKey)
		}
	}
	l := sandbox.NewAppendEgressLogger(taskID, logPath, io.Discard)
	panelAuditCache[key] = &panelAuditCacheEntry{logger: l, lastUsed: now}
	return l
}

// auditedPanelConn counts bytes read and written on a direct/local panel dial
// and logs one structured allow entry to the task's egress.jsonl upon Close.
type auditedPanelConn struct {
	net.Conn
	bytes     atomic.Int64
	closeOnce sync.Once
	onClose   func(totalBytes int64)
}

func wrapAuditedPanelConn(conn net.Conn, pol *sandbox.EgressPolicy, host string, port int, resolvedIP, protocol string) net.Conn {
	if conn == nil || pol == nil || pol.Logger == nil {
		return conn
	}
	if tc, ok := conn.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
	}
	return &auditedPanelConn{
		Conn: conn,
		onClose: func(n int64) {
			pol.LogDecision(host, port, resolvedIP, protocol, "allow", n)
		},
	}
}

func (c *auditedPanelConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if n > 0 {
		c.bytes.Add(int64(n))
	}
	return n, err
}

func (c *auditedPanelConn) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	if n > 0 {
		c.bytes.Add(int64(n))
	}
	return n, err
}

func (c *auditedPanelConn) Close() error {
	err := c.Conn.Close()
	c.closeOnce.Do(func() {
		if c.onClose != nil {
			c.onClose(c.bytes.Load())
		}
	})
	return err
}

func (c *auditedPanelConn) CloseWrite() error {
	if hc, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return hc.CloseWrite()
	}
	return nil
}

// SandboxEgressPolicy is the task's sandbox.EgressPolicy for ctx, the one
// WebFetch enforces in ARTEX_SANDBOX=required mode: the scope domains and CIDRs
// of the run, or, when they do not parse or the run carries none, a policy that
// allows nothing. When a health-capable runner is attached in required mode,
// checks fail closed until runner NeverCIDRs discovery succeeds at least once.
// With the scope guard on it is the guard's policy.
func SandboxEgressPolicy(ctx context.Context) *sandbox.EgressPolicy {
	if g := networkGuard.Load(); g != nil {
		return g.Policy(ctx)
	}
	info, _ := SandboxRunInfoFromContext(ctx)
	logger := panelAuditLoggerFor(info)
	pol, err := sandbox.NewEgressPolicy(info.TaskID, info.ScopeDomains, info.ScopeCIDRs, logger)
	if err != nil {
		pol, _ = sandbox.NewEgressPolicy(info.TaskID, nil, nil, logger)
	} else if err := pol.SetDeny(info.DenyRules); err != nil {
		// A block rule that cannot be parsed must not widen egress: an empty
		// policy allows nothing. Reload stays wired, so a corrected scope or
		// rule set is picked up without a new run.
		pol, _ = sandbox.NewEgressPolicy(info.TaskID, nil, nil, logger)
	}
	never, ready := sandboxNeverPrefixes(ctx, info)
	pol.Never = never
	if !ready {
		pol.SetFailClosed(sandboxNeverUndiscoveredReason)
	}
	dynamicScope := info.RefreshScope != nil || info.ResolveScope != nil || info.ResolveDeny != nil
	ex := activeSandboxExecutor.Load()
	if dynamicScope || ex.hasHealthRunner() {
		pol.Reload = func(reloadCtx context.Context) (*sandbox.EgressPolicy, error) {
			if reloadCtx == nil {
				reloadCtx = context.Background()
			}
			fresh := info
			if dynamicScope {
				var err error
				fresh, err = CurrentSandboxRunInfo(context.WithValue(reloadCtx, sandboxCtxKey{}, info))
				if err != nil {
					return nil, err
				}
			}
			freshLogger := panelAuditLoggerFor(fresh)
			current, err := sandbox.NewEgressPolicy(fresh.TaskID, fresh.ScopeDomains, fresh.ScopeCIDRs, freshLogger)
			if err != nil {
				if dynamicScope {
					return nil, err
				}
				current, _ = sandbox.NewEgressPolicy(fresh.TaskID, nil, nil, freshLogger)
			} else if err := current.SetDeny(fresh.DenyRules); err != nil {
				// A refresh must carry the block rules too: without this a policy
				// rebuilt mid-task would silently drop every block rule it had.
				if dynamicScope {
					return nil, fmt.Errorf("refresh deny rules: %w", err)
				}
				current, _ = sandbox.NewEgressPolicy(fresh.TaskID, nil, nil, freshLogger)
			}
			never, ready := sandboxNeverPrefixes(reloadCtx, fresh)
			current.Never = never
			if !ready {
				current.SetFailClosed(sandboxNeverUndiscoveredReason)
			}
			return current, nil
		}
	}
	return pol
}

// RecordingProxyPin makes dial open every upstream connection of the client
// connection the caller has just opened to the recording proxy from local
// RecordingProxyPin is the upstream pin callback of the recording proxy
// (traffic.Traffic.PinUpstream). taskID attributes every exchange recorded on
// the pinned connection ("" when unknown). dial checks target and opens the
// address it approves with open, the proxy's own way out of this host (its
// global egress proxy when one is set). release ends the pin.
type RecordingProxyPin func(ctx context.Context, local net.Addr, taskID string, dial func(ctx context.Context, network, target string, open func(ctx context.Context, network, addr string) (net.Conn, error)) (net.Conn, error)) (release func(), err error)

// RecordingProxyTaskURL mints a per-task HMAC-attributed proxy URL for
// non-sandbox connections to the recording proxy (traffic.Traffic.TaskProxyURL).
type RecordingProxyTaskURL func(rawURL, taskID string, paced bool) string

// RecordingProxyPanelURL mints an internal loopback panel proxy URL for
// unattributed panel callers (traffic.Traffic.PanelProxyURL).
type RecordingProxyPanelURL func() string

// recordingProxy is the traffic recording proxy registered by
// SetSandboxRecordingProxy: its host:port, the only proxy hop the sandbox
// dialer opens without checking it as a target (see SandboxProxyHop), and the
// pin that hands the proxy's own upstream dials to the task egress policy.
type recordingProxyRegistration struct {
	hop string
	pin RecordingProxyPin
}

var (
	recordingProxy         atomic.Pointer[recordingProxyRegistration]
	recordingProxyTaskURL  atomic.Pointer[RecordingProxyTaskURL]
	recordingProxyPanelURL atomic.Pointer[RecordingProxyPanelURL]
)

// SetSandboxRecordingProxy registers the address of the panel's traffic
// recording proxy (traffic.ProxyAddr, "http://127.0.0.1:8788" by default) and
// its pin. In ARTEX_SANDBOX=required mode a panel tool that goes through this
// proxy while capture is on dials it, not the target: the dial is a proxy hop,
// and the sandbox dialer opens it for this exact host:port only. The proxy
// would then resolve and dial the target itself, with no policy: the dialer
// pins each such connection, so the proxy's upstream dials are made by the
// task egress policy instead (sandboxScopeDialContextDynamic). "" or a nil pin
// clears the registration: without a pin there is no hop.
func SetSandboxRecordingProxy(proxyURL string, pin RecordingProxyPin) {
	recordingProxy.Store(&recordingProxyRegistration{hop: proxyHostPort(proxyURL), pin: pin})
	if proxyURL == "" || pin == nil {
		recordingProxyTaskURL.Store(nil)
		recordingProxyPanelURL.Store(nil)
	}
}

// SetRecordingProxyTaskURL registers the callback that mints per-task
// authenticated proxy URLs for non-sandbox connections to the recording proxy.
// Passing nil clears the registration.
func SetRecordingProxyTaskURL(fn RecordingProxyTaskURL) {
	if fn == nil {
		recordingProxyTaskURL.Store(nil)
		return
	}
	recordingProxyTaskURL.Store(&fn)
}

// SetRecordingProxyPanelURL registers the callback that mints internal panel
// authenticated proxy URLs for loopback callers without a task id.
// Passing nil clears the registration.
func SetRecordingProxyPanelURL(fn RecordingProxyPanelURL) {
	if fn == nil {
		recordingProxyPanelURL.Store(nil)
		return
	}
	recordingProxyPanelURL.Store(&fn)
}

// RecordingProxyPanelURLFor returns the signed internal panel proxy URL when
// proxyURL matches the registered recording proxy and a panel URL signer is
// registered; otherwise it returns proxyURL unchanged.
func RecordingProxyPanelURLFor(proxyURL string) string {
	if SandboxProxyHop(proxyURL) == "" {
		return proxyURL
	}
	fn := recordingProxyPanelURL.Load()
	if fn == nil || *fn == nil {
		return proxyURL
	}
	if signed := (*fn)(); signed != "" {
		return signed
	}
	return proxyURL
}

// recordingProxyHopFor returns the registered recording proxy's host:port when
// proxy targets that proxy, accepting either an unsigned address or one
// already carrying internal recording-proxy userinfo (artex-task, artex-panel,
// artex-pace). Arbitrary third-party userinfo is still rejected.
func recordingProxyHopFor(proxy string) string {
	reg := recordingProxy.Load()
	if reg == nil || reg.hop == "" || reg.pin == nil {
		return ""
	}
	if hop := proxyHostPort(proxy); hop == reg.hop {
		return hop
	}
	raw := strings.TrimSpace(proxy)
	if raw == "" {
		return ""
	}
	if !strings.Contains(raw, "://") {
		raw = "http://" + raw
	}
	u, err := url.Parse(raw)
	if err != nil || !strings.EqualFold(u.Scheme, "http") || u.User == nil || u.Hostname() == "" || u.Port() == "" {
		return ""
	}
	switch u.User.Username() {
	case "artex-task", "artex-panel", "artex-pace":
	default:
		return ""
	}
	if hop := net.JoinHostPort(u.Hostname(), u.Port()); hop == reg.hop {
		return hop
	}
	return ""
}

// RecordingProxyPinnedDialContext wraps baseDial so connections targeting the
// registered recording proxy are pinned via PinUpstream in non-sandbox mode.
// Context metadata such as traffic.WithCustomToolRedaction and task attribution
// is propagated directly into the recording proxy's per-connection route while
// targets are still dialed through open (respecting any global egress proxy).
func RecordingProxyPinnedDialContext(proxyURL string, baseDial func(ctx context.Context, network, addr string) (net.Conn, error)) func(ctx context.Context, network, addr string) (net.Conn, error) {
	hop := recordingProxyHopFor(proxyURL)
	if baseDial == nil {
		baseDial = (&net.Dialer{}).DialContext
	}
	if hop == "" {
		return baseDial
	}
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		if addr != hop {
			return baseDial(ctx, network, addr)
		}
		reg := recordingProxy.Load()
		if reg == nil || reg.pin == nil || reg.hop != hop {
			return nil, fmt.Errorf("recording proxy %s cannot pin its upstream connections", hop)
		}
		conn, err := baseDial(ctx, network, hop)
		if err != nil {
			return nil, err
		}
		taskID := recordingProxyTaskID(ctx, nil)
		release, err := reg.pin(ctx, conn.LocalAddr(), taskID, func(legCtx context.Context, network, target string, open func(ctx context.Context, network, addr string) (net.Conn, error)) (net.Conn, error) {
			return open(legCtx, network, target)
		})
		if err != nil {
			_ = conn.Close()
			return nil, err
		}
		pinned := &pinnedHopConn{Conn: conn, release: release}
		return pinned, nil
	}
}

// RecordingProxyTaskURLFor returns proxyURL carrying per-task attribution
// credentials when proxyURL matches the registered recording proxy, taskID is
// non-empty, and a task URL signer is registered. For unpaced callers with an
// empty taskID it falls back to RecordingProxyPanelURLFor when a panel URL
// signer is registered; otherwise it returns proxyURL unchanged.
func RecordingProxyTaskURLFor(proxyURL, taskID string, paced bool) string {
	taskID = strings.TrimSpace(taskID)
	if SandboxProxyHop(proxyURL) == "" {
		return proxyURL
	}
	if taskID == "" {
		if !paced {
			return RecordingProxyPanelURLFor(proxyURL)
		}
		return proxyURL
	}
	fn := recordingProxyTaskURL.Load()
	if fn == nil || *fn == nil {
		return proxyURL
	}
	return (*fn)(proxyURL, taskID, paced)
}

// recordingProxyTaskID extracts the owning task id for traffic attribution from
// ctx (TrafficTaskID, RunInfo, TargetScope, SandboxRunInfo) or falls back to policy.TaskID.
func recordingProxyTaskID(ctx context.Context, policy *sandbox.EgressPolicy) string {
	if ctx != nil {
		if id := TrafficTaskIDFrom(ctx); id != "" {
			return id
		}
		if ri := RunInfoFrom(ctx); ri.TaskID > 0 {
			return strconv.FormatInt(ri.TaskID, 10)
		}
		if scope, ok := intercept.TargetScopeFromContext(ctx); ok {
			if id := strings.TrimSpace(scope.TaskID); id != "" {
				return id
			}
		}
		if info, ok := SandboxRunInfoFromContext(ctx); ok {
			if id := strings.TrimSpace(info.TaskID); id != "" {
				return id
			}
		}
	}
	if policy != nil {
		if id := strings.TrimSpace(policy.TaskID); id != "" {
			return id
		}
	}
	return ""
}

// SandboxProxyHop returns the host:port the sandbox dialer opens as a proxy
// hop for a tool whose transport uses proxy: proxy's own address when it is
// the registered recording proxy (unsigned or carrying internal recording-proxy
// userinfo), "" for any other proxy, third-party credentials, or none. The
// target URL and every redirect hop are checked against the task egress policy
// before the request is sent (sandboxScopeWebFetchTool, sandboxRedirectCheck),
// as they are behind any proxy, and the connection the proxy opens for them is
// checked and pinned by the same policy.
func SandboxProxyHop(proxy string) string {
	return recordingProxyHopFor(proxy)
}

// dialRecordingProxyHop opens the recording proxy for a panel tool and pins
// the connection: every upstream connection the proxy opens for it is dialled
// by the policy policyFn returns at that time (resolved, checked and pinned in
// one place), under the values of the tool's own dial context. Without a
// registered pin for hop the dial is refused, so a tool never reaches a proxy
// that would dial unchecked.
func dialRecordingProxyHop(ctx context.Context, label string, policy *sandbox.EgressPolicy, policyFn func(context.Context) *sandbox.EgressPolicy, hop string, scoped bool, network string, baseDial func(ctx context.Context, network, addr string) (net.Conn, error)) (net.Conn, error) {
	reg := recordingProxy.Load()
	if reg == nil || reg.pin == nil || reg.hop != hop {
		return nil, fmt.Errorf("sandbox %s blocked: the recording proxy %s cannot pin its upstream connections", label, hop)
	}
	if baseDial == nil {
		baseDial = (&net.Dialer{}).DialContext
	}
	conn, err := baseDial(ctx, network, hop)
	if err != nil {
		return nil, err
	}
	values := context.WithoutCancel(ctx)
	taskID := recordingProxyTaskID(ctx, policy)
	release, err := reg.pin(ctx, conn.LocalAddr(), taskID, func(legCtx context.Context, network, target string, open func(ctx context.Context, network, addr string) (net.Conn, error)) (net.Conn, error) {
		dialCtx, cancel := context.WithCancel(values)
		defer cancel()
		defer context.AfterFunc(legCtx, cancel)()
		return sandboxScopeDialContextDynamicScoped(label, policyFn, "", scoped, open)(dialCtx, network, target)
	})
	if err != nil {
		conn.Close()
		return nil, fmt.Errorf("sandbox %s blocked: %w", label, err)
	}
	return &pinnedHopConn{Conn: conn, release: release}, nil
}

// pinnedHopConn ends the upstream pin of a recording proxy connection when
// the connection closes.
type pinnedHopConn struct {
	net.Conn
	once    sync.Once
	release func()
}

func (c *pinnedHopConn) Close() error {
	c.once.Do(c.release)
	return c.Conn.Close()
}

// proxyHostPort is the host:port net/http dials for an http proxy URL (a bare
// host:port is read as http), or "" when raw is empty, is not http, carries
// credentials or names no port.
func proxyHostPort(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	if !strings.Contains(raw, "://") {
		raw = "http://" + raw
	}
	u, err := url.Parse(raw)
	if err != nil || !strings.EqualFold(u.Scheme, "http") || u.User != nil || u.Hostname() == "" || u.Port() == "" {
		return ""
	}
	return net.JoinHostPort(u.Hostname(), u.Port())
}

// SandboxScopeDialContext wraps baseDial so every TCP connection a panel tool
// makes in ARTEX_SANDBOX=required mode validates and pins the target IP via the
// task's sandbox.EgressPolicy (blocking non-scope IPs, IMDS, loopback, RFC1918,
// and IPv6). It sees each hop on a direct connection; through a proxy it only
// sees the proxy, and sandboxRedirectCheck checks the hop. label names the tool
// in a refusal.
func SandboxScopeDialContext(label string, policy *sandbox.EgressPolicy, baseDial func(ctx context.Context, network, addr string) (net.Conn, error)) func(ctx context.Context, network, addr string) (net.Conn, error) {
	return SandboxScopeDialContextVia(label, policy, "", baseDial)
}

// SandboxScopeDialContextVia is SandboxScopeDialContext for a transport whose
// proxy is hop (SandboxProxyHop): a connection to exactly hop is opened through
// baseDial as a pinned proxy hop (dialRecordingProxyHop), every other one is
// checked as before.
func SandboxScopeDialContextVia(label string, policy *sandbox.EgressPolicy, hop string, baseDial func(ctx context.Context, network, addr string) (net.Conn, error)) func(ctx context.Context, network, addr string) (net.Conn, error) {
	return sandboxScopeDialContextDynamic(label, func(context.Context) *sandbox.EgressPolicy { return policy }, hop, baseDial)
}

func sandboxScopeDialContextDynamic(label string, policyFn func(context.Context) *sandbox.EgressPolicy, hop string, baseDial func(ctx context.Context, network, addr string) (net.Conn, error)) func(ctx context.Context, network, addr string) (net.Conn, error) {
	return sandboxScopeDialContextDynamicScoped(label, policyFn, hop, false, baseDial)
}

func sandboxScopeDialContextDynamicScoped(label string, policyFn func(context.Context) *sandbox.EgressPolicy, hop string, scoped bool, baseDial func(ctx context.Context, network, addr string) (net.Conn, error)) func(ctx context.Context, network, addr string) (net.Conn, error) {
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		var policy *sandbox.EgressPolicy
		if policyFn != nil {
			policy = policyFn(ctx)
		}
		if policy == nil {
			return nil, fmt.Errorf("sandbox %s blocked: missing task egress policy", label)
		}
		if hop != "" && addr == hop {
			// The recording proxy itself, not a target: the proxy connects to
			// the target, and the pin makes that connection one of policy's.
			return dialRecordingProxyHop(ctx, label, policy, policyFn, hop, scoped, network, baseDial)
		}
		host, portStr, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, fmt.Errorf("sandbox %s blocked invalid target %q: %w", label, addr, err)
		}
		port, err := strconv.Atoi(portStr)
		if err != nil || port <= 0 || port > 65535 {
			return nil, fmt.Errorf("sandbox %s blocked invalid port %q", label, portStr)
		}
		proto := panelDialProtocol(label)
		targetHostPort := net.JoinHostPort(host, strconv.Itoa(port))
		useSandboxProxy := SandboxTaskDialEnabled()
		pinnedIP, err := policy.ResolveAndCheckPort(ctx, host, port)
		if err != nil {
			if useSandboxProxy && errors.Is(err, sandbox.ErrEgressDNS) {
				if _, ctxScoped := intercept.TargetScopeFromContext(ctx); scoped && !ctxScoped {
					// Fail closed with TARGET_GATE_UNAVAILABLE when a scoped
					// tool is invoked without its session target scope.
					_, gateErr := intercept.PinnedDialerVia(label, true, nil)(ctx, network, targetHostPort)
					policy.LogDecision(host, port, "", proto, "deny", 0)
					return nil, gateErr
				}
				if !intercept.GateOn(ctx) && policy.AllowsDomainPort(host, port) {
					// Let artex-egress-<id> resolve using its own ARTEX_TASK_DNS /
					// ARTEX_TASK_EXTRA_HOSTS and log the authoritative decision.
					conn, derr := SandboxTaskDial(ctx, label, network, targetHostPort)
					if derr != nil && errors.Is(derr, sandbox.ErrEgressDenied) {
						return nil, fmt.Errorf("sandbox %s blocked: %w", label, derr)
					}
					return conn, derr
				}
			}
			ipStr := ""
			if pinnedIP.IsValid() {
				ipStr = pinnedIP.String()
			}
			policy.LogDecision(host, port, ipStr, proto, sandbox.EgressDenyDecision(err), 0)
			return nil, fmt.Errorf("sandbox %s blocked: %w", label, err)
		}
		pinnedAddr := net.JoinHostPort(pinnedIP.String(), strconv.Itoa(port))
		// Record the real hostname this already-validated address stands for,
		// so a target-identity gate further down the dial (intercept.PinnedDialer)
		// checks and pins the connection on the hostname an operator actually
		// approves, instead of only ever seeing the resolved address. This adds
		// no second resolution and does not change what address is dialed: the
		// policy-checked pinnedAddr below is unchanged from before.
		ctx = intercept.WithSandboxIdentity(ctx, host, pinnedIP)
		if useSandboxProxy {
			tunnelOpen := func(octx context.Context, netw, dialedAddr string) (net.Conn, error) {
				return SandboxTaskDialPinned(octx, label, netw, targetHostPort, extractPinnedIP(dialedAddr))
			}
			conn, derr := intercept.PinnedDialerVia(label, scoped, tunnelOpen)(ctx, network, pinnedAddr)
			if derr != nil {
				if _, blocked := intercept.IsTargetBlocked(derr); blocked {
					policy.LogDecision(host, port, pinnedIP.String(), proto, "deny", 0)
					return nil, derr
				}
				if errors.Is(derr, sandbox.ErrEgressDenied) {
					return nil, fmt.Errorf("sandbox %s blocked: %w", label, derr)
				}
				return nil, derr
			}
			return conn, nil
		}
		var conn net.Conn
		if baseDial != nil {
			conn, err = baseDial(ctx, network, pinnedAddr)
		} else {
			var d net.Dialer
			conn, err = d.DialContext(ctx, network, pinnedAddr)
		}
		if err != nil {
			decision := sandbox.EgressDecisionError
			if _, blocked := intercept.IsTargetBlocked(err); blocked {
				decision = "deny"
			} else if ctx.Err() != nil {
				decision = sandbox.EgressDecisionCancelled
			}
			policy.LogDecision(host, port, pinnedIP.String(), proto, decision, 0)
			return nil, err
		}
		return wrapAuditedPanelConn(conn, policy, host, port, pinnedIP.String(), proto), nil
	}
}

// sandboxRedirectCheck refuses a WebFetch redirect hop to a URL the task's
// egress policy does not allow, before check runs. Through a proxy the sandbox
// dialer only sees the proxy, so this is where each hop is checked. A nil
// policy refuses every hop.
func sandboxRedirectCheck(policy *sandbox.EgressPolicy, check func(*http.Request, []*http.Request) error) func(*http.Request, []*http.Request) error {
	if policy == nil {
		return sandboxRedirectCheckDynamic(nil, check)
	}
	return sandboxRedirectCheckDynamic(func(context.Context) *sandbox.EgressPolicy { return policy }, check)
}

func sandboxRedirectCheckDynamic(policyFn func(context.Context) *sandbox.EgressPolicy, check func(*http.Request, []*http.Request) error) func(*http.Request, []*http.Request) error {
	return func(req *http.Request, via []*http.Request) error {
		var policy *sandbox.EgressPolicy
		if policyFn != nil {
			policy = policyFn(req.Context())
		}
		if policy == nil {
			return errors.New("sandbox WebFetch blocked redirect: missing task egress policy")
		}
		if err := sandboxCheckURL(req.Context(), policy, req.URL.String(), "WebFetch"); err != nil {
			return fmt.Errorf("sandbox WebFetch blocked redirect: %w", err)
		}
		return check(req, via)
	}
}

// sandboxScopeWebFetchTool gates WebFetch inputs against the task's
// sandbox.EgressPolicy before Norma issues any HTTP request.
type sandboxScopeWebFetchTool struct {
	actool.CoreTool
	policy   *sandbox.EgressPolicy
	policyFn func(context.Context) *sandbox.EgressPolicy
	outerCtx context.Context
}

func (t *sandboxScopeWebFetchTool) Call(ctx context.Context, input json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
	if t.outerCtx != nil {
		ctx = inheritSandboxRunInfo(ctx, t.outerCtx)
	}
	if EgressEnforced() {
		var in struct {
			URL string `json:"url"`
		}
		if err := json.Unmarshal(input, &in); err != nil {
			return actool.Errorf(fmt.Sprintf("Error: invalid WebFetch arguments: %v", err)), nil
		}
		pol := t.policy
		if t.policyFn != nil {
			pol = t.policyFn(ctx)
		}
		if pol == nil {
			return actool.Errorf("Error: sandbox WebFetch blocked: missing task egress policy"), nil
		}
		if err := sandboxCheckURL(ctx, pol, in.URL, "WebFetch"); err != nil {
			return actool.Errorf(fmt.Sprintf("Error: sandbox WebFetch blocked: %v", err)), nil
		}
	}
	return t.CoreTool.Call(ctx, input, tc)
}
