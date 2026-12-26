package intercept

import (
	"context"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/sandbox"
)

// ADBEndpointsEnv is an opt-in comma- or whitespace-separated list of exact
// host:port ADB device or server endpoints (for example
// "192.168.1.50:5555,127.0.0.1:5037", optional "tcp:" prefix). Configured
// endpoints are treated as worker-command-only platform exemptions: they are
// never written to task_scope, never exempt direct panel connections or
// non-worker tools, and remain subordinate to asset block rules.
const ADBEndpointsEnv = "ARTEX_ADB_ENDPOINTS"

type workerExemptionsKey struct{}

type runtimeEgressKey struct{}

// WithRuntimeEgress marks mandatory sandbox execution. Only trusted context
// setup may set this; tool arguments cannot opt out of the target gate. It
// applies to Bash and py_exec preflight and rendered command/script handlers,
// never to a custom tool's generic preflight: its kind can change during an
// intent.
func WithRuntimeEgress(ctx context.Context) context.Context {
	return context.WithValue(ctx, runtimeEgressKey{}, true)
}

// WithWorkerCommandExemptions attaches exact host:port platform endpoints
// (such as an ADB device endpoint) that only worker commands on ctx may name
// without an approval. Only trusted context setup may set this; tool arguments
// cannot opt out of the target gate, and entries never exempt direct panel
// connections or override asset block rules.
func WithWorkerCommandExemptions(ctx context.Context, endpoints ...string) context.Context {
	if len(endpoints) == 0 {
		return ctx
	}
	prev, _ := ctx.Value(workerExemptionsKey{}).([]string)
	merged := make([]string, 0, len(prev)+len(endpoints))
	merged = append(merged, prev...)
	merged = append(merged, endpoints...)
	return context.WithValue(ctx, workerExemptionsKey{}, merged)
}

// SetWorkerCommandExemptions installs the function that lists platform
// endpoints (exact host:port, e.g. ADB device endpoints from ARTEX_ADB_ENDPOINTS)
// exempt only for worker commands (Bash, py_exec, interactive shell, and rendered
// command/script tools). Entries are computed at check time, never written to
// task_scope, never applied to direct panel connections or non-worker tools,
// and never override asset block rules.
func (i *Interceptor) SetWorkerCommandExemptions(f func() []string) {
	i.mu.Lock()
	i.workerExempt = f
	i.mu.Unlock()
}

// ADBEndpointsFromEnv parses ARTEX_ADB_ENDPOINTS into normalized exact host:port
// target keys, dropping invalid or disallowed entries.
func ADBEndpointsFromEnv() []string {
	return ParseADBEndpoints(os.Getenv(ADBEndpointsEnv))
}

// ParseADBEndpoints parses a comma- or whitespace-separated list of ADB
// endpoints (exact host:port, optional tcp: or tcp:// prefix) into canonical
// db.TargetKey entries. Bare hosts without a port, CIDRs, and link-local,
// cloud-metadata, unspecified, 0.0.0.0/8, or multicast addresses are refused.
// Loopback (e.g. 127.0.0.1:5555, [::1]:5555) is permitted for local emulators.
func ParseADBEndpoints(raw string) []string {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	fields := strings.FieldsFunc(raw, func(r rune) bool {
		return r == ',' || r == ' ' || r == '\t' || r == '\n' || r == '\r'
	})
	return normalizeWorkerExemptionKeys(fields)
}

// IsADBEndpoint reports whether raw names an exact host:port endpoint listed in
// ARTEX_ADB_ENDPOINTS (also accepting URLs or tcp: prefixes whose host and port
// match). A bare host/IP without a matching port returns false.
func IsADBEndpoint(raw string) bool {
	configured := ADBEndpointsFromEnv()
	if len(configured) == 0 {
		return false
	}
	key, ok := workerExemptionKey(raw)
	if !ok {
		t, tok := NormalizeTarget(raw)
		if !tok || t.Port == 0 || t.Kind == TargetCIDR {
			return false
		}
		key = db.TargetKey(t.Host, t.Port)
	}
	for _, ep := range configured {
		if ep == key {
			return true
		}
	}
	return false
}

// workerCommandTool reports whether tool runs its command in the sandbox
// worker: Bash, py_exec and the interactive shell. Monitor runs in the panel and
// is not offered while the sandbox is required.
func workerCommandTool(tool string, input []byte) bool {
	if inner, _, ok := UnwrapExtraTool(tool, input); ok {
		tool = inner
	}
	switch tool {
	case "Bash", "py_exec", "shell_open", "shell_send":
		return true
	}
	return false
}

// runtimeEgressOwnsCall reports whether the sandbox proxy enforces the egress of
// the call, so that its text needs no scan. This holds for Bash and py_exec only:
// with a required sandbox both run in the task's worker or fail.
func runtimeEgressOwnsCall(ctx context.Context, tool string, input []byte) bool {
	if inner, _, ok := UnwrapExtraTool(tool, input); ok {
		tool = inner
	}
	enabled, _ := ctx.Value(runtimeEgressKey{}).(bool)
	return enabled && (tool == "Bash" || tool == "py_exec")
}

// runtimeEgressMayOwnCall skips only task-scoped calls with no enabled block
// rules or task allow rules. The proxy's allowlist includes task allow rules,
// but those do not replace a target-gate pin; retain the classic scan for them.
// Until #821 covers runtime denies, all block kinds also require the scan.
func (i *Interceptor) runtimeEgressMayOwnCall(ctx context.Context, scope TargetScope) (bool, TargetResult) {
	enabled, _ := ctx.Value(runtimeEgressKey{}).(bool)
	if !enabled {
		return false, TargetResult{}
	}
	ref, err := scope.ref()
	if err != nil || ref.TaskID <= 0 {
		// Retests use a conversation scope despite their sandbox identity.
		// Preserve the normal gate, including commands with no declared target.
		return false, TargetResult{}
	}
	if i == nil || i.targets == nil {
		return false, TargetResult{Code: TargetGateUnavailable, Reason: "runtime egress: policy unavailable"}
	}
	rules, err := i.targets.BlockRules(ref)
	if err != nil {
		return false, TargetResult{Code: TargetGateUnavailable, Reason: "runtime egress: cannot read block policy"}
	}
	for _, rule := range rules {
		if rule.Enabled {
			return false, TargetResult{}
		}
	}
	allows, err := i.targets.TaskAllowRules(ref)
	if err != nil {
		return false, TargetResult{Code: TargetGateUnavailable, Reason: "runtime egress: cannot read task allow policy"}
	}
	for _, rule := range allows {
		if rule.Enabled {
			return false, TargetResult{}
		}
	}
	return true, TargetResult{}
}

type ownProxyHostsKey struct{}

// WithOwnProxyHosts lets the gate exempt the addresses the runner last reported
// for a task's egress proxy, besides its name. An address arrives with a
// command's response and changes when the proxy restarts, so hosts is called at
// each check.
func WithOwnProxyHosts(ctx context.Context, hosts func(taskID int64) []string) context.Context {
	return context.WithValue(ctx, ownProxyHostsKey{}, hosts)
}

// ownProxyExemptions are the HTTP and SOCKS ports of the task's own egress
// proxy, by name and by reported address, for a call the sandbox runs for that
// task. The worker reaches the network only through that proxy, which enforces
// the task's egress policy itself, and its name resolves only on the task
// network: an approval for it could never succeed.
func ownProxyExemptions(ctx context.Context, ref db.TargetScopeRef) []string {
	enabled, _ := ctx.Value(runtimeEgressKey{}).(bool)
	if !enabled || ref.TaskID <= 0 {
		return nil
	}
	hosts := []string{sandbox.ProxyName(strconv.FormatInt(ref.TaskID, 10))}
	if lookup, _ := ctx.Value(ownProxyHostsKey{}).(func(int64) []string); lookup != nil {
		hosts = append(hosts, lookup(ref.TaskID)...)
	}
	keys := make([]string, 0, 2*len(hosts))
	for _, h := range hosts {
		keys = append(keys, db.TargetKey(h, sandbox.DefaultProxyPort), db.TargetKey(h, sandbox.DefaultSocksPort))
	}
	return keys
}

// workerCommandExemptions returns all derived target keys exempt for a worker
// command: the task's own sandbox egress proxy ports plus any operator-configured
// worker platform endpoints (such as ADB device endpoints) from
// SetWorkerCommandExemptions or trusted context setup.
func (i *Interceptor) workerCommandExemptions(ctx context.Context, ref db.TargetScopeRef) []string {
	out := ownProxyExemptions(ctx, ref)
	var raw []string
	if i != nil {
		i.mu.RLock()
		f := i.workerExempt
		i.mu.RUnlock()
		if f != nil {
			raw = append(raw, f()...)
		}
	}
	if ctx != nil {
		if ctxEndpoints, _ := ctx.Value(workerExemptionsKey{}).([]string); len(ctxEndpoints) > 0 {
			raw = append(raw, ctxEndpoints...)
		}
	}
	if len(raw) == 0 {
		return out
	}
	seen := make(map[string]bool, len(out)+len(raw))
	for _, k := range out {
		seen[k] = true
	}
	for _, key := range normalizeWorkerExemptionKeys(raw) {
		if !seen[key] {
			seen[key] = true
			out = append(out, key)
		}
	}
	return out
}

func normalizeWorkerExemptionKeys(entries []string) []string {
	var out []string
	seen := map[string]bool{}
	for _, entry := range entries {
		if key, ok := workerExemptionKey(entry); ok && !seen[key] {
			seen[key] = true
			out = append(out, key)
		}
	}
	return out
}

// workerExemptionKey normalizes one exact host:port platform endpoint (with
// optional tcp: or tcp:// prefix) into db.TargetKey(host, port). Bare hosts
// without a port, CIDRs, URLs with paths/userinfo, invalid hostnames, and
// link-local, cloud-metadata, unspecified, 0.0.0.0/8, or multicast addresses
// are rejected. Loopback is allowed so local emulators and adb servers work.
func workerExemptionKey(raw string) (string, bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", false
	}
	lower := toLowerFast(s)
	switch {
	case strings.HasPrefix(lower, "tcp://"):
		s = s[len("tcp://"):]
	case strings.HasPrefix(lower, "tcp:"):
		s = s[len("tcp:"):]
	}
	if strings.ContainsAny(s, "/?#@") {
		return "", false
	}
	host, portStr, err := net.SplitHostPort(s)
	if err != nil {
		return "", false
	}
	port := validPort(portStr)
	if port == 0 {
		return "", false
	}
	kind, normHost, ok := normalizeHost(host, true)
	if !ok || kind == TargetCIDR {
		return "", false
	}
	switch kind {
	case TargetDomain:
		if !validHostname(normHost) {
			return "", false
		}
	case TargetIP:
		addr, err := netip.ParseAddr(normHost)
		if err != nil {
			return "", false
		}
		addr = addr.Unmap().WithZone("")
		if !addr.IsLoopback() && ValidateExemptionHost(addr.String()) != nil {
			return "", false
		}
		normHost = addr.String()
	default:
		return "", false
	}
	return db.TargetKey(normHost, port), true
}
