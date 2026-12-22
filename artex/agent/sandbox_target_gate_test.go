package agent

import (
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/artex/sandbox"
)

// The tests below cover the review points raised on the hostname-pin fix
// above: an unapproved host, a stale sandbox identity rebinding onto a
// different address, a literal IP in scope, PinnedDialerDirect (used by a
// custom tool's own proxy hop), a name-only-approved pin, and an asset block
// rule matched by IP. Each proves one property the fix must hold, beyond the
// single happy path TestSandboxedWebFetchHonorsHostnamePin already covers.

// TestSandboxedWebFetchUnapprovedHostBlocked proves the sandbox identity fix
// never substitutes for an operator's approval: a hostname the sandbox
// egress policy happily resolves and validates (it is in scope) still needs
// its own pin, exactly as before the fix. Without this, conflating "address
// is in scope" with "an operator approved this host" would be a serious
// regression of the gate itself.
func TestSandboxedWebFetchUnapprovedHostBlocked(t *testing.T) {
	requireSandboxForTest(t)
	d := testDB(t)
	t.Cleanup(func() { _ = d.Close() })

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		_, _ = w.Write([]byte("SHOULD_NOT_BE_REACHED")) //nolint:errcheck
	}))
	t.Cleanup(srv.Close)

	on := true
	task, err := d.CreateTaskWithOptions("unapproved host probe", "prove a hostname the gate never approved stays blocked under ARTEX_SANDBOX=required even though the sandbox resolved and validated its address", db.TaskCreateOptions{TargetGate: &on})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	taskID := fmt.Sprint(task.ID)
	target := strings.Replace(srv.URL, "127.0.0.1", "localhost", 1)

	srvIP, _, err := net.SplitHostPort(srv.Listener.Addr().String())
	if err != nil {
		t.Fatalf("parse httptest server address %q: %v", srv.Listener.Addr(), err)
	}
	srvAddr, err := netip.ParseAddr(srvIP)
	if err != nil {
		t.Fatalf("parse httptest server IP %q: %v", srvIP, err)
	}

	scope := gatedScope(t, d, taskID)
	// Deliberately no pinTarget call: nothing has approved "localhost".

	ctx := intercept.WithTargetScope(t.Context(), scope)
	ctx = WithSandboxRunInfo(ctx, SandboxRunInfo{
		TaskID:       taskID,
		ScopeDomains: []string{"localhost"},
		ScopeCIDRs:   []string{srvAddr.String() + "/32"},
	})
	ctx = sandbox.WithResolver(ctx, offlineResolver(map[string]string{"localhost": srvAddr.String()}))

	body, isErr := callWebFetch(t, ctx, "", target+"/ok")
	if !isErr || !strings.Contains(body, intercept.TargetApprovalPending) {
		t.Fatalf("sandboxed WebFetch to an unapproved hostname: isError=%v body=%q, want %s", isErr, body, intercept.TargetApprovalPending)
	}
}

// TestSandboxIdentityDoesNotLeakToMismatchedAddress proves a sandbox identity
// recorded in ctx for one address never covers a dial to a different one. A
// context can carry a stale identity across more than one dial (a redirect
// hop, a proxy substituting its own target): sandboxIdentityFor must reject
// it the moment the address it is asked about stops being the exact one
// WithSandboxIdentity validated, falling back to that address's own,
// ordinary (here unapproved) handling.
func TestSandboxIdentityDoesNotLeakToMismatchedAddress(t *testing.T) {
	d := testDB(t)
	t.Cleanup(func() { _ = d.Close() })

	expID, err := d.CreateExploration("sandbox identity mismatch probe", "a stale sandbox identity must never cover a different, unrelated address")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM explorations WHERE id=$1`, expID) })
	taskID := fmt.Sprint(expID)
	scope := gatedScope(t, d, taskID)

	ctx := intercept.WithTargetScope(t.Context(), scope)
	// A validated identity recorded for one address, as the sandbox dialer
	// does after resolving and checking a hostname.
	ctx = intercept.WithSandboxIdentity(ctx, "approved.example", netip.MustParseAddr("203.0.113.5"))

	dial := intercept.PinnedDialer("test", true)
	// A different address on the same context: this identity was never
	// recorded for it, and nothing else approves it.
	if _, err := dial(ctx, "tcp", "198.51.100.9:80"); err == nil || !strings.Contains(err.Error(), intercept.TargetApprovalPending) {
		t.Fatalf("dial to an address the sandbox identity was not recorded for: err=%v, want %s (the identity must not leak to it)", err, intercept.TargetApprovalPending)
	}
}

// TestSandboxedWebFetchHonorsLiteralIPGrant proves a literal IP dialed
// directly (no hostname involved at all) keeps its TargetIP kind under the
// sandbox identity fix, so an operator-approved IP/CIDR grant still covers
// it. Before the literal-IP check was added, WithSandboxIdentity's host
// (from net.SplitHostPort, here itself a literal IP) forced every sandboxed
// target to TargetDomain unconditionally, which would have stopped this
// grant from ever matching again (scopeGrantCover only matches a "domain"
// grant against a TargetDomain host, and a "cidr" grant against a
// TargetIP/TargetCIDR host).
func TestSandboxedWebFetchHonorsLiteralIPGrant(t *testing.T) {
	requireSandboxForTest(t)
	d := testDB(t)
	t.Cleanup(func() { _ = d.Close() })

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		_, _ = w.Write([]byte("LITERAL_IP_OK")) //nolint:errcheck
	}))
	t.Cleanup(srv.Close)

	on := true
	task, err := d.CreateTaskWithOptions("literal ip probe", "prove a literal IP target keeps its IP kind under the sandbox identity fix, so an IP/CIDR grant still covers it", db.TaskCreateOptions{TargetGate: &on})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })

	if _, err := d.Exec(`INSERT INTO task_scope(task_id, kind, net, source, approved_by_operator) VALUES ($1, 'ip', '127.0.0.1/32', 'manual', true)`, task.ID); err != nil {
		t.Fatalf("insert task_scope grant: %v", err)
	}

	taskID := fmt.Sprint(task.ID)
	scope := gatedScope(t, d, taskID)
	ctx := intercept.WithTargetScope(t.Context(), scope)
	ctx = WithSandboxRunInfo(ctx, SandboxRunInfo{
		TaskID:     taskID,
		ScopeCIDRs: []string{"127.0.0.1/32"},
	})
	// No resolver override: the dialed host is already a literal IP
	// (httptest always binds 127.0.0.1), so there is nothing to resolve.

	body, isErr := callWebFetch(t, ctx, "", srv.URL+"/ok")
	if isErr || !strings.Contains(body, "LITERAL_IP_OK") {
		t.Fatalf("sandboxed WebFetch to a literal-IP target covered by an IP/CIDR grant: isError=%v body=%q, want the grant to be honored", isErr, body)
	}
}

// TestSandboxIdentityThroughDirectHopDialer proves the sandbox identity
// composes correctly with PinnedDialerDirect, the dialer a custom HTTP
// tool's own proxy hop uses (server/customtool.go), which wraps the context
// with WithDirectHop before handing it to PinnedDialer. Nesting that wrapper
// over a context that already carries a sandbox identity must not disturb
// the identity: the hostname pin below must still be found.
func TestSandboxIdentityThroughDirectHopDialer(t *testing.T) {
	d := testDB(t)
	t.Cleanup(func() { _ = d.Close() })

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		_, _ = w.Write([]byte("DIRECT_HOP_OK")) //nolint:errcheck
	}))
	t.Cleanup(srv.Close)

	on := true
	task, err := d.CreateTaskWithOptions("direct hop probe", "PinnedDialerDirect must still honor a sandbox hostname identity", db.TaskCreateOptions{TargetGate: &on})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	taskID := fmt.Sprint(task.ID)
	scope := gatedScope(t, d, taskID)
	target := strings.Replace(srv.URL, "127.0.0.1", "localhost", 1)
	pinTarget(t, d, scope, target+"/ok")

	srvIP, srvPort, err := net.SplitHostPort(srv.Listener.Addr().String())
	if err != nil {
		t.Fatalf("parse httptest server address %q: %v", srv.Listener.Addr(), err)
	}
	srvAddr, err := netip.ParseAddr(srvIP)
	if err != nil {
		t.Fatalf("parse httptest server IP %q: %v", srvIP, err)
	}

	ctx := intercept.WithTargetScope(t.Context(), scope)
	// The identity the sandbox dialer would have recorded for this already-
	// validated address.
	ctx = intercept.WithSandboxIdentity(ctx, "localhost", srvAddr)

	conn, err := intercept.PinnedDialerDirect("test")(ctx, "tcp", net.JoinHostPort(srvAddr.String(), srvPort))
	if err != nil {
		t.Fatalf("direct-hop dial of a hostname-pinned, sandbox-identified address: %v", err)
	}
	_ = conn.Close()
}

// TestSandboxIdentityHonorsNameOnlyApprovedPin proves a pin approved while
// this tool's own traffic was detected as going through a proxy (granted
// name-only, as a custom tool with its own proxy is) is still honored later,
// when the sandbox dials the same target directly: the addresses resolved
// and recorded at approval time still cover the sandbox-resolved address.
func TestSandboxIdentityHonorsNameOnlyApprovedPin(t *testing.T) {
	requireSandboxForTest(t)
	d := testDB(t)
	t.Cleanup(func() { _ = d.Close() })

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		_, _ = w.Write([]byte("NAME_ONLY_OK")) //nolint:errcheck
	}))
	t.Cleanup(srv.Close)

	on := true
	task, err := d.CreateTaskWithOptions("name-only pin probe", "prove a name-only-approved pin is honored by the later, direct sandboxed dial", db.TaskCreateOptions{TargetGate: &on})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	taskID := fmt.Sprint(task.ID)
	target := strings.Replace(srv.URL, "127.0.0.1", "localhost", 1)

	srvIP, _, err := net.SplitHostPort(srv.Listener.Addr().String())
	if err != nil {
		t.Fatalf("parse httptest server address %q: %v", srv.Listener.Addr(), err)
	}
	srvAddr, err := netip.ParseAddr(srvIP)
	if err != nil {
		t.Fatalf("parse httptest server IP %q: %v", srvIP, err)
	}

	scope := gatedScope(t, d, taskID)
	// Approve while this tool's traffic is reported as proxied: the pin is
	// granted name-only, exactly as for a custom tool with its own proxy.
	scope.Interceptor.SetToolProxyCheck(func(string) bool { return true })
	pinTarget(t, d, scope, target+"/ok")
	scope.Interceptor.SetToolProxyCheck(nil)

	ctx := intercept.WithTargetScope(t.Context(), scope)
	ctx = WithSandboxRunInfo(ctx, SandboxRunInfo{
		TaskID:       taskID,
		ScopeDomains: []string{"localhost"},
		ScopeCIDRs:   []string{srvAddr.String() + "/32"},
	})
	ctx = sandbox.WithResolver(ctx, offlineResolver(map[string]string{"localhost": srvAddr.String()}))

	body, isErr := callWebFetch(t, ctx, "", target+"/ok")
	if isErr || !strings.Contains(body, "NAME_ONLY_OK") {
		t.Fatalf("sandboxed WebFetch honoring a name-only-approved pin: isError=%v body=%q", isErr, body)
	}
}

// TestSandboxedWebFetchBlockRuleAppliesDespiteDomainOverride proves an
// exact-IP asset block rule still catches a sandboxed dial once the sandbox
// identity fix has promoted its target to a domain kind: resolve() still
// fills ct.ips from the preresolved address regardless of Kind, and
// blockRule still matches a TargetDomain target's ips, so the rule is not
// silently bypassed by the Kind override.
func TestSandboxedWebFetchBlockRuleAppliesDespiteDomainOverride(t *testing.T) {
	requireSandboxForTest(t)
	d := testDB(t)
	t.Cleanup(func() { _ = d.Close() })

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		_, _ = w.Write([]byte("SHOULD_BE_BLOCKED")) //nolint:errcheck
	}))
	t.Cleanup(srv.Close)

	on := true
	task, err := d.CreateTaskWithOptions("domain+ip block rule probe", "prove an exact-IP asset block rule still catches a sandboxed dial once its target has been promoted to a domain kind", db.TaskCreateOptions{TargetGate: &on})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	taskID := fmt.Sprint(task.ID)
	target := strings.Replace(srv.URL, "127.0.0.1", "localhost", 1)

	srvIP, _, err := net.SplitHostPort(srv.Listener.Addr().String())
	if err != nil {
		t.Fatalf("parse httptest server address %q: %v", srv.Listener.Addr(), err)
	}
	srvAddr, err := netip.ParseAddr(srvIP)
	if err != nil {
		t.Fatalf("parse httptest server IP %q: %v", srvIP, err)
	}

	scope := gatedScope(t, d, taskID)
	pinTarget(t, d, scope, target+"/ok") // approved before the rule exists, so the pin itself is not blocked

	rule, err := d.CreateAssetInterceptRule("exact_ip", srvAddr.String(), "block server ip", true)
	if err != nil {
		t.Fatalf("create block rule: %v", err)
	}
	t.Cleanup(func() { _ = d.DeleteAssetInterceptRule(rule.ID) })

	ctx := intercept.WithTargetScope(t.Context(), scope)
	ctx = WithSandboxRunInfo(ctx, SandboxRunInfo{
		TaskID:       taskID,
		ScopeDomains: []string{"localhost"},
		ScopeCIDRs:   []string{srvAddr.String() + "/32"},
	})
	ctx = sandbox.WithResolver(ctx, offlineResolver(map[string]string{"localhost": srvAddr.String()}))

	body, isErr := callWebFetch(t, ctx, "", target+"/ok")
	if !isErr || !strings.Contains(body, intercept.TargetRuleBlocked) {
		t.Fatalf("sandboxed WebFetch to a pinned hostname whose resolved IP is now rule-blocked: isError=%v body=%q, want %s", isErr, body, intercept.TargetRuleBlocked)
	}
}

// TestSandboxedWebFetchHonorsHostnamePin is a regression test for the sandbox
// dialer conflating "what address do we dial" with "what identity does the
// target gate check". Before the fix, ARTEX_SANDBOX=required mode resolved
// the target hostname and handed PinnedDialer the resolved IP instead of the
// hostname: an operator approval granted for the hostname (exactly how an
// approval is granted today, by hostname) could never match a pin check that
// only ever saw a literal IP, so a previously-approved, gated WebFetch call
// failed under sandbox mode even though the identical call succeeds with the
// sandbox off.
func TestSandboxedWebFetchHonorsHostnamePin(t *testing.T) {
	requireSandboxForTest(t)
	d := testDB(t)
	t.Cleanup(func() { _ = d.Close() })

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		_, _ = w.Write([]byte("SANDBOXED_PIN_OK")) //nolint:errcheck
	}))
	t.Cleanup(srv.Close)

	on := true
	task, err := d.CreateTaskWithOptions("sandboxed pin probe", "prove a hostname pin is honored under ARTEX_SANDBOX=required", db.TaskCreateOptions{TargetGate: &on})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	taskID := fmt.Sprint(task.ID)
	target := strings.Replace(srv.URL, "127.0.0.1", "localhost", 1)

	// httptest.NewServer always binds 127.0.0.1 specifically, but "localhost"
	// resolves to whichever loopback family the host's resolver lists first -
	// 127.0.0.1 here, ::1 on some CI runners - and only one of them has
	// anything listening. Approval (pinTarget/Decide, below) still resolves
	// "localhost" for real through the OS resolver, which always succeeds one
	// way or another and - since the fix under test makes the gate check
	// hostname-based, not IP-based - doesn't need to agree with what's
	// actually dialed. The dial itself does need to land on the real
	// listener, so pin the sandbox's own resolution of "localhost" (the seam
	// sandbox.WithResolver provides) to the server's actual bound address,
	// independent of the host's resolver order.
	srvIP, _, err := net.SplitHostPort(srv.Listener.Addr().String())
	if err != nil {
		t.Fatalf("parse httptest server address %q: %v", srv.Listener.Addr(), err)
	}
	srvAddr, err := netip.ParseAddr(srvIP)
	if err != nil {
		t.Fatalf("parse httptest server IP %q: %v", srvIP, err)
	}

	scope := gatedScope(t, d, taskID)
	pinTarget(t, d, scope, target+"/ok") // approves the request by hostname, as the decide API does

	ctx := intercept.WithTargetScope(t.Context(), scope)
	ctx = WithSandboxRunInfo(ctx, SandboxRunInfo{
		TaskID:       taskID,
		ScopeDomains: []string{"localhost"},
		ScopeCIDRs:   []string{srvAddr.String() + "/32"},
	})
	ctx = sandbox.WithResolver(ctx, offlineResolver(map[string]string{"localhost": srvAddr.String()}))

	body, isErr := callWebFetch(t, ctx, "", target+"/ok")
	if isErr || !strings.Contains(body, "SANDBOXED_PIN_OK") {
		t.Fatalf("sandboxed WebFetch to a hostname-approved target: isError=%v body=%q, want the pin to be honored", isErr, body)
	}
}
