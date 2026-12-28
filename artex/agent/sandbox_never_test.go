package agent

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/artex/sandbox"
)

type healthStubRunner struct {
	mu           sync.Mutex
	healthCalls  atomic.Int32
	resp         sandbox.HealthResponse
	err          error
	gate         chan struct{}
	started      chan struct{}
	startedOnce  sync.Once
	lastDeadline bool
	lastCtxErr   error
}

func (r *healthStubRunner) Exec(context.Context, string, sandbox.ExecRequest) (sandbox.ExecResponse, error) {
	return sandbox.ExecResponse{}, nil
}

func (r *healthStubRunner) CancelExec(context.Context, string, string) error { return nil }

func (r *healthStubRunner) Health(ctx context.Context) (sandbox.HealthResponse, error) {
	r.healthCalls.Add(1)
	_, hasDeadline := ctx.Deadline()
	r.mu.Lock()
	r.lastDeadline = hasDeadline
	r.mu.Unlock()
	if r.started != nil {
		r.startedOnce.Do(func() { close(r.started) })
	}
	if r.gate != nil {
		select {
		case <-r.gate:
		case <-ctx.Done():
			r.mu.Lock()
			r.lastCtxErr = ctx.Err()
			r.mu.Unlock()
			return sandbox.HealthResponse{}, ctx.Err()
		}
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.lastCtxErr = ctx.Err()
	return r.resp, r.err
}

func (r *healthStubRunner) setHealth(resp sandbox.HealthResponse, err error) {
	r.mu.Lock()
	r.resp = resp
	r.err = err
	r.mu.Unlock()
}

// TestSandboxEgressPolicyEnforcesRunnerNeverCIDRsUnderRFC1918Scope verifies
// that runner-reported HealthResponse.NeverCIDRs (Docker/K8s infrastructure
// subnets, gateways, loopback, and NAT64/6to4 forms) are wired into
// SandboxEgressPolicy and block panel tools even when a broad RFC1918 scope
// such as 172.16.0.0/12 is approved, while non-never targets inside that scope
// remain allowed.
func TestSandboxEgressPolicyEnforcesRunnerNeverCIDRsUnderRFC1918Scope(t *testing.T) {
	prev := CurrentSandboxExecutor()
	t.Cleanup(func() { SetSandboxExecutor(prev) })

	runner := &healthStubRunner{
		resp: sandbox.HealthResponse{
			OK:     true,
			Docker: true,
			NeverCIDRs: []string{
				"0.0.0.0/8",
				"127.0.0.0/8",
				"169.254.0.0/16",
				"::/128",
				"::1/128",
				"::ffff:0:0/96",
				"64:ff9b:1::/48",
				"172.18.0.0/16",
				"172.19.0.0/16",
				"172.17.0.1/32",
			},
		},
	}
	SetSandboxExecutor(&SandboxExecutor{
		Mode:   sandbox.ModeRequired,
		Runner: runner,
	})

	ctx := WithSandboxRunInfo(context.Background(), SandboxRunInfo{
		TaskID:       "never-rfc1918",
		ScopeDomains: []string{"lab.internal"},
		ScopeCIDRs:   []string{"172.16.0.0/12", "64:ff9b::/96", "2002::/16"},
	})
	ctx = sandbox.WithResolver(ctx, offlineResolver(map[string]string{
		"runner.lab.internal": "172.18.0.5",
		"target.lab.internal": "172.20.0.10",
	}))

	pol := SandboxEgressPolicy(ctx)

	// Runner infrastructure subnets, bridge gateway, loopback, and translated
	// IPv6 forms must all be blocked despite the RFC1918 scope.
	blockedTargets := []string{
		"172.18.0.5",
		"172.19.1.2",
		"172.17.0.1",
		"127.0.0.1",
		"64:ff9b::172.18.0.5",
		"2002:ac12:0005::1",
		"64:ff9b:1::1",
		"runner.lab.internal",
	}
	for _, target := range blockedTargets {
		if _, err := pol.ResolveAndCheck(ctx, target); err == nil {
			t.Errorf("ResolveAndCheck(%q) allowed despite runner NeverCIDRs", target)
		}
		host := target
		if strings.Contains(host, ":") {
			host = "[" + host + "]"
		}
		if err := pol.CheckURL(ctx, "http://"+host+":8789/v1/health"); err == nil {
			t.Errorf("CheckURL(%q) allowed despite runner NeverCIDRs", target)
		}
		if addr, err := netip.ParseAddr(target); err == nil {
			if pol.HostInScope(target) {
				t.Errorf("HostInScope(%q) = true despite runner NeverCIDRs", target)
			}
			if err := pol.CheckURLPinned(ctx, "http://"+host+":8789/v1/health", addr); err == nil {
				t.Errorf("CheckURLPinned(%q) allowed despite runner NeverCIDRs", target)
			}
		} else if err := pol.CheckURLPinned(ctx, "http://"+host+":8789/v1/health", netip.MustParseAddr("172.18.0.5")); err == nil {
			t.Errorf("CheckURLPinned(%q, 172.18.0.5) allowed despite runner NeverCIDRs", target)
		}
	}

	// Normal in-scope RFC1918 targets outside NeverCIDRs must stay allowed
	// (confirming ::ffff:0:0/96 in NeverCIDRs never collapsed to 0.0.0.0/0).
	for _, allowed := range []string{"172.20.0.10", "target.lab.internal"} {
		if _, err := pol.ResolveAndCheck(ctx, allowed); err != nil {
			t.Errorf("ResolveAndCheck(%q) = %v, want allowed", allowed, err)
		}
		if err := pol.CheckURL(ctx, "http://"+allowed+"/"); err != nil {
			t.Errorf("CheckURL(%q) = %v, want allowed", allowed, err)
		}
	}

	// WebFetch uses SandboxEgressPolicy and must block runner subnet URLs
	// before making any outbound connection.
	pinNoiseOff(t)
	body, failed := callWebFetch(t, ctx, "", "http://172.18.0.5:8789/v1/health")
	if !failed || !strings.Contains(body, "sandbox WebFetch blocked") {
		t.Fatalf("WebFetch to runner subnet: failed=%v body=%q, want blocked", failed, body)
	}
}

// TestSandboxEgressPolicyPreservesExplicitLoopbackSeamWithoutRunner verifies
// that common hard denies (metadata, unspecified, link-local, RFC 8215 NAT64,
// 6to4 loopback/metadata, management networks) are enforced even without a live
// runner, while explicit 127.0.0.1/32 and ::1/128 test seams continue to work.
func TestSandboxEgressPolicyPreservesExplicitLoopbackSeamWithoutRunner(t *testing.T) {
	prev := CurrentSandboxExecutor()
	t.Cleanup(func() { SetSandboxExecutor(prev) })
	SetSandboxExecutor(&SandboxExecutor{Mode: sandbox.ModeRequired})

	ctx := WithSandboxRunInfo(context.Background(), SandboxRunInfo{
		TaskID:     "loopback-seam",
		ScopeCIDRs: []string{"127.0.0.1/32", "::1/128", "172.16.0.0/12", "2002::/16"},
		NeverCIDRs: []string{"172.18.0.0/16"},
	})
	pol := SandboxEgressPolicy(ctx)

	for _, allowed := range []string{"127.0.0.1", "::1", "172.20.0.10"} {
		if _, err := pol.ResolveAndCheck(ctx, allowed); err != nil {
			t.Errorf("ResolveAndCheck(%q) = %v, want allowed", allowed, err)
		}
	}
	for _, blocked := range []string{
		"172.18.0.5",
		"169.254.169.254",
		"100.64.0.1",
		"0.0.0.1",
		"64:ff9b:1::1",
		"2002:7f00:0001::1",
		"2002:a9fe:a9fe::1",
	} {
		if _, err := pol.ResolveAndCheck(ctx, blocked); err == nil {
			t.Errorf("ResolveAndCheck(%q) allowed, want denied", blocked)
		}
	}

	// Broad 0.0.0.0/0 / ::/0 scope still refuses loopback without an explicit
	// loopback CIDR.
	wideCtx := WithSandboxRunInfo(context.Background(), SandboxRunInfo{
		TaskID:     "wide-seam",
		ScopeCIDRs: []string{"0.0.0.0/0", "::/0"},
	})
	widePol := SandboxEgressPolicy(wideCtx)
	for _, blocked := range []string{"127.0.0.1", "::1", "169.254.169.254"} {
		if _, err := widePol.ResolveAndCheck(wideCtx, blocked); err == nil {
			t.Errorf("wide scope ResolveAndCheck(%q) allowed, want denied", blocked)
		}
	}
}

// TestSandboxExecutorNeverCIDRsCachingAndFallback verifies singleflight health
// fetching, caching, and retention of last-known-good runner NeverCIDRs across
// transient health errors or empty responses, including across Reload.
func TestSandboxExecutorNeverCIDRsCachingAndFallback(t *testing.T) {
	prev := CurrentSandboxExecutor()
	t.Cleanup(func() { SetSandboxExecutor(prev) })

	gate := make(chan struct{})
	runner := &healthStubRunner{
		resp: sandbox.HealthResponse{
			OK:         true,
			Docker:     true,
			NeverCIDRs: []string{"172.28.0.0/16"},
		},
		gate: gate,
	}
	ex := &SandboxExecutor{
		Mode:   sandbox.ModeRequired,
		Runner: runner,
	}
	SetSandboxExecutor(ex)

	ctx := WithSandboxRunInfo(context.Background(), SandboxRunInfo{
		TaskID:     "cache-test",
		ScopeCIDRs: []string{"172.16.0.0/12"},
		RefreshScope: func(context.Context) ([]string, []string, error) {
			return nil, []string{"172.16.0.0/12"}, nil
		},
	})

	// Launch concurrent callers while Health is blocked; singleflight must
	// issue only one Health call and all callers must receive 172.28.0.0/16.
	const workers = 6
	var wg sync.WaitGroup
	errs := make(chan error, workers)
	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			pol := SandboxEgressPolicy(ctx)
			if _, err := pol.ResolveAndCheck(ctx, "172.28.0.9"); err == nil {
				errs <- errors.New("172.28.0.9 unexpectedly allowed")
			}
		}()
	}
	// Wait until the single Health call has entered, then release it.
	deadline := time.Now().Add(2 * time.Second)
	for runner.healthCalls.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	close(gate)
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}
	if got := runner.healthCalls.Load(); got != 1 {
		t.Fatalf("concurrent SandboxEgressPolicy called Health %d times, want 1", got)
	}

	// Expire cache and make Health fail / return empty: previously cached
	// NeverCIDRs must be retained and still enforced across Reload.
	ex.neverMu.Lock()
	ex.neverFetched = time.Now().Add(-2 * sandboxNeverCacheTTL)
	ex.neverMu.Unlock()
	runner.setHealth(sandbox.HealthResponse{OK: true, Docker: true}, nil)

	pol := SandboxEgressPolicy(ctx)
	if _, err := pol.ResolveAndCheck(ctx, "172.28.0.9"); err == nil {
		t.Fatal("cached runner NeverCIDRs dropped after empty Health response")
	}
	if _, err := pol.ResolveAndCheck(ctx, "172.20.0.9"); err != nil {
		t.Fatalf("in-scope non-never IP denied after empty Health response: %v", err)
	}

	// Direct UpdateNeverCIDRs updates the cache and ignores empty lists.
	ex.UpdateNeverCIDRs([]string{"172.30.0.0/16", "not-a-cidr", "::ffff:172.31.0.0/112"})
	ex.UpdateNeverCIDRs(nil)
	got := ex.NeverPrefixes(ctx)
	for _, want := range []string{"172.30.0.0/16", "172.31.0.0/16"} {
		pfx := netip.MustParsePrefix(want)
		found := false
		for _, p := range got {
			if p == pfx {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("NeverPrefixes() = %v, missing %s", got, want)
		}
	}
}

// TestSandboxExecutorNeverCIDRsCallerCancelDoesNotAbortSharedDiscovery verifies
// that when the initiating caller cancels its context before runner Health
// completes, only that caller's wait is aborted: the shared discovery continues
// with its own timeout, unblocks uncancelled waiters with the discovered
// NeverCIDRs, and populates the cache for subsequent callers without poisoning
// the retry backoff window.
func TestSandboxExecutorNeverCIDRsCallerCancelDoesNotAbortSharedDiscovery(t *testing.T) {
	prev := CurrentSandboxExecutor()
	t.Cleanup(func() { SetSandboxExecutor(prev) })

	started := make(chan struct{})
	gate := make(chan struct{})
	runner := &healthStubRunner{
		resp: sandbox.HealthResponse{
			OK:         true,
			Docker:     true,
			NeverCIDRs: []string{"172.28.0.0/16"},
		},
		started: started,
		gate:    gate,
	}
	ex := &SandboxExecutor{
		Mode:       sandbox.ModeRequired,
		Runner:     runner,
		NeverCIDRs: []string{"172.27.0.0/16"},
	}
	SetSandboxExecutor(ex)

	info := SandboxRunInfo{
		TaskID:     "cancel-detach-test",
		ScopeCIDRs: []string{"172.16.0.0/12"},
	}

	ctx1, cancel1 := context.WithCancel(WithSandboxRunInfo(context.Background(), info))
	defer cancel1()
	caller1Done := make(chan []netip.Prefix, 1)
	go func() {
		caller1Done <- ex.NeverPrefixes(ctx1)
	}()

	select {
	case <-started:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for Caller 1 to start Health discovery")
	}

	// Start uncancelled Caller 2 while the shared discovery is in flight.
	ctx2 := WithSandboxRunInfo(context.Background(), info)
	caller2Entered := make(chan struct{})
	caller2Done := make(chan *sandbox.EgressPolicy, 1)
	go func() {
		close(caller2Entered)
		caller2Done <- SandboxEgressPolicy(ctx2)
	}()
	<-caller2Entered
	// Give Caller 2 a brief moment to enter refreshNeverPrefixes and wait on the
	// shared channel before Caller 1 cancels.
	time.Sleep(15 * time.Millisecond)

	// Cancel Caller 1 while Health is still gated.
	cancel1()

	select {
	case got1 := <-caller1Done:
		staticPfx := netip.MustParsePrefix("172.27.0.0/16")
		found := false
		for _, p := range got1 {
			if p == staticPfx {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("cancelled Caller 1 = %v, want static prefix %s", got1, staticPfx)
		}
	case <-time.After(500 * time.Millisecond):
		t.Fatal("cancelled Caller 1 did not return promptly while Health was blocked")
	}

	// Shared Health discovery must still be waiting on gate (not aborted by
	// Caller 1's cancellation), so Caller 2 must still be waiting.
	select {
	case pol := <-caller2Done:
		t.Fatalf("Caller 2 returned prematurely before Health gate closed (Never=%v)", pol.Never)
	case <-time.After(25 * time.Millisecond):
	}

	// Release Health and verify Caller 2 receives the discovered runner prefixes.
	close(gate)

	var pol2 *sandbox.EgressPolicy
	select {
	case pol2 = <-caller2Done:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for uncancelled Caller 2 after releasing Health gate")
	}
	if _, err := pol2.ResolveAndCheck(ctx2, "172.28.0.9"); err == nil {
		t.Fatal("Caller 2 allowed runner NeverCIDR 172.28.0.9 after Caller 1 cancelled")
	}
	if _, err := pol2.ResolveAndCheck(ctx2, "172.27.0.9"); err == nil {
		t.Fatal("Caller 2 allowed static NeverCIDR 172.27.0.9")
	}
	if _, err := pol2.ResolveAndCheck(ctx2, "172.20.0.9"); err != nil {
		t.Fatalf("Caller 2 denied in-scope non-never IP: %v", err)
	}

	runner.mu.Lock()
	hasDeadline := runner.lastDeadline
	lastCtxErr := runner.lastCtxErr
	runner.mu.Unlock()
	if !hasDeadline {
		t.Error("shared Health call context had no timeout deadline")
	}
	if lastCtxErr != nil {
		t.Errorf("shared Health call context err = %v, want nil", lastCtxErr)
	}

	// Subsequent Caller 3 must hit the populated cache without issuing another
	// Health request (no empty backoff cache poisoning).
	ctx3 := WithSandboxRunInfo(context.Background(), info)
	pol3 := SandboxEgressPolicy(ctx3)
	if _, err := pol3.ResolveAndCheck(ctx3, "172.28.0.9"); err == nil {
		t.Fatal("subsequent Caller 3 allowed runner NeverCIDR 172.28.0.9")
	}
	if got := runner.healthCalls.Load(); got != 1 {
		t.Fatalf("Health called %d times, want 1", got)
	}
}

type nonHealthStubRunner struct{}

func (r *nonHealthStubRunner) Exec(context.Context, string, sandbox.ExecRequest) (sandbox.ExecResponse, error) {
	return sandbox.ExecResponse{}, nil
}

func (r *nonHealthStubRunner) CancelExec(context.Context, string, string) error { return nil }

// TestSandboxEgressPolicyFailsClosedUntilRunnerNeverCIDRsDiscovered verifies
// that when a health-capable runner fails or times out on initial discovery
// under RFC1918 scope 172.16.0.0/12, policies fail closed across every check,
// and immediately recover (without a 5-second lockout) even on policies
// constructed without an external Reload callback.
func TestSandboxEgressPolicyFailsClosedUntilRunnerNeverCIDRsDiscovered(t *testing.T) {
	assertAllBlocked := func(t *testing.T, pol *sandbox.EgressPolicy, ctx context.Context, ips []string) {
		t.Helper()
		for _, ip := range ips {
			addr := netip.MustParseAddr(ip)
			if _, err := pol.ResolveAndCheck(ctx, ip); err == nil || !errors.Is(err, sandbox.ErrEgressDenied) {
				t.Errorf("ResolveAndCheck(%q) = %v, want ErrEgressDenied", ip, err)
			}
			if err := pol.CheckURL(ctx, "http://"+ip+"/"); err == nil || !errors.Is(err, sandbox.ErrEgressDenied) {
				t.Errorf("CheckURL(%q) = %v, want ErrEgressDenied", ip, err)
			}
			if err := pol.CheckURLPinned(ctx, "http://"+ip+"/", addr); err == nil || !errors.Is(err, sandbox.ErrEgressDenied) {
				t.Errorf("CheckURLPinned(%q) = %v, want ErrEgressDenied", ip, err)
			}
			if pol.HostInScope(ip) {
				t.Errorf("HostInScope(%q) = true, want false while fail-closed", ip)
			}
		}
		if pol.AllowsDomain("target.lab.internal") {
			t.Error("AllowsDomain(target.lab.internal) = true, want false while fail-closed")
		}
	}

	t.Run("initial Health error fails closed and recovers immediately without external Reload", func(t *testing.T) {
		prev := CurrentSandboxExecutor()
		t.Cleanup(func() { SetSandboxExecutor(prev) })

		runner := &healthStubRunner{
			err: errors.New("runner health unavailable"),
		}
		ex := &SandboxExecutor{
			Mode:   sandbox.ModeRequired,
			Runner: runner,
		}
		SetSandboxExecutor(ex)

		// Static SandboxRunInfo (no RefreshScope/ResolveScope/ResolveDeny).
		ctx := WithSandboxRunInfo(context.Background(), SandboxRunInfo{
			TaskID:       "fail-closed-init-err",
			ScopeDomains: []string{"lab.internal"},
			ScopeCIDRs:   []string{"172.16.0.0/12"},
		})
		pol := SandboxEgressPolicy(ctx)

		// While initial discovery fails, BOTH runner subnet IP and normal
		// in-scope IP must be denied (fail closed).
		assertAllBlocked(t, pol, ctx, []string{"172.28.0.9", "172.20.0.10"})

		// Runner recovers immediately: NO 5-second lockout, and the already-
		// constructed policy (without external Reload) immediately discovers
		// 172.28.0.0/16, blocks 172.28.0.9, and allows 172.20.0.10.
		runner.setHealth(sandbox.HealthResponse{
			OK:         true,
			Docker:     true,
			NeverCIDRs: []string{"172.28.0.0/16"},
		}, nil)

		if _, err := pol.ResolveAndCheck(ctx, "172.28.0.9"); err == nil {
			t.Fatal("172.28.0.9 allowed after runner recovery")
		}
		if err := pol.CheckURL(ctx, "http://172.28.0.9/"); err == nil {
			t.Fatal("CheckURL(172.28.0.9) allowed after runner recovery")
		}
		if err := pol.CheckURLPinned(ctx, "http://172.28.0.9/", netip.MustParseAddr("172.28.0.9")); err == nil {
			t.Fatal("CheckURLPinned(172.28.0.9) allowed after runner recovery")
		}
		if pol.HostInScope("172.28.0.9") {
			t.Fatal("HostInScope(172.28.0.9) = true after runner recovery")
		}

		if _, err := pol.ResolveAndCheck(ctx, "172.20.0.10"); err != nil {
			t.Fatalf("ResolveAndCheck(172.20.0.10) after recovery = %v, want allowed", err)
		}
		if err := pol.CheckURL(ctx, "http://172.20.0.10/"); err != nil {
			t.Fatalf("CheckURL(172.20.0.10) after recovery = %v, want allowed", err)
		}
		if err := pol.CheckURLPinned(ctx, "http://172.20.0.10/", netip.MustParseAddr("172.20.0.10")); err != nil {
			t.Fatalf("CheckURLPinned(172.20.0.10) after recovery = %v, want allowed", err)
		}
		if !pol.HostInScope("172.20.0.10") {
			t.Fatal("HostInScope(172.20.0.10) = false after runner recovery, want true")
		}
		if !pol.AllowsDomain("target.lab.internal") {
			t.Fatal("AllowsDomain(target.lab.internal) = false after runner recovery, want true")
		}
	})

	t.Run("initial Health timeout fails closed and recovers immediately", func(t *testing.T) {
		prev := CurrentSandboxExecutor()
		t.Cleanup(func() { SetSandboxExecutor(prev) })
		prevTimeout := sandboxNeverHealthTimeout
		sandboxNeverHealthTimeout = 30 * time.Millisecond
		t.Cleanup(func() { sandboxNeverHealthTimeout = prevTimeout })

		gate := make(chan struct{})
		runner := &healthStubRunner{
			resp: sandbox.HealthResponse{
				OK:         true,
				Docker:     true,
				NeverCIDRs: []string{"172.28.0.0/16"},
			},
			gate: gate,
		}
		SetSandboxExecutor(&SandboxExecutor{
			Mode:   sandbox.ModeRequired,
			Runner: runner,
		})

		ctx := WithSandboxRunInfo(context.Background(), SandboxRunInfo{
			TaskID:     "fail-closed-timeout",
			ScopeCIDRs: []string{"172.16.0.0/12"},
		})
		pol := SandboxEgressPolicy(ctx)
		if _, err := pol.ResolveAndCheck(ctx, "172.28.0.9"); err == nil {
			t.Fatal("172.28.0.9 allowed after initial Health timeout")
		}
		if _, err := pol.ResolveAndCheck(ctx, "172.20.0.10"); err == nil {
			t.Fatal("172.20.0.10 allowed after initial Health timeout, want fail-closed")
		}

		// Unblock gate so Health responds immediately on next check.
		close(gate)
		if _, err := pol.ResolveAndCheck(ctx, "172.28.0.9"); err == nil {
			t.Fatal("172.28.0.9 allowed after Health recovered from timeout")
		}
		if _, err := pol.ResolveAndCheck(ctx, "172.20.0.10"); err != nil {
			t.Fatalf("172.20.0.10 denied after Health recovered from timeout: %v", err)
		}
	})

	t.Run("subsequent transient Health error retains last-known-good prefixes", func(t *testing.T) {
		prev := CurrentSandboxExecutor()
		t.Cleanup(func() { SetSandboxExecutor(prev) })

		runner := &healthStubRunner{
			resp: sandbox.HealthResponse{
				OK:         true,
				Docker:     true,
				NeverCIDRs: []string{"172.28.0.0/16"},
			},
		}
		ex := &SandboxExecutor{
			Mode:   sandbox.ModeRequired,
			Runner: runner,
		}
		SetSandboxExecutor(ex)

		ctx := WithSandboxRunInfo(context.Background(), SandboxRunInfo{
			TaskID:     "transient-error",
			ScopeCIDRs: []string{"172.16.0.0/12"},
		})
		pol := SandboxEgressPolicy(ctx)
		if _, err := pol.ResolveAndCheck(ctx, "172.28.0.9"); err == nil {
			t.Fatal("172.28.0.9 allowed on initial discovery")
		}
		if _, err := pol.ResolveAndCheck(ctx, "172.20.0.10"); err != nil {
			t.Fatalf("172.20.0.10 denied on initial discovery: %v", err)
		}

		// Expire TTL and make Health fail transiently.
		ex.neverMu.Lock()
		ex.neverFetched = time.Now().Add(-2 * sandboxNeverCacheTTL)
		ex.neverMu.Unlock()
		runner.setHealth(sandbox.HealthResponse{}, errors.New("transient runner outage"))

		if _, err := pol.ResolveAndCheck(ctx, "172.28.0.9"); err == nil {
			t.Fatal("last-known-good 172.28.0.0/16 dropped on transient Health error")
		}
		if _, err := pol.ResolveAndCheck(ctx, "172.20.0.10"); err != nil {
			t.Fatalf("172.20.0.10 failed closed despite prior discovery: %v", err)
		}
		if pol.HostInScope("172.28.0.9") {
			t.Fatal("HostInScope(172.28.0.9) = true after transient error")
		}
		if !pol.HostInScope("172.20.0.10") {
			t.Fatal("HostInScope(172.20.0.10) = false after transient error")
		}
		// Backoff should prevent hammering Health on immediate repeat checks.
		callsAfterTransient := runner.healthCalls.Load()
		if _, err := pol.ResolveAndCheck(ctx, "172.20.0.10"); err != nil {
			t.Fatalf("repeat check during transient backoff failed: %v", err)
		}
		if got := runner.healthCalls.Load(); got != callsAfterTransient {
			t.Fatalf("Health called %d times during transient backoff, want %d", got, callsAfterTransient)
		}
	})

	t.Run("successful Health returning empty NeverCIDRs marks discovered", func(t *testing.T) {
		prev := CurrentSandboxExecutor()
		t.Cleanup(func() { SetSandboxExecutor(prev) })

		runner := &healthStubRunner{
			resp: sandbox.HealthResponse{
				OK:         true,
				Docker:     true,
				NeverCIDRs: []string{},
			},
		}
		SetSandboxExecutor(&SandboxExecutor{
			Mode:   sandbox.ModeRequired,
			Runner: runner,
		})

		ctx := WithSandboxRunInfo(context.Background(), SandboxRunInfo{
			TaskID:     "empty-never",
			ScopeCIDRs: []string{"172.16.0.0/12"},
		})
		pol := SandboxEgressPolicy(ctx)
		if _, err := pol.ResolveAndCheck(ctx, "172.20.0.10"); err != nil {
			t.Fatalf("172.20.0.10 denied after successful empty NeverCIDRs: %v", err)
		}
		if err := pol.CheckURL(ctx, "http://172.20.0.10/"); err != nil {
			t.Fatalf("CheckURL(172.20.0.10) denied after successful empty NeverCIDRs: %v", err)
		}
		if !pol.HostInScope("172.20.0.10") {
			t.Fatal("HostInScope(172.20.0.10) = false after successful empty NeverCIDRs")
		}
		// Static hard denies still apply.
		if _, err := pol.ResolveAndCheck(ctx, "169.254.169.254"); err == nil {
			t.Fatal("169.254.169.254 allowed after empty NeverCIDRs")
		}
	})

	t.Run("no health-capable runner preserves static-only behavior", func(t *testing.T) {
		for _, tc := range []struct {
			name   string
			runner SandboxRunner
		}{
			{name: "nil runner", runner: nil},
			{name: "non-health stub runner", runner: &nonHealthStubRunner{}},
		} {
			t.Run(tc.name, func(t *testing.T) {
				prev := CurrentSandboxExecutor()
				t.Cleanup(func() { SetSandboxExecutor(prev) })

				SetSandboxExecutor(&SandboxExecutor{
					Mode:   sandbox.ModeRequired,
					Runner: tc.runner,
				})
				ctx := WithSandboxRunInfo(context.Background(), SandboxRunInfo{
					TaskID:     "static-only",
					ScopeCIDRs: []string{"172.16.0.0/12"},
				})
				pol := SandboxEgressPolicy(ctx)
				if _, err := pol.ResolveAndCheck(ctx, "172.20.0.10"); err != nil {
					t.Fatalf("ResolveAndCheck(172.20.0.10) = %v, want allowed", err)
				}
				if err := pol.CheckURL(ctx, "http://172.20.0.10/"); err != nil {
					t.Fatalf("CheckURL(172.20.0.10) = %v, want allowed", err)
				}
				if !pol.HostInScope("172.20.0.10") {
					t.Fatal("HostInScope(172.20.0.10) = false, want true")
				}
				if _, err := pol.ResolveAndCheck(ctx, "169.254.169.254"); err == nil {
					t.Fatal("169.254.169.254 allowed, want denied")
				}
			})
		}
	})

	t.Run("cancelled first caller fails closed while detached discovery completes for others", func(t *testing.T) {
		prev := CurrentSandboxExecutor()
		t.Cleanup(func() { SetSandboxExecutor(prev) })

		gate := make(chan struct{})
		runner := &healthStubRunner{
			resp: sandbox.HealthResponse{
				OK:         true,
				Docker:     true,
				NeverCIDRs: []string{"172.28.0.0/16"},
			},
			gate: gate,
		}
		SetSandboxExecutor(&SandboxExecutor{
			Mode:   sandbox.ModeRequired,
			Runner: runner,
		})

		baseCtx := WithSandboxRunInfo(context.Background(), SandboxRunInfo{
			TaskID:     "cancel-detached",
			ScopeCIDRs: []string{"172.16.0.0/12"},
		})

		ctx1, cancel1 := context.WithCancel(baseCtx)
		defer cancel1()

		pol1Ch := make(chan *sandbox.EgressPolicy, 1)
		go func() {
			pol1Ch <- SandboxEgressPolicy(ctx1)
		}()

		// Wait until Caller 1 has started the singleflight Health call.
		deadline := time.Now().Add(2 * time.Second)
		for runner.healthCalls.Load() == 0 && time.Now().Before(deadline) {
			time.Sleep(time.Millisecond)
		}
		if runner.healthCalls.Load() != 1 {
			t.Fatalf("healthCalls = %d, want 1", runner.healthCalls.Load())
		}

		// Launch uncancelled Caller 2 joining the in-flight Health probe.
		pol2Ch := make(chan *sandbox.EgressPolicy, 1)
		go func() {
			pol2Ch <- SandboxEgressPolicy(baseCtx)
		}()

		// Cancel Caller 1 before Health returns: Caller 1 must return promptly
		// and fail closed without cancelling the detached Health probe.
		cancel1()
		var pol1 *sandbox.EgressPolicy
		select {
		case pol1 = <-pol1Ch:
		case <-time.After(500 * time.Millisecond):
			close(gate)
			t.Fatal("Caller 1 did not return promptly after cancellation")
		}
		for _, ip := range []string{"172.28.0.9", "172.20.0.10"} {
			if _, err := pol1.ResolveAndCheck(ctx1, ip); err == nil || !errors.Is(err, sandbox.ErrEgressDenied) {
				t.Errorf("Caller 1 ResolveAndCheck(%q) = %v, want ErrEgressDenied", ip, err)
			}
			if err := pol1.CheckURL(ctx1, "http://"+ip+"/"); err == nil || !errors.Is(err, sandbox.ErrEgressDenied) {
				t.Errorf("Caller 1 CheckURL(%q) = %v, want ErrEgressDenied", ip, err)
			}
			if err := pol1.CheckURLPinned(ctx1, "http://"+ip+"/", netip.MustParseAddr(ip)); err == nil || !errors.Is(err, sandbox.ErrEgressDenied) {
				t.Errorf("Caller 1 CheckURLPinned(%q) = %v, want ErrEgressDenied", ip, err)
			}
		}

		// Release gate: detached Health completes for Caller 2 and Caller 3.
		close(gate)
		var pol2 *sandbox.EgressPolicy
		select {
		case pol2 = <-pol2Ch:
		case <-time.After(2 * time.Second):
			t.Fatal("Caller 2 did not receive policy after Health completed")
		}
		pol3 := SandboxEgressPolicy(baseCtx)

		for idx, pol := range []*sandbox.EgressPolicy{pol2, pol3} {
			if _, err := pol.ResolveAndCheck(baseCtx, "172.28.0.9"); err == nil {
				t.Errorf("Caller %d allowed 172.28.0.9 despite discovered NeverCIDRs", idx+2)
			}
			if _, err := pol.ResolveAndCheck(baseCtx, "172.20.0.10"); err != nil {
				t.Errorf("Caller %d denied 172.20.0.10: %v", idx+2, err)
			}
			if pol.HostInScope("172.28.0.9") {
				t.Errorf("Caller %d HostInScope(172.28.0.9) = true, want false", idx+2)
			}
			if !pol.HostInScope("172.20.0.10") {
				t.Errorf("Caller %d HostInScope(172.20.0.10) = false, want true", idx+2)
			}
		}
		if got := runner.healthCalls.Load(); got != 1 {
			t.Fatalf("detached singleflight called Health %d times, want 1", got)
		}
	})

	t.Run("HTTP 200 Health with NeverCIDRsUnavailable fails closed and recovers immediately", func(t *testing.T) {
		prev := CurrentSandboxExecutor()
		t.Cleanup(func() { SetSandboxExecutor(prev) })

		runner := &healthStubRunner{
			resp: sandbox.HealthResponse{
				OK:                    true,
				Docker:                true,
				NeverCIDRsUnavailable: true,
			},
		}
		ex := &SandboxExecutor{
			Mode:   sandbox.ModeRequired,
			Runner: runner,
		}
		SetSandboxExecutor(ex)

		ctx := WithSandboxRunInfo(context.Background(), SandboxRunInfo{
			TaskID:       "never-unavailable-stub",
			ScopeDomains: []string{"lab.internal"},
			ScopeCIDRs:   []string{"172.16.0.0/12"},
		})
		pol := SandboxEgressPolicy(ctx)

		// Even though Health returned err == nil, NeverCIDRsUnavailable must keep
		// egress fail-closed and leave neverDiscovered false (no 5s backoff).
		assertAllBlocked(t, pol, ctx, []string{"172.28.0.9", "172.20.0.10"})

		// Immediate recovery with valid NeverCIDRs opens non-never targets on the
		// very next check without waiting for backoff.
		runner.setHealth(sandbox.HealthResponse{
			OK:         true,
			Docker:     true,
			NeverCIDRs: []string{"172.28.0.0/16"},
		}, nil)
		if _, err := pol.ResolveAndCheck(ctx, "172.28.0.9"); err == nil {
			t.Fatal("172.28.0.9 allowed after NeverCIDRs recovery")
		}
		if _, err := pol.ResolveAndCheck(ctx, "172.20.0.10"); err != nil {
			t.Fatalf("172.20.0.10 denied after NeverCIDRs recovery: %v", err)
		}

		// Subsequent NeverCIDRsUnavailable after TTL expiry retains last-known-good
		// prefixes and applies retry backoff.
		ex.neverMu.Lock()
		ex.neverFetched = time.Now().Add(-2 * sandboxNeverCacheTTL)
		ex.neverMu.Unlock()
		runner.setHealth(sandbox.HealthResponse{
			OK:                    true,
			Docker:                true,
			NeverCIDRsUnavailable: true,
		}, nil)

		if _, err := pol.ResolveAndCheck(ctx, "172.28.0.9"); err == nil {
			t.Fatal("last-known-good 172.28.0.0/16 dropped on NeverCIDRsUnavailable")
		}
		if _, err := pol.ResolveAndCheck(ctx, "172.20.0.10"); err != nil {
			t.Fatalf("172.20.0.10 failed closed despite prior discovery: %v", err)
		}
		callsAfterUnavailable := runner.healthCalls.Load()
		if _, err := pol.ResolveAndCheck(ctx, "172.20.0.10"); err != nil {
			t.Fatalf("repeat check during backoff failed: %v", err)
		}
		if got := runner.healthCalls.Load(); got != callsAfterUnavailable {
			t.Fatalf("Health called %d times during backoff, want %d", got, callsAfterUnavailable)
		}
	})
}

// TestSandboxEgressPolicyDockerBackendNeverCIDRsDiscoveryFailureAndRecovery
// exercises the full in-process DockerBackend -> RunnerServer (/v1/health) ->
// sandbox.Client -> SandboxExecutor -> SandboxEgressPolicy path when Docker
// /_ping succeeds but /networks fails with HTTP 500, recovers with the runner
// infrastructure subnet, fails again, or legitimately returns an empty list.
func TestSandboxEgressPolicyDockerBackendNeverCIDRsDiscoveryFailureAndRecovery(t *testing.T) {
	prev := CurrentSandboxExecutor()
	t.Cleanup(func() { SetSandboxExecutor(prev) })

	var (
		netMu       sync.Mutex
		netStatus   = http.StatusInternalServerError
		netBody     = `{"message":"network listing unavailable"}`
		netRequests atomic.Int32
	)
	setNetworks := func(status int, body string) {
		netMu.Lock()
		netStatus = status
		netBody = body
		netMu.Unlock()
	}

	// Keep the Unix socket path short so sun_path stays well below 108 bytes.
	sockDir, err := os.MkdirTemp("", "artex-dkr-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(sockDir) })
	sockPath := filepath.Join(sockDir, "d.sock")

	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatalf("listen unix %s: %v", sockPath, err)
	}
	dockerSrv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/_ping":
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte("OK"))
			case "/networks":
				netRequests.Add(1)
				netMu.Lock()
				status := netStatus
				body := netBody
				netMu.Unlock()
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(status)
				_, _ = w.Write([]byte(body))
			default:
				http.NotFound(w, r)
			}
		}),
	}
	go func() { _ = dockerSrv.Serve(ln) }()
	t.Cleanup(func() {
		_ = dockerSrv.Close()
		_ = ln.Close()
	})

	const token = "tok-docker-never-e2e"
	backend := sandbox.NewDockerBackend(sandbox.DockerConfig{
		SocketPath: sockPath,
		EgressNet:  sandbox.DefaultEgressNet,
	})
	rs, err := sandbox.NewRunnerServer(token, "test", backend)
	if err != nil {
		t.Fatal(err)
	}
	runnerHTTP := httptest.NewServer(rs.Handler())
	t.Cleanup(runnerHTTP.Close)

	client := sandbox.NewClient(runnerHTTP.URL, token)
	ex := &SandboxExecutor{
		Mode:   sandbox.ModeRequired,
		Runner: client,
	}
	SetSandboxExecutor(ex)

	ctx := WithSandboxRunInfo(context.Background(), SandboxRunInfo{
		TaskID:     "docker-never-e2e",
		ScopeCIDRs: []string{"172.16.0.0/12"},
	})

	// Phase 1: /_ping 200 + /networks 500 -> HTTP 200 health with
	// NeverCIDRsUnavailable=true -> egress policy fails closed under 172.16.0.0/12.
	h1, err := client.Health(ctx)
	if err != nil {
		t.Fatalf("Phase 1 client.Health() error = %v, want HTTP 200", err)
	}
	if !h1.OK || !h1.Docker || !h1.NeverCIDRsUnavailable || len(h1.NeverCIDRs) != 0 {
		t.Fatalf("Phase 1 Health = %+v, want OK=true Docker=true NeverCIDRsUnavailable=true NeverCIDRs=nil", h1)
	}

	pol := SandboxEgressPolicy(ctx)
	for _, ip := range []string{"172.28.0.9", "172.20.0.10"} {
		addr := netip.MustParseAddr(ip)
		if _, err := pol.ResolveAndCheck(ctx, ip); err == nil || !errors.Is(err, sandbox.ErrEgressDenied) {
			t.Fatalf("Phase 1 ResolveAndCheck(%q) = %v, want ErrEgressDenied", ip, err)
		}
		if err := pol.CheckURL(ctx, "http://"+ip+"/"); err == nil || !errors.Is(err, sandbox.ErrEgressDenied) {
			t.Fatalf("Phase 1 CheckURL(%q) = %v, want ErrEgressDenied", ip, err)
		}
		if err := pol.CheckURLPinned(ctx, "http://"+ip+"/", addr); err == nil || !errors.Is(err, sandbox.ErrEgressDenied) {
			t.Fatalf("Phase 1 CheckURLPinned(%q) = %v, want ErrEgressDenied", ip, err)
		}
		if pol.HostInScope(ip) {
			t.Fatalf("Phase 1 HostInScope(%q) = true, want false while fail-closed", ip)
		}
	}

	// Phase 2: /networks immediately recovers with egress-net 172.28.0.0/16 ->
	// without waiting 5s, the SAME policy immediately discovers 172.28.0.0/16,
	// denies 172.28.0.9, and allows 172.20.0.10.
	setNetworks(http.StatusOK, `[{"Name":"egress-net","Driver":"bridge","IPAM":{"Config":[{"Subnet":"172.28.0.0/16","Gateway":"172.28.0.1"}]}}]`)

	if _, err := pol.ResolveAndCheck(ctx, "172.28.0.9"); err == nil || !errors.Is(err, sandbox.ErrEgressDenied) {
		t.Fatalf("Phase 2 ResolveAndCheck(172.28.0.9) = %v, want ErrEgressDenied", err)
	}
	if err := pol.CheckURL(ctx, "http://172.28.0.9/"); err == nil || !errors.Is(err, sandbox.ErrEgressDenied) {
		t.Fatalf("Phase 2 CheckURL(172.28.0.9) = %v, want ErrEgressDenied", err)
	}
	if pol.HostInScope("172.28.0.9") {
		t.Fatal("Phase 2 HostInScope(172.28.0.9) = true, want false")
	}
	if _, err := pol.ResolveAndCheck(ctx, "172.20.0.10"); err != nil {
		t.Fatalf("Phase 2 ResolveAndCheck(172.20.0.10) = %v, want allowed", err)
	}
	if err := pol.CheckURL(ctx, "http://172.20.0.10/"); err != nil {
		t.Fatalf("Phase 2 CheckURL(172.20.0.10) = %v, want allowed", err)
	}
	if !pol.HostInScope("172.20.0.10") {
		t.Fatal("Phase 2 HostInScope(172.20.0.10) = false, want true")
	}

	// Phase 3: Expire cache and break /networks again (HTTP 500) -> last-known-good
	// 172.28.0.0/16 is retained (still denies 172.28.0.9, allows 172.20.0.10) and
	// retry backoff prevents hammering /networks on immediate follow-up checks.
	ex.neverMu.Lock()
	ex.neverFetched = time.Now().Add(-2 * sandboxNeverCacheTTL)
	ex.neverMu.Unlock()
	setNetworks(http.StatusInternalServerError, `{"message":"transient docker network error"}`)
	reqsBeforePhase3 := netRequests.Load()

	if _, err := pol.ResolveAndCheck(ctx, "172.28.0.9"); err == nil || !errors.Is(err, sandbox.ErrEgressDenied) {
		t.Fatalf("Phase 3 ResolveAndCheck(172.28.0.9) = %v, want ErrEgressDenied (last-known-good)", err)
	}
	if _, err := pol.ResolveAndCheck(ctx, "172.20.0.10"); err != nil {
		t.Fatalf("Phase 3 ResolveAndCheck(172.20.0.10) = %v, want allowed", err)
	}
	if pol.HostInScope("172.28.0.9") {
		t.Fatal("Phase 3 HostInScope(172.28.0.9) = true, want false")
	}
	if !pol.HostInScope("172.20.0.10") {
		t.Fatal("Phase 3 HostInScope(172.20.0.10) = false, want true")
	}
	reqsAfterPhase3Refresh := netRequests.Load()
	if reqsAfterPhase3Refresh != reqsBeforePhase3+1 {
		t.Fatalf("Phase 3 /networks calls = %d, want %d (single refresh on TTL expiry)", reqsAfterPhase3Refresh-reqsBeforePhase3, 1)
	}
	if _, err := pol.ResolveAndCheck(ctx, "172.20.0.10"); err != nil {
		t.Fatalf("Phase 3 repeat check during backoff failed: %v", err)
	}
	if got := netRequests.Load(); got != reqsAfterPhase3Refresh {
		t.Fatalf("Phase 3 /networks called %d times during retry backoff, want %d", got, reqsAfterPhase3Refresh)
	}

	// Phase 4: Fresh executor where /_ping 200 + /networks 200 [] ->
	// NeverCIDRsUnavailable=false, marks discovered, allows 172.20.0.10, and
	// enforces common hard-deny CIDRs.
	setNetworks(http.StatusOK, `[]`)
	freshEx := &SandboxExecutor{
		Mode:   sandbox.ModeRequired,
		Runner: client,
	}
	SetSandboxExecutor(freshEx)

	h4, err := client.Health(ctx)
	if err != nil {
		t.Fatalf("Phase 4 client.Health() error = %v, want nil", err)
	}
	if !h4.OK || !h4.Docker || h4.NeverCIDRsUnavailable {
		t.Fatalf("Phase 4 Health = %+v, want OK=true Docker=true NeverCIDRsUnavailable=false", h4)
	}

	polFresh := SandboxEgressPolicy(ctx)
	if _, err := polFresh.ResolveAndCheck(ctx, "172.20.0.10"); err != nil {
		t.Fatalf("Phase 4 ResolveAndCheck(172.20.0.10) = %v, want allowed", err)
	}
	if !polFresh.HostInScope("172.20.0.10") {
		t.Fatal("Phase 4 HostInScope(172.20.0.10) = false, want true")
	}
	for _, blocked := range []string{"127.0.0.1", "169.254.169.254"} {
		if _, err := polFresh.ResolveAndCheck(ctx, blocked); err == nil {
			t.Fatalf("Phase 4 ResolveAndCheck(%q) allowed, want denied by common never CIDRs", blocked)
		}
	}
}
