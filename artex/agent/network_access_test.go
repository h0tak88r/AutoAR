package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/sandbox"
)

type networkScopeRecorder struct {
	rows []db.TaskScope
	err  error
}

func TestNetworkAccessDeniedDoesNotCreateApprovalRequest(t *testing.T) {
	previous := CurrentSandboxExecutor()
	SetSandboxExecutor(&SandboxExecutor{Mode: sandbox.ModeRequired})
	t.Cleanup(func() { SetSandboxExecutor(previous) })
	rules := []db.AssetInterceptRule{{Enabled: true, Kind: "exact_domain", Pattern: "blocked.invalid"}}
	ctx := WithSandboxRunInfo(t.Context(), SandboxRunInfo{TaskID: "7", ScopeDomains: []string{"blocked.invalid"}, NetworkAccessRules: func(context.Context) ([]db.AssetInterceptRule, error) { return rules, nil }})
	store := &networkScopeRecorder{}
	for _, host := range []string{"blocked.invalid", "BLOCKED.INVALID."} {
		in, _ := json.Marshal(map[string]string{"host": host, "reason": "operator task"})
		result, err := declareNetworkAccess(ctx, 7, store, in)
		if err != nil || result.IsError || !strings.Contains(result.Flatten(), `"status":"denied"`) {
			t.Fatalf("%s: %v %s", host, err, result.Flatten())
		}
	}
	if len(store.rows) != 0 {
		t.Fatal("blocked destination created an approval request")
	}
	// An operator policy change, not a repeated declaration, permits access.
	rules = nil
	result, err := declareNetworkAccess(ctx, 7, store, []byte(`{"host":"blocked.invalid","reason":"operator task"}`))
	if err != nil || result.IsError || !strings.Contains(result.Flatten(), `"status":"in_scope"`) || len(store.rows) != 0 {
		t.Fatalf("updated policy: %v %s", err, result.Flatten())
	}
}

func (s *networkScopeRecorder) AddAgentScope(id int64, kind, value, reason, source string) (db.TaskScope, error) {
	r := db.TaskScope{TaskID: id, Kind: kind, Domain: value, Reason: reason, Source: source}
	s.rows = append(s.rows, r)
	return r, s.err
}

func TestNetworkAccessIntentAndAuthority(t *testing.T) {
	previous := CurrentSandboxExecutor()
	SetSandboxExecutor(&SandboxExecutor{Mode: sandbox.ModeRequired})
	t.Cleanup(func() { SetSandboxExecutor(previous) })
	approved := []string{"example.invalid"}
	var refreshErr error
	ctx := WithSandboxRunInfo(t.Context(), SandboxRunInfo{TaskID: "7", NetworkAccessRules: func(context.Context) ([]db.AssetInterceptRule, error) { return nil, nil }, RefreshScope: func(context.Context) ([]string, []string, error) {
		return approved, []string{"198.51.100.0/24"}, refreshErr
	}})
	store := &networkScopeRecorder{}
	for _, host := range []string{"example.invalid", "api.example.invalid", "198.51.100.7"} {
		input, _ := json.Marshal(map[string]string{"host": host, "reason": "operator task"})
		result, err := declareNetworkAccess(ctx, 7, store, input)
		if err != nil || result.IsError || !strings.Contains(result.Flatten(), `"status":"in_scope"`) {
			t.Fatalf("%s: %+v %v", host, result, err)
		}
	}
	if len(store.rows) != 0 {
		t.Fatal("already-approved intent changed scope")
	}
	input := []byte(`{"host":"other.invalid","reason":"operator task"}`)
	result, _ := declareNetworkAccess(ctx, 7, store, input)
	if result.IsError || !strings.Contains(result.Flatten(), `"status":"approval_pending"`) || !strings.Contains(result.Flatten(), "do not retry") {
		t.Fatal(result.Flatten())
	}
	if len(store.rows) != 1 || store.rows[0].ApprovedByOperator || store.rows[0].TaskID != 7 {
		t.Fatalf("bad request: %+v", store.rows)
	}
	// Only a trusted policy update can change the next result.
	approved = append(approved, "other.invalid")
	result, _ = declareNetworkAccess(ctx, 7, store, input)
	if result.IsError || !strings.Contains(result.Flatten(), `"status":"in_scope"`) {
		t.Fatal(result.Flatten())
	}
	refreshErr = errors.New("store offline")
	result, _ = declareNetworkAccess(ctx, 7, store, input)
	if !result.IsError || !strings.Contains(result.Flatten(), "NETWORK_POLICY_UNAVAILABLE") {
		t.Fatal("used stale grant", result.Flatten())
	}
}

func TestNetworkAccessRejectsForgedIdentityAndBroadInputs(t *testing.T) {
	previous := CurrentSandboxExecutor()
	SetSandboxExecutor(&SandboxExecutor{Mode: sandbox.ModeRequired})
	t.Cleanup(func() { SetSandboxExecutor(previous) })
	ctx := WithSandboxRunInfo(t.Context(), SandboxRunInfo{TaskID: "7", NetworkAccessRules: func(context.Context) ([]db.AssetInterceptRule, error) { return nil, nil }})
	store := &networkScopeRecorder{}
	for _, in := range []string{
		fmt.Sprintf(`{"host":%q,"reason":"task"}`, strings.Repeat("a.", 127)+"a"),
		`{"host":".blocked.invalid","reason":"task"}`,
		`{"host":"evil.com?x=1","reason":"task"}`,
		`{"host":"evil.com#frag","reason":"task"}`,
		`{"host":"foo bar","reason":"task"}`,
		`{"host":"a..b.com","reason":"task"}`,
		`{"host":"foo:bar:baz","reason":"task"}`,
		`{"host":"example.com\n","reason":"task"}`,
		`{"host":"example.invalid","reason":"task","task_id":8}`,
		`{"host":"example.invalid","reason":"task","approved":true}`,
		`{"host":"https://example.invalid/a","reason":"task"}`,
		`{"host":"example.invalid:443","reason":"task"}`,
		`{"host":"*.example.invalid","reason":"task"}`,
		`{"host":"198.51.100.0/24","reason":"task"}`,
		`{"host":"example.invalid","reason":""}`,
		`{"host":"example.invalid","reason":"task"} {}`,
	} {
		res, _ := declareNetworkAccess(ctx, 7, store, []byte(in))
		if !res.IsError {
			t.Fatal("accepted", in, res.Flatten())
		}
	}
	res, _ := declareNetworkAccess(ctx, 8, store, []byte(`{"host":"example.invalid","reason":"task"}`))
	if !res.IsError || len(store.rows) != 0 {
		t.Fatal("cross-task request persisted")
	}
	res, _ = declareNetworkAccess(ctx, 7, nil, []byte(`{"host":"example.invalid","reason":"task"}`))
	if !res.IsError || strings.Contains(res.Flatten(), "approval_pending") {
		t.Fatal("fake pending approval")
	}
}

func TestNetworkAccessUnavailablePolicyDoesNotRequest(t *testing.T) {
	previous := CurrentSandboxExecutor()
	SetSandboxExecutor(&SandboxExecutor{Mode: sandbox.ModeRequired})
	t.Cleanup(func() { SetSandboxExecutor(previous) })
	store := &networkScopeRecorder{}
	input := []byte(`{"host":"example.invalid","reason":"operator task"}`)
	for _, info := range []SandboxRunInfo{
		{TaskID: "7"},
		{TaskID: "7", ScopeDomains: []string{"example.invalid"}, NetworkAccessRules: func(context.Context) ([]db.AssetInterceptRule, error) { return nil, errors.New("offline") }},
	} {
		res, _ := declareNetworkAccess(WithSandboxRunInfo(t.Context(), info), 7, store, input)
		if !res.IsError || !strings.Contains(res.Flatten(), "NETWORK_POLICY_UNAVAILABLE") {
			t.Fatal(res.Flatten())
		}
	}
	SetSandboxExecutor(nil)
	res, _ := declareNetworkAccess(t.Context(), 7, store, input)
	if !res.IsError || len(store.rows) != 0 {
		t.Fatal("unavailable policy created request", res.Flatten())
	}
}

func TestNetworkScopeRefreshRebuildsDomainPolicy(t *testing.T) {
	t.Parallel()
	domain := "old.example"
	ctx := WithSandboxRunInfo(t.Context(), SandboxRunInfo{TaskID: "7", ScopeDomains: []string{domain}, RefreshScope: func(context.Context) ([]string, []string, error) {
		return []string{domain}, nil, nil
	}})
	addresses := []netip.Addr{netip.MustParseAddr("2606:4700::1111"), netip.MustParseAddr("1.1.1.1")}
	ctx = sandbox.WithResolver(ctx, func(context.Context, string) ([]netip.Addr, error) { return addresses, nil })
	policy := SandboxEgressPolicy(ctx)
	for _, current := range []string{"old.example", "new.example"} {
		domain = current // Same-sized domain list must still invalidate the old cache.
		host := "sub." + current
		if ip, err := policy.ResolveAndCheck(ctx, host); err != nil || ip.String() != "1.1.1.1" {
			t.Fatalf("refreshed dual-stack scope: %v, %v", ip, err)
		}
		if err := policy.CheckURL(ctx, "https://"+host); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := policy.ResolveAndCheck(ctx, "sub.old.example"); err == nil {
		t.Fatal("dial retained revoked domain")
	}
	if err := policy.CheckURL(ctx, "https://sub.old.example"); err == nil {
		t.Fatal("URL retained revoked domain")
	}
	addresses = addresses[:1]
	if ip, err := policy.ResolveAndCheck(ctx, "new.example"); err != nil || ip != addresses[0] {
		t.Fatalf("refreshed IPv6-only scope: %v, %v", ip, err)
	}
	addresses = append(addresses, netip.MustParseAddr("169.254.169.254"))
	if err := policy.CheckURL(ctx, "https://new.example"); err == nil {
		t.Fatal("refreshed URL allowed a metadata DNS answer")
	}
}

// Upstream retests use ResolveScope; task contexts can carry both callbacks.
// Neither path may lose refreshes or fall back after a checked refresh fails.
func TestNetworkScopeRefreshKeepsUpstreamResolver(t *testing.T) {
	t.Parallel()
	for _, checked := range []bool{false, true} {
		t.Run(fmt.Sprint(checked), func(t *testing.T) {
			cidrs := []string{"198.51.100.7"}
			var readErr error
			info := SandboxRunInfo{TaskID: "7", ScopeCIDRs: []string{"198.51.100.8"}, ResolveScope: func() ([]string, []string) { return nil, cidrs }}
			if checked {
				info.RefreshScope = func(context.Context) ([]string, []string, error) { return nil, cidrs, readErr }
			}
			ctx := WithSandboxRunInfo(t.Context(), info)
			policy := SandboxEgressPolicy(ctx)
			for _, current := range []string{"198.51.100.7", "198.51.100.9"} {
				cidrs = []string{current}
				fresh, err := CurrentSandboxRunInfo(ctx)
				if err != nil || len(fresh.ScopeCIDRs) != 1 || fresh.ScopeCIDRs[0] != current {
					t.Fatalf("refresh: %+v %v", fresh, err)
				}
				if _, err := policy.ResolveAndCheck(ctx, current); err != nil {
					t.Fatal(err)
				}
				if _, err := policy.ResolveAndCheck(ctx, "198.51.100.8"); err == nil {
					t.Fatal("used stale scope")
				}
			}
			if checked {
				readErr = errors.New("store unavailable")
				if _, ok := ResolveSandboxRunInfo(ctx); ok {
					t.Fatal("legacy wrapper hid refresh failure")
				}
				if _, err := policy.ResolveAndCheck(ctx, cidrs[0]); err == nil {
					t.Fatal("fell back to unchecked resolver")
				}
			}
		})
	}
}

func TestNetworkScopeReloadForDNSAndHardDenies(t *testing.T) {
	t.Parallel()
	approved := []string{"old.example"}
	var refreshErr error
	ctx := WithSandboxRunInfo(t.Context(), SandboxRunInfo{TaskID: "7", ScopeDomains: approved, RefreshScope: func(context.Context) ([]string, []string, error) {
		return approved, []string{"198.51.100.0/24"}, refreshErr
	}})
	policy := SandboxEgressPolicy(ctx)
	if !policy.AllowsDomain("old.example") {
		t.Fatal("initial approval missing")
	}
	approved = []string{"new.example"}
	if policy.AllowsDomain("old.example") || !policy.AllowsDomain("new.example") {
		t.Fatal("DNS authorization retained stale scope")
	}
	policy.Never = []netip.Prefix{netip.MustParsePrefix("198.51.100.1/32")}
	resolved := 0
	policy.Resolver = func(context.Context, string) ([]netip.Addr, error) {
		resolved++
		return []netip.Addr{netip.MustParseAddr("198.51.100.1")}, nil
	}
	if _, err := policy.ResolveAndCheck(ctx, "new.example"); err == nil || resolved != 1 {
		t.Fatal("refresh dropped Resolver or Never")
	}
	refreshErr = errors.New("offline")
	if policy.AllowsDomain("new.example") {
		t.Fatal("failed refresh allowed DNS")
	}
}

func TestNetworkAccessNeverDeniedAndIDN(t *testing.T) {
	previous := CurrentSandboxExecutor()
	SetSandboxExecutor(&SandboxExecutor{Mode: sandbox.ModeRequired})
	t.Cleanup(func() { SetSandboxExecutor(previous) })
	ctx := WithSandboxRunInfo(t.Context(), SandboxRunInfo{TaskID: "7", ScopeCIDRs: []string{"0.0.0.0/0", "::/0"}, NetworkAccessRules: func(context.Context) ([]db.AssetInterceptRule, error) { return nil, nil }})
	store := &networkScopeRecorder{}
	for _, host := range []string{"127.0.0.1", "169.254.169.254", "100.100.100.200", "168.63.129.16", "::1", "fd00:ec2::254", "fd20:ce::254", "::ffff:169.254.169.254", "64:ff9b::a9fe:a9fe"} {
		in, _ := json.Marshal(map[string]string{"host": host, "reason": "task"})
		result, err := declareNetworkAccess(ctx, 7, store, in)
		if err != nil || result.IsError || !strings.Contains(result.Flatten(), `"status":"denied"`) {
			t.Fatalf("%s: %v %s", host, err, result.Flatten())
		}
	}
	if len(store.rows) != 0 {
		t.Fatal("hard deny created an approval request")
	}
	for _, host := range []string{"bücher.invalid", "xn--bcher-kva.invalid"} {
		in, _ := json.Marshal(map[string]string{"host": host, "reason": "task"})
		result, err := declareNetworkAccess(ctx, 7, store, in)
		if err != nil || result.IsError || !strings.Contains(result.Flatten(), `"host":"xn--bcher-kva.invalid"`) {
			t.Fatalf("%s: %v %s", host, err, result.Flatten())
		}
	}
}

type networkScopeCheckingStore struct {
	networkScopeRecorder
	reject   bool
	checkErr error
	checked  []string
}

func (s *networkScopeCheckingStore) ShouldRejectPlaceholderDomain(_ int64, raw string) (bool, error) {
	s.checked = append(s.checked, raw)
	return s.reject, s.checkErr
}

func TestNetworkAccessPlaceholderDomainGuard(t *testing.T) {
	previous := CurrentSandboxExecutor()
	SetSandboxExecutor(&SandboxExecutor{Mode: sandbox.ModeRequired})
	t.Cleanup(func() { SetSandboxExecutor(previous) })

	noRules := func(context.Context) ([]db.AssetInterceptRule, error) { return nil, nil }

	// 1. Task with real domain/exact-host/CIDR scope denies RFC 2606 example domains
	// without creating a pending task_scope row.
	for _, info := range []SandboxRunInfo{
		{TaskID: "7", ScopeDomains: []string{"onsexprime.fr"}, NetworkAccessRules: noRules},
		{TaskID: "7", ScopeDomains: []string{"=www.onsexprime.fr"}, NetworkAccessRules: noRules},
		{TaskID: "7", ScopeCIDRs: []string{"198.51.100.0/24"}, NetworkAccessRules: noRules},
	} {
		ctx := WithSandboxRunInfo(t.Context(), info)
		store := &networkScopeRecorder{}
		for _, host := range []string{"subdomain.example.com", "example.org", "api.example.net", "foo.example"} {
			in, _ := json.Marshal(map[string]string{"host": host, "reason": "copied from docs"})
			res, err := declareNetworkAccess(ctx, 7, store, in)
			if err != nil || res.IsError || !strings.Contains(res.Flatten(), `"status":"denied"`) || !strings.Contains(res.Flatten(), "RFC 2606") {
				t.Fatalf("scope=%v/%v host=%s: err=%v res=%s", info.ScopeDomains, info.ScopeCIDRs, host, err, res.Flatten())
			}
		}
		if len(store.rows) != 0 {
			t.Fatalf("placeholder domain created %d pending scope rows: %+v", len(store.rows), store.rows)
		}
		// Legitimate non-placeholder out-of-scope hosts (including .test/.invalid) still create pending requests.
		res, err := declareNetworkAccess(ctx, 7, store, []byte(`{"host":"api.example.test","reason":"real target"}`))
		if err != nil || res.IsError || !strings.Contains(res.Flatten(), `"status":"approval_pending"`) || len(store.rows) != 1 {
			t.Fatalf("non-placeholder out-of-scope host: err=%v res=%s rows=%+v", err, res.Flatten(), store.rows)
		}
	}

	// 2. Task explicitly scoped to example.com allows example.com subdomains (in_scope),
	// and an example-only task does not block sibling example.org.
	exCtx := WithSandboxRunInfo(t.Context(), SandboxRunInfo{TaskID: "7", ScopeDomains: []string{"example.com"}, NetworkAccessRules: noRules})
	exStore := &networkScopeRecorder{}
	res, err := declareNetworkAccess(exCtx, 7, exStore, []byte(`{"host":"subdomain.example.com","reason":"explicit target"}`))
	if err != nil || res.IsError || !strings.Contains(res.Flatten(), `"status":"in_scope"`) || len(exStore.rows) != 0 {
		t.Fatalf("explicit example.com scope: err=%v res=%s", err, res.Flatten())
	}
	res, err = declareNetworkAccess(exCtx, 7, exStore, []byte(`{"host":"other.example.org","reason":"example lab"}`))
	if err != nil || res.IsError || !strings.Contains(res.Flatten(), `"status":"approval_pending"`) || len(exStore.rows) != 1 {
		t.Fatalf("example-only task sibling: err=%v res=%s", err, res.Flatten())
	}

	// 3. Unscoped task (empty approved scope, no DB declared scope) allows example.com.
	emptyCtx := WithSandboxRunInfo(t.Context(), SandboxRunInfo{TaskID: "7", NetworkAccessRules: noRules})
	emptyStore := &networkScopeRecorder{}
	res, err = declareNetworkAccess(emptyCtx, 7, emptyStore, []byte(`{"host":"example.com","reason":"initial target"}`))
	if err != nil || res.IsError || !strings.Contains(res.Flatten(), `"status":"approval_pending"`) || len(emptyStore.rows) != 1 {
		t.Fatalf("unscoped task: err=%v res=%s", err, res.Flatten())
	}

	// 4. Store implementing placeholderDomainChecker enforces declared (non-approved) scope
	// and fails closed without leaking the underlying error when the scope lookup fails.
	dbStore := &networkScopeCheckingStore{reject: true}
	res, err = declareNetworkAccess(emptyCtx, 7, dbStore, []byte(`{"host":"subdomain.example.com","reason":"hallucinated"}`))
	if err != nil || res.IsError || !strings.Contains(res.Flatten(), `"status":"denied"`) || len(dbStore.rows) != 0 || len(dbStore.checked) != 1 {
		t.Fatalf("checker reject: err=%v res=%s rows=%+v checked=%v", err, res.Flatten(), dbStore.rows, dbStore.checked)
	}

	failStore := &networkScopeCheckingStore{checkErr: errors.New("pq: connection refused")}
	res, err = declareNetworkAccess(emptyCtx, 7, failStore, []byte(`{"host":"subdomain.example.com","reason":"hallucinated"}`))
	if err != nil || !res.IsError || !strings.Contains(res.Flatten(), "NETWORK_POLICY_UNAVAILABLE") || strings.Contains(res.Flatten(), "pq:") || len(failStore.rows) != 0 {
		t.Fatalf("checker error must fail closed without leaking DB error: err=%v res=%s", err, res.Flatten())
	}
}
