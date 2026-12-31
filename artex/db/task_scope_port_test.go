package db

import (
	"regexp"
	"strings"
	"testing"
)

func TestParseTaskScopePortInputs(t *testing.T) {
	t.Parallel()

	ipCases := []struct {
		kind, in string
		wantKind string
		wantNet  string
		wantPort int
		wantErr  bool
	}{
		{"ip", "10.0.0.2:19321", "ip", "10.0.0.2/32", 19321, false},
		{"cidr", "10.0.0.2:19321", "ip", "10.0.0.2/32", 19321, false},
		{"ip", "10.0.0.2", "ip", "10.0.0.2/32", 0, false},
		{"ip", "10.0.0.2/32:19321", "ip", "10.0.0.2/32", 19321, false},
		{"ip", "[2001:db8::1]:8443", "ip", "2001:db8::1/128", 8443, false},
		{"ip", "[2001:db8::1]/128:8443", "ip", "2001:db8::1/128", 8443, false},
		{"ip", "2001:db8::1", "ip", "2001:db8::1/128", 0, false},
		{"cidr", "10.0.0.0/24:8080", "cidr", "10.0.0.0/24", 8080, false},
		{"cidr", "10.0.0.0/24", "cidr", "10.0.0.0/24", 0, false},
		{"cidr", "[2001:db8::/32]:8443", "cidr", "2001:db8::/32", 8443, false},
		{"cidr", "2001:db8::/32:8443", "cidr", "2001:db8::/32", 8443, false},
		{"ip", "http://10.0.0.2:19321", "ip", "10.0.0.2/32", 19321, false},
		{"ip", "https://[2001:db8::1]:8443/", "ip", "2001:db8::1/128", 8443, false},
		{"ip", "http://10.0.0.2", "ip", "10.0.0.2/32", 0, false},
		// URLs with paths remain rejected by parseTaskScopeIPCIDRPort.
		{"ip", "http://10.0.0.2:19321/path", "", "", 0, true},
		// Invalid ports must fail validation.
		{"ip", "10.0.0.2:0", "", "", 0, true},
		{"ip", "10.0.0.2:65536", "", "", 0, true},
		{"ip", "10.0.0.2:-1", "", "", 0, true},
		{"ip", "10.0.0.2:abc", "", "", 0, true},
		{"ip", "10.0.0.2:", "", "", 0, true},
		{"cidr", "10.0.0.0/24:0", "", "", 0, true},
		{"cidr", "10.0.0.0/24:65536", "", "", 0, true},
		{"ip", "[2001:db8::1]:0", "", "", 0, true},
		{"ip", "http://10.0.0.2:0", "", "", 0, true},
		{"ip", "http://10.0.0.2:65536", "", "", 0, true},
	}
	for _, tc := range ipCases {
		gotKind, gotNet, gotPort, err := parseTaskScopeIPCIDRPort(tc.kind, tc.in)
		if (err != nil) != tc.wantErr {
			t.Errorf("parseTaskScopeIPCIDRPort(%q, %q) err=%v, wantErr=%v", tc.kind, tc.in, err, tc.wantErr)
			continue
		}
		if !tc.wantErr && (gotKind != tc.wantKind || gotNet != tc.wantNet || gotPort != tc.wantPort) {
			t.Errorf("parseTaskScopeIPCIDRPort(%q, %q) = (%q, %q, %d), want (%q, %q, %d)",
				tc.kind, tc.in, gotKind, gotNet, gotPort, tc.wantKind, tc.wantNet, tc.wantPort)
		}
	}

	domCases := []struct {
		kind, in   string
		wantDomain string
		wantPort   int
		wantErr    bool
	}{
		{"subdomain", "api.example.com:8443", "api.example.com", 8443, false},
		{"exact_host", "api.example.com:8443", "api.example.com", 8443, false},
		{"root_domain", "api.example.com:8443", "example.com", 8443, false},
		{"subdomain", "https://api.example.com:8443/path", "api.example.com", 8443, false},
		{"exact_host", "https://api.example.com:8443/path", "api.example.com", 8443, false},
		{"subdomain", "api.example.com", "api.example.com", 0, false},
		{"subdomain", "https://api.example.com/path", "api.example.com", 0, false},
		// Well-known HTTP/HTTPS service port names resolve to 80/443 (case-insensitive).
		{"subdomain", "example.com:https", "example.com", 443, false},
		{"subdomain", "example.com:HTTPS", "example.com", 443, false},
		{"subdomain", "example.com:http", "example.com", 80, false},
		{"exact_host", "api.example.com:https", "api.example.com", 443, false},
		// Invalid ports rejected.
		{"subdomain", "api.example.com:0", "", 0, true},
		{"subdomain", "api.example.com:65536", "", 0, true},
		{"subdomain", "api.example.com:-1", "", 0, true},
		{"subdomain", "api.example.com:abc", "", 0, true},
		{"subdomain", "api.example.com:", "", 0, true},
		{"exact_host", "https://api.example.com:0/path", "", 0, true},
		{"exact_host", "https://api.example.com:65536/path", "", 0, true},
	}
	for _, tc := range domCases {
		gotDom, gotPort, err := parseTaskScopeDomain(tc.kind, tc.in)
		if (err != nil) != tc.wantErr {
			t.Errorf("parseTaskScopeDomain(%q, %q) err=%v, wantErr=%v", tc.kind, tc.in, err, tc.wantErr)
			continue
		}
		if !tc.wantErr && (gotDom != tc.wantDomain || gotPort != tc.wantPort) {
			t.Errorf("parseTaskScopeDomain(%q, %q) = (%q, %d), want (%q, %d)",
				tc.kind, tc.in, gotDom, gotPort, tc.wantDomain, tc.wantPort)
		}
	}

	// ParseScopeLine preserves explicit ports from URLs, host:port, and CIDR:port.
	for _, lc := range []struct {
		in       string
		wantKind string
		wantDom  string
		wantNet  string
		wantPort int
	}{
		{"http://10.0.0.2:19321", "ip", "", "10.0.0.2/32", 19321},
		{"https://api.example.com:8443/path", "domain", "api.example.com", "", 8443},
		{"10.0.0.0/24:8080", "cidr", "", "10.0.0.0/24", 8080},
		{"[2001:db8::1]:8443", "ip", "", "2001:db8::1/128", 8443},
		{"example.com", "domain", "example.com", "", 0},
	} {
		got, err := ParseScopeLine(lc.in)
		if err != nil {
			t.Errorf("ParseScopeLine(%q) err=%v", lc.in, err)
			continue
		}
		if got.Kind != lc.wantKind || got.Domain != lc.wantDom || got.Net != lc.wantNet || got.Port != lc.wantPort {
			t.Errorf("ParseScopeLine(%q) = %+v, want kind=%q dom=%q net=%q port=%d",
				lc.in, got, lc.wantKind, lc.wantDom, lc.wantNet, lc.wantPort)
		}
	}

	// Wire formatting helpers.
	if got := FormatScopeDomainWire("api.example.com", false, 8443); got != "api.example.com:8443" {
		t.Errorf("FormatScopeDomainWire suffix = %q", got)
	}
	if got := FormatScopeDomainWire("api.example.com", true, 8443); got != "=api.example.com:8443" {
		t.Errorf("FormatScopeDomainWire exact = %q", got)
	}
	if got := FormatScopeDomainWire("api.example.com", true, 0); got != "=api.example.com" {
		t.Errorf("FormatScopeDomainWire exact portless = %q", got)
	}
	if got := FormatScopeCIDRWire("10.0.0.2/32", 19321); got != "10.0.0.2/32:19321" {
		t.Errorf("FormatScopeCIDRWire v4 = %q", got)
	}
	if got := FormatScopeCIDRWire("2001:db8::1/128", 8443); got != "[2001:db8::1]/128:8443" {
		t.Errorf("FormatScopeCIDRWire v6 = %q", got)
	}
	if got := FormatScopeCIDRWire("10.0.0.2/32", 0); got != "10.0.0.2/32" {
		t.Errorf("FormatScopeCIDRWire portless = %q", got)
	}
}

func TestScopeRowCoversPortGuard(t *testing.T) {
	t.Parallel()

	ip19321 := TaskScope{Kind: "ip", Net: "10.0.0.2/32", Port: 19321}
	ip18431 := TaskScope{Kind: "ip", Net: "10.0.0.2/32", Port: 18431}
	ipAll := TaskScope{Kind: "ip", Net: "10.0.0.2/32", Port: 0}
	cidr8080 := TaskScope{Kind: "cidr", Net: "10.0.0.0/24", Port: 8080}
	ip8080 := TaskScope{Kind: "ip", Net: "10.0.0.2/32", Port: 8080}

	if !scopeRowCovers(ip19321, ip19321) {
		t.Fatal("10.0.0.2:19321 must cover itself")
	}
	if scopeRowCovers(ip19321, ip18431) {
		t.Fatal("10.0.0.2:19321 must NOT cover 10.0.0.2:18431")
	}
	if scopeRowCovers(ip19321, ipAll) {
		t.Fatal("10.0.0.2:19321 must NOT cover portless 10.0.0.2/32")
	}
	if !scopeRowCovers(ipAll, ip19321) || !scopeRowCovers(ipAll, ip18431) || !scopeRowCovers(ipAll, ipAll) {
		t.Fatal("portless 10.0.0.2/32 must cover any port on 10.0.0.2")
	}
	if !scopeRowCovers(cidr8080, ip8080) {
		t.Fatal("10.0.0.0/24:8080 must cover 10.0.0.2/32:8080")
	}
	if scopeRowCovers(cidr8080, ip19321) || scopeRowCovers(cidr8080, ipAll) {
		t.Fatal("10.0.0.0/24:8080 must NOT cover different port or portless IP")
	}

	dom8443 := TaskScope{Kind: "root_domain", Domain: "example.com", Port: 8443}
	sub8443 := TaskScope{Kind: "subdomain", Domain: "api.example.com", Port: 8443}
	sub443 := TaskScope{Kind: "subdomain", Domain: "api.example.com", Port: 443}
	subAll := TaskScope{Kind: "subdomain", Domain: "api.example.com", Port: 0}
	if !scopeRowCovers(dom8443, sub8443) {
		t.Fatal("example.com:8443 must cover api.example.com:8443")
	}
	if scopeRowCovers(dom8443, sub443) || scopeRowCovers(dom8443, subAll) {
		t.Fatal("example.com:8443 must NOT cover api.example.com:443 or portless api.example.com")
	}
}

func TestGrantsCoverScopePortGuard(t *testing.T) {
	t.Parallel()

	grants := []ScopeEgress{
		{Kind: "cidr", Value: "10.0.0.2/32", Port: 19321},
		{Kind: "domain", Value: "example.com", Port: 8443},
	}
	if !grantsCoverScopePort(grants, "ip", 0, "", "10.0.0.2/32", "", 19321) {
		t.Fatal("exact matching IP:port grant must cover")
	}
	if grantsCoverScopePort(grants, "ip", 0, "", "10.0.0.2/32", "", 18431) {
		t.Fatal("10.0.0.2:19321 grant must NOT cover 10.0.0.2:18431 in Turbo")
	}
	if grantsCoverScopePort(grants, "ip", 0, "", "10.0.0.2/32", "", 0) {
		t.Fatal("10.0.0.2:19321 grant must NOT cover portless 10.0.0.2/32 in Turbo")
	}
	if !grantsCoverScopePort(grants, "subdomain", 0, "api.example.com", "", "", 8443) {
		t.Fatal("example.com:8443 grant must cover api.example.com:8443")
	}
	if grantsCoverScopePort(grants, "subdomain", 0, "api.example.com", "", "", 443) || grantsCoverScopePort(grants, "subdomain", 0, "api.example.com", "", "", 0) {
		t.Fatal("example.com:8443 grant must NOT cover port 443 or portless subdomain in Turbo")
	}
}

func TestAddScopeInternalPortValidation(t *testing.T) {
	t.Parallel()
	store := &AssetStore{}

	// Out-of-range explicit port.
	for _, badPort := range []int{-1, 65536} {
		if _, err := store.addScopeInternal(1, "ip", "10.0.0.2", badPort, "", "manual", true, false); err == nil {
			t.Errorf("explicitPort=%d should fail validation", badPort)
		}
	}
	// Mismatched inline :port and explicit port field.
	if _, err := store.addScopeInternal(1, "ip", "10.0.0.2:19321", 18431, "", "manual", true, false); err == nil || !strings.Contains(err.Error(), "conflicting port") {
		t.Errorf("mismatched ports err=%v, want conflicting port", err)
	}
	if _, err := store.addScopeInternal(1, "subdomain", "api.example.com:8443", 443, "", "manual", true, false); err == nil || !strings.Contains(err.Error(), "conflicting port") {
		t.Errorf("mismatched domain ports err=%v, want conflicting port", err)
	}
	// Port rejected on non-network kinds.
	for _, kind := range []string{"company", "icp", "keyword", "app"} {
		if _, err := store.addScopeInternal(1, kind, "acme", 8443, "", "manual", true, false); err == nil {
			t.Errorf("kind=%q with explicitPort=8443 should fail validation", kind)
		}
	}
}

func TestCompanyScopeRejectsNonzeroPorts(t *testing.T) {
	t.Parallel()

	rules, invalid, errs := parseScopeInputs([]ScopeInput{
		{Value: "198.51.100.0/24:8443"},
		{Value: "10.0.0.2:8443"},
		{Value: "[2001:db8::1]:8443"},
		{Value: "https://api.example.com:8443/path"},
		{Value: "example.com:https"},
		{Value: "example.com:http"},
		{Value: "198.51.100.0/24"},
		{Value: "10.0.0.2"},
		{Value: "example.com"},
	})
	if invalid != 6 || len(errs) != 6 {
		t.Fatalf("expected 6 invalid port-qualified company scope entries, got invalid=%d errs=%v", invalid, errs)
	}
	for _, msg := range errs {
		if !strings.Contains(msg, "company scope does not support port restrictions") {
			t.Errorf("unexpected error message %q", msg)
		}
	}
	if len(rules) != 3 {
		t.Fatalf("expected 3 valid portless rules, got %+v", rules)
	}

	// Defense-in-depth: insertScopeRuleTx also rejects any rule with Port > 0 before touching tx.
	if _, err := insertScopeRuleTx(nil, 1, ParsedScope{Kind: "cidr", Net: "198.51.100.0/24", Port: 8443}, "test", true); err == nil || !strings.Contains(err.Error(), "company scope does not support port restrictions") {
		t.Fatalf("insertScopeRuleTx with Port=8443 err=%v, want port rejection", err)
	}
}

func TestAssetEffectivePortSQLRegex(t *testing.T) {
	t.Parallel()
	// Verify the regex embedded in assetEffectivePortSQL parses explicit ports accurately.
	re := regexp.MustCompile(`^[a-zA-Z][a-zA-Z0-9+.-]*://(?:[^/@?#]*@)?(?:\[[^]]+\]|[^/:?#]+):([0-9]{1,5})(?:[/?#]|$)`)
	cases := []struct {
		url  string
		want string
	}{
		{"http://10.0.0.2:19321/api", "19321"},
		{"http://10.0.0.2:18431", "18431"},
		{"https://[2001:db8::1]:8443/v1?a=1", "8443"},
		{"http://user:pass@10.0.0.2:8080/login", "8080"},
		{"http://10.0.0.2/path:9999", ""},
		{"https://api.example.com/v1", ""},
		{"http://user:pass@10.0.0.2/path", ""},
		{"https://[2001:db8::1]/v1", ""},
	}
	for _, tc := range cases {
		m := re.FindStringSubmatch(tc.url)
		got := ""
		if len(m) > 1 {
			got = m[1]
		}
		if got != tc.want {
			t.Errorf("url %q extracted port %q, want %q", tc.url, got, tc.want)
		}
	}
}

// PG integration test: runs in CI (PG16) and skips cleanly when PG is unavailable locally.
func TestTaskScopePortStorageExpansionAndCoveragePG(t *testing.T) {
	d, assets, _ := testSetup(t)
	t.Cleanup(func() { d.Close() })

	task, err := d.CreateTask("port-scope integration", "test http://10.0.0.2:19321", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cleanupErr(t, "task", d.DeleteTask(task.ID)) })

	// 1. Distinct ports on the same IP coexist as separate task_scope rows.
	s1, err := assets.AddOperatorScope(task.ID, "ip", "10.0.0.2:19321", "operator port 19321")
	if err != nil {
		t.Fatalf("AddOperatorScope 19321: %v", err)
	}
	if s1.Kind != "ip" || s1.Net != "10.0.0.2/32" || s1.Port != 19321 || !s1.ApprovedByOperator {
		t.Fatalf("unexpected row s1: %+v", s1)
	}
	s2, err := assets.AddOperatorScopeWithPort(task.ID, "ip", "10.0.0.2", 19322, "operator port 19322")
	if err != nil {
		t.Fatalf("AddOperatorScopeWithPort 19322: %v", err)
	}
	if s2.Port != 19322 {
		t.Fatalf("unexpected row s2: %+v", s2)
	}

	// 2. Agent adding another port or portless host under 10.0.0.2:19321/19322 is an expansion.
	expOtherPort, err := assets.AddAgentScope(task.ID, "ip", "10.0.0.2:18431", "agent probe", "agent")
	if err != nil {
		t.Fatalf("AddAgentScope 18431: %v", err)
	}
	if !expOtherPort.Expanded || expOtherPort.ApprovedByOperator || expOtherPort.Port != 18431 {
		t.Fatalf("expected expanded unapproved 18431 row, got %+v", expOtherPort)
	}
	expAllPorts, err := assets.AddAgentScope(task.ID, "ip", "10.0.0.2", "agent widen", "agent")
	if err != nil {
		t.Fatalf("AddAgentScope portless: %v", err)
	}
	if !expAllPorts.Expanded || expAllPorts.ApprovedByOperator || expAllPorts.Port != 0 {
		t.Fatalf("expected expanded unapproved portless row, got %+v", expAllPorts)
	}

	// 3. TaskEgressGrants exposes ONLY approved port-specific rows (19321 and 19322).
	grants, err := d.TaskEgressGrants(task.ID)
	if err != nil {
		t.Fatalf("TaskEgressGrants: %v", err)
	}
	gotPorts := map[int]bool{}
	for _, g := range grants {
		if g.Kind == "cidr" && g.Value == "10.0.0.2/32" {
			gotPorts[g.Port] = true
		}
	}
	if len(gotPorts) != 2 || !gotPorts[19321] || !gotPorts[19322] || gotPorts[0] || gotPorts[18431] {
		t.Fatalf("TaskEgressGrants ports = %v, want {19321, 19322} only (grants=%+v)", gotPorts, grants)
	}

	// 4. Coverage accounting excludes services/endpoints on out-of-scope port 18431.
	taskCov, err := d.CreateTask("port-scope coverage", "test", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cleanupErr(t, "taskCov", d.DeleteTask(taskCov.ID)) })
	if _, err := assets.AddOperatorScope(taskCov.ID, "ip", "10.0.99.2:19321", "only 19321"); err != nil {
		t.Fatal(err)
	}
	if _, err := assets.UpsertHTTPService(UpsertHTTPServiceReq{URL: "http://10.0.99.2:19321", IP: "10.0.99.2", TaskID: taskCov.ID}); err != nil {
		t.Fatal(err)
	}
	if _, err := assets.UpsertEndpoint(UpsertEndpointReq{URL: "http://10.0.99.2:19321/admin", Method: "GET", IP: "10.0.99.2", TaskID: taskCov.ID}); err != nil {
		t.Fatal(err)
	}
	if _, err := assets.UpsertHTTPService(UpsertHTTPServiceReq{URL: "http://10.0.99.2:18431", IP: "10.0.99.2", TaskID: taskCov.ID}); err != nil {
		t.Fatal(err)
	}
	if _, err := assets.UpsertEndpoint(UpsertEndpointReq{URL: "http://10.0.99.2:18431/secret", Method: "GET", IP: "10.0.99.2", TaskID: taskCov.ID}); err != nil {
		t.Fatal(err)
	}

	untested, _, err := assets.ListUntestedAssets(taskCov.ID, taskCov.ExplorationID, "", 50, 0)
	if err != nil {
		t.Fatalf("ListUntestedAssets: %v", err)
	}
	var saw19321Svc, saw19321Ep, saw18431 bool
	for _, u := range untested {
		if strings.Contains(u.Label, ":19321") && u.Type == "service" {
			saw19321Svc = true
		}
		if strings.Contains(u.Label, ":19321/admin") && u.Type == "endpoint" {
			saw19321Ep = true
		}
		if strings.Contains(u.Label, ":18431") {
			saw18431 = true
		}
	}
	if !saw19321Svc || !saw19321Ep || saw18431 {
		t.Fatalf("port coverage mismatch: saw19321Svc=%v saw19321Ep=%v saw18431=%v (untested=%+v)",
			saw19321Svc, saw19321Ep, saw18431, untested)
	}

	// Adding a portless row brings 18431 into coverage too.
	if _, err := assets.AddOperatorScope(taskCov.ID, "ip", "10.0.99.2", "allow all ports"); err != nil {
		t.Fatal(err)
	}
	untestedAll, _, err := assets.ListUntestedAssets(taskCov.ID, taskCov.ExplorationID, "", 50, 0)
	if err != nil {
		t.Fatal(err)
	}
	var saw18431After bool
	for _, u := range untestedAll {
		if strings.Contains(u.Label, ":18431") {
			saw18431After = true
		}
	}
	if !saw18431After {
		t.Fatalf("expected 18431 in coverage after portless scope row, got %+v", untestedAll)
	}
}
