package agent

import "testing"

// Digits that belong to the request target (path, query, port, IP) are not the
// HTTP status of a summary.
func TestCompactHeaderRouteFromTextStatus(t *testing.T) {
	t.Parallel()
	tests := []struct {
		text string
		want int
	}{
		{"GET https://a.test/users/123 returned 403", 403},
		{"GET /api/orders/500 returned 200", 200},
		{"GET https://a.test:443/x returned 404", 404},
		{"GET https://a.test/x?id=404 returned 200", 200},
		{"GET /x?ids=100,500 returned 200", 200},
		{"https://a.test/a/301 and https://b.test/b/500 returned 401", 401},
		{`path="/users/500" returned 200`, 200},
		{"GET /users/123 was not probed", 0},
		{"GET https://a.test/orders/500", 0},
		{"probed 10.0.0.200 GET /x -> 401", 401},
		{"10.0.0.200:500/x answered 401", 401},
		{"connected to a.test:443, got 404", 404},
		{"localhost:500 refused GET /x with 404", 404},
		{"[::1]:500 returned 404", 404},
		{"a.test/users/500 returned 200", 200},
		{"port 443: GET /x returned 404", 404},
		{"10.0.0.200 is up", 0},

		{"403 on GET /admin", 403},
		{"HTTP/1.1 200", 200},
		{"GET /x status=302", 302},
		{"GET /x -> 401", 401},
		{"GET /x->401", 401},
		{"GET /admin (403)", 403},
		{"GET /admin [403]", 403},
		{"GET /admin:403", 403},
		{"GET https://a.test/admin:403", 403},
		{"GET /admin, 403", 403},
		{"GET /admin returned 403.Next step", 403},
		{"status:403", 403},
		{"GET /admin returned 200/403", 200},
		{"GET /admin返回403", 403},
		{"GET /admin.json:403", 403},
		{"GET https://a.test/admin.json:403", 403},
		{"GET https://a.test(403)", 403},
		{"GET https://a.test,403", 403},
		{"GET https://a.test返回403", 403},
		{"GET /admin;403", 403},
		{"GET /users;v=1/500 was not probed", 0},
		{"GET https://a.test/users;v=1/500 returned 200", 200},
		{"GET /用户/500 returned 200", 200},
		{"GET https://a.test/用户/500 was not probed", 0},
		{"GET https://例子.测试:443/x returned 200", 200},
		{"GET https://例子.测试:443 returned 200", 200},
		{"GET https://例子.测试/users/500 returned 200", 200},
		{"GET https://bücher.example:443/x returned 200", 200},
		{"GET https://münchen:500/x returned 200", 200},
		{"GET https://例子.测试返回403", 403},
		{"GET https://a.test返回:403", 403},
		{"GET https://a.test：403", 403},
		{"GET https://a.test，HTTP:403", 403},
		{"GET https://a.test→HTTP:403", 403},
		{"GET https://a.test:443，HTTP:403", 403},
		{"GET https://例子.测试:443，HTTP:403", 403},
		{"GET https://例子１.测试:443/x returned 200", 200},
		{"GET https://a.test/x?limit=10|HTTP:403", 403},
		{"GET /x?limit=500|HTTP:403", 403},
		{"GET https://भारत.example:443/x returned 200", 200},
		{"GET https://[fe80::1%25eth0]:500/x returned 200", 200},
		{"[fe80::1%eth0]:500 returned 404", 404},
	}
	for _, tt := range tests {
		if _, _, _, got := compactHeaderRouteFromText(tt.text); got != tt.want {
			t.Errorf("status of %q = %d, want %d", tt.text, got, tt.want)
		}
	}
}

// A claim about /api/orders/500 that returned 403 matches the 403 observation.
func TestMatchDebriefClaimScopesNumericPath(t *testing.T) {
	t.Parallel()
	scopes := []VerifiedScope{
		{Principal: "anon", Mode: VerifiedModeSequential, Method: "GET", Status: 403, RouteTemplate: canonicalRouteTemplate("/api/orders/500")},
	}
	if got := matchDebriefClaimScopes("GET /api/orders/500 returned 403", "denied", scopes, false); len(got) != 1 {
		t.Fatalf("matched scopes = %v, want the 403 observation", got)
	}
}
