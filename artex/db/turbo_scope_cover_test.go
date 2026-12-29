package db

import "testing"

// grantsCoverScope holds Turbo to the operator's scope: a domain is covered
// by a granted domain or a parent of it, an address or range only when all of
// it sits inside one granted CIDR, a company only when the operator granted
// that company.
func TestGrantsCoverScope(t *testing.T) {
	t.Parallel()
	grants := []ScopeEgress{
		{Kind: "domain", Value: "example.com"},
		{Kind: "domain", Value: "app.example.net"},
		{Kind: "cidr", Value: "203.0.113.0/24"},
		{Kind: "cidr", Value: "2001:db8::/32"},
		{Kind: "cidr", Value: "192.0.2.7"},
		{Kind: "company", Value: "42"},
		{Kind: "keyword", Value: "acme"},
	}
	for _, tc := range []struct {
		kind      string
		companyID int64
		domain    string
		net       string
		want      bool
	}{
		{"root_domain", 0, "example.com", "", true},
		{"subdomain", 0, "API.Example.com.", "", true},
		{"subdomain", 0, "deep.api.example.com", "", true},
		{"subdomain", 0, "x.app.example.net", "", true},
		{"root_domain", 0, "example.net", "", false},
		{"subdomain", 0, "example.com.evil.example", "", false},
		{"subdomain", 0, "notexample.com", "", false},
		{"subdomain", 0, "", "", false},
		{"ip", 0, "", "203.0.113.9/32", true},
		{"ip", 0, "", "203.0.113.9", true},
		{"cidr", 0, "", "203.0.113.128/25", true},
		{"cidr", 0, "", "203.0.112.0/23", false},
		{"ip", 0, "", "198.51.100.1/32", false},
		{"ip", 0, "", "::ffff:203.0.113.5/128", true},
		{"ip", 0, "", "2001:db8::1/128", true},
		{"ip", 0, "", "192.0.2.7/32", true},
		{"ip", 0, "", "192.0.2.8/32", false},
		{"company", 42, "", "", true},
		{"company", 43, "", "", false},
		{"company", 0, "", "", false},
	} {
		if got := grantsCoverScope(grants, tc.kind, tc.companyID, tc.domain, tc.net, ""); got != tc.want {
			t.Errorf("grantsCoverScope(%s, company=%d, domain=%q, net=%q) = %v, want %v", tc.kind, tc.companyID, tc.domain, tc.net, got, tc.want)
		}
	}
	if grantsCoverScope(nil, "subdomain", 0, "example.com", "", "") {
		t.Error("an empty grant set covered a domain")
	}
	for _, tc := range []struct {
		kind, value string
		want        bool
	}{{"keyword", "acme", true}, {"keyword", " ACME ", true}, {"keyword", "other", false}, {"app", "acme", false}, {"icp", "acme", false}} {
		if got := grantsCoverScope(grants, tc.kind, 0, "", "", tc.value); got != tc.want {
			t.Errorf("grantsCoverScope(%s, %q) = %v, want %v", tc.kind, tc.value, got, tc.want)
		}
	}
	if grantsCoverScope(nil, "keyword", 0, "", "", "acme") {
		t.Error("an empty grant set covered a keyword")
	}
}
