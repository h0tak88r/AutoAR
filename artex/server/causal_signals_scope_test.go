package server

import "testing"

func TestCausalHostInDeclaredScope(t *testing.T) {
	t.Parallel()
	targets := []declaredSignalTarget{
		{Host: "example.test", IncludeSubdomains: true},
		{Host: "exact.test", IncludeSubdomains: false},
	}
	cases := []struct {
		host string
		want bool
	}{
		{"example.test", true},
		{"app.example.test:8443", true},
		{"APP.EXAMPLE.TEST", true},
		{"exact.test", true},
		{"sub.exact.test", false},
		{"evil-example.test", false},
		{"", false},
	}
	for _, tc := range cases {
		if got := causalHostInDeclaredScope(tc.host, targets); got != tc.want {
			t.Errorf("causalHostInDeclaredScope(%q) = %v, want %v", tc.host, got, tc.want)
		}
	}
}

func TestCausalHostInDeclaredScopeNormalizesDNSDotAndIPv6(t *testing.T) {
	t.Parallel()
	targets := []declaredSignalTarget{
		{Host: "example.test", IncludeSubdomains: true},
		{Host: "2001:db8::1", IncludeSubdomains: false},
	}
	cases := []struct {
		host string
		want bool
	}{
		{"app.example.test.:8443", true},
		{"APP.EXAMPLE.TEST.", true},
		{"[2001:db8::1]", true},
		{"[2001:db8::1]:443", true},
		{"[2001:db8::2]", false},
	}
	for _, tc := range cases {
		if got := causalHostInDeclaredScope(tc.host, targets); got != tc.want {
			t.Errorf("causalHostInDeclaredScope(%q) = %v, want %v", tc.host, got, tc.want)
		}
	}
}
