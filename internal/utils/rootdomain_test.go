package utils

import "testing"

func TestRootDomain(t *testing.T) {
	cases := map[string]string{
		"www.example.com":                    "example.com",
		"https://a.b.example.co.uk/x?y=1":    "example.co.uk",
		"example.com":                        "example.com",
		"HTTP://User@Shop.Example.com:8443/": "example.com",
		"10.0.0.1":                           "10.0.0.1",
		"[::1]:80":                           "::1",
		"foo.github.io":                      "foo.github.io",
	}
	for in, want := range cases {
		if got := RootDomain(in); got != want {
			t.Errorf("RootDomain(%q) = %q, want %q", in, got, want)
		}
	}
}
