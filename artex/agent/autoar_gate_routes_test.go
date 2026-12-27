package agent

import (
	"strings"
	"testing"
)

func TestRouteOfAGateIsNamedAsAWhole(t *testing.T) {
	for _, tc := range []struct {
		text, host, path string
		want             bool
	}{
		// The start page of a search site, which stood in the way of nearly every check.
		{"On app.example.com (serves goal #3): POST /api/v1/orders/ with the second account", "search.example.net", "/", false},
		{"Read https://app.example.com/api/v1/orders as a member", "search.example.net", "/", false},
		{"Look for the brand on https://search.example.net/search?q=acme", "search.example.net", "/", false},
		{"Ask https://search.example.net/ for the brand", "search.example.net", "/", true},
		{"Ask https://search.example.net/?q=acme for the brand", "search.example.net", "/", true},
		{"Ask https://search.example.net for the brand", "search.example.net", "/", true},
		{"Guess headers on search.example.net:8443/.", "search.example.net", "/", true},
		{"On search.example.net: POST /api/v1/orders", "search.example.net", "/", false},
		{"Ask https://www.search.example.net/", "search.example.net", "/", false},
		{"Guess the value of / with a header", "", "/", false},

		{"PUT another role to https://app.example.com/api/users/42/roles", "app.example.com", "/api/users", false},
		{"Send a header to https://app.example.com/api/users-export", "app.example.com", "/api/users", false},
		{"Send a header to https://app.example.com/api/users.csv", "app.example.com", "/api/users", false},
		{"Send a header to https://app.example.com/v2/api/users", "app.example.com", "/api/users", false},
		{"Send a header to https://app.example.com/api/users/.", "app.example.com", "/api/users", true},
		{"Send a header to https://app.example.com/api/users?all=1", "app.example.com", "/api/users", true},
		{"POST /api/users/{id} with another role", "app.example.com", "/api/users", false},
		{"POST {base}/api/users with another role", "app.example.com", "/api/users", true},
		{"Test the invite/accept step", "app.example.com", "/accept", false},

		{"On api.example.com send another header to /old/login", "app.example.com", "/old/login", false},
		{"On app.example.com, not api.example.com, send another header to /old/login", "app.example.com", "/old/login", true},
		{"Sign in as member@mail.example.com at /old/login", "app.example.com", "/old/login", true},
		{"The /old/login gate of main.min.js depends on a header", "app.example.com", "/old/login", true},
		{"Send http://10.0.0.6/old/login another header", "10.0.0.5", "/old/login", false},
		{"Send version 1.0.5 of the form to /old/login", "10.0.0.5", "/old/login", true},
	} {
		if got := routeMatchesText(tc.text, tc.host, tc.path); got != tc.want {
			t.Errorf("%q names %s%s: %v", tc.text, tc.host, tc.path, got)
		}
		if tc.want && !strings.Contains(strings.ToLower(tc.text), tc.path) {
			t.Errorf("%q does not hold the path", tc.text)
		}
	}
}
