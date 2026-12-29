package oob

import "testing"

func TestNormalizePublicBaseURLRejectsBareFragmentAndEmptyHost(t *testing.T) {
	bad := []string{
		"https://oob.example.com/#",
		"https://oob.example.com/prefix#",
		"https://:8080",
		"http://:9000/cb",
		"https://oob.example.com:99999",
		"https://oob.example.com:",
	}
	for _, raw := range bad {
		if got, err := normalizePublicBaseURL(raw); err == nil {
			t.Fatalf("normalizePublicBaseURL(%q) = %q, want error", raw, got)
		}
	}
	good := []struct {
		in, want string
	}{
		{"https://oob.example.com/", "https://oob.example.com"},
		{"https://oob.example.com:8443/cb/", "https://oob.example.com:8443/cb"},
		{"http://[::1]:8080/", "http://[::1]:8080"},
	}
	for _, tc := range good {
		got, err := normalizePublicBaseURL(tc.in)
		if err != nil || got != tc.want {
			t.Fatalf("normalizePublicBaseURL(%q) = (%q, %v), want (%q, nil)", tc.in, got, err, tc.want)
		}
	}
}
