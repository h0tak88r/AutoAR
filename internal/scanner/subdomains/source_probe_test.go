package subdomains

import (
	"context"
	"strings"
	"testing"
)

func withProbe(t *testing.T, fn func(source, key string) ([]string, []string)) {
	t.Helper()
	orig := probeRun
	probeRun = func(_ context.Context, source, key, _ string) ([]string, []string) { return fn(source, key) }
	t.Cleanup(func() { probeRun = orig })
}

func TestCheckSourceKeysVerdicts(t *testing.T) {
	withProbe(t, func(_, key string) ([]string, []string) {
		switch key {
		case "good-key-1111":
			return []string{"api.github.com", "www.github.com"}, nil
		case "dead-key-2222":
			return nil, []string{"unexpected status code 401 received from https://x.example/?apikey=dead-key-2222"}
		case "empty-key-3333":
			return nil, nil
		}
		return nil, []string{"unexpected status code 401"} // the wrong-key control
	})
	c := CheckSourceKeys(context.Background(), "bevigil", []string{"good-key-1111", "dead-key-2222", "empty-key-3333"})
	want := []string{"valid", "rejected", "no_results"}
	for i, k := range c.Keys {
		if k.Status != want[i] {
			t.Fatalf("key %d = %+v, want %s", i, k, want[i])
		}
	}
	if c.Keys[0].Key != "…1111" || c.Keys[0].Results != 2 {
		t.Fatalf("valid key = %+v", c.Keys[0])
	}
	// A key quoted in the vendor's error (URL query) must not come back.
	if strings.Contains(c.Keys[1].Detail, "dead-key-2222") || !strings.Contains(c.Keys[1].Detail, "401") {
		t.Fatalf("rejected detail = %q", c.Keys[1].Detail)
	}
}

// When a WRONG key also returns subdomains, the source does not check keys and
// a result proves nothing: the verdict must say so instead of "valid".
func TestCheckSourceKeysControlCatchesKeylessSources(t *testing.T) {
	withProbe(t, func(_, _ string) ([]string, []string) { return []string{"a.github.com"}, nil })
	c := CheckSourceKeys(context.Background(), "x", []string{"anything-9999"})
	if c.Keys[0].Status != "unverified" {
		t.Fatalf("got %+v, want unverified", c.Keys[0])
	}
}

// The check uses the same credential strings a scan writes into subfinder's
// config: pairs joined, every list key present.
func TestConfiguredSourceKeysMatchesTheScanConfig(t *testing.T) {
	isolateAPIKeys(t)
	t.Setenv("BEVIGIL_API_KEY", "bv-one,bv-two")
	t.Setenv("FOFA_EMAIL", "me@example.com")
	t.Setenv("FOFA_KEY", "fofa-secret")
	got, err := ConfiguredSourceKeys()
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(got["bevigil"], ",") != "bv-one,bv-two" || strings.Join(got["fofa"], ",") != "me@example.com:fofa-secret" {
		t.Fatalf("got %v", got)
	}
	if maskKey("me@example.com:fofa-secret") != "…cret" {
		t.Fatalf("pair mask = %q", maskKey("me@example.com:fofa-secret"))
	}
}
