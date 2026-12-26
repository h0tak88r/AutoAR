package subdomains

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"slices"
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

// A source that is down, or an account at its limit, is not a refused key.
func TestWhyFailed(t *testing.T) {
	for _, c := range []struct{ source, msg, status, says string }{
		{"bevigil", `Get "https://osint.bevigil.com/api/x/subdomains/": dial tcp: lookup osint.bevigil.com on 127.0.0.11:53: no such host`, "down", "no longer exists"},
		{"chaos", `invalid status code received: 401 - {"valid":false,"message":"failed to validate token"}`, "rejected", "refuses this key"},
		{"chaos", `invalid status code received: 500 - {"valid":false,"message":"internal ratelimit server error"}`, "limited", "limit"},
		{"fofa", "readObjectStart: expect { or n, but found <, error found in #1 byte of ...|<!DOCTYPE h|...", "down", "web page"},
		{"fullhunt", "unexpected status code 502 received from https://fullhunt.io/api/v1/domain/x/subdomains", "down", "does not work right now"},
		{"threatbook", "code -1, Invalid API Key", "rejected", "refuses this key"},
		{"whoisxmlapi", "unexpected status code 403 received from https://subdomains.whoisxmlapi.com/api/v1?apiKey=…10ds", "rejected", "no credits left"},
		{"shodan", "unexpected status code 429 received from https://api.shodan.io/dns/domain/x", "limited", "limit"},
		{"x", "context deadline exceeded", "down", "does not work right now"},
		{"intelx", `Post "https://2.intlx.io/x": lookup 2.intlx.io: no such host`, "failed", "Check the one you entered"},
		{"securitytrails", "unexpected status code 403 received from https://api.securitytrails.com/v1/x", "rejected", "a plan without this data"},
		{"zoomeyeapi", "ZoomEye search failed with code 50000", "rejected", "refuses this key"},
		{"fofa", "[-700] Account Invalid", "rejected", "refuses this key"},
		{"x", "code 7, something of its own", "failed", "something of its own"},
	} {
		status, detail := whyFailed(c.source, c.msg)
		if status != c.status || !strings.Contains(detail, c.says) || !strings.Contains(detail, c.msg) && !strings.Contains(detail, "web page") {
			t.Errorf("%s: %q = %s, %q", c.source, c.msg, status, detail)
		}
	}
}

// A check that is cut off keeps the verdicts it has, and says that it did not finish.
func TestCheckCutOff(t *testing.T) {
	isolateAPIKeys(t)
	t.Setenv("BEVIGIL_API_KEY", "bv-1111,bv-2222,bv-3333")
	for first, want := range map[string]int{"bv-1111": 0, "bv-3333": 2} {
		ctx, cancel := context.WithCancel(context.Background())
		withProbe(t, func(_, key string) ([]string, []string) {
			if key == first {
				cancel()
			}
			return nil, []string{"unexpected status code 401"}
		})
		got, err := CheckAll(ctx, map[string]bool{"bevigil": true})
		if err != nil || len(got) != 1 || !got[0].Cut || len(got[0].Keys) != want {
			t.Fatalf("cut off at %s: %+v, %v", first, got, err)
		}
		cancel()
	}
}

// subfinder skips a key it cannot read without a word.
func TestSkippedKeyIsNotAccepted(t *testing.T) {
	c := CheckSourceKeys(context.Background(), "zoomeyeapi", []string{"0000-without-a-host"})
	if k := c.Keys[0]; k.Status != "failed" || !strings.Contains(k.Detail, "not in the form it needs") {
		t.Fatalf("got %+v", k)
	}
}

// A key somebody entered is used, also of a source subfinder does not ask by itself.
func TestScanAsksEverySourceWithAKey(t *testing.T) {
	isolateAPIKeys(t)
	t.Setenv("HOME", t.TempDir())
	before := scanSources(scanKeys())
	if len(before) < 20 || slices.Contains(before, "github") || slices.Contains(before, "zoomeyeapi") || slices.Contains(before, "commoncrawl") {
		t.Fatalf("without keys: %v", before)
	}
	for env := range ProviderMap() {
		t.Setenv(env, "key-of-"+strings.ToLower(env))
	}
	t.Setenv("SHODAN_API_KEYS", "sh")
	keys := scanKeys()
	got := scanSources(keys)
	for source := range keys {
		if !slices.Contains(got, source) {
			t.Errorf("a scan does not ask %s", source)
		}
	}
	if len(got) != len(before)+3 || slices.Contains(got, "commoncrawl") {
		t.Fatalf("with keys: %v", got)
	}
}

// What a scan's sources hold in the end, not only what they are given: subfinder's own
// runner put the raw text of the environment in its place.
func TestScanSourcesHoldTheKeysOneByOne(t *testing.T) {
	isolateAPIKeys(t)
	file := filepath.Join(t.TempDir(), "own.yaml")
	if err := os.WriteFile(file, []byte("virustotal: [from-file]\ncensys: [\"id:secret\"]\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SUBFINDER_CONFIG", file)
	t.Setenv("VIRUSTOTAL_API_KEY", "v1,v2")
	t.Setenv("ZOOMEYEAPI_API_KEY", "ze")
	t.Setenv("INTELX_API_KEY", "ix")
	held := map[string]string{}
	sources := reflect.ValueOf(newSubfinder()).Elem().FieldByName("sources")
	for i := range sources.Len() {
		src := sources.Index(i).Elem().Elem()
		if f := src.FieldByName("apiKeys"); f.IsValid() {
			held[src.Type().PkgPath()[strings.LastIndex(src.Type().PkgPath(), "/")+1:]] = fmt.Sprint(f)
		}
	}
	for source, want := range map[string]string{"virustotal": "[v1 v2]", "zoomeyeapi": "[zoomeye.ai:ze]", "intelx": "[{free.intelx.io ix}]", "censys": "[{id secret}]", "securitytrails": "[]"} {
		if held[source] != want {
			t.Errorf("%s holds %q, want %q", source, held[source], want)
		}
	}
}

func TestSourceCheckOf(t *testing.T) {
	c := SourceCheck{Keys: []KeyCheck{{Key: "…1111", Status: "rejected"}, {Key: "…2222", Status: "valid"}}}
	if got := c.Of([]string{"new-key-3333", "new-key-2222"}); len(got.Keys) != 1 || got.Keys[0].Key != "…2222" || got.Keys[0].N != 2 || len(c.Keys) != 2 || c.Keys[1].N != 0 {
		t.Fatalf("got %+v of %+v", got, c)
	}
}

func TestRedactKey(t *testing.T) {
	for _, c := range [][4]string{
		{"intelx", "lookup 2.intlx.io: no such host, k=secret-1234", "2.intlx.io:secret-1234", "lookup 2.intlx.io: no such host, k=…1234"},
		{"fofa", "email=me%40example.com&key=secret-1234", "me@example.com:secret-1234", "email=….com&key=…1234"},
	} {
		if got := redactKey(c[0], c[1], c[2]); got != c[3] {
			t.Errorf("%s: %q", c[0], got)
		}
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
	t.Setenv("ZOOMEYEAPI_API_KEY", "ze-one,zoomeye.org:ze-two")
	got, err := ConfiguredSourceKeys()
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(got["bevigil"], ",") != "bv-one,bv-two" || strings.Join(got["fofa"], ",") != "me@example.com:fofa-secret" {
		t.Fatalf("got %v", got)
	}
	if ze := strings.Join(got["zoomeyeapi"], ","); ze != "zoomeye.ai:ze-one,zoomeye.org:ze-two" { // subfinder skips a key without its host
		t.Fatalf("zoomeye = %s", ze)
	}
	if maskKey("me@example.com:fofa-secret") != "…cret" {
		t.Fatalf("pair mask = %q", maskKey("me@example.com:fofa-secret"))
	}
}
