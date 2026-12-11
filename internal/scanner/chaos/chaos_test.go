package chaos

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

func withKeys(t *testing.T, keys ...string) {
	t.Helper()
	orig := Keys
	Keys = func() []string { return keys }
	t.Cleanup(func() { Keys = orig })
}

func TestRotatedSpreadsAcrossKeys(t *testing.T) {
	withKeys(t, "a", "b", "c")
	rotation.Store(0)
	var firsts []string
	for i := 0; i < 4; i++ {
		r := Rotated()
		if len(r) != 3 {
			t.Fatalf("rotation dropped keys: %v", r)
		}
		firsts = append(firsts, r[0])
	}
	if strings.Join(firsts, "") != "abca" {
		t.Fatalf("first key per call = %v, want a b c a", firsts)
	}
}

// A refused (401) or rate-limited (429) key fails over to the next one; the
// answer comes from the first key the API accepts.
func TestFetchSubdomainsFailsOverToTheNextKey(t *testing.T) {
	var seen []string
	var hits int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&hits, 1)
		k := r.Header.Get("Authorization")
		seen = append(seen, k)
		switch k {
		case "revoked":
			w.WriteHeader(http.StatusUnauthorized)
		case "throttled":
			w.WriteHeader(http.StatusTooManyRequests)
		default:
			fmt.Fprint(w, `{"domain":"acme.com","subdomains":["api","www"]}`)
		}
	}))
	defer srv.Close()
	orig := subdomainsURL
	subdomainsURL = srv.URL + "/dns/%s/subdomains"
	defer func() { subdomainsURL = orig }()

	withKeys(t, "revoked", "throttled", "good")
	rotation.Store(0)
	subs, err := FetchSubdomains("acme.com")
	if err != nil || len(subs) != 2 || subs[0] != "api.acme.com" {
		t.Fatalf("subs=%v err=%v", subs, err)
	}
	if strings.Join(seen, ",") != "revoked,throttled,good" {
		t.Fatalf("keys tried = %v", seen)
	}

	// Every key refused: a clear error naming each by its last 4 characters.
	withKeys(t, "revoked", "throttled")
	seen = nil
	if _, err := FetchSubdomains("acme.com"); err == nil || !strings.Contains(err.Error(), "every key was refused") {
		t.Fatalf("all refused: err=%v", err)
	}
}

func TestMaskShowsOnlyTheLastFour(t *testing.T) {
	if got := Mask("abcdef123456"); got != "…3456" {
		t.Fatalf("Mask = %q", got)
	}
}
