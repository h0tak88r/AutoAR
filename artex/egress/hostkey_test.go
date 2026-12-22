package egress

import (
	"context"
	"errors"
	"net/url"
	"testing"
	"time"
)

func TestHostKeyEquivalentSpellings(t *testing.T) {
	for _, group := range [][]string{
		{"http://example.test", "http://EXAMPLE.test./", "http://example.test:00080", "HTTP://EXAMPLE.test:80"},
		{"https://example.test:8443", "https://EXAMPLE.test.:08443"},
		{"http://[2001:db8::1]", "http://[2001:0db8:0:0:0:0:0:1]"},
		{"http://192.0.2.1", "http://[::ffff:192.0.2.1]"},
		{"https://bücher.example", "https://xn--bcher-kva.example."},
	} {
		first, _ := url.Parse(group[0])
		for _, raw := range group[1:] {
			u, err := url.Parse(raw)
			if err != nil {
				t.Fatal(err)
			}
			if got, want := HostKey(u), HostKey(first); got != want {
				t.Errorf("HostKey(%q) = %q, want %q", raw, got, want)
			}
		}
	}
	for _, pair := range [][2]string{
		{"http://a.example", "http://b.example"},
		{"http://example.test:8080", "http://example.test:8081"},
		{"http://[fe80::1%25eth0]", "http://[fe80::1%25eth1]"},
		{"http://[fe80::1%25ETH0]", "http://[fe80::1%25eth0]"},
	} {
		a, _ := url.Parse(pair[0])
		b, _ := url.Parse(pair[1])
		if HostKey(a) == HostKey(b) {
			t.Errorf("distinct destinations share a key: %v", pair)
		}
	}
}

func TestHostAliasesShareConcurrencyAndBackoff(t *testing.T) {
	a, _ := url.Parse("https://example.test")
	b, _ := url.Parse("https://EXAMPLE.test.")
	g := New(Profile{RPS: 1000, Burst: 10, MaxPerHost: 1, MaxGlobal: 2})
	release, err := g.acquire(t.Context(), HostKey(a))
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Millisecond)
	defer cancel()
	if otherRelease, err := g.acquire(ctx, HostKey(b)); !errors.Is(err, context.DeadlineExceeded) {
		if otherRelease != nil {
			otherRelease()
		}
		t.Fatalf("alias escaped the in-flight limit: %v", err)
	}
	release()
	g.mu.Lock()
	g.hosts[HostKey(a)].notBefore = time.Now().Add(time.Hour)
	g.mu.Unlock()
	ctx, cancel = context.WithTimeout(t.Context(), 30*time.Millisecond)
	defer cancel()
	if otherRelease, err := g.acquire(ctx, HostKey(b)); !errors.Is(err, context.DeadlineExceeded) {
		if otherRelease != nil {
			otherRelease()
		}
		t.Fatalf("alias escaped the retry backoff: %v", err)
	}
}
