package sandbox

import (
	"context"
	"fmt"
	"net/netip"
	"testing"
)

func BenchmarkEgressPolicyResolveLargeScope(b *testing.B) {
	domains := make([]string, 2000)
	for i := range domains {
		domains[i] = fmt.Sprintf("svc-%04d.corp.example.com", i)
	}
	pol, err := NewEgressPolicy("1", domains, []string{"203.0.113.0/24"}, nil)
	if err != nil {
		b.Fatal(err)
	}
	pol.Resolver = func(_ context.Context, _ string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("203.0.113.10")}, nil
	}
	ctx := context.Background()

	b.Run("allowed_tail", func(b *testing.B) {
		b.ReportAllocs()
		b.ResetTimer()
		for b.Loop() {
			if _, err := pol.ResolveAndCheck(ctx, "api.svc-1999.corp.example.com"); err != nil {
				b.Fatal(err)
			}
		}
	})
	b.Run("denied_miss", func(b *testing.B) {
		b.ReportAllocs()
		b.ResetTimer()
		for b.Loop() {
			if _, err := pol.ResolveAndCheck(ctx, "evil.unapproved.example.org"); err == nil {
				b.Fatal("expected deny")
			}
		}
	})
}

func BenchmarkEgressPolicyCheckURL(b *testing.B) {
	domains := make([]string, 200)
	for i := range domains {
		domains[i] = fmt.Sprintf("app-%03d.example.com", i)
	}
	pol, err := NewEgressPolicy("1", domains, []string{"203.0.113.0/24"}, nil)
	if err != nil {
		b.Fatal(err)
	}
	pol.Resolver = func(_ context.Context, _ string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("198.51.100.42")}, nil
	}
	ctx := context.Background()
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		if err := pol.CheckURL(ctx, "https://v1.app-199.example.com/health"); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkValidateExecRequest(b *testing.B) {
	domains := make([]string, 100)
	for i := range domains {
		domains[i] = fmt.Sprintf("*.svc-%03d.example.com", i)
	}
	cidrs := make([]string, 50)
	for i := range cidrs {
		cidrs[i] = fmt.Sprintf("198.51.100.%d/32", i+1)
	}
	env := map[string]string{
		"TERM": "xterm", "LANG": "C.UTF-8", "CI": "true", "TZ": "UTC",
		"APP_ENV": "test", "LOG_LEVEL": "info", "NO_COLOR": "1", "PAGER": "cat",
	}
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		req := ExecRequest{
			Argv:         []string{"curl", "-s", "https://svc-001.example.com/"},
			Workdir:      "/workspace/i1",
			TimeoutMS:    30000,
			ScopeDomains: domains,
			ScopeCIDRs:   cidrs,
			Env:          env,
		}
		if err := ValidateExecRequest(&req); err != nil {
			b.Fatal(err)
		}
	}
}
