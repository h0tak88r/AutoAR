package sandbox

import "testing"

// Approving a.example.test must not open a parent, a sibling, or a child.
// A suffix entry is still a suffix: operator scope does not become exact.
func TestApprovingExactHostDoesNotWidenEgress(t *testing.T) {
	req := ExecRequest{Argv: []string{"true"}, ScopeDomains: []string{"=a.example.test"}}
	if err := ValidateExecRequest(&req); err != nil {
		t.Fatal(err)
	}
	if len(req.ScopeDomains) != 1 || req.ScopeDomains[0] != "=a.example.test" {
		t.Fatalf("scope = %v, want [=a.example.test]", req.ScopeDomains)
	}
	p, err := NewEgressPolicy("task", req.ScopeDomains, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !p.HostInScope("a.example.test") {
		t.Fatal("exact host denied")
	}
	for _, host := range []string{"b.example.test", "example.test", "www.a.example.test"} {
		if p.HostInScope(host) {
			t.Fatalf("approving a.example.test allowed %s", host)
		}
	}
	suffix, err := NewEgressPolicy("task", []string{"example.test"}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !suffix.HostInScope("a.example.test") || !suffix.HostInScope("www.a.example.test") {
		t.Fatal("a suffix entry stopped allowing names under it")
	}
	bad := ExecRequest{Argv: []string{"true"}, ScopeDomains: []string{"=*.a.example.test", "==a.example.test"}}
	if err := ValidateExecRequest(&bad); err != nil {
		t.Fatal(err)
	}
	if len(bad.ScopeDomains) != 0 {
		t.Fatalf("a marker that is not one host was kept: %v", bad.ScopeDomains)
	}
	marked, ok := canonScopeDomain("=bücher.example")
	if !ok || marked != "=bücher.example" {
		t.Fatalf("unicode exact host = %q %v", marked, ok)
	}
}
