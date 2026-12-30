package server

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/sandbox"
)

func TestExactHostGrantDoesNotMarkSiblingOrParentApproved(t *testing.T) {
	t.Parallel()
	grants := []db.ScopeEgress{{Kind: "exact_host", Value: "a.example.test"}}
	if !egressGranted("a.example.test", grants) {
		t.Fatal("exact host not approved")
	}
	for _, host := range []string{"b.example.test", "example.test", "www.a.example.test"} {
		if egressGranted(host, grants) {
			t.Fatalf("exact grant marked %s approved", host)
		}
	}
}

func TestEgressDenialsKeepsLastDecisionAndMarksGrants(t *testing.T) {
	t.Parallel()
	entries := []sandbox.EgressLogEntry{
		{TS: "2026-12-11T02:11:55Z", Host: "crt.sh", Decision: "deny"},
		{TS: "2026-12-11T02:12:20Z", Host: "example.co.th", Decision: "deny"},
		{TS: "2026-12-11T02:12:20Z", Host: "WWW.example.co.th.", Decision: "deny"},
		{TS: "2026-12-11T02:12:58Z", Host: "dns.google", Decision: "deny"},
		{TS: "2026-12-11T02:13:00Z", Host: "10.0.0.7", Decision: "deny"},
		{TS: "2026-12-11T02:16:46Z", Host: "crt.sh", Decision: "allow"},
	}
	grants := []db.ScopeEgress{{Kind: "domain", Value: "example.co.th"}, {Kind: "cidr", Value: "10.0.0.0/24"}}
	got := egressDenials(entries, grants)
	want := map[string]bool{"example.co.th": true, "www.example.co.th": true, "dns.google": false, "10.0.0.7": true}
	if len(got) != len(want) {
		t.Fatalf("got %d hosts, want %d: %+v", len(got), len(want), got)
	}
	for _, h := range got {
		approved, ok := want[h.Host]
		if !ok {
			t.Fatalf("unexpected host %q (crt.sh was allowed last)", h.Host)
		}
		if h.Approved != approved {
			t.Fatalf("%s approved=%v, want %v", h.Host, h.Approved, approved)
		}
	}
	if got[0].Host != "10.0.0.7" {
		t.Fatalf("newest deny first, got %q", got[0].Host)
	}
}

// The entry before a hop through the operator's upstream proxy or a tunnel of the
// task is an allowed connection: no refusal, and the end of an older one.
func TestEgressDenialsAndTheUpstreamProxy(t *testing.T) {
	t.Parallel()
	entries := []sandbox.EgressLogEntry{
		{TS: "2026-12-11T02:11:55Z", Host: "a.example", Decision: "deny"},
		{TS: "2026-12-11T02:12:20Z", Host: "a.example", Decision: sandbox.EgressDecisionUpstreamProxy},
		{TS: "2026-12-11T02:12:21Z", Host: "b.example", Decision: sandbox.EgressDecisionUpstreamProxy},
		{TS: "2026-12-11T02:12:22Z", Host: "b.example", Decision: sandbox.EgressDecisionUpstreamProxyError},
		{TS: "2026-12-11T02:12:23Z", Host: "10.20.0.5", Decision: "deny"},
		{TS: "2026-12-11T02:12:24Z", Host: "10.20.0.5", Decision: sandbox.EgressDecisionTunnel},
		{TS: "2026-12-11T02:12:25Z", Host: "10.20.0.6", Decision: "deny"},
		{TS: "2026-12-11T02:12:26Z", Host: "10.20.0.6", Decision: sandbox.EgressDecisionTunnelError},
	}
	if got := egressDenials(entries, nil); len(got) != 0 {
		t.Fatalf("refused hosts %+v, want none", got)
	}
}

func TestEgressGrantedMatching(t *testing.T) {
	t.Parallel()
	grants := []db.ScopeEgress{{Kind: "domain", Value: "example.com"}, {Kind: "cidr", Value: "192.0.2.5"}}
	cases := map[string]bool{
		"example.com":      true,
		"a.b.example.com":  true,
		"badexample.com":   false,
		"example.com.evil": false,
		"192.0.2.5":        true,
		"192.0.2.6":        false,
		"::ffff:192.0.2.5": true,
	}
	for host, want := range cases {
		if got := egressGranted(host, grants); got != want {
			t.Errorf("egressGranted(%q) = %v, want %v", host, got, want)
		}
	}
}

func TestTailEgressLogNFeedsDenials(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	p := filepath.Join(dir, "egress-audit", "41")
	if err := os.MkdirAll(p, 0o755); err != nil {
		t.Fatal(err)
	}
	f, err := os.Create(filepath.Join(p, "egress.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	enc := json.NewEncoder(f)
	for i := 0; i < 150; i++ {
		_ = enc.Encode(sandbox.EgressLogEntry{TaskID: "41", TS: "2026-12-11T02:00:00Z", Host: "noise.example", Decision: "allow"})
	}
	_ = enc.Encode(sandbox.EgressLogEntry{TaskID: "41", TS: "2026-12-11T02:01:00Z", Host: "target.example", Decision: "deny"})
	f.Close()
	written, _, _, entries, _ := tailEgressLogN(dir, "41", egressDenialScanEntries)
	if !written || len(entries) != 151 {
		t.Fatalf("written=%v entries=%d, want 151 (more than the console's 100)", written, len(entries))
	}
	got := egressDenials(entries, []db.ScopeEgress{{Kind: "domain", Value: "target.example"}})
	if len(got) != 1 || got[0].Host != "target.example" || !got[0].Approved {
		t.Fatalf("got %+v", got)
	}
}
