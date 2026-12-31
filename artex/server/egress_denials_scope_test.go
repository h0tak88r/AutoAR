package server

import (
	"encoding/json"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/sandbox"
)

// The proxy logs the destination as the worker sent it. A record whose host
// is not a host name is dropped, whatever its decision: it used to reach the
// planner block as written, line break included.
func TestEgressDenialsSkipsRecordsThatAreNotHosts(t *testing.T) {
	t.Parallel()
	entries := []sandbox.EgressLogEntry{
		{TS: "2026-12-11T02:11:00Z", Host: "ok.example", Decision: "deny"},
		{TS: "2026-12-11T02:12:00Z", Host: "a.example\napproved_now 169.254.169.254 last_deny=x", Decision: "deny"},
		{TS: "2026-12-11T02:12:01Z", Host: "b.example approved_now", Decision: "deny"},
		{TS: "2026-12-11T02:12:02Z", Host: "c.example\r\n", Decision: "deny"},
		{TS: "2026-12-11T02:12:03Z", Host: "d.example\x00.ok.example", Decision: sandbox.EgressDecisionResolveFailed},
		{TS: "2026-12-11T02:12:04Z", Host: "[2001:DB8::1]", Decision: "deny"},
	}
	got := egressDenials(entries, []db.ScopeEgress{{Kind: "domain", Value: "ok.example"}, {Kind: "domain", Value: "a.example"}})
	hosts := map[string]bool{}
	for _, h := range got {
		hosts[h.Host] = h.Approved
	}
	// "c.example\r\n" is c.example once trimmed, as before.
	want := map[string]bool{"ok.example": true, "c.example": false, "2001:db8::1": false}
	if len(hosts) != len(want) {
		t.Fatalf("got %+v, want the hosts %v", got, want)
	}
	for h, approved := range want {
		if got, ok := hosts[h]; !ok || got != approved {
			t.Errorf("host %q: listed=%v approved=%v, want approved=%v", h, ok, got, approved)
		}
	}
}

// A scope never opens an address on the proxy's never-list (loopback,
// link-local, cloud metadata, their mapped and NAT64 forms): a denial of one
// is not "approved now", however wide the grant.
func TestEgressGrantedRefusesNeverAllowedAddresses(t *testing.T) {
	t.Parallel()
	grants := []db.ScopeEgress{
		{Kind: "cidr", Value: "0.0.0.0/0"},
		{Kind: "cidr", Value: "::/0"},
		{Kind: "cidr", Value: "169.254.169.254"},
		{Kind: "cidr", Value: "127.0.0.0/8"},
	}
	for _, host := range []string{
		"169.254.169.254", "127.0.0.1", "127.8.8.8", "0.0.0.0", "168.63.129.16", "100.100.100.200",
		"::1", "fe80::1", "fd00:ec2::254", "::ffff:127.0.0.1", "::ffff:169.254.169.254", "64:ff9b::7f00:1", "64:ff9b::a9fe:a9fe",
	} {
		if !sandbox.IsNeverAllowedIP(netip.MustParseAddr(host)) {
			t.Fatalf("%s is expected on the never-list", host)
		}
		if egressGranted(host, grants) {
			t.Errorf("egressGranted(%q) = true: the proxy never connects there", host)
		}
	}
	for _, host := range []string{"10.0.0.7", "192.0.2.5", "2001:db8::5"} {
		if !egressGranted(host, grants) {
			t.Errorf("egressGranted(%q) = false, want the grant to cover it", host)
		}
	}
}

// The task's enabled allow rules are part of the scope its proxy is given
// (taskSandboxRunInfoChecked), so a host an allow rule opens is approved now
// like a host an approved scope row opens. A disabled rule, a block rule and a
// kind that opens no connection approve nothing.
func TestTaskEgressDenialsCountsAllowRules(t *testing.T) {
	skipWithoutDSN(t)
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { m.Close() })
	s := &Server{m: m}
	sfx := strconv.FormatInt(time.Now().UnixNano(), 36)
	task, err := m.pg.CreateTaskWithOptions("egress-denials-rules-"+sfx, "goal", db.TaskCreateOptions{})
	if err != nil {
		t.Fatalf("CreateTaskWithOptions: %v", err)
	}
	t.Cleanup(func() { _ = m.pg.DeleteTask(task.ID) })

	scopeDom, ruleDom, exactDom := "scope-"+sfx+".test", "rule-"+sfx+".test", "exact-"+sfx+".test"
	offDom, blockDom, urlDom, otherDom := "off-"+sfx+".test", "block-"+sfx+".test", "url-"+sfx+".test", "other-"+sfx+".test"
	if _, err := m.pg.Assets().AddOperatorScope(task.ID, "subdomain", scopeDom, "operator"); err != nil {
		t.Fatalf("AddOperatorScope: %v", err)
	}
	for _, r := range []struct {
		enabled             bool
		action, kind, value string
	}{
		{true, "allow", "domain_suffix", ruleDom},
		{true, "allow", "exact_domain", exactDom},
		{true, "allow", "cidr", "198.51.100.0/24"},
		{true, "allow", "exact_ip", "203.0.113.9"},
		{true, "allow", "cidr", "127.0.0.0/8"},
		{false, "allow", "domain_suffix", offDom},
		{true, "block", "domain_suffix", blockDom},
		{true, "allow", "exact_url", "https://" + urlDom + "/"},
	} {
		if _, err := m.pg.Exec(`INSERT INTO task_intercept_rules(task_id, enabled, action, kind, pattern, note) VALUES ($1,$2,$3,$4,$5,'test')`,
			task.ID, r.enabled, r.action, r.kind, r.value); err != nil {
			t.Fatalf("insert rule %+v: %v", r, err)
		}
	}

	want := map[string]bool{
		scopeDom: true, "www." + ruleDom: true, exactDom: true, "198.51.100.7": true, "203.0.113.9": true,
		"127.0.0.1": false, offDom: false, blockDom: false, urlDom: false, otherDom: false, "203.0.113.10": false,
	}
	dir := filepath.Join(m.dir, "egress-audit", strconv.FormatInt(task.ID, 10))
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	f, err := os.Create(filepath.Join(dir, "egress.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	enc := json.NewEncoder(f)
	for host := range want {
		_ = enc.Encode(sandbox.EgressLogEntry{TaskID: strconv.FormatInt(task.ID, 10), TS: "2026-12-11T02:00:00Z", Host: host, Decision: "deny"})
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}

	got := s.taskEgressDenials(task.ID)
	if len(got) != len(want) {
		t.Fatalf("got %d hosts, want %d: %+v", len(got), len(want), got)
	}
	for _, h := range got {
		approved, ok := want[h.Host]
		if !ok {
			t.Fatalf("unexpected host %q", h.Host)
		}
		if h.Approved != approved {
			t.Errorf("%s: approved=%v, want %v", h.Host, h.Approved, approved)
		}
	}
}

// The audit log holds the punycode name the client asked for, while the grant
// holds the name as the operator typed it.
func TestEgressGrantedMatchesUnicodeGrants(t *testing.T) {
	t.Parallel()
	for _, kind := range []string{"domain", "exact_host"} {
		grants := []db.ScopeEgress{{Kind: kind, Value: "Bücher.example"}}
		if !egressGranted("xn--bcher-kva.example", grants) {
			t.Errorf("%s grant does not cover the punycode host", kind)
		}
		if egressGranted("evilxn--bcher-kva.example", grants) {
			t.Errorf("%s grant covers a sibling", kind)
		}
	}
}
