package db

import "testing"

func TestCoverageEnabledWithoutTask(t *testing.T) {
	on, err := (&AssetStore{}).CoverageEnabled(0)
	if err != nil || !on {
		t.Fatalf("enabled=%v err=%v", on, err)
	}
}

func TestCoverageEnabledMissingRowStaysOn(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	defer d.Close()
	on, err := d.Assets().CoverageEnabled(9_000_000_000_001)
	if err != nil || !on {
		t.Fatalf("missing task: enabled=%v err=%v, want enabled with no error", on, err)
	}
}

func TestCoverageEnabledQueryErrorStaysOn(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	if err := d.Close(); err != nil {
		t.Fatal(err)
	}
	on, err := d.Assets().CoverageEnabled(1)
	if err == nil || !on {
		t.Fatalf("failed query: enabled=%v err=%v, want enabled and the error", on, err)
	}
}

// TestStripHostPort covers the ip:port / [ipv6]:port stripping used by the
// ip/cidr scope path so a target like "10.0.188.136:3000" no longer 404s.
func TestStripHostPort(t *testing.T) {
	cases := []struct{ in, want string }{
		{"10.0.188.136:3000", "10.0.188.136"},       // the reported IP case
		{"10.0.188.136", "10.0.188.136"},            // bare IPv4 unchanged
		{"[2001:db8::1]:8080", "2001:db8::1"},       // bracketed IPv6 + port
		{"2001:db8::1", "2001:db8::1"},              // bare IPv6 unchanged (has colons)
		{" 1.2.3.4:80 ", "1.2.3.4"},                 // trims surrounding space
		{"example.com:443", "example.com"},          // domain + port → bare host
		{"api.example.com:8080", "api.example.com"}, // subdomain + port
		{"example.com", "example.com"},              // bare domain unchanged
	}
	for _, c := range cases {
		if got := stripHostPort(c.in); got != c.want {
			t.Errorf("stripHostPort(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

func TestHostPrefixKind(t *testing.T) {
	cases := []struct {
		kind, cidr, want string
	}{
		{"cidr", "198.51.100.40/32", "ip"},
		{"ip", "198.51.100.40/32", "ip"},
		{"cidr", "2001:db8::1/128", "ip"},
		{"ip", "2001:db8::1/128", "ip"},
		{"cidr", "198.51.100.0/24", "cidr"},
		{"ip", "198.51.100.0/24", "cidr"},
		{"cidr", "2001:db8::/64", "cidr"},
		{"ip", "2001:db8::/64", "cidr"},
		{"root_domain", "", "root_domain"},
		{"cidr", "not-a-cidr", "cidr"},
	}
	for _, c := range cases {
		if got := hostPrefixKind(c.kind, c.cidr); got != c.want {
			t.Errorf("hostPrefixKind(%q, %q) = %q, want %q", c.kind, c.cidr, got, c.want)
		}
	}
}

// TestTaskScopeHostPrefixDeduplication verifies that single-host /32 and /128
// entries normalize to kind="ip" across addScopeInternal and upsertTaskScopeResult,
// so operator approval promotes an existing agent ip row instead of inserting a
// duplicate cidr row, while wider prefixes remain kind="cidr".
func TestTaskScopeHostPrefixDeduplication(t *testing.T) {
	d, assets, _ := testSetup(t)
	t.Cleanup(func() { d.Close() })

	task, err := d.CreateTask("scope host prefix dedup", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cleanupErr(t, "task", d.DeleteTask(task.ID)) })

	// Agent records bare IPv4 and IPv6 hosts (stored as kind="ip", unapproved).
	if _, err := assets.AddAgentScope(task.ID, "ip", "198.51.100.40", "agent", "agent"); err != nil {
		t.Fatalf("AddAgentScope ipv4: %v", err)
	}
	if _, err := assets.AddAgentScope(task.ID, "ip", "2001:db8::10", "agent", "agent"); err != nil {
		t.Fatalf("AddAgentScope ipv6: %v", err)
	}

	// Operator approves the agent rows using /32 and /128 forms, plus adds a
	// fresh /32 as cidr and a wider /24 network.
	for _, in := range []struct{ kind, value string }{
		{"ip", "198.51.100.40/32"},
		{"cidr", "2001:db8::10/128"},
		{"cidr", "198.51.100.41/32"},
		{"cidr", "198.51.100.0/24"},
	} {
		if _, err := assets.AddOperatorScope(task.ID, in.kind, in.value, "operator"); err != nil {
			t.Fatalf("AddOperatorScope(%s, %s): %v", in.kind, in.value, err)
		}
	}

	// Direct upsertTaskScopeResult (used by task asset write-back) must also
	// normalize /32 to kind="ip" so it deduplicates against the existing ip row.
	if _, err := assets.upsertTaskScopeResult(TaskScope{
		TaskID:             task.ID,
		Kind:               "cidr",
		Net:                "198.51.100.40/32",
		Source:             "manual",
		ApprovedByOperator: true,
	}); err != nil {
		t.Fatalf("upsertTaskScopeResult duplicate /32: %v", err)
	}

	rows, err := assets.ListTaskScope(task.ID)
	if err != nil {
		t.Fatalf("ListTaskScope: %v", err)
	}
	want := map[string]string{
		"198.51.100.40/32": "ip",
		"2001:db8::10/128": "ip",
		"198.51.100.41/32": "ip",
		"198.51.100.0/24":  "cidr",
	}
	if len(rows) != len(want) {
		t.Fatalf("got %d rows, want %d: %+v", len(rows), len(want), rows)
	}
	for _, r := range rows {
		wantKind, ok := want[r.Net]
		if !ok {
			t.Errorf("unexpected row %+v", r)
			continue
		}
		if r.Kind != wantKind || !r.ApprovedByOperator {
			t.Errorf("row %s: kind=%q approved=%v, want kind=%q approved=true", r.Net, r.Kind, r.ApprovedByOperator, wantKind)
		}
	}
}

// An install upgraded from a release that stored a single host as kind="cidr"
// with a /32 or /128 mask still carries that row. Approving the bare host, as
// the scope banner sends it, must promote that row: the upsert keys on kind, so
// an unhandled approval inserts an ip twin and the old row stays pending, and
// the banner asks for the same host again after every refresh (#1268). A
// previous approval may also have left a cidr twin next to an ip row; the
// approval must collapse that pair to one approved ip row.
func TestOperatorApprovalPromotesLegacyHostCIDRRow(t *testing.T) {
	d, assets, _ := testSetup(t)
	t.Cleanup(func() { d.Close() })
	cases := []struct {
		name     string
		net      string
		approve  string
		approved bool
		twin     bool
	}{
		{"pending ipv6 /128", "2001:db8::7/128", "2001:db8::7", false, false},
		{"pending ipv4 /32", "198.51.100.7/32", "198.51.100.7", false, false},
		{"already approved ipv6 /128", "2001:db8::8/128", "2001:db8::8", true, false},
		{"legacy cidr and ip twin", "203.0.113.9/32", "203.0.113.9", false, true},
	}
	for _, c := range cases {
		task, err := d.CreateTask("legacy host scope "+c.name, "goal", nil, 0, 0)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := d.Exec(`INSERT INTO task_scope(task_id, kind, net, source, approved_by_operator) VALUES ($1,'cidr',$2::cidr,'agent',$3)`, task.ID, c.net, c.approved); err != nil {
			t.Fatalf("%s: seed legacy row: %v", c.name, err)
		}
		if c.twin {
			if _, err := d.Exec(`INSERT INTO task_scope(task_id, kind, net, source, approved_by_operator) VALUES ($1,'ip',$2::cidr,'agent',TRUE)`, task.ID, c.net); err != nil {
				t.Fatalf("%s: seed ip twin: %v", c.name, err)
			}
		}
		if _, err := assets.AddOperatorScope(task.ID, "ip", c.approve, ""); err != nil {
			t.Fatalf("%s: AddOperatorScope: %v", c.name, err)
		}
		rows, err := assets.ListTaskScope(task.ID)
		if err != nil {
			t.Fatalf("%s: ListTaskScope: %v", c.name, err)
		}
		if len(rows) != 1 {
			t.Errorf("%s: got %d rows, want 1: %+v", c.name, len(rows), rows)
		}
		for _, r := range rows {
			if !r.ApprovedByOperator || r.Net != c.net || r.Kind != "ip" {
				t.Errorf("%s: row kind=%q net=%q approved=%v, want one approved ip row for %q", c.name, r.Kind, r.Net, r.ApprovedByOperator, c.net)
			}
		}
		cleanupErr(t, "task", d.DeleteTask(task.ID))
	}
}
