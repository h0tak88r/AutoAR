package db

import "testing"

func TestCoverageEnabledWithoutTask(t *testing.T) {
	t.Parallel()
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
	t.Parallel()
	cases := []struct{ in, want string }{
		{"10.0.188.136:3000", "10.0.188.136"},       // the reported IP case
		{"10.0.188.136", "10.0.188.136"},            // bare IPv4 unchanged
		{"[2001:db8::1]:8080", "2001:db8::1"},       // bracketed IPv6 + port
		{"2001:db8::1", "2001:db8::1"},              // bare IPv6 unchanged (has colons)
		{" 1.2.3.4:80 ", "1.2.3.4"},                 // trims surrounding space
		{"example.com:443", "example.com"},          // domain + port → bare host
		{"example.com:https", "example.com"},        // domain + symbolic port → bare host
		{"api.example.com:8080", "api.example.com"}, // subdomain + port
		{"example.com", "example.com"},              // bare domain unchanged
	}
	for _, c := range cases {
		if got := stripHostPort(c.in); got != c.want {
			t.Errorf("stripHostPort(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

func TestNormalizeTaskScopeDomain(t *testing.T) {
	t.Parallel()
	cases := []struct {
		kind, in, want string
		wantErr        bool
	}{
		{"root_domain", "app.example.com", "example.com", false},
		{"root_domain", "APP.EXAMPLE.COM:https", "example.com", false},
		{"root_domain", "sub.example.com:8443", "example.com", false},
		{"subdomain", "example.com:https", "example.com", false},
		{"subdomain", "API.Example.COM.", "api.example.com", false},
		{"exact_host", "app.example.com:https", "app.example.com", false},
		{"exact_host", "*.example.com", "", true},
		{"root_domain", "bad=host", "", true},
		{"subdomain", "", "", true},
	}
	for _, c := range cases {
		got, err := NormalizeTaskScopeDomain(c.kind, c.in)
		if (err != nil) != c.wantErr {
			t.Errorf("NormalizeTaskScopeDomain(%q, %q) err=%v, wantErr=%v", c.kind, c.in, err, c.wantErr)
			continue
		}
		if !c.wantErr && got != c.want {
			t.Errorf("NormalizeTaskScopeDomain(%q, %q) = %q, want %q", c.kind, c.in, got, c.want)
		}
	}
}

func TestHostPrefixKind(t *testing.T) {
	t.Parallel()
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

// TestAddAutoScopeWithReason: an auto row stores the trimmed reason of its first
// writer on both the plain path and the Turbo promotion path (within operator
// scope), preserves the first writer's reason across later calls (including
// leaving an empty reason from AddAutoScope empty), and keeps out-of-scope Turbo
// rows unapproved while still recording their first-writer reason. Needs
// PostgreSQL (ARTEX_PG_DSN); skipped without it.
func TestAddAutoScopeWithReason(t *testing.T) {
	t.Parallel()
	d := openScratchMigratedDB(t, "auto_scope_reason")
	as := d.Assets()

	on := true
	plain, err := d.CreateTaskWithOptions("auto scope reason", "goal", TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	turbo, err := d.CreateTaskWithOptions("auto scope reason turbo", "goal", TaskCreateOptions{TargetGate: &on, Turbo: true})
	if err != nil {
		t.Fatal(err)
	}
	// On current main, Turbo promotes auto rows only when they fall inside the
	// operator's approved scope.
	if _, err := as.AddOperatorScope(turbo.ID, "root_domain", "example.test", "operator root"); err != nil {
		t.Fatal(err)
	}
	if _, err := as.AddOperatorScope(turbo.ID, "cidr", "198.51.100.0/24", "operator cidr"); err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		taskID   int64
		approved bool
	}{{plain.ID, false}, {turbo.ID, true}} {
		if err := as.AddAutoScopeWithReason(tc.taskID, "subdomain", "first.example.test", "", "", "  first writer  "); err != nil {
			t.Fatal(err)
		}
		if err := as.AddAutoScopeWithReason(tc.taskID, "subdomain", "first.example.test", "", "", "second writer"); err != nil {
			t.Fatal(err)
		}
		if err := as.AddAutoScope(tc.taskID, "subdomain", "bare.example.test", "", ""); err != nil {
			t.Fatal(err)
		}
		// A later writer does not fill a reason the row was stored without.
		if err := as.AddAutoScopeWithReason(tc.taskID, "subdomain", "bare.example.test", "", "", "late writer"); err != nil {
			t.Fatal(err)
		}
		if err := as.AddAutoScopeWithReason(tc.taskID, "ip", "", "", "198.51.100.42", "ip asset #9 registered via insert_assets by worker intent #3"); err != nil {
			t.Fatal(err)
		}
		if err := as.AddAutoScopeWithReason(tc.taskID, "ip", "", "", "198.51.100.42", "second ip writer"); err != nil {
			t.Fatal(err)
		}
		rows, err := as.ListTaskScope(tc.taskID)
		if err != nil {
			t.Fatal(err)
		}
		gotDom := map[string]TaskScope{}
		gotNet := map[string]TaskScope{}
		for _, r := range rows {
			if r.Domain != "" {
				gotDom[r.Domain] = r
			}
			if r.Net != "" {
				gotNet[r.Net] = r
			}
		}
		if r := gotDom["first.example.test"]; r.Source != "auto" || r.Reason != "first writer" || r.ApprovedByOperator != tc.approved {
			t.Fatalf("task %d first.example.test = %+v, want source auto, reason %q, approved %v", tc.taskID, r, "first writer", tc.approved)
		}
		if r := gotDom["bare.example.test"]; r.Source != "auto" || r.Reason != "" || r.ApprovedByOperator != tc.approved {
			t.Fatalf("task %d bare.example.test = %+v, want source auto, no reason, approved %v", tc.taskID, r, tc.approved)
		}
		if r := gotNet["198.51.100.42/32"]; r.Source != "auto" || r.Reason != "ip asset #9 registered via insert_assets by worker intent #3" || r.ApprovedByOperator != tc.approved {
			t.Fatalf("task %d 198.51.100.42/32 = %+v, want source auto, first ip reason, approved %v", tc.taskID, r, tc.approved)
		}
	}

	// Out-of-operator-scope auto row on a Turbo task stays pending (unapproved)
	// while still recording its first writer's reason.
	if err := as.AddAutoScopeWithReason(turbo.ID, "subdomain", "outside.other.test", "", "", "subdomain asset #44 registered via insert_assets by worker intent #8"); err != nil {
		t.Fatal(err)
	}
	if err := as.AddAutoScopeWithReason(turbo.ID, "subdomain", "outside.other.test", "", "", "later writer"); err != nil {
		t.Fatal(err)
	}
	rows, err := as.ListTaskScope(turbo.ID)
	if err != nil {
		t.Fatal(err)
	}
	var outsideRow *TaskScope
	for i := range rows {
		if rows[i].Domain == "outside.other.test" {
			outsideRow = &rows[i]
			break
		}
	}
	if outsideRow == nil || outsideRow.Source != "auto" || outsideRow.ApprovedByOperator || outsideRow.Reason != "subdomain asset #44 registered via insert_assets by worker intent #8" {
		t.Fatalf("outside.other.test = %+v, want unapproved auto row with first reason", outsideRow)
	}
}

// TestAddAutoScopeWithReasonPreservesReasonOnLegacyCIDRMerge verifies that when
// a legacy operator-approved single-host /32 cidr row is collapsed into an
// existing auto ip row during AddAutoScopeWithReason on a Turbo task, the auto
// row keeps its recorded first-writer reason and falls back to the cidr row's
// reason only when the auto row's reason is empty.
func TestAddAutoScopeWithReasonPreservesReasonOnLegacyCIDRMerge(t *testing.T) {
	t.Parallel()
	d := openScratchMigratedDB(t, "auto_scope_legacy_merge")
	as := d.Assets()

	on := true
	turbo, err := d.CreateTaskWithOptions("auto scope legacy merge", "goal", TaskCreateOptions{TargetGate: &on, Turbo: true})
	if err != nil {
		t.Fatal(err)
	}

	// Case 1: existing auto ip row has a nonempty first-writer reason.
	autoReason := "ip asset #12 registered via insert_assets by worker intent #4"
	if _, err := d.Exec(`INSERT INTO task_scope(task_id, kind, net, source, reason, approved_by_operator) VALUES ($1, 'cidr', '198.51.100.43/32'::cidr, 'manual', 'operator legacy cidr', TRUE)`, turbo.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`INSERT INTO task_scope(task_id, kind, net, source, reason, approved_by_operator) VALUES ($1, 'ip', '198.51.100.43/32'::cidr, 'auto', $2, FALSE)`, turbo.ID, autoReason); err != nil {
		t.Fatal(err)
	}
	if err := as.AddAutoScopeWithReason(turbo.ID, "ip", "", "", "198.51.100.43", "later auto writer"); err != nil {
		t.Fatalf("AddAutoScopeWithReason merge nonempty: %v", err)
	}

	// Case 2: existing auto ip row has an empty reason -> falls back to legacy cidr reason.
	if _, err := d.Exec(`INSERT INTO task_scope(task_id, kind, net, source, reason, approved_by_operator) VALUES ($1, 'cidr', '198.51.100.44/32'::cidr, 'manual', 'operator fallback cidr', TRUE)`, turbo.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`INSERT INTO task_scope(task_id, kind, net, source, reason, approved_by_operator) VALUES ($1, 'ip', '198.51.100.44/32'::cidr, 'auto', NULL, FALSE)`, turbo.ID); err != nil {
		t.Fatal(err)
	}
	if err := as.AddAutoScopeWithReason(turbo.ID, "ip", "", "", "198.51.100.44", "later auto writer"); err != nil {
		t.Fatalf("AddAutoScopeWithReason merge empty: %v", err)
	}

	rows, err := as.ListTaskScope(turbo.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 2 {
		t.Fatalf("expected 2 collapsed ip rows, got %+v", rows)
	}
	byNet := map[string]TaskScope{}
	for _, r := range rows {
		byNet[r.Net] = r
	}
	if r := byNet["198.51.100.43/32"]; r.Kind != "ip" || !r.ApprovedByOperator || r.Source != "manual" || r.Reason != autoReason {
		t.Fatalf("198.51.100.43/32 = %+v, want approved manual ip row preserving auto reason %q", r, autoReason)
	}
	if r := byNet["198.51.100.44/32"]; r.Kind != "ip" || !r.ApprovedByOperator || r.Source != "manual" || r.Reason != "operator fallback cidr" {
		t.Fatalf("198.51.100.44/32 = %+v, want approved manual ip row falling back to cidr reason", r)
	}
}
