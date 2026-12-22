package db

import "testing"

// TestCompanyScopeApprovalBackfillMigration0025 runs migration 0025 against a
// company_scope table without approved_by_operator (the pre-0025 schema): every
// existing row must end up approved, so upgraded installations keep their
// current company egress, while a row written afterwards defaults to false.
func TestCompanyScopeApprovalBackfillMigration0025(t *testing.T) {
	dsn := scratchDSN(t, "cs_approval_0025")

	d, err := Open(dsn)
	if err != nil {
		t.Fatalf("initial Open: %v", err)
	}
	var companyID int64
	if err := d.QueryRow(`INSERT INTO companies(name, nkey) VALUES ('Mig25 Corp', 'mig25 corp') RETURNING id`).Scan(&companyID); err != nil {
		t.Fatalf("insert company: %v", err)
	}
	stmts := []string{
		`ALTER TABLE company_scope DROP COLUMN IF EXISTS approved_by_operator`,
		`INSERT INTO company_scope(company_id, kind, domain, raw) VALUES ($1, 'domain', 'mig25.test', 'mig25.test')`,
		`INSERT INTO company_scope(company_id, kind, net, raw) VALUES ($1, 'ip', '192.0.2.25/32', '192.0.2.25')`,
		`INSERT INTO company_scope(company_id, kind, net, raw) VALUES ($1, 'cidr', '198.51.100.0/24', '198.51.100.0/24')`,
		`INSERT INTO company_scope(company_id, kind, value, raw) VALUES ($1, 'icp', 'icp25', 'ICP 25')`,
		`INSERT INTO company_scope(company_id, kind, value, raw) VALUES ($1, 'keyword', 'mig25', 'Mig25')`,
		`DELETE FROM schema_migrations WHERE version >= 25`,
	}
	for _, st := range stmts {
		var args []any
		if st[:6] == "INSERT" {
			args = []any{companyID}
		}
		if _, err := d.Exec(st, args...); err != nil {
			t.Fatalf("seed pre-0025 state (%s): %v", st, err)
		}
	}
	d.Close()

	d2, err := Open(dsn)
	if err != nil {
		t.Fatalf("re-Open with migration 0025: %v", err)
	}
	defer d2.Close()

	var approved, total int
	if err := d2.QueryRow(`
SELECT count(*) FILTER (WHERE approved_by_operator), count(*)
FROM company_scope WHERE company_id = $1`, companyID).Scan(&approved, &total); err != nil {
		t.Fatalf("read approved_by_operator after migration: %v", err)
	}
	if total != 5 || approved != 5 {
		t.Fatalf("backfill: approved=%d total=%d, want 5/5", approved, total)
	}

	var fresh bool
	if err := d2.QueryRow(`
INSERT INTO company_scope(company_id, kind, domain, raw) VALUES ($1, 'domain', 'after25.test', 'after25.test')
RETURNING approved_by_operator`, companyID).Scan(&fresh); err != nil {
		t.Fatalf("insert after migration: %v", err)
	}
	if fresh {
		t.Fatal("a row written after the migration defaulted to approved_by_operator=true")
	}
}

// TestSpawnInheritsFullyApprovedCompany (#830, #841): a task created by the
// LLM (CompanyScopeByAgent=true) stamps the company link operator-approved and
// freezes the egress grant for a company whose entire scope inventory the
// operator approved - but only within the caller's trust boundary (review
// 6154399166): the caller task must itself hold an operator-approved link to
// that company. A company holding any unapproved row, one with no scope rows
// at all, and one the caller cannot reach stay coverage-only, so
// add_company_scope and invented ids still grant nothing without a fresh
// operator decision.
func TestSpawnInheritsFullyApprovedCompany(t *testing.T) {
	dsn := scratchDSN(t, "spawn_inherit_830")
	d, err := Open(dsn)
	if err != nil {
		t.Fatalf("initial Open: %v", err)
	}
	defer d.Close()
	mk := func(name string) int64 {
		var id int64
		if err := d.QueryRow(`INSERT INTO companies(name, nkey) VALUES ($1, lower($1)) RETURNING id`, name).Scan(&id); err != nil {
			t.Fatalf("insert company %s: %v", name, err)
		}
		return id
	}
	exec := func(stmt string, args ...any) {
		t.Helper()
		if _, err := d.Exec(stmt, args...); err != nil {
			t.Fatalf("seed (%s): %v", stmt, err)
		}
	}
	fullID := mk("SpawnFull Co")
	exec(`INSERT INTO company_scope(company_id, kind, domain, raw, approved_by_operator) VALUES ($1, 'domain', 'full830.test', 'full830.test', TRUE)`, fullID)
	exec(`INSERT INTO company_scope(company_id, kind, net, raw, approved_by_operator) VALUES ($1, 'ip', '198.51.100.9/32', '198.51.100.9', TRUE)`, fullID)
	halfID := mk("SpawnHalf Co")
	exec(`INSERT INTO company_scope(company_id, kind, domain, raw, approved_by_operator) VALUES ($1, 'domain', 'half830.test', 'half830.test', TRUE)`, halfID)
	exec(`INSERT INTO company_scope(company_id, kind, domain, raw, approved_by_operator) VALUES ($1, 'domain', 'agent830.test', 'agent830.test', FALSE)`, halfID)
	emptyID := mk("SpawnEmpty Co")
	// A second fully approved company the caller cannot reach: inheritance must
	// stop at the trust boundary (#841, review 6154399166).
	otherID := mk("SpawnOther Co")
	exec(`INSERT INTO company_scope(company_id, kind, domain, raw, approved_by_operator) VALUES ($1, 'domain', 'other841.test', 'other841.test', TRUE)`, otherID)
	// Operator caller: linked, approved, to the full company only.
	caller, err := d.CreateTaskWithOptions("caller841", "goal", TaskCreateOptions{
		CompanyIDs: []int64{fullID},
	})
	if err != nil {
		t.Fatalf("CreateTaskWithOptions caller: %v", err)
	}
	task, err := d.CreateTaskWithOptions("spawn830", "goal", TaskCreateOptions{
		CompanyIDs:           []int64{fullID, halfID, emptyID, otherID},
		CompanyScopeByAgent:  true,
		CompanyScopeCallerID: caller.ID,
	})
	if err != nil {
		t.Fatalf("CreateTaskWithOptions: %v", err)
	}
	want := map[int64]bool{fullID: true, halfID: false, emptyID: false, otherID: false}
	rows, err := d.Query(`SELECT company_id, approved_by_operator, source FROM task_scope WHERE task_id=$1 AND kind='company'`, task.ID)
	if err != nil {
		t.Fatalf("read task_scope: %v", err)
	}
	seen := map[int64]bool{}
	for rows.Next() {
		var cid int64
		var approved bool
		var source string
		if err := rows.Scan(&cid, &approved, &source); err != nil {
			t.Fatalf("scan task_scope: %v", err)
		}
		seen[cid] = true
		if approved != want[cid] {
			t.Errorf("company %d: approved_by_operator=%v, want %v", cid, approved, want[cid])
		}
		if source != "agent" {
			t.Errorf("company %d: source=%q, want agent (provenance must survive inheritance)", cid, source)
		}
	}
	rows.Close()
	for cid := range want {
		if !seen[cid] {
			t.Errorf("company %d has no task_scope link", cid)
		}
	}
	// The snapshot holds exactly the inherited company's approved rows: the
	// half company's approved row must not be frozen while its link is
	// unapproved, and nothing comes from the empty company.
	grants, err := d.CompanyEgressForTask(task.ID, fullID)
	if err != nil {
		t.Fatalf("CompanyEgressForTask: %v", err)
	}
	if len(grants) != 2 {
		t.Fatalf("full company egress %v, want the approved domain and IP", grants)
	}
	for _, g := range grants {
		if !(g.Kind == "domain" && g.Value == "full830.test") && !(g.Kind == "cidr" && (g.Value == "198.51.100.9/32" || g.Value == "198.51.100.9")) {
			t.Errorf("unexpected grant %+v", g)
		}
	}
	if halfGrants, err := d.CompanyEgressForTask(task.ID, halfID); err != nil || len(halfGrants) != 0 {
		t.Errorf("half company egress %v (%v), want none", halfGrants, err)
	}
	// The unreachable-but-fully-approved company crossed no trust boundary: it
	// froze nothing.
	if otherGrants, err := d.CompanyEgressForTask(task.ID, otherID); err != nil || len(otherGrants) != 0 {
		t.Errorf("unreachable company egress %v (%v), want none", otherGrants, err)
	}
	if _, err := d.Exec(`DELETE FROM task_scope_egress WHERE task_id=$1 AND company_id IS NULL`, task.ID); err != nil {
		t.Fatalf("cleanup probe: %v", err)
	}
	var stray int
	if err := d.QueryRow(`SELECT count(*) FROM task_scope_egress WHERE task_id=$1`, task.ID).Scan(&stray); err != nil {
		t.Fatalf("count egress: %v", err)
	}
	if stray != 2 {
		t.Errorf("task holds %d egress rows, want only the two inherited ones", stray)
	}
}

// TestSpawnWithoutTaskCallerDoesNotAutoApprove (review 6154399166): a
// CompanyScopeByAgent spawn with no task caller - a chat session or direct API
// use - must not silently auto-approve even a fully operator-approved company.
// The trust boundary between caller and child has nothing to inherit through,
// so the link stays coverage-only until the operator confirms it on the task
// scope; the child starts with an empty allowlist, as before #830.
func TestSpawnWithoutTaskCallerDoesNotAutoApprove(t *testing.T) {
	dsn := scratchDSN(t, "spawn_nocaller_841")
	d, err := Open(dsn)
	if err != nil {
		t.Fatalf("initial Open: %v", err)
	}
	defer d.Close()
	var fullID int64
	if err := d.QueryRow(`INSERT INTO companies(name, nkey) VALUES ('NoCaller Co', 'nocaller co') RETURNING id`).Scan(&fullID); err != nil {
		t.Fatalf("insert company: %v", err)
	}
	if _, err := d.Exec(`INSERT INTO company_scope(company_id, kind, domain, raw, approved_by_operator) VALUES ($1, 'domain', 'nocaller841.test', 'nocaller841.test', TRUE)`, fullID); err != nil {
		t.Fatalf("seed approved company_scope row: %v", err)
	}
	task, err := d.CreateTaskWithOptions("nocaller841", "goal", TaskCreateOptions{
		CompanyIDs:          []int64{fullID},
		CompanyScopeByAgent: true,
	})
	if err != nil {
		t.Fatalf("CreateTaskWithOptions: %v", err)
	}
	var approved bool
	var source string
	if err := d.QueryRow(`SELECT approved_by_operator, source FROM task_scope WHERE task_id=$1 AND kind='company' AND company_id=$2`, task.ID, fullID).Scan(&approved, &source); err != nil {
		t.Fatalf("read task_scope link: %v", err)
	}
	if approved {
		t.Error("spawn with no task caller auto-approved the company link; want coverage-only pending operator confirmation")
	}
	if source != "agent" {
		t.Errorf("source=%q, want agent (provenance must survive either way)", source)
	}
	grants, err := d.CompanyEgressForTask(task.ID, fullID)
	if err != nil {
		t.Fatalf("CompanyEgressForTask: %v", err)
	}
	if len(grants) != 0 {
		t.Errorf("no-caller spawn inherited grants %v, want none", grants)
	}
}
