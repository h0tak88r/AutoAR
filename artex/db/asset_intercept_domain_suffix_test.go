package db

import (
	"io/fs"
	"testing"
)

// A database created before domain_suffix has the seven-kind CHECK constraints.
// Migration 0026 widens them, idempotently, on both rule tables; an unknown
// kind is still refused.
func TestDomainSuffixKindMigration0026(t *testing.T) {
	d := openTargetDB(t)
	const oldKinds = `('exact_domain','exact_ip','exact_url','fuzzy_domain','fuzzy_ip','fuzzy_url','cidr')`
	if _, err := d.Exec(`
ALTER TABLE asset_intercept_rules DROP CONSTRAINT IF EXISTS asset_intercept_rules_kind_check;
ALTER TABLE asset_intercept_rules ADD CONSTRAINT asset_intercept_rules_kind_check CHECK (kind IN ` + oldKinds + `);
ALTER TABLE task_intercept_rules DROP CONSTRAINT IF EXISTS task_intercept_rules_kind_check;
ALTER TABLE task_intercept_rules ADD CONSTRAINT task_intercept_rules_kind_check CHECK (kind IN ` + oldKinds + `);`); err != nil {
		t.Fatal(err)
	}
	migration, err := fs.ReadFile(migrationsFS(), "0026_asset_intercept_domain_suffix.sql")
	if err != nil {
		t.Fatal(err)
	}
	// Whatever happens below, leave the current constraints in place.
	t.Cleanup(func() { _, _ = d.Exec(string(migration)) })

	// Disabled, so the global rule cannot affect another test sharing the database.
	global := func(kind string) error {
		r, err := d.CreateAssetInterceptRule(kind, "example.com", "domain_suffix migration test", false)
		if err == nil {
			t.Cleanup(func() { _ = d.DeleteAssetInterceptRule(r.ID) })
		}
		return err
	}
	task, err := d.CreateTaskWithOptions("domain_suffix migration test", "goal", TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM tasks WHERE id=$1`, task.ID) })
	perTask := func(kind string) error {
		_, err := d.Assets().CreateTaskInterceptRule(task.ID, "allow", kind, "example.com", "", true)
		return err
	}

	if global("domain_suffix") == nil || perTask("domain_suffix") == nil {
		t.Fatal("the old constraints accepted a domain_suffix rule")
	}
	for range 2 { // idempotent
		if _, err := d.Exec(string(migration)); err != nil {
			t.Fatalf("apply migration: %v", err)
		}
	}
	if err := global("domain_suffix"); err != nil {
		t.Fatalf("global domain_suffix rule refused after the migration: %v", err)
	}
	if err := perTask("domain_suffix"); err != nil {
		t.Fatalf("task domain_suffix rule refused after the migration: %v", err)
	}
	_, allow, err := d.Assets().TaskInterceptRulesSplit(task.ID)
	if err != nil || len(allow) != 1 || allow[0].Kind != "domain_suffix" {
		t.Fatalf("task allow rules = %+v, %v; want the domain_suffix rule", allow, err)
	}
	if global("domain_glob") == nil || perTask("domain_glob") == nil {
		t.Fatal("an unknown kind was accepted")
	}
}
