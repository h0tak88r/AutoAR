package db

import (
	"database/sql"
	"strings"
	"testing"
)

// The seeded library is fixed content: every template must carry the shape
// #2086 promises (scope placeholder, success criteria, limits/stop
// conditions, evidence expectations) and pass the same validation as a
// user-created template.
func TestBuiltinObjectiveTemplatesShape(t *testing.T) {
	if len(builtinObjectiveTemplates) != 8 {
		t.Fatalf("want 8 built-in objective templates, got %d", len(builtinObjectiveTemplates))
	}
	seen := map[string]bool{}
	for _, tmpl := range builtinObjectiveTemplates {
		if _, _, err := normalizeTaskTemplateInput(TaskTemplateInput{
			Name: tmpl.name, Description: tmpl.description, Goal: tmpl.goal,
		}); err != nil {
			t.Errorf("%q fails template validation: %v", tmpl.name, err)
		}
		nkey := taskTemplateNKey(tmpl.name)
		if seen[nkey] {
			t.Errorf("duplicate built-in template name %q", tmpl.name)
		}
		seen[nkey] = true
		for _, want := range []string{
			"Scope: <", // scope placeholder the operator must fill in
			"do not test anything outside this scope",
			"Success criteria:",
			"Limits and stop conditions:",
			"operator approval", // no destructive action without it
			"rate/noise limits",
			"Evidence:",
		} {
			if !strings.Contains(tmpl.goal, want) {
				t.Errorf("%q goal is missing %q", tmpl.name, want)
			}
		}
		if !strings.Contains(tmpl.description, "<...>") {
			t.Errorf("%q description does not tell the operator to replace placeholders", tmpl.name)
		}
	}
}

// probeScratchTarget reports whether the scratch target database itself can
// be reached, after giving ensureDatabase its chance to create it (the same
// provisioning Open performs). scratchDSN only pings the admin database, so
// without this probe an Open error cannot be told apart: an unreachable or
// unprovisioned target is a reason to skip, while a schema, migration, or
// seed failure on a reachable target is a real failure.
func probeScratchTarget(dsn string) error {
	startupDSN := withConnectTimeout(dsn, StartupConnectTimeout())
	_ = ensureDatabase(startupDSN) // best-effort, as in Open; the target ping decides
	conn, err := sql.Open("pgx", startupDSN)
	if err != nil {
		return err
	}
	defer conn.Close()
	return conn.Ping()
}

// openObjectiveTemplateScratch opens a fresh scratch database, skipping only
// when PostgreSQL or the target database is unavailable. Once the target
// answers a ping, an Open failure is initialization breaking, not an absent
// database, so it fails the test instead of skipping it.
func openObjectiveTemplateScratch(t *testing.T, suffix string) (*DB, string) {
	t.Helper()
	dsn := scratchDSN(t, suffix)
	if err := probeScratchTarget(dsn); err != nil {
		SkipPGUnavailable(t, err)
	}
	d, err := Open(dsn)
	if err != nil {
		t.Fatalf("open scratch database after its target ping succeeded: %v", err)
	}
	return d, dsn
}

func TestProbeScratchTargetUnreachable(t *testing.T) {
	// Port 1 on loopback refuses immediately; the probe must report the
	// target as unavailable so the seed tests skip rather than fail.
	if err := probeScratchTarget("postgres://artex@127.0.0.1:1/artex_probe?sslmode=disable"); err == nil {
		t.Fatal("probe of an unreachable target returned no error")
	}
}

func builtinTemplatesByName(t *testing.T, d *DB) map[string]*TaskTemplate {
	t.Helper()
	templates, err := d.ListTaskTemplates()
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]*TaskTemplate{}
	for _, tmpl := range templates {
		if tmpl.Builtin {
			out[tmpl.Name] = tmpl
		}
	}
	return out
}

// Fresh install seeds the library once; re-seeding and restarting neither
// duplicate rows nor overwrite edits, and a deleted built-in stays deleted.
func TestSeedObjectiveTemplatesIdempotentEditAndDelete(t *testing.T) {
	d, dsn := openObjectiveTemplateScratch(t, "objective_templates")
	// Registered FIRST so it runs LAST, after the scratch drop is armed.
	t.Cleanup(func() { d.Close() })

	seeded := builtinTemplatesByName(t, d)
	if len(seeded) != len(builtinObjectiveTemplates) {
		t.Fatalf("fresh install: want %d built-in templates, got %d", len(builtinObjectiveTemplates), len(seeded))
	}
	for _, want := range builtinObjectiveTemplates {
		got, ok := seeded[want.name]
		if !ok {
			t.Fatalf("fresh install is missing built-in template %q", want.name)
		}
		if got.Description != want.description || got.Goal != want.goal {
			t.Errorf("%q was seeded with different text", want.name)
		}
		if got.CategoryID != nil || len(got.InterceptRules) != 0 {
			t.Errorf("%q should seed without category or intercept rules: %+v", want.name, got)
		}
	}

	// Re-seed and full restart: same rows, same ids, no duplicates.
	if err := d.seedObjectiveTemplates(); err != nil {
		t.Fatal(err)
	}
	d.Close()
	var err error
	d, err = Open(dsn)
	if err != nil {
		t.Fatal(err)
	}
	again := builtinTemplatesByName(t, d)
	if len(again) != len(seeded) {
		t.Fatalf("after restart: want %d built-in templates, got %d", len(seeded), len(again))
	}
	for name, before := range seeded {
		if after, ok := again[name]; !ok || after.ID != before.ID {
			t.Fatalf("template %q changed identity across restart: %+v -> %+v", name, before, after)
		}
	}

	// Edit one built-in, delete another, add a user template; a restart must
	// preserve the edit, keep the deletion deleted, and leave the user's row
	// unmarked.
	edited := again[builtinObjectiveTemplates[0].name]
	editedGoal := "operator-rewritten goal"
	if _, err := d.PatchTaskTemplate(edited.ID, TaskTemplatePatch{Goal: &editedGoal}); err != nil {
		t.Fatal(err)
	}
	deleted := again[builtinObjectiveTemplates[1].name]
	if ok, err := d.DeleteTaskTemplate(deleted.ID); err != nil || !ok {
		t.Fatalf("delete built-in = %v, %v", ok, err)
	}
	user, err := d.CreateTaskTemplate(TaskTemplateInput{
		Name: "Operator template", Description: "mine", Goal: "mine",
	})
	if err != nil {
		t.Fatal(err)
	}
	if user.Builtin {
		t.Fatal("user-created template must not be marked built-in")
	}

	d.Close()
	d, err = Open(dsn)
	if err != nil {
		t.Fatal(err)
	}
	after := builtinTemplatesByName(t, d)
	if len(after) != len(builtinObjectiveTemplates)-1 {
		t.Fatalf("after edit/delete/restart: want %d built-in templates, got %d", len(builtinObjectiveTemplates)-1, len(after))
	}
	if _, ok := after[deleted.Name]; ok {
		t.Fatalf("deleted built-in %q was resurrected", deleted.Name)
	}
	if got := after[edited.Name]; got == nil || got.Goal != editedGoal {
		t.Fatalf("edited built-in was overwritten: %+v", got)
	}
}

// If the operator already has a template with a built-in's name when the seed
// first runs, their row wins: it is neither overwritten nor marked built-in,
// and the remaining built-ins still seed.
func TestSeedObjectiveTemplatesKeepsUserTemplateWithSameName(t *testing.T) {
	d, _ := openObjectiveTemplateScratch(t, "objective_templates_collision")
	t.Cleanup(func() { d.Close() })

	// Rewind to the pre-seed state, then put a user row in the seed's way.
	if _, err := d.Exec(`DELETE FROM task_templates WHERE builtin`); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`DELETE FROM settings WHERE key=$1`, objectiveTemplatesSeedSetting); err != nil {
		t.Fatal(err)
	}
	colliding := builtinObjectiveTemplates[0]
	user, err := d.CreateTaskTemplate(TaskTemplateInput{
		Name: colliding.name, Description: "operator's own", Goal: "operator's own goal",
	})
	if err != nil {
		t.Fatal(err)
	}

	if err := d.seedObjectiveTemplates(); err != nil {
		t.Fatal(err)
	}
	got, err := d.GetTaskTemplate(user.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got == nil || got.Builtin || got.Description != "operator's own" || got.Goal != "operator's own goal" {
		t.Fatalf("user template with a built-in name was modified by seed: %+v", got)
	}
	if seeded := builtinTemplatesByName(t, d); len(seeded) != len(builtinObjectiveTemplates)-1 {
		t.Fatalf("want %d seeded built-ins beside the user row, got %d", len(builtinObjectiveTemplates)-1, len(seeded))
	}
}

// A marker-write failure must roll the template inserts back with it: no
// partial seed is ever published for another instance to delete from and a
// later retry to resurrect. The failure is also non-fatal to Open — the
// templates are optional presets, so the panel (and secret rotation, which
// opens the same database) still starts, and the next startup retries.
func TestSeedObjectiveTemplatesMarkerFailureRollsBackAndOpenContinues(t *testing.T) {
	d, dsn := openObjectiveTemplateScratch(t, "objective_templates_rollback")
	t.Cleanup(func() { d.Close() })

	// Rewind to the pre-seed state, then make the marker write fail.
	if _, err := d.Exec(`DELETE FROM task_templates WHERE builtin`); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`DELETE FROM settings WHERE key=$1`, objectiveTemplatesSeedSetting); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`
CREATE FUNCTION fail_objective_seed_marker() RETURNS trigger AS $$
BEGIN
	RAISE EXCEPTION 'forced objective seed marker failure';
END;
$$ LANGUAGE plpgsql`); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`
CREATE TRIGGER fail_objective_seed_marker
BEFORE INSERT OR UPDATE ON settings
FOR EACH ROW WHEN (NEW.key = 'objective_templates_seed_v1')
EXECUTE FUNCTION fail_objective_seed_marker()`); err != nil {
		t.Fatal(err)
	}
	dropTrigger := func() {
		if _, err := d.Exec(`DROP TRIGGER IF EXISTS fail_objective_seed_marker ON settings`); err != nil {
			t.Errorf("drop marker trigger: %v", err)
		}
		if _, err := d.Exec(`DROP FUNCTION IF EXISTS fail_objective_seed_marker()`); err != nil {
			t.Errorf("drop marker trigger function: %v", err)
		}
	}
	t.Cleanup(dropTrigger)

	if err := d.seedObjectiveTemplates(); err == nil {
		t.Fatal("seed with a failing marker write returned no error")
	}
	if seeded := builtinTemplatesByName(t, d); len(seeded) != 0 {
		t.Fatalf("failed seed published %d built-in templates; want rollback to none", len(seeded))
	}
	if _, ok, err := d.GetSetting(objectiveTemplatesSeedSetting); err != nil || ok {
		t.Fatalf("seed marker after failed seed: ok=%v err=%v, want absent", ok, err)
	}

	// Restarting with the failure still in place must still open: the seed
	// is retried, fails, is logged, and startup continues without templates.
	d.Close()
	var err error
	d, err = Open(dsn)
	if err != nil {
		t.Fatalf("open with a failing objective-template seed: %v", err)
	}
	if seeded := builtinTemplatesByName(t, d); len(seeded) != 0 {
		t.Fatalf("open with a failing seed published %d built-in templates, want none", len(seeded))
	}

	// Once the failure clears, the next startup seeds the library.
	dropTrigger()
	d.Close()
	d, err = Open(dsn)
	if err != nil {
		t.Fatal(err)
	}
	if seeded := builtinTemplatesByName(t, d); len(seeded) != len(builtinObjectiveTemplates) {
		t.Fatalf("after the seed failure clears: want %d built-in templates, got %d", len(builtinObjectiveTemplates), len(seeded))
	}
}
