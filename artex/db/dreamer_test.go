package db

import (
	"context"
	"encoding/json"
	"fmt"
	"io/fs"
	"reflect"
	"strings"
	"testing"
	"testing/fstest"
)

func dreamerUpgradeTask(t *testing.T, dsn string, through int) (*DB, *Task) {
	t.Helper()
	d, err := openWithMigrations(dsn, dreamerMigrationsThrough(t, through))
	if err != nil {
		t.Fatal(err)
	}
	task, err := d.CreateTask("upgrade fixture", "review records", nil, 0, 0)
	if err != nil {
		d.Close()
		t.Fatal(err)
	}
	return d, task
}

func TestDreamerMigrationUpgradeReplayAndReopen(t *testing.T) {
	t.Parallel()
	dsn := scratchDSN(t, "dreamer_upgrade")
	d, task := dreamerUpgradeTask(t, dsn, 31)
	d.Close()
	d, err := Open(dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if d != nil {
			d.Close()
		}
	})
	payload := json.RawMessage(fmt.Sprintf(`{"task_id":%d,"origin":"dreamer","status":"candidate","text":"KEPT"}`, task.ID))
	if ok, err := d.SaveDreamerBatch(t.Context(), task.ID, strings.Repeat("a", 64), payload); err != nil || !ok {
		t.Fatal("save after upgrade", ok, err)
	}
	ddl := replayDreamerDDL(t, d, "0032_dreamer_candidates.sql")
	if _, err := d.Exec(`DROP INDEX task_dreamer_batches_page`); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(string(ddl)); err != nil {
		t.Fatal("restore missing paging index", err)
	}
	var index string
	if err := d.QueryRow(`SELECT pg_get_indexdef('task_dreamer_batches_page'::regclass)`).Scan(&index); err != nil || !strings.HasSuffix(index, "(task_id, id DESC)") {
		t.Fatal("paging index definition changed", index, err)
	}
	if _, err := d.Exec(`DELETE FROM schema_migrations WHERE version >= 32`); err != nil {
		t.Fatal(err)
	}
	d.Close()
	d, err = Open(dsn)
	if err != nil {
		t.Fatal("re-enter candidate migration", err)
	}
	before := assertEmbeddedApplied(t, d)
	d.Close()
	d, err = Open(dsn)
	if err != nil {
		t.Fatal(err)
	}
	if after := assertEmbeddedApplied(t, d); !reflect.DeepEqual(after, before) {
		t.Fatal("reopen changed migration records")
	}
	rows, _, err := d.DreamerBatches(t.Context(), task.ID, 0, 10)
	if err != nil || len(rows) != 1 || string(rows[0].Payload) != string(payload) {
		t.Fatal("reopen lost the candidate", rows, err)
	}
}

func replayDreamerDDL(t *testing.T, d *DB, file string) []byte {
	t.Helper()
	ddl, err := fs.ReadFile(migrationsFS(), file)
	if err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if _, err := d.Exec(string(ddl)); err != nil {
			t.Fatalf("replay %s: %v", file, err)
		}
	}
	return ddl
}

func TestDreamerBatchIsolationPagingAndIdempotence(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	defer d.Close()
	first, err := d.CreateTask("memory fixture", "compare reports", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(first.ID)
	second, err := d.CreateTask("other fixture", "compare records", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(second.ID)
	ctx := context.Background()
	payload := func(id int64, text string) json.RawMessage {
		return json.RawMessage(fmt.Sprintf(`{"task_id":%d,"origin":"dreamer","status":"candidate","text":%q}`, id, text))
	}
	save := func(id int64, hash, text string, want bool) {
		t.Helper()
		ok, err := d.SaveDreamerBatch(ctx, id, strings.Repeat(hash, 64), payload(id, text))
		if err != nil || ok != want {
			t.Fatalf("save: %v %v", ok, err)
		}
	}
	save(first.ID, "a", "ORIGINAL", true)
	save(first.ID, "a", "MUST_NOT_OVERWRITE", false)
	save(second.ID, "a", "OTHER_TASK", true)
	save(first.ID, "b", "NEWER", true)
	page, more, err := d.DreamerBatches(ctx, first.ID, 0, 1)
	if err != nil || !more || len(page) != 1 || !strings.Contains(string(page[0].Payload), "NEWER") {
		t.Fatalf("first page: %+v %v %v", page, more, err)
	}
	page, more, err = d.DreamerBatches(ctx, first.ID, page[0].ID, 1)
	if err != nil || more || len(page) != 1 || !strings.Contains(string(page[0].Payload), "ORIGINAL") {
		t.Fatalf("second page: %+v %v %v", page, more, err)
	}
	if strings.Contains(string(page[0].Payload), "OTHER_TASK") || strings.Contains(string(page[0].Payload), "MUST_NOT_OVERWRITE") {
		t.Fatal("wrong task or replacement payload")
	}
	if _, err := d.SaveDreamerBatch(ctx, first.ID, strings.Repeat("c", 64), payload(second.ID, "wrong identity")); err == nil {
		t.Fatal("cross-task envelope accepted")
	}
	if _, _, err := d.DreamerBatches(ctx, first.ID, 0, 21); err == nil {
		t.Fatal("unbounded page accepted")
	}
	if err := d.DeleteTask(first.ID); err != nil {
		t.Fatal(err)
	}
	page, _, err = d.DreamerBatches(ctx, first.ID, 0, 10)
	if err != nil || len(page) != 0 {
		t.Fatalf("delete left candidates: %+v %v", page, err)
	}
}

// Dreamer upgrade fixtures start before the migration being tested.
func dreamerMigrationsThrough(t *testing.T, version int) fs.FS {
	t.Helper()
	ms, err := loadMigrations(migrationsFS())
	if err != nil {
		t.Fatal(err)
	}
	out := fstest.MapFS{}
	for _, m := range ms {
		if m.version <= version {
			out[m.name] = &fstest.MapFile{Data: []byte(m.sql)}
		}
	}
	return out
}
