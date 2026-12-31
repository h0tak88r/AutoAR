package db

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
)

const indexCleanupMigration = "0057_upstream_0049_drop_unused_indexes.sql"

func TestUnusedIndexesRemoved(t *testing.T) {
	t.Parallel()
	dsn := scratchDSN(t, "index_cleanup")
	d, err := Open(dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.Close() })

	checkIndexes := func(stage string) {
		t.Helper()
		for name, want := range map[string]bool{
			"idx_server_logs_id":     false,
			"idx_av2_c_segment":      false,
			"idx_av2_bound_domains":  false,
			"idx_tool_usage_tool":    false,
			"idx_llm_usage_task":     false,
			"idx_conv_act_tool_call": true, // GetInterceptExecution looks up a call by conversation and tool_use_id.
			"idx_llm_usage_model":    true,
			"idx_llm_usage_exp":      true,
			"idx_llm_usage_ts":       true,
			"idx_tool_usage_task":    true,
			"server_logs_pkey":       true,
		} {
			var exists bool
			if err := d.QueryRow(`SELECT to_regclass($1) IS NOT NULL`, name).Scan(&exists); err != nil {
				t.Fatal(err)
			}
			if exists != want {
				t.Errorf("%s: index %s exists=%t, want %t", stage, name, exists, want)
			}
		}
	}
	checkIndexes("fresh Open")

	// Recreate the pre-upgrade indexes and exercise the cleanup on an existing database.
	for _, stmt := range []string{
		`CREATE INDEX idx_server_logs_id ON server_logs(id DESC)`,
		`CREATE INDEX idx_av2_c_segment ON assets USING GIST(c_segment inet_ops) WHERE c_segment IS NOT NULL`,
		`CREATE INDEX idx_av2_bound_domains ON assets USING GIN(bound_domains) WHERE type = 'ip'`,
		`CREATE INDEX IF NOT EXISTS idx_conv_act_tool_call ON conversation_activities(conversation_id, tool_use_id, id) WHERE kind IN ('tool_use', 'tool_result')`,
		`CREATE INDEX idx_tool_usage_tool ON tool_usage(tool_key, ts DESC)`,
		`CREATE INDEX idx_llm_usage_task ON llm_usage(task_id)`,
	} {
		if _, err := d.Exec(stmt); err != nil {
			t.Fatalf("create historical index: %v", err)
		}
	}
	// Release the blocker even if the migration loses its own lock timeout.
	holdLock := func(t *testing.T, stmt string) context.Context {
		t.Helper()
		ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
		t.Cleanup(cancel)
		blocker, err := d.BeginTx(ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { blocker.Rollback() })
		if _, err := blocker.Exec(stmt); err != nil {
			t.Fatal(err)
		}
		return ctx
	}
	wantLockTimeout := func(t *testing.T, err error) {
		t.Helper()
		var pgErr *pgconn.PgError
		if !errors.As(err, &pgErr) || pgErr.Code != "55P03" {
			t.Fatalf("expected lock timeout, got %v", err)
		}
	}

	t.Run("lock contention rolls back earlier drops", func(t *testing.T) {
		holdLock(t, "LOCK TABLE assets IN ACCESS SHARE MODE")
		wantLockTimeout(t, d.execEmbeddedMigration(indexCleanupMigration))
		if _, err := d.Exec("SELECT 'idx_server_logs_id'::regclass"); err != nil {
			t.Fatalf("first drop was not rolled back: %v", err)
		}
	})
	if err := d.execEmbeddedMigration(indexCleanupMigration); err != nil {
		t.Fatal(err)
	}
	checkIndexes("after upgrade")

	const writer = "LOCK TABLE llm_usage IN ROW EXCLUSIVE MODE"
	t.Run("existing usage indexes do not wait for writers", func(t *testing.T) {
		ctx := holdLock(t, writer)
		if err := d.EnsureLLMUsageTable(); err != nil {
			t.Fatal(err)
		}
		if ctx.Err() != nil {
			t.Fatal("usage setup waited for the writer to finish")
		}
	})
	if _, err := d.Exec("DROP INDEX idx_llm_usage_exp"); err != nil {
		t.Fatal(err)
	}
	t.Run("missing usage index has a bounded lock wait", func(t *testing.T) {
		holdLock(t, writer)
		wantLockTimeout(t, d.EnsureLLMUsageTable())
	})
	if err := d.EnsureLLMUsageTable(); err != nil {
		t.Fatal(err)
	}
	checkIndexes("after EnsureLLMUsageTable")

	// Simulate an upgrade where the composite index is missing. Open must
	// leave repair to the manager and keep the remaining task lookup usable.
	if _, err := d.Exec(`
		DROP INDEX idx_llm_usage_model;
		CREATE INDEX idx_llm_usage_task ON llm_usage(task_id)`); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`DELETE FROM schema_migrations WHERE version >=
		(SELECT version FROM schema_migrations WHERE name = $1)`, indexCleanupMigration); err != nil {
		t.Fatal(err)
	}
	upgraded, err := Open(dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer upgraded.Close()
	var deferred bool
	if err := upgraded.QueryRow(`SELECT to_regclass('idx_llm_usage_model') IS NULL
		AND to_regclass('idx_llm_usage_task') IS NOT NULL`).Scan(&deferred); err != nil || !deferred {
		t.Fatalf("Open must defer repair and preserve the task index: deferred=%t err=%v", deferred, err)
	}
	t.Run("blocked fallback cleanup preserves task lookup", func(t *testing.T) {
		holdLock(t, "LOCK TABLE llm_usage IN ACCESS SHARE MODE")
		wantLockTimeout(t, upgraded.EnsureLLMUsageTable())
		if _, err := upgraded.Exec("SELECT 'idx_llm_usage_task'::regclass"); err != nil {
			t.Fatalf("lost fallback during rollback: %v", err)
		}
	})
	if err := upgraded.EnsureLLMUsageTable(); err != nil {
		t.Fatal(err)
	}
	checkIndexes("after manager repair")
}

func TestUsageFallbackRequiresCoveringIndex(t *testing.T) {
	t.Parallel()
	d := openScratchMigratedDB(t, "usage_fallback")
	for _, tc := range []struct{ model, fallback string }{
		{"(model)", "(task_id)"},
		{"(model, task_id)", "(task_id)"},
		{"(task_id) INCLUDE (model)", "(task_id)"},
		{`(task_id COLLATE "C", model)`, "(task_id)"},
		{"(task_id text_pattern_ops, model)", "(task_id)"},
		{"(task_id, model) WHERE model IS NOT NULL", "(task_id)"},
		{"USING brin (task_id, model)", "(task_id)"},
		// Even with matching leading keys, a customized fallback must survive.
		{"(task_id, model)", "(task_id) WITH (fillfactor=70)"},
		{"(task_id, model)", "(task_id); ALTER TABLE llm_usage CLUSTER ON idx_llm_usage_task"},
		{"(task_id, model)", "(task_id DESC)"},
		{`(task_id COLLATE "C", model)`, `(task_id COLLATE "C")`},
		{"(task_id text_pattern_ops, model)", "(task_id text_pattern_ops)"},
	} {
		t.Run(tc.model+" "+tc.fallback, func(t *testing.T) {
			if _, err := d.Exec("DROP INDEX idx_llm_usage_model; CREATE INDEX idx_llm_usage_model ON llm_usage " + tc.model); err != nil {
				t.Fatal(err)
			}
			for _, step := range []struct {
				name string
				run  func() error
			}{
				{"migration", func() error { return d.execEmbeddedMigration(indexCleanupMigration) }},
				{"repair", d.EnsureLLMUsageTable},
			} {
				t.Run(step.name, func(t *testing.T) {
					if _, err := d.Exec("CREATE INDEX idx_llm_usage_task ON llm_usage " + tc.fallback); err != nil {
						t.Fatal(err)
					}
					t.Cleanup(func() { d.Exec("DROP INDEX IF EXISTS idx_llm_usage_task") })
					const indexes = `SELECT indexrelid, 'idx_llm_usage_model'::regclass::oid, pg_get_indexdef(indexrelid), indisclustered
						FROM pg_index WHERE indexrelid = to_regclass('idx_llm_usage_task')`
					var before, after struct {
						task, model int64
						definition  string
						clustered   bool
					}
					if err := d.QueryRow(indexes).Scan(&before.task, &before.model, &before.definition, &before.clustered); err != nil {
						t.Fatal(err)
					}
					if err := step.run(); err != nil {
						t.Fatal(err)
					}
					if err := d.QueryRow(indexes).Scan(&after.task, &after.model, &after.definition, &after.clustered); err != nil || before != after {
						t.Fatalf("expected both indexes to survive, before=%v after=%v err=%v", before, after, err)
					}
				})
			}
		})
	}
}

func TestRepairInvalidUsageIndexes(t *testing.T) {
	t.Parallel()
	d := openScratchMigratedDB(t, "invalid_usage_indexes")
	if _, err := d.Exec(`
		INSERT INTO llm_usage(task_id, model, exploration_id)
		VALUES ('task', 'model', 1), ('task', 'model', 1)`); err != nil {
		t.Fatal(err)
	}

	// A failed concurrent build leaves an index that exists but cannot serve queries.
	for _, tc := range []struct{ name, columns, other string }{
		{"idx_llm_usage_model", "task_id, model", "idx_llm_usage_exp"},
		{"idx_llm_usage_exp", "exploration_id", "idx_llm_usage_model"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var otherOID int64
			if err := d.QueryRow("SELECT to_regclass($1)::oid", tc.other).Scan(&otherOID); err != nil {
				t.Fatal(err)
			}
			if _, err := d.Exec("DROP INDEX " + tc.name); err != nil {
				t.Fatal(err)
			}
			_, err := d.Exec("CREATE UNIQUE INDEX CONCURRENTLY " + tc.name + " ON llm_usage(" + tc.columns + ")")
			var pgErr *pgconn.PgError
			if !errors.As(err, &pgErr) || pgErr.Code != "23505" {
				t.Fatalf("expected duplicate keys in concurrent build, got %v", err)
			}
			var valid bool
			const status = `SELECT indisvalid FROM pg_index WHERE indexrelid = to_regclass($1)`
			if err := d.QueryRow(status, tc.name).Scan(&valid); err != nil || valid {
				t.Fatalf("expected an invalid index, valid=%t err=%v", valid, err)
			}
			if err := d.EnsureLLMUsageTable(); err != nil {
				t.Fatal(err)
			}
			var repaired bool
			if err := d.QueryRow(`SELECT indisvalid AND NOT indisunique AND to_regclass($2)::oid = $3
				FROM pg_index WHERE indexrelid = to_regclass($1) AND indrelid = 'llm_usage'::regclass`,
				tc.name, tc.other, otherOID).Scan(&repaired); err != nil || !repaired {
				t.Fatalf("expected only the invalid index to be rebuilt, repaired=%t err=%v", repaired, err)
			}
		})
	}
}

func TestCleanupPreservesCustomizedIndexes(t *testing.T) {
	t.Parallel()
	d := openScratchMigratedDB(t, "custom_indexes")
	for _, tc := range []struct{ change, name, definition string }{
		{"table", "idx_server_logs_id", "ON assets(id DESC)"},
		{"sort order", "idx_server_logs_id", "ON server_logs(id)"},
		{"method", "idx_av2_c_segment", "ON assets USING btree(c_segment) WHERE c_segment IS NOT NULL"},
		{"predicate", "idx_av2_bound_domains", "ON assets USING gin(bound_domains) WHERE type = 'service'"},
		{"column", "idx_av2_bound_domains", "ON assets USING gin(technologies) WHERE type = 'ip'"},
		{"key order", "idx_tool_usage_tool", "ON tool_usage(ts DESC, tool_key)"},
		{"included column", "idx_tool_usage_tool", "ON tool_usage(tool_key, ts DESC) INCLUDE (task_id)"},
	} {
		t.Run(tc.change, func(t *testing.T) {
			if _, err := d.Exec("CREATE INDEX " + tc.name + " " + tc.definition); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { d.Exec("DROP INDEX IF EXISTS " + tc.name) })
			var before, after int64
			const oid = "SELECT $1::regclass::oid"
			if err := d.QueryRow(oid, tc.name).Scan(&before); err != nil {
				t.Fatal(err)
			}
			if err := d.execEmbeddedMigration(indexCleanupMigration); err != nil {
				t.Fatal(err)
			}
			if err := d.QueryRow(oid, tc.name).Scan(&after); err != nil || before != after {
				t.Fatalf("custom index %s lost or replaced: %d -> %d, %v", tc.name, before, after, err)
			}
		})
	}

	// Same keys and order as the shipped index, but duplicates must stay forbidden.
	if _, err := d.Exec("CREATE UNIQUE INDEX idx_tool_usage_tool ON tool_usage(tool_key, ts DESC)"); err != nil {
		t.Fatal(err)
	}
	const insert = "INSERT INTO tool_usage(tool_key, ts) VALUES ('sample', '2025-01-01 00:00:00+00')"
	if _, err := d.Exec(insert); err != nil {
		t.Fatal(err)
	}
	if err := d.execEmbeddedMigration(indexCleanupMigration); err != nil {
		t.Fatal(err)
	}
	_, err := d.Exec(insert)
	var pgErr *pgconn.PgError
	if !errors.As(err, &pgErr) || pgErr.Code != "23505" || pgErr.ConstraintName != "idx_tool_usage_tool" {
		t.Fatalf("expected the custom index to reject a duplicate, got %v", err)
	}
}

func TestIndexCleanupConcurrentAlter(t *testing.T) {
	t.Parallel()
	dsn, d := openScratchMigratedDBWithDSN(t, "alter_index")
	cleaner, pid := openSingleConnectionTestDB(t, dsn)
	migrate := func() error { return cleaner.execEmbeddedMigration(indexCleanupMigration) }
	for _, tc := range []struct {
		name, idx, definition string
		run                   func() error
	}{
		{"table lock", "idx_server_logs_id", "server_logs(id DESC)", migrate},
		{"index lock", "idx_server_logs_id", "server_logs(id DESC)", migrate},
		{"replacement", "idx_server_logs_id", "server_logs(id DESC)", migrate},
		{"fallback migration", "idx_llm_usage_task", "llm_usage(task_id)", migrate},
		{"fallback repair", "idx_llm_usage_task", "llm_usage(task_id)", cleaner.EnsureLLMUsageTable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := d.Exec("CREATE INDEX " + tc.idx + " ON " + tc.definition); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { d.Exec("DROP INDEX IF EXISTS " + tc.idx) })
			tx, err := d.Begin()
			if err != nil {
				t.Fatal(err)
			}
			defer tx.Rollback()
			if tc.name == "table lock" {
				if _, err := tx.Exec("LOCK TABLE server_logs IN ACCESS SHARE MODE"); err != nil {
					t.Fatal(err)
				}
			}
			// ALTER INDEX alone locks the index, not its parent table.
			change := "ALTER INDEX " + tc.idx + " SET (fillfactor=70)"
			if tc.name == "replacement" {
				change = "DROP INDEX " + tc.idx + "; CREATE INDEX " + tc.idx + " ON " + tc.definition
			}
			if _, err := tx.Exec(change); err != nil {
				t.Fatal(err)
			}
			var oid int64
			if err := tx.QueryRow("SELECT $1::regclass::oid", tc.idx).Scan(&oid); err != nil {
				t.Fatal(err)
			}
			done := make(chan error, 1)
			go func() { done <- tc.run() }()
			if err := waitForBackendBlock(d, pid, done); err != nil {
				t.Fatal(err)
			}
			if err := tx.Commit(); err != nil {
				t.Fatal(err)
			}
			if err := waitForMutationResult(done); err != nil {
				t.Fatal(err)
			}
			var preserved bool
			if err := d.QueryRow(`SELECT oid = $2 AND ($3 OR 'fillfactor=70' = ANY(reloptions))
				FROM pg_class WHERE oid = to_regclass($1)`, tc.idx, oid, tc.name == "replacement").Scan(&preserved); err != nil || !preserved {
				t.Fatalf("lost concurrent customization of %s: %v", tc.idx, err)
			}
		})
	}
}
