package db

import (
	"context"
	"errors"
	"io/fs"
	"testing"
	"testing/fstest"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
)

// filesBeforeTTFT are all migrations but the one that these tests are about: in AutoAR others
// that lock the same table come after 0049, too.
func filesBeforeTTFT(t *testing.T) fstest.MapFS {
	t.Helper()
	files := fstest.MapFS{}
	names, err := fs.Glob(migrationsFS(), "*.sql")
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range names {
		if name == "llm_usage_ttft.sql" {
			continue
		}
		b, err := fs.ReadFile(migrationsFS(), name)
		if err != nil {
			t.Fatal(err)
		}
		files[name] = &fstest.MapFile{Data: b}
	}
	return files
}

func openTimingUpgrade(t *testing.T, setup string) *DB {
	t.Helper()
	dsn := scratchDSN(t, "timing")
	old, err := openWithMigrations(dsn, filesBeforeTTFT(t))
	if err != nil {
		t.Fatal(err)
	}
	_, err = old.Exec(setup)
	old.Close()
	if err != nil {
		t.Fatal(err)
	}
	d, err := Open(dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.Close() })
	return d
}

func TestLLMTimingUpgradeWithActiveReader(t *testing.T) {
	dsn := scratchDSN(t, "timing_lock")
	d, err := openWithMigrations(dsn, filesBeforeTTFT(t))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	upgrade := func() error {
		t.Helper()
		// Release the reader even if the migration loses its lock timeout.
		ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
		defer cancel()
		reader, err := d.BeginTx(ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer reader.Rollback()
		if _, err := reader.Exec("SELECT 1 FROM llm_usage LIMIT 1"); err != nil {
			t.Fatal(err)
		}
		upgraded, err := Open(dsn)
		if err != nil {
			return err
		}
		upgraded.Close()
		return ctx.Err()
	}
	var pgErr *pgconn.PgError
	if err := upgrade(); !errors.As(err, &pgErr) || pgErr.Code != "55P03" {
		t.Fatalf("expected lock timeout adding the column, got %v", err)
	}
	var applied bool
	if err := d.QueryRow("SELECT EXISTS (SELECT FROM schema_migrations WHERE name='llm_usage_ttft.sql')").Scan(&applied); err != nil || applied {
		t.Fatalf("migration recorded after lock timeout: applied=%v err=%v", applied, err)
	}
	if _, err := d.Exec("ALTER TABLE llm_usage ADD COLUMN ttft_ms INTEGER"); err != nil {
		t.Fatal(err)
	}
	if err := upgrade(); err != nil {
		t.Fatalf("prebuilt column must not wait for a reader: %v", err)
	}
}

func TestLLMTimingUpgradeMissingUsageTable(t *testing.T) {
	// The original table migration is already recorded and won't run again.
	d := openTimingUpgrade(t, "DROP TABLE llm_usage")
	if err := d.EnsureLLMUsageTable(); err != nil {
		t.Fatal(err)
	}
	ms := 23
	if err := d.InsertLLMUsage(&LLMUsage{Model: "restored", TTFTMs: &ms}); err != nil {
		t.Fatal(err)
	}
	var got int
	if err := d.QueryRow("SELECT ttft_ms FROM llm_usage WHERE model='restored'").Scan(&got); err != nil || got != 23 {
		t.Fatalf("first output after repair = %d ms, want 23 ms, err %v", got, err)
	}
}

func TestLLMTimingUpgradeAndRepair(t *testing.T) {
	d := openTimingUpgrade(t, `INSERT INTO llm_usage(model,latency_ms) VALUES ('old',400)`)
	for _, stage := range []string{"upgrade", "repair"} {
		if stage == "repair" {
			if _, err := d.Exec("ALTER TABLE llm_usage DROP COLUMN ttft_ms"); err != nil {
				t.Fatal(err)
			}
			if err := d.EnsureLLMUsageTable(); err != nil {
				t.Fatal(err)
			}
		}
		ms := 0
		if err := d.InsertLLMUsage(&LLMUsage{Model: stage, TTFTMs: &ms}); err != nil {
			t.Fatal(err)
		}
		rows, _, err := d.RecentLLMTimings(t.Context(), 1, "")
		if err != nil {
			t.Fatal(err)
		}
		if len(rows) < 2 || rows[0].Model != stage || rows[0].TTFTMs == nil || *rows[0].TTFTMs != 0 {
			t.Fatalf("%s: missing measured zero", stage)
		}
		prior := rows[len(rows)-1]
		if prior.Model != "old" || prior.TTFTMs != nil || prior.LatencyMs == nil || *prior.LatencyMs != 400 {
			t.Fatalf("%s: prior row changed", stage)
		}
	}
}
