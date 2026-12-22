package db

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/llmpolicy"
)

func TestAffinityProfileRoundTrip(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	p := &LLMProfile{Name: fmt.Sprintf("affinity-%d", time.Now().UnixNano()), Format: "openai", Model: "test", APIKey: "test-key"}
	id, err := d.SaveProfile(p)
	if err != nil {
		t.Fatal(err)
	}
	p.ID = id
	defer d.Exec("DELETE FROM llm_profiles WHERE id=$1", id)
	check := func(want llmpolicy.Options, key string) {
		t.Helper()
		got, err := d.ProfileByID(id)
		if err != nil {
			t.Fatal(err)
		}
		if got.Options != want || got.APIKey != key {
			t.Fatalf("settings=%+v want=%+v key preserved=%t", got.Options, want, got.APIKey == key)
		}
	}
	check(llmpolicy.Options{SessionHeaderMode: "off", SessionRecoveryMode: "off", PromptCacheKeyMode: "off"}, "test-key")
	p.APIKey = ""
	p.Options = llmpolicy.Options{SessionHeaderMode: "off", SessionRecoveryMode: "off", PromptCacheKeyMode: "session"}
	if _, err := d.SaveProfile(p); err != nil {
		t.Fatal(err)
	}
	check(p.Options, "test-key")
	p.APIKey = "replacement"
	p.SessionHeaderKey = "X-Custom"
	p.Options = llmpolicy.Options{SessionHeaderMode: "custom", SessionRecoveryMode: "auto", PromptCacheKeyMode: "off"}
	if _, err := d.SaveProfile(p); err != nil {
		t.Fatal(err)
	}
	check(p.Options, "replacement")
}
func TestAffinityMigrationPreservesExplicitModes(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	tx, err := d.BeginTx(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	// A connection-local temporary table isolates legacy rows from other tests.
	if _, err := tx.Exec("CREATE TEMP TABLE llm_profiles(id integer,session_header_key text NOT NULL) ON COMMIT DROP; INSERT INTO llm_profiles VALUES(1,''),(2,'X-Session-ID')"); err != nil {
		t.Fatal(err)
	}
	start := strings.Index(schemaSQL, "-- NULL marks only the first migration")
	if start < 0 {
		t.Fatal("migration block missing")
	}
	end := strings.Index(schemaSQL[start:], "-- Per-profile retry overrides")
	if end < 0 {
		t.Fatal("migration block missing")
	}
	migration := schemaSQL[start : start+end]
	if _, err := tx.Exec(migration); err != nil {
		t.Fatal(err)
	}
	check := func(id int, header, recovery, cache string) {
		t.Helper()
		var got llmpolicy.Options
		if err := tx.QueryRow("SELECT session_header_mode,session_recovery_mode,prompt_cache_key_mode FROM llm_profiles WHERE id=$1", id).Scan(&got.SessionHeaderMode, &got.SessionRecoveryMode, &got.PromptCacheKeyMode); err != nil {
			t.Fatal(err)
		}
		want := llmpolicy.Options{SessionHeaderMode: header, SessionRecoveryMode: recovery, PromptCacheKeyMode: cache}
		if got != want {
			t.Fatalf("id=%d modes=%+v want=%+v", id, got, want)
		}
	}
	check(1, "off", "off", "off")
	check(2, "custom", "off", "off")
	if _, err := tx.Exec(`INSERT INTO llm_profiles(id,session_header_key) VALUES(3,'');
		UPDATE llm_profiles SET session_header_mode='auto',session_recovery_mode='auto',prompt_cache_key_mode='auto' WHERE id=1;
		UPDATE llm_profiles SET prompt_cache_key_mode='session' WHERE id=2;
		ALTER TABLE llm_profiles ALTER COLUMN session_header_mode SET DEFAULT 'auto';
		ALTER TABLE llm_profiles ALTER COLUMN session_recovery_mode SET DEFAULT 'auto';
		ALTER TABLE llm_profiles ALTER COLUMN prompt_cache_key_mode SET DEFAULT 'auto'`); err != nil {
		t.Fatal(err)
	}
	check(3, "off", "off", "off")
	if _, err := tx.Exec(migration); err != nil {
		t.Fatal(err)
	}
	check(1, "auto", "auto", "auto")
	check(2, "custom", "off", "session")
	check(3, "off", "off", "off")
	if _, err := tx.Exec("INSERT INTO llm_profiles(id,session_header_key) VALUES(4,'')"); err != nil {
		t.Fatal(err)
	}
	check(4, "off", "off", "off")
}

func TestAffinityNullModesStayOff(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	tx, err := d.BeginTx(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`CREATE TEMP TABLE llm_profiles (LIKE public.llm_profiles INCLUDING DEFAULTS) ON COMMIT DROP;
		ALTER TABLE llm_profiles ALTER COLUMN session_header_mode DROP NOT NULL;
		ALTER TABLE llm_profiles ALTER COLUMN session_recovery_mode DROP NOT NULL;
		ALTER TABLE llm_profiles ALTER COLUMN prompt_cache_key_mode DROP NOT NULL;
		INSERT INTO llm_profiles(name,format,model,session_header_mode,session_recovery_mode,prompt_cache_key_mode)
		VALUES('null-modes','openai','test',NULL,NULL,NULL)`); err != nil {
		t.Fatal(err)
	}
	for _, cols := range []string{profileCols, profileColsKey} {
		var p LLMProfile
		if err := scanProfile(tx.QueryRow("SELECT "+cols+" FROM llm_profiles"), &p.APIKey, &p); err != nil {
			t.Fatal(err)
		}
		if p.SessionHeaderMode != "off" || p.SessionRecoveryMode != "off" || p.PromptCacheKeyMode != "off" {
			t.Fatalf("NULL modes enabled affinity: %+v", p.Options)
		}
	}
}
