package db

import (
	"database/sql"
	"strings"
	"testing"

	_ "modernc.org/sqlite"
)

func TestSetSettingsAtomic(t *testing.T) {
	raw, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { raw.Close() })
	raw.SetMaxOpenConns(1)
	d := &DB{DB: raw}
	if _, err := d.Exec(`
CREATE TABLE settings (
    key TEXT PRIMARY KEY, value TEXT NOT NULL,
    updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
);
INSERT INTO settings (key, value) VALUES ('a', 'initial'), ('b', 'untouched');
CREATE TRIGGER reject_last BEFORE INSERT ON settings WHEN NEW.key = 'z' BEGIN
    SELECT RAISE(ABORT, 'rejected last key');
END;`); err != nil {
		t.Fatal(err)
	}
	check := func(key, want string, exists bool) {
		t.Helper()
		if got, ok, err := d.GetSetting(key); err != nil || ok != exists || got != want {
			t.Fatalf("GetSetting(%q) = %q, %t, %v, want %q, %t", key, got, ok, err, want, exists)
		}
	}
	if err := d.SetSettingsAtomic(t.Context(), nil); err != nil {
		t.Fatal(err)
	}
	if err := d.SetSettingsAtomic(t.Context(), map[string]string{"a": "changed", "c": ""}); err != nil {
		t.Fatal(err)
	}
	check("a", "changed", true)
	check("b", "untouched", true)
	check("c", "", true)

	// The final row fails after an update and an insert in the same statement.
	err = d.SetSettingsAtomic(t.Context(), map[string]string{"a": "new", "d": "added", "z": "rejected"})
	if err == nil || !strings.Contains(err.Error(), "rejected last key") {
		t.Fatalf("expected trigger error, got %v", err)
	}
	check("a", "changed", true)
	check("d", "", false)
	check("z", "", false)
}
