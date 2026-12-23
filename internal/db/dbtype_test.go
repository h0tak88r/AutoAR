package db

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// An installation that still has DB_TYPE=sqlite is told what to set, and nothing is opened.
func TestSQLiteIsNoLongerSupported(t *testing.T) {
	old := dbInstance
	SetDB(nil)
	t.Cleanup(func() { SetDB(old) })
	t.Setenv("DB_TYPE", "sqlite")
	err := Init()
	if err == nil || dbInstance != nil {
		t.Fatalf("Init opened %T, %v", dbInstance, err)
	}
	for _, want := range []string{"7.3.0", "DB_TYPE=postgresql", "DB_HOST"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("%q does not name %s", err, want)
		}
	}
	if start := time.Now(); Wait(20*time.Second) == nil || time.Since(start) > time.Second {
		t.Error("the start waits for a database that is never opened")
	}
}

// Every name of PostgreSQL leads to pg_dump of the configured database, any other to an error.
func TestBackupWithEveryNameOfPostgreSQL(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	dump := "#!/bin/sh\nfor a; do case $a in --file=*) echo \"$@\" > \"${a#--file=}\";; esac; done\n"
	if err := os.WriteFile(filepath.Join(dir, "pg_dump"), []byte(dump), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+":"+os.Getenv("PATH"))
	t.Setenv("DB_HOST", "postgres://autoar@db.example.com:5433/bughunt")
	for _, name := range []string{"", "postgres", "postgresql", "PostgreSQL"} {
		t.Setenv("DB_TYPE", name)
		path, err := BackupDatabase()
		if err != nil {
			t.Fatalf("DB_TYPE=%q: %v", name, err)
		}
		if b, _ := os.ReadFile(path); !strings.Contains(string(b), "-h db.example.com") || !strings.Contains(string(b), "bughunt") {
			t.Errorf("DB_TYPE=%q: pg_dump got %q", name, b)
		}
	}
	t.Setenv("DB_TYPE", "sqlite")
	if path, err := BackupDatabase(); err == nil {
		t.Errorf("a backup of SQLite: %s", path)
	}
}
