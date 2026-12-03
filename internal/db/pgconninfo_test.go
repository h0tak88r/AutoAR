package db

import (
	"strings"
	"testing"
)

func clearDBEnv(t *testing.T) {
	t.Helper()
	for _, k := range []string{"DB_HOST", "DATABASE_URL", "DB_PORT", "DB_USER", "DB_PASSWORD", "DB_NAME"} {
		t.Setenv(k, "")
	}
}

// The production form: DB_HOST is a whole postgres:// URI. The old pg_dump
// wrapper passed that URI to `-h`, which cannot work.
func TestPostgresConnInfoFromURI(t *testing.T) {
	clearDBEnv(t)
	t.Setenv("DB_HOST", "postgresql://sallam:p%40ss%2Fw0rd@ubuntu-db-1:5432/bughunt?sslmode=disable")
	ci, err := PostgresConnInfo()
	if err != nil {
		t.Fatal(err)
	}
	if ci.Host != "ubuntu-db-1" || ci.Port != "5432" || ci.User != "sallam" || ci.Database != "bughunt" {
		t.Fatalf("unexpected conn info: %+v", ci)
	}
	if ci.Password != "p@ss/w0rd" {
		t.Fatalf("URI-encoded password was not decoded: %q", ci.Password)
	}
	if ci.SSLMode != "disable" {
		t.Fatalf("sslmode = %q, want disable", ci.SSLMode)
	}
}

func TestPostgresConnInfoFromParts(t *testing.T) {
	clearDBEnv(t)
	t.Setenv("DB_HOST", "db.internal")
	t.Setenv("DB_PORT", "6543")
	t.Setenv("DB_USER", "autoar")
	t.Setenv("DB_PASSWORD", "secret")
	t.Setenv("DB_NAME", "bughunt")
	ci, err := PostgresConnInfo()
	if err != nil {
		t.Fatal(err)
	}
	if ci.Host != "db.internal" || ci.Port != "6543" || ci.User != "autoar" || ci.Database != "bughunt" || ci.Password != "secret" {
		t.Fatalf("unexpected conn info: %+v", ci)
	}
}

func TestPostgresConnInfoDatabaseURLFallbackAndDefaultSSL(t *testing.T) {
	clearDBEnv(t)
	t.Setenv("DATABASE_URL", "postgres://u:p@h:5432/d")
	ci, err := PostgresConnInfo()
	if err != nil {
		t.Fatal(err)
	}
	if ci.Host != "h" || ci.Database != "d" {
		t.Fatalf("DATABASE_URL fallback not used: %+v", ci)
	}
	if ci.SSLMode != "prefer" {
		t.Fatalf("absent sslmode must default to libpq's prefer, got %q", ci.SSLMode)
	}
}

func TestPGToolArgsNeverCarryThePassword(t *testing.T) {
	ci := PGConnInfo{Host: "h", Port: "5432", User: "u", Password: "TOPSECRET", Database: "d", SSLMode: "disable"}

	dump := strings.Join(PGDumpArgs(ci, "/tmp/x.dump"), " ")
	restore := strings.Join(PGRestoreArgs(ci, "/tmp/x.dump"), " ")
	for name, args := range map[string]string{"pg_dump": dump, "pg_restore": restore} {
		if strings.Contains(args, "TOPSECRET") {
			t.Fatalf("%s args leak the password (visible in a process list): %s", name, args)
		}
	}
	for _, must := range []string{"--format=custom", "--no-owner", "--no-privileges", "--file=/tmp/x.dump", "-d d"} {
		if !strings.Contains(dump, must) {
			t.Fatalf("pg_dump args missing %q: %s", must, dump)
		}
	}
	// All-or-nothing restore: a failure must not leave the database half replaced.
	for _, must := range []string{"--single-transaction", "--clean", "--if-exists"} {
		if !strings.Contains(restore, must) {
			t.Fatalf("pg_restore args missing %q: %s", must, restore)
		}
	}

	var gotPass, gotSSL bool
	for _, e := range PGEnv(ci) {
		gotPass = gotPass || e == "PGPASSWORD=TOPSECRET"
		gotSSL = gotSSL || e == "PGSSLMODE=disable"
	}
	if !gotPass || !gotSSL {
		t.Fatal("password and sslmode must be passed through the environment")
	}
}

func TestStateCountsFreshness(t *testing.T) {
	if !(StateCounts{Programs: 900}).IsFresh() {
		t.Fatal("a self-populating catalog alone must not make an instance non-fresh")
	}
	if (StateCounts{Scans: 1}).IsFresh() || (StateCounts{Findings: 1}).IsFresh() {
		t.Fatal("any scan or finding means real state exists")
	}
}
