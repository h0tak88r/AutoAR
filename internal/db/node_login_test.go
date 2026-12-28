package db

import (
	"context"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

// A node's login can do what a scan needs and nothing that would hurt if the node is hacked.
func TestNodeLogin(t *testing.T) {
	d := testDB(t)
	ctx := context.Background()
	if err := SetSetting("SHODAN_API_KEY", "abc"); err != nil {
		t.Fatal(err)
	}
	if err := CreateScan(&ScanRecord{ScanID: "s1", ScanType: "tech", Target: "example.com", Status: "running", StartedAt: time.Now()}); err != nil {
		t.Fatal(err)
	}
	l, err := NewNodeLogin(time.Now().Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	dropped := false
	t.Cleanup(func() {
		if !dropped {
			SetDB(d)
			_ = DropNodeLogin(l.User)
		}
	})
	u, err := url.Parse(os.Getenv("DB_HOST"))
	if err != nil {
		t.Fatal(err)
	}
	u.User = url.UserPassword(l.User, l.Password)
	conn, err := pgx.Connect(ctx, u.String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close(ctx)

	for _, q := range []string{
		`INSERT INTO domains (domain) VALUES ('example.com')`,
		`INSERT INTO subdomains (domain_id, subdomain) SELECT id, 'www.example.com' FROM domains`,
		`UPDATE subdomains SET is_live = TRUE`,
		`SELECT * FROM subdomains`,
		`SELECT * FROM scans`,
		`UPDATE scans SET current_phase = 2, phase_name = 'x', last_update = NOW() WHERE scan_id = 's1'`,
		`INSERT INTO host_ports (host, port, protocol, first_seen, last_seen) VALUES ('example.com', 443, 'tcp', 1, 1)`,
	} {
		if _, err := conn.Exec(ctx, q); err != nil {
			t.Errorf("%s: %v", q, err)
		}
	}
	for _, q := range []string{
		`SELECT * FROM settings`, `SELECT * FROM users`, `SELECT * FROM bbp_accounts`, `SELECT * FROM scan_nodes`,
		`SELECT * FROM audit_events`, `SELECT * FROM findings`,
		`UPDATE scans SET status = 'completed'`, `UPDATE scans SET command = 'x'`, `INSERT INTO scans (scan_id) VALUES ('s2')`,
		`DELETE FROM subdomains`, `DELETE FROM scans`, `DROP TABLE subdomains`, `TRUNCATE domains`,
		`CREATE TABLE mine (id int)`, `CREATE ROLE mine`, `ALTER ROLE ` + l.User + ` SUPERUSER`,
		`COPY domains TO PROGRAM 'id'`, `SELECT pg_read_file('/etc/passwd')`,
	} {
		if _, err := conn.Exec(ctx, q); err == nil {
			t.Errorf("a node may: %s", q)
		}
	}
	// Every other table of the schema is closed as well, those of later versions too.
	rows, err := conn.Query(ctx, `SELECT c.relname FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
		WHERE n.nspname = 'public' AND c.relkind IN ('r', 'v', 'm', 'p') AND has_table_privilege(c.oid, 'SELECT') ORDER BY 1`)
	if err != nil {
		t.Fatal(err)
	}
	open, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(open, " "); got != "asset_addresses asset_ips domains host_ports scan_steps scans subdomains" {
		t.Errorf("a node can read: %s", got)
	}

	if err := DropNodeLogin(l.User); err != nil {
		t.Fatal(err)
	}
	dropped = true
	if _, err := conn.Exec(ctx, `SELECT 1`); err == nil {
		t.Error("the connection of a dropped login still works")
	}
	if c, err := pgx.Connect(ctx, u.String()); err == nil {
		c.Close(ctx)
		t.Error("a dropped login still works")
	}
	if err := DropNodeLogin("postgres"); err == nil {
		t.Error("another role than a node's could be dropped")
	}
}

// What an AutoAR that was killed left behind goes at the next start; other roles stay.
func TestDropNodeLogins(t *testing.T) {
	d := testDB(t)
	left, err := NewNodeLogin(time.Now().Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	other := nodeLoginsOf("another database") + "0123456789abcdef"
	if _, err := d.pool.Exec(d.ctx, `CREATE ROLE `+other); err != nil {
		t.Fatal(err)
	}
	defer d.pool.Exec(d.ctx, `DROP ROLE `+other)
	if err := DropNodeLogins(); err != nil {
		t.Fatal(err)
	}
	has := func(role string) (n int) {
		if err := d.pool.QueryRow(d.ctx, `SELECT COUNT(*) FROM pg_roles WHERE rolname = $1`, role).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	if has(left.User) != 0 || has(other) != 1 {
		t.Errorf("left %d, another AutoAR's %d", has(left.User), has(other))
	}
}

// A worker takes its settings from the job and never from the database.
func TestSettingsOfANodeWorker(t *testing.T) {
	t.Cleanup(func() { asNodeWorker.Store(nil) })
	saved := map[string]string{}
	WorkForNode(map[string]string{"threads_nuclei": "40"}, func(k, v string) { saved[k] = v })
	if v, err := GetSetting("threads_nuclei"); err != nil || v != "40" {
		t.Errorf("%q, %v", v, err)
	}
	if v, _ := GetSetting("DISCORD_TOKEN"); v != "" {
		t.Errorf("a setting from nowhere: %q", v)
	}
	if err := SetSetting("API_DOCS_SEEN", "{}"); err != nil || saved["API_DOCS_SEEN"] != "{}" {
		t.Errorf("saved %v, %v", saved, err)
	}
	if v, _ := GetSetting("API_DOCS_SEEN"); v != "{}" {
		t.Errorf("%q", v)
	}
}
