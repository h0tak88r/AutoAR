package db

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"regexp"
	"time"

	"github.com/jackc/pgx/v5"
)

// A scan that runs on a scan node reaches the database with a login of its own, made for
// that one scan and dropped after it. It sees what a scan works with and nothing else: no
// settings, users, findings, platform accounts, credentials or money.

const nodeLoginPrefix = "autoar_node_"

var nodeLoginName = regexp.MustCompile(`^` + nodeLoginPrefix + `[0-9a-f]{8}_[0-9a-f]{16}$`)

// nodeLoginsOf is how the logins for a database begin. Logins belong to the whole server,
// and another AutoAR can have its database there too.
func nodeLoginsOf(database string) string {
	sum := sha256.Sum256([]byte(database))
	return nodeLoginPrefix + hex.EncodeToString(sum[:4]) + "_"
}

// nodeGrants is everything such a login may do. On scans it may write how far a scan is,
// not what the scan is or how it ended.
var nodeGrants = []string{
	"SELECT, INSERT, UPDATE ON domains, subdomains, asset_addresses, asset_ips, scan_steps, host_ports",
	"SELECT ON scans",
	"UPDATE (current_phase, total_phases, phase_name, phase_start_time, completed_phases, failed_phases, files_uploaded, error_count, last_update, updated_at) ON scans",
	"USAGE ON SEQUENCE domains_id_seq, subdomains_id_seq",
}

// NodeLogin is a database login for one scan.
type NodeLogin struct{ User, Password, Database string }

// NewNodeLogin makes a login that works until the given time at the latest.
func NewNodeLogin(until time.Time) (NodeLogin, error) {
	if err := EnsureSchema(); err != nil {
		return NodeLogin{}, err
	}
	// Tables that are made when they are first used have to be there for the grants.
	if _, err := scanResultsDB(); err != nil {
		return NodeLogin{}, err
	}
	if _, err := ensureAssetTables(); err != nil {
		return NodeLogin{}, err
	}
	if err := ensureHostPorts(); err != nil {
		return NodeLogin{}, err
	}
	info, err := PostgresConnInfo()
	if err != nil {
		return NodeLogin{}, err
	}
	c, err := storeConn()
	if err != nil {
		return NodeLogin{}, err
	}
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return NodeLogin{}, err
	}
	l := NodeLogin{User: nodeLoginsOf(info.Database) + hex.EncodeToString(raw[:8]), Password: hex.EncodeToString(raw[8:]), Database: info.Database}
	err = pgx.BeginFunc(c.p.ctx, c.p.pool, func(tx pgx.Tx) error {
		q := fmt.Sprintf(`CREATE ROLE %s LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION CONNECTION LIMIT 12 PASSWORD '%s' VALID UNTIL '%s'`,
			l.User, l.Password, until.UTC().Format("2006-01-02 15:04:05+00"))
		if _, err := tx.Exec(c.p.ctx, q); err != nil {
			return err
		}
		for _, g := range nodeGrants {
			if _, err := tx.Exec(c.p.ctx, "GRANT "+g+" TO "+l.User); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return NodeLogin{}, fmt.Errorf("a database login for the scan node could not be made: %w", err)
	}
	return l, nil
}

// DropNodeLogin ends a login and its connections.
func DropNodeLogin(user string) error {
	if !nodeLoginName.MatchString(user) {
		return fmt.Errorf("%q is no login of a scan node", user)
	}
	c, err := storeConn()
	if err != nil {
		return err
	}
	return dropNodeLogin(c.p.ctx, c.p, user)
}

func dropNodeLogin(ctx context.Context, p *PostgresDB, user string) error {
	return pgx.BeginFunc(ctx, p.pool, func(tx pgx.Tx) error {
		for _, q := range []string{
			"ALTER ROLE " + user + " NOLOGIN",
			"SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE usename = '" + user + "'",
			"DROP OWNED BY " + user,
			"DROP ROLE " + user,
		} {
			if _, err := tx.Exec(ctx, q); err != nil {
				return err
			}
		}
		return nil
	})
}

// DropNodeLogins drops the logins an AutoAR that was stopped left behind. It is for the
// start, when no scan runs on a node.
func DropNodeLogins() error {
	info, err := PostgresConnInfo()
	if err != nil {
		return err
	}
	c, err := storeConn()
	if err != nil {
		return err
	}
	rows, err := c.p.pool.Query(c.p.ctx, `SELECT rolname FROM pg_roles WHERE starts_with(rolname, $1)`, nodeLoginsOf(info.Database))
	if err != nil {
		return err
	}
	names, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return err
	}
	for _, n := range names {
		if !nodeLoginName.MatchString(n) {
			continue
		}
		if err := dropNodeLogin(c.p.ctx, c.p, n); err != nil {
			return err
		}
	}
	return nil
}
