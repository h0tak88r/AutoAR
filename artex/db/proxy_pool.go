package db

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/jackc/pgx/v5/pgconn"
)

// Proxy pool (#545): stored candidates for the global egress proxy. This layer
// stores entries, keeps their addresses sealed, and records which one is
// active together with the global proxy setting; applying the proxy belongs
// to the caller (server.Manager).
// The address is in clear on ProxyPoolEntry, so a handler must never return
// the struct as is.

const (
	MaxProxyPoolEntries    = 100
	MaxProxyPoolLabelRunes = 100
)

var (
	ErrProxyPoolInvalid   = errors.New("invalid proxy pool entry")
	ErrProxyPoolDuplicate = errors.New("a proxy pool entry with this address already exists")
	ErrProxyPoolLimit     = fmt.Errorf("the limit of %d proxy pool entries is reached", MaxProxyPoolEntries)
	// ErrProxyPoolActive refuses to disable or delete the active entry.
	ErrProxyPoolActive = errors.New("the active proxy pool entry cannot be disabled or deleted")
	// ErrProxyPoolDisabled refuses to activate a disabled entry.
	ErrProxyPoolDisabled = errors.New("a disabled proxy pool entry cannot be activated")
	// ErrProxyPoolMoved discards a check result: the entry was edited while
	// it was being checked, so the result may describe another address.
	ErrProxyPoolMoved = errors.New("the entry changed during the check; the result was discarded")
)

// GlobalProxySetting is the settings key of the global egress proxy. The
// active pool entry's address is written there, in the same transaction that
// activates it, so the stored global proxy and the active entry never
// disagree.
const GlobalProxySetting = "global_proxy"

// writeGlobalProxy stores the global proxy, sealed, inside tx.
func writeGlobalProxy(tx *sql.Tx, value string) error {
	sealed, err := sealSetting(GlobalProxySetting, value)
	if err != nil {
		return err
	}
	_, err = tx.Exec(`
INSERT INTO settings(key, value) VALUES ($1, $2)
ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_at = now()`, GlobalProxySetting, sealed)
	return err
}

var colProxyPoolAddress = secretColumn{"proxy_pool", "address", false, ""}

// ProxyPoolEntry is one row of proxy_pool. Address is the normalized address
// in clear, credentials included.
type ProxyPoolEntry struct {
	ID          int64
	Label       string
	Address     string
	Enabled     bool
	Active      bool
	EgressIP    *string    // nil: never checked
	LastCheckAt *time.Time // nil: never checked
	LastCheckOK *bool      // nil: never checked
	CreatedAt   time.Time
	UpdatedAt   time.Time
}

const proxyPoolCols = `id, label, address, enabled, active, egress_ip, last_check_at, last_check_ok, created_at, updated_at`

func scanProxyPoolEntry(row interface{ Scan(...any) error }) (ProxyPoolEntry, error) {
	var e ProxyPoolEntry
	var egress sql.NullString
	var checkedAt sql.NullTime
	var ok sql.NullBool
	err := row.Scan(&e.ID, &e.Label, &e.Address, &e.Enabled, &e.Active, &egress, &checkedAt, &ok, &e.CreatedAt, &e.UpdatedAt)
	if err != nil {
		return e, err
	}
	if egress.Valid {
		e.EgressIP = &egress.String
	}
	if checkedAt.Valid {
		e.LastCheckAt = &checkedAt.Time
	}
	if ok.Valid {
		e.LastCheckOK = &ok.Bool
	}
	e.Address, err = openSecret(colProxyPoolAddress, e.Address)
	return e, err
}

// proxyPoolDefaultPorts are the ports net/http assumes for a proxy URL without
// one, made explicit so "http://h" and "http://h:80" are the same entry.
var proxyPoolDefaultPorts = map[string]string{"http": "80", "https": "443", "socks5": "1080"}

// NormalizeProxyAddress checks a proxy address and returns its canonical form:
// scheme://[user[:pass]@]host:port, with the scheme and host in lower case and
// the default port made explicit. It accepts http, https and socks5, the
// schemes of the global proxy, and refuses a path, query or fragment.
func NormalizeProxyAddress(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	u, err := url.Parse(raw)
	if err != nil {
		return "", fmt.Errorf("%w: the address does not parse as a URL", ErrProxyPoolInvalid)
	}
	scheme := strings.ToLower(u.Scheme)
	defPort, ok := proxyPoolDefaultPorts[scheme]
	if !ok {
		return "", fmt.Errorf("%w: use an http://, https:// or socks5:// address", ErrProxyPoolInvalid)
	}
	if u.Opaque != "" || (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
		return "", fmt.Errorf("%w: a proxy address has no path, query or fragment", ErrProxyPoolInvalid)
	}
	host := strings.ToLower(u.Hostname())
	if host == "" {
		return "", fmt.Errorf("%w: the address has no host", ErrProxyPoolInvalid)
	}
	port := u.Port()
	if port == "" {
		if strings.HasSuffix(u.Host, ":") {
			return "", fmt.Errorf("%w: the port is empty", ErrProxyPoolInvalid)
		}
		port = defPort
	}
	n, err := strconv.Atoi(port)
	if err != nil || n < 1 || n > 65535 {
		return "", fmt.Errorf("%w: the port must be between 1 and 65535", ErrProxyPoolInvalid)
	}
	port = strconv.Itoa(n) // "080" and "80" are the same port
	out := url.URL{Scheme: scheme, User: u.User, Host: net.JoinHostPort(host, port)}
	return out.String(), nil
}

func normalizeProxyPoolLabel(label string) (string, error) {
	label = strings.TrimSpace(label)
	switch {
	case label == "":
		return "", fmt.Errorf("%w: a label is required", ErrProxyPoolInvalid)
	case utf8.RuneCountInString(label) > MaxProxyPoolLabelRunes:
		return "", fmt.Errorf("%w: the label exceeds %d characters", ErrProxyPoolInvalid, MaxProxyPoolLabelRunes)
	}
	return label, nil
}

// secretKeyMu orders writes that seal under the active secret key against a key
// rotation in this process (proxyPoolTx, creation-time task-credential sealing,
// RotateSecretKey). Writers hold it shared through their commit so they never
// seal under a box the rotation is about to retire; RotateSecretKey holds it
// exclusively from before its transaction until the new box is published.
var secretKeyMu sync.RWMutex

// proxyPoolHashDomain separates the address-hash key from the secret key it
// is derived from.
const proxyPoolHashDomain = "artex-proxy-pool-address"

// proxyAddressHash is the uniqueness key of a normalized address: an HMAC
// under the box's sub-key, so the table never holds an unkeyed digest of a
// credential.
func (b *secretBox) proxyAddressHash(normalized string) string {
	m := hmac.New(sha256.New, b.proxyPoolHashKey)
	m.Write([]byte(normalized))
	return hex.EncodeToString(m.Sum(nil))
}

// rehashProxyPool recomputes every address hash under box. RotateSecretKey
// runs it inside its transaction, which holds the table lock from before the
// addresses are sealed again until commit, so no pool write interleaves and
// the placeholder below never commits.
func rehashProxyPool(ctx context.Context, tx *sql.Tx, box *secretBox) error {
	rows, err := tx.QueryContext(ctx, `SELECT id, address FROM proxy_pool`)
	if err != nil {
		return fmt.Errorf("rehash proxy_pool: %w", err)
	}
	type rehash struct {
		id   int64
		hash string
	}
	var todo []rehash
	for rows.Next() {
		var id int64
		var addr string
		if err = rows.Scan(&id, &addr); err != nil {
			break
		}
		if isSealed(colProxyPoolAddress, addr) {
			if addr, err = box.open(colProxyPoolAddress, addr); err != nil {
				break
			}
		}
		todo = append(todo, rehash{id, box.proxyAddressHash(addr)})
	}
	rows.Close()
	if err == nil {
		err = rows.Err()
	}
	if err != nil {
		return fmt.Errorf("rehash proxy_pool: %w", err)
	}
	// Move every hash out of the way first: a new hash may equal another
	// row's old one, which the unique constraint would refuse mid-update.
	if _, err := tx.ExecContext(ctx, `UPDATE proxy_pool SET address_hash='rehash:'||id`); err != nil {
		return fmt.Errorf("rehash proxy_pool: %w", err)
	}
	for _, r := range todo {
		if _, err := tx.ExecContext(ctx, `UPDATE proxy_pool SET address_hash=$2 WHERE id=$1`, r.id, r.hash); err != nil {
			return fmt.Errorf("rehash proxy_pool id=%d: %w", r.id, err)
		}
	}
	return nil
}

// proxyPoolWriteErr maps a constraint violation to the error the caller
// reports.
func proxyPoolWriteErr(err error) error {
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) {
		switch {
		case pgErr.Code == "23505" && pgErr.ConstraintName == "proxy_pool_address_hash_key":
			return ErrProxyPoolDuplicate
		case pgErr.Code == "23514" && pgErr.ConstraintName == "proxy_pool_active_enabled":
			return ErrProxyPoolActive
		}
	}
	return err
}

// sealProxyAddress returns the sealed form and hash of a normalized address.
// Writers call it under the table lock, which RotateSecretKey also takes, so a
// write never interleaves a rotation's reseal and rehash. A server process
// still holds the old key after an out-of-process rotation until it restarts
// (docs/OPS.md), as for every sealed column.
func sealProxyAddress(normalized string) (sealed, hash string, err error) {
	b := activeSecretBox.Load() // one box for both, so they share a key
	if b == nil {
		return "", "", errNoSecretKey
	}
	sealed, err = b.seal(colProxyPoolAddress, normalized)
	return sealed, b.proxyAddressHash(normalized), err
}

// ListProxyPool returns every entry, oldest first.
func (d *DB) ListProxyPool() ([]ProxyPoolEntry, error) {
	rows, err := d.Query(`SELECT ` + proxyPoolCols + ` FROM proxy_pool ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []ProxyPoolEntry{}
	for rows.Next() {
		e, err := scanProxyPoolEntry(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// GetProxyPoolEntry returns one entry, sql.ErrNoRows when it does not exist.
func (d *DB) GetProxyPoolEntry(id int64) (ProxyPoolEntry, error) {
	return scanProxyPoolEntry(d.QueryRow(`SELECT `+proxyPoolCols+` FROM proxy_pool WHERE id=$1`, id))
}

// proxyPoolTx runs fn with the table locked against concurrent writers, so the
// limit count and the row fn reads cannot change before it commits.
//
// It also holds secretKeyMu shared through commit. RotateSecretKey holds it
// exclusively from before its transaction until the new box is published, so
// a write in this process never runs between the rotation's commit (which
// releases the table lock) and the key swap.
func (d *DB) proxyPoolTx(fn func(tx *sql.Tx) error) error {
	secretKeyMu.RLock()
	defer secretKeyMu.RUnlock()
	tx, err := d.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck // no-op after Commit
	if _, err := tx.Exec(`LOCK TABLE proxy_pool IN SHARE ROW EXCLUSIVE MODE`); err != nil {
		return err
	}
	if err := fn(tx); err != nil {
		return proxyPoolWriteErr(err)
	}
	return proxyPoolWriteErr(tx.Commit())
}

// CreateProxyPoolEntry stores a new, inactive entry. The address is
// normalized (NormalizeProxyAddress) and sealed.
func (d *DB) CreateProxyPoolEntry(label, address string, enabled bool) (out ProxyPoolEntry, err error) {
	if label, err = normalizeProxyPoolLabel(label); err != nil {
		return out, err
	}
	normalized, err := NormalizeProxyAddress(address)
	if err != nil {
		return out, err
	}
	err = d.proxyPoolTx(func(tx *sql.Tx) error {
		sealed, hash, err := sealProxyAddress(normalized)
		if err != nil {
			return err
		}
		var n int
		if err := tx.QueryRow(`SELECT count(*) FROM proxy_pool`).Scan(&n); err != nil {
			return err
		}
		if n >= MaxProxyPoolEntries {
			return ErrProxyPoolLimit
		}
		out, err = scanProxyPoolEntry(tx.QueryRow(`
INSERT INTO proxy_pool(label, address, address_hash, enabled)
VALUES ($1, $2, $3, $4)
RETURNING `+proxyPoolCols, label, sealed, hash, enabled))
		return err
	})
	return out, err
}

// ProxyPoolEdit is a partial update: a nil field keeps the stored value.
type ProxyPoolEdit struct {
	Label   *string
	Address *string
	Enabled *bool
}

// UpdateProxyPoolEntry applies edit to entry id. sql.ErrNoRows when it does
// not exist, ErrProxyPoolActive when it would disable the active entry.
func (d *DB) UpdateProxyPoolEntry(id int64, edit ProxyPoolEdit) (out ProxyPoolEntry, err error) {
	var label, normalized *string
	if edit.Label != nil {
		l, err := normalizeProxyPoolLabel(*edit.Label)
		if err != nil {
			return out, err
		}
		label = &l
	}
	if edit.Address != nil {
		n, err := NormalizeProxyAddress(*edit.Address)
		if err != nil {
			return out, err
		}
		normalized = &n
	}
	err = d.proxyPoolTx(func(tx *sql.Tx) error {
		stored, err := scanProxyPoolEntry(tx.QueryRow(`SELECT `+proxyPoolCols+` FROM proxy_pool WHERE id=$1`, id))
		if err != nil {
			return err
		}
		if stored.Active && edit.Enabled != nil && !*edit.Enabled {
			return ErrProxyPoolActive
		}
		var sealed, hash *string
		moved := normalized != nil && *normalized != stored.Address
		if moved {
			s, h, err := sealProxyAddress(*normalized)
			if err != nil {
				return err
			}
			sealed, hash = &s, &h
		}
		// A new address invalidates the last check, which was about the old
		// one. The active entry's new address becomes the global proxy in the
		// same transaction; the caller applies it.
		out, err = scanProxyPoolEntry(tx.QueryRow(`
UPDATE proxy_pool
   SET label=COALESCE($2, label), address=COALESCE($3, address),
       address_hash=COALESCE($4, address_hash), enabled=COALESCE($5, enabled),
       egress_ip=CASE WHEN $6 THEN NULL ELSE egress_ip END,
       last_check_at=CASE WHEN $6 THEN NULL ELSE last_check_at END,
       last_check_ok=CASE WHEN $6 THEN NULL ELSE last_check_ok END
 WHERE id=$1
RETURNING `+proxyPoolCols, id, label, sealed, hash, edit.Enabled, moved))
		if err == nil && moved && stored.Active {
			err = writeGlobalProxy(tx, *normalized)
		}
		return err
	})
	return out, err
}

// DeleteProxyPoolEntry removes an entry. sql.ErrNoRows when it does not
// exist, ErrProxyPoolActive when it is the active entry.
func (d *DB) DeleteProxyPoolEntry(id int64) error {
	return d.proxyPoolTx(func(tx *sql.Tx) error {
		var active bool
		if err := tx.QueryRow(`SELECT active FROM proxy_pool WHERE id=$1`, id).Scan(&active); err != nil {
			return err
		}
		if active {
			return ErrProxyPoolActive
		}
		return oneRow(tx.Exec(`DELETE FROM proxy_pool WHERE id=$1`, id))
	})
}

// ActivateProxyPoolEntry makes entry id the active one and writes its address
// as the global proxy, in one transaction. It does not apply the proxy: the
// caller does, after this commits. check validates the address of the row
// being committed; its error aborts the activation. sql.ErrNoRows when the
// entry does not exist, ErrProxyPoolDisabled when it is disabled.
func (d *DB) ActivateProxyPoolEntry(id int64, check func(address string) error) (out ProxyPoolEntry, err error) {
	err = d.proxyPoolTx(func(tx *sql.Tx) error {
		e, err := scanProxyPoolEntry(tx.QueryRow(`SELECT `+proxyPoolCols+` FROM proxy_pool WHERE id=$1`, id))
		if err != nil {
			return err
		}
		if !e.Enabled {
			return ErrProxyPoolDisabled
		}
		if err := check(e.Address); err != nil {
			return err
		}
		if _, err := tx.Exec(`UPDATE proxy_pool SET active=false WHERE active AND id<>$1`, id); err != nil {
			return err
		}
		if out, err = scanProxyPoolEntry(tx.QueryRow(`UPDATE proxy_pool SET active=true WHERE id=$1 RETURNING `+proxyPoolCols, id)); err != nil {
			return err
		}
		return writeGlobalProxy(tx, out.Address)
	})
	return out, err
}

// SetManualGlobalProxy writes a global proxy set by hand (Settings) and
// deactivates the pool, in one transaction: a value typed in is never
// attributed to a pool entry. An empty value means direct.
func (d *DB) SetManualGlobalProxy(value string) error {
	return d.proxyPoolTx(func(tx *sql.Tx) error {
		if _, err := tx.Exec(`UPDATE proxy_pool SET active=false WHERE active`); err != nil {
			return err
		}
		return writeGlobalProxy(tx, value)
	})
}

// ActiveProxyPoolEntry returns the active entry, nil when none is active.
func (d *DB) ActiveProxyPoolEntry() (*ProxyPoolEntry, error) {
	e, err := scanProxyPoolEntry(d.QueryRow(`SELECT ` + proxyPoolCols + ` FROM proxy_pool WHERE active`))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &e, nil
}

// RecordProxyPoolCheck stores the result of checking entry id, read as
// address at version (its updated_at): when it ran, whether it passed, and
// the exit IP it saw (nil: none seen, which clears the previous one, so
// egress_ip always belongs to last_check_at). sql.ErrNoRows when the entry
// does not exist, ErrProxyPoolMoved when it was written since: comparing
// the version too catches an edit away and back (A to B to A).
func (d *DB) RecordProxyPoolCheck(id int64, address string, version time.Time, ok bool, egressIP *string) (out ProxyPoolEntry, err error) {
	err = d.proxyPoolTx(func(tx *sql.Tx) error {
		stored, err := scanProxyPoolEntry(tx.QueryRow(`SELECT `+proxyPoolCols+` FROM proxy_pool WHERE id=$1`, id))
		if err != nil {
			return err
		}
		if stored.Address != address || !stored.UpdatedAt.Equal(version) {
			return ErrProxyPoolMoved
		}
		out, err = scanProxyPoolEntry(tx.QueryRow(`
UPDATE proxy_pool SET egress_ip=$2, last_check_at=now(), last_check_ok=$3
 WHERE id=$1
RETURNING `+proxyPoolCols, id, egressIP, ok))
		return err
	})
	return out, err
}

// ActiveProxyPoolEntryLabel returns the id and label of the active entry,
// ok=false when none is active. It reads no address.
func (d *DB) ActiveProxyPoolEntryLabel() (id int64, label string, ok bool, err error) {
	err = d.QueryRow(`SELECT id, label FROM proxy_pool WHERE active`).Scan(&id, &label)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, "", false, nil
	}
	return id, label, err == nil, err
}
