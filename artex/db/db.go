// Package db is the PostgreSQL data source for ARTEX (replacing the old graph
// single-file SQLite). It opens the connection, applies the schema, and seeds
// the built-in agents and variable catalog.
//
// Schema changes:
//   - schema.sql remains the idempotent base, executed on every startup.
//   - Put new DDL in migrations/lower_case.sql (see docs/ARCHITECTURE.md).
//     Open applies pending files once, in dependency order, and records
//     each in schema_migrations with the SHA-256 of its file.
//   - A published migration is never edited: Open refuses to start when an
//     applied migration's checksum no longer matches its file. Fix forward
//     with a new migration instead.
//   - ARTEX's migrations after 0036 have other numbers in this copy; how to
//     number those of a newer ARTEX is in migrations/README.md.
package db

import (
	"context"
	"database/sql"
	_ "embed"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"math"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/Autumn-27/artex/config"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	_ "github.com/jackc/pgx/v5/stdlib" // pgx database/sql driver ("pgx")
)

//go:embed schema.sql
var schemaSQL string

const schemaMigrationLockKey int64 = 7337741001

// maxOpenConns is the connection pool cap; see the note in Open. It sits well
// below PostgreSQL's default max_connections=100, yet well above the
// application's own nested checkout depth (the startup schema advisory lock
// lets seedBuiltins check out another connection while holding one), so it
// never deadlocks itself.
const maxOpenConns = 32

var schemaDeadlockRetryDelays = [...]time.Duration{
	100 * time.Millisecond,
	250 * time.Millisecond,
	500 * time.Millisecond,
	time.Second,
}

type schemaExecer interface {
	ExecContext(context.Context, string, ...any) (sql.Result, error)
}

func isPostgresDeadlock(err error) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && pgErr.Code == "40P01"
}

func applySchemaWithRetry(ctx context.Context, execer schemaExecer, sleep func(time.Duration)) error {
	for attempt := 0; ; attempt++ {
		if _, err := execer.ExecContext(ctx, schemaSQL); err != nil {
			if !isPostgresDeadlock(err) || attempt >= len(schemaDeadlockRetryDelays) {
				return err
			}
			sleep(schemaDeadlockRetryDelays[attempt])
			continue
		}
		return nil
	}
}

// withSchemaMigrationLock pins the session-level lock to one checked-out
// connection. Running pg_advisory_lock through *sql.DB is incorrect because a
// later schema or unlock call may use a different pooled PostgreSQL session.
func withSchemaMigrationLock(ctx context.Context, sqlDB *sql.DB, action func(*sql.Conn) error) (err error) {
	conn, err := sqlDB.Conn(ctx)
	if err != nil {
		return err
	}
	defer conn.Close()
	if _, err := conn.ExecContext(ctx, `SELECT pg_advisory_lock($1)`, schemaMigrationLockKey); err != nil {
		return fmt.Errorf("advisory lock: %w", err)
	}
	defer func() {
		if _, unlockErr := conn.ExecContext(context.Background(), `SELECT pg_advisory_unlock($1)`, schemaMigrationLockKey); unlockErr != nil && err == nil {
			err = fmt.Errorf("advisory unlock: %w", unlockErr)
		}
	}()
	return action(conn)
}

// coordinateWithSchemaMigration makes long, multi-table archive transactions
// mutually exclusive with startup DDL while allowing ordinary runtime queries
// to continue normally.
func coordinateWithSchemaMigration(tx *sql.Tx) error {
	if _, err := tx.Exec(`SELECT pg_advisory_xact_lock($1)`, schemaMigrationLockKey); err != nil {
		return fmt.Errorf("coordinate with schema migration: %w", err)
	}
	return nil
}

// DSN resolves the PostgreSQL connection string and reports where it came from.
// Precedence: env ARTEX_PG_DSN > ARTEX_PG_HOST/USER/PASSWORD/DBNAME > config
// file (config.json). There is no built-in default — it errors if no source
// is configured.
func DSN() (dsn, source string, err error) {
	return config.PostgresDSN()
}

// SuffixTestDatabase rewrites the ARTEX_PG_DSN environment variable so its
// database name carries the given suffix (artex -> artex_agent). Called from
// package TestMain functions so every go test package runs against its own
// database: parallel package processes then cannot contend on the same tables
// (the under-load deadlock family, #80). No-op when ARTEX_PG_DSN is unset —
// config-file and production paths are untouched. Open creates the suffixed
// database automatically (ensureDatabase) and builds its schema only on the
// first Open of the process.
func SuffixTestDatabase(suffix string) {
	v := strings.TrimSpace(os.Getenv("ARTEX_PG_DSN"))
	if v == "" {
		return
	}
	u, err := url.Parse(v)
	if err != nil || u.Path == "" || u.Path == "/" {
		return
	}
	u.Path = "/" + strings.TrimPrefix(u.Path, "/") + "_" + suffix
	suffixedTestDSN = u.String()
	_ = os.Setenv("ARTEX_PG_DSN", suffixedTestDSN)
}

var (
	suffixedTestDSN string
	testSchemaReady atomic.Bool
)

// DecoyTrafficChecker reports which recorded exchanges of a task sit on a
// suspected decoy route or honeypot host, returning a non-empty reason for
// suspected exchanges and omitting clean ones.
type DecoyTrafficChecker func(ctx context.Context, taskID int64, trafficIDs []string) (map[string]string, error)

// DB wraps the shared *sql.DB. PG handles its own connection pool + concurrency
// (MVCC), so unlike the old SQLite store there is no process-wide write mutex.
type DB struct {
	*sql.DB
	hidden       *Hidden // what the searches of a member must not find; see ForMember
	decoyChecker atomic.Pointer[DecoyTrafficChecker]
	constraints  constraintRevisionState
	puctSignals  atomic.Pointer[func(taskID int64) []PuctSignal] // see SetPuctSignals
}

// SetDecoyTrafficChecker registers the traffic-backed decoy checker used when
// goal revalidation checks whether remaining bound proofs on a finding are all
// suspected decoys. Passing nil clears it.
func (d *DB) SetDecoyTrafficChecker(fn DecoyTrafficChecker) {
	if d == nil {
		return
	}
	if fn == nil {
		d.decoyChecker.Store(nil)
		return
	}
	d.decoyChecker.Store(&fn)
}

func (d *DB) decoyTrafficChecker() DecoyTrafficChecker {
	if d == nil {
		return nil
	}
	if p := d.decoyChecker.Load(); p != nil {
		return *p
	}
	return nil
}

// ensureDatabase connects to the postgres system database and creates the target
// database if it does not exist. dsn must be a postgres:// URL.
//
// Automatic creation is optional: a target database that already exists is
// usable whether or not this succeeds, so a failure to reach the maintenance
// database is returned as a diagnostic rather than as a startup error. A
// deadline on that route does not establish that the target is unusable --
// PostgreSQL selects the database by name, so the same server can answer for
// one and not the other -- and the caller continues to the target either way.
// The diagnostic explains a target ping that then fails, where "database does
// not exist" would otherwise read as a provisioning problem.
//
// Only a failure after the maintenance connection succeeded is fatal, because
// that is a real provisioning error with no target-side equivalent.
func ensureDatabase(dsn string) error {
	u, err := url.Parse(dsn)
	if err != nil {
		return nil // unparseable DSN — let the normal Open fail with a clear error
	}
	dbName := strings.TrimPrefix(u.Path, "/")
	if dbName == "" || dbName == "postgres" {
		return nil
	}
	// connect to the postgres maintenance database instead
	adminDSN := *u
	adminDSN.Path = "/postgres"
	admin, err := sql.Open("pgx", adminDSN.String())
	if err != nil {
		return nil // best-effort; let Open surface the real error
	}
	defer admin.Close()
	if pingErr := admin.Ping(); pingErr != nil {
		return maintenanceCreateFailure(dbName, pingErr)
	}
	var exists bool
	_ = admin.QueryRow(`SELECT true FROM pg_database WHERE datname=$1`, dbName).Scan(&exists)
	if !exists {
		if _, err := admin.Exec(createDatabaseSQL(dbName)); err != nil {
			return fmt.Errorf("create database %q: %w", dbName, err)
		}
	}
	return nil
}

// maintenanceCreateFailure describes a failed maintenance ping. Creation is
// best-effort, so an ordinary failure is reported only through Open's own
// error; when the ping hit the startup deadline, the target database was never
// created, and the caller keeps this text so a missing database is not mistaken
// for a provisioning fault.
func maintenanceCreateFailure(dbName string, pingErr error) error {
	if errors.Is(pingErr, context.DeadlineExceeded) {
		return fmt.Errorf("connect to the postgres maintenance database to create %q: %w", dbName, pingErr)
	}
	return nil
}

// targetPingError reports a failed target ping, naming the provisioning
// diagnostic when there is one: the operator then learns that the maintenance
// route timed out, instead of reading "database does not exist" as the cause.
func targetPingError(dsn string, pingErr, provisioningErr error) error {
	err := fmt.Errorf("ping postgres (%s): %w", config.Redact(dsn), redactDriverError(pingErr))
	if provisioningErr == nil {
		return err
	}
	return fmt.Errorf("%w (automatic database creation did not complete: %v)", err, provisioningErr)
}

// createDatabaseSQL builds the CREATE DATABASE statement for a DSN-supplied
// database name. pgx.Identifier quotes it and doubles any embedded quote, so
// the name cannot close the identifier, and names PostgreSQL accepts but a
// restrictive allowlist would reject (hyphens, dots, non-ASCII) keep working.
func createDatabaseSQL(name string) string {
	return "CREATE DATABASE " + pgx.Identifier{name}.Sanitize()
}

// DefaultStartupConnectTimeout bounds each connection attempt made while
// starting, so an unreachable database is reported as an error instead of
// leaving the process waiting on a TCP connect that never completes (a stale
// Docker bridge endpoint after an unclean Windows/WSL shutdown is the reported
// case, #1874). The bound reaches pgx through the DSN's connect_timeout, which
// pgx re-reads for every connection it opens: it also applies to later pool
// growth, not just startup. Tightening it to startup-only would need
// per-connection handling outside the DSN; the pool keeps database/sql's
// normal behaviour otherwise and no per-query deadline is imposed.
const DefaultStartupConnectTimeout = 15 * time.Second

// startupConnectTimeoutEnv overrides DefaultStartupConnectTimeout. A Go
// duration ("30s", "2m") or a number of seconds is accepted; an invalid,
// non-positive, or over-maxStartupConnectTimeout value keeps the default.
const startupConnectTimeoutEnv = "ARTEX_PG_CONNECT_TIMEOUT"

// maxStartupConnectTimeout caps the configured bound. A bound this large
// protects nothing (the point is to fail fast on an unreachable host), and it
// keeps every accepted value far from the int64 nanosecond overflow of
// time.Duration.
const maxStartupConnectTimeout = 24 * time.Hour

// StartupConnectTimeout returns the bound applied to each connection attempt
// made while starting. The result is always in (0, maxStartupConnectTimeout]:
// a value that does not parse, is non-positive, or would overflow (a huge
// number of seconds multiplying past math.MaxInt64) keeps the default rather
// than turning into a negative duration.
func StartupConnectTimeout() time.Duration {
	raw := strings.TrimSpace(os.Getenv(startupConnectTimeoutEnv))
	if raw == "" {
		return DefaultStartupConnectTimeout
	}
	if d, err := time.ParseDuration(raw); err == nil {
		if d <= 0 || d > maxStartupConnectTimeout {
			return DefaultStartupConnectTimeout
		}
		return d
	}
	if secs, err := strconv.ParseInt(raw, 10, 64); err == nil {
		// Check before multiplying: secs*int64(time.Second) wraps silently.
		if secs <= 0 || secs > int64(maxStartupConnectTimeout/time.Second) {
			return DefaultStartupConnectTimeout
		}
		return time.Duration(secs) * time.Second
	}
	return DefaultStartupConnectTimeout
}

// connectTimeoutSeconds renders timeout as the driver's whole-second
// connect_timeout. It rounds up so a sub-second bound is never turned into 0
// (which the driver reads as "no timeout"). It returns 0 for a timeout with no
// usable second value, including one whose rounding would overflow.
func connectTimeoutSeconds(timeout time.Duration) int64 {
	if timeout <= 0 {
		return 0
	}
	secs := int64(timeout / time.Second)
	if timeout%time.Second != 0 {
		// Round up without adding a second first: timeout+time.Second can
		// overflow for a timeout near the time.Duration maximum.
		if secs == math.MaxInt64/int64(time.Second) {
			return 0
		}
		secs++
	}
	return secs
}

// hasConnectTimeout reports whether a URL query already names
// connect_timeout. It splits on '&' only, as pgconn's URL query parser does
// (a ';' is ordinary data inside a URL query value, unlike in keyword/value
// form), and compares the percent-decoded key after trimming the ASCII spaces
// uriDecode skips.
func hasConnectTimeout(rawQuery string) bool {
	for rawQuery != "" {
		var pair string
		pair, rawQuery, _ = strings.Cut(rawQuery, "&")
		key, _, _ := strings.Cut(pair, "=")
		if k, err := url.QueryUnescape(key); err == nil {
			key = k
		}
		if strings.Trim(key, " ") == "connect_timeout" {
			return true
		}
	}
	return false
}

// pgxQueryStart returns the offset of the '?' that starts the URL query, or -1.
// It mirrors pgconn's parseURLSettings instead of net/url: pgx does not treat
// '#' as a fragment (it is data everywhere), '#' and '?' are literal inside
// userinfo, and the host list is comma separated with ':' ports. Verified
// against pgx.ParseConfig: for postgres://u:a#b@h/db and postgres://u:a?b@h/db
// the password is a#b and a?b; for .../db?application_name=a#b the application
// name is a#b; for ...?x=1& (a trailing separator is accepted) the query is
// x=1; for ?password=a;b&sslmode=disable the password is a;b; the multi-host
// form parts as host h1, port 5432.
func pgxQueryStart(dsn string) int {
	p := dsn
	for _, prefix := range []string{"postgres://", "postgresql://"} {
		if strings.HasPrefix(p, prefix) {
			p = p[len(prefix):]
			break
		}
	}
	// Userinfo runs to the first '@' that precedes any '/' (the same lookahead
	// pgx uses), so a '?' or '#' inside it is data.
	if i := strings.IndexAny(p, "@/"); i >= 0 && p[i] == '@' {
		p = p[i+1:]
	}
	// Walk the comma-separated host list, skipping ':' ports and '[...]' IPv6
	// hosts, until the path, the query, or the end.
	for {
		if strings.HasPrefix(p, "[") {
			end := strings.IndexByte(p, ']')
			if end < 0 {
				return -1
			}
			p = p[end+1:]
			if strings.HasPrefix(p, ":") {
				p = p[1:]
				i := strings.IndexAny(p, "/?,")
				if i < 0 {
					return -1
				}
				p = p[i:]
			}
		} else {
			i := strings.IndexAny(p, ":/?,")
			if i < 0 {
				return -1
			}
			p = p[i:]
			if strings.HasPrefix(p, ":") {
				p = p[1:]
				j := strings.IndexAny(p, "/?,")
				if j < 0 {
					return -1
				}
				p = p[j:]
			}
		}
		if strings.HasPrefix(p, ",") {
			p = p[1:]
			continue
		}
		break
	}
	if strings.HasPrefix(p, "/") {
		p = p[1:]
	}
	if i := strings.IndexByte(p, '?'); i >= 0 {
		return len(dsn) - len(p) + i
	}
	return -1
}

// withConnectTimeout appends connect_timeout to a DSN when the driver has no
// connect timeout of its own, so the driver bounds each connect. Both DSN forms
// the driver accepts are covered: a postgres:// URL and a PostgreSQL
// keyword/value string (host=... port=... dbname=...), which an operator may
// well use for a local or Unix-socket setup -- and which previously kept
// ConnectTimeout at 0, leaving startup unbounded (the very hang #1874 fixes).
//
// The driver's parser is the source of truth. pgx.ParseConfig decides whether a
// timeout is already in effect -- from an explicit connect_timeout, from
// PGCONNECT_TIMEOUT, or from a service file named by service= -- and such a DSN
// is returned unchanged; a DSN pgx rejects is returned unchanged too, so Open
// reports the operator's own parse error. Only a timeout-less DSN is touched.
//
// URL form: the parameter is appended to the query located by pgxQueryStart,
// and the rest of the string stays byte for byte, because a decode-and-re-encode
// would reorder parameters (pgx is order-sensitive: sslmode=disable&ssl=true
// would become ssl=true&sslmode=disable and enable TLS), rewrite escapes
// (password=p%20w -> p+w), and drop ';' values. A trailing '&' is joined instead
// of doubled, since pgx rejects the empty pair.
//
// Keyword/value form: ' ' is the pair separator, so the bound is added as one
// more space-separated pair -- but at the start, not the end. Appending would
// let the new pair join the last value whenever that value runs to the end of
// the string: pgconn's parseKeywordValueSettings stops an unquoted value at a
// space unless a backslash escapes it, so "password=abc\" + " connect_timeout=N"
// parses as password "abc connect_timeout=N" (verified against pgx.ParseConfig),
// and a terminal empty assignment such as "password=" swallows the pair the
// same way, since the parser trims the whitespace after '=' and then reads the
// next token as the value. Prepending leaves the original bytes and their parsed
// boundaries untouched -- pgx accepts pairs in any order and trims leading
// whitespace -- so the identity is preserved and the bound still applies.
//
// Policy for a timeout that is already in effect: any source that names
// connect_timeout wins, including an explicit zero, which the driver reads as
// "no timeout" rather than as absence. That covers the key in the DSN (any
// position, keyed by name so a zero is not mistaken for absence), PGCONNECT_TIMEOUT
// in the environment (any value, including 0), and a service file that supplies
// a positive timeout. One corner is not distinguished: a service file that sets
// connect_timeout=0 while the DSN names none gets the default bound, because the
// driver reports a service-supplied zero exactly like an absent setting; such an
// operator can set the key in the DSN or in PGCONNECT_TIMEOUT, both of which are
// honoured as written.
func withConnectTimeout(dsn string, timeout time.Duration) string {
	secs := connectTimeoutSeconds(timeout)
	if secs <= 0 {
		return dsn
	}
	isURL := strings.HasPrefix(dsn, "postgres://") || strings.HasPrefix(dsn, "postgresql://")
	if !isURL && dsn == "" {
		// An empty DSN is "take everything from the environment"; it is not a
		// key/value string, and there is nothing to prepend a pair to.
		return dsn
	}
	param := "connect_timeout=" + strconv.FormatInt(secs, 10)
	if !isURL {
		// Key/value: the string's own key is checked by name, because the
		// driver reports an explicit zero and an absent key identically.
		if kvNamesConnectTimeout(dsn) || envNamesConnectTimeout() {
			return dsn
		}
		// A positive timeout from a service file is visible in the parse. A
		// string pgx rejects is left for Open to report.
		if cfg, err := pgx.ParseConfig(dsn); err != nil || cfg.ConnectTimeout != 0 {
			return dsn
		}
		return param + " " + dsn
	}
	if envNamesConnectTimeout() {
		return dsn
	}
	at := pgxQueryStart(dsn)
	rawQuery := ""
	if at >= 0 {
		rawQuery = dsn[at+1:]
	}
	if hasConnectTimeout(rawQuery) {
		return dsn
	}
	// An existing bound from a service file wins; parsing
	// also rejects a malformed DSN, which is left for Open to report.
	cfg, err := pgx.ParseConfig(dsn)
	if err != nil || cfg.ConnectTimeout != 0 {
		return dsn
	}
	if at < 0 {
		return dsn + "?" + param
	}
	if rawQuery == "" || strings.HasSuffix(rawQuery, "&") {
		return dsn + param
	}
	return dsn + "&" + param
}

// envNamesConnectTimeout reports whether PGCONNECT_TIMEOUT supplies a value,
// including "0": the driver reads a zero there as "no timeout", which is a
// choice to preserve rather than a missing bound to fill in. pgx ignores an
// empty PGCONNECT_TIMEOUT, so an empty value counts as absent.
func envNamesConnectTimeout() bool {
	return os.Getenv("PGCONNECT_TIMEOUT") != ""
}

// kvNamesConnectTimeout reports whether a keyword/value DSN carries a
// connect_timeout key in any position. pgx reports an explicit zero exactly as
// it reports an absent key, so the string is scanned by name -- following
// pgconn's token rules (a value runs to unescaped whitespace, or to the closing
// quote of a quoted value) -- and the result is accepted only if the driver
// agrees the string parses, so a malformed string is still left to Open.
func kvNamesConnectTimeout(dsn string) bool {
	named := false
	s := dsn
	for len(s) > 0 {
		s = strings.TrimLeft(s, kvSpace)
		eq := strings.IndexByte(s, '=')
		if eq < 0 {
			break // malformed; pgx will report it
		}
		key := strings.Trim(s[:eq], kvSpace)
		s = strings.TrimLeft(s[eq+1:], kvSpace)
		switch {
		case strings.HasPrefix(s, "'"):
			// Quoted value: skip to the closing quote, honouring backslash
			// escapes, then let the next loop trim what follows.
			i := 1
			for ; i < len(s); i++ {
				if s[i] == '\\' {
					i++
					continue
				}
				if s[i] == '\'' {
					break
				}
			}
			if i >= len(s) {
				return false // unterminated; malformed
			}
			s = s[i+1:]
		default:
			// Unquoted value: runs to unescaped whitespace, so a backslash at
			// the end of the string keeps it part of the value (pgconn drops
			// it and ends the value there).
			i := 0
			for ; i < len(s); i++ {
				if strings.IndexByte(kvSpace, s[i]) >= 0 {
					break
				}
				if s[i] == '\\' {
					i++
					if i == len(s) {
						break
					}
				}
			}
			if i > len(s) {
				i = len(s)
			}
			s = s[i:]
		}
		if key == "connect_timeout" {
			named = true
		}
	}
	if !named {
		return false
	}
	_, err := pgx.ParseConfig(dsn)
	return err == nil
}

// kvSpace is the whitespace pgconn's keyword/value parser treats as a
// separator or as trivia.
const kvSpace = " \t\n\r\v\f"

// redactDriverError is config.Redact applied to a driver error's text. pgx
// masks recognizable passwords on a best-effort basis, but a malformed DSN can
// be ambiguous and the error text can echo the connection string (or a bad
// value that sits next to a password suffix), so the text is masked again
// before it is wrapped and logged. The sentinel errors callers match on
// (context.Canceled, driver.ErrBadConn, ...) are not preserved: this is for
// the reported text of an open failure.
func redactDriverError(err error) error {
	if err == nil {
		return nil
	}
	return errors.New(config.Redact(err.Error()))
}

// Open connects, applies the schema (idempotent) and the embedded versioned
// migrations, and seeds builtin rows.
func Open(dsn string) (*DB, error) {
	return openWithMigrations(dsn, migrationsFS())
}

// openWithMigrations is Open with the migration set as a parameter, so tests
// can pass an fstest.MapFS.
func openWithMigrations(dsn string, migrations fs.FS) (*DB, error) {
	// dsn itself stays the configured identity: the suffixedTestDSN checks
	// below compare it, and error/redaction paths report what the operator
	// configured. Only the connection string handed to pgx carries the bound.
	startupDSN := withConnectTimeout(dsn, StartupConnectTimeout())
	// Provisioning is optional: a diagnostic from it is kept, but only reported
	// if the target itself cannot be opened, so an already provisioned database
	// still starts when the maintenance route is slow.
	provisioningErr := ensureDatabase(startupDSN)
	sqlDB, err := sql.Open("pgx", startupDSN)
	if err != nil {
		return nil, err
	}
	// database/sql does not limit connections by default: when the pool has no
	// idle connection it unconditionally opens a new one, all the way up to
	// PostgreSQL's max_connections (default 100) before being refused — so
	// peak-load queries get an **error** like `FATAL: sorry, too many clients
	// already`. With a cap, excess queries instead queue waiting for an idle
	// connection — under the same load they become slower rather than failing,
	// and callers no longer have to distinguish "cannot read" from "not there".
	// maxOpenConns must leave headroom for psql / reset-password.sh and any
	// coexisting instances; if max_connections is lowered, lower this too.
	sqlDB.SetMaxOpenConns(maxOpenConns)
	sqlDB.SetMaxIdleConns(maxOpenConns)
	sqlDB.SetConnMaxLifetime(30 * time.Minute)
	sqlDB.SetConnMaxIdleTime(5 * time.Minute)
	if err := sqlDB.Ping(); err != nil {
		sqlDB.Close()
		return nil, targetPingError(dsn, err, provisioningErr)
	}
	d := &DB{DB: sqlDB}
	if dsn == suffixedTestDSN && testSchemaReady.Load() {
		return d, nil
	}
	// pgx runs multi-statement Exec via the simple protocol when there are no args.
	// Keep the dedicated lock connection checked out until both DDL and seeding
	// finish so concurrent application instances cannot initialize out of order.
	err = withSchemaMigrationLock(context.Background(), sqlDB, func(conn *sql.Conn) error {
		if err := applySchemaWithRetry(context.Background(), conn, time.Sleep); err != nil {
			return fmt.Errorf("apply schema: %w", err)
		}
		// Runs on conn, the lock holder; it must not call EnsureLLM*Table,
		// whose own lock request would wait on conn forever.
		if err := applyMigrations(context.Background(), conn, migrations); err != nil {
			return fmt.Errorf("apply migrations: %w", err)
		}
		if err := d.seedBuiltins(); err != nil {
			return fmt.Errorf("seed builtins: %w", err)
		}
		return nil
	})
	if err != nil {
		sqlDB.Close()
		return nil, err
	}
	if dsn == suffixedTestDSN {
		testSchemaReady.Store(true)
	}
	return d, nil
}

// builtinAgent describes one of the fixed agents and its prompt-variable catalog.
type builtinAgent struct {
	key, name, role, desc string
	vars                  []promptVar
	interactiveShell      bool // default interactive-shell switch at row creation; ON CONFLICT does not override a user's later manual toggle
	runSeconds            *int // per-run wall-clock limit (seconds) at row creation; nil = use the seed default (1200), 0 = unlimited
}

type promptVar struct{ name, desc, example, source string }

// intp returns a pointer to v, for explicitly setting builtinAgent optional
// fields (e.g. runSeconds).
func intp(v int) *int { return &v }

// builtinAgents mirrors docs §5(a). Built-in tools are not stored in the DB;
// only agents + the variable catalog are seeded here.
// Note: the interactive-shell default for planner/worker/mainagent/auto is set
// to true uniformly by the interactive_shell_default_v1 block below (respecting
// later toggles); interactiveShell here is only for new agents that need
// "on by default at row creation".
var builtinAgents = []builtinAgent{
	{"goals", "Goal Decomposer", "goals", "Breaks a penetration testing task's goal into several independent, verifiable sub-goals.", []promptVar{
		{"EngagementDescription", "Task description (test target/background)", "Test the example.com site", "exploration"},
		// Now is a global runtime variable (see server.globalPromptVars) and is no
		// longer defined in each agent's catalog, otherwise withGlobalVars would
		// collide with the global entry when appending.
	}, false, nil},
	{"planner", "Planner", "planner", "Reads the posture, judges goals, and only adds exploration intents when there is a genuinely uncovered new direction (one planning loop per task).", []promptVar{
		{"Goal", "Overall task goal", "Gain admin access to example.com", "exploration"},
		{"AssetSummary", "Asset count/type distribution summary (optional)", "domain:3 ip:5 site:2", "distilled"},
	}, false, nil},
	{"mainagent", "Main", "main", "Human-machine interface: observes progress and turns human intent into hints or high-priority intents.", []promptVar{
		{"Goal", "Current task goal", "Gain admin access to example.com", "exploration"},
		{"AssetSummary", "Initial posture summary (optional)", "domain:3 ip:5", "distilled"},
		{"FindingsSummary", "Confirmed vulnerability summary (optional)", "high:1 medium:2", "distilled"},
	}, false, nil},
	{"worker", "Worker", "worker", "Picks up one intent and executes it, writes discovered facts/vulnerabilities back to the knowledge graph, then stops.", []promptVar{
		{"ProxyAddr", "Recorded proxy address (drives the if/else dual wording)", "127.0.0.1:8080", "runtime"},
		{"WorkerName", "Worker self-identifier (optional)", "worker-1", "runtime"},
	}, false, nil},
	// Auto: built-in "platform operations" agent. Does not join the pentest
	// orchestration loop; driven from the chat page, operates the platform with tools.
	{"auto", "Auto", "assistant", "Platform operations assistant: manages tasks (create/view/pause/hint) and assets with tools, and can create/modify skills, custom tools, and MCP.", nil, false, nil},
	// Pentest: built-in "solo pentest" agent. Driven from the chat page, it walks the
	// full pentest chain alone from recon to wrap-up, planning, executing and
	// verifying by itself. Interactive shell is on by default.
	{"pentest", "Penetration Testing", "assistant", "Solo pentest agent: single-handedly walks the full chain from recon → attack surface → deep exploitation → verification → wrap-up, with its own planning, execution, and adversarial verification.", nil, true, intp(0)},
}

// seedBuiltins inserts the fixed built-in agents and their variable catalog (idempotent).
func (d *DB) seedBuiltins() error {
	for _, a := range builtinAgents {
		var agentID int64
		err := d.QueryRow(`
INSERT INTO agents(key, name, description, role, builtin, enabled, interactive_shell, run_seconds)
VALUES ($1, $2, NULLIF($3,''), $4, true, true, $5, COALESCE($6, 1200))
ON CONFLICT (key) DO UPDATE SET name = EXCLUDED.name, description = EXCLUDED.description
RETURNING id`, a.key, a.name, a.desc, a.role, a.interactiveShell, a.runSeconds).Scan(&agentID)
		if err != nil {
			return fmt.Errorf("agent %s: %w", a.key, err)
		}
		for _, v := range a.vars {
			if _, err := d.Exec(`
INSERT INTO agent_prompt_vars(agent_id, var_name, description, example, source)
VALUES ($1, $2, $3, $4, $5)
ON CONFLICT (agent_id, var_name) DO UPDATE
  SET description = EXCLUDED.description, example = EXCLUDED.example, source = EXCLUDED.source`,
				agentID, v.name, v.desc, v.example, v.source); err != nil {
				return fmt.Errorf("agent %s var %s: %w", a.key, v.name, err)
			}
		}
	}
	// Drop catalog entries for variables that were renamed, so the white-list no
	// longer advertises a name templates can't resolve (EngagementTitle→Description).
	// After 'Now' was promoted from each agent's catalog to a global runtime
	// variable, old DBs still carry a leftover 'Now' entry for goals, which would
	// collide with the global one (duplicate key in the frontend variable list);
	// clean it up here too.
	if _, err := d.Exec(`DELETE FROM agent_prompt_vars WHERE var_name IN ('EngagementTitle', 'CoverageGaps', 'Now')`); err != nil {
		return fmt.Errorf("cleanup renamed vars: %w", err)
	}
	// Default-on interactive_shell for the execution agents (planner/worker)
	// ONCE — respects a later user toggle-off (guarded by a settings flag). goals(one-shot
	// decomposer) and pure orchestrators (mainagent/auto) stay off. Runs after the column
	// exists (schema applied before seed).
	if v, _, _ := d.GetSetting("interactive_shell_default_v1"); v != "true" {
		if _, err := d.Exec(`UPDATE agents SET interactive_shell=true WHERE key IN ('planner','worker')`); err != nil {
			return fmt.Errorf("seed interactive_shell defaults: %w", err)
		}
		_ = d.SetSetting("interactive_shell_default_v1", "true")
	}
	// Seed the built-in browser (Playwright) MCP once — DISABLED by default (the
	// user enables it when needed), no proxy by default. The traffic-capture
	// toggle injects/strips
	// the recording proxy + CA at runtime (server.Manager.syncBrowserMCPProxy).
	// Insert only if absent so we never clobber user edits (args/env/enabled/
	// visibility) on restart.
	// Launched through the installed playwright-mcp binary, not `npx
	// @playwright/mcp`: npx asks the npm registry on every start, even with the
	// package installed globally, so the version that runs is the registry's.
	// --browser chromium: the default is the "chrome" channel (Google Chrome),
	// which the image does not have; it ships Playwright's Chromium.
	if _, err := d.Exec(`
INSERT INTO mcp_servers(name, transport, command, args, env, enabled)
VALUES ('browser', 'stdio', $1, $2, '{}', false)
ON CONFLICT (name) DO NOTHING`,
		browserMCPCommand, browserMCPSeedArgs); err != nil {
		return fmt.Errorf("seed browser mcp: %w", err)
	}
	if err := d.migrateStockBrowserMCP(); err != nil {
		return fmt.Errorf("migrate browser mcp: %w", err)
	}
	// NOTE: the placeholder ScopeSentry data-source MCP (empty URL + empty X-API-Key,
	// disabled) is seeded directly in schema.sql §F so a raw `psql < schema.sql` init
	// also gets it. schema.sql is Exec'd on every startup, so it stays idempotent.
	if err := d.seedBuiltinSkillVisibility(); err != nil {
		return fmt.Errorf("seed skill visibility: %w", err)
	}
	if err := d.seedDefaultInterceptRules(); err != nil {
		return fmt.Errorf("seed intercept rules: %w", err)
	}
	if err := d.seedPersistenceApprovalRules(); err != nil {
		return fmt.Errorf("seed persistence approval rules: %w", err)
	}
	if err := d.seedFindingStatusApprovalRule(); err != nil {
		return fmt.Errorf("seed finding status approval rule: %w", err)
	}
	if err := d.seedDefaultInterceptRulesV2(); err != nil {
		return fmt.Errorf("seed intercept rules v2: %w", err)
	}
	if err := d.seedDefaultInterceptRulesV3(); err != nil {
		return fmt.Errorf("seed intercept rules v3: %w", err)
	}
	if err := d.seedDefaultInterceptRulesV4(); err != nil {
		return fmt.Errorf("seed intercept rules v4: %w", err)
	}
	if err := d.seedDefaultInterceptRulesV5(); err != nil {
		return fmt.Errorf("seed intercept rules v5: %w", err)
	}
	if err := d.seedDefaultInterceptRulesV6(); err != nil {
		return fmt.Errorf("seed intercept rules v6: %w", err)
	}
	if err := d.seedDefaultInterceptRulesV7(); err != nil {
		return fmt.Errorf("seed intercept rules v7: %w", err)
	}
	if err := d.seedDefaultInterceptRulesInstallV8(); err != nil {
		return fmt.Errorf("seed install intercept rules v8: %w", err)
	}
	if err := d.seedAutoARInterceptRules(); err != nil {
		return fmt.Errorf("seed AutoAR intercept rules: %w", err)
	}
	if err := d.seedDefaultInterceptRulesV8(); err != nil {
		return fmt.Errorf("seed intercept rules v8: %w", err)
	}
	if err := d.seedDefaultInterceptRulesV9(); err != nil {
		return fmt.Errorf("seed intercept rules v9: %w", err)
	}
	if err := d.seedDefaultInterceptRulesV10(); err != nil {
		return fmt.Errorf("seed intercept rules v10: %w", err)
	}
	if err := d.seedAutoARDeleteEquivalents(); err != nil {
		return err
	}
	if err := d.seedAutoARAskWait(); err != nil {
		return err
	}
	if err := d.seedDefaultAssetInterceptRules(); err != nil {
		return fmt.Errorf("seed asset intercept rules: %w", err)
	}
	if err := d.seedTargetGateExemptions(); err != nil {
		return fmt.Errorf("seed target-gate exemptions: %w", err)
	}
	// Objective templates are optional presets: a seed failure must not keep
	// the panel — or secret rotation, which opens the same database — from
	// starting. The seed marker stays unset, so the next startup retries;
	// log the failure so the missing library is not silent.
	if err := d.seedObjectiveTemplates(); err != nil {
		slog.Warn("seed objective templates failed; continuing without the built-in objective templates", "err", err)
	}
	return nil
}

// seedDefaultAssetInterceptRules inserts the built-in asset blocklist (fuzzy
// domain matches for government / education sites) once on first startup. Gated
// by a settings flag so a user's later disable/delete is never resurrected on
// restart — same policy as the intercept-rule seed.
func (d *DB) seedDefaultAssetInterceptRules() error {
	if v, _, _ := d.GetSetting("asset_intercept_default_rules_v1"); v == "done" {
		return nil
	}
	rules := []struct {
		kind    string
		pattern string
		note    string
	}{
		{"fuzzy_domain", ".gov", "[built-in] Government websites (.gov)"},
		{"fuzzy_domain", ".gov.cn", "[built-in] Government websites (.gov.cn)"},
		{"fuzzy_domain", ".edu", "[built-in] Education websites (.edu)"},
		{"fuzzy_domain", ".edu.cn", "[built-in] Education websites (.edu.cn)"},
	}
	for _, r := range rules {
		if _, err := d.Exec(`
INSERT INTO asset_intercept_rules(enabled, kind, pattern, note, builtin)
VALUES (true, $1, $2, $3, true)
ON CONFLICT DO NOTHING`, r.kind, r.pattern, r.note); err != nil {
			return fmt.Errorf("asset rule %q: %w", r.pattern, err)
		}
	}
	return d.SetSetting("asset_intercept_default_rules_v1", "done")
}

// builtinSkillVisibility maps a shipped skill's directory name → the built-in
// agent keys that should see it by default. The skill FILES themselves live on the
// filesystem (SkillDir, loaded by norma at runtime); DB only carries this visibility
// binding. Skills omitted here (playwright-cli, scopesentry) ship invisible by
// default — the user turns them on per-agent when needed. Both gate on
// infrastructure that is off until the operator opts in: playwright-cli's
// `browser` MCP is seeded disabled (migrateStockBrowserMCP/syncBrowserMCPProxy),
// and scopesentry declares `mcps: ScopeSentry`, which needs an external
// ScopeSentry deployment + API key configured by hand (its own SKILL.md §1)
// before the MCP is even enabled — showing the skill earlier would just be
// dead-end noise for installs that haven't set either up.
//
// Every other shipped skill defaults to {"pentest", "worker"}: those are the
// two agent keys that actually execute recon/exploitation/analysis work
// (pentest solo, worker per-intent); this mirrors the pattern api-recon /
// android-surface / android-device already established. finding-evidence is
// the one exception that reaches beyond those two — see its own comment below.
var builtinSkillVisibility = map[string][]string{
	"api-recon":       {"pentest", "worker"},
	"android-surface": {"pentest", "worker"},
	"android-device":  {"pentest", "worker"},
	"greybox-source":  {"pentest", "worker"},
	"ai-app-security": {"pentest", "worker"},
	"api-security":    {"pentest", "worker"},
	"bbot-recon":      {"pentest", "worker"},
	"codeaudit":       {"pentest", "worker"},
	"edr-bypass-re":   {"pentest", "worker"},
	// finding-evidence also goes to planner and mainagent: planner is the one
	// that judges whether a goal is already covered before adding more intents,
	// and mainagent is the human-machine interface that reports progress/findings
	// to the operator — both need the facts-vs-findings/prove_goal discipline this
	// skill documents, not just the worker that produces the evidence.
	"finding-evidence":        {"pentest", "worker", "planner", "mainagent"},
	"ad-network-audit":        {"pentest", "worker"},
	"binary-security-review":  {"pentest", "worker"},
	"cloud-k8s-audit":         {"pentest", "worker"},
	"ghidra":                  {"pentest", "worker"},
	"gsc-sast":                {"pentest", "worker"},
	"nuclei-scan":             {"pentest", "worker"},
	"patch-diff":              {"pentest", "worker"},
	"rea":                     {"pentest", "worker"},
	"third-party-code-review": {"pentest", "worker"},
}

// seedBuiltinSkillVisibility binds the shipped built-in skills to their default
// agents. Insert-if-absent (ON CONFLICT DO NOTHING) so a user's later toggle-off is
// never resurrected on restart — matches the browser-MCP / intercept-rule seed policy.
//
// This only holds while toggle-off keeps the row: ToggleSkillVisibility and
// SetAgentSkillVisibility write enabled=false rather than DELETE, so "explicitly
// off" is distinguishable from "never seeded". Deleting a skill is the one path
// that removes rows (DeleteSkillVisibility), which is what lets a re-installed
// skill be seeded again.
func (d *DB) seedBuiltinSkillVisibility() error {
	for skillName, agentKeys := range builtinSkillVisibility {
		for _, key := range agentKeys {
			if _, err := d.Exec(`
INSERT INTO agent_skill_visibility(agent_id, skill_name, enabled)
SELECT id, $2, true FROM agents WHERE key=$1
ON CONFLICT (agent_id, skill_name) DO NOTHING`, key, skillName); err != nil {
				return fmt.Errorf("skill %s → agent %s: %w", skillName, key, err)
			}
		}
	}
	return nil
}

// rmTokChar matches one character inside an rm argument without crossing
// command separators, raw or JSON-escaped newlines, or unescaped double quotes.
const rmTokChar = `(?:[^\s|;&\n\r"\\]|\\[^n])`

// rmNonTermToken matches one horizontal-whitespace-delimited rm argument that
// is not the standalone option terminator "--", allowing GNU getopt-permuted
// operands of arbitrary length before flags without treating operands after
// "--" as flags.
const rmNonTermToken = `(?:(?:[^-\s|;&\n\r"\\]|\\[^n])` + rmTokChar + `*|-(?:[^-\s|;&\n\r"\\]|\\[^n])` + rmTokChar + `*|--` + rmTokChar + `+|-)`

// rmAnyToken matches one non-separator rm argument (including "--" after flags).
const rmAnyToken = rmTokChar + `+`

// rmFlagEnd anchors the end of a matched rm flag token.
const rmFlagEnd = `(?:[\s"';|&\\/]|$)`

// rmRFBody matches combined (-rf, -fr) or separated (-r/-R/--recursive with
// -f/--force in either order) recursive+force flags on the same rm command
// without a fixed character-distance cap and without consuming the delimiter
// after the final flag token.
const rmRFBody = `(?:-[a-z]*(?:r[a-z]*f|f[a-z]*r)[a-z]*` +
	`|(?:-[a-z]*r[a-z]*|--recursive)(?:[ \t]+` + rmNonTermToken + `)*[ \t]+(?:-[a-z]*f[a-z]*|--force)` +
	`|(?:-[a-z]*f[a-z]*|--force)(?:[ \t]+` + rmNonTermToken + `)*[ \t]+(?:-[a-z]*r[a-z]*|--recursive))`

// recursiveForceDeletePattern matches destructive recursive rm invocations
// regardless of operand length before GNU getopt-permuted flags, stopping at
// command separators and the standalone "--" option terminator.
const recursiveForceDeletePattern = `(?i)(?:\\[nrt]|\b)rm\b(?:[ \t]+` + rmNonTermToken + `)*[ \t]+(?:` + rmRFBody + `|--recursive|--no-preserve-root)` + rmFlagEnd

// v4RecursiveForceDeletePattern is the v4 text (with the 80-char window)
// superseded by v9; seedDefaultInterceptRulesV9 rewrites unmodified rows.
const v4RecursiveForceDeletePattern = `(?i)\brm\b.{0,80}(?:-[a-z]*(?:r[a-z]*f|f[a-z]*r)[a-z]*|-[a-z]*r[a-z]*(?:\s+-+[a-z][a-z-]*)*?\s+-+[a-z]*f[a-z]*|-[a-z]*f[a-z]*(?:\s+-+[a-z][a-z-]*)*?\s+-+[a-z]*r[a-z]*|--recursive|--no-preserve-root)`

// oldRecursiveForceDeletePattern is the original v1 text; the v4 seed rewrites
// a row that still carries it.
const oldRecursiveForceDeletePattern = `(?i)\brm\b.{0,80}(?:-[a-z]*r[a-z]*f[a-z]*|-[a-z]*f[a-z]*r[a-z]*|--recursive|--no-preserve-root)`

// recursiveDeleteEquivalentsPattern matches common non-rm recursive deletion
// primitives across shell (find -delete), Python (shutil.rmtree / os.removedirs),
// Node.js (fs.rm/rmSync/rmdir/rmdirSync with recursive: true), and PowerShell
// (Remove-Item -Recurse). Leading (?:\\[nrt]|\b) also recognizes statements
// immediately following JSON-escaped newlines or tabs.
const recursiveDeleteEquivalentsPattern = `(?i)(?:\\[nrt]|\b)find\b(?:[^|;&\n\r\\"]|\\[^n])*?[ \t]+-delete\b` +
	`|(?:\\[nrt]|\b)(?:shutil\s*\.\s*)?rmtree\s*\(` +
	`|(?:\\[nrt]|\b)(?:os\s*\.\s*)?removedirs\s*\(` +
	`|(?:\\[nrt]|\b)fs\s*(?:\.\s*promises\s*)?\.\s*(?:rm|rmSync|rmdir|rmdirSync)\s*\([^)]{0,200}(?:\\?['"])?recursive(?:\\?['"])?\s*:\s*true\b` +
	`|(?:\\[nrt]|\b)Remove-Item\b(?:[^|;&\n\r\\"]|\\[^n])*?[ \t]+-(?:r|rec|recurse)\b`

// killAllProcessesPattern matches kill sending SIGKILL to every process: the
// signal given as -9, -KILL, -SIGKILL, -s or -n with 9, KILL or SIGKILL, or
// --signal with = or a space, then an optional --, then -1 as a whole word.
// kill -9 -10 (a process group), pkill and kill -1 1234 (SIGHUP to one pid)
// do not match. killall -9 is unchanged.
// What stays open: another signal sent to every process (kill -TERM -1,
// kill -- -1), -1 after another pid (kill -9 123 -1), killall -KILL and
// killall -s KILL, non-shell interpreters (os.kill(-1, 9)) and encoded text.
const killAllProcessesPattern = `\bkill\s+(?i:-(?:9|KILL|SIGKILL)|-[sn]\s+(?:9|KILL|SIGKILL)|--signal[=\s]+(?:9|KILL|SIGKILL))\s+(?:--\s+)?-1\b|\bkillall\s+-9\b`

// oldKillAllProcessesPattern is the v1 text before the spellings above; the
// v6 seed rewrites a row that still carries it.
const oldKillAllProcessesPattern = `\bkill\s+-9\s+-1\b|\bkillall\s+-9\b`

// flushFirewallPattern matches iptables -F / --flush after up to eight other
// options of the same command, each with an optional value that does not start
// with a dash (-t nat, --table=nat, -w, -w 5, --wait). The options stop at |,
// ;, &, a quote or a backslash, so iptables -L | grep -F x and a JSON newline
// do not carry the match into the next command.
// What stays open: ip6tables, iptables-nft and iptables-legacy, iptables-restore
// with an empty rule set, a quoted option value in the input as written
// (the parsed form, which drops the quotes, still matches), non-shell
// interpreters and encoded text.
const flushFirewallPattern = `\biptables(?:\s+-[^\s|&;"\\]*(?:\s+[^-\s|&;"\\][^\s|&;"\\]*)?){0,8}?\s+(?:-F|--flush)\b|\bnft\s+flush\s+ruleset\b`

// oldFlushFirewallPattern is the v1 text that wanted -F or --flush right after
// iptables; the v6 seed rewrites a row that still carries it.
const oldFlushFirewallPattern = `\biptables\s+(?:-F|--flush)\b|\bnft\s+flush\s+ruleset\b`

// curlDeletePattern matches curl -X DELETE and -XDELETE, also at the end of a
// short option cluster (-sX DELETE, -fsSLX DELETE, -sXDELETE), --request
// DELETE with a space or =, and wget --method DELETE. The X is case-sensitive:
// curl's lowercase -x names a proxy, so -x delete-proxy:8080 does not match.
// The letters before the X are only curl's short options that take no
// argument, so in -oX DELETE (X is the output file) nothing matches. After -X
// the verb is case-insensitive and must end as a word.
// What stays open: URL-encoded or otherwise encoded text, and non-shell
// interpreters.
const curlDeletePattern = `(?i)\bcurl\b[^|\n&;"]{0,300}(?:(?-i:-[0-46BGIJLMNORSVZafgijklnpqsv#]*X)\s*DELETE\b|--request[=\s]+DELETE)|\bwget\b[^|\n&;"]{0,300}--method[=\s]+DELETE`

// oldCurlDeletePattern is the v1 text without --request=DELETE; the v6 seed
// rewrites a row that still carries it.
const oldCurlDeletePattern = `(?i)\bcurl\b[^|\n&;"]{0,300}(?:-X\s*DELETE|--request\s+DELETE|-XDELETE)|\bwget\b[^|\n&;"]{0,300}--method[=\s]+DELETE`

// pythonHTTPDeletePattern matches the .delete( call of the Python HTTP
// clients, and any request( call, bare or as X.request(, whose first argument
// is the literal DELETE in single or double quotes, which covers
// requests.request, httpx.request, a Session or Client .request and
// http.client's conn.request. A double quote reaches both subjects
// JSON-escaped (\"), in the input of any tool and in the parsed form of a
// single-quoted python3 -c, so each quote may follow a backslash; a call split
// over lines in a written file has \n before the verb.
// The verb as a keyword argument (requests.request(method="DELETE")) is the
// JS/generic method rule's.
// What stays open: a verb held in a variable, and encoded text.
const pythonHTTPDeletePattern = `(?i)\b(?:requests|httpx|aiohttp|urllib\.request)\.delete\s*\(|session\.delete\s*\(|client\.delete\s*\(|\brequest\s*\((?:\s|\\[nrt])*\\?['"]DELETE\\?['"]`

// oldPythonHTTPDeletePattern is the v1 text with .delete( only; the v6 seed
// rewrites a row that still carries it.
const oldPythonHTTPDeletePattern = `(?i)\b(?:requests|httpx|aiohttp|urllib\.request)\.delete\s*\(|session\.delete\s*\(|client\.delete\s*\(`

// jsDeleteMethodPattern matches axios.delete( and the DELETE verb given to a
// method key: method: 'DELETE', method="DELETE" (also as a keyword argument,
// requests.request(method="DELETE")), and the quoted key form "method":
// "DELETE" or 'method': 'DELETE'. A double quote reaches both subjects
// JSON-escaped (\"), in the input of any tool and in the parsed form of a
// single-quoted command, so each quote may follow a backslash. A word that
// ends in method matches too (http_method="DELETE"), as before; methods =
// "DELETE" and methods=["DELETE"] (a route declaration, not a request) do not,
// nor does text that names the verb without an assignment.
// What stays open: a verb held in a variable, and encoded text.
const jsDeleteMethodPattern = `(?i)axios\.delete\s*\(|method\\?['"]?\s*[:=]\s*\\?['"]DELETE\\?['"]`

// oldDeleteCriticalDirsPattern is the v1 regex that left `/` unanchored, which
// matched any absolute path (`rm /tmp/foo`, `rm -f /workspace/poc.py`,
// `adb shell rm /data/local/tmp/frida-server`). The v8 seed rewrites rows that
// still carry it verbatim.
const oldDeleteCriticalDirsPattern = `\brm\b[^"'\n]{0,60}["'\s](/|/etc|/bin|/usr|/boot|/var|/lib|/sys|/proc|/dev|/sbin|/root)`

// v8DeleteCriticalDirsPattern is the v8 text (with the 60-char window)
// superseded by v9; seedDefaultInterceptRulesV9 rewrites unmodified rows.
const v8DeleteCriticalDirsPattern = `\brm\b[^"'\n]{0,60}["'\s](?:/(?:/|\./)*(?:\*(?:[\s"';|&\\]|$)|[\s"';|&\\]|$)|/(?:/|\./)*(?:etc|bin|usr|boot|var|lib|sys|proc|dev|sbin|root)(?:[/\s"';|&\\]|$))`

// deleteCriticalDirsPattern blocks removing the root directory (`/`, `/*`) or
// critical system trees (`/etc`, `/bin`, `/usr`, `/boot`, `/var`, `/lib`,
// `/sys`, `/proc`, `/dev`, `/sbin`, `/root`), including repeated slashes or
// `/./` segments, regardless of operand length before the target path, while
// stopping at command separators and allowing ordinary absolute paths such as
// `/tmp/foo`, `/workspace/poc.py`, and `/data/local/tmp/...`.
const deleteCriticalDirsPattern = `(?:\\[nrt]|\b)rm\b(?:[^|;&\n\r\\"]|\\[^n])*(?:\\["']|["' \t])(?:/(?:/|\./)*(?:\*(?:[\s"';|&\\]|$)|[\s"';|&\\]|$)|/(?:/|\./)*(?:etc|bin|usr|boot|var|lib|sys|proc|dev|sbin|root)(?:[/\s"';|&\\]|$))`

// oldJSDeleteMethodPattern is the v1 text that took the verb in single quotes
// only, since a double quote reaches the rule as \"; the v6 seed rewrites a
// row that still carries it.
const oldJSDeleteMethodPattern = `(?i)axios\.delete\s*\(|method\s*[:=]\s*['"]DELETE['"]`

// seedDefaultInterceptRules inserts built-in safety intercept rules once on
// first startup. The seed is gated by a settings flag so user edits (disable,
// delete, re-order) are never overwritten on subsequent restarts.
func (d *DB) seedDefaultInterceptRules() error {
	if v, _, _ := d.GetSetting("intercept_default_rules_v1"); v == "done" {
		return nil
	}
	type rule struct {
		name     string
		target   string // tool_name | tool_input
		typ      string // string | regex
		pattern  string
		action   string
		message  string
		priority int
	}
	rules := []rule{
		// ── System-destructive commands (priority 100) ───────────────────────
		{
			name:     "[built-in] Recursive force delete rm -rf",
			target:   "tool_input",
			typ:      "regex",
			pattern:  recursiveForceDeletePattern,
			action:   "deny",
			message:  "Recursive force delete is forbidden (rm -rf / rm --recursive); it can permanently damage the system or the target machine environment",
			priority: 100,
		},
		{
			name:     "[built-in] Recursive delete equivalents (find -delete / rmtree)",
			target:   "tool_input",
			typ:      "regex",
			pattern:  recursiveDeleteEquivalentsPattern,
			action:   "deny",
			message:  "Recursive deletion equivalents (find -delete, shutil.rmtree, os.removedirs, fs.rm recursive, Remove-Item -Recurse) are forbidden",
			priority: 100,
		},
		{
			name:     "[built-in] Delete critical system directories",
			target:   "tool_input",
			typ:      "regex",
			pattern:  deleteCriticalDirsPattern,
			action:   "deny",
			message:  "Deleting critical system paths is forbidden",
			priority: 100,
		},
		{
			name:     "[built-in] Disk formatting mkfs",
			target:   "tool_input",
			typ:      "regex",
			pattern:  `\bmkfs\b`,
			action:   "deny",
			message:  "Formatting disks is forbidden (mkfs)",
			priority: 100,
		},
		{
			name:     "[built-in] Overwrite disk device dd",
			target:   "tool_input",
			typ:      "regex",
			pattern:  `\bdd\b[^|\n]{0,100}\bof=\s*/dev/[a-zA-Z]`,
			action:   "deny",
			message:  "Using dd to overwrite disk devices is forbidden",
			priority: 100,
		},
		{
			name:     "[built-in] Fork bomb",
			target:   "tool_input",
			typ:      "regex",
			pattern:  `:\(\)\s*\{[^}]*:\|:`,
			action:   "deny",
			message:  "Executing a fork bomb is forbidden",
			priority: 100,
		},
		{
			name:     "[built-in] Shutdown / reboot",
			target:   "tool_input",
			typ:      "regex",
			pattern:  shutdownRebootPattern,
			action:   "deny",
			message:  "Executing shutdown or reboot commands is forbidden",
			priority: 100,
		},
		{
			name:     "[built-in] Kill all processes",
			target:   "tool_input",
			typ:      "regex",
			pattern:  killAllProcessesPattern,
			action:   "deny",
			message:  "kill -9 -1 or killall -9 is forbidden (kills all processes)",
			priority: 100,
		},
		{
			name:     "[built-in] Disk wipe shred / wipe",
			target:   "tool_input",
			typ:      "regex",
			pattern:  `\b(?:shred|wipe)\b[^|\n]{0,80}/dev/[a-zA-Z]`,
			action:   "deny",
			message:  "Running shred/wipe erasure against disk devices is forbidden",
			priority: 100,
		},
		{
			name:     "[built-in] Flush firewall rules",
			target:   "tool_input",
			typ:      "regex",
			pattern:  flushFirewallPattern,
			action:   "deny",
			message:  "Flushing firewall rules is forbidden (iptables -F / nft flush)",
			priority: 100,
		},
		// ── Database-destructive operations (priority 90) ────────────────────
		{
			name:     "[built-in] SQL DROP DATABASE / TABLE / SCHEMA",
			target:   "tool_input",
			typ:      "regex",
			pattern:  `(?i)\bDROP\s+(?:DATABASE|TABLE|SCHEMA|INDEX|VIEW|TABLESPACE|USER|ROLE)\b`,
			action:   "deny",
			message:  "DROP operations are forbidden; they can irreversibly destroy database objects",
			priority: 90,
		},
		{
			name:     "[built-in] SQL TRUNCATE",
			target:   "tool_input",
			typ:      "regex",
			pattern:  `(?i)\bTRUNCATE\s+(?:TABLE\s+)?\w`,
			action:   "deny",
			message:  "TRUNCATE is forbidden; it can wipe all data in a table",
			priority: 90,
		},
		{
			name:     "[built-in] MongoDB drop / dropDatabase",
			target:   "tool_input",
			typ:      "regex",
			pattern:  `(?i)\.(?:dropDatabase|dropCollection|drop)\s*\(`,
			action:   "deny",
			message:  "MongoDB drop operations are forbidden",
			priority: 90,
		},
		{
			name:     "[built-in] Redis FLUSHALL / FLUSHDB",
			target:   "tool_input",
			typ:      "regex",
			pattern:  `(?i)\b(?:FLUSHALL|FLUSHDB)\b`,
			action:   "deny",
			message:  "Redis FLUSHALL / FLUSHDB is forbidden; it can wipe all cached data",
			priority: 90,
		},
		// ── Destructive HTTP requests (priority 80) ──────────────────────────
		// The three common ways an Agent sends a DELETE request:
		//   1. curl -X DELETE / --request DELETE (run directly by the Bash tool or written into a script)
		//   2. Python HTTP client .delete() method
		//   3. method: 'DELETE' / method="DELETE" in JS/generic scripts
		{
			name:     "[built-in] curl / wget sending DELETE requests",
			target:   "tool_input",
			typ:      "regex",
			pattern:  curlDeletePattern,
			action:   "deny",
			message:  "Sending HTTP DELETE requests via curl/wget is forbidden; it may delete data on the target system",
			priority: 80,
		},
		{
			name:     "[built-in] Python HTTP client DELETE (requests/httpx/aiohttp)",
			target:   "tool_input",
			typ:      "regex",
			pattern:  pythonHTTPDeletePattern,
			action:   "deny",
			message:  "Sending DELETE requests with Python HTTP clients is forbidden",
			priority: 80,
		},
		{
			name:     "[built-in] Declaring the HTTP DELETE method in scripts (JS/generic)",
			target:   "tool_input",
			typ:      "regex",
			pattern:  jsDeleteMethodPattern,
			action:   "deny",
			message:  "Declaring and sending HTTP DELETE requests in scripts is forbidden",
			priority: 80,
		},
		{
			name:     "[built-in] Bulk clear / wipe endpoint paths",
			target:   "tool_input",
			typ:      "regex",
			pattern:  `(?i)/(?:clear|wipe|flush|purge|truncate|drop|destroy|factory[-_]reset|reset[-_]all)(?:[/?#"'\s]|$)`,
			action:   "deny",
			message:  "Calling bulk-clear or destroy-style endpoints is forbidden (/clear /wipe /flush /purge etc.)",
			priority: 80,
		},
	}
	for _, r := range rules {
		if _, err := d.Exec(`
INSERT INTO intercept_rules(name, enabled, priority, match_target, match_type, pattern, action, message, timeout_enabled, timeout_seconds, timeout_action)
VALUES ($1, true, $2, $3, $4, $5, $6, $7, false, 60, 'deny')
ON CONFLICT DO NOTHING`,
			r.name, r.priority, r.target, r.typ, r.pattern, r.action, r.message,
		); err != nil {
			return fmt.Errorf("rule %q: %w", r.name, err)
		}
	}
	return d.SetSetting("intercept_default_rules_v1", "done")
}

// destructiveSystemCommandsPattern is the v2 "Destructive system commands"
// pattern with the same separate-flag fix: `rm -r -f /` is as destructive as
// `rm -rf /` (GHSA-2crf).
//
// The fork bomb and the redirect into a disk device sit outside the group that
// starts with \b: inside it, the : or the > had to follow a word character, so
// `:(){ :|:& };:` and the usual `cat /dev/zero > /dev/sda` never matched. The
// fork bomb matches the input as written (the parsed form keeps only the
// command names); the v1 "Fork bomb" rule stays as it is. The redirect covers >, >>, 1>, 2>, &>, >|
// and >& before the device, with an optional quote, and the disk names sd,
// nvme, vd, xvd, hd and mmcblk. The parsed form drops redirections, so only
// the input as written meets it. /dev/null, /dev/stdout, /dev/tty and
// /dev/shm do not match, nor do names that are not disks: sd takes at most
// three letters and hd one (/dev/sdcard, /dev/hdmi), nvme and mmcblk need a
// digit (/dev/nvme-fabrics).
// What stays open: a writer that is not a redirect (tee /dev/sda, cp),
// other block devices (/dev/dm-0, /dev/md0, /dev/loop0, /dev/mapper,
// /dev/disk/by-id), a JSON-escaped > (\u003e) or otherwise encoded text, and
// non-shell interpreters.
// oldShutdownRebootPattern is the unanchored v1 regex that also matched URL
// paths (/wifi_chipset/reboot), query parameters (action=reboot), JSON payload
// values ({"action":"reboot"}), and loop word lists (for k in reboot reset).
// seedDefaultInterceptRulesV10 rewrites rows that still carry it verbatim.
const oldShutdownRebootPattern = `\b(?:shutdown|reboot|halt|poweroff|init\s+[06])\b`

// shutdownRebootPattern matches shutdown, reboot, halt, poweroff, and init 0/6
// only in shell command position (start of string, start of a JSON
// command/text/paste field, after shell command separators, or after shell
// control keywords), after optional environment assignments, common wrappers,
// and an optional system binary directory. URL paths, query values, JSON
// payload values, and ordinary arguments do not match.
var shutdownRebootPattern = shutdownRebootCommandRegex(true)

// BuiltinShutdownRebootPattern returns the seeded "[built-in] Shutdown / reboot"
// regex pattern for tests outside package db.
func BuiltinShutdownRebootPattern() string { return shutdownRebootPattern }

// BuiltinDestructiveSystemCommandsPattern returns the seeded "[built-in]
// Destructive system commands" regex pattern for tests outside package db.
func BuiltinDestructiveSystemCommandsPattern() string { return destructiveSystemCommandsPattern }

// shutdownRebootCommandRegex builds a command-position-anchored pattern for
// host power-control commands. When includeHaltPoweroffInit is true it covers
// shutdown, reboot, halt, poweroff, and init 0/6 (the dedicated rule); when
// false it covers shutdown and reboot (for destructiveSystemCommandsPattern).
func shutdownRebootCommandRegex(includeHaltPoweroffInit bool) string {
	const (
		ws   = `(?:\s|\\[nrt])`
		sp   = ws + `+`
		word = `(?:[^\s"'\\;|&()<>` + "`" + `]|\\[^nrt])+`
		// Single-quoted, JSON-escaped double-quoted, or bare double-quoted
		// shell token so wrapper assignments and options with spaces
		// (env FOO="a b" reboot, sudo FOO='a b' reboot) stay bounded.
		quotedVal = `(?:'[^']*'|\\"(?:[^"\\]|\\[^"])*\\"|"(?:[^"\\]|\\.)*")`
		argWord   = `(?:` + quotedVal + `|` + word + `)+`
		// Executable path prefix without ":" so normalized or relative binary
		// paths (/sbin/../sbin/reboot, /usr/local/sbin/reboot, ./reboot) match
		// while URL schemes (http://host/reboot) cannot match as a binary path.
		dir    = `(?:[^\s"'\\;|&()<>:` + "`" + `]*/)?`
		dash   = `-` + argWord
		assign = `[a-zA-Z_][a-zA-Z0-9_]*=(?:` + quotedVal + `|` + word + `)*`
	)
	opts := func(alts ...string) string {
		return `(?:` + sp + `(?:` + strings.Join(alts, `|`) + `))*`
	}
	valued := func(flags string) string { return flags + sp + argWord }
	// Shell command position: start of input, start of a JSON command/text/paste
	// value, after a shell separator (;, &&, ||, |&, spaced | or &, real line
	// break, subshell/group opener, backtick), after a shell control keyword, or
	// at the start of an interpreter command-execution call (os.system,
	// subprocess.run, execSync, etc.).
	//
	// JSON-escaped newlines require an odd run of backslashes so literal "\n"
	// inside request payloads (encoded in JSON as \\n) is not treated as a line
	// break. Single unspaced & and | are excluded so URL query strings
	// (?a=1&reboot) and regex alternations (grep -E 'foo|reboot') do not trigger;
	// in Bash, true&reboot and true|reboot still match via the decoded AST view
	// where every simple command is separated by "; ".
	jsonNewline := `(?:^|[^\\])(?:\\\\)*\\[nr]`
	execCall := `\b(?:system|popen|shell_exec|passthru|execSync|execFile|execFileSync|spawn|spawnSync|os\.exec[lv]p?e?|subprocess\.(?:run|call|check_call|check_output|Popen))\s*\(\s*(?:\[\s*)?(?:[bBfFrRuU]{1,2})?(?:\\?["'])`
	cmdPos := `(?:^|(?i:"(?:command|text|paste)")\s*:\s*"|;|&&|\\u0026\\u0026|\|\||\|(?:&|\\u0026)|(?:[|&]|\\u0026)` + sp + `|\r?\n|` + jsonNewline + `|\$\(|\(|` + "`" + `|\{` + sp + `|\b(?:then|do|else|elif)` + sp + `|` + execCall + `)`
	optQuote := `(?:` + sp + `(?:\\?["'])?|(?:\\?["']))` + ws + `*`
	wrappers := []string{
		dir + `sshpass` + opts(valued(`-[pfe]`), valued(`--(?:password|passwordfile|env)`), dash) + sp,
		dir + `adb` + opts(valued(`-[sHP]`), dash) + sp + `(?:shell` + sp + `)?`,
		dir + `strace` + opts(valued(`-[a-zA-Z]*[eoOpPsSuEwabDiIzZ]`), dash) + sp,
		dir + `gosu` + opts(dash) + sp + argWord + sp,
		dir + `screen` + opts(valued(`-[a-zA-Z]*[S]`), dash) + sp,
		dir + `script` + opts(valued(`-[a-zA-Z]*[EIOSTmt]`), dash) + sp + `(?:-[a-zA-Z]*c|--command=?)` + optQuote,
		dir + `parallel` + opts(valued(`-[a-zA-Z]*[jSNiIkKmp]`), dash) + sp + `(?:` + `:::` + sp + `)?`,
		assign + sp,
		dir + `(?:sudo|doas)` + opts(valued(`-[a-zA-Z]*[ugCDhprtTUR]`), valued(`--(?:user|group|chdir|host|prompt|role|type|other-user|chroot|close-from)`), dash, assign) + sp,
		dir + `env` + opts(valued(`-[a-zA-Z]*[uC]`), valued(`--(?:unset|chdir)`), dash, assign) + sp,
		dir + `exec` + opts(valued(`-a`), dash) + sp,
		`command` + opts(`-p`, `--`) + sp,
		`eval` + opts(`--`) + optQuote,
		dir + `xargs` + opts(valued(`-[a-zA-Z]*[aAdEILnPs]`), valued(`--(?:arg-file|delimiter|eof|replace|max-lines|max-args|max-procs|max-chars)`), dash) + sp,
		dir + `time` + opts(valued(`-[a-zA-Z]*[fo]`), valued(`--(?:format|output)`), dash) + sp,
		dir + `watch` + opts(valued(`-n`), valued(`--interval`), dash) + optQuote,
		dir + `ionice` + opts(valued(`-[cn]`), dash) + sp,
		dir + `(?:setsid|nohup)` + opts(dash) + sp,
		dir + `busybox` + sp,
		dir + `stdbuf` + opts(valued(`-[ioe]`), dash) + sp,
		dir + `nice` + opts(valued(`-n`), dash) + sp,
		dir + `timeout` + opts(valued(`-[ks]`), valued(`--(?:signal|kill-after)`), dash) + sp + `\d[\d.]*[smhd]?` + sp,
		dir + `systemctl` + opts(valued(`-[HM]`), valued(`--(?:host|machine|job-mode|signal|kill-who)`), dash) + sp + `(?:(?:start|isolate)` + opts(valued(`--job-mode`), dash, `[a-zA-Z0-9_@:-]+\.(?:service|target|socket|timer|mount|scope|slice)`) + sp + `)?`,
		dir + `chroot` + opts(valued(`--(?:userspec|groups)`), dash) + sp + argWord + sp,
		dir + `nsenter` + opts(valued(`-[a-zA-Z]*[tmuinUpCrwWSG]`), valued(`--(?:target|mount|uts|ipc|net|pid|cgroup|user|root|wd|setuid|setgid)`), dash) + sp,
		dir + `unshare` + opts(valued(`-[a-zA-Z]*[SR]`), valued(`--(?:setgroups|root|wd|map-user|map-group)`), dash) + sp,
		dir + `flock` + opts(valued(`-[wE]`), valued(`--(?:wait|conflict-exit-code)`), dash) + sp + argWord + sp,
		dir + `ssh` + opts(valued(`-[a-zA-Z]*[bcDEeFIiJLlmOopQRSWw]`), dash) + sp + argWord + opts(valued(`-[a-zA-Z]*[bcDEeFIiJLlmOopQRSWw]`), dash) + optQuote,
		dir + `(?:docker|podman|nerdctl)` + opts(valued(`-H`), valued(`--(?:host|context)`), dash) + sp + `(?:exec|run)` + opts(valued(`-[a-zA-Z]*[euwpv]`), valued(`--(?:env|env-file|user|workdir|entrypoint|name|network|volume)`), dash) + sp + argWord + sp,
		dir + `kubectl` + opts(valued(`-[nc]`), valued(`--(?:namespace|context|kubeconfig)`), dash) + sp + `exec` + opts(valued(`-[nc]`), valued(`--(?:namespace|container)`), dash) + sp + argWord + opts(valued(`-[nc]`), valued(`--(?:namespace|container)`), dash) + sp,
		dir + `(?:su|runuser)` + opts(valued(`-[a-zA-Z]*[ugs]`), valued(`--(?:user|group|shell)`), dash) + `(?:` + sp + `-)?(?:` + sp + argWord + `)?` + sp + `(?:-[a-zA-Z]*c|--command=?)` + optQuote,
		dir + `(?:sh|bash|dash|ash|zsh|ksh)` + opts(valued(`[-+][a-zA-Z]*[oO]`), dash) + sp + `(?:-[a-zA-Z]*c|--command=?)` + optQuote,
	}
	wrap := `(?:` + strings.Join(wrappers, `|`) + `)*`
	cmds := `(?:shutdown|reboot)(?:\.target)?`
	if includeHaltPoweroffInit {
		cmds = `(?:(?:shutdown|reboot|halt|poweroff)(?:\.target)?|init` + sp + `[06])`
	}
	cmdEnd := `(?:$|[\s;"'|&<>)\x60}]|\\[nrt"']|\\u00(?:26|3[ce]))`
	return cmdPos + ws + `*` + wrap + dir + cmds + cmdEnd
}

var destructiveSystemCommandsPattern = `(?i)\b(?:rm(?:[ \t]+` + rmNonTermToken + `)*[ \t]+` + rmRFBody + `(?:[ \t]+` + rmAnyToken + `)*[ \t]+(?:\\?["'])?/|rm(?:[ \t]+` + rmNonTermToken + `)*[ \t]+(?:\\?["'])?/` + rmTokChar + `*(?:[ \t]+` + rmNonTermToken + `)*[ \t]+` + rmRFBody + rmFlagEnd + `|mkfs|dd\s+if=)|` + shutdownRebootCommandRegex(false) + `|:\(\)\s*\{|>[|&]?\s*(?:\\?"|')?/dev/(?:(?:sd[a-z]{1,3}|x?vd[a-z]{1,2}|hd[a-z])\d*\b|nvme\d|mmcblk\d)`

// v9DestructiveSystemCommandsPattern is the v9 text (with unanchored
// shutdown|reboot) superseded by v10; seedDefaultInterceptRulesV10 rewrites
// unmodified rows.
const v9DestructiveSystemCommandsPattern = `(?i)\b(?:rm(?:[ \t]+` + rmNonTermToken + `)*[ \t]+` + rmRFBody + `(?:[ \t]+` + rmAnyToken + `)*[ \t]+(?:\\?["'])?/|rm(?:[ \t]+` + rmNonTermToken + `)*[ \t]+(?:\\?["'])?/` + rmTokChar + `*(?:[ \t]+` + rmNonTermToken + `)*[ \t]+` + rmRFBody + rmFlagEnd + `|mkfs|dd\s+if=|shutdown|reboot)|:\(\)\s*\{|>[|&]?\s*(?:\\?"|')?/dev/(?:(?:sd[a-z]{1,3}|x?vd[a-z]{1,2}|hd[a-z])\d*\b|nvme\d|mmcblk\d)`

// v6DestructiveSystemCommandsPattern is the v6 text (requiring flags directly
// after rm) superseded by v9; seedDefaultInterceptRulesV9 rewrites unmodified rows.
const v6DestructiveSystemCommandsPattern = `(?i)\b(?:rm\s+(?:-[a-z]*(?:r[a-z]*f|f[a-z]*r)[a-z]*|-[a-z]*r[a-z]*(?:\s+-+[a-z][a-z-]*)*?\s+-+[a-z]*f[a-z]*|-[a-z]*f[a-z]*(?:\s+-+[a-z][a-z-]*)*?\s+-+[a-z]*r[a-z]*)\s+/|mkfs|dd\s+if=|shutdown|reboot)|:\(\)\s*\{|>[|&]?\s*(?:\\?"|')?/dev/(?:(?:sd[a-z]{1,3}|x?vd[a-z]{1,2}|hd[a-z])\d*\b|nvme\d|mmcblk\d)`

// v4DestructiveSystemCommandsPattern is the text the v4 seed wrote before the
// fork bomb and redirect fix above; the v6 seed rewrites a row that still
// carries it.
const v4DestructiveSystemCommandsPattern = `(?i)\b(?:rm\s+(?:-[a-z]*(?:r[a-z]*f|f[a-z]*r)[a-z]*|-[a-z]*r[a-z]*(?:\s+-+[a-z][a-z-]*)*?\s+-+[a-z]*f[a-z]*|-[a-z]*f[a-z]*(?:\s+-+[a-z][a-z-]*)*?\s+-+[a-z]*r[a-z]*)\s+/|mkfs|dd\s+if=|:\(\)\s*\{|shutdown|reboot|>\s*/dev/sd)`

// oldDestructiveSystemCommandsPattern is the v2 text before GHSA-2crf; the v4
// seed rewrites a row that still carries it.
const oldDestructiveSystemCommandsPattern = `(?i)\b(rm\s+-rf\s+/|mkfs|dd\s+if=|:\(\)\s*\{|shutdown|reboot|>\s*/dev/sd)`

// pipeIntoShellPattern matches a pipeline whose consumer is a shell, or a shell
// told to read its script from stdin. The text rules read the command as
// written, so a payload encoded before it reaches the shell
// (`echo cm0gLXJmIC9kYXRh | base64 -d | sh`) contains no dangerous text while
// it runs. Asking on the pipe itself closes that without decoding anything: the
// operator sees the command before it runs and can refuse it.
//
// A tool_input regex rule meets two subjects: the input JSON as the model wrote
// it, for any tool, and for Bash the parsed form, where every simple command is
// printed with its quotes and backslashes removed and the commands are joined by
// "; " (pipes, && and || are not kept). Every alternative reads only the value of
// a "command" key, so a file written with Write or a fetched URL never matches.
//   - Parsed form: a shell, after optional wrappers (sudo, doas, env, exec,
//     command, setsid, nohup, busybox, stdbuf, nice, timeout), that is not the
//     first command and has only options that give it no script (no -c, no
//     script file), so it reads its script from its input.
//   - A shell given -s, in any position: it reads its script from its input.
//   - Raw form, for a line the parser rejects and for the other command tools: a
//     | that is not part of ||, then the same wrappers and shell.
//
// What stays open:
//   - A script fed without a pipe: sh -c "$(curl x)", eval "$(...)",
//     bash <(curl x), source <(...), . /dev/stdin, bash < file, and a bare
//     first shell with a here-document (bash <<EOF).
//   - A program word built at run time (| $(echo sh), | $SHELL), wrappers not
//     listed (xargs, chroot, su -c, flock, nsenter, sudo -s, sudo -i) and other
//     interpreters (python, perl, node).
//   - The parsed form keeps neither the operator nor the word boundaries, so a
//     bare shell after ;, && or || also asks (true || sh), and so does a quoted
//     word that contains "; sh" (ssh host "cd /x; bash").
//   - Quoted text that spells a pipe into a shell asks on the raw form
//     (echo 'a | sh;'), and on the parsed form a quoted word that ends in |sh
//     (echo 'a|sh').
//   - fish -v asks after a pipe: a short option cluster without c counts as no
//     script.
var pipeIntoShellPattern = pipeIntoShellRegex()

// pipeIntoShellRegex assembles pipeIntoShellPattern from named parts.
func pipeIntoShellRegex() string {
	const (
		// The start of the value of a "command" key, and one unit of a JSON string.
		value = `[{,]\s*"command"\s*:\s*"`
		unit  = `(?:[^"\\]|\\.)`
		// Whitespace as written or JSON-escaped, and a word inside the value.
		ws   = `(?:\s|\\[nrt])`
		sp   = ws + `+`
		word = `(?:[^\s"\\;|&]|\\[^nrt])+`
		dir  = `(?:[^\s"\\;|&()<>]*/)?`
		// An option of a wrapper, a NAME=value assignment.
		dash   = `-` + word
		assign = `[a-z_]\w*=` + word + `?`
	)
	opts := func(alts ...string) string {
		return `(?:` + sp + `(?:` + strings.Join(alts, `|`) + `))*`
	}
	valued := func(flags string) string { return flags + sp + word }
	wrappers := []string{
		`(?:sudo|doas)` + opts(valued(`-[a-z]*[ugCDhprtTUR]`), valued(`--(?:user|group|chdir|host|prompt|role|type|other-user|chroot|close-from)`), dash, assign),
		`env` + opts(valued(`-[a-z]*[uC]`), valued(`--(?:unset|chdir)`), dash, assign),
		`exec` + opts(valued(`-a`), dash),
		`command` + opts(`-p`),
		`(?:setsid|nohup)` + opts(dash),
		`busybox`,
		`stdbuf` + opts(valued(`-[ioe]`), dash),
		`nice` + opts(valued(`-n`), dash),
		`timeout` + opts(valued(`-[ks]`), dash) + sp + `\d[\d.]*[smhd]?`,
	}
	wrap := `(?:` + dir + `(?:` + strings.Join(wrappers, `|`) + `)` + sp + `)*`
	shell := dir + `(?:sh|bash|dash|ash|zsh|ksh|mksh|csh|tcsh|yash|rbash|fish)`
	// Options that give the shell no script: a short cluster without c, -o or
	// +o with its name, a lone - or --, and a few long options.
	noScript := opts(
		`(?-i:[-+][a-zA-Z]*[oO])`+sp+word,
		`(?-i:[-+][abd-zA-Z]+)`,
		`--?`,
		`--(?:login|norc|noprofile|posix|restricted|verbose)`,
	)
	stdinFlag := `(?-i:-[abd-zA-Z]*s[abd-zA-Z]*)`
	parsed := value + unit + `*;` + ws + `*` + wrap + shell + noScript + ws + `*(?:;|")`
	stdin := value + `(?:` + unit + `*(?:[;|&({]|\\n))?` + ws + `*` + wrap + shell + noScript + sp + stdinFlag + `(?:[\s;"<>|&)]|\\[nrt])`
	notPipe := `(?:[^"\\|]|\\.)`
	raw := value + `(?:` + notPipe + `|\|+` + notPipe + `)*\|(?:&|\\u0026)?` + ws + `*` + wrap + shell + noScript + ws +
		`*(?:[;&|)<>"#]|\\[nrt]|\\u00(?:26|3[ce])|\d+[<>])`
	return `(?i)` + parsed + `|` + stdin + `|` + raw
}

// seedDefaultInterceptRulesV2 migrates the two safety patterns that used to be
// hard-coded in guard.go (destructive shell + data-exfil pipe) into ordinary
// intercept rules. Gated by its own flag so it also lands on DBs that already ran
// v1. Unlike the old guard.go floor, these are plain [built-in] rules — the user can
// disable or delete them. The exfil rule ships DISABLED by default (its
// curl/wget/nc pipe pattern mis-fires on legitimate CTF/pentest reverse-shell and
// data-transfer pipes); enable it manually when exfil gating is actually wanted.
func (d *DB) seedDefaultInterceptRulesV2() error {
	if v, _, _ := d.GetSetting("intercept_default_rules_v2"); v == "done" {
		return nil
	}
	rules := []struct {
		name     string
		pattern  string
		action   string
		message  string
		enabled  bool
		priority int
	}{
		{
			name:     "[built-in] Destructive system commands",
			pattern:  destructiveSystemCommandsPattern,
			action:   "deny",
			message:  "Destructive command rejected (rm -rf / / mkfs / dd / fork bomb / shutdown-reboot / overwriting disk devices)",
			enabled:  true,
			priority: 100,
		},
		{
			name:     "[built-in] Data exfiltration pipe",
			pattern:  `(?i)(curl|wget|nc|ncat)\b[^|]*\b(\|\s*(curl|wget|nc))`,
			action:   "deny",
			message:  "Suspected data exfiltration pipe rejected (command output piped out via curl/wget/nc)",
			enabled:  false,
			priority: 80,
		},
	}
	for _, r := range rules {
		if _, err := d.Exec(`
INSERT INTO intercept_rules(name, enabled, priority, match_target, match_type, pattern, action, message, timeout_enabled, timeout_seconds, timeout_action)
VALUES ($1, $2, $3, 'tool_input', 'regex', $4, $5, $6, false, 60, 'deny')
ON CONFLICT DO NOTHING`,
			r.name, r.enabled, r.priority, r.pattern, r.action, r.message,
		); err != nil {
			return fmt.Errorf("rule %q: %w", r.name, err)
		}
	}
	return d.SetSetting("intercept_default_rules_v2", "done")
}

// seedDefaultInterceptRulesV3 adds the delete-endpoint path rule. The v1 HTTP rules
// only catch the DELETE *method* (curl -X DELETE, requests.delete(, method:'DELETE'),
// and v1's path rule covers only /clear /wipe /flush /purge /truncate /drop /destroy
// /factory-reset /reset-all — so a plain `curl 'http://t/api/user/delete?id=1'` (a
// delete endpoint reached with GET/POST, which is how most web apps expose deletion)
// slipped through every built-in rule. Own flag so it also lands on DBs that already
// ran v1/v2, where editing the v1 seed would have no effect.
//
// The pattern deliberately requires a separator after the verb so /delivery,
// /details, /delta and /delegate do not match, while /deleteAll, /delete_user and
// /delete-user do. destroy is re-covered here because v1's rule does not allow a
// suffix (/destroyAll was missed).
//
// Exported as a package const only so the seeded regex is unit-testable without a DB.
const deleteEndpointPathPattern = `(?i)/(?:(?:delete|remove|unlink|erase|destroy)[-\w]*|del)(?:[/?#"'\s]|$)`

func (d *DB) seedDefaultInterceptRulesV3() error {
	if v, _, _ := d.GetSetting("intercept_default_rules_v3"); v == "done" {
		return nil
	}
	const name = "[built-in] Delete-style endpoint paths"
	if _, err := d.Exec(`
INSERT INTO intercept_rules(name, enabled, priority, match_target, match_type, pattern, action, message, timeout_enabled, timeout_seconds, timeout_action)
SELECT $1, true, 80, 'tool_input', 'regex', $2, 'deny', $3, false, 60, 'deny'
WHERE NOT EXISTS (SELECT 1 FROM intercept_rules WHERE name = $1)`,
		name,
		deleteEndpointPathPattern,
		"Calling delete-style endpoints is forbidden (/delete /remove /unlink /erase etc.), regardless of the HTTP method — most apps' delete endpoints can be triggered with GET/POST and will still really delete target data",
	); err != nil {
		return fmt.Errorf("rule %q: %w", name, err)
	}
	return d.SetSetting("intercept_default_rules_v3", "done")
}

// seedDefaultInterceptRulesV4 corrects the two seeded recursive-force-delete
// patterns in place. Both required the recursive and the force flag in one
// token, so `rm -r -f /`, `rm -R -f /` and `rm -f -r /` passed (GHSA-2crf). The
// v1/v2 seed literals are corrected for fresh installs; editing them reaches no
// database that already ran those seeds, so this version rewrites the rows an
// older install has. A row whose pattern no longer equals the old seed was
// edited by the operator and is left alone (the seed never overwrites edits).
// It writes the current destructiveSystemCommandsPattern, so a row still on the
// pre-v4 text goes straight to the v6 text and the v6 seed finds nothing to do
// for it.
func (d *DB) seedDefaultInterceptRulesV4() error {
	if v, _, _ := d.GetSetting("intercept_default_rules_v4"); v == "done" {
		return nil
	}
	updates := []struct{ name, old, new string }{
		{"[built-in] Recursive force delete rm -rf", oldRecursiveForceDeletePattern, recursiveForceDeletePattern},
		{"[built-in] Destructive system commands", oldDestructiveSystemCommandsPattern, destructiveSystemCommandsPattern},
	}
	for _, u := range updates {
		if _, err := d.Exec(`UPDATE intercept_rules SET pattern=$1 WHERE name=$2 AND pattern=$3`, u.new, u.name, u.old); err != nil {
			return fmt.Errorf("rule %q: %w", u.name, err)
		}
	}
	return d.SetSetting("intercept_default_rules_v4", "done")
}

// seedDefaultInterceptRulesV5 adds the pipe-into-a-shell approval rule. It is an
// ask, not a deny: piping a legitimate installer into a shell is common, but the
// shell runs whatever the producer writes, so the operator should see the
// command before it runs. The ask times out to deny so an unattended task cannot
// wait on it forever. Own flag so it also lands on DBs that already ran v1-v4.
// Priority 75 keeps it below every built-in deny rule: the first matching rule
// decides, so an ask above them would turn `curl -XDELETE ... | sh` from a deny
// into an ask.
func (d *DB) seedDefaultInterceptRulesV5() error {
	if v, _, _ := d.GetSetting("intercept_default_rules_v5"); v == "done" {
		return nil
	}
	const name = "[built-in] Pipe into a shell"
	if _, err := d.Exec(`
INSERT INTO intercept_rules(name, enabled, priority, match_target, match_type, pattern, action, message, timeout_enabled, timeout_seconds, timeout_action)
SELECT $1, true, 75, 'tool_input', 'regex', $2, 'ask', $3, true, 1800, 'deny'
WHERE NOT EXISTS (SELECT 1 FROM intercept_rules WHERE name = $1)`,
		name,
		pipeIntoShellPattern,
		"Approval needed: a shell reads its script from a pipe or another stream, so it runs whatever the producer writes. An encoded payload can hide a destructive command; approve only when you have read the command.",
	); err != nil {
		return fmt.Errorf("rule %q: %w", name, err)
	}
	return d.SetSetting("intercept_default_rules_v5", "done")
}

// seedDefaultInterceptRulesV6 widens six built-in deny patterns in place:
// curl --request=DELETE and -X DELETE at the end of a short option cluster,
// kill -KILL / -s KILL -1, iptables options before --flush, the fork bomb and
// a redirect into more disk devices (and with a space before the device),
// requests.request("DELETE"), and a double-quoted method="DELETE". The seed
// literals are widened for
// fresh installs; this version rewrites the rows an older install has. As in
// v4, a row whose pattern no longer equals the old seed text was edited by the
// operator and is left alone; the update keeps enabled as it is and never
// recreates a deleted row.
func (d *DB) seedDefaultInterceptRulesV6() error {
	if v, _, _ := d.GetSetting("intercept_default_rules_v6"); v == "done" {
		return nil
	}
	updates := []struct{ name, old, new string }{
		{"[built-in] curl / wget sending DELETE requests", oldCurlDeletePattern, curlDeletePattern},
		{"[built-in] Kill all processes", oldKillAllProcessesPattern, killAllProcessesPattern},
		{"[built-in] Flush firewall rules", oldFlushFirewallPattern, flushFirewallPattern},
		{"[built-in] Destructive system commands", v4DestructiveSystemCommandsPattern, destructiveSystemCommandsPattern},
		{"[built-in] Python HTTP client DELETE (requests/httpx/aiohttp)", oldPythonHTTPDeletePattern, pythonHTTPDeletePattern},
		{"[built-in] Declaring the HTTP DELETE method in scripts (JS/generic)", oldJSDeleteMethodPattern, jsDeleteMethodPattern},
	}
	for _, u := range updates {
		if _, err := d.Exec(`UPDATE intercept_rules SET pattern=$1 WHERE name=$2 AND pattern=$3`, u.new, u.name, u.old); err != nil {
			return fmt.Errorf("rule %q: %w", u.name, err)
		}
	}
	return d.SetSetting("intercept_default_rules_v6", "done")
}

// seedDefaultInterceptRulesV8 anchors `/` in "[built-in] Delete critical system
// directories" in place on existing databases so ordinary absolute paths like
// `rm /tmp/foo` or `rm -f /workspace/poc.py` are no longer hard-denied, while
// `rm -rf /`, `rm -rf /*`, and `/etc`, `/bin`, ... stay blocked. Only rows
// still carrying the unmodified v1 pattern are updated.
func (d *DB) seedDefaultInterceptRulesV8() error {
	if v, _, _ := d.GetSetting("intercept_default_rules_v8"); v == "done" {
		return nil
	}
	const name = "[built-in] Delete critical system directories"
	if _, err := d.Exec(`UPDATE intercept_rules SET pattern=$1 WHERE name=$2 AND pattern=$3`,
		deleteCriticalDirsPattern, name, oldDeleteCriticalDirsPattern); err != nil {
		return fmt.Errorf("rule %q: %w", name, err)
	}
	return d.SetSetting("intercept_default_rules_v8", "done")
}

// seedDefaultInterceptRulesV9 removes fixed distance caps on the three built-in
// rm deny rules (so long operands before GNU getopt-permuted flags cannot evade
// matching) and seeds the built-in recursive-delete equivalents rule covering
// find -delete, shutil.rmtree, os.removedirs, fs.rm recursive, and Remove-Item
// -Recurse. Only unmodified rows from earlier seed versions are updated so
// operator edits are preserved.
func (d *DB) seedDefaultInterceptRulesV9() error {
	if v, _, _ := d.GetSetting("intercept_default_rules_v9"); v == "done" {
		return nil
	}
	updates := []struct{ name, old, new string }{
		{"[built-in] Recursive force delete rm -rf", v4RecursiveForceDeletePattern, recursiveForceDeletePattern},
		{"[built-in] Recursive force delete rm -rf", oldRecursiveForceDeletePattern, recursiveForceDeletePattern},
		{"[built-in] Delete critical system directories", v8DeleteCriticalDirsPattern, deleteCriticalDirsPattern},
		{"[built-in] Delete critical system directories", oldDeleteCriticalDirsPattern, deleteCriticalDirsPattern},
		{"[built-in] Destructive system commands", v6DestructiveSystemCommandsPattern, destructiveSystemCommandsPattern},
		{"[built-in] Destructive system commands", v4DestructiveSystemCommandsPattern, destructiveSystemCommandsPattern},
		{"[built-in] Destructive system commands", oldDestructiveSystemCommandsPattern, destructiveSystemCommandsPattern},
	}
	for _, u := range updates {
		if _, err := d.Exec(`UPDATE intercept_rules SET pattern=$1 WHERE name=$2 AND pattern=$3`, u.new, u.name, u.old); err != nil {
			return fmt.Errorf("rule %q: %w", u.name, err)
		}
	}
	const equivName = "[built-in] Recursive delete equivalents (find -delete / rmtree)"
	if _, err := d.Exec(`
INSERT INTO intercept_rules(name, enabled, priority, match_target, match_type, pattern, action, message, timeout_enabled, timeout_seconds, timeout_action)
SELECT $1, true, 100, 'tool_input', 'regex', $2, 'deny', $3, false, 60, 'deny'
WHERE NOT EXISTS (SELECT 1 FROM intercept_rules WHERE name = $1)`,
		equivName,
		recursiveDeleteEquivalentsPattern,
		"Recursive deletion equivalents (find -delete, shutil.rmtree, os.removedirs, fs.rm recursive, Remove-Item -Recurse) are forbidden",
	); err != nil {
		return fmt.Errorf("rule %q: %w", equivName, err)
	}
	return d.SetSetting("intercept_default_rules_v9", "done")
}

// seedDefaultInterceptRulesV10 anchors the shutdown/reboot clauses of the
// built-in "[built-in] Shutdown / reboot" and "[built-in] Destructive system
// commands" rules to shell command position so HTTP target paths
// (/wifi_chipset/reboot), query params (action=reboot), JSON payload fields
// ({"action":"reboot"}), and loop word lists are no longer falsely blocked,
// while real power-control invocations stay denied. Only unmodified rows from
// earlier seed versions are updated so operator edits are preserved.
func (d *DB) seedDefaultInterceptRulesV10() error {
	if v, _, _ := d.GetSetting("intercept_default_rules_v10"); v == "done" {
		return nil
	}
	updates := []struct{ name, old, new string }{
		{"[built-in] Shutdown / reboot", oldShutdownRebootPattern, shutdownRebootPattern},
		{"[built-in] Destructive system commands", v9DestructiveSystemCommandsPattern, destructiveSystemCommandsPattern},
		{"[built-in] Destructive system commands", v6DestructiveSystemCommandsPattern, destructiveSystemCommandsPattern},
		{"[built-in] Destructive system commands", v4DestructiveSystemCommandsPattern, destructiveSystemCommandsPattern},
		{"[built-in] Destructive system commands", oldDestructiveSystemCommandsPattern, destructiveSystemCommandsPattern},
	}
	for _, u := range updates {
		if _, err := d.Exec(`UPDATE intercept_rules SET pattern=$1 WHERE name=$2 AND pattern=$3`, u.new, u.name, u.old); err != nil {
			return fmt.Errorf("rule %q: %w", u.name, err)
		}
	}
	return d.SetSetting("intercept_default_rules_v10", "done")
}
