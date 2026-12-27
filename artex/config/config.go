// Package config loads runtime configuration from a JSON file, with environment
// variables taking precedence where supported.
package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// Database is the PostgreSQL connection config. Either set DSN directly, or set
// the component fields and a DSN is assembled from them.
type Database struct {
	DSN      string `json:"dsn"`
	Host     string `json:"host"`
	Port     int    `json:"port"`
	User     string `json:"user"`
	Password string `json:"password"`
	DBName   string `json:"dbname"`
	SSLMode  string `json:"sslmode"`
}

// Config is the on-disk config file shape.
type Config struct {
	Database       Database       `json:"database"`
	SkillDir       string         `json:"skill_dir"`
	TaskUserAgents TaskUserAgents `json:"task_user_agents,omitempty"`
}

// BaseDir is the directory that anchors all runtime artifacts (config.json and
// the data/ store). It is the directory the running binary lives in, so a
// distributed executable keeps its files next to itself on any OS (Windows,
// Linux, …) regardless of the working directory it is launched from.
//
// When launched via `go run`, the binary is throwaway: it sits either in a temp
// build dir (cache miss → fresh link) OR straight inside the Go build cache
// (cache hit → run from $GOCACHE/.../...-d). We detect both and fall back to the
// current working directory so dev artifacts (data/, transcripts) and config
// resolve against the project dir, not the throwaway binary's location.
func BaseDir() string {
	exe, err := os.Executable()
	if err != nil {
		return "."
	}
	dir := filepath.Dir(exe)
	if isGoRunDir(dir) {
		return "." // throwaway `go run` binary → use CWD
	}
	return dir
}

// KeyDir holds jwt.key and secret.key: ARTEX_JWT_KEY_DIR (the Docker image points
// it at the /app/keys volume) or, for a local start, keys/ under the base dir.
// Never the browsable data dir.
//
// The server chmods the key dir to 0700. The base dir holds the artex binary that
// the Bash shim runs as the unprivileged executor, so a key dir equal to the base
// dir locks the executor out of that binary and the isolation self-test fails at
// startup. An install whose keys already sit in the base dir (jwt.key or
// secret.key there) keeps that location: moving secret.key would leave the stored
// secrets unreadable.
func KeyDir() string {
	dir := strings.TrimSpace(os.Getenv("ARTEX_JWT_KEY_DIR"))
	if dir == "" {
		dir = defaultKeyDir(BaseDir())
	}
	if abs, err := filepath.Abs(dir); err == nil {
		dir = abs
	}
	return dir
}

// defaultKeyDir returns base when a key file already exists there (an install
// from before keys/ was the default), otherwise base/keys.
func defaultKeyDir(base string) string {
	for _, name := range []string{"jwt.key", "secret.key"} {
		if _, err := os.Lstat(filepath.Join(base, name)); err == nil {
			return base
		}
	}
	return filepath.Join(base, "keys")
}

// isGoRunDir reports whether dir is where `go run` parked its executable: under
// the system temp dir (cache miss), or anywhere inside a Go build cache
// (…/go-build/…, the cache-hit case — NOT under os.TempDir(), which is why the
// old temp-only check failed intermittently). In both cases the binary is
// throwaway, so config/data must resolve against the CWD.
func isGoRunDir(dir string) bool {
	if tmp := os.TempDir(); tmp != "" {
		if rel, err := filepath.Rel(tmp, dir); err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			return true
		}
	}
	return slices.Contains(strings.Split(filepath.ToSlash(dir), "/"), "go-build")
}

// Path returns the config file path. Resolution order:
//  1. env ARTEX_CONFIG (explicit override)
//  2. ./config.json in the current working directory (running from the project
//     dir — robust no matter where `go run` placed the temp/cached binary)
//  3. config.json next to the executable (a distributed binary keeps it beside)
//
// The first existing file wins. If none exist, the CWD path is returned so the
// "not found" message points at the project dir the user most likely expected.
func Path() string {
	if v := strings.TrimSpace(os.Getenv("ARTEX_CONFIG")); v != "" {
		return v
	}
	var candidates []string
	if cwd, err := os.Getwd(); err == nil {
		candidates = append(candidates, filepath.Join(cwd, "config.json"))
	}
	candidates = append(candidates, filepath.Join(BaseDir(), "config.json"))
	for _, c := range candidates {
		if _, err := os.Stat(c); err == nil {
			return c
		}
	}
	return candidates[0]
}

// Load reads and parses the config file. A missing file yields a zero Config (so
// callers fall back to defaults). A file that exists but cannot be read or parsed
// is an error: ignoring it would run with defaults the operator did not choose.
func Load() (Config, error) {
	path := Path()
	b, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return Config{}, nil
	}
	if err != nil {
		return Config{}, fmt.Errorf("read config file %s: %w", path, err)
	}
	var disk struct {
		Config
		LegacyTaskUserAgents json.RawMessage `json:"assessment_identification"`
	}
	if err := json.Unmarshal(b, &disk); err != nil {
		return Config{}, fmt.Errorf("parse config file %s: %w", path, err)
	}
	if disk.LegacyTaskUserAgents != nil {
		return Config{}, fmt.Errorf("parse config file %s: assessment_identification was replaced by task_user_agents. Move each task entry to task_user_agents with its origins list", path)
	}
	return disk.Config, nil
}

// SkillDir returns the skill root directory with precedence:
//
//	env ARTEX_SKILL_DIR  >  config file (skill_dir)  >  BaseDir()/skills
//
// The directory is created if it does not exist.
func SkillDir() (string, error) {
	var d string
	if v := strings.TrimSpace(os.Getenv("ARTEX_SKILL_DIR")); v != "" {
		d = v
	} else {
		c, err := Load()
		if err != nil {
			return "", err
		}
		if v := strings.TrimSpace(c.SkillDir); v != "" {
			d = v
		} else {
			d = filepath.Join(BaseDir(), "skills")
		}
	}
	if err := os.MkdirAll(d, 0o755); err != nil {
		return "", fmt.Errorf("create skill directory %s: %w", d, err)
	}
	return d, nil
}

// PostgresDSN resolves the connection string with precedence:
//
//	env ARTEX_PG_DSN
//	  >  env ARTEX_PG_HOST / ARTEX_PG_PORT / ARTEX_PG_USER / ARTEX_PG_PASSWORD /
//	     ARTEX_PG_DBNAME / ARTEX_PG_SSLMODE
//	  >  config file (database.dsn, or assembled from fields)
//
// The component variables are how Docker Compose passes a password that contains
// URL-special characters: the password stays a raw environment value, and
// buildDSN percent-encodes it. An explicit ARTEX_PG_DSN is returned unchanged,
// so a value that was already assembled by something else is not rewritten.
//
// There is NO built-in fallback: when neither source supplies a database config,
// it returns an error naming the config path it inspected, so startup fails loudly
// instead of silently connecting to a wrong default. source describes where the
// DSN came from (for startup logging).
func PostgresDSN() (dsn, source string, err error) {
	if v := strings.TrimSpace(os.Getenv("ARTEX_PG_DSN")); v != "" {
		return v, "environment variable ARTEX_PG_DSN", nil
	}
	if d, ok, err := postgresDSNFromEnv(); ok || err != nil {
		return d, "environment variables ARTEX_PG_HOST/USER/PASSWORD/DBNAME", err
	}
	c, err := Load()
	if err != nil {
		return "", "", err
	}
	db := c.Database
	if d := strings.TrimSpace(db.DSN); d != "" {
		return d, "config file " + Path() + " (database.dsn)", nil
	}
	if db.Host != "" || db.DBName != "" || db.User != "" {
		if db.Port < 0 || db.Port > 65535 {
			return "", "", fmt.Errorf("config file %s: database.port %d is not a TCP port", Path(), db.Port)
		}
		return db.buildDSN(), "config file " + Path() + " (database fields)", nil
	}
	return "", "", fmt.Errorf("no database config found: ARTEX_PG_DSN is not set, ARTEX_PG_HOST/USER/PASSWORD/DBNAME are not set, and config file %s provides no database (dsn or host/user/dbname). Create the config file or set the environment variable and retry", Path())
}

// postgresDSNFromEnv assembles a URL from the component environment variables.
// ok is false when none of them is set. The password is not trimmed: a space is
// a legal character and is the case docker-compose used to break.
func postgresDSNFromEnv() (dsn string, ok bool, err error) {
	host := strings.TrimSpace(os.Getenv("ARTEX_PG_HOST"))
	user := strings.TrimSpace(os.Getenv("ARTEX_PG_USER"))
	password := os.Getenv("ARTEX_PG_PASSWORD")
	dbname := strings.TrimSpace(os.Getenv("ARTEX_PG_DBNAME"))
	portStr := strings.TrimSpace(os.Getenv("ARTEX_PG_PORT"))
	ssl := strings.TrimSpace(os.Getenv("ARTEX_PG_SSLMODE"))
	if host == "" && user == "" && password == "" && dbname == "" && portStr == "" && ssl == "" {
		return "", false, nil
	}
	port := 0
	if portStr != "" {
		n, convErr := strconv.Atoi(portStr)
		if convErr != nil || n <= 0 || n > 65535 {
			return "", true, fmt.Errorf("ARTEX_PG_PORT %q is not a TCP port", portStr)
		}
		port = n
	}
	return Database{
		Host: host, Port: port, User: user, Password: password, DBName: dbname, SSLMode: ssl,
	}.buildDSN(), true, nil
}

func (d Database) buildDSN() string {
	host := d.Host
	if host == "" {
		host = "127.0.0.1"
	}
	// A bare IPv6 address needs brackets in a URL authority; JoinHostPort adds
	// them, so drop any the operator already typed.
	host = strings.TrimSuffix(strings.TrimPrefix(host, "["), "]")
	port := d.Port
	if port == 0 {
		port = 5432
	}
	ssl := d.SSLMode
	if ssl == "" {
		ssl = "disable"
	}
	u := url.URL{
		Scheme: "postgres",
		Host:   net.JoinHostPort(host, strconv.Itoa(port)),
		Path:   "/" + d.DBName,
	}
	if d.User != "" {
		if d.Password != "" {
			u.User = url.UserPassword(d.User, d.Password)
		} else {
			u.User = url.User(d.User)
		}
	}
	u.RawQuery = url.Values{"sslmode": {ssl}}.Encode()
	return u.String()
}

// isASCIIWord reports whether c matches regex \w ([A-Za-z0-9_]).
func isASCIIWord(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_'
}

// hasNonASCII reports whether s holds a byte outside ASCII.
func hasNonASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= 0x80 {
			return true
		}
	}
	return false
}

// libpqPassword is the regexp keyword matcher. Unicode case folding can change a
// keyword's byte length (U+017F folds to s, the Kelvin sign K to k), which the
// byte scanner below cannot model, so any input holding a non-ASCII byte uses it.
var libpqPassword = regexp.MustCompile(`(?i)\b((?:ssl|pg)?password|passwd|auth)\s*=\s*`)

// findLibpqPassword locates the next occurrence of
// (?i)\b((?:ssl|pg)?password|passwd|auth)\s*=\s* in s, returning
// (start, keyEnd, valStart, ok). ASCII input takes the byte scanner; a
// non-ASCII byte falls back to the regexp for the reason above.
func findLibpqPassword(s string) (start, keyEnd, valStart int, ok bool) {
	if hasNonASCII(s) {
		loc := libpqPassword.FindStringSubmatchIndex(s)
		if loc == nil {
			return 0, 0, 0, false
		}
		return loc[0], loc[3], loc[1], true
	}
	const minKeyLen = len("auth")
	for i := 0; i+minKeyLen <= len(s); i++ {
		if i > 0 && isASCIIWord(s[i-1]) {
			continue
		}
		kStart := i
		kEnd := i
		switch s[i] {
		case 'a', 'A':
			if i+4 <= len(s) && strings.EqualFold(s[i:i+4], "auth") {
				kEnd = i + 4
			}
		case 'p', 'P':
			switch {
			case i+10 <= len(s) && strings.EqualFold(s[i:i+10], "pgpassword"):
				kEnd = i + 10
			case i+8 <= len(s) && strings.EqualFold(s[i:i+8], "password"):
				kEnd = i + 8
			case i+6 <= len(s) && strings.EqualFold(s[i:i+6], "passwd"):
				kEnd = i + 6
			}
		case 's', 'S':
			if i+11 <= len(s) && strings.EqualFold(s[i:i+11], "sslpassword") {
				kEnd = i + 11
			}
		}
		if kEnd == kStart {
			continue
		}
		j := kEnd
		for j < len(s) && (s[j] == ' ' || s[j] == '\t' || s[j] == '\r' || s[j] == '\n' || s[j] == '\f') {
			j++
		}
		if j >= len(s) || s[j] != '=' {
			continue
		}
		j++
		for j < len(s) && (s[j] == ' ' || s[j] == '\t' || s[j] == '\r' || s[j] == '\n' || s[j] == '\f') {
			j++
		}
		return kStart, kEnd, j, true
	}
	return 0, 0, 0, false
}

// isDSNSecretParam reports whether a URL query or fragment parameter carries a
// secret.
func isDSNSecretParam(key string) bool {
	if hasNonASCII(key) {
		// Unicode case folding can change the byte length of a word (the Kelvin
		// sign K folds to k), so the length switch below cannot decide.
		key = strings.ToLower(key)
	}
	switch len(key) {
	case 4:
		return strings.EqualFold(key, "auth")
	case 5:
		return strings.EqualFold(key, "token")
	case 6:
		return strings.EqualFold(key, "apikey") || strings.EqualFold(key, "secret") || strings.EqualFold(key, "passwd")
	case 7:
		return strings.EqualFold(key, "api_key") || strings.EqualFold(key, "api-key")
	case 8:
		return strings.EqualFold(key, "password") || strings.EqualFold(key, "id_token")
	case 10:
		return strings.EqualFold(key, "auth_token") || strings.EqualFold(key, "auth-token") || strings.EqualFold(key, "pgpassword")
	case 11:
		return strings.EqualFold(key, "sslpassword")
	case 12:
		return strings.EqualFold(key, "access_token") || strings.EqualFold(key, "access-token")
	case 13:
		return strings.EqualFold(key, "refresh_token") || strings.EqualFold(key, "client_secret") || strings.EqualFold(key, "client-secret")
	default:
		return false
	}
}

// redactKeywordPasswords consumes escaped characters as part of the password,
// including escaped whitespace and quotes. An unterminated quoted value consumes
// the rest of the input: malformed configuration must not reveal its secret.
func redactKeywordPasswords(dsn string) string {
	start, keyEnd, i, ok := findLibpqPassword(dsn)
	if !ok {
		return dsn
	}
	var out strings.Builder
	out.Grow(len(dsn))
	for {
		out.WriteString(dsn[:start])
		key := dsn[start:keyEnd]
		if hasNonASCII(key) {
			// Keep the spelling: a Unicode keyword's byte length does not say
			// which keyword it is.
			out.WriteString(strings.ToLower(key) + "=****")
		} else {
			switch keyEnd - start {
			case len("pgpassword"):
				out.WriteString("pgpassword=****")
			case len("sslpassword"):
				out.WriteString("sslpassword=****")
			case len("passwd"):
				out.WriteString("passwd=****")
			case len("auth"):
				out.WriteString("auth=****")
			default:
				out.WriteString("password=****")
			}
		}
		var quote byte
		if i < len(dsn) && (dsn[i] == '\'' || dsn[i] == '"') {
			quote = dsn[i]
			i++
		}
		for i < len(dsn) {
			c := dsn[i]
			if c == '\\' {
				i++
				if i < len(dsn) {
					i++
				}
				continue
			}
			if quote != 0 {
				i++
				if c == quote {
					break
				}
			} else {
				if c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == '\v' || c == '\f' {
					break
				}
				i++
			}
		}
		dsn = dsn[i:]
		start, keyEnd, i, ok = findLibpqPassword(dsn)
		if !ok {
			out.WriteString(dsn)
			return out.String()
		}
	}
}

// hasSplitUserinfoPassword reports whether a raw '@' landed outside the
// userinfo, in Path, RawQuery or Fragment, where url.Parse puts it when a
// password contains an unencoded '#', '/' or '?'. Any such '@' fails closed: a
// split password cannot be told apart from a harmless '@' in a query value.
func hasSplitUserinfoPassword(u *url.URL) bool {
	return strings.IndexByte(u.Fragment, '@') >= 0 ||
		strings.IndexByte(u.Path, '@') >= 0 ||
		strings.IndexByte(u.RawQuery, '@') >= 0
}

// redactParams masks the values of the secret parameters of an escaped
// k=v&k=v list, with & or ; as the separator and the original separators kept.
// A key that does not decode is taken as a secret.
func redactParams(raw string) string {
	out, _ := redactParamsMatch(raw)
	return out
}

// redactParamsMatch is redactParams and whether a secret key was seen. The
// caller needs the second value: a value that is already "****" leaves the
// output unchanged, so a comparison of input and output cannot tell a masked
// secret from one that was never there.
func redactParamsMatch(raw string) (string, bool) {
	var out strings.Builder
	out.Grow(len(raw))
	start := 0
	matched := false
	for i := 0; i <= len(raw); i++ {
		if i < len(raw) && raw[i] != '&' && raw[i] != ';' {
			continue
		}
		p := raw[start:i]
		key, _, _ := strings.Cut(p, "=")
		if k, err := url.QueryUnescape(key); err != nil || isDSNSecretParam(k) {
			out.WriteString(key + "=****")
			matched = true
		} else {
			out.WriteString(p)
		}
		if i < len(raw) {
			out.WriteByte(raw[i])
		}
		start = i + 1
	}
	return out.String(), matched
}

// redactFragment masks the secret parameters of a fragment. When the query
// already carried a secret, the fragment may be the tail of its value: a '#' in
// a password is not encoded in a real DSN, so the URL parser splits the rest of
// the password into the fragment, where it cannot be told from a real fragment.
// Such a fragment is masked whole rather than printed.
func redactFragment(queryHasSecret bool, fragment string) string {
	if queryHasSecret {
		return "****"
	}
	return redactParams(fragment)
}

// Redact is a log-safe view of a PostgreSQL DSN, or of another URL. It masks
// URL userinfo passwords, a userinfo without a password (a token in the user
// part cannot be told apart from a user name), secret query and fragment
// values (`password`, `sslpassword`, `token`, `api_key`, `access_token`,
// etc.), and libpq `password=` and `sslpassword=` keywords and their
// `pgpassword`, `passwd` and `auth` spellings, in any letter case.
// Unrecognised input still runs the userinfo and keyword masks so a parse
// failure cannot print the secret.
func Redact(dsn string) string {
	if dsn == "" {
		return dsn
	}
	if u, err := url.Parse(dsn); err == nil && u.Scheme != "" {
		if u.Opaque != "" {
			return u.Scheme + ":[redacted]"
		}
		if hasSplitUserinfoPassword(u) {
			return u.Scheme + "://[redacted]"
		}
		if u.User != nil {
			if _, hasPw := u.User.Password(); hasPw {
				u.User = url.UserPassword(u.User.Username(), "****")
			} else if u.User.Username() != "" {
				u.User = url.User("****")
			}
		}
		fragment := u.EscapedFragment()
		u.Fragment, u.RawFragment = "", ""
		maskedSecret := false
		if u.RawQuery != "" {
			q, qerr := url.ParseQuery(u.RawQuery)
			if qerr != nil {
				return u.Scheme + "://[redacted]"
			}
			for k := range q {
				if isDSNSecretParam(k) {
					q[k] = []string{"****"}
					maskedSecret = true
				}
			}
			if maskedSecret {
				u.RawQuery = q.Encode()
			}
		}
		if fragment != "" {
			return u.String() + "#" + redactFragment(maskedSecret, fragment)
		}
		return u.String()
	}
	trimmed := strings.TrimSpace(dsn)
	if len(trimmed) >= len("postgres://") && (strings.EqualFold(trimmed[:len("postgres://")], "postgres://") ||
		(len(trimmed) >= len("postgresql://") && strings.EqualFold(trimmed[:len("postgresql://")], "postgresql://"))) {
		// Fail closed: a malformed URL (e.g. raw '%' in password or bad port) may
		// carry user:pass@ that keyword=value redaction will not match.
		return "postgres://[redacted]"
	}
	// A URL whose password has an unencoded # / ? or % (or whose host/path is
	// malformed) does not parse; mask userinfo in the authority, fail closed if
	// an ambiguous '@' appears after '/', '?' or '#' (indistinguishable from a
	// split userinfo password), and redact query and fragment parameters before
	// falling back to keyword redaction.
	if i := strings.Index(dsn, "://"); i >= 0 {
		authEnd := len(dsn)
		if end := strings.IndexAny(dsn[i+3:], "/?#"); end >= 0 {
			authEnd = i + 3 + end
		}
		if strings.IndexByte(dsn[authEnd:], '@') >= 0 {
			// Any '@' after '/', '?' or '#' may terminate a split password or a
			// trailing URL with credentials and cannot be told from a harmless
			// '@' in the path, query or fragment. Keep text before the scheme
			// with its keyword secrets masked.
			return redactKeywordPasswords(strings.TrimSpace(dsn[:i]) + "://[redacted]")
		}
		tailStart := i + 3
		if at := strings.LastIndexByte(dsn[:authEnd], '@'); at > i {
			if c := strings.IndexByte(dsn[i+3:at], ':'); c >= 0 {
				dsn = dsn[:i+3+c+1] + "****" + dsn[at:]
				tailStart = i + 3 + c + 1 + len("****") + 1
			} else {
				dsn = dsn[:i+3] + "****" + dsn[at:]
				tailStart = i + 3 + len("****") + 1
			}
		}
		prefix, tail := dsn[:tailStart], dsn[tailStart:]
		beforeFrag, frag, hasFrag := strings.Cut(tail, "#")
		base, query, hasQuery := strings.Cut(beforeFrag, "?")
		var b strings.Builder
		b.WriteString(prefix)
		b.WriteString(base)
		queryHasSecret := false
		if hasQuery {
			redacted, matched := redactParamsMatch(query)
			queryHasSecret = matched
			b.WriteByte('?')
			b.WriteString(redacted)
		}
		if hasFrag {
			b.WriteByte('#')
			b.WriteString(redactFragment(queryHasSecret, frag))
		}
		dsn = b.String()
	}
	return redactKeywordPasswords(dsn)
}
