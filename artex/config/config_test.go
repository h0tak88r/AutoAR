package config

import (
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func clearPGComponentEnv(t *testing.T) {
	t.Helper()
	for _, k := range []string{
		"ARTEX_PG_HOST", "ARTEX_PG_PORT", "ARTEX_PG_USER", "ARTEX_PG_PASSWORD",
		"ARTEX_PG_DBNAME", "ARTEX_PG_SSLMODE",
	} {
		t.Setenv(k, "")
	}
}

func TestPostgresDSNPrecedence(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.json")
	os.WriteFile(cfgPath, []byte(`{"database":{"host":"10.1.2.3","port":6000,"user":"u","password":"p","dbname":"d","sslmode":"require"}}`), 0o644)
	t.Setenv("ARTEX_CONFIG", cfgPath)
	clearPGComponentEnv(t)

	// no env DSN → built from config file fields
	t.Setenv("ARTEX_PG_DSN", "")
	got, _, err := PostgresDSN()
	want := "postgres://u:p@10.1.2.3:6000/d?sslmode=require"
	if err != nil || got != want {
		t.Fatalf("from file: got %q err %v want %q", got, err, want)
	}

	// env wins over config file
	t.Setenv("ARTEX_PG_DSN", "postgres://envwins/x")
	if got, _, err := PostgresDSN(); err != nil || got != "postgres://envwins/x" {
		t.Fatalf("env should win, got %q err %v", got, err)
	}

	// no env, no file → error (no built-in default)
	t.Setenv("ARTEX_PG_DSN", "")
	t.Setenv("ARTEX_CONFIG", filepath.Join(dir, "nope.json"))
	if got, _, err := PostgresDSN(); err == nil {
		t.Fatalf("missing config should error, got %q", got)
	}

	// full dsn in config file is used verbatim
	os.WriteFile(cfgPath, []byte(`{"database":{"dsn":"postgres://full/dsn"}}`), 0o644)
	t.Setenv("ARTEX_CONFIG", cfgPath)
	if got, _, err := PostgresDSN(); err != nil || got != "postgres://full/dsn" {
		t.Fatalf("file dsn verbatim, got %q err %v", got, err)
	}
}

func TestPostgresDSNEncodesComponentPassword(t *testing.T) {
	clearPGComponentEnv(t)
	t.Setenv("ARTEX_PG_DSN", "")
	t.Setenv("ARTEX_CONFIG", filepath.Join(t.TempDir(), "nope.json"))
	const password = "p/ss w@rd?#%"
	t.Setenv("ARTEX_PG_HOST", "postgres")
	t.Setenv("ARTEX_PG_PORT", "5432")
	t.Setenv("ARTEX_PG_USER", "artex")
	t.Setenv("ARTEX_PG_PASSWORD", password)
	t.Setenv("ARTEX_PG_DBNAME", "artex")
	t.Setenv("ARTEX_PG_SSLMODE", "disable")

	got, source, err := PostgresDSN()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(source, "ARTEX_PG_HOST") {
		t.Fatalf("source %q", source)
	}
	u, err := url.Parse(got)
	if err != nil {
		t.Fatalf("parse %q: %v", got, err)
	}
	pw, ok := u.User.Password()
	if !ok || pw != password || u.User.Username() != "artex" || u.Host != "postgres:5432" || u.Path != "/artex" {
		t.Fatalf("dsn %q decoded user=%q password=%q ok=%v host=%q path=%q", got, u.User.Username(), pw, ok, u.Host, u.Path)
	}
	if u.Query().Get("sslmode") != "disable" {
		t.Fatalf("sslmode %q", u.RawQuery)
	}
	if strings.Contains(got, password) {
		t.Fatalf("password left raw in %q", got)
	}

	// An explicit URL is not rewritten, even when the component password is set.
	t.Setenv("ARTEX_PG_DSN", "postgres://already/set")
	if got, _, err = PostgresDSN(); err != nil || got != "postgres://already/set" {
		t.Fatalf("explicit DSN got %q err %v", got, err)
	}

	t.Setenv("ARTEX_PG_DSN", "")
	t.Setenv("ARTEX_PG_PORT", "nope")
	if _, _, err = PostgresDSN(); err == nil || !strings.Contains(err.Error(), "ARTEX_PG_PORT") {
		t.Fatalf("bad port: %v", err)
	}
}

// A config file that exists but is not valid JSON must fail loudly, not run with
// defaults (or report "no database config") as if the file were absent.
func TestRedactMasksEveryDSNPasswordForm(t *testing.T) {
	cases := []struct{ in, secret string }{
		{"postgres://u:secret@localhost:5432/d?sslmode=require", "secret"},
		{"postgresql://localhost/d?password=secret&sslmode=require", "secret"},
		{"host=localhost user=u password=secret dbname=d", "secret"},
		{"host=localhost password='p a ss' dbname=d", "p a ss"},
		{"not a dsn password=stillsecret", "stillsecret"},
		// A password with an unencoded # / ? or % makes url.Parse fail.
		{"postgres://u:pa#ss@localhost:5432/d?sslmode=disable", "pa#ss"},
		{"postgres://u:pa/ss@localhost/d", "pa/ss"},
		{"postgresql://u:50%off@localhost/d", "50%off"},
		{"postgres://u:a?b@localhost/d", "a?b"},
		// Numeric or empty prefix before # / ? lets url.Parse succeed with u.Host="u:1234" or "u:".
		{"postgres://u:1234#secret@localhost:5432/d?sslmode=disable", "secret"},
		{"postgres://u:#secret@localhost:5432/d?sslmode=disable", "secret"},
		{"postgres://u:1234/secret@localhost/d", "secret"},
		{"postgres://u:/secret@localhost/d", "secret"},
		{"postgres://u:1234?secret@localhost/d", "secret"},
		{"postgres://u:?secret@localhost/d", "secret"},
		{"postgres://u:1234/a?b@localhost/d", "b@localhost"},
		// Password containing '@' before '#' or '/' splits authority prematurely.
		{"postgres://u:p@ss#secret@localhost:5432/d", "secret"},
		{"postgres://u:p@ss/secret@localhost/d", "secret"},
		// Raw '%' or ';' in query string makes url.ParseQuery drop the secret parameter.
		{"postgres://localhost/d?password=50%off&sslmode=require", "50%off"},
		{"postgres://localhost/d?sslpassword=50%off&sslmode=require", "50%off"},
		{"postgres://localhost/d?sslmode=require;password=secret", "secret"},
		// A raw '@' in a query value or in the path fails closed: a split
		// password has the same shape and cannot be told apart from it.
		{"postgres://u:12/x?a=S3CRETMARK@h/d", "S3CRETMARK"},
		{"postgres://u:12/x?a=b&c=S3CRETMARK@h/d", "S3CRETMARK"},
		{"postgres://u:12/S3CRETMARK?a=b@h/d", "S3CRETMARK"},
		// Query credentials beyond libpq password/sslpassword.
		{"postgres://localhost/d?token=tok-secret&sslmode=require", "tok-secret"},
		{"postgres://localhost/d?api_key=key-secret&sslmode=require", "key-secret"},
		{"postgres://localhost/d?API_KEY=upper-secret&sslmode=require", "upper-secret"},
		{"postgres://localhost/d?apikey=flat-secret", "flat-secret"},
		{"postgres://localhost/d?access_token=acc-secret", "acc-secret"},
		{"postgres://localhost/d?auth_token=auth-secret", "auth-secret"},
		{"postgres://localhost/d?secret=sec-secret", "sec-secret"},
		{"postgresql://localhost/d?token=pg-tok-secret&sslmode=require", "pg-tok-secret"},
		{"postgres://localhost/d?api-key=dash-secret&client_secret=cs-secret", "dash-secret"},
	}
	for _, c := range cases {
		got := Redact(c.in)
		if strings.Contains(got, c.secret) {
			t.Errorf("Redact(%q)=%q still contains %q", c.in, got, c.secret)
		}
	}
	// A benign DSN with an '@' inside a non-secret query value must remain intact.
	// The '@' is percent-encoded: a raw '@' is indistinguishable from a split
	// password and is redacted on purpose.
	const benign = "postgres://localhost:5432/d?application_name=team%40ops"
	if got := Redact(benign); got != benign {
		t.Errorf("Redact(%q)=%q, want unchanged", benign, got)
	}
}

// A non-ASCII letter can case-fold to an ASCII one and change a keyword's byte
// length: ſ folds to s and the Kelvin sign K to k. The byte scanner cannot read
// those spellings, so they must keep the regex and lowercase behaviour that
// masked them before.
func TestRedactUnicodeCaseFoldedSecrets(t *testing.T) {
	cases := []struct{ in, secret string }{
		{"host=db.example paſſword=SECRET_ONE dbname=app", "SECRET_ONE"},
		{"host=db.example sslpaſſword=SECRET_TWO dbname=app", "SECRET_TWO"},
		{"postgres://u@db.example/app?to\u212Aen=SECRET_THREE", "SECRET_THREE"},
	}
	for _, c := range cases {
		if got := Redact(c.in); strings.Contains(got, c.secret) {
			t.Errorf("Redact(%q)=%q still contains %q", c.in, got, c.secret)
		}
	}
	// The non-ASCII keyword keeps its spelling in the mask, as before.
	if got := Redact("host=db.example paſſword=SECRET_ONE"); got != "host=db.example paſſword=****" {
		t.Errorf("Redact kept spelling: got %q", got)
	}
}

func TestMalformedConfigIsAnError(t *testing.T) {
	cfgPath := filepath.Join(t.TempDir(), "config.json")
	// What install.sh used to write for a password containing a double quote.
	os.WriteFile(cfgPath, []byte(`{"database":{"host":"h","password":"a"b","dbname":"d"},"skill_dir":"/s"}`), 0o644)
	t.Setenv("ARTEX_CONFIG", cfgPath)
	t.Setenv("ARTEX_PG_DSN", "")
	clearPGComponentEnv(t)
	t.Setenv("ARTEX_SKILL_DIR", "")

	if _, _, err := PostgresDSN(); err == nil || !strings.Contains(err.Error(), "parse config file") {
		t.Fatalf("PostgresDSN: want a parse error, got %v", err)
	}
	if d, err := SkillDir(); err == nil {
		t.Fatalf("SkillDir: want a parse error, got dir %q", d)
	}
	if _, err := Load(); err == nil {
		t.Fatal("Load: want a parse error")
	}
}
