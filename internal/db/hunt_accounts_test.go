package db

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/h0tak88r/AutoAR/internal/huntengine"
)

// Same contract on both backends: SQLite always, Postgres (what prod runs)
// when AUTOAR_TEST_PG_URL names a throwaway server.

func TestTargetTestAccountsSQLite(t *testing.T) {
	huntStoreSQLite(t)
	testAccountReadyOn = nil
	targetTestAccountsContract(t)
}

func TestTargetTestAccountsPostgres(t *testing.T) {
	huntStorePostgres(t)
	drop := func() {
		if c, err := testAccountDB(); err == nil {
			_ = c.exec(`DROP TABLE IF EXISTS target_test_accounts`)
		}
		testAccountReadyOn = nil
	}
	drop()
	t.Cleanup(drop)
	targetTestAccountsContract(t)
	drop()
	copyTestAccountsContract(t)
	drop()
	oldTestAccountsContract(t)
	drop()
	sealedTestAccountsContract(t)
}

func TestTargetTestAccountsAreSealedSQLite(t *testing.T) {
	huntStoreSQLite(t)
	testAccountReadyOn = nil
	sealedTestAccountsContract(t)
}

// The database never holds a password in clear text once the server has a key, also not
// one from before it had. Another key opens nothing, and nothing is lost by it.
func sealedTestAccountsContract(t *testing.T) {
	t.Helper()
	const at = "app.example.com"
	t.Setenv(huntengine.SecretEnv, "")
	old, _, err := SaveTargetTestAccount(TargetTestAccount{Host: at, Login: "old@example.com", Secret: "fixture-old"})
	if err != nil {
		t.Fatal(err)
	}
	raw := func() (all string) {
		t.Helper()
		c, err := testAccountDB()
		if err != nil {
			t.Fatal(err)
		}
		if err := c.query(`SELECT secret FROM target_test_accounts ORDER BY id`, func(r rowScanner) error {
			var s string
			err := r.Scan(&s)
			all += s + "\n"
			return err
		}); err != nil {
			t.Fatal(err)
		}
		return all
	}
	if got := raw(); got != "fixture-old\n" {
		t.Fatalf("without a key: %q", got)
	}
	key := strings.Repeat("k", 40)
	t.Setenv(huntengine.SecretEnv, key)
	t.Setenv(huntengine.URLEnv, "") // the engine is turned off, the passwords open all the same
	testAccountReadyOn = nil
	saved, _, err := SaveTargetTestAccount(TargetTestAccount{Host: at, Login: "new@example.com", Secret: "fixture-new"})
	if err != nil {
		t.Fatal(err)
	}
	copied, _, _, err := CopyTargetTestAccount(TargetTestAccount{Host: at, Login: "hunt@example.com", Secret: "fixture-hunt"}, time.Now().UnixMicro(), false)
	if err != nil {
		t.Fatal(err)
	}
	if got := raw(); strings.Contains(got, "fixture") || strings.Count(got, "enc:v1:") != 3 {
		t.Errorf("stored in clear text: %q", got)
	}
	open := func(want map[int64]string) {
		t.Helper()
		for id, secret := range want {
			if a, err := GetTargetTestAccount(id); err != nil || a.Secret != secret || a.Locked != (secret == "") {
				t.Errorf("account %d: %+v %v, want the password %q", id, a, err, secret)
			}
		}
	}
	open(map[int64]string{old: "fixture-old", saved: "fixture-new", copied: "fixture-hunt"})

	t.Setenv(huntengine.SecretEnv, strings.Repeat("n", 40))
	open(map[int64]string{old: "", saved: "", copied: ""})
	before := raw()
	// Saving something else, or a hunt that saves what it knows, leaves it as it is.
	if _, _, err := SaveTargetTestAccount(TargetTestAccount{Host: at, Login: "new@example.com", Note: "for report 12"}); err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := CopyTargetTestAccount(TargetTestAccount{Host: at, Login: "hunt@example.com", Secret: "fixture-hunt"}, time.Now().UnixMicro(), true); err != nil {
		t.Fatal(err)
	}
	if after := raw(); after != before {
		t.Errorf("a password that does not open was replaced:\n%s\n%s", before, after)
	}
	t.Setenv(huntengine.SecretEnv, key)
	open(map[int64]string{old: "fixture-old", saved: "fixture-new", copied: "fixture-hunt"})

	// A newer one of a hunt takes the place of one that does not open, and that one is kept.
	t.Setenv(huntengine.SecretEnv, strings.Repeat("n", 40))
	if _, _, _, err := CopyTargetTestAccount(TargetTestAccount{Host: at, Login: "hunt@example.com", Secret: "fixture-later"}, time.Now().Add(time.Minute).UnixMicro(), false); err != nil {
		t.Fatal(err)
	}
	open(map[int64]string{copied: "fixture-later"})
	t.Setenv(huntengine.SecretEnv, key)
	if a, err := GetTargetTestAccount(copied); err != nil || !a.Locked || !slices.Equal(a.Former, []string{"fixture-hunt"}) {
		t.Errorf("with the first key again: %+v %v", a, err)
	}
}

func TestCopyTargetTestAccountsSQLite(t *testing.T) {
	huntStoreSQLite(t)
	testAccountReadyOn = nil
	copyTestAccountsContract(t)
}

func TestTargetTestAccountsFromBeforeSQLite(t *testing.T) {
	huntStoreSQLite(t)
	testAccountReadyOn = nil
	oldTestAccountsContract(t)
}

// What a hunt's agents saved is copied here. It adds, and it never takes anything of a
// person's away.
func copyTestAccountsContract(t *testing.T) {
	t.Helper()
	t.Setenv(huntengine.SecretEnv, strings.Repeat("k", 40))
	pw := func(s string) string { return "fixture-" + s + "-" + strings.Repeat("x", 4) } // built at runtime: no real credential
	now := time.Now().UnixMicro()
	const minute = int64(60_000_000)
	byHunt := func(login, secret, note string, at int64, again bool) (id int64, created, changed bool) {
		t.Helper()
		id, created, changed, err := CopyTargetTestAccount(TargetTestAccount{Host: "app.example.com", Login: login, Secret: secret, Note: note,
			Program: "acme", Platform: "h1", Source: "autoar-hunt", Agent: "AutoAR Hunt", Session: "hunt 7"}, at, again, "acme", "Acme Shop")
		if err != nil {
			t.Fatal(err)
		}
		return id, created, changed
	}
	byPerson := func(in TargetTestAccount) int64 {
		t.Helper()
		in.Host, in.Source, in.Agent = "app.example.com", "ui", "ann"
		id, _, err := SaveTargetTestAccount(in)
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	get := func(id int64) TargetTestAccount {
		t.Helper()
		a, err := GetTargetTestAccount(id)
		if err != nil {
			t.Fatal(err)
		}
		return *a
	}

	// A new one, with the time the agent made it.
	id, created, _ := byHunt("attacker@example.com", pw("a1"), "made at /signup", now-90*minute, false)
	a := get(id)
	if !created || a.Secret != pw("a1") || a.Role != "user" || a.Program != "acme" || a.Session != "hunt 7" || a.Created != (now-90*minute)/1_000_000 {
		t.Fatalf("created=%v %+v", created, a)
	}
	// The same again is nothing new. A new password and a new note are.
	if _, created, changed := byHunt("attacker@example.com", pw("a1"), "made at /signup", now-80*minute, true); created || changed {
		t.Error("the same account counts as new")
	}
	if _, _, changed := byHunt("Attacker@example.com", pw("a2"), "holds order 7", now-70*minute, false); !changed {
		t.Error("a new password counts as nothing new")
	}
	if a = get(id); a.Secret != pw("a2") || a.Note != "made at /signup\nholds order 7" {
		t.Errorf("%+v", a)
	}

	// The person changes the password: neither an older one of the hunt, nor the one the
	// hunt has known all along and saves once more, replaces it. Who made it stays.
	byPerson(TargetTestAccount{Login: "attacker@example.com", Secret: pw("mine"), Role: "attacker", Note: "for report 12"})
	byHunt("attacker@example.com", pw("a3"), "", now-minute, false)
	byHunt("attacker@example.com", pw("a2"), "seen in /profile", time.Now().UnixMicro()+minute, true)
	if a = get(id); a.Secret != pw("mine") || a.Role != "attacker" || a.Note != "for report 12\nseen in /profile" || a.Source != "autoar-hunt" || a.Agent != "AutoAR Hunt" || a.Session != "hunt 7" {
		t.Errorf("after the person's change: %+v", a)
	}
	// Nor does any that a person has replaced, however new it looks to the hunt that saves it.
	byPerson(TargetTestAccount{Login: "attacker@example.com", Secret: pw("mine2")})
	for _, old := range []string{"a2", "mine"} {
		byHunt("attacker@example.com", pw(old), "", time.Now().UnixMicro()+minute, false)
		if a = get(id); a.Secret != pw("mine2") {
			t.Errorf("the replaced password %s is back: %+v", old, a)
		}
	}
	if strings.Contains(a.Replaced, "fixture") || len(strings.Fields(a.Replaced)) != 2 {
		t.Errorf("what stands for the replaced passwords: %q", a.Replaced)
	}
	// One that a hunt set later does, but not one it has known all along.
	byHunt("attacker@example.com", pw("a4"), "", time.Now().UnixMicro()+minute, false)
	byHunt("attacker@example.com", pw("a1"), "", time.Now().UnixMicro()+2*minute, true)
	if a = get(id); a.Secret != pw("a4") {
		t.Errorf("the newer password is not there: %+v", a)
	}
	// The person takes an old one again: it is no longer a replaced one.
	byPerson(TargetTestAccount{Login: "attacker@example.com", Secret: pw("mine")})
	byHunt("attacker@example.com", pw("a5"), "", time.Now().UnixMicro()+3*minute, false)
	byHunt("attacker@example.com", pw("mine"), "", time.Now().UnixMicro()+4*minute, false)
	if a = get(id); a.Secret != pw("mine") {
		t.Errorf("the hunt set it back, and it is not there: %+v", a)
	}

	// An account of the person stays theirs, a missing password is filled in.
	id = byPerson(TargetTestAccount{Login: "victim@example.com"})
	byHunt("victim@example.com", pw("v1"), "", now-minute, true)
	if a = get(id); a.Secret != pw("v1") || a.Source != "ui" || a.Agent != "ann" || a.Session != "" || a.Program != "acme" || a.Platform != "h1" {
		t.Errorf("%+v", a)
	}

	if _, _, _, err := CopyTargetTestAccount(TargetTestAccount{Host: "app.example.com"}, now, false); err == nil {
		t.Error("an account without a login was stored")
	}
	rows, _, err := ListTargetTestAccounts(TestAccountFilter{Newest: true})
	if err != nil || len(rows) != 2 || rows[0].Login != "victim@example.com" {
		t.Errorf("newest first: %+v %v", rows, err)
	}

	// An agent can save a wrong password. The one it replaces is kept beside it, sealed, and
	// the first of them however many follow.
	id = byPerson(TargetTestAccount{Login: "owner@example.com", Secret: pw("own")})
	want := []string{pw("own")}
	for i := range 14 {
		byHunt("owner@example.com", pw(fmt.Sprint("w", i)), "", time.Now().UnixMicro()+int64(i+1)*minute, false)
		if a = get(id); a.Secret != pw(fmt.Sprint("w", i)) || !slices.Equal(a.Former, want) {
			t.Fatalf("after %d of a hunt: %+v, want the former ones %q", i+1, a, want)
		}
		if want = append([]string{a.Secret}, want...); len(want) > 10 {
			want = append(want[:9:9], pw("own"))
		}
	}
	if stored := strings.Join(append(a.former, a.stored), " "); strings.Contains(stored, "fixture") || strings.Count(stored, "enc:v1:") != 11 {
		t.Errorf("stored in clear text: %q", stored)
	}
	byPerson(TargetTestAccount{Login: "owner@example.com", Secret: pw("own")})
	if a = get(id); a.Secret != pw("own") || len(a.Former) != 9 || slices.Contains(a.Former, pw("own")) {
		t.Errorf("taken back: %+v", a)
	}

	// An account of another program is not the hunt's to change. Its own can have either name.
	for program, own := range map[string]bool{"beta": false, "ACME": true, "acme shop": true} {
		login := strings.ReplaceAll(program, " ", "") + "@example.com"
		id = byPerson(TargetTestAccount{Login: login, Secret: pw("p"), Program: program})
		want := []string{pw("p"), ""}
		if own {
			want = []string{pw("h"), "from the hunt"}
		}
		if _, created, changed := byHunt(login, pw("h"), "from the hunt", time.Now().UnixMicro()+minute, false); created || changed != own {
			t.Errorf("%s: created=%v changed=%v", program, created, changed)
		}
		if a = get(id); a.Secret != want[0] || a.Note != want[1] || a.Program != program || len(a.Former) > 0 != own {
			t.Errorf("%s: %+v", program, a)
		}
	}
}

// A table from before a password had a time of its own.
func oldTestAccountsContract(t *testing.T) {
	t.Helper()
	c, err := testAccountDB()
	if err != nil {
		t.Fatal(err)
	}
	saved := time.Now().Add(-time.Hour)
	for _, q := range []string{
		`ALTER TABLE target_test_accounts DROP COLUMN secret_at`,
		`ALTER TABLE target_test_accounts DROP COLUMN replaced`,
		`ALTER TABLE target_test_accounts DROP COLUMN former`,
		fmt.Sprintf(`INSERT INTO target_test_accounts (host, login, login_key, secret, source, created_at, updated_at)
			VALUES ('app.example.com', 'a@example.com', 'a@example.com', 'fixture-old', 'ui', %d, %d)`, saved.Unix(), saved.Unix()),
	} {
		if err := c.exec(q); err != nil {
			t.Fatal(err)
		}
	}
	testAccountReadyOn = nil
	copyAt := func(secret string, at time.Time) string {
		t.Helper()
		id, _, _, err := CopyTargetTestAccount(TargetTestAccount{Host: "app.example.com", Login: "a@example.com", Secret: secret}, at.UnixMicro(), false)
		if err != nil {
			t.Fatal(err)
		}
		a, err := GetTargetTestAccount(id)
		if err != nil {
			t.Fatal(err)
		}
		return a.Secret
	}
	if got := copyAt("fixture-older", saved.Add(-time.Minute)); got != "fixture-old" {
		t.Errorf("an older password replaced the stored one: %q", got)
	}
	if got := copyAt("fixture-newer", saved.Add(time.Minute)); got != "fixture-newer" {
		t.Errorf("a newer password did not replace the stored one: %q", got)
	}
}

func targetTestAccountsContract(t *testing.T) {
	t.Helper()
	// Built at runtime so no fixture looks like a stored credential.
	pw := func(s string) string { return "fixture-" + s + "-" + strings.Repeat("x", 4) }

	// Validation: a host and a login are required; an unknown role is refused.
	for _, bad := range []TargetTestAccount{
		{Login: "a@example.com"},
		{Host: "app.example.com", Login: "  "},
		{Host: "app example.com", Login: "a@example.com"},
		{Host: "app.example.com", Login: "a@example.com", Role: "god"},
	} {
		if _, _, err := SaveTargetTestAccount(bad); err == nil {
			t.Errorf("SaveTargetTestAccount(%+v) accepted", bad)
		}
	}

	// The host is reduced to the hostname; it can come from the login URL.
	id1, created, err := SaveTargetTestAccount(TargetTestAccount{
		LoginURL: "https://App.Example.com:8443/login", Login: "Attacker@example.com", Secret: pw("a1"),
		Role: "attacker", Program: "acme", Platform: "H1", Note: "org 1 owner",
	})
	if err != nil || !created || id1 == 0 {
		t.Fatalf("save attacker: id=%d created=%v err=%v", id1, created, err)
	}
	a, err := GetTargetTestAccount(id1)
	if err != nil {
		t.Fatal(err)
	}
	if a.Host != "app.example.com" || a.Role != "attacker" || a.Secret != pw("a1") || a.Platform != "h1" {
		t.Errorf("stored row = %+v", a)
	}

	// The same login (any case) on the same host is the same row: a new
	// password replaces the old; omitted fields keep their values.
	id, created, err := SaveTargetTestAccount(TargetTestAccount{Host: "app.example.com", Login: "attacker@EXAMPLE.com", Secret: pw("a2")})
	if err != nil || created || id != id1 {
		t.Fatalf("re-save: id=%d created=%v err=%v", id, created, err)
	}
	a, _ = GetTargetTestAccount(id1)
	if a.Secret != pw("a2") || a.Role != "attacker" || a.Note != "org 1 owner" || a.Program != "acme" {
		t.Errorf("after re-save = %+v", a)
	}
	// A save without a password never blanks the stored one.
	if _, _, err := SaveTargetTestAccount(TargetTestAccount{Host: "app.example.com", Login: "attacker@example.com", Note: "org 1 owner, 2FA off"}); err != nil {
		t.Fatal(err)
	}
	if a, _ = GetTargetTestAccount(id1); a.Secret != pw("a2") || a.Note != "org 1 owner, 2FA off" {
		t.Errorf("password or note lost: %+v", a)
	}

	// The same login on another host is another row; role defaults to user.
	id2, created, err := SaveTargetTestAccount(TargetTestAccount{Host: "api.example.com", Login: "attacker@example.com", Secret: pw("b")})
	if err != nil || !created || id2 == id1 {
		t.Fatalf("other host: id=%d created=%v err=%v", id2, created, err)
	}
	if a, _ = GetTargetTestAccount(id2); a.Role != "user" {
		t.Errorf("default role = %q", a.Role)
	}
	id3, _, err := SaveTargetTestAccount(TargetTestAccount{Host: "app.example.com", Login: "victim@example.com", Secret: pw("v"), Role: "victim"})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := SaveTargetTestAccount(TargetTestAccount{Host: "other.test", Login: "x@other.test"}); err != nil {
		t.Fatal(err)
	}
	// A host only sharing a suffix is not under the target.
	if _, _, err := SaveTargetTestAccount(TargetTestAccount{Host: "notexample.com", Login: "y@notexample.com"}); err != nil {
		t.Fatal(err)
	}

	// target = a domain and everything under it.
	rows, total, err := ListTargetTestAccounts(TestAccountFilter{Target: "example.com"})
	if err != nil || total != 3 || len(rows) != 3 {
		t.Fatalf("list example.com: total=%d rows=%d err=%v", total, len(rows), err)
	}
	if rows, _, _ = ListTargetTestAccounts(TestAccountFilter{Target: "app.example.com", Role: "victim"}); len(rows) != 1 || rows[0].ID != id3 {
		t.Errorf("role filter = %+v", rows)
	}
	if _, _, err := ListTargetTestAccounts(TestAccountFilter{Role: "god"}); err == nil {
		t.Error("an unknown role filter should be an error")
	}
	if rows, _, _ = ListTargetTestAccounts(TestAccountFilter{Program: "ACME"}); len(rows) != 1 || rows[0].ID != id1 {
		t.Errorf("program filter = %+v", rows)
	}
	if _, total, _ = ListTargetTestAccounts(TestAccountFilter{}); total != 5 {
		t.Errorf("all = %d, want 5", total)
	}

	if err := DeleteTargetTestAccount(id2); err != nil {
		t.Fatal(err)
	}
	if _, err := GetTargetTestAccount(id2); err != ErrTestAccountNotFound {
		t.Errorf("deleted row still readable: %v", err)
	}
	if err := DeleteTargetTestAccount(id2); err != ErrTestAccountNotFound {
		t.Errorf("second delete = %v", err)
	}
}
