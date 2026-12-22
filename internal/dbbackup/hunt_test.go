package dbbackup

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/h0tak88r/AutoAR/internal/db"
)

func newPair(store Store, main, hunt Tools, now time.Time) *Service {
	svc := newSvc(store, main, now)
	svc.Hunt = &Service{Store: store, Tools: hunt, Database: "artex", Version: svc.Version, TmpDir: svc.TmpDir, Now: svc.Now, kind: KindHunt}
	return svc
}

func dumpsIn(m *memStore, root string) (out []string) {
	for _, k := range m.keys() {
		if strings.HasPrefix(k, root) && strings.HasSuffix(k, dumpExt) {
			out = append(out, k)
		}
	}
	return out
}

func TestBothDatabasesInOneJob(t *testing.T) {
	ctx, store := context.Background(), newMemStore()
	now := time.Date(2026, 5, 1, 3, 0, 0, 0, time.UTC)
	mainT, huntT := &fakeTools{payload: []byte("main")}, &fakeTools{payload: []byte("hunt")}
	svc := newPair(store, mainT, huntT, now)
	m, err := svc.BackupNow(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if m.Hunt == nil || m.Hunt.Kind != KindHunt || m.Kind != "" || !strings.HasPrefix(m.Hunt.Key, "autoar-hunt-db/artex/") {
		t.Fatalf("manifest = %+v / %+v", m, m.Hunt)
	}
	if filepath.Base(m.Key) != filepath.Base(m.Hunt.Key) {
		t.Errorf("the two files have different times: %s, %s", m.Key, m.Hunt.Key)
	}
	list, err := svc.List(ctx, false)
	if err != nil || len(list) != 2 {
		t.Fatalf("list = %+v, %v", list, err)
	}
	// Neither may be taken for the other.
	if l, _ := svc.Latest(ctx); l == nil || l.Key != m.Key {
		t.Errorf("latest of AutoAR = %+v", l)
	}
	if l, _ := svc.Hunt.Latest(ctx); l == nil || l.Key != m.Hunt.Key {
		t.Errorf("latest of the engine = %+v", l)
	}
	if err := svc.Restore(ctx, m.Hunt.Key); err != nil {
		t.Fatal(err)
	}
	if string(huntT.restoredWith) != "hunt" || mainT.restoreCalls != 0 {
		t.Error("the engine's backup did not go into the engine's database")
	}
	if err := svc.Restore(ctx, m.Key); err != nil || string(mainT.restoredWith) != "main" || huntT.restoreCalls != 1 {
		t.Errorf("main restore: %v", err)
	}
	// Without the setting the backup is refused, never restored over AutoAR's.
	alone := newSvc(store, mainT, now)
	if err := alone.Restore(ctx, m.Hunt.Key); err == nil || !strings.Contains(err.Error(), HuntDSNEnv) || mainT.restoreCalls != 1 {
		t.Errorf("restore without the engine: %v", err)
	}
	if l, _ := alone.List(ctx, true); len(l) != 2 {
		t.Errorf("all databases = %d backups, want 2", len(l))
	}
}

func TestOneFailingDatabaseDoesNotLoseTheOther(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 5, 1, 3, 0, 0, 0, time.UTC)
	good, bad := func() *fakeTools { return &fakeTools{payload: []byte("x")} }, &fakeTools{dumpErr: errors.New("boom")}

	store := newMemStore()
	m, err := newPair(store, good(), bad, now).BackupNow(ctx)
	if err == nil || !strings.Contains(err.Error(), "Hunt's database: ") || !strings.Contains(err.Error(), "boom") || m.Key == "" || m.Hunt != nil {
		t.Errorf("engine failed: %+v, %v", m, err)
	}
	if len(dumpsIn(store, keyPrefix)) != 1 || len(dumpsIn(store, huntKeyPrefix)) != 0 {
		t.Errorf("stored %v", store.keys())
	}

	store = newMemStore()
	m, err = newPair(store, bad, good(), now).BackupNow(ctx)
	if err == nil || !strings.Contains(err.Error(), "boom") || m.Key != "" || m.Hunt == nil {
		t.Errorf("main failed: %+v, %v", m, err)
	}
	if len(dumpsIn(store, keyPrefix)) != 0 || len(dumpsIn(store, huntKeyPrefix)) != 1 {
		t.Errorf("stored %v", store.keys())
	}

	// A wrong setting is reported and stops nothing.
	store = newMemStore()
	svc := newSvc(store, good(), now)
	svc.HuntErr = errors.New("bad setting")
	if m, err := svc.BackupNow(ctx); err == nil || !strings.Contains(err.Error(), "bad setting") || m.Key == "" {
		t.Errorf("wrong setting: %+v, %v", m, err)
	}
	if err := svc.Restore(ctx, "autoar-hunt-db/artex/20260501T030000Z.dump"); err == nil || !strings.Contains(err.Error(), "bad setting") {
		t.Errorf("restore with a wrong setting: %v", err)
	}
}

func TestSchedulerKeepsBothInStep(t *testing.T) {
	ctx, store := context.Background(), newMemStore()
	now := time.Date(2026, 5, 1, 3, 0, 0, 0, time.UTC)
	huntT := &fakeTools{payload: []byte("h"), dumpErr: errors.New("boom")}
	svc := newPair(store, &fakeTools{payload: []byte("m")}, huntT, now)
	svc.Now = func() time.Time { return now }
	cfg := Config{Enabled: true, Interval: 24 * time.Hour, Keep: 2}
	count := func(m, h int) {
		t.Helper()
		if a, b := len(dumpsIn(store, keyPrefix)), len(dumpsIn(store, huntKeyPrefix)); a != m || b != h {
			t.Fatalf("stored %d and %d, want %d and %d", a, b, m, h)
		}
	}
	if d, err := svc.Tick(ctx, cfg, false); d != DecisionBackedUp || err == nil {
		t.Fatalf("tick = %s %v, want a backup and the engine's failure", d, err)
	}
	count(1, 0)
	// The engine's is caught up at the next tick, without a second main backup.
	huntT.dumpErr, now = nil, now.Add(time.Hour)
	if d, err := svc.Tick(ctx, cfg, false); d != DecisionBackedUp || err != nil {
		t.Fatalf("tick = %s %v", d, err)
	}
	count(1, 1)
	if d, err := svc.Tick(ctx, cfg, false); d != DecisionNotDue || err != nil {
		t.Fatalf("tick = %s %v", d, err)
	}
	for range 4 { // from here both are taken together, and pruned by the same rule
		now = now.Add(24 * time.Hour)
		if _, err := svc.Tick(ctx, cfg, false); err != nil {
			t.Fatal(err)
		}
	}
	count(2, 2)
	a, b := dumpsIn(store, keyPrefix), dumpsIn(store, huntKeyPrefix)
	for i := range a {
		if filepath.Base(a[i]) != filepath.Base(b[i]) {
			t.Errorf("not from the same job: %s, %s", a[i], b[i])
		}
	}
	// An empty server must not bury the real backups.
	now = now.Add(48 * time.Hour)
	if d, _ := svc.Tick(ctx, cfg, true); d != DecisionPendingRest {
		t.Errorf("fresh instance: %s", d)
	}
	count(2, 2)
	if n, err := svc.Retain(ctx, 1); n != 2 || err != nil {
		t.Errorf("Retain = %d, %v", n, err)
	}
	count(1, 1)
}

func TestHuntSettingNeverShowsThePassword(t *testing.T) {
	t.Setenv("DB_TYPE", "postgresql")
	t.Setenv("DB_HOST", "postgres://autoar:mainpw@db:5432/autoar")
	const pw = "s3cr%zz-pw"
	for _, c := range []struct {
		dsn string
		bad bool
	}{
		{"", false},
		{"postgres://artex:goodpw@db:5432/artex", false},
		{"postgres://artex:" + pw + "@db:5432/artex", true}, // an escape that is none
		{"postgres://autoar:" + "s3crpw" + "@db:5432/autoar", true},
	} {
		t.Setenv(HuntDSNEnv, c.dsn)
		svc := newSvc(newMemStore(), &fakeTools{}, time.Now())
		svc.addHunt()
		if (svc.HuntErr != nil) != c.bad || (svc.Hunt != nil) != (c.dsn != "" && !c.bad) {
			t.Errorf("%q: hunt %v, err %v", c.dsn, svc.Hunt != nil, svc.HuntErr)
		}
		if svc.HuntErr != nil && strings.Contains(svc.HuntErr.Error(), "s3cr") {
			t.Errorf("the error shows the password: %v", svc.HuntErr)
		}
	}

	// The real tool gets it through the environment only.
	dir := t.TempDir()
	script := "#!/bin/sh\necho \"$@\" > " + dir + "/args\nprintf %s \"$PGPASSWORD\" > " + dir + "/pw\nfor a; do case $a in --file=*) echo x > \"${a#--file=}\";; esac; done\necho failing for $PGUSER >&2\nexit 1\n"
	if err := os.WriteFile(filepath.Join(dir, "pg_dump"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+":"+os.Getenv("PATH"))
	ci, err := db.ParsePGConnInfo("postgres://artex:goodpw@db:5432/artex")
	if err != nil {
		t.Fatal(err)
	}
	err = pgTools{conn: func() (db.PGConnInfo, error) { return ci, nil }}.Dump(context.Background(), filepath.Join(dir, "out"))
	if err == nil || strings.Contains(err.Error(), "goodpw") {
		t.Errorf("dump error = %v", err)
	}
	args, _ := os.ReadFile(filepath.Join(dir, "args"))
	got, _ := os.ReadFile(filepath.Join(dir, "pw"))
	if strings.Contains(string(args), "goodpw") || !strings.Contains(string(args), "artex") || string(got) != "goodpw" {
		t.Errorf("args %q, password from the environment %q", args, got)
	}
}
