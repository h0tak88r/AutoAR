package dbbackup

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"
)

// memStore is an in-memory Store that records the order of writes.
type memStore struct {
	mu      sync.Mutex
	objs    map[string][]byte
	puts    []string
	failPut func(key string) error
}

func newMemStore() *memStore { return &memStore{objs: map[string][]byte{}} }

func (m *memStore) Put(_ context.Context, key string, body io.Reader, size int64, _ string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.failPut != nil {
		if err := m.failPut(key); err != nil {
			return err
		}
	}
	b, err := io.ReadAll(body)
	if err != nil {
		return err
	}
	if int64(len(b)) != size {
		return errors.New("size mismatch")
	}
	m.objs[key] = b
	m.puts = append(m.puts, key)
	return nil
}

func (m *memStore) Get(_ context.Context, key string) (io.ReadCloser, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	b, ok := m.objs[key]
	if !ok {
		return nil, errors.New("not found")
	}
	return io.NopCloser(bytes.NewReader(b)), nil
}

func (m *memStore) List(_ context.Context, prefix string) ([]Object, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []Object
	for k, v := range m.objs {
		if strings.HasPrefix(k, prefix) {
			out = append(out, Object{Key: k, Size: int64(len(v))})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Key < out[j].Key })
	return out, nil
}

func (m *memStore) Delete(_ context.Context, keys []string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, k := range keys {
		delete(m.objs, k)
	}
	return nil
}

func (m *memStore) keys() []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []string
	for k := range m.objs {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// fakeTools writes a fixed payload on Dump and remembers what Restore received.
type fakeTools struct {
	payload      []byte
	dumpErr      error
	restoreErr   error
	restoredWith []byte
	restoreCalls int
}

func (f *fakeTools) Dump(_ context.Context, out string) error {
	if f.dumpErr != nil {
		return f.dumpErr
	}
	return os.WriteFile(out, f.payload, 0o600)
}

func (f *fakeTools) Restore(_ context.Context, dumpPath string) error {
	f.restoreCalls++
	if f.restoreErr != nil {
		return f.restoreErr
	}
	b, err := os.ReadFile(dumpPath)
	f.restoredWith = b
	return err
}

func newSvc(store Store, tools Tools, now time.Time) *Service {
	return &Service{
		Store:    store,
		Tools:    tools,
		Database: "bughunt",
		Version:  "9.9.9",
		TmpDir:   os.TempDir(),
		Counts:   func() (Counts, error) { return Counts{Scans: 2460, Findings: 120005, Programs: 7}, nil },
		Now:      func() time.Time { return now },
	}
}

var t0 = time.Date(2026, 11, 23, 12, 0, 0, 0, time.UTC)

func TestValidateBucketRefusesTheResultsBucket(t *testing.T) {
	t.Setenv("R2_BUCKET_NAME", "asm")
	if err := ValidateBucket(""); err == nil {
		t.Fatal("empty bucket must be refused")
	}
	if err := ValidateBucket("asm"); err == nil || !strings.Contains(err.Error(), "R2_BUCKET_NAME") {
		t.Fatalf("the bucket of the result files must be refused, got %v", err)
	}
	if err := ValidateBucket("ASM"); err == nil {
		t.Fatal("bucket comparison must be case-insensitive")
	}
	if err := ValidateBucket("autoar-backups"); err != nil {
		t.Fatalf("a distinct bucket must be accepted: %v", err)
	}
}

func TestLoadConfigDefaultsAndClamps(t *testing.T) {
	for _, k := range []string{"R2_BACKUP_BUCKET_NAME", "AUTOAR_BACKUP_ENABLED", "AUTOAR_BACKUP_INTERVAL_HOURS", "AUTOAR_BACKUP_KEEP", "AUTOAR_AUTO_RESTORE"} {
		t.Setenv(k, "")
	}
	c := LoadConfig()
	if c.Enabled {
		t.Fatal("no bucket → backups must be off")
	}
	if c.Interval != 24*time.Hour || c.Keep != 14 || c.AutoRestore {
		t.Fatalf("unexpected defaults: %+v", c)
	}

	t.Setenv("R2_BACKUP_BUCKET_NAME", "autoar-backups")
	if !LoadConfig().Enabled {
		t.Fatal("a bucket alone should switch backups on")
	}
	t.Setenv("AUTOAR_BACKUP_ENABLED", "false")
	if LoadConfig().Enabled {
		t.Fatal("explicit off must win")
	}

	t.Setenv("AUTOAR_BACKUP_ENABLED", "true")
	t.Setenv("AUTOAR_BACKUP_INTERVAL_HOURS", "0")
	t.Setenv("AUTOAR_BACKUP_KEEP", "100000")
	t.Setenv("AUTOAR_AUTO_RESTORE", "yes")
	c = LoadConfig()
	if c.Interval != time.Hour || c.Keep != 365 || !c.AutoRestore {
		t.Fatalf("clamping/parsing wrong: %+v", c)
	}
}

func TestBackupNowUploadsDumpThenManifest(t *testing.T) {
	st, tools := newMemStore(), &fakeTools{payload: []byte("PGDMP-fake-dump")}
	svc := newSvc(st, tools, t0)

	m, err := svc.BackupNow(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	wantDump := "autoar-db/bughunt/20261123T120000Z.dump"
	if m.Key != wantDump {
		t.Fatalf("key = %q, want %q", m.Key, wantDump)
	}
	if len(st.puts) != 2 || st.puts[0] != wantDump || st.puts[1] != "autoar-db/bughunt/20261123T120000Z.json" {
		t.Fatalf("dump must be written first, manifest last; got %v", st.puts)
	}
	if string(st.objs[wantDump]) != "PGDMP-fake-dump" {
		t.Fatal("uploaded dump differs from what pg_dump produced")
	}
	if m.Counts.Findings != 120005 || m.Counts.Scans != 2460 || m.Version != "9.9.9" || m.SizeBytes != int64(len("PGDMP-fake-dump")) {
		t.Fatalf("manifest content wrong: %+v", m)
	}
}

func TestBackupNowFailsCleanlyAndLeavesNothingBehind(t *testing.T) {
	st := newMemStore()
	if _, err := newSvc(st, &fakeTools{dumpErr: errors.New("boom")}, t0).BackupNow(context.Background()); err == nil {
		t.Fatal("dump failure must surface")
	}
	if len(st.keys()) != 0 {
		t.Fatalf("a failed dump must upload nothing, got %v", st.keys())
	}
	if _, err := newSvc(st, &fakeTools{payload: nil}, t0).BackupNow(context.Background()); err == nil {
		t.Fatal("an empty dump must be refused, not uploaded")
	}

	// Manifest upload fails: the already-uploaded dump must be removed so it is
	// never mistaken for a complete backup.
	st2 := newMemStore()
	st2.failPut = func(k string) error {
		if strings.HasSuffix(k, ".json") {
			return errors.New("manifest put failed")
		}
		return nil
	}
	if _, err := newSvc(st2, &fakeTools{payload: []byte("x")}, t0).BackupNow(context.Background()); err == nil {
		t.Fatal("manifest failure must surface")
	}
	if len(st2.keys()) != 0 {
		t.Fatalf("dump without manifest must be cleaned up, got %v", st2.keys())
	}
}

func TestListIsNewestFirstAndSkipsJunk(t *testing.T) {
	st, tools := newMemStore(), &fakeTools{payload: []byte("d")}
	for i := 0; i < 3; i++ {
		if _, err := newSvc(st, tools, t0.Add(time.Duration(i)*24*time.Hour)).BackupNow(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	st.objs["autoar-db/bughunt/zzzz-corrupt.json"] = []byte("{not json")
	st.objs["autoar-db/bughunt/zzzz-foreign.json"] = []byte(`{"key":"somewhere/else.dump"}`)

	ms, err := newSvc(st, tools, t0).List(context.Background(), false)
	if err != nil {
		t.Fatal(err)
	}
	if len(ms) != 3 {
		t.Fatalf("want 3 valid manifests, got %d", len(ms))
	}
	if !ms[0].CreatedAt.After(ms[1].CreatedAt) || !ms[1].CreatedAt.After(ms[2].CreatedAt) {
		t.Fatalf("not newest-first: %v %v %v", ms[0].CreatedAt, ms[1].CreatedAt, ms[2].CreatedAt)
	}
}

func TestLatestFallsBackToAnotherDatabaseName(t *testing.T) {
	st, tools := newMemStore(), &fakeTools{payload: []byte("d")}
	old := newSvc(st, tools, t0)
	old.Database = "oldname"
	if _, err := old.BackupNow(context.Background()); err != nil {
		t.Fatal(err)
	}
	fresh := newSvc(st, tools, t0)
	fresh.Database = "newname"

	m, err := fresh.Latest(context.Background())
	if err != nil || m == nil {
		t.Fatalf("a restored server with a different DB name must still find the backup: %v %v", m, err)
	}
	if !strings.HasPrefix(m.Key, "autoar-db/oldname/") {
		t.Fatalf("unexpected key %q", m.Key)
	}
	empty, _ := newSvc(newMemStore(), tools, t0).Latest(context.Background())
	if empty != nil {
		t.Fatal("an empty bucket has no latest backup")
	}
}

func TestRetainKeepsNewestAndDeletesPairs(t *testing.T) {
	st, tools := newMemStore(), &fakeTools{payload: []byte("d")}
	for i := 0; i < 5; i++ {
		if _, err := newSvc(st, tools, t0.Add(time.Duration(i)*time.Hour)).BackupNow(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	n, err := newSvc(st, tools, t0).Retain(context.Background(), 2)
	if err != nil || n != 3 {
		t.Fatalf("removed=%d err=%v, want 3", n, err)
	}
	got := st.keys()
	want := []string{
		"autoar-db/bughunt/20261123T160000Z.dump", "autoar-db/bughunt/20261123T160000Z.json",
		"autoar-db/bughunt/20261123T150000Z.dump", "autoar-db/bughunt/20261123T150000Z.json",
	}
	sort.Strings(want)
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("kept %v, want %v", got, want)
	}
}

func TestRestoreRejectsNonBackupKeysAndPassesBytes(t *testing.T) {
	st, tools := newMemStore(), &fakeTools{payload: []byte("THE-DUMP")}
	svc := newSvc(st, tools, t0)
	after := []string{} // what was restored each time Restored ran
	svc.Restored = func() error { after = append(after, string(tools.restoredWith)); return errors.New("not now") }
	m, err := svc.BackupNow(context.Background())
	if err != nil {
		t.Fatal(err)
	}

	for _, bad := range []string{"", "results/scan.txt", "autoar-db/../secrets.dump", "autoar-db/bughunt/x.json", "other-db/x.dump"} {
		if err := svc.Restore(context.Background(), bad); err == nil {
			t.Fatalf("key %q must be refused", bad)
		}
	}
	if tools.restoreCalls != 0 {
		t.Fatal("pg_restore must not run for a refused key")
	}

	if err := svc.Restore(context.Background(), m.Key); err != nil {
		t.Fatal(err)
	}
	if string(tools.restoredWith) != "THE-DUMP" {
		t.Fatalf("pg_restore got %q", tools.restoredWith)
	}
	tools.restoreErr = errors.New("pg_restore: boom")
	if err := svc.Restore(context.Background(), m.Key); err == nil {
		t.Fatal("restore failure must surface")
	}
	if len(after) != 1 || after[0] != "THE-DUMP" {
		t.Fatalf("Restored ran after %q, want once, after the one that worked", after)
	}
}

func TestTickDecisions(t *testing.T) {
	on := Config{Bucket: "b", Enabled: true, Interval: 24 * time.Hour, Keep: 2}
	ctx := context.Background()

	// disabled
	if d, _ := newSvc(newMemStore(), &fakeTools{payload: []byte("d")}, t0).Tick(ctx, Config{}, false); d != DecisionDisabled {
		t.Fatalf("disabled: %v", d)
	}

	// first backup ever, on a fresh instance with nothing in the bucket: allowed
	st, tools := newMemStore(), &fakeTools{payload: []byte("d")}
	if d, err := newSvc(st, tools, t0).Tick(ctx, on, true); d != DecisionBackedUp || err != nil {
		t.Fatalf("first backup: %v %v", d, err)
	}

	// fresh instance while a backup exists: must NOT write an empty backup over it
	before := len(st.keys())
	if d, _ := newSvc(st, tools, t0.Add(48*time.Hour)).Tick(ctx, on, true); d != DecisionPendingRest {
		t.Fatalf("fresh+existing: %v", d)
	}
	if len(st.keys()) != before {
		t.Fatal("a pending-restore tick must not write anything")
	}

	// not due yet
	if d, _ := newSvc(st, tools, t0.Add(2*time.Hour)).Tick(ctx, on, false); d != DecisionNotDue {
		t.Fatalf("not due: %v", d)
	}

	// due: backs up and prunes down to Keep
	for i := 1; i <= 4; i++ {
		if d, err := newSvc(st, tools, t0.Add(time.Duration(i)*25*time.Hour)).Tick(ctx, on, false); d != DecisionBackedUp || err != nil {
			t.Fatalf("due #%d: %v %v", i, d, err)
		}
	}
	var dumps int
	for _, k := range st.keys() {
		if strings.HasSuffix(k, ".dump") {
			dumps++
		}
	}
	if dumps != 2 {
		t.Fatalf("retention should leave 2 dumps, found %d", dumps)
	}
}
