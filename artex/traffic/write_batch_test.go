package traffic

import (
	"bytes"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
)

// whileLocked starts the recorders under a held write lock, waits until all of
// them are queued, runs then, and releases the lock. It returns once every
// recorder has.
func whileLocked(t *testing.T, tr *Traffic, then func(), recorders ...func()) {
	t.Helper()
	var wg sync.WaitGroup
	tr.wmu.Lock()
	func() {
		defer tr.wmu.Unlock()
		for _, f := range recorders {
			wg.Go(f)
		}
		waitFor(t, "the recorders to queue", func() bool {
			tr.writes.mu.Lock()
			defer tr.writes.mu.Unlock()
			return len(tr.writes.waiting) == len(recorders)
		})
		if then != nil {
			then()
		}
	}()
	wg.Wait()
}

// recordPath returns a recorder of one small exchange on each of the two paths in turn.
func recordPath(t *testing.T, tr *Traffic, i int) func() {
	path := fmt.Sprintf("/good/%d", i)
	if i%2 == 0 {
		return func() { tr.record(newFlow("batch.example", "GET", path, nil, []byte("body"))) }
	}
	return func() {
		if _, err := tr.RecordWireExchange(WireExchange{Method: "GET", URL: "http://batch.example" + path, Status: 200, ResponseBody: []byte("body")}); err != nil {
			t.Errorf("%s: %v", path, err)
		}
	}
}

// Recorders that queued behind the write lock share transactions of at most
// maxWriteBatch, in the order they came, and get the causal generation of a
// moment after their commit.
func TestWriteBatchSharesTransactions(t *testing.T) {
	t.Parallel()
	tr, _ := openTraffic(t)
	const n = maxWriteBatch + 36
	var used []*sql.Tx
	var recorders []func()
	for i := range n {
		recorders = append(recorders, func() {
			gen, err := tr.write(func() {}, func(tx *sql.Tx) error {
				used = append(used, tx) // under the write lock
				if i == 0 {
					tr.causalGen.Add(1)
				}
				return nil
			})
			if err != nil || gen == 0 && i == 0 {
				t.Errorf("write %d = generation %d, %v", i, gen, err)
			}
		})
	}
	whileLocked(t, tr, nil, recorders...)
	if len(used) != n {
		t.Fatalf("%d writes ran, want %d", len(used), n)
	}
	var sizes []int
	for i := range used {
		if i == 0 || used[i] != used[i-1] {
			sizes = append(sizes, 0)
		}
		sizes[len(sizes)-1]++
	}
	if !slices.Equal(sizes, []int{maxWriteBatch, n - maxWriteBatch}) {
		t.Fatalf("transactions of %v writes", sizes)
	}
	if tr.writes.busy || len(tr.writes.waiting) != 0 {
		t.Fatal("the queue is not idle after its last batch")
	}
}

// One write that fails in any way costs only itself, wherever it stands in the
// batch, and its caller learns of it.
func TestWriteBatchIsolatesFailures(t *testing.T) {
	t.Parallel()
	insert := func(tx *sql.Tx, id string) error {
		_, err := tx.Exec(`INSERT INTO exchanges(id,url) VALUES(?,'bad')`, id)
		return err
	}
	for name, bad := range map[string]struct {
		place func()
		store func(*sql.Tx) error
		want  string
	}{
		"error":           {func() {}, func(tx *sql.Tx) error { return errors.Join(insert(tx, "bad"), errors.New("no good")) }, "no good"},
		"constraint":      {func() {}, func(tx *sql.Tx) error { return errors.Join(insert(tx, "bad"), insert(tx, "bad")) }, "UNIQUE"},
		"rolls back":      {func() {}, func(tx *sql.Tx) error { return insert(tx, "rollback") }, "whole transaction"},
		"commit fails":    {func() {}, func(tx *sql.Tx) error { _, err := tx.Exec(`INSERT INTO child VALUES(1)`); return err }, "committing: "},
		"panics in store": {func() {}, func(tx *sql.Tx) error { _ = insert(tx, "bad"); panic("store") }, "panic store"},
		"panics in place": {func() { panic("place") }, func(tx *sql.Tx) error { return insert(tx, "bad") }, "panic place"},
		"disk full":       {func() {}, func(tx *sql.Tx) error { _, err := tx.Exec(`INSERT INTO child VALUES(zeroblob(8<<20))`); return err }, "disk is full"},
	} {
		t.Run(name, func(t *testing.T) {
			tr, _ := openTraffic(t)
			tr.db.SetMaxOpenConns(1) // foreign_keys and max_page_count belong to a connection
			if _, err := tr.db.Exec(`PRAGMA foreign_keys=ON;
PRAGMA max_page_count=1000;
CREATE TABLE parent(id INTEGER PRIMARY KEY);
CREATE TABLE child(id INTEGER REFERENCES parent(id) DEFERRABLE INITIALLY DEFERRED);
CREATE TRIGGER ends_transaction BEFORE INSERT ON exchanges WHEN new.id='rollback' BEGIN SELECT RAISE(ROLLBACK, 'whole transaction'); END`); err != nil {
				t.Fatal(err)
			}
			const good = 6
			var got []string
			var mu sync.Mutex
			failing := func() {
				var err error
				defer func() {
					mu.Lock()
					defer mu.Unlock()
					if v := recover(); v != nil {
						got = append(got, fmt.Sprintf("panic %v", v))
					} else {
						got = append(got, fmt.Sprint(err))
					}
				}()
				_, err = tr.write(bad.place, bad.store)
			}
			recorders := []func(){failing}
			for i := range good {
				recorders = append(recorders, recordPath(t, tr, i))
			}
			recorders = append(recorders, failing)
			whileLocked(t, tr, nil, recorders...)
			if len(got) != 2 || !strings.Contains(got[0], bad.want) || !strings.Contains(got[1], bad.want) {
				t.Fatalf("the failing writes returned %q, want %q", got, bad.want)
			}
			recordPath(t, tr, good)() // the queue still works
			for _, table := range []string{"exchanges", "exchange_bodies"} {
				if n := countRows(t, tr, table); n != good+1 {
					t.Fatalf("%s has %d rows, want the %d good ones", table, n, good+1)
				}
			}
			for i := range good + 1 {
				exchangeIDByPath(t, tr, fmt.Sprintf("/good/%d", i))
			}
		})
	}
}

// With the database gone every queued recorder returns, the wire path with an
// error and the proxy path with a log line.
func TestWriteBatchOnClosedDatabase(t *testing.T) {
	tr, _ := openTraffic(t)
	logs := captureLog(t)
	var errs [4]error
	var recorders []func()
	for i := range errs {
		recorders = append(recorders, func() {
			_, errs[i] = tr.RecordWireExchange(WireExchange{Method: "GET", URL: "http://batch.example/w", Status: 200})
		}, func() { tr.record(newFlow("batch.example", "GET", "/p", nil, nil)) })
	}
	whileLocked(t, tr, func() { tr.db.Close() }, recorders...)
	for _, err := range errs {
		if err == nil || !strings.HasPrefix(err.Error(), "beginning transaction: ") {
			t.Errorf("wire error = %v", err)
		}
	}
	if n := strings.Count(logs.String(), `failed to record exchange`); n != len(errs) {
		t.Errorf("%d log lines, want %d", n, len(errs))
	}
}

func blobFiles(t *testing.T, dir string) (stored, staged []string) {
	t.Helper()
	for _, root := range []struct {
		path string
		out  *[]string
	}{{filepath.Join(dir, "_blobs", "sha256"), &stored}, {stagingDir(dir), &staged}} {
		err := filepath.WalkDir(root.path, func(p string, d os.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if !d.IsDir() {
				*root.out = append(*root.out, p)
			}
			return nil
		})
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			t.Fatal(err)
		}
	}
	return stored, staged
}

func hashOf(body []byte) string {
	sum := sha256.Sum256(body)
	return hex.EncodeToString(sum[:])
}

// A large body is on disk before the write lock is taken, out of the reach of the
// collector, and enters the store only under the lock, by a rename.
func TestLargeBodyIsStagedOutsideTheLock(t *testing.T) {
	t.Parallel()
	tr, dir := openTraffic(t)
	body := func(c string) []byte { return bytes.Repeat([]byte(c), maxInlineBody+1) }
	shared, asked, wireAsked, wireAnswer, reused := body("s"), body("a"), body("w"), body("x"), body("r")
	// Nothing refers to this one, so the collector takes it away between the look
	// at it and the lock.
	if tr.spill(reused, "text/plain").hash == "" {
		t.Fatal("no blob")
	}
	var recorders []func()
	const writers = 8
	for i := range writers {
		recorders = append(recorders, func() {
			tr.record(newFlow("blob.example", "GET", fmt.Sprintf("/shared/%d", i), nil, shared))
		})
	}
	recorders = append(recorders,
		func() { tr.record(newFlow("blob.example", "POST", "/asked", asked, nil)) },
		func() {
			if _, err := tr.RecordWireExchange(WireExchange{Method: "POST", URL: "http://blob.example/wire", Status: 200, RequestBody: wireAsked, ResponseBody: wireAnswer}); err != nil {
				t.Error(err)
			}
		},
		func() { tr.record(newFlow("blob.example", "GET", "/reused", nil, reused)) })
	stagedFiles := map[string][]os.FileInfo{} // by hash
	whileLocked(t, tr, func() {
		stored, staged := blobFiles(t, dir)
		if len(stored) != 1 || len(staged) != writers+3 {
			t.Errorf("under the lock: %d stored and %d staged files, want 1 and %d", len(stored), len(staged), writers+3)
		}
		for _, p := range staged {
			info, err := os.Stat(p)
			if err != nil {
				t.Error(err)
				continue
			}
			hash, _, _ := strings.Cut(filepath.Base(p), ".")
			stagedFiles[hash] = append(stagedFiles[hash], info)
			if runtime.GOOS != "windows" && info.Mode().Perm() != 0o600 {
				t.Errorf("%s: mode %v, want 0600", p, info.Mode())
			}
		}
		if info, err := os.Stat(stagingDir(dir)); err != nil || runtime.GOOS != "windows" && info.Mode().Perm() != 0o700 {
			t.Errorf("staging directory: %v, %v, want mode 0700", info, err)
		}
		if err := tr.gcBlobs(); err != nil {
			t.Error(err)
		}
		if stored, _ := blobFiles(t, dir); len(stored) != 0 {
			t.Errorf("the collector left %v", stored)
		}
	}, recorders...)

	if stored, staged := blobFiles(t, dir); len(stored) != 5 || len(staged) != 0 {
		t.Fatalf("%d stored and %d staged files, want 5 and 0", len(stored), len(staged))
	}
	if err := tr.gcBlobs(); err != nil {
		t.Fatal(err)
	}
	for name, body := range map[string][]byte{"shared": shared, "asked": asked, "wire asked": wireAsked, "wire answer": wireAnswer, "reused": reused} {
		f, _, err := tr.Blob(hashOf(body))
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		info, statErr := f.Stat()
		got, err := io.ReadAll(f)
		f.Close()
		if err != nil || statErr != nil || !bytes.Equal(got, body) {
			t.Fatalf("%s reads back as %d bytes, %v, %v", name, len(got), err, statErr)
		}
		if own := stagedFiles[hashOf(body)]; name != "reused" && !slices.ContainsFunc(own, func(s os.FileInfo) bool { return os.SameFile(s, info) }) {
			t.Errorf("%s was written a second time", name)
		}
	}
	if n := countRows(t, tr, "blob_refs"); n != writers+4 {
		t.Fatalf("%d blob references, want %d", n, writers+4)
	}
}

// What a crash can leave behind: a staged file, and under the final name a file
// of the right size with other content.
func TestBlobLeftoversOfACrash(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	body := bytes.Repeat([]byte("b"), maxInlineBody+1)
	final := filepath.Join(dir, "_blobs", "sha256", hashOf(body)[:2], hashOf(body)+".bin")
	leftover := filepath.Join(stagingDir(dir), "x.1.tmp")
	for p, content := range map[string][]byte{final: make([]byte, len(body)), leftover: []byte("half")} {
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, content, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	tr, err := Open(dir, "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tr.Close()
	if _, staged := blobFiles(t, dir); len(staged) != 0 {
		t.Fatalf("staged files after Open: %v", staged)
	}
	tr.record(newFlow("blob.example", "GET", "/", nil, body))
	if got, err := os.ReadFile(final); err != nil || !bytes.Equal(got, body) {
		t.Fatalf("the broken file was kept (%v)", err)
	}
}

// Without the staging directory the body is written under the lock. Without the
// store itself the proxy keeps the preview, and the wire path reports the error
// and writes no row. Neither costs the other recordings of the batch.
func TestBlobWriteFailures(t *testing.T) {
	t.Parallel()
	tr, dir := openTraffic(t)
	big := bytes.Repeat([]byte("b"), maxInlineBody+1)
	if err := os.RemoveAll(stagingDir(dir)); err != nil {
		t.Fatal(err)
	}
	tr.record(newFlow("blob.example", "GET", "/unstaged", nil, big))
	if stored, _ := blobFiles(t, dir); len(stored) != 1 {
		t.Fatalf("%d stored files, want 1", len(stored))
	}

	// The same when it goes away between the staging and the rename.
	if err := resetStaging(dir); err != nil {
		t.Fatal(err)
	}
	lost := bytes.Repeat([]byte("l"), maxInlineBody+1)
	whileLocked(t, tr, func() {
		if err := os.RemoveAll(stagingDir(dir)); err != nil {
			t.Error(err)
		}
	}, func() { tr.record(newFlow("blob.example", "GET", "/lost", nil, lost)) })
	if f, _, err := tr.Blob(hashOf(lost)); err != nil {
		t.Fatal(err)
	} else {
		f.Close()
	}

	if err := resetStaging(dir); err != nil {
		t.Fatal(err)
	}
	store := filepath.Join(dir, "_blobs", "sha256")
	if err := os.RemoveAll(store); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(store, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	var wireErr error
	whileLocked(t, tr, nil, recordPath(t, tr, 0),
		func() {
			_, wireErr = tr.RecordWireExchange(WireExchange{Method: "GET", URL: "http://blob.example/wire", Status: 200, ResponseBody: big})
		},
		func() { tr.record(newFlow("blob.example", "GET", "/preview", nil, big)) },
		recordPath(t, tr, 1))
	if entries, err := os.ReadDir(stagingDir(dir)); err != nil || len(entries) != 0 {
		t.Fatalf("staging directory holds %v, %v", entries, err)
	}
	if wireErr == nil || !strings.HasPrefix(wireErr.Error(), "spilling response body: ") {
		t.Fatalf("wire error = %v", wireErr)
	}
	if n := countRows(t, tr, "exchanges"); n != 5 {
		t.Fatalf("%d exchanges, want 5", n)
	}
	var preview []byte
	var hash sql.NullString
	if err := tr.db.QueryRow(`SELECT resp_body, resp_blob FROM exchange_bodies WHERE id=?`, exchangeIDByPath(t, tr, "/preview")).Scan(&preview, &hash); err != nil {
		t.Fatal(err)
	}
	if len(preview) != blobPreview || hash.Valid {
		t.Fatalf("preview of %d bytes, blob %v", len(preview), hash)
	}
}
