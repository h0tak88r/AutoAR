package db

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"math/rand"
	"os"
	"strings"
	"sync"
	"testing"
	"testing/iotest"
	"time"
)

func saveTestFile(t testing.TB, scanID, name string, data []byte) {
	t.Helper()
	err := SaveScanFile(&ScanArtifact{ScanID: scanID, FileName: name, Key: "new-results/" + scanID + "/" + name}, ContentOf(data))
	if err != nil {
		t.Fatalf("save %s of %s: %v", name, scanID, err)
	}
}

func readTestFile(t testing.TB, scanID, name string) []byte {
	t.Helper()
	f, err := OpenScanFile(scanID, name)
	if err != nil {
		t.Fatalf("open %s of %s: %v", name, scanID, err)
	}
	data, err := io.ReadAll(f)
	if err != nil {
		t.Fatalf("read %s of %s: %v", name, scanID, err)
	}
	if int64(len(data)) != f.Size {
		t.Fatalf("%s: read %d bytes, its size is %d", name, len(data), f.Size)
	}
	return data
}

func countRows(t testing.TB, table string) (n int) {
	t.Helper()
	if err := dbInstance.(*PostgresDB).pool.QueryRow(t.Context(), `SELECT count(*) FROM `+table).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func TestScanFileComesBackAsItWas(t *testing.T) {
	testDB(t)
	random := make([]byte, 2*scanFilePart+12345)
	rand.New(rand.NewSource(1)).Read(random)
	for name, data := range map[string][]byte{
		"empty.txt": {}, "one.txt": []byte("a"), "text.txt": []byte(strings.Repeat("https://example.com/a?b=1\n", 300_000)),
		"part.bin": random[:scanFilePart], "part-and-one.bin": random[:scanFilePart+1], "parts.bin": random,
	} {
		saveTestFile(t, "scan-a", name, data)
		if got := readTestFile(t, "scan-a", name); !bytes.Equal(got, data) {
			t.Errorf("%s: %d bytes came back, not the %d that went in", name, len(got), len(data))
		}
	}
	f, err := OpenScanFile("scan-a", "sub/dir/parts.bin")
	if err != nil {
		t.Fatal(err)
	}
	if err := iotest.TestReader(f, random); err != nil {
		t.Error(err)
	}
	for _, c := range [][2]string{{"scan-a", "none.txt"}, {"scan-b", "one.txt"}} {
		if _, err := OpenScanFile(c[0], c[1]); !errors.Is(err, ErrNoScanFile) {
			t.Errorf("open %v: %v, want ErrNoScanFile", c, err)
		}
	}
}

func TestSameScanFileIsKeptOnceUntilItsLastScanGoes(t *testing.T) {
	testDB(t)
	for _, id := range []string{"scan-a", "scan-b"} {
		if err := CreateScan(&ScanRecord{ScanID: id, ScanType: "urls", Target: id + ".example.com", Status: "completed", StartedAt: time.Now()}); err != nil {
			t.Fatal(err)
		}
		saveTestFile(t, id, "urls.txt", []byte("https://example.com/\n"))
	}
	saveTestFile(t, "scan-a", "own.txt", []byte("only in a"))
	if n := countRows(t, "scan_files"); n != 2 {
		t.Fatalf("%d files are stored, want 2", n)
	}
	if err := DeleteScan("scan-a"); err != nil {
		t.Fatal(err)
	}
	if got := string(readTestFile(t, "scan-b", "urls.txt")); got != "https://example.com/\n" {
		t.Errorf("the other scan's file = %q", got)
	}
	if n := countRows(t, "scan_files"); n != 1 {
		t.Errorf("%d files are stored after the first scan went, want 1", n)
	}
	if _, err := InsertOrGetDomain("scan-b.example.com"); err != nil {
		t.Fatal(err)
	}
	if err := DeleteDomain("scan-b.example.com"); err != nil {
		t.Fatal(err)
	}
	if files, parts := countRows(t, "scan_files"), countRows(t, "scan_file_parts"); files != 0 || parts != 0 {
		t.Errorf("%d files and %d parts are left with no scan", files, parts)
	}
}

func TestScanFileWrittenAgainReplacesTheOneBefore(t *testing.T) {
	testDB(t)
	for _, v := range []string{"first", "second", "second", "third"} {
		saveTestFile(t, "scan-a", "live.json", []byte(v))
		if got := string(readTestFile(t, "scan-a", "live.json")); got != v {
			t.Fatalf("got %q after writing %q", got, v)
		}
	}
	if rows, files := countRows(t, "scan_artifacts"), countRows(t, "scan_files"); rows != 1 || files != 1 {
		t.Errorf("%d rows and %d files, want one of each", rows, files)
	}
}

func TestScanFileThatCannotBeReadIsListedAndStoredLater(t *testing.T) {
	testDB(t)
	path := t.TempDir() + "/late.txt"
	art := &ScanArtifact{ScanID: "scan-a", FileName: "late.txt", LocalPath: path, Key: "new-results/scan-a/late.txt", SizeBytes: 4}
	if err := SaveScanFile(art, ContentAt(path)); err == nil {
		t.Fatal("a file that is not there was stored")
	}
	list, err := ListMissingScanFiles(0, 10)
	if err != nil || len(list) != 1 || list[0].FileName != "late.txt" || list[0].LocalPath != path || list[0].Key != art.Key || list[0].SizeBytes != 4 {
		t.Fatalf("missing = %+v, %v", list, err)
	}
	if err := os.WriteFile(path, []byte("here"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := StoreMissingScanFile(list[0], ContentAt(path)); err != nil {
		t.Fatal(err)
	}
	if got := string(readTestFile(t, "scan-a", "late.txt")); got != "here" {
		t.Errorf("got %q", got)
	}
	if list, _ := ListMissingScanFiles(0, 10); len(list) != 0 {
		t.Errorf("still missing: %+v", list)
	}
}

// What is noted as stored has been read back: a file whose parts do not give its
// hash stays on the list.
func TestStoreMissingScanFileComparesWhatItStored(t *testing.T) {
	d := testDB(t)
	if err := AppendScanArtifact(&ScanArtifact{ScanID: "scan-a", FileName: "a.txt", Key: "k"}); err != nil {
		t.Fatal(err)
	}
	list, err := ListMissingScanFiles(0, 10)
	if err != nil || len(list) != 1 {
		t.Fatalf("missing = %+v, %v", list, err)
	}
	hash, size, _ := hashOf(ContentOf([]byte("content")))
	if _, err := d.pool.Exec(t.Context(), `INSERT INTO scan_files (hash, size_bytes) VALUES ($1, $2)`, hash, size); err != nil {
		t.Fatal(err)
	}
	if err := StoreMissingScanFile(list[0], ContentOf([]byte("content"))); err == nil {
		t.Error("a file without its parts was taken for stored")
	}
	if list, _ := ListMissingScanFiles(0, 10); len(list) != 1 {
		t.Error("the file is off the list")
	}
}

// A tool may still be writing: what is stored under a hash is always what has
// that hash.
func TestScanFileThatChangesWhileItIsRead(t *testing.T) {
	testDB(t)
	n := 0
	err := SaveScanFile(&ScanArtifact{ScanID: "scan-a", FileName: "grows.txt", Key: "k"}, func() (io.ReadCloser, error) {
		n++
		return ContentOf([]byte(strings.Repeat("line\n", min(n, 3))))()
	})
	if err != nil {
		t.Fatal(err)
	}
	if got := string(readTestFile(t, "scan-a", "grows.txt")); got != "line\nline\nline\n" {
		t.Errorf("got %q", got)
	}
	if files, parts := countRows(t, "scan_files"), countRows(t, "scan_file_parts"); files != 1 || parts != 1 {
		t.Errorf("%d files and %d parts, want one of each", files, parts)
	}
}

func TestScanFileThatGoesWhileItIsReadEndsInAnError(t *testing.T) {
	testDB(t)
	data := make([]byte, 2*scanFilePart)
	rand.New(rand.NewSource(2)).Read(data)
	if err := CreateScan(&ScanRecord{ScanID: "scan-a", ScanType: "urls", Target: "example.com", Status: "completed", StartedAt: time.Now()}); err != nil {
		t.Fatal(err)
	}
	saveTestFile(t, "scan-a", "big.bin", data)
	f, err := OpenScanFile("scan-a", "big.bin")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.CopyN(io.Discard, f, 10); err != nil {
		t.Fatal(err)
	}
	if err := DeleteScan("scan-a"); err != nil {
		t.Fatal(err)
	}
	if n, err := io.Copy(io.Discard, f); err == nil {
		t.Errorf("the reader ended after %d bytes as if that was the file", n+10)
	}
}

// Scans that store the same files while others with them are deleted.
func TestScanFilesOfManyScansAtOnce(t *testing.T) {
	testDB(t)
	var wg sync.WaitGroup
	for w := range 6 {
		wg.Go(func() {
			for i := range 15 {
				id := fmt.Sprintf("scan-%d-%d", w, i)
				if err := CreateScan(&ScanRecord{ScanID: id, ScanType: "urls", Target: "example.com", Status: "completed", StartedAt: time.Now()}); err != nil {
					t.Error(err)
					return
				}
				content := []byte(fmt.Sprintf("the same for all, round %d", i%3))
				if err := SaveScanFile(&ScanArtifact{ScanID: id, FileName: "a.txt", Key: id + "/a.txt"}, ContentOf(content)); err != nil {
					t.Errorf("%s: %v", id, err)
				}
				if f, err := OpenScanFile(id, "a.txt"); err != nil {
					t.Errorf("%s: %v", id, err)
				} else if got, err := io.ReadAll(f); err != nil || !bytes.Equal(got, content) {
					t.Errorf("%s: %q, %v", id, got, err)
				}
				if i%2 == 0 {
					if err := DeleteScan(id); err != nil {
						t.Errorf("%s: %v", id, err)
					}
				}
			}
		})
	}
	wg.Wait()
	if err := dropUnusedScanFiles(); err != nil {
		t.Fatal(err)
	}
	if n := countRows(t, "scan_files"); n != 3 {
		t.Errorf("%d files are stored, want 3", n)
	}
}

// 7.3 does not know file_hash: a file that it writes again keeps the hash of what
// was there before.
func TestScanFileThatAnOlderVersionWroteAgain(t *testing.T) {
	d := testDB(t)
	saveTestFile(t, "scan-a", "a.txt", []byte("before"))
	if _, err := d.pool.Exec(t.Context(), `UPDATE scan_artifacts SET size_bytes = 9, public_url = 'https://files.example.com/a.txt'`); err != nil {
		t.Fatal(err)
	}
	list, err := ListMissingScanFiles(0, 10)
	if err != nil || len(list) != 1 || !list[0].OnR2 || list[0].Hash == "" {
		t.Fatalf("missing = %+v, %v", list, err)
	}
	if err := StoreMissingScanFile(list[0], ContentOf([]byte("the later"))); err != nil {
		t.Fatal(err)
	}
	if got := string(readTestFile(t, "scan-a", "a.txt")); got != "the later" {
		t.Errorf("got %q", got)
	}
	if list, _ := ListMissingScanFiles(0, 10); len(list) != 0 || countRows(t, "scan_files") != 1 {
		t.Errorf("still missing: %+v; %d files", list, countRows(t, "scan_files"))
	}
}

// A backup of 7.3 brings its own scan_artifacts; the tables it does not know stay.
func TestScanFilesAfterAnOlderBackupIsRestored(t *testing.T) {
	d := testDB(t)
	saveTestFile(t, "scan-a", "a.txt", []byte("a"))
	if _, err := d.pool.Exec(t.Context(), `ALTER TABLE scan_artifacts DROP COLUMN file_hash`); err != nil {
		t.Fatal(err)
	}
	scanFilesReady = lazyTables{} // AutoAR starts again after a restore
	list, err := ListMissingScanFiles(0, 10)
	if err != nil || len(list) != 1 {
		t.Fatalf("missing = %+v, %v", list, err)
	}
	if err := StoreMissingScanFile(list[0], ContentOf([]byte("a"))); err != nil {
		t.Fatal(err)
	}
	saveTestFile(t, "scan-a", "b.txt", []byte("b"))
	if a, b := string(readTestFile(t, "scan-a", "a.txt")), string(readTestFile(t, "scan-a", "b.txt")); a != "a" || b != "b" {
		t.Errorf("got %q and %q", a, b)
	}
}

func TestScanFileTablesMadeByManyAtOnce(t *testing.T) {
	d := testDB(t)
	for range 5 {
		if _, err := d.pool.Exec(t.Context(), `DROP TABLE IF EXISTS scan_files, scan_file_parts CASCADE; ALTER TABLE scan_artifacts DROP COLUMN IF EXISTS file_hash`); err != nil {
			t.Fatal(err)
		}
		done := make(chan error)
		for range 8 {
			go func() {
				_, err := d.pool.Exec(context.Background(), scanFilesSchema[0])
				done <- err
			}()
		}
		for range 8 {
			if err := <-done; err != nil {
				t.Error(err)
			}
		}
	}
}

func TestArtifactListSaysWhatIsStored(t *testing.T) {
	testDB(t)
	saveTestFile(t, "scan-a", "a.txt", []byte("a"))
	if err := AppendScanArtifact(&ScanArtifact{ScanID: "scan-a", FileName: "b.txt"}); err != nil {
		t.Fatal(err)
	}
	list, err := ListScanArtifacts("scan-a")
	if err != nil || len(list) != 2 {
		t.Fatalf("%d files, %v", len(list), err)
	}
	for _, a := range list {
		if a.Stored != (a.FileName == "a.txt") {
			t.Errorf("%s: stored = %v", a.FileName, a.Stored)
		}
	}
}

// A backup reads the tables for minutes, and every process prepares the database
// when it starts: that must not wait, or everybody after it waits too.
func TestInitSchemaWhileABackupReads(t *testing.T) {
	d := testDB(t)
	tx, err := d.pool.Begin(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(context.Background())
	if _, err := tx.Exec(t.Context(), `DO $$ DECLARE t TEXT; BEGIN
		FOR t IN SELECT tablename FROM pg_tables WHERE schemaname = current_schema() LOOP
			EXECUTE format('LOCK TABLE %I IN ACCESS SHARE MODE', t);
		END LOOP; END $$`); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- d.InitSchema() }()
	select {
	case err := <-done:
		if err != nil {
			t.Error(err)
		}
	case <-time.After(20 * time.Second):
		waits := ""
		_ = d.pool.QueryRow(context.Background(), `SELECT COALESCE(string_agg(left(query, 200), ' | '), '') FROM pg_stat_activity
			WHERE datname = current_database() AND wait_event_type = 'Lock'`).Scan(&waits)
		t.Errorf("preparing the database waits for the backup: %s", waits)
		_ = tx.Rollback(context.Background())
		<-done
	}
}

// A backup reads the tables for minutes, and every scan process opens the store:
// that must not wait, or everybody after it waits too.
func TestScanFilesOpenWhileABackupReads(t *testing.T) {
	d := testDB(t)
	saveTestFile(t, "scan-a", "a.txt", []byte("a"))
	tx, err := d.pool.Begin(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(t.Context())
	if _, err := tx.Exec(t.Context(), `LOCK TABLE scan_artifacts, scan_files, scan_file_parts IN ACCESS SHARE MODE`); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		var fresh lazyTables // as in a new process
		_, err := fresh.open("scan files", scanFilesSchema)
		done <- err
	}()
	select {
	case err := <-done:
		if err != nil {
			t.Error(err)
		}
	case <-time.After(10 * time.Second):
		t.Error("opening the store waits for the backup")
	}
}
