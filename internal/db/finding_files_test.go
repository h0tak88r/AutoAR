package db

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"math/rand"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"
)

func testFinding(t testing.TB, title string) int64 {
	t.Helper()
	f := &Finding{Title: title, Host: "app.example.com", Status: "discovered"}
	if err := CreateFinding(f); err != nil {
		t.Fatal(err)
	}
	return f.ID
}

func addTestFile(t testing.TB, finding int64, name string, data []byte) *FindingFile {
	t.Helper()
	f, err := AddFindingFile(finding, "sam", name, ContentOf(data))
	if err != nil {
		t.Fatalf("add %s: %v", name, err)
	}
	return f
}

// readFindingFile reads a file back; "" stands for one that the finding does not have.
func readFindingFile(t testing.TB, finding, id int64) string {
	t.Helper()
	f, content, err := OpenFindingFile(finding, id)
	if errors.Is(err, ErrNoFindingFile) {
		return ""
	}
	if err != nil {
		t.Fatal(err)
	}
	data, err := io.ReadAll(content)
	if err != nil {
		t.Fatal(err)
	}
	if int64(len(data)) != f.Size || f.Size != content.Size {
		t.Fatalf("%s: %d bytes came back, its size is %d", f.Name, len(data), f.Size)
	}
	return string(data)
}

func TestFindingFilesComeBackAsTheyWere(t *testing.T) {
	testDB(t)
	id, other := testFinding(t, "IDOR in /api/invoices"), testFinding(t, "Another")
	random := make([]byte, 2*scanFilePart+12345)
	rand.New(rand.NewSource(3)).Read(random)
	files := []struct {
		name, kind string
		data       []byte
	}{
		{"one.txt", "text/plain", []byte("a")},
		{"requests.har", "text/plain", []byte(strings.Repeat(`{"url":"https://example.com/"}`+"\n", 300_000))},
		{"parts.bin", "application/octet-stream", random},
		{"poc.png", "image/png", []byte("\x89PNG\r\n\x1a\n and so on")},
		{"not-a-picture.png", "text/html", []byte("<html><script>1</script></html>")},
	}
	var ids []int64
	for _, f := range files {
		got := addTestFile(t, id, f.name, f.data)
		if got.ID == 0 || got.Name != f.name || got.Type != f.kind || got.Size != int64(len(f.data)) || got.Author != "sam" || got.CreatedAt == 0 {
			t.Errorf("%s was added as %+v", f.name, got)
		}
		if back := readFindingFile(t, id, got.ID); back != string(f.data) {
			t.Errorf("%s: %d bytes came back, not the %d that went in", f.name, len(back), len(f.data))
		}
		if readFindingFile(t, other, got.ID) != "" {
			t.Errorf("%s is read through another finding", f.name)
		}
		ids = append(ids, got.ID)
	}
	list, err := ListFindingFiles(id)
	if err != nil || len(list) != len(files) {
		t.Fatalf("list = %+v, %v", list, err)
	}
	for i, f := range list {
		if f.ID != ids[i] || f.Name != files[i].name || f.Type != files[i].kind {
			t.Errorf("place %d of the list has %+v", i, f)
		}
	}
	if list, err := ListFindingFiles(other); err != nil || len(list) != 0 {
		t.Errorf("the other finding has %+v, %v", list, err)
	}

	if _, err := DeleteFindingFile(other, ids[0]); !errors.Is(err, ErrNoFindingFile) {
		t.Errorf("deleted through another finding: %v", err)
	}
	if name, err := DeleteFindingFile(id, ids[0]); err != nil || name != "one.txt" {
		t.Errorf("delete: %q, %v", name, err)
	}
	if _, err := DeleteFindingFile(id, ids[0]); !errors.Is(err, ErrNoFindingFile) {
		t.Errorf("deleted twice: %v", err)
	}
	if n := countRows(t, "scan_files"); n != len(files)-1 {
		t.Errorf("%d files are stored, want %d", n, len(files)-1)
	}
}

func TestFindingFileLimits(t *testing.T) {
	testDB(t)
	id := testFinding(t, "Full")
	refused := func(finding int64, want error, content FileContent) {
		t.Helper()
		if f, err := AddFindingFile(finding, "sam", "a.txt", content); !errors.Is(err, want) {
			t.Errorf("got %+v, %v, want %v", f, err, want)
		}
	}
	refused(id+1, ErrFindingNotFound, ContentOf([]byte("nobody's")))
	refused(id, ErrFindingFileEmpty, ContentOf(nil))
	refused(id, ErrFindingFileLarge, func() (io.ReadCloser, error) {
		return io.NopCloser(io.LimitReader(zeros{}, MaxFindingFile+1)), nil
	})
	if n := countRows(t, "scan_files"); n != 0 {
		t.Errorf("%d refused files are stored", n)
	}

	// Many at once, and no more than there is room for.
	var wg sync.WaitGroup
	var mu sync.Mutex
	full := 0
	for i := range MaxFindingFiles + 5 {
		wg.Go(func() {
			_, err := AddFindingFile(id, "sam", "a.txt", ContentOf([]byte(fmt.Sprint(i))))
			if errors.Is(err, ErrFindingFilesFull) {
				mu.Lock()
				full++
				mu.Unlock()
			} else if err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	if list, err := ListFindingFiles(id); err != nil || len(list) != MaxFindingFiles || full != 5 {
		t.Errorf("%d files, %d refused, %v", len(list), full, err)
	}
	if n := countRows(t, "scan_files"); n != MaxFindingFiles {
		t.Errorf("%d files are stored, want %d", n, MaxFindingFiles)
	}
}

type zeros struct{}

func (zeros) Read(b []byte) (int, error) { clear(b); return len(b), nil }

func TestFindingFileName(t *testing.T) {
	for in, want := range map[string]string{
		"poc.png": "poc.png", " a b.txt ": "a b.txt", "../../etc/passwd": "passwd", `C:\fakepath\shot.png`: "shot.png", "/": "file", "": "file", "..": "file",
		"a\r\nSet-Cookie: x\x00\x7f.txt": "aSet-Cookie: x.txt", `it's "it".txt`: "its it.txt", "\u202egnp.exe": "gnp.exe", "bad\xff.txt": "bad.txt", "لقطة.png": "لقطة.png",
		strings.Repeat("ا", 300) + ".png":          strings.Repeat("ا", 146) + ".png",
		"a." + strings.Repeat("b", 300):            "a." + strings.Repeat("b", 148),
		"dir/" + strings.Repeat("c", 150):          strings.Repeat("c", 150),
		"x" + strings.Repeat(" ", 3) + "/":         "file",
		strings.Repeat("d", 149) + " and more":     strings.Repeat("d", 149), // cut after the space
		strings.Repeat("e", 145) + " and more.png": strings.Repeat("e", 145) + ".png",
	} {
		if got := FindingFileName(in); got != want || utf8.RuneCountInString(got) > 150 {
			t.Errorf("%q became %q, want %q", in, got, want)
		}
	}
}

// What a scan and a finding have both is stored once, and stays until neither has it.
func TestFindingFileAndScanFileShareTheirContent(t *testing.T) {
	testDB(t)
	scan := func(id, content string) {
		t.Helper()
		if err := CreateScan(&ScanRecord{ScanID: id, ScanType: "urls", Target: "example.com", Status: "completed", StartedAt: time.Now()}); err != nil {
			t.Fatal(err)
		}
		saveTestFile(t, id, "urls.txt", []byte(content))
	}
	stored := func(want int) {
		t.Helper()
		if n := countRows(t, "scan_files"); n != want {
			t.Errorf("%d files are stored, want %d", n, want)
		}
	}
	id := testFinding(t, "Shared")

	scan("scan-a", "in both")
	kept := addTestFile(t, id, "urls.txt", []byte("in both"))
	stored(1)
	if err := DeleteScan("scan-a"); err != nil {
		t.Fatal(err)
	}
	if got := readFindingFile(t, id, kept.ID); got != "in both" {
		t.Errorf("after the scan went: %q", got)
	}

	scan("scan-b", "in both")
	if _, err := DeleteFindingFile(id, kept.ID); err != nil {
		t.Fatal(err)
	}
	if got := string(readTestFile(t, "scan-b", "urls.txt")); got != "in both" {
		t.Errorf("after the finding's file went: %q", got)
	}
	saveTestFile(t, "scan-b", "urls.txt", []byte("written again"))
	stored(1)

	// A scan's file that is written again, a domain that goes and the whole sweep.
	kept = addTestFile(t, id, "urls.txt", []byte("written again"))
	saveTestFile(t, "scan-b", "urls.txt", []byte("and again"))
	if _, err := InsertOrGetDomain("example.com"); err != nil {
		t.Fatal(err)
	}
	if err := DeleteDomain("example.com"); err != nil {
		t.Fatal(err)
	}
	if err := dropUnusedScanFiles(); err != nil {
		t.Fatal(err)
	}
	stored(1)
	if got := readFindingFile(t, id, kept.ID); got != "written again" {
		t.Errorf("after everything else went: %q", got)
	}

	// The same content twice on findings.
	other := testFinding(t, "Has it too")
	twice := addTestFile(t, other, "again.txt", []byte("written again"))
	stored(1)
	if n, err := DeleteFindings([]int64{id}); err != nil || n != 1 {
		t.Fatal(n, err)
	}
	if got := readFindingFile(t, other, twice.ID); got != "written again" {
		t.Errorf("after the first finding went: %q", got)
	}
	if n := countRows(t, "finding_files"); n != 1 {
		t.Errorf("%d rows are left, want 1", n)
	}
	if n, err := DeleteFindingsByFilter(FindingFilter{Q: "Has it too"}); err != nil || n != 1 {
		t.Fatal(n, err)
	}
	stored(0)
	if files, parts := countRows(t, "finding_files"), countRows(t, "scan_file_parts"); files != 0 || parts != 0 {
		t.Errorf("%d rows and %d parts are left with no finding", files, parts)
	}
}

// Whoever deletes from scan_files, an older version that does not know this table too:
// what a finding has stays, also when it takes the content at that very moment.
func TestContentOfAFindingFileIsNeverDeleted(t *testing.T) {
	d := testDB(t)
	id := testFinding(t, "Proof")
	kept := addTestFile(t, id, "proof.txt", []byte("proof"))
	saveTestFile(t, "scan-a", "a.txt", []byte("of a scan"))
	if _, err := d.pool.Exec(t.Context(), `DELETE FROM scan_artifacts`); err != nil {
		t.Fatal(err)
	}
	old := `DELETE FROM scan_files f WHERE NOT EXISTS (SELECT 1 FROM scan_artifacts a WHERE a.file_hash = f.hash)`
	if tag, err := d.pool.Exec(t.Context(), old); err != nil || tag.RowsAffected() != 1 {
		t.Errorf("%v, %v", tag, err)
	}
	if got := readFindingFile(t, id, kept.ID); got != "proof" {
		t.Errorf("after an older version deleted: %q", got)
	}

	saveTestFile(t, "scan-a", "a.txt", []byte("just now"))
	if _, err := d.pool.Exec(t.Context(), `DELETE FROM scan_artifacts`); err != nil {
		t.Fatal(err)
	}
	dropped := make(chan error, 1)
	err := pgx.BeginFunc(t.Context(), d.pool, func(tx pgx.Tx) error {
		hash, size, err := putScanFile(t.Context(), tx, ContentOf([]byte("just now")))
		if err != nil {
			return err
		}
		go func() { dropped <- dropUnusedScanFiles() }()
		waitForLock(t, d)
		_, err = tx.Exec(t.Context(), `INSERT INTO finding_files (finding_id, name, type, size_bytes, file_hash) VALUES ($1, 'now.txt', 'text/plain', $2, $3)`, id, size, hash)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := <-dropped; err != nil {
		t.Error(err)
	}
	list, err := ListFindingFiles(id)
	if err != nil || len(list) != 2 {
		t.Fatalf("list = %+v, %v", list, err)
	}
	if got := readFindingFile(t, id, list[0].ID) + readFindingFile(t, id, list[1].ID); got != "proofjust now" && got != "just nowproof" {
		t.Errorf("read %q", got)
	}
}

// waitForLock waits until somebody waits for a lock of another one.
func waitForLock(t testing.TB, d *PostgresDB) {
	t.Helper()
	for range 200 {
		var n int
		if err := d.pool.QueryRow(t.Context(), `SELECT COUNT(*) FROM pg_stat_activity WHERE datname = current_database() AND wait_event_type = 'Lock'`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		if n > 0 {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Error("nobody waits")
}

// Files that come and go on findings that come and go: no row without its content, no
// content without a row.
func TestFindingFilesAtOnce(t *testing.T) {
	testDB(t)
	var wg sync.WaitGroup
	for w := range 5 {
		wg.Go(func() {
			for i := range 12 {
				f := &Finding{Title: fmt.Sprintf("Bug %d-%d", w, i), Status: "discovered"}
				if err := CreateFinding(f); err != nil {
					t.Error(err)
					return
				}
				content := []byte(fmt.Sprintf("the same for all, round %d", i%3))
				var both sync.WaitGroup
				both.Go(func() {
					if _, err := AddFindingFile(f.ID, "sam", "a.txt", ContentOf(content)); err != nil && !errors.Is(err, ErrFindingNotFound) {
						t.Error(err)
					}
				})
				if i%2 == 0 {
					both.Go(func() {
						if _, err := DeleteFindings([]int64{f.ID}); err != nil {
							t.Error(err)
						}
					})
				}
				both.Wait()
				list, err := ListFindingFiles(f.ID)
				if want := i % 2; err != nil || len(list) != want {
					t.Errorf("%s has %d files, want %d, %v", f.Title, len(list), want, err)
				}
				for _, one := range list {
					if got := readFindingFile(t, f.ID, one.ID); got != string(content) {
						t.Errorf("%s: %q", f.Title, got)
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

// pg_restore --clean of a backup from before finding_files drops the tables it knows,
// one by one and without CASCADE. That must go through; a file whose content the backup
// does not have is off the list then.
func TestFindingFilesAfterAnOlderBackupIsRestored(t *testing.T) {
	d := testDB(t)
	id := testFinding(t, "Older")
	addTestFile(t, id, "new.txt", []byte("not in the backup"))
	kept := addTestFile(t, id, "both.txt", []byte("in the backup"))
	for _, q := range []string{
		`ALTER TABLE scan_artifacts DROP CONSTRAINT scan_artifacts_file_hash_fkey`,
		`ALTER TABLE scan_file_parts DROP CONSTRAINT scan_file_parts_hash_fkey`,
		`ALTER TABLE scan_files DROP CONSTRAINT scan_files_pkey`,
		`CREATE TABLE backup_files AS SELECT * FROM scan_files WHERE size_bytes = 13`,
		`CREATE TABLE backup_parts AS SELECT * FROM scan_file_parts WHERE hash IN (SELECT hash FROM backup_files)`,
		`DROP TABLE scan_file_parts`, `DROP TABLE scan_files`,
		`ALTER TABLE scan_artifacts DROP COLUMN file_hash`,
		scanFilesSchema[0],
		`INSERT INTO scan_files SELECT * FROM backup_files`, `INSERT INTO scan_file_parts SELECT * FROM backup_parts`,
	} {
		if _, err := d.pool.Exec(t.Context(), q); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	scanFilesReady, findingFilesReady = lazyTables{}, lazyTables{} // AutoAR starts again after a restore
	list, err := ListFindingFiles(id)
	if err != nil || len(list) != 1 || list[0].ID != kept.ID {
		t.Fatalf("list = %+v, %v", list, err)
	}
	if err := dropUnusedScanFiles(); err != nil {
		t.Fatal(err)
	}
	if _, err := d.pool.Exec(t.Context(), `DELETE FROM scan_files`); err != nil {
		t.Fatal(err)
	}
	if got := readFindingFile(t, id, kept.ID); got != "in the backup" {
		t.Errorf("read %q", got)
	}
}

func TestFindingFileTableMadeByManyAtOnce(t *testing.T) {
	d := testDB(t)
	if _, err := scanFilesDB(); err != nil {
		t.Fatal(err)
	}
	for range 5 {
		if _, err := d.pool.Exec(t.Context(), `DROP TABLE IF EXISTS finding_files; DROP TRIGGER IF EXISTS keep_finding_files ON scan_files`); err != nil {
			t.Fatal(err)
		}
		done := make(chan error)
		for range 8 {
			go func() {
				_, err := d.pool.Exec(context.Background(), findingFilesSchema[0])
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

// A backup reads the tables for minutes: opening the store and adding a file do not wait.
func TestFindingFilesWhileABackupReads(t *testing.T) {
	d := testDB(t)
	id := testFinding(t, "Backup")
	addTestFile(t, id, "a.txt", []byte("a"))
	tx, err := d.pool.Begin(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(t.Context())
	if _, err := tx.Exec(t.Context(), `LOCK TABLE findings, finding_files, scan_artifacts, scan_files, scan_file_parts IN ACCESS SHARE MODE`); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		var fresh lazyTables // as in a new process
		_, err := fresh.open("finding files", findingFilesSchema)
		if err == nil {
			_, err = AddFindingFile(id, "sam", "b.txt", ContentOf(bytes.Repeat([]byte("b"), 100)))
		}
		done <- err
	}()
	select {
	case err := <-done:
		if err != nil {
			t.Error(err)
		}
	case <-time.After(10 * time.Second):
		t.Error("it waits for the backup")
	}
}

// startAgain makes the stores as in a new process.
func startAgain() {
	waitFindingSearchIndexBuild() // a new process has none of its own
	findingReady, findingFilesReady, scanFilesReady = lazyTables{}, lazyTables{}, lazyTables{}
}

// A backup from before finding_files leaves that table alone. The findings since then are
// not in it, and their numbers are given out again: a new finding has no files.
func TestFindingFilesOfFindingsThatAreNotInTheBackup(t *testing.T) {
	d := testDB(t)
	old := testFinding(t, "In the backup")
	kept := addTestFile(t, old, "old.txt", []byte("kept"))
	lost := testFinding(t, "After the backup")
	addTestFile(t, lost, "login.har", []byte("of a private scan"))
	addTestFile(t, lost, "again.txt", []byte("kept"))
	if _, err := d.pool.Exec(t.Context(), `DELETE FROM findings WHERE id = $1`, lost); err != nil {
		t.Fatal(err)
	}
	if _, err := d.pool.Exec(t.Context(), `SELECT setval(pg_get_serial_sequence('findings', 'id'), $1)`, old); err != nil {
		t.Fatal(err)
	}
	startAgain()
	if id := testFinding(t, "Another bug"); id != lost {
		t.Fatalf("the new finding is %d, not %d again", id, lost)
	}
	if list, err := ListFindingFiles(lost); err != nil || len(list) != 0 {
		t.Errorf("the new finding has %+v, %v", list, err)
	}
	if got := readFindingFile(t, old, kept.ID); got != "kept" {
		t.Errorf("the old finding's file: %q", got)
	}
	if rows, files := countRows(t, "finding_files"), countRows(t, "scan_files"); rows != 1 || files != 1 {
		t.Errorf("%d rows and %d files are stored, want 1 and 1", rows, files)
	}
}

// A finding and its files go together or not at all: what is left of one alone could not
// be reached any more.
func TestAFindingGoesWithItsFiles(t *testing.T) {
	d := testDB(t)
	id := testFinding(t, "Has a file")
	addTestFile(t, id, "login.har", []byte("a sign-in"))
	if _, err := d.pool.Exec(t.Context(), `CREATE FUNCTION no() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE 'the connection broke off'; END $$;
		CREATE TRIGGER no BEFORE DELETE ON finding_files FOR EACH ROW EXECUTE FUNCTION no()`); err != nil {
		t.Fatal(err)
	}
	if n, err := DeleteFindings([]int64{id}); err == nil || n != 0 {
		t.Errorf("deleted %d, %v", n, err)
	}
	if f, err := GetFinding(id); err != nil || f == nil {
		t.Errorf("the finding went without its file: %v", err)
	}
	if _, err := d.pool.Exec(t.Context(), `DROP TRIGGER no ON finding_files`); err != nil {
		t.Fatal(err)
	}
	before := FindingsGeneration()
	if n, err := DeleteFindings([]int64{id, id + 1}); err != nil || n != 1 {
		t.Errorf("deleted %d, %v", n, err)
	}
	if FindingsGeneration() == before {
		t.Error("the numbers of the Findings page stay as they were")
	}
	if rows, files := countRows(t, "finding_files"), countRows(t, "scan_files"); rows != 0 || files != 0 {
		t.Errorf("%d rows and %d files are left", rows, files)
	}
}
