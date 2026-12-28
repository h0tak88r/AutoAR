package api

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/h0tak88r/AutoAR/internal/db"
	"github.com/h0tak88r/AutoAR/internal/db/dbtest"
	"github.com/h0tak88r/AutoAR/internal/utils"
)

type fakeBucket map[string]string

func (b fakeBucket) Get(_ context.Context, key string) (io.ReadCloser, error) {
	s, ok := b[key]
	if !ok {
		return nil, os.ErrNotExist
	}
	if s == "" {
		return nil, errors.New("timeout")
	}
	return io.NopCloser(bytes.NewReader([]byte(s))), nil
}

func putTestFile(t *testing.T, path, data string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(data), 0o644); err != nil {
		t.Fatal(err)
	}
}

// The files of the time before 7.4: from the disk, from R2, and gone.
func TestStoreMissingScanFiles(t *testing.T) {
	withTestDB(t)
	sql := dbtest.SQL(t)
	shared := filepath.Join(utils.GetResultsDir(), "example.com", "urls")
	own := func(id string) string { return utils.GetScanResultsDir(id) }
	for _, f := range []struct{ scan, name, onDisk, inTree, onR2, listed, want string }{
		{"own-copy", "a.txt", "own", "later run", "later run", "own", "own"},
		{"in-the-tree", "b.txt", "", "tree", "", "tree", "tree"},
		{"cleaned-up", "c.txt", "", "", "from r2", "from r2", "from r2"},
		{"other-size", "d.txt", "short", "", "the whole file", "the whole file", "the whole file"},
		{"only-other-size", "e.txt", "all there is", "", "", "x", "all there is"},
		{"gone", "f.txt", "", "", "", "x", ""},
	} {
		key := "new-results/example.com/urls/" + f.name
		if f.onDisk != "" {
			putTestFile(t, filepath.Join(own(f.scan), f.name), f.onDisk)
		}
		if f.inTree != "" {
			putTestFile(t, filepath.Join(shared, f.name), f.inTree)
		}
		old := fakeBucket{}
		if f.onR2 != "" {
			old[key] = f.onR2
		}
		if err := db.AppendScanArtifact(&db.ScanArtifact{ScanID: f.scan, FileName: f.name, Key: key,
			LocalPath: filepath.Join(shared, f.name), SizeBytes: int64(len(f.listed))}); err != nil {
			t.Fatal(err)
		}
		if f.onR2 != "" {
			if _, err := sql.Exec(`UPDATE scan_artifacts SET public_url = 'https://files.example.com/' || r2_key WHERE scan_id = $1`, f.scan); err != nil {
				t.Fatal(err)
			}
		}
		_, _, missing, err := storeMissingScanFiles(t.Context(), old)
		if err != nil {
			t.Fatalf("%s: %v", f.scan, err)
		}
		got, err := db.OpenScanFile(f.scan, f.name)
		if f.want == "" {
			if missing != 1 || !errors.Is(err, db.ErrNoScanFile) {
				t.Errorf("%s: missing = %d, open: %v", f.scan, missing, err)
			}
			continue
		}
		if err != nil {
			t.Errorf("%s: %v", f.scan, err)
			continue
		}
		if data, err := io.ReadAll(got); err != nil || string(data) != f.want {
			t.Errorf("%s: stored %q, %v; want %q", f.scan, data, err, f.want)
		}
	}
	if disk, r2, missing, err := storeMissingScanFiles(t.Context(), nil); disk+r2 != 0 || missing != 1 || err != nil {
		t.Errorf("a second run brings in %d and %d, misses %d, %v", disk, r2, missing, err)
	}
	if left, _ := filepath.Glob(filepath.Join(os.TempDir(), "scan-file-*")); len(left) != 0 {
		t.Errorf("left behind: %v", left)
	}
}

// What is on the disk under the name of an uploaded file can be of a later scan:
// it is only taken when R2 says that it has no such object.
func TestFileIsNotReplacedWhileR2DoesNotAnswer(t *testing.T) {
	t.Setenv("AUTOAR_RESULTS_DIR", t.TempDir())
	path := filepath.Join(t.TempDir(), "a.txt")
	putTestFile(t, path, "of a later scan")
	f := db.MissingScanFile{ScanID: "scan-a", FileName: "a.txt", LocalPath: path, Key: "k", SizeBytes: 3, OnR2: true}
	for name, old := range map[string]objectReader{"no answer": fakeBucket{"k": ""}, "not set up": nil} {
		if got, _, err := findScanFile(t.Context(), f, old); err == nil || errors.Is(err, os.ErrNotExist) {
			t.Errorf("%s: got %q, %v", name, got, err)
		}
	}
	if got, _, err := findScanFile(t.Context(), f, fakeBucket{}); err != nil || got != path {
		t.Errorf("no such object: got %q, %v", got, err)
	}
	f.OnR2 = false // written by 7.4: what R2 has under this key is older
	if got, downloaded, err := findScanFile(t.Context(), f, fakeBucket{"k": "old"}); err != nil || downloaded || got != path {
		t.Errorf("never uploaded: got %q, %v, %v", got, downloaded, err)
	}
}

// After a workflow has cleaned up, the scan's page and the download serve its
// files from the database; a member gets none of a private scan.
func TestScanFilesAreServedFromTheDatabase(t *testing.T) {
	env := newMemberPagesEnv(t)
	r := SetupAPI()
	body := `{"items":["https://example.com/a","https://example.com/b"]}`
	for _, id := range []string{"scan-shared", "scan-private"} {
		if err := db.CreateScan(&db.ScanRecord{ScanID: id, Target: "example.com", ScanType: "subdomain_run", Status: "completed"}); err != nil {
			t.Fatal(err)
		}
		if err := utils.WriteTextToScanDir(id, "urls.json", []byte(body)); err != nil {
			t.Fatal(err)
		}
		if err := utils.WriteTextToScanDir(id, "none.json", nil); err != nil {
			t.Fatal(err)
		}
		if err := os.RemoveAll(utils.GetScanResultsDir(id)); err != nil {
			t.Fatal(err)
		}
	}
	if err := db.SetScanPrivate("scan-private", "adm", true); err != nil {
		t.Fatal(err)
	}
	files, err := listLocalFiles("scan-shared")
	if err != nil || len(files) != 2 || files[0].Source != "db" {
		t.Errorf("files = %+v, %v", files, err)
	}
	for _, who := range []string{env.admin, env.member} {
		w := req(t, r, http.MethodGet, "/api/scans/scan-shared/results/download?file=urls.json", who, nil)
		if w.Code != http.StatusOK || w.Body.String() != body {
			t.Errorf("download = %d %q", w.Code, w.Body.String())
		}
		if got := w.Header().Get("Content-Disposition"); got != "attachment; filename=urls.json" {
			t.Errorf("Content-Disposition = %q", got)
		}
	}
	if w := req(t, r, http.MethodGet, "/api/scans/scan-shared/results/download?file=other.json", env.admin, nil); w.Code != http.StatusNotFound {
		t.Errorf("a file that is not there = %d", w.Code)
	}
	if w := req(t, r, http.MethodGet, "/api/scans/scan-private/results/download?file=urls.json", env.member, nil); w.Code != http.StatusNotFound {
		t.Errorf("a member's download of a private scan = %d", w.Code)
	}
	if w := req(t, r, http.MethodGet, "/api/scans/scan-private/results/download?file=urls.json", env.admin, nil); w.Code != http.StatusOK {
		t.Errorf("the admin's download of a private scan = %d", w.Code)
	}
	var big *resultFileTooLargeError
	if _, _, err := loadFileContentMax("scan-shared", "urls.json", 10); !errors.As(err, &big) || big.Size != int64(len(body)) {
		t.Errorf("over the limit: %v", err)
	}
}

// A paused sweep has only its log and its checkpoint on the disk. The scan page asks for
// every file it is told of, so a log in the list showed up as a result that cannot be read.
func TestTheLogOfAScanIsNotAResult(t *testing.T) {
	env := newMemberPagesEnv(t)
	if err := db.CreateScan(&db.ScanRecord{ScanID: "scan-paused", Target: "example.com", ScanType: "nuclei", Status: "paused"}); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"phase-logs/scan.jsonl", ".nuclei-resume/resume.cfg", ".sweep-checkpoint.json"} {
		p := filepath.Join(utils.GetScanResultsDir("scan-paused"), name)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(`{"level":"info","message":"scan paused"}`+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	summary := func() string {
		t.Helper()
		w := req(t, SetupAPI(), http.MethodGet, "/api/scans/scan-paused/results/summary?page=1&per_page=200", env.admin, nil)
		if w.Code != http.StatusOK {
			t.Fatalf("summary = %d %s", w.Code, w.Body.String())
		}
		return w.Body.String()
	}
	if got := summary(); strings.Contains(got, "scan.jsonl") || strings.Contains(got, "resume") {
		t.Errorf("listed as results: %s", got)
	}
	if err := utils.WriteTextToScanDir("scan-paused", "hits.json", []byte(`[]`)); err != nil {
		t.Fatal(err)
	}
	if got := summary(); !strings.Contains(got, "hits.json") {
		t.Errorf("a result file is missing: %s", got)
	}
}
