package nuclei

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/projectdiscovery/nuclei/v3/pkg/types"

	"github.com/h0tak88r/AutoAR/internal/db"
)

func resumeTestSetup(t *testing.T, scanID string) {
	t.Helper()
	t.Chdir(t.TempDir())
	t.Setenv("AUTOAR_RESULTS_DIR", "res")
	t.Setenv("AUTOAR_CURRENT_SCAN_ID", scanID)
	t.Setenv("DB_TYPE", "sqlite")
	t.Setenv("DB_HOST", filepath.Join(t.TempDir(), "resume.db"))
	t.Setenv("AUTOAR_SILENT", "true")
	db.SetDB(nil)
	t.Cleanup(func() { db.Close(); db.SetDB(nil) })
	if err := db.Init(); err != nil {
		t.Fatal(err)
	}
}

func inFlight(idx ...uint32) map[uint32]struct{} {
	m := map[uint32]struct{}{}
	for _, i := range idx {
		m[i] = struct{}{}
	}
	return m
}

func TestResumeSnapshotKeepsOnlySafeProgress(t *testing.T) {
	cfg := types.NewResumeCfg()
	// What the run before the restart saved.
	cfg.ResumeFrom["from-last-run"] = &types.ResumeInfo{InFlight: inFlight(7)}
	cfg.ResumeFrom["reached-again"] = &types.ResumeInfo{InFlight: inFlight(2)}
	cfg.ResumeFrom["not-started"] = &types.ResumeInfo{}
	// This run.
	cfg.Current["done"] = &types.ResumeInfo{Completed: true, InFlight: inFlight(1)}
	cfg.Current["running"] = &types.ResumeInfo{InFlight: inFlight(4, 9)}
	cfg.Current["nothing-in-flight"] = &types.ResumeInfo{InFlight: inFlight()}
	cfg.Current["reached-again"] = &types.ResumeInfo{InFlight: inFlight(5)}

	snap := resumeSnapshot(cfg)
	if len(snap.Current) != 0 {
		t.Fatalf("snapshot Current = %v, want empty", snap.Current)
	}
	got := snap.ResumeFrom
	if len(got) != 4 {
		t.Fatalf("snapshot keeps %d templates, want 4: %v", len(got), got)
	}
	if !got["done"].Completed || len(got["done"].InFlight) != 0 {
		t.Fatalf("done = %+v", got["done"])
	}
	if len(got["running"].InFlight) != 2 {
		t.Fatalf("running = %+v", got["running"])
	}
	if _, ok := got["reached-again"].InFlight[5]; !ok || len(got["reached-again"].InFlight) != 1 {
		t.Fatalf("this run's progress must replace the last run's: %+v", got["reached-again"])
	}
	if _, ok := got["from-last-run"].InFlight[7]; !ok {
		t.Fatalf("a template this run has not reached must keep its saved progress: %+v", got["from-last-run"])
	}
	// Nuclei reads "running, nothing in flight" as "every host done".
	for _, id := range []string{"nothing-in-flight", "not-started"} {
		if _, ok := got[id]; ok {
			t.Fatalf("%s saved; it would skip hosts that never ran", id)
		}
	}
}

func TestPassCheckpointRoundTrip(t *testing.T) {
	resumeTestSetup(t, "scan-ck")
	targets := []string{"https://a.example.com", "https://b.example.com"}
	p := newPassResume("scan-ck", "/out/nuclei-public-http.json", targets)
	if p.load() != nil {
		t.Fatal("load before any save returned a checkpoint")
	}
	cfg := types.NewResumeCfg()
	cfg.Current["tpl-done"] = &types.ResumeInfo{Completed: true}
	cfg.Current["tpl-half"] = &types.ResumeInfo{InFlight: inFlight(3, 5)}
	if err := p.save(resumeSnapshot(cfg)); err != nil {
		t.Fatal(err)
	}
	got := p.load()
	if got == nil {
		t.Fatal("saved checkpoint did not load")
	}
	if !got.ResumeFrom["tpl-done"].IsCompleted() {
		t.Fatal("tpl-done not completed after load")
	}
	half := got.ResumeFrom["tpl-half"]
	if half.GetSkipUnder() != 3 || half.GetDoAbove() != 5 || !half.IsInFlight(5) {
		t.Fatalf("tpl-half after Compile: skipUnder=%d doAbove=%d", half.GetSkipUnder(), half.GetDoAbove())
	}
	if got.Current == nil {
		t.Fatal("loaded config has no Current map; the engine writes to it")
	}
	if done, partial := resumeCounts(got); done != 1 || partial != 1 {
		t.Fatalf("resumeCounts = %d done, %d part-way", done, partial)
	}

	// Host indexes mean nothing on another host list: no resume.
	other := newPassResume("scan-ck", "/out/nuclei-public-http.json", []string{"https://c.example.com"})
	if other.load() != nil {
		t.Fatal("checkpoint loaded for a different host list")
	}
	// Another pass never reads this one's checkpoint.
	if newPassResume("scan-ck", "/out/nuclei-public-dns.json", targets).load() != nil {
		t.Fatal("checkpoint loaded for another pass")
	}
}

func TestPinScanTargetsKeepsTheFirstHostList(t *testing.T) {
	resumeTestSetup(t, "scan-pin")
	first := filepath.Join(t.TempDir(), "first.txt")
	second := filepath.Join(t.TempDir(), "second.txt")
	if err := os.WriteFile(first, []byte("https://a.example.com\nhttps://b.example.com\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(second, []byte("https://b.example.com\nhttps://c.example.com\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	pinned := pinScanTargets("scan-pin", ModeFull, first)
	if pinned == first || !strings.HasPrefix(filepath.Base(pinned), ".") {
		t.Fatalf("pinned list %q: want a dot file in the scan's resume folder", pinned)
	}
	// The restarted run gets the hosts the scan started with.
	again := pinScanTargets("scan-pin", ModeFull, second)
	data, _ := os.ReadFile(again)
	if again != pinned || !strings.Contains(string(data), "a.example.com") {
		t.Fatalf("after a restart the scan ran on %q (%q), want the first host list", again, data)
	}
	if pinScanTargets("", ModeFull, second) != second {
		t.Fatal("a run outside a scan must use its own host list")
	}
	clearScanResume("scan-pin")
	if _, err := os.Stat(resumeDir("scan-pin")); !os.IsNotExist(err) {
		t.Fatalf("resume folder still there after the run returned: %v", err)
	}
}

func TestAutosaveStopsWhenTheScanIsCancelled(t *testing.T) {
	resumeTestSetup(t, "scan-auto")
	old := checkpointEvery
	checkpointEvery = 5 * time.Millisecond
	t.Cleanup(func() { checkpointEvery = old })

	p := newPassResume("scan-auto", "/out/nuclei-public-http.json", []string{"https://a.example.com"})
	cfg := types.NewResumeCfg()
	cfg.Current["tpl"] = &types.ResumeInfo{InFlight: inFlight(1)}
	ctx, cancel := context.WithCancel(context.Background())
	stop := p.autosave(ctx, cfg)
	deadline := time.Now().Add(2 * time.Second)
	for p.load() == nil && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if p.load() == nil {
		t.Fatal("no checkpoint saved while the pass ran")
	}
	// A cancelled scan's templates are marked done by nuclei: never saved.
	cancel()
	time.Sleep(20 * time.Millisecond)
	cfg.Lock()
	cfg.Current["tpl"] = &types.ResumeInfo{Completed: true}
	cfg.Unlock()
	time.Sleep(30 * time.Millisecond)
	stop()
	stop() // twice is fine
	if got := p.load(); got == nil || got.ResumeFrom["tpl"].IsCompleted() {
		t.Fatal("progress saved after the scan was cancelled")
	}
}

// TestPassResumesAfterRestart runs the real engine twice on one pass: the
// first run is cut off with one template done, the second continues from
// that checkpoint, and a third (restart after the pass finished) runs nothing.
func TestPassResumesAfterRestart(t *testing.T) {
	if testing.Short() {
		t.Skip("builds a real nuclei engine")
	}
	resumeTestSetup(t, "scan-resume")
	var mu sync.Mutex
	hits := map[string]int{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		hits[r.URL.Path]++
		mu.Unlock()
		_, _ = w.Write([]byte("autoar-resume-marker"))
	}))
	defer srv.Close()
	hitCount := func(path string) int { mu.Lock(); defer mu.Unlock(); return hits[path] }

	tplDir := t.TempDir()
	for _, id := range []string{"a", "b"} {
		tpl := `id: autoar-resume-` + id + `
info:
  name: resume test ` + id + `
  author: autoar
  severity: low
http:
  - method: GET
    path:
      - "{{BaseURL}}/` + id + `"
    matchers:
      - type: word
        words:
          - "autoar-resume-marker"
`
		if err := os.WriteFile(filepath.Join(tplDir, id+".yaml"), []byte(tpl), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	targetFile := filepath.Join(t.TempDir(), "targets.txt")
	if err := os.WriteFile(targetFile, []byte(srv.URL+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	outputFile := filepath.Join(t.TempDir(), "nuclei-custom-others.json")
	// The run before the restart found template a's hit and finished a.
	if err := os.WriteFile(outputFile, []byte(`{"template-id":"autoar-resume-a","matcher-status":true}`+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	p := newPassResume("scan-resume", outputFile, []string{srv.URL})
	cut := types.NewResumeCfg()
	cut.Current["autoar-resume-a"] = &types.ResumeInfo{Completed: true}
	if err := p.save(resumeSnapshot(cut)); err != nil {
		t.Fatal(err)
	}

	if err := runNucleiCommand(targetFile, tplDir, 5, outputFile); err != nil {
		t.Fatalf("resumed pass: %v", err)
	}
	if hitCount("/a") != 0 {
		t.Fatalf("template a ran again after the restart (%d requests)", hitCount("/a"))
	}
	if hitCount("/b") != 1 {
		t.Fatalf("template b: %d requests, want 1", hitCount("/b"))
	}
	data, _ := os.ReadFile(outputFile)
	if !strings.Contains(string(data), "autoar-resume-a") || !strings.Contains(string(data), "autoar-resume-b") {
		t.Fatalf("result file lost the hits from before the restart or missed the new one:\n%s", data)
	}
	if _, err := os.Stat(p.checkpoint); !os.IsNotExist(err) {
		t.Fatal("checkpoint kept after the pass finished")
	}

	// Restarted again after the pass finished: nothing runs, results stay.
	if err := os.WriteFile(outputFile, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := runNucleiCommand(targetFile, tplDir, 5, outputFile); err != nil {
		t.Fatalf("finished pass: %v", err)
	}
	if hitCount("/a") != 0 || hitCount("/b") != 1 {
		t.Fatalf("a finished pass ran again: /a=%d /b=%d", hitCount("/a"), hitCount("/b"))
	}
	again, _ := os.ReadFile(outputFile)
	if string(again) != string(data) {
		t.Fatalf("finished pass's results not put back:\n%s", again)
	}
}
