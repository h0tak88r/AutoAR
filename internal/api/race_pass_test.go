package api

import (
	"context"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/projectdiscovery/nuclei/v3/pkg/output"

	"github.com/h0tak88r/AutoAR/internal/db"
)

func TestRacePassEligible(t *testing.T) {
	mk := func(sev, raw string, cves ...string) pdcpTemplate {
		tt := pdcpTemplate{Severity: sev, Raw: raw, IsGithub: true} // merged
		tt.Class.CVEs = cves
		return tt
	}
	// Owner directive 2026-10-14: draft-stage templates ARE auto-run (same
	// static-safety gates) — the race pass includes them too.
	draft := mk("critical", "id: x", "CVE-2026-1")
	draft.IsGithub = false
	draft.IsDraft = true
	if !racePassEligible(draft) {
		t.Error("draft-stage safe template -> eligible under the run-everything directive")
	}
	draft = mk("critical", "id: x", "CVE-2026-1")
	draft.TemplateID = "CVE-2026-1-draft"
	if !racePassEligible(draft) {
		t.Error("-draft template_id safe template -> eligible under the run-everything directive")
	}
	if racePassEligible(mk("critical", "id: x\ncode:\n  - engine: [sh]\n    source: id\n", "CVE-2026-1")) {
		t.Error("code-protocol template -> not eligible")
	}
	if racePassEligible(mk("critical", "id: x")) {
		t.Error("no CVE id -> not eligible")
	}
	if racePassEligible(mk("info", "id: x", "CVE-2026-1")) {
		t.Error("info severity -> not eligible")
	}
	if racePassEligible(mk("high", "", "CVE-2026-1")) {
		t.Error("no raw body -> not eligible (nothing to run)")
	}
	if !racePassEligible(mk("critical", "id: x", "CVE-2026-1")) {
		t.Error("critical + CVE + raw -> eligible")
	}
	if !racePassEligible(mk("high", "id: x", "CVE-2026-1")) {
		t.Error("high + CVE + raw -> eligible")
	}
}

func TestRaceHostOf(t *testing.T) {
	cases := map[string]string{
		"https://gitlab.erc.monash.edu/api/v4/projects/1/x?file=y": "gitlab.erc.monash.edu",
		"http://host.example.com:8080/path":                        "host.example.com",
		"plain.host.com":                                           "plain.host.com",
	}
	for in, want := range cases {
		if got := raceHostOf(in); got != want {
			t.Errorf("raceHostOf(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestRaceProgramsForHostNoCatalog(t *testing.T) {
	withTestDB(t)
	// With an empty catalog this returns nothing, but must not error or panic on
	// multi-label hosts.
	if got := raceProgramsForHost("gitlab.erc.monash.edu"); len(got) != 0 {
		t.Errorf("expected no matches in test env, got %+v", got)
	}
}

func raceTemplate(n int) pdcpTemplate {
	id := fmt.Sprintf("CVE-2026-1%04d", n)
	return pdcpTemplate{ID: id, Name: "Example product RCE", Severity: "critical", IsGithub: true, Raw: strings.Replace(safeHTTPTemplate, "id: ", "id: "+id+"-", 1)}
}

// catchRacePasses records the race passes instead of running them.
func catchRacePasses(t *testing.T) *[][]string {
	t.Helper()
	saved := racePassLaunch
	t.Cleanup(func() { racePassLaunch = saved; racePassWaiting.Store(false) })
	racePassWaiting.Store(false)
	var passes [][]string
	racePassLaunch = func(batch []pdcpTemplate) bool {
		var ids []string
		for _, tpl := range batch {
			ids = append(ids, tpl.ID)
		}
		passes = append(passes, ids)
		return true
	}
	return &passes
}

// The CVE templates of a batch become one sweep, once per revision; the rest
// stays in the batch, and what does not fit now is kept for the next cycle.
func TestRacePassTake(t *testing.T) {
	withTestDB(t)
	passes := catchRacePasses(t)
	other := pdcpTemplate{ID: "exposed-panel", Severity: "high", IsGithub: true, Raw: safeHTTPTemplate}
	batch := []pdcpTemplate{raceTemplate(1), other, raceTemplate(2)}

	rest, later := racePassTake(batch)
	if len(rest) != 1 || rest[0].ID != other.ID || len(later) != 0 {
		t.Fatalf("rest = %v, later = %v", rest, later)
	}
	if len(*passes) != 1 || strings.Join((*passes)[0], ",") != "CVE-2026-10001,CVE-2026-10002" {
		t.Fatalf("passes = %v", *passes)
	}

	// Read again while the rest waits (also after a restart: the list is stored).
	if rest, later = racePassTake(batch); len(rest) != 1 || len(later) != 0 || len(*passes) != 1 {
		t.Fatalf("the same revisions ran twice: %v, rest %v, later %v", *passes, rest, later)
	}
	// A corrected revision runs.
	fixed := raceTemplate(1)
	fixed.Raw += "\n# fixed\n"
	if racePassTake([]pdcpTemplate{fixed}); len(*passes) != 2 {
		t.Fatalf("a new revision did not run: %v", *passes)
	}

	// One pass waits at a time.
	racePassWaiting.Store(true)
	if rest, later = racePassTake([]pdcpTemplate{raceTemplate(3)}); len(rest) != 0 || len(later) != 1 || len(*passes) != 2 {
		t.Fatalf("a second pass was queued: %v, rest %v, later %v", *passes, rest, later)
	}
	racePassWaiting.Store(false)
	if _, later = racePassTake([]pdcpTemplate{raceTemplate(3)}); len(later) != 0 || len(*passes) != 3 {
		t.Fatalf("the kept template did not run: %v, later %v", *passes, later)
	}

	// More than one scan takes: the others keep their place.
	var many []pdcpTemplate
	for i := 0; i < nucleiWatchMaxTemplates+2; i++ {
		many = append(many, raceTemplate(100+i))
	}
	if _, later = racePassTake(many); len(later) != 2 || len((*passes)[3]) != nucleiWatchMaxTemplates {
		t.Fatalf("passes = %v, later %v", *passes, later)
	}
	if _, later = racePassTake(many); len(later) != 0 || len((*passes)[4]) != 2 {
		t.Fatalf("passes = %v, later %v", *passes, later)
	}

	// Templates that could not be staged go with the batch.
	racePassLaunch = func([]pdcpTemplate) bool { return false }
	if rest, _ = racePassTake([]pdcpTemplate{raceTemplate(7)}); len(rest) != 1 {
		t.Fatalf("rest = %v", rest)
	}
}

// A new CVE template is scanned on every live host, whatever the hosts'
// fingerprints say, by an ordinary scan that waits for its turn.
func TestRacePassSweepsAllLiveHosts(t *testing.T) {
	withTestDB(t)
	t.Setenv("AUTOAR_RESULTS_DIR", t.TempDir())
	if err := db.BatchInsertSubdomains("example.com", []string{"shop.example.com", "wiki.example.com", "app.example.com"}, true); err != nil {
		t.Fatal(err)
	}
	savedRun := runSweepBatch
	t.Cleanup(func() { runSweepBatch = savedRun; racePassWaiting.Store(false) })
	hosts := make(chan string, 1)
	runSweepBatch = func(_ context.Context, targets, _, _ string, _ int, _ func(*output.ResultEvent)) error {
		raw, _ := os.ReadFile(targets)
		hosts <- string(raw)
		return nil
	}

	// Another sweep has the slot: the race pass waits for it.
	release, err := acquireGlobalSweep("before")
	if err != nil {
		t.Fatal(err)
	}
	if !racePassLaunchSweep([]pdcpTemplate{raceTemplate(1)}) {
		t.Fatal("not launched")
	}
	select {
	case got := <-hosts:
		t.Fatalf("ran beside the other sweep on %q", got)
	case <-time.After(300 * time.Millisecond):
	}
	if !racePassWaiting.Load() {
		t.Fatal("a pass that waits must count as waiting")
	}
	release()

	select {
	case got := <-hosts:
		for _, h := range []string{"shop.example.com", "wiki.example.com", "app.example.com"} {
			if !strings.Contains(got, h) {
				t.Errorf("%s was left out of %q", h, got)
			}
		}
	case <-time.After(20 * time.Second):
		t.Fatal("the pass never ran")
	}
	if racePassWaiting.Load() {
		t.Error("it had its turn")
	}
	deadline := time.Now().Add(20 * time.Second)
	for {
		recs, err := db.ListRecentScans(10)
		if err == nil && len(recs) == 1 && recs[0].Status == "completed" {
			if r := recs[0]; !strings.HasPrefix(r.ScanID, "race-cve-2026-10001-") || r.Target != watcherSweepTarget || !strings.HasPrefix(r.Name, "Race pass: CVE-2026-10001") {
				t.Fatalf("scan = %+v", r)
			}
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("scans = %+v, %v", recs, err)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// One watcher cycle: the CVE goes into the queue as its own sweep, the rest of
// the batch is swept without it.
func TestNucleiWatchCycleRacePass(t *testing.T) {
	withTestDB(t)
	t.Setenv("NUCLEI_TEMPLATE_AUTORUN", "")
	t.Setenv("RACE_PASS", "")
	t.Setenv("CVE_SCAN_APPROVAL", "")
	passes := catchRacePasses(t)
	now := time.Now().UTC()
	swept := withPDCPDocs(t, []map[string]any{
		{"id": "CVE-2026-1111", "severity": "critical", "created_at": now.Format(time.RFC3339), "uri": "http/cves/2026/CVE-2026-1111.yaml", "tags": []string{"cve", "rce"}, "raw": safeHTTPTemplate},
		{"id": "exposed-panel", "severity": "medium", "created_at": now.Add(-time.Minute).Format(time.RFC3339), "uri": "http/b.yaml", "raw": safeHTTPTemplate},
	})
	before := now.Add(-time.Hour).Format(time.RFC3339)
	if err := db.SetSetting(nucleiWatchWatermarkKey, before); err != nil {
		t.Fatal(err)
	}
	racePassWaiting.Store(true)
	nucleiTemplateWatchCycle()
	if v, _ := db.GetSetting(nucleiWatchWatermarkKey); v != before || len(*passes) != 0 || len(*swept) != 0 {
		t.Fatalf("a batch that waits must be read again: watermark %q, passes %v, swept %v", v, *passes, *swept)
	}
	racePassWaiting.Store(false)
	nucleiTemplateWatchCycle()
	if len(*passes) != 1 || strings.Join((*passes)[0], ",") != "CVE-2026-1111" {
		t.Fatalf("passes = %v", *passes)
	}
	if len(*swept) != 1 || strings.Join((*swept)[0], ",") != "exposed-panel" {
		t.Fatalf("swept = %v", *swept)
	}
}
