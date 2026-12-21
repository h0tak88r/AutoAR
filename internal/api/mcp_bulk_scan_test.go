package api

import (
	"encoding/json"
	"sort"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"

	"github.com/h0tak88r/AutoAR/internal/db"
)

// stubDockerScan replaces the docker scan handler with one that records the
// target it was launched with and returns a scan id, so bulk_scan can be tested
// without running the real dockerhunt module. Returns a pointer to the captured
// targets.
func stubDockerScan(t *testing.T) *[]string {
	t.Helper()
	var got []string
	orig := mcpScanTypes["docker"]
	t.Cleanup(func() { mcpScanTypes["docker"] = orig })
	fake := orig
	fake.handler = func(c *gin.Context) {
		var req ScanRequest
		if !bindOrBad(c, &req) {
			return
		}
		tgt := ""
		if req.Domain != nil {
			tgt = *req.Domain
		}
		got = append(got, tgt)
		okStarted(c, generateScanID(c), "docker started for "+tgt)
	}
	mcpScanTypes["docker"] = fake
	return &got
}

// setPauseState marks "platform|handle" programs paused for the scope gate.
func setPauseState(t *testing.T, paused ...string) {
	t.Helper()
	st := pauseStore{Programs: map[string]pauseEntry{}, Baselined: map[string]bool{}}
	for _, k := range paused {
		st.Programs[strings.ToLower(k)] = pauseEntry{S: "paused", T: 1}
	}
	b, _ := json.Marshal(st)
	if err := db.SetSetting(programWatchPauseKeyV2, string(b)); err != nil {
		t.Fatal(err)
	}
	programPauseStatesInvalidate()
	t.Cleanup(programPauseStatesInvalidate)
}

func bulkScanResult(t *testing.T, res map[string]any) map[string]any {
	t.Helper()
	var out map[string]any
	if err := json.Unmarshal([]byte(mcpOK(t, res)), &out); err != nil {
		t.Fatalf("bulk_scan result not JSON: %v (%v)", err, res)
	}
	return out
}

func asStrings(v any) []string {
	raw, _ := v.([]any)
	out := make([]string, 0, len(raw))
	for _, x := range raw {
		if s, ok := x.(string); ok {
			out = append(out, s)
		}
	}
	sort.Strings(out)
	return out
}

// One docker scan per distinct in-scope root domain of the platform;
// out-of-scope assets and paused programs are skipped, and several assets under
// one root collapse to a single scan.
func TestBulkScanEnqueuesInScopeSkipsOutAndPaused(t *testing.T) {
	withTestSQLite(t)
	got := stubDockerScan(t)

	asset := func(handle, a, typ string, in bool) db.ProgramScopeAsset {
		return db.ProgramScopeAsset{Platform: "cantina", Handle: handle, Asset: a, AssetType: typ, InScope: in}
	}
	if err := db.ReplaceProgramScopeInventory("cantina", []db.ProgramScopeAsset{
		asset("prog-a", "app.alpha.com", "URL", true),    // → alpha.com
		asset("prog-a", "api.alpha.com", "URL", true),    // → alpha.com (dedup)
		asset("prog-a", "*.beta.com", "WILDCARD", true),  // → beta.com
		asset("prog-oos", "out.gamma.com", "URL", false), // out of scope → skipped
		asset("prog-paused", "app.delta.com", "URL", true),
	}); err != nil {
		t.Fatal(err)
	}
	setPauseState(t, "cantina|prog-paused")

	out := bulkScanResult(t, mcpCallTool("bulk_scan", map[string]any{"platform": "cantina"}))

	if n := int(out["enqueued"].(float64)); n != 2 {
		t.Fatalf("enqueued = %d, want 2 (%v)", n, out)
	}
	if ids := asStrings(out["scan_ids"]); len(ids) != 2 {
		t.Fatalf("scan_ids = %v, want 2", ids)
	}
	gotTargets := append([]string(nil), *got...)
	sort.Strings(gotTargets)
	want := []string{"alpha.com", "beta.com"}
	if strings.Join(gotTargets, ",") != strings.Join(want, ",") {
		t.Fatalf("docker targets = %v, want %v", gotTargets, want)
	}
	for _, bad := range []string{"delta.com", "gamma.com"} {
		for _, g := range gotTargets {
			if g == bad {
				t.Errorf("%s must not be scanned (out-of-scope or paused)", bad)
			}
		}
	}
	if p := int(out["skipped_paused"].(float64)); p < 1 {
		t.Errorf("skipped_paused = %d, want >= 1", p)
	}
	// The queue's concurrency cap is reported, proving the batch rides it.
	if _, ok := out["concurrency_limit"].(float64); !ok {
		t.Errorf("result must report concurrency_limit: %v", out)
	}
}

// A program handle narrows the batch to that one program's in-scope targets.
func TestBulkScanProgramFilter(t *testing.T) {
	withTestSQLite(t)
	got := stubDockerScan(t)

	if err := db.ReplaceProgramScopeInventory("h1", []db.ProgramScopeAsset{
		{Platform: "h1", Handle: "prog-a", Asset: "alpha.com", AssetType: "URL", InScope: true},
		{Platform: "h1", Handle: "prog-b", Asset: "bravo.com", AssetType: "URL", InScope: true},
	}); err != nil {
		t.Fatal(err)
	}
	setPauseState(t)

	out := bulkScanResult(t, mcpCallTool("bulk_scan", map[string]any{"platform": "hackerone", "program": "prog-a"}))
	if n := int(out["enqueued"].(float64)); n != 1 {
		t.Fatalf("enqueued = %d, want 1 (%v)", n, out)
	}
	if len(*got) != 1 || (*got)[0] != "alpha.com" {
		t.Fatalf("docker targets = %v, want [alpha.com]", *got)
	}
}

// bulk_scan never enqueues more than the per-call batch cap, however many
// in-scope targets exist, and records the overflow (so it does not flood the
// shared scan queue).
func TestBulkScanRespectsConcurrencyCap(t *testing.T) {
	withTestSQLite(t)
	got := stubDockerScan(t)

	orig := bulkScanMaxTargets
	bulkScanMaxTargets = 2
	t.Cleanup(func() { bulkScanMaxTargets = orig })

	if err := db.ReplaceProgramScopeInventory("cantina", []db.ProgramScopeAsset{
		{Platform: "cantina", Handle: "p", Asset: "one.com", AssetType: "URL", InScope: true},
		{Platform: "cantina", Handle: "p", Asset: "two.com", AssetType: "URL", InScope: true},
		{Platform: "cantina", Handle: "p", Asset: "three.com", AssetType: "URL", InScope: true},
	}); err != nil {
		t.Fatal(err)
	}
	setPauseState(t)

	out := bulkScanResult(t, mcpCallTool("bulk_scan", map[string]any{"platform": "cantina"}))
	if n := int(out["enqueued"].(float64)); n != 2 {
		t.Fatalf("enqueued = %d, want 2 (cap)", n)
	}
	if len(*got) != 2 {
		t.Fatalf("docker launched %d times, want 2 (cap must hold)", len(*got))
	}
	if r := int(out["not_enqueued_capped"].(float64)); r != 1 {
		t.Fatalf("not_enqueued_capped = %d, want 1", r)
	}
	// The cap pushes an operator notification.
	notes, _, err := db.ListNotifications(10)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, n := range notes {
		if n.Kind == "bulk_scan" {
			found = true
		}
	}
	if !found {
		t.Errorf("a bulk_scan notification must be created when the batch is capped")
	}
}

// An unknown platform is a clear tool error, not a silent empty batch.
func TestBulkScanUnknownPlatform(t *testing.T) {
	withTestSQLite(t)
	stubDockerScan(t)

	res := mcpCallTool("bulk_scan", map[string]any{"platform": "notaplatform"})
	if res["isError"] != true {
		t.Fatalf("unknown platform must error: %v", res)
	}
	text := res["content"].([]map[string]any)[0]["text"].(string)
	if !strings.Contains(text, "unknown platform") {
		t.Fatalf("error = %q, want it to name the unknown platform", text)
	}
}

// No in-scope targets is a clean, non-error result with a helpful note.
func TestBulkScanNoTargets(t *testing.T) {
	withTestSQLite(t)
	stubDockerScan(t)
	setPauseState(t)

	out := bulkScanResult(t, mcpCallTool("bulk_scan", map[string]any{"platform": "cantina"}))
	if n := int(out["enqueued"].(float64)); n != 0 {
		t.Fatalf("enqueued = %d, want 0", n)
	}
	if note, _ := out["note"].(string); !strings.Contains(note, "no in-scope") {
		t.Fatalf("note = %q, want it to explain there were no targets", note)
	}
}

// bulk_scan is a member-allowed tool, the same tier as run_scan.
func TestBulkScanMemberAllowed(t *testing.T) {
	if !mcpMemberTools["bulk_scan"] {
		t.Fatal("bulk_scan must be on the member allowlist (same tier as run_scan)")
	}
	if _, admin := mcpAdminOnlyTools["bulk_scan"]; admin {
		t.Fatal("bulk_scan must not be admin-only")
	}
}
