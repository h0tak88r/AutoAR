package api

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"

	"github.com/h0tak88r/AutoAR/internal/db"
)

// replayTestRoute registers a /scan route whose runs report "<id> deep=<v>"
// on the returned channel; gate (when set) holds each run until it is closed.
func replayTestRoute(t *testing.T, gate chan struct{}) chan string {
	t.Helper()
	runs := make(chan string, 8)
	scanRouteHandlers["replay-test"] = func(c *gin.Context) {
		var req struct {
			Domain string `json:"domain"`
			Deep   bool   `json:"deep"`
		}
		if err := c.ShouldBindJSON(&req); err != nil || req.Domain == "" {
			c.JSON(http.StatusBadRequest, gin.H{"error": "domain required"})
			return
		}
		scanID := generateScanID(c)
		go RunScanInProcess(scanID, "replay-test", req.Domain, func() error {
			runs <- fmt.Sprintf("%s deep=%v", scanID, req.Deep)
			if gate != nil {
				<-gate
			}
			return nil
		})
		okStarted(c, scanID, "started")
	}
	t.Cleanup(func() { delete(scanRouteHandlers, "replay-test") })
	oldStagger, oldRestart := resumeStagger, restartStagger
	resumeStagger, restartStagger = 0, 0
	t.Cleanup(func() { resumeStagger, restartStagger = oldStagger, oldRestart })
	return runs
}

// launchReplayTest POSTs /scan/replay-test as actor through the real
// middleware and returns the scan id.
func launchReplayTest(t *testing.T, actor string, body map[string]any) string {
	t.Helper()
	r := gin.New()
	g := r.Group("/scan")
	g.Use(func(c *gin.Context) { c.Set("auth_sub", actor); c.Next() }, captureScanLaunch)
	g.POST("/replay-test", scanRouteHandlers["replay-test"])
	raw, _ := json.Marshal(body)
	w := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/scan/replay-test", bytes.NewReader(raw))
	req.Header.Set("Content-Type", "application/json")
	r.ServeHTTP(w, req)
	var resp ScanResponse
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil || resp.ScanID == "" {
		t.Fatalf("launch: %d %s", w.Code, w.Body.String())
	}
	return resp.ScanID
}

// scanRunIdle reports whether no worker holds the scan's run claim.
func scanRunIdle(id string) bool {
	scanRunClaimsMu.Lock()
	defer scanRunClaimsMu.Unlock()
	_, busy := scanRunClaims[id]
	return !busy
}

func nextRun(t *testing.T, runs chan string) string {
	t.Helper()
	select {
	case r := <-runs:
		return r
	case <-time.After(10 * time.Second):
		t.Fatal("scan never ran")
		return ""
	}
}

// simulateRestart is what a deploy does to the scans: the process dies with
// them active, the startup reconcile marks them failed, then they are resumed
// or restarted.
func simulateRestart(t *testing.T) (resumed, restarted, failed []string) {
	t.Helper()
	interrupted, err := db.ListActiveScans()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.FailStaleActiveScans(); err != nil {
		t.Fatal(err)
	}
	return resumeInterruptedScansNow(interrupted)
}

// A scan with no checkpoint that a deploy cut off starts again from the
// beginning under the same id, with the same settings and owner.
func TestScanRestartsFromTheBeginningAfterARestart(t *testing.T) {
	withTestSQLite(t)
	runs := replayTestRoute(t, nil)

	id := launchReplayTest(t, "alice", map[string]any{"domain": "acme.com", "deep": true})
	if got := nextRun(t, runs); got != id+" deep=true" {
		t.Fatalf("first run: %s", got)
	}
	// The worker writes "completed" before it lets go of the scan's run claim;
	// a restart that beat the release was refused as "already running".
	waitFor(t, "first run completes", func() bool { return scanStatus(id) == "completed" && scanRunIdle(id) })
	spec, err := db.GetScanLaunchSpec(id)
	if err != nil || spec == nil || spec.Kind != scanLaunchKindRoute || spec.Name != "replay-test" || !strings.Contains(spec.Body, `"deep":true`) {
		t.Fatalf("launch spec: %+v %v", spec, err)
	}
	// The process died while it was running.
	if err := db.UpdateScanStatus(id, "running"); err != nil {
		t.Fatal(err)
	}

	_, restarted, failed := simulateRestart(t)
	if len(restarted) != 1 || !strings.Contains(restarted[0], id) || len(failed) != 0 {
		t.Fatalf("restarted %v failed %v", restarted, failed)
	}
	if got := nextRun(t, runs); got != id+" deep=true" {
		t.Fatalf("restart ran %s, want %s deep=true", got, id)
	}
	waitFor(t, "restarted run completes", func() bool { return scanStatus(id) == "completed" })
	rec, _ := db.GetScan(id)
	if rec == nil || rec.CreatedBy != "alice" || rec.Target != "acme.com" {
		t.Fatalf("row after restart: %+v", rec)
	}
	recent, _ := db.ListRecentScans(50)
	if len(recent) != 1 {
		t.Fatalf("restart made %d rows, want the one row reused", len(recent))
	}
}

// A scan still waiting for a slot when AutoAR stopped is queued again and
// starts when a slot frees.
func TestQueuedScanRestartsInTheQueue(t *testing.T) {
	withTestSQLite(t)
	runs := replayTestRoute(t, nil)
	now := time.Now()
	if err := db.CreateScan(&db.ScanRecord{ScanID: "rq-1", ScanType: "replay-test", Target: "acme.com", Status: db.ScanStatusQueued,
		StartedAt: now, LastUpdate: now, Command: "inprocess:replay-test target=acme.com", CreatedBy: "bob"}); err != nil {
		t.Fatal(err)
	}
	if err := db.SaveScanLaunchSpec(db.ScanLaunchSpec{ScanID: "rq-1", Kind: scanLaunchKindRoute, Name: "replay-test", Body: `{"domain":"acme.com"}`}); err != nil {
		t.Fatal(err)
	}
	freeOne := fillScanSlots(t)

	_, restarted, failed := simulateRestart(t)
	if len(restarted) != 1 || len(failed) != 0 {
		t.Fatalf("restarted %v failed %v", restarted, failed)
	}
	waitFor(t, "back in the queue", func() bool { return scanStatus("rq-1") == db.ScanStatusQueued && scanQueued("rq-1") })
	select {
	case r := <-runs:
		t.Fatalf("ran without a slot: %s", r)
	case <-time.After(200 * time.Millisecond):
	}
	freeOne()
	if got := nextRun(t, runs); got != "rq-1 deep=false" {
		t.Fatalf("ran %s", got)
	}
	waitFor(t, "queued scan completes", func() bool { return scanStatus("rq-1") == "completed" })
}

// run_scan stores its type and body, and a restart goes back through it.
func TestMCPLaunchStoresItsSpec(t *testing.T) {
	withTestSQLite(t)
	runs := replayTestRoute(t, nil)
	mcpScanTypes["replay_test"] = mcpScanType{handler: scanRouteHandlers["replay-test"], field: "domain", help: "test"}
	t.Cleanup(func() { delete(mcpScanTypes, "replay_test") })

	id, _, err := launchScanByType("mcp", "replay_test", "acme.com", "", "", nil)
	if err != nil {
		t.Fatal(err)
	}
	nextRun(t, runs)
	waitFor(t, "run completes", func() bool { return scanStatus(id) == "completed" })
	spec, _ := db.GetScanLaunchSpec(id)
	if spec == nil || spec.Kind != scanLaunchKindMCP || spec.Name != "replay_test" || spec.Body != `{"domain":"acme.com"}` {
		t.Fatalf("spec: %+v", spec)
	}
	if err := db.DeleteScan(id); err != nil {
		t.Fatal(err)
	}
	if spec, _ := db.GetScanLaunchSpec(id); spec != nil {
		t.Fatal("deleting the scan kept its launch spec")
	}
}

func TestRestartRefusals(t *testing.T) {
	withTestSQLite(t)
	for _, c := range []struct {
		rec  db.ScanRecord
		want string
	}{
		{db.ScanRecord{ScanID: "x1", ScanType: "ffuf", Target: "https://acme.com/FUZZ", Status: "running", Command: "inprocess:ffuf target=https://acme.com/FUZZ"}, "launch settings were not stored"},
		{db.ScanRecord{ScanID: "x2", ScanType: "subdomains", Target: "acme.com", Status: "paused", Command: "inprocess:subdomains target=acme.com"}, "it was paused"},
		{db.ScanRecord{ScanID: "x3", ScanType: "subdomains", Target: "", Status: "running", Command: "inprocess:subdomains target="}, "launch settings were not stored"},
	} {
		err := restartInterruptedScan(&c.rec)
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v, want %q", c.rec.ScanID, err, c.want)
		}
	}
}

func TestLegacyReplayMapping(t *testing.T) {
	for _, c := range []struct {
		scanType, target, typ, mode string
	}{
		{"nuclei-panels", "acme.com", "nuclei_target", "panels"},
		{"nuclei-full", "https://app.acme.com", "nuclei_target", "full"},
		{"dns-dangling-ip", "acme.com", "dns_dangling_ip", ""},
		{"js-endpoints", "acme.com", "js_endpoints", ""},
		{"subdomains", "acme.com", "subdomains", ""},
		{"ffuf", "https://acme.com/FUZZ", "", ""},
		{"domain_run", "acme.com", "", ""}, // checkpointed instead
	} {
		rec := &db.ScanRecord{ScanType: c.scanType, Target: c.target, Command: "inprocess:" + c.scanType + " target=" + c.target}
		typ, args, ok := legacyReplay(rec)
		if typ != c.typ || ok != (c.typ != "") {
			t.Errorf("%s: %q %v, want %q", c.scanType, typ, ok, c.typ)
			continue
		}
		if ok {
			if _, known := mcpScanTypes[typ]; !known {
				t.Errorf("%s maps to unknown run_scan type %q", c.scanType, typ)
			}
			if m, _ := args["mode"].(string); m != c.mode {
				t.Errorf("%s: mode %q, want %q", c.scanType, m, c.mode)
			}
		}
	}
	for st, typ := range legacyReplayTypes {
		if _, ok := mcpScanTypes[typ]; !ok {
			t.Errorf("legacyReplayTypes[%q] = %q is not a run_scan type", st, typ)
		}
	}
	if got := commandArg("inprocess:discover root=acme.com threads=30", "root"); got != "acme.com" {
		t.Fatalf("commandArg: %q", got)
	}
}

// Every launch route is in the table the router and restarts share.
func TestScanRoutesComeFromTheReplayTable(t *testing.T) {
	for _, n := range []string{"domain_run", "subdomain_run", "nuclei", "dns", "s3", "ffuf", "asr", "clientside", "github_org"} {
		if scanRouteHandlers[n] == nil {
			t.Errorf("route %s missing", n)
		}
	}
}
