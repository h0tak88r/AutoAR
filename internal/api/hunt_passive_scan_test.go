package api

import (
	"fmt"
	"net/http"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/h0tak88r/AutoAR/internal/bbcatalog/fakeplatform"
	"github.com/h0tak88r/AutoAR/internal/db"
	"github.com/h0tak88r/AutoAR/internal/db/dbtest"
	"github.com/h0tak88r/AutoAR/internal/utils"
)

// passiveScans puts searches in place that ask nobody, and counts them.
func passiveScans(t *testing.T) (runs *atomic.Int32) {
	t.Helper()
	runs = &atomic.Int32{}
	old := map[string]huntScanKind{}
	for name, kind := range huntScanKinds {
		old[name] = kind
	}
	names, urls := old["subdomains"], old["urls"]
	names.run = func(domain string) error {
		runs.Add(1)
		if _, err := db.InsertOrGetDomain(domain); err != nil {
			return err
		}
		return db.BatchInsertSubdomains(domain, []string{"new." + domain, "careers." + domain, "app." + domain}, false)
	}
	urls.run = func(domain string) error {
		runs.Add(1)
		return utils.WriteLinesAsJSON(utils.GetCurrentScanID(), domain, "urls", "urls.json", []string{"https://app." + domain + "/api/orders?id=7&token=opaque-0123456789",
			"https://app." + domain + "/api/orders?id=8", "https://careers." + domain + "/jobs", "https://app." + domain + "/logo.png", "https://app." + domain + "/login"})
	}
	huntScanKinds["subdomains"], huntScanKinds["urls"] = names, urls
	t.Cleanup(func() {
		waitFor(t, "the scans of the test to end", func() bool {
			scanRunClaimsMu.Lock()
			defer scanRunClaimsMu.Unlock()
			return len(scanRunClaims) == 0
		})
		huntScanKinds["subdomains"], huntScanKinds["urls"] = old["subdomains"], old["urls"]
	})
	return runs
}

// ended asks until the scan has ended.
func (x *recordsTest) ended(hunt int64, args map[string]any) (out map[string]any, raw string) {
	x.Helper()
	waitFor(x.T, "the scan", func() bool {
		out, raw = x.look(hunt, "scan", args)
		return out["state"] == "completed"
	})
	return out, raw
}

func TestHuntPassiveScan(t *testing.T) {
	x := newRecordsTest(t)
	t.Chdir(t.TempDir())
	t.Setenv("AUTOAR_RESULTS_DIR", "")
	runs := passiveScans(t)
	if err := db.InsertSubdomain("acme.example", "app.acme.example", true, "", "https://app.acme.example", 0, 200); err != nil {
		t.Fatal(err)
	}
	conn := dbtest.SQL(t)
	exec := func(q string) {
		t.Helper()
		if _, err := conn.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	exec(`UPDATE subdomains SET created_at = created_at - INTERVAL '3 days'`)
	hunt := x.hunt()
	ask := func(hunt int64, args map[string]any) (int, string) {
		t.Helper()
		in := map[string]any{"task": hunt, "created": time.Now().Unix(), "action": "scan"}
		for k, v := range args {
			in[k] = v
		}
		code, _, raw := x.ask(in)
		return code, raw
	}
	for _, args := range []map[string]any{
		{"kind": "ports", "host": "acme.example"}, {"kind": "subdomains"}, {"kind": "subdomains", "host": "app.acme.example"},
		{"kind": "subdomains", "host": "shop.example"}, // only the one host is in scope
		{"kind": "subdomains", "host": "beta.example"}, {"kind": "urls", "host": "example.com"},
	} {
		if code, raw := ask(hunt, args); code != http.StatusBadRequest {
			t.Errorf("%v: %d %s", args, code, raw)
		}
	}
	if code, raw := ask(x.hunt("blind"), map[string]any{"kind": "subdomains", "host": "acme.example"}); code != http.StatusForbidden {
		t.Errorf("a blind hunt: %d %s", code, raw)
	}

	names := map[string]any{"kind": "subdomains", "host": "*.acme.example"}
	first, body := x.look(hunt, "scan", names)
	if first["scan"] == nil || first["state"] == nil {
		t.Fatalf("started: %s", body)
	}
	out, raw := x.ended(hunt, names)
	if fmt.Sprint(out["names"]) != "[new.acme.example]" || out["out_of_scope"] != 1.0 || out["names_known"] != 2.0 || out["scan"] != first["scan"] || strings.Contains(raw, "careers") {
		t.Errorf("names: %s", raw)
	}
	scan, err := db.GetScan(fmt.Sprint(out["scan"]))
	if err != nil {
		t.Fatal(err)
	}
	if scan.Name != fmt.Sprintf("Hunt %d on acme: names from public sources", hunt) || scan.ScanType != "subdomains" || scan.Target != "acme.example" || scan.CreatedBy != "u-member" ||
		scan.Command != fmt.Sprintf("inprocess:subdomains target=acme.example passive=true hunt=%d", hunt) {
		t.Errorf("the scan: %+v", scan)
	}
	// Another hunt gets the same one, for 24 hours.
	other := x.hunt()
	if again, raw := x.look(other, "scan", names); again["scan"] != out["scan"] || runs.Load() != 1 {
		t.Errorf("%d runs: %s", runs.Load(), raw)
	}

	urls, raw := x.ended(hunt, map[string]any{"kind": "urls", "host": "acme.example"})
	if fmt.Sprint(urls["urls"]) != "[https://app.acme.example/api/orders?id= https://app.acme.example/api/orders?id=&token= https://app.acme.example/login]" || urls["out_of_scope"] != 1.0 || strings.Contains(raw, "opaque-") {
		t.Errorf("urls: %s", raw)
	}
	if out, raw := x.look(hunt, "scan", map[string]any{"kind": "urls", "host": "acme.example", "text": "LOGIN", "offset": 0}); out["total"] != 1.0 {
		t.Errorf("by word: %s", raw)
	}

	// A day later a new one may start, as long as the hunt has one left.
	exec(`UPDATE scans SET started_at = started_at - INTERVAL '25 hours' WHERE scan_type = 'subdomains'`)
	for i := range huntScanMax - 1 {
		if err := db.CreateScan(&db.ScanRecord{ScanID: fmt.Sprint("used-", i), ScanType: "urls", Target: fmt.Sprintf("t%d.example", i), Status: "failed", StartedAt: time.Now(), Command: fmt.Sprintf("inprocess:urls target=t%d.example passive=true hunt=%d", i, hunt)}); err != nil {
			t.Fatal(err)
		}
	}
	if code, raw := ask(hunt, names); code != http.StatusTooManyRequests || runs.Load() != 2 {
		t.Errorf("the sixth: %d %s", code, raw)
	}
	if out, _ := x.ended(other, names); out["scan"] == first["scan"] || runs.Load() != 3 {
		t.Errorf("a day later: %d runs, %v", runs.Load(), out)
	}
}

// A full scan of the domain answers too, a private or a failed one does not.
func TestHuntPassiveScanTakesAFullOne(t *testing.T) {
	x := newRecordsTest(t)
	t.Chdir(t.TempDir())
	t.Setenv("AUTOAR_RESULTS_DIR", "")
	runs := passiveScans(t)
	hunt := x.hunt()
	for id, s := range map[string][2]string{"s-private": {"subdomains", "completed"}, "s-failed": {"subdomains", "failed"}, "s-half": {"domain_run", "running"}, "s-full": {"domain_run", "completed"}} {
		if err := db.CreateScan(&db.ScanRecord{ScanID: id, ScanType: s[0], Target: "acme.example", Status: s[1], StartedAt: time.Now().Add(-time.Hour)}); err != nil {
			t.Fatal(err)
		}
	}
	if err := db.SetScanPrivate("s-private", "admin", true); err != nil {
		t.Fatal(err)
	}
	args := map[string]any{"kind": "subdomains", "host": "acme.example"}
	if out, raw := x.look(hunt, "scan", args); out["scan"] != "s-full" || runs.Load() != 0 {
		t.Errorf("answered with %s", raw)
	}
	if err := db.DeleteScan("s-full"); err != nil {
		t.Fatal(err)
	}
	if out, raw := x.ended(hunt, args); slices.Contains([]any{"s-private", "s-failed", "s-half"}, out["scan"]) || runs.Load() != 1 {
		t.Errorf("answered with %s", raw)
	}
}

func TestHuntPassiveScanAfterARestart(t *testing.T) {
	newRecordsTest(t)
	t.Chdir(t.TempDir())
	t.Setenv("AUTOAR_RESULTS_DIR", "")
	runs := passiveScans(t)
	scan := &db.ScanRecord{ScanID: "s-cut", ScanType: "subdomains", Target: "acme.example", Status: "running", StartedAt: time.Now(), Command: "inprocess:subdomains target=acme.example passive=true hunt=7"}
	if err := db.CreateScan(scan); err != nil {
		t.Fatal(err)
	}
	if err := restartInterruptedScan(scan); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "the restarted scan", func() bool { s, err := db.GetScan("s-cut"); return err == nil && s.Status == "completed" })
	if runs.Load() != 1 {
		t.Errorf("%d passive searches: a restart must not turn it into a full scan", runs.Load())
	}
}

// The scope is read again before a search starts. A domain that the program took out since is
// not searched.
func TestHuntPassiveScanGoesByTheScopeOfNow(t *testing.T) {
	x := newRecordsTest(t)
	t.Chdir(t.TempDir())
	t.Setenv("AUTOAR_RESULTS_DIR", "")
	runs, f := passiveScans(t), fakeplatform.New(t)
	readAgo(t, "h1", "wide", 3*24*time.Hour, "*.left.example", "*.kept.example")
	f.Set("h1|wide", []fakeplatform.Asset{{Name: "*.kept.example", Type: "WILDCARD"}}, f.Account(t, "h1", "main"))
	if err := db.SaveHuntEngineTask(db.HuntEngineTask{TaskID: 50, Platform: "h1", Handle: "wide", StartedBy: "me", Targets: []string{"*.left.example", "*.kept.example"}, Records: true}); err != nil {
		t.Fatal(err)
	}
	if code, _, raw := x.ask(map[string]any{"task": 50, "created": time.Now().Unix(), "action": "scan", "kind": "subdomains", "host": "left.example"}); code != http.StatusBadRequest || runs.Load() != 0 || f.Reads("h1|wide") != 1 {
		t.Errorf("a domain that left the scope: %d %s, %d runs, %d reads", code, raw, runs.Load(), f.Reads("h1|wide"))
	}
	if x.ended(50, map[string]any{"kind": "subdomains", "host": "kept.example"}); runs.Load() != 1 {
		t.Errorf("one that stayed: %d runs", runs.Load())
	}
}
