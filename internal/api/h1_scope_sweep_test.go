package api

import (
	"encoding/base64"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/h0tak88r/AutoAR/internal/bbcatalog/fakeplatform"
	"github.com/h0tak88r/AutoAR/internal/db"
	"github.com/h0tak88r/AutoAR/internal/hackerone"
)

// Tests never wait on the real structured_scopes limiter.
func init() { hackerone.Pace = func() {} }

func resetH1Sweep(t *testing.T) {
	t.Helper()
	perPass, programs, watch := h1OthersPerPass, h1SweepPrograms, h1SweepWatch
	reset := func() {
		h1ScopeMu.Lock()
		h1ScopeResults = map[string]h1ScopeEntry{}
		h1ScopeMu.Unlock()
		h1Listed, h1ListedFor, h1OthersTried = nil, "", map[string]time.Time{}
		h1OthersPerPass, h1SweepPrograms, h1SweepWatch = perPass, programs, watch
	}
	reset()
	t.Cleanup(reset)
}

// storedScope is what the inventory has of a program: "host", "-host" when
// excluded, with the accounts of its rows.
func storedScope(t *testing.T, platform, handle string) (assets, labels []string) {
	t.Helper()
	in, err := db.AllProgramInScopeAssets(platform, handle)
	if err != nil {
		t.Fatal(err)
	}
	out, err := db.ListProgramOutOfScopeAssets(platform, handle)
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range append(in, out...) {
		name := a.Asset
		if !a.InScope {
			name = "-" + name
		}
		assets, labels = append(assets, name), a.Accounts
	}
	slices.Sort(assets)
	return assets, labels
}

// The sweep stores every program's complete scope, read with the first account
// that can, and hands the watch batches as it goes. Programs it read moments ago
// are skipped; those that are not on the Programs page come in portions and never
// reach the watch.
func TestH1ScopeSweep(t *testing.T) {
	fakeplatform.DBs(t, func(t *testing.T) {
		f := fakeplatform.New(t)
		resetH1Sweep(t)
		one, two := f.Account(t, "h1", "one"), f.Account(t, "h1", "two")
		scopeOf := func(handle string) []fakeplatform.Asset {
			return []fakeplatform.Asset{{Name: handle + ".example.com", Type: "URL"}, {Name: "out." + handle + ".example.com", Type: "URL", Out: true}}
		}
		var progs []ProgramSummary
		for i := range 31 {
			h := fmt.Sprintf("Prog%d", i)
			progs = append(progs, ProgramSummary{Platform: "h1", Handle: h, Name: fmt.Sprintf("Program %d", i)})
			if i == 7 { // only the second account sees it
				f.Set("h1|"+h, scopeOf(h), two)
				continue
			}
			f.Set("h1|"+h, scopeOf(h), one, two)
		}
		f.Break("h1|Prog30", fakeplatform.Status(http.StatusInternalServerError))
		for i := range 5 {
			h := fmt.Sprintf("vdp%d", i)
			f.Set("h1|"+h, scopeOf(h), one)
		}
		h1OthersPerPass = 3
		h1SweepPrograms = func() []ProgramSummary { return progs }
		var batches [][]ProgramSummary
		h1SweepWatch = func(b []ProgramSummary) { batches = append(batches, slices.Clone(b)) }

		if st := h1ScopeSweepOnce(); st != (h1SweepStats{Programs: 31, Read: 30, Failed: 1, Others: 3}) {
			t.Fatalf("stats = %+v", st)
		}
		if len(batches) != 2 || len(batches[0]) != h1ScopeSweepBatch || len(batches[1]) != 5 {
			t.Fatalf("batches = %v", batches)
		}
		p7 := batches[0][7]
		if p7.Handle != "Prog7" || p7.LatestTarget != "Prog7.example.com" || p7.Name != "Program 7" || p7.ScopeTargets != 1 || !slices.Equal(p7.Assets, []string{"Prog7.example.com"}) {
			t.Fatalf("Prog7 is not carried with its cached fields: %+v", p7)
		}
		for handle, want := range map[string][]string{"Prog0": {"one", "two"}, "Prog7": {"two"}, "vdp0": {"one"}} {
			assets, labels := storedScope(t, "h1", handle)
			if !slices.Equal(assets, []string{"-out." + handle + ".example.com", handle + ".example.com"}) || !slices.Equal(labels, want) {
				t.Errorf("%s: stored %v, seen by %v; want seen by %v", handle, assets, labels, want)
			}
		}
		if assets, _ := storedScope(t, "h1", "Prog30"); len(assets) > 0 {
			t.Errorf("a program that cannot be read was stored: %v", assets)
		}

		// Straight away again: what was read is fresh, only the failed one and the
		// rest of the others are asked for.
		batches = nil
		if st := h1ScopeSweepOnce(); st != (h1SweepStats{Programs: 31, Failed: 1, Skipped: 30, Others: 2}) || len(batches) != 0 {
			t.Fatalf("second pass: %+v, %d batches", st, len(batches))
		}
		if st := h1ScopeSweepOnce(); st.Others != 0 || f.Reads("h1|") != 2 {
			t.Fatalf("third pass: %+v; the lists were read %d times, want once per account", st, f.Reads("h1|"))
		}
		// An account that is added is asked at once, and a program that is gone from
		// every list leaves the inventory.
		f.Remove("h1|vdp0")
		f.Set("h1|Prog0", scopeOf("Prog0"), f.Account(t, "h1", "three"))
		if h1ScopeSweepOnce(); f.Reads("h1|") != 5 {
			t.Fatalf("the lists were read %d times after a third account came", f.Reads("h1|"))
		}
		if _, labels := storedScope(t, "h1", "Prog0"); !slices.Equal(labels, []string{"one", "three", "two"}) {
			t.Errorf("Prog0 is seen by %v", labels)
		}
		if assets, _ := storedScope(t, "h1", "vdp0"); len(assets) > 0 {
			t.Errorf("a program that is in no list any more still has %v", assets)
		}
	})
}

// The summary has what is in scope, and the newest of it; what is stored has the
// exclusions too. A page that fails, or an empty answer, changes neither.
func TestH1ScopeSummaryStores(t *testing.T) {
	withTestSQLite(t)
	page2 := `{"data":[{"attributes":{"asset_identifier":"new.example.com","asset_type":"URL","eligible_for_submission":true,"instruction":null,"updated_at":"2026-12-01T10:00:00.000Z"}},
		{"attributes":{"asset_identifier":"out.example.com","asset_type":"URL","eligible_for_submission":false,"updated_at":"2026-12-02T10:00:00.000Z"}}],"links":{}}`
	empty := false
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case empty:
			fmt.Fprint(w, `{"data":[],"links":{}}`)
		case r.URL.Query().Get("page[number]") == "2" && page2 == "":
			w.WriteHeader(http.StatusInternalServerError)
		case r.URL.Query().Get("page[number]") == "2":
			fmt.Fprint(w, page2)
		default:
			fmt.Fprintf(w, `{"data":[{"attributes":{"asset_identifier":"old.example.com","asset_type":"URL","eligible_for_submission":true,"updated_at":"2025-01-01T00:00:00.000Z"}}],"links":{"next":%q}}`,
				srv.URL+"/v1/hackers/programs/big/structured_scopes?page%5Bnumber%5D=2")
		}
	}))
	defer srv.Close()
	defer func(old string) { hackerone.APIBase = old }(hackerone.APIBase)
	hackerone.APIBase = srv.URL

	sum, err := fetchH1ScopeSummary("big", "dGVzdA==")
	if err != nil || sum.ScopeTargets != 2 || !slices.Equal(sum.Assets, []string{"old.example.com", "new.example.com"}) {
		t.Fatalf("summary = %+v, %v; want the eligible assets of both pages", sum, err)
	}
	if sum.LatestTarget != "new.example.com" || !strings.HasPrefix(sum.LatestTargetUpdatedAt, "2026-12-01") || sum.LatestTargetBrief != "URL" {
		t.Fatalf("latest = %+v, want the page-2 asset", sum)
	}
	want := []string{"-out.example.com", "new.example.com", "old.example.com"}
	for _, bad := range []string{"a failed page", "an empty answer", ""} {
		switch bad {
		case "a failed page":
			page2 = ""
		case "an empty answer":
			empty = true
		}
		if got, _ := storedScope(t, "h1", "big"); !slices.Equal(got, want) {
			t.Fatalf("stored %v before %q, want %v", got, bad, want)
		}
		if bad == "" {
			break
		}
		if sum, err := fetchH1ScopeSummary("big", "dGVzdA=="); err == nil || sum.ScopeTargets != 0 {
			t.Errorf("%s: %+v, %v", bad, sum, err)
		}
	}
}

// The warmer reuses a recent sweep read instead of calling H1 again, and
// remembers what it reads itself.
func TestEnrichH1ScopeReusesSweepReads(t *testing.T) {
	withTestSQLite(t)
	resetH1Sweep(t)
	t.Setenv("H1_SCOPE_WATCH", "")
	f := fakeplatform.New(t)
	token := f.Account(t, "h1", "main")
	auth := base64.StdEncoding.EncodeToString([]byte("main:" + token))
	for _, h := range []string{"swept", "notyet"} {
		f.Set("h1|"+h, []fakeplatform.Asset{{Name: "fresh.example.com", Type: "URL"}}, token)
	}
	h1ScopeRemember("swept", ProgramSummary{ScopeTargets: 9, LatestTarget: "swept.example.com", Assets: []string{"swept.example.com"}}, time.Now())
	progs := []ProgramSummary{{Platform: "h1", Handle: "swept"}, {Platform: "h1", Handle: "notyet"}}
	enrichH1ScopeCounts(progs, auth)
	if progs[0].LatestTarget != "swept.example.com" || progs[0].ScopeTargets != 9 || len(progs[0].Assets) != 1 || f.Reads("h1|swept") != 0 {
		t.Fatalf("sweep read not reused: %+v", progs[0])
	}
	if progs[1].LatestTarget != "fresh.example.com" || f.Reads("h1|notyet") != 1 {
		t.Fatalf("unswept program: %+v", progs[1])
	}
	if _, ok := h1ScopeRecent("notyet", time.Minute, time.Now()); !ok {
		t.Fatal("the warmer's own read was not remembered for the sweep")
	}
	if stored, _ := storedScope(t, "h1", "notyet"); !slices.Equal(stored, []string{"fresh.example.com"}) {
		t.Fatalf("the sweep skips what the warmer has just read, so it must be stored too: %v", stored)
	}

	// With the sweep off, the warmer fetches everything itself.
	t.Setenv("H1_SCOPE_WATCH", "off")
	if enrichH1ScopeCounts(progs[:1], auth); f.Reads("h1|swept") != 1 {
		t.Fatalf("sweep off: %d reads, want 1", f.Reads("h1|swept"))
	}
}

// The first good pass over rows of two months ago finds hundreds of changes. It
// sends no message, starts no scan and adds no card: the watch has told about each
// in its time.
func TestFirstGoodPassIsQuiet(t *testing.T) {
	var messages atomic.Int32
	hook := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { messages.Add(1) }))
	defer hook.Close()
	t.Setenv("MONITOR_WEBHOOK_URL", hook.URL)
	intro := programWatchIntroSent
	programWatchIntroSent = true
	t.Cleanup(func() { programWatchIntroSent = intro })
	fakeplatform.DBs(t, func(t *testing.T) {
		f := fakeplatform.New(t)
		resetH1Sweep(t)
		if err := saveAutopilotConfig(autopilotConfig{Enabled: true}.normalize()); err != nil {
			t.Fatal(err)
		}
		main := f.Account(t, "h1", "main")
		var cache programsCachePayload
		for i := range 300 {
			h := fmt.Sprintf("prog%d", i)
			at := h + ".example.com"
			if i%3 != 0 { // the others are new
				readAgo(t, "h1", h, 65*24*time.Hour, "app."+at, "moved."+at, "left."+at)
				if err := db.SaveCatalogProgram(db.CatalogProgram{Source: "h1", Handle: h, Company: h}, []db.CatalogDomain{{Domain: "left." + at, InScope: true}}); err != nil {
					t.Fatal(err)
				}
			}
			if i%3 == 1 { // gone
				continue
			}
			f.Set("h1|"+h, []fakeplatform.Asset{{Name: "app." + at, Type: "URL"}, {Name: "new." + at, Type: "URL"}, {Name: "moved." + at, Type: "URL", Out: true}}, main)
			if i%2 == 0 { // the rest pays no bounty and is not on the Programs page
				cache.Programs = append(cache.Programs, ProgramSummary{Platform: "h1", Handle: h, Name: h, SubmissionState: "open", OffersBounties: true,
					ScopeTargets: 2, LatestTarget: "app." + at, LatestTargetUpdatedAt: "2026-12-01T10:00:00.000Z", Assets: []string{"app." + at, "new." + at}, AssetTypes: []string{"URL", "URL"}})
			}
		}
		saveProgramsCache(cache)
		programWatchFastCheck(cache.Programs) // what the watch knows, from its own reads
		ProgramWatchOnRefresh(cache.Programs)

		if st := h1ScopeSweepOnce(); st != (h1SweepStats{Programs: 100, Read: 100, Others: 100}) {
			t.Fatalf("stats = %+v", st)
		}
		for h, want := range map[string]int{"prog0": 3, "prog1": 0, "prog2": 3} {
			if assets, _ := storedScope(t, "h1", h); len(assets) != want {
				t.Errorf("%s has %v", h, assets)
			}
		}
		scans, err := db.ListRecentScans(10)
		if err != nil || len(scans) > 0 {
			t.Errorf("scans: %d %v", len(scans), err)
		}
		apQueueMu.Lock()
		planning := apWorkerOn || len(apQueue) > 0
		apQueueMu.Unlock()
		if runs, err := db.ListAutopilotRuns(10); err != nil || len(runs) > 0 || planning {
			t.Errorf("autopilot: %d %v, planning %v", len(runs), err, planning)
		}
		if notices, _, err := db.ListNotifications(10); err != nil || len(notices) > 0 {
			t.Errorf("notifications: %v %v", notices, err)
		}
		if cards, err := loadTasks(); err != nil || len(cards) > 0 {
			t.Errorf("cards: %d %v", len(cards), err)
		}
		if n := messages.Load(); n > 0 {
			t.Errorf("%d messages", n)
		}
	})
}
