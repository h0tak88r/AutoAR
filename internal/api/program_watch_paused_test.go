package api

import (
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/h0tak88r/AutoAR/internal/bbcatalog"
	"github.com/h0tak88r/AutoAR/internal/bbcatalog/fakeplatform"
	"github.com/h0tak88r/AutoAR/internal/db"
)

// What the platforms list is what the watch sees: a program that YesWeHack switches off,
// Intigriti suspends or Bugcrowd pauses is told once, its return is told once, and in
// between its hosts are not in scope.
func TestProgramWatchTellsPausesAndReturns(t *testing.T) {
	for code, fetch := range map[string]func(bool, bool) ([]ProgramSummary, error){"ywh": fetchYWHPrograms, "it": fetchITPrograms, "bc": fetchBCPrograms} {
		t.Run(code, func(t *testing.T) {
			sent := setupWatchTestDB(t)
			f := fakeplatform.New(t)
			main := f.Account(t, code, "main")
			scope := []fakeplatform.Asset{{Name: "app.acme.example", Type: "url"}}
			for _, h := range []string{"acme", "off"} {
				f.Set(code+"|"+h, scope, main)
			}
			f.Set(code+"|acme", scope)
			f.Set(code+"|off", []fakeplatform.Asset{{Name: "app.off.example", Type: "url"}})
			f.Pause(code+"|off", true) // before AutoAR ever saw it
			for _, h := range []string{"acme", "runs"} {
				if err := db.SaveCatalogProgram(db.CatalogProgram{Source: code, Handle: h, Company: h}, []db.CatalogDomain{{Domain: "app." + h + ".example", InScope: true}}); err != nil {
					t.Fatal(err)
				}
			}
			cycle := func(want ...string) {
				t.Helper()
				list, err := fetch(true, false)
				if err != nil {
					t.Fatal(err)
				}
				*sent = nil
				programWatchFastCheck(list)
				got := slices.DeleteFunc(slices.Clone(*sent), func(m string) bool { return !strings.Contains(m, "**Program") && !strings.Contains(m, "**New program") })
				for i := range got {
					got[i], _, _ = strings.Cut(got[i], " (")
				}
				if !slices.Equal(got, want) {
					t.Fatalf("sent %q, want %q", *sent, want)
				}
			}
			in := func(host, want string) {
				t.Helper()
				if got := triageScopeFor(host).Status; got != want {
					t.Errorf("%s is %q, want %q", host, got, want)
				}
			}
			cycle() // the first list of an account is recorded without a word
			cycle()
			in("app.acme.example", "in")
			f.Pause(code+"|acme", true)
			cycle("[PAUSED] **Program paused** — acme")
			in("app.acme.example", "paused")
			cycle()
			f.Pause(code+"|acme", false)
			cycle("[RESUMED] **Program returned** — acme")
			in("app.acme.example", "in")
			f.Pause(code+"|off", false)
			cycle("[RESUMED] **Program returned** — off")

			// One more, found while it is paused, on an account that is known: its return is the news.
			f.Set(code+"|late", scope, main)
			f.Pause(code+"|late", true)
			cycle()
			f.Pause(code+"|late", false)
			cycle("[RESUMED] **Program returned** — late")
			if tasks, err := loadTasks(); err != nil || len(tasks) > 0 {
				t.Errorf("programs that came back are in Tasks: %+v, %v", tasks, err)
			}
		})
	}
}

// A program that the lists went without, as YesWeHack's paused ones did before v7.24, is
// recorded and not told when it is there again, paused. When nobody looked for days, the
// pauses of those days are told.
func TestProgramWatchOldPausesAreNoNews(t *testing.T) {
	sent := setupWatchTestDB(t)
	now := time.Now()
	one := func(handle, state string) ProgramSummary {
		return ProgramSummary{Platform: "ywh", Handle: handle, Name: handle, SubmissionState: state, Sources: []string{"a"}}
	}
	list := func(state string) (out []ProgramSummary) {
		for i := range 30 {
			out = append(out, one(fmt.Sprintf("p%d", i), state))
		}
		return out
	}
	programWatchPauseDiff(append(list("open"), one("stays", "open"), one("stops", "open")), now.Add(-5*24*time.Hour))
	programWatchPauseDiff([]ProgramSummary{one("stays", "open"), one("stops", "open")}, now.Add(-4*24*time.Hour))
	programWatchPauseDiff(append(list("paused"), one("stays", "open"), one("stops", "paused")), now)
	if len(*sent) != 1 || countPrefix(*sent, "[PAUSED] **Program paused** — stops") != 1 {
		t.Fatalf("sent %q", *sent)
	}
	programWatchPauseDiff(append(list("paused")[1:], one("p0", "open")), now)
	if len(*sent) != 2 || countPrefix(*sent, "[RESUMED] **Program returned** — p0") != 1 {
		t.Fatalf("sent %q", *sent)
	}
}

// A program that left its platform and is there again has returned. One that only an
// account's failing list went without is still in the catalog, and was never away.
func TestProgramWatchTellsAProgramThatIsBack(t *testing.T) {
	sent := setupWatchTestDB(t)
	now := time.Now()
	list := func(platform string, handles ...string) (out []ProgramSummary) {
		for _, h := range handles {
			out = append(out, ProgramSummary{Platform: platform, Handle: h, Name: h, SubmissionState: "open", Sources: []string{"a"}})
		}
		return out
	}
	for _, h := range []string{"stays", "unread"} { // the sync of the catalog dropped "left"
		if err := db.SaveCatalogProgram(db.CatalogProgram{Source: "h1", Handle: h}, nil); err != nil {
			t.Fatal(err)
		}
	}
	programWatchPauseDiff(append(list("h1", "stays", "unread", "left"), list("ha", "relayed", "other")...), now.Add(-10*24*time.Hour))
	programWatchPauseDiff(append(list("h1", "stays"), list("ha", "other")...), now.Add(-5*time.Minute))
	all := append(list("h1", "stays", "unread", "left"), list("ha", "relayed", "other")...)
	programWatchPauseDiff(all, now)
	programWatchPauseDiff(all, now.Add(5*time.Minute))
	if len(*sent) != 1 || countPrefix(*sent, "[RESUMED] **Program returned** — left") != 1 {
		t.Fatalf("sent %q", *sent)
	}
}

// The scope of a program that was paused when the watch first saw it is not new when it
// returns; what was added to it meanwhile is.
func TestProgramWatchScopeOfAReturn(t *testing.T) {
	sent := setupWatchTestDB(t)
	now := time.Now()
	one := func(handle, state string, count int, updated time.Duration) ProgramSummary {
		return ProgramSummary{Platform: "ywh", Handle: handle, Name: handle, SubmissionState: state, ScopeTargets: count, LatestTargetUpdatedAt: isoAgo(updated)}
	}
	programWatchScope([]ProgramSummary{one("other", "open", 1, 100*time.Hour)}, now.Add(-72*time.Hour))
	programWatchScope([]ProgramSummary{one("same", "paused", 3, 2*time.Hour), one("grew", "paused", 3, 2*time.Hour)}, now)
	same, grew := one("same", "open", 3, time.Hour), one("grew", "open", 4, time.Hour)
	programWatchScope([]ProgramSummary{same, grew}, now)
	same.Assets, grew.Assets = []string{"a.example", "b.example", "c.example"}, []string{"a.example", "b.example", "c.example", "d.example"}
	programWatchScope([]ProgramSummary{same, grew}, now)
	if len(*sent) != 1 || countPrefix(*sent, "[NEW] **Scope updated** — grew") != 1 {
		t.Fatalf("sent %q", *sent)
	}
}

// A program is paused when the watch or the catalog says so. What the watch noted long ago
// does not count against the catalog, which reads every list anew.
func TestProgramPauseStates(t *testing.T) {
	setupWatchTestDB(t)
	now := time.Now()
	for handle, status := range map[string]string{"vdp": "paused", "both": "active", "old": "active", "new": "closed"} {
		if err := db.SaveCatalogProgram(db.CatalogProgram{Source: "h1", Handle: handle, Status: status}, nil); err != nil {
			t.Fatal(err)
		}
	}
	one := func(handle, state string) []ProgramSummary {
		return []ProgramSummary{{Platform: "h1", Handle: handle, SubmissionState: state}}
	}
	programWatchPauseDiff(append(one("old", "paused"), one("Private", "paused")...), now.Add(-3*24*time.Hour))
	programWatchPauseDiff(append(one("both", "paused"), one("new", "open")...), now)
	states := programPauseStates()
	for handle, want := range map[string]string{"vdp": "paused", "both": "paused", "old": "", "new": "closed", "private": "paused"} {
		if got := states["h1|"+handle]; got != want {
			t.Errorf("%s = %q, want %q", handle, got, want)
		}
	}
}

// A program that is only listed was never read: a hunt on it needs its scope first.
func TestHuntOnAProgramThatIsOnlyListed(t *testing.T) {
	fakeplatform.OpenDB(t)
	f, _ := freshHuntSetup(t)
	main := f.Account(t, "it", "main")
	f.Set("it|acme", []fakeplatform.Asset{{Name: "app.acme.example", Type: "url"}}, main)
	f.Break("it|acme", fakeplatform.Status(http.StatusBadGateway))
	bbcatalog.ListPrograms("it", &bbcatalog.SyncResult{Sources: map[string]int{}})
	if rows, err := db.CatalogProgramsNamed("acme"); err != nil || len(rows) != 1 {
		t.Fatalf("listed: %+v, %v", rows, err)
	}
	if code, _, raw := huntReq(t, "member", "POST", "/api/hunt/engine/tasks", map[string]any{"platform": "it", "handle": "acme"}); code != 409 || !strings.Contains(raw, "AutoAR has not read it before") {
		t.Errorf("%d %s", code, raw)
	}
}
