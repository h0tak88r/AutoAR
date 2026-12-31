package api

import (
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/h0tak88r/AutoAR/internal/db"
)

func huntDecoy(f map[string]any) {
	f["verification_status"] = "unverified"
	f["verification_note"] = huntDecoyNote + "suspected_decoy_trap: 200 response on a path outside of the application's own links does not come from the application."
}

// The copy and the engine must mean the same text.
func TestHuntDecoyNoteIsTheEngines(t *testing.T) {
	src, err := os.ReadFile("../../artex/db/autoar_decoys.go")
	must(t, err)
	if !strings.Contains(string(src), `DecoyDoubt = "`+huntDecoyNote+`"`) {
		t.Fatalf("the engine does not write %q", huntDecoyNote)
	}
}

// What a hunt found on bait is on the Findings page with the reason, and is announced to nobody.
func TestHuntFindingOnADecoy(t *testing.T) {
	huntTestDB(t)
	e := newFakeEngine(t)
	sent := huntCatchNotifications(t)
	now := time.Now().UTC().Format(time.RFC3339)
	bait := huntTestFinding(1, "ts", now, "name", "Password in /.env", "severity", "high", "assets", huntAt(".env"))
	real := huntTestFinding(2, "ts", now, "name", "Password in /backup/.env", "severity", "high", "assets", huntAt("backup/.env"))
	huntDecoy(bait)
	huntVerify(real)
	e.findings = []map[string]any{bait, real}
	huntSync(t)
	at := map[string]*db.Finding{}
	for _, f := range huntAllFindings(t) {
		at[strings.TrimPrefix(f.MatchedAt, "https://app.acme.example")] = f
	}
	f := at["/.env"]
	if f == nil || f.BugStatus != "pending" || f.HuntCheck != "not_verified" || f.AI == nil || f.AI.Reason != db.HuntDecoyPending ||
		!strings.Contains(f.Notes, "Check: not proven yet. "+huntDecoyNote+"suspected_decoy_trap") {
		t.Fatalf("on bait: %+v, label %+v", f, f.AI)
	}
	if r := at["/backup/.env"]; r == nil || r.BugStatus != "confirmed" || len(*sent) != 1 || !strings.Contains((*sent)[0], "/backup/.env") {
		t.Fatalf("the real leak: %+v, sent %q", at["/backup/.env"], *sent)
	}
	if n, _, _ := db.ListNotifications(50); len(n) != 1 {
		t.Fatalf("%d notifications in the app", len(n))
	}
	if s := huntRecordStatus(f); s != "not confirmed (the proof looks like a decoy)" {
		t.Errorf("an agent reads %q", s)
	}
	known, _, err := huntTestProgram(t, "h1", "acme").knownFindings([]string{"h1", ""})
	must(t, err)
	if all := strings.Join(known, "\n"); !strings.Contains(all, "Password in /.env (app.acme.example) [high, not confirmed, the proof looks like a decoy]") ||
		!strings.Contains(all, "Password in /backup/.env (app.acme.example) [high, not submitted yet]") {
		t.Errorf("the next hunt reads %s", all)
	}
}

// The engine sees a decoy later than the finding, or takes its doubt back.
func TestHuntFindingTurnsOutToBeOnADecoy(t *testing.T) {
	huntTestDB(t)
	e := newFakeEngine(t)
	sent := huntCatchNotifications(t)
	now := time.Now().UTC().Format(time.RFC3339)
	f, reported := huntTestFinding(1, "ts", now, "assets", huntAt("a")), huntTestFinding(2, "ts", now, "assets", huntAt("b"))
	huntVerify(f)
	huntVerify(reported)
	e.findings = []map[string]any{f, reported}
	huntSync(t)
	id := map[string]int64{}
	for _, f := range huntAllFindings(t) {
		id[f.MatchedAt[len(f.MatchedAt)-1:]] = f.ID
	}
	submitted := "submitted"
	must(t, db.SetFindingState(id["b"], nil, &submitted))
	told := 2
	want := func(p, status, reason string) {
		t.Helper()
		got, err := db.GetFinding(id[p])
		must(t, err)
		if got.BugStatus != status || got.AI == nil || reason != "" && got.AI.Reason != reason || len(*sent) != told {
			t.Fatalf("%s: %s, label %+v, %d sent", p, got.BugStatus, got.AI, len(*sent))
		}
	}
	want("a", "confirmed", "Confirmed in the hunt.")

	huntDecoy(f)
	huntDecoy(reported)
	huntSync(t)
	huntSync(t)
	told = 3 // that the hunt took the first one back
	want("a", "pending", db.HuntDecoyPending)
	want("b", "confirmed", "") // a person reported it
	link := fmt.Sprintf("/findings?id=%d", id["a"])
	if last := (*sent)[2]; !strings.Contains(last, huntDecoyTakenBack) || !strings.HasSuffix(last, link) {
		t.Fatalf("the channel reads %q", last)
	}
	if n, _, _ := db.ListNotifications(50); len(n) != 3 || n[0].Title != huntDecoyTakenBack || n[0].Link != link {
		t.Fatalf("the app says %+v", n)
	}
	if f["status"] != "pending" {
		t.Fatalf("the hunt was told %v", f["status"])
	}

	f["verification_status"], f["verification_note"] = "verified", ""
	huntSync(t)
	want("a", "confirmed", "Confirmed in the hunt.")
	f["verification_status"], f["verification_note"] = "unverified", "POE L2 below L3"
	huntSync(t)
	want("a", "pending", "Not confirmed in the hunt.")
	huntDecoy(f)
	huntSync(t)
	want("a", "pending", db.HuntDecoyPending) // it was said once
}

// What a person did to a finding before its proof turned out to be a decoy: a line in the notes
// and a report link are no opinion about the bug, and the word Confirmed is, even where the hunt
// had said it first.
func TestPersonsWordOnADecoy(t *testing.T) {
	huntTestDB(t)
	e := newFakeEngine(t)
	sent := huntCatchNotifications(t)
	now := time.Now().UTC().Format(time.RFC3339)
	noted, confirmed := huntTestFinding(1, "ts", now, "assets", huntAt("a")), huntTestFinding(2, "ts", now, "assets", huntAt("b"))
	huntVerify(noted)
	huntVerify(confirmed)
	e.findings = []map[string]any{noted, confirmed}
	huntSync(t)
	id := map[string]int64{}
	for _, f := range huntAllFindings(t) {
		id[f.MatchedAt[len(f.MatchedAt)-1:]] = f.ID
	}
	get := func(p, status string) *db.Finding {
		t.Helper()
		f, err := db.GetFinding(id[p])
		must(t, err)
		if f.BugStatus != status {
			t.Fatalf("%s is %s, want %s (label %+v)", p, f.BugStatus, status, f.AI)
		}
		return f
	}
	word, notes, link := "confirmed", get("a", "confirmed").Notes+"\nAsk the team about this one.", "https://reports.example.com/7"
	must(t, db.UpdateFindingFields(id["a"], db.FindingEdit{Notes: &notes, ReportRef: &link}))
	must(t, db.UpdateFindingFields(id["b"], db.FindingEdit{BugStatus: &word}))

	huntDecoy(noted)
	huntDecoy(confirmed)
	huntSync(t)
	if f := get("a", "pending"); f.Notes != notes || f.AI.Reason != db.HuntDecoyPending {
		t.Fatalf("notes %q, label %+v", f.Notes, f.AI)
	}
	get("b", "confirmed")
	if len(*sent) != 3 || !strings.HasSuffix((*sent)[2], fmt.Sprintf("/findings?id=%d", id["a"])) {
		t.Fatalf("taken back only where nobody decided: %q", *sent)
	}
}

// Something speaks for the proof: the finding is confirmed, and says that a look at it is needed.
func TestHuntFindingWithADoubt(t *testing.T) {
	huntTestDB(t)
	e := newFakeEngine(t)
	sent := huntCatchNotifications(t)
	now := time.Now().UTC().Format(time.RFC3339)
	f, again := huntTestFinding(1, "ts", now, "task_id", "11", "assets", huntAt("a")), huntTestFinding(2, "ts", now, "task_id", "12", "assets", huntAt("a"))
	for _, f := range []map[string]any{f, again} {
		huntDecoy(f)
		f["verification_status"] = "verified"
	}
	e.findings = []map[string]any{f}
	huntSync(t)
	got := huntAllFindings(t)[0]
	if got.BugStatus != "confirmed" || got.AI == nil || got.AI.Reason != db.HuntDecoyConfirmed || got.AI.Reportable || got.HuntCheck != "verified" ||
		!strings.Contains(got.Notes, "Check: proven. "+huntDecoyNote) {
		t.Fatalf("%+v, label %+v", got, got.AI)
	}
	if len(*sent) != 1 || !strings.Contains((*sent)[0], db.HuntDecoyConfirmed) || strings.Contains((*sent)[0], "Confirmed by an AutoAi run.") {
		t.Fatalf("the channel reads %q", *sent)
	}
	if n, _, _ := db.ListNotifications(50); len(n) != 1 || n[0].Title != db.HuntDecoyConfirmed || !strings.HasPrefix(n[0].Body, got.Title) {
		t.Fatalf("the app says %+v", n)
	}
	// The next hunt, its agents and whoever asks over MCP read it, until a person decides.
	reads := func(status, known string, doubt bool) {
		t.Helper()
		f, err := db.GetFinding(got.ID)
		must(t, err)
		if s := huntRecordStatus(f); s != status {
			t.Errorf("an agent reads %q, want %q", s, status)
		}
		lines, _, err := huntTestProgram(t, "h1", "acme").knownFindings([]string{"h1", ""})
		must(t, err)
		if len(lines) != 1 || !strings.HasSuffix(lines[0], known) {
			t.Errorf("the next hunt reads %q, want %q", lines, known)
		}
		for tool, args := range map[string]map[string]any{"get_finding": {"id": float64(got.ID)}, "list_findings": {}} {
			if text := mcpOK(t, mcpCallTool(tool, args)); strings.Contains(text, db.HuntDecoyConfirmed) != doubt {
				t.Errorf("%s answers %s", tool, text)
			}
		}
	}
	reads("confirmed (the proof may be a decoy)", "[medium, not submitted yet, the proof may be a decoy]", true)
	e.findings = append(e.findings, again)
	huntSync(t)
	if n := huntFindingCount(t); n != 1 {
		t.Fatalf("%d findings after another hunt had the same doubt", n)
	}
	word := "confirmed"
	must(t, db.UpdateFindingFields(got.ID, db.FindingEdit{BugStatus: &word}))
	reads("confirmed", "[medium, not submitted yet]", false)
}

// A person looked at it on the hunt's own page.
func TestPersonsWordInTheHuntEndsTheDoubt(t *testing.T) {
	huntTestDB(t)
	e := newFakeEngine(t)
	huntCatchNotifications(t)
	f := huntTestFinding(1)
	huntDecoy(f)
	e.findings = []map[string]any{f}
	for _, status := range []string{"confirmed", "resolved"} {
		f["status"] = "pending"
		huntSync(t)
		if got := huntAllFindings(t)[0]; got.AI.Reason != db.HuntDecoyPending {
			t.Fatalf("label %+v", got.AI)
		}
		f["status"] = status
		huntSync(t)
		if got := huntAllFindings(t)[0]; got.BugStatus != "confirmed" || got.AI.Reason != "Confirmed in the hunt." || !got.AI.Reportable {
			t.Fatalf("%s: %s, label %+v", status, got.BugStatus, got.AI)
		}
	}
}

// AutoAR has the bug from an earlier hunt. That the proof of a later one looks like bait is said
// there, whenever the engine sees it, and once.
func TestLaterHuntSeesTheDecoy(t *testing.T) {
	for name, atOnce := range map[string]bool{"when it is reported": true, "later": false} {
		t.Run(name, func(t *testing.T) {
			huntTestDB(t)
			e := newFakeEngine(t)
			huntCatchNotifications(t)
			now := time.Now().UTC().Format(time.RFC3339)
			first := huntTestFinding(1, "ts", now, "task_id", "11", "vulnclass", "sqli", "name", "SQL injection in the search", "assets", huntAt("search"))
			huntVerify(first)
			e.findings = []map[string]any{first}
			huntSync(t)

			again := huntTestFinding(2, "ts", now, "task_id", "12", "vulnclass", "sqli", "name", "SQL injection in the search", "assets", huntAt("search"))
			e.findings = append(e.findings, again)
			said := func(times int) {
				t.Helper()
				all := huntAllFindings(t)
				if len(all) != 1 || all[0].BugStatus != "confirmed" {
					t.Fatalf("%d findings, the first is %s", len(all), all[0].BugStatus)
				}
				comments, err := db.ListFindingComments(all[0].ID)
				must(t, err)
				var text string
				for _, c := range comments {
					text += c.Body + "\n"
				}
				if strings.Count(text, "Found again by a hunt") != 1 || strings.Count(text, huntDecoyAgain) != times {
					t.Fatalf("the comments say %q", text)
				}
			}
			if atOnce {
				huntDecoy(again)
				huntSync(t)
				said(1)
			} else {
				huntSync(t)
				said(0)
			}
			huntDecoy(again)
			for version := 2; version < 4; version++ { // something else changes, too
				again["evidence_version"] = version
				huntSync(t)
				said(1)
			}
		})
	}
}
