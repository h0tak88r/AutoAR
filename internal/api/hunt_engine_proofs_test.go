package api

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/h0tak88r/AutoAR/internal/db"
	"github.com/h0tak88r/AutoAR/internal/db/dbtest"
	"github.com/h0tak88r/AutoAR/internal/huntengine"
	"github.com/h0tak88r/AutoAR/internal/writeup"
)

// laterProof is a fact of the hunt that adds to finding 1 of writeupFinding.
func laterProof(e *fakeEngine, id int, summary string, at time.Time) {
	traffic := fmt.Sprintf("1797000100-%d", id)
	if e.exchanges == nil {
		e.exchanges = map[string]map[string]any{}
	}
	e.exchanges[traffic] = map[string]any{"ts": at.Unix(),
		"req":  fmt.Sprintf("DELETE /v1/invoices/inv_%d HTTP/1.1\r\nHost: app.acme.example\r\nX-Api-Key: %s\r\n\r\n", id, testAliceToken),
		"resp": fmt.Sprintf("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{\"deleted\":\"inv_%d\"}", id)}
	e.proofs = append(e.proofs, map[string]any{"id": id, "task_id": 3, "finding_id": 1, "finding_created": "2026-12-01T10:00:01Z", "summary": summary,
		"detail": "Alice, key " + testAliceToken + ", DELETE of Bob's invoice -> 200 (" + traffic + ")", "evidence": "", "traffic": []string{traffic}, "at": at.Unix()})
}

func placeProofs(t *testing.T, at time.Time, runs bool) {
	t.Helper()
	hunt := huntRun{ID: 3, Status: "running", Running: runs}
	if !runs {
		hunt.EndedAt = 1
	}
	if err := placeHuntProofs([]huntRun{hunt}, at); err != nil {
		t.Fatal(err)
	}
}

func proofComments(t *testing.T, id int64) (out []string) {
	t.Helper()
	list, err := db.ListFindingComments(id)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range list {
		if strings.Contains(c.Body, "proved more of this bug later") {
			out = append(out, c.Body)
		}
	}
	return out
}

func noWriteup(t *testing.T, why string) {
	t.Helper()
	if w, err := db.NextFindingWriteup(); err != nil || w != nil {
		t.Fatalf("%s: %+v %v", why, w, err)
	}
}

func proofStates(t *testing.T, id int64) (out []string) {
	t.Helper()
	list, err := db.HuntProofsOf(id)
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range list {
		out = append(out, fmt.Sprintf("%d %s %d", p.FactID, p.State, p.Round))
	}
	return out
}

// A hunt records a finding, AutoAR writes its report, and half an hour later the hunt proves
// that the same missing check also deletes.
func TestLaterProofsReachTheReport(t *testing.T) {
	e, id := writeupFinding(t)
	seen := writeupAI(t)
	nextWriteup(t, id, db.WriteupWrite)
	now := time.Now()
	laterProof(e, 90, "WRITE variant of finding 80 (add to that report, severity likely rises): Alice deletes Bob's invoice.", now)
	e.hunts = []map[string]any{{"id": 3, "status": "running", "running": true}}
	huntUpdates(t)
	noWriteup(t, "written before the hunt was done with it")
	laterProof(e, 91, "Variant of finding 80: Alice also deletes Bob's drafts.", now.Add(5*time.Minute))
	huntUpdates(t)
	huntUpdates(t) // nothing comes twice
	placeProofs(t, now.Add(10*time.Minute), true)
	noWriteup(t, "written while more of it came in")
	placeProofs(t, now.Add(25*time.Minute), true)
	before := len(*seen)
	w := nextWriteup(t, id, db.WriteupWrite)
	q := (*seen)[before]
	for _, want := range []string{"Alice deletes Bob's invoice", "Alice also deletes Bob's drafts", "DELETE https://app.acme.example/v1/invoices/inv_90", `{"deleted":"inv_91"}`, "PUT https://app.acme.example/v1/invoices/inv_7"} {
		if !strings.Contains(q, want) {
			t.Errorf("the writer did not see %q", want)
		}
	}
	if strings.Contains(q, testAliceToken) {
		t.Error("the writer saw a token")
	}
	f, _ := writeupGet(t, "admin", id)
	if !w.Ready || f.BugStatus != "confirmed" || f.ReportState != "ready" || !strings.Contains(f.ReportMD, "inv_90") {
		t.Fatalf("ready %v, %s %s", w.Ready, f.BugStatus, f.ReportState)
	}
	if got := proofStates(t, id); !slices.Equal(got, []string{"90 added 1", "91 added 1"}) {
		t.Fatalf("proofs = %q", got)
	}
	placeProofs(t, now.Add(time.Hour), true)
	noWriteup(t, "written again for the same proofs")
	if c := proofComments(t, id); len(c) != 0 {
		t.Fatalf("said twice: %q", c)
	}
	// The report of the hunt itself changes: what was proven later stays among the facts.
	e.findings[0]["report_hash"], e.findings[0]["report"] = "h2", "## Overview\nAny user changes invoices of others, and their notes."
	huntSync(t)
	before = len(*seen)
	nextWriteup(t, id, db.WriteupWrite)
	if q := (*seen)[before]; !strings.Contains(q, "Alice deletes Bob's invoice") {
		t.Error("a later text lost the proof")
	}

	// The next text is no better: the one there is stays, and so does its state.
	was, _ := db.GetFinding(id)
	laterProof(e, 95, "Added impact of finding 80: the invoice number is reused.", now)
	huntUpdates(t)
	worse := `{"verdict":"NEEDS FIXES","major":[{"issue":"Nobody read the invoice after the deletion.","fix":"Read it.","by":"operator"}]}`
	writeupAI(t, worse, worse, worse)
	placeProofs(t, now.Add(time.Hour), true)
	if w = nextWriteup(t, id, db.WriteupWrite); !w.Ready || w.Verdict != writeup.Ready {
		t.Fatalf("more proof took ready away: %s", w.Verdict)
	}
	placeProofs(t, now.Add(time.Hour), true)
	is, _ := db.GetFinding(id)
	if is.ReportMD != was.ReportMD || is.ReportState != "ready" || is.BugStatus != "confirmed" || is.Severity != was.Severity {
		t.Fatalf("the report changed: %s %s %s", is.ReportState, is.BugStatus, is.Severity)
	}
	c := proofComments(t, id)
	if len(c) != 1 || !strings.Contains(c[0], "the invoice number is reused") || !strings.Contains(c[0], "1797000100-95") || strings.Contains(c[0], testAliceToken) {
		t.Fatalf("comments = %q", c)
	}

	// The third addition waits for the end of the hunt, and it is the last one.
	writeupAI(t)
	laterProof(e, 96, "Variant of finding 80 on PATCH.", now)
	huntUpdates(t)
	placeProofs(t, now.Add(2*time.Hour), true)
	noWriteup(t, "the last addition did not wait")
	placeProofs(t, now.Add(2*time.Hour), false)
	nextWriteup(t, id, db.WriteupWrite)
	laterProof(e, 97, "Variant of finding 80 on the export.", now)
	huntUpdates(t)
	placeProofs(t, now.Add(3*time.Hour), false)
	noWriteup(t, "a fourth addition")
	if c = proofComments(t, id); len(c) != 2 || !strings.Contains(c[1], "on the export") {
		t.Fatalf("comments = %q", c)
	}
	if got := proofStates(t, id); !slices.Equal(got, []string{"90 added 1", "91 added 1", "95 beside 2", "96 added 3", "97 beside 0"}) {
		t.Fatalf("proofs = %q", got)
	}
}

func TestLaterProofsStandBesideAPersonsReport(t *testing.T) {
	for name, change := range map[string]func(t *testing.T, id int64){
		"edited": func(t *testing.T, id int64) {
			if err := db.UpdateFindingReport(id, "My own words about the invoices."); err != nil {
				t.Fatal(err)
			}
		},
		"submitted": func(t *testing.T, id int64) {
			if err := db.UpdateFindingStatus(id, "submitted", "https://hackerone.com/reports/1000002", ""); err != nil {
				t.Fatal(err)
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			e, id := writeupFinding(t)
			writeupAI(t)
			nextWriteup(t, id, db.WriteupWrite)
			change(t, id)
			was, _ := db.GetFinding(id)
			laterProof(e, 90, "Variant of finding 80: Alice deletes Bob's invoice.", time.Now().Add(-time.Hour))
			huntUpdates(t)
			noWriteup(t, "the report is not AutoAR's any more")
			is, _ := db.GetFinding(id)
			if is.ReportMD != was.ReportMD || is.Status != was.Status || is.Title != was.Title {
				t.Fatalf("changed: %q %s", is.ReportMD, is.Status)
			}
			if c := proofComments(t, id); len(c) != 1 || !strings.Contains(c[0], "Alice deletes Bob's invoice") {
				t.Fatalf("comments = %q", c)
			}
			huntUpdates(t)
			if c := proofComments(t, id); len(c) != 1 {
				t.Fatalf("said twice: %q", c)
			}
		})
	}
}

// No AI answers: the report stays, and the proof has its turn again later.
func TestLaterProofWaitsForAnAI(t *testing.T) {
	e, id := writeupFinding(t)
	writeupAI(t)
	nextWriteup(t, id, db.WriteupWrite)
	laterProof(e, 90, "Variant of finding 80: Alice deletes Bob's invoice.", time.Now().Add(-time.Hour))
	old := writeupBrain
	t.Cleanup(func() { writeupBrain = old })
	writeupBrain = func(context.Context, string, string) (string, error) { return "", errors.New("no model answers") }
	huntUpdates(t)
	w, err := db.NextFindingWriteup()
	if err != nil || w == nil {
		t.Fatalf("%+v %v", w, err)
	}
	runFindingWriteup(w)
	placeProofs(t, time.Now(), false)
	noWriteup(t, "asked again at once")
	if c := proofComments(t, id); len(c) != 0 {
		t.Fatalf("comments = %q", c)
	}
	writeupAI(t)
	placeProofs(t, time.Now().Add(2*time.Hour), false)
	nextWriteup(t, id, db.WriteupWrite)
	if got := proofStates(t, id); !slices.Equal(got, []string{"90 added 2"}) {
		t.Fatalf("proofs = %q", got)
	}
}

// The database fails while the new text is asked for: the proof waits for the next round and is
// not taken for one that the writer left out.
func TestLaterProofSurvivesADatabaseError(t *testing.T) {
	e, id := writeupFinding(t)
	writeupAI(t)
	nextWriteup(t, id, db.WriteupWrite)
	laterProof(e, 90, "Variant of finding 80: Alice deletes Bob's invoice.", time.Now().Add(-time.Hour))
	raw := dbtest.SQL(t)
	for _, q := range []string{`CREATE FUNCTION refuse() RETURNS trigger LANGUAGE plpgsql AS 'BEGIN RAISE EXCEPTION ''the disk is full''; END'`,
		`CREATE TRIGGER refuse BEFORE INSERT OR UPDATE ON finding_writeups FOR EACH ROW EXECUTE FUNCTION refuse()`} {
		if _, err := raw.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	cl, _ := huntengine.NewClient()
	if err := syncHuntUpdates(context.Background(), cl); err == nil {
		t.Error("the failure is not reported")
	}
	if _, err := raw.Exec(`DROP TRIGGER refuse ON finding_writeups`); err != nil {
		t.Fatal(err)
	}
	placeProofs(t, time.Now(), false)
	nextWriteup(t, id, db.WriteupWrite)
	if got := proofStates(t, id); !slices.Equal(got, []string{"90 added 1"}) {
		t.Fatalf("proofs = %q", got)
	}
	if c := proofComments(t, id); len(c) != 0 {
		t.Fatalf("comments = %q", c)
	}
}
