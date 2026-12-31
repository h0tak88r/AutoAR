package api

import (
	"strings"
	"testing"
	"time"

	"github.com/h0tak88r/AutoAR/internal/db"
)

// A hunt changes somebody else's invoice and quotes the answer, and rates its proof one level too
// low. The team hears of it once, as something to decide on, and once more when it is confirmed.
func TestWriteProvenAtTheLowerLevelIsAnnounced(t *testing.T) {
	huntTestDB(t)
	e := newFakeEngine(t)
	sent := huntCatchNotifications(t)
	now := time.Now().UTC().Format(time.RFC3339)
	write, read := huntTestFinding(1, "ts", now, "assets", huntAt("a")), huntTestFinding(2, "ts", now, "assets", huntAt("b"))
	for _, f := range []map[string]any{write, read} {
		f["verification_status"], f["verification_note"] = "unverified", "POE L2 below L3"
	}
	e.findings = []map[string]any{write, read}
	huntSync(t)
	if len(*sent) != 0 {
		t.Fatalf("told: %q", *sent)
	}
	id := map[string]int64{}
	for _, f := range huntAllFindings(t) {
		id[f.MatchedAt[len(f.MatchedAt)-1:]] = f.ID
	}
	write["verification_note"] = huntWriteNote + ", with its exact words"
	huntSync(t)
	huntSync(t)
	if len(*sent) != 1 || !strings.Contains((*sent)[0], huntWriteReason) || strings.Contains((*sent)[0], "Confirmed by an AutoAi run") {
		t.Fatalf("told: %q", *sent)
	}
	if n, _, _ := db.ListNotifications(5); len(n) != 1 || !strings.HasPrefix(n[0].Title, "AutoAi proved a change") {
		t.Fatalf("the app says %+v", n)
	}
	f, err := db.GetFinding(id["a"])
	must(t, err)
	if f.BugStatus != "pending" || f.AI == nil || f.AI.Reason != huntWriteReason {
		t.Fatalf("%s, label %+v", f.BugStatus, f.AI)
	}
	if w, err := db.GetFindingWriteup(id["a"]); err != nil || w == nil || w.Ask != db.WriteupWrite {
		t.Errorf("its report: %+v %v", w, err)
	}
	if w, _ := db.GetFindingWriteup(id["b"]); w != nil && w.Ask == db.WriteupWrite {
		t.Errorf("the other one gets a full report: %+v", w)
	}

	write["verification_status"], write["verification_note"] = "verified", ""
	huntSync(t)
	huntSync(t)
	if len(*sent) != 2 || !strings.Contains((*sent)[1], "Confirmed by an AutoAi run") {
		t.Fatalf("told: %q", *sent)
	}

	// One that starts out as such a proof, and one that a person had closed.
	first := huntTestFinding(3, "ts", now, "assets", huntAt("c"))
	first["verification_status"], first["verification_note"] = "unverified", huntWriteNote
	closed := "false_positive"
	must(t, db.UpdateFindingFields(id["b"], db.FindingEdit{BugStatus: &closed}))
	read["verification_note"] = huntWriteNote
	e.findings = append(e.findings, first)
	huntSync(t)
	huntSync(t)
	if len(*sent) != 3 {
		t.Fatalf("told: %q", *sent)
	}
}
