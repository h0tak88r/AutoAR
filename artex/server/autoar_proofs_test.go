package server

import (
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"slices"
	"testing"

	"github.com/Autumn-27/artex/db"
)

// What a hunt proves about a finding after it recorded it: AutoAR is told of the finding the
// fact names, and only of facts that add something.
func TestAutoarUpdatesTellOfLaterProofs(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { m.Close() })
	s := &Server{m: m, engine: NewEngine(m), autoar: testAutoARMode(""), skillDir: t.TempDir()}
	_, id := resumeTestTask(t, m)
	type answer struct {
		Proofs []db.LaterProof `json:"proofs"`
		Next   int64           `json:"proofs_next"`
	}
	get := func(after int64) (out answer) {
		t.Helper()
		rec := httptest.NewRecorder()
		s.autoarUpdates(rec, byAutoAR(httptest.NewRequest("GET", fmt.Sprintf("/api/autoar/updates?proofs_after=%d", after), nil)))
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil || rec.Code != 200 {
			t.Fatalf("%d %s", rec.Code, rec.Body)
		}
		return out
	}
	finding := func(status, check string) (node, finding int64) {
		t.Helper()
		node = insertNode(t, m, id, "finding", "confirmed", "")
		if err := m.pg.QueryRow(`INSERT INTO findings(task_id,node_id,name,severity,status,verification_status) VALUES($1,$2,'f','low',$3,$4) RETURNING id`, id, node, status, check).Scan(&finding); err != nil {
			t.Fatal(err)
		}
		return node, finding
	}
	invoices, invoicesID := finding("pending", "verified")
	exports, exportsID := finding("pending", "unverified")
	taken, _ := finding("pending", "false_positive")
	fact := func(outcome, summary, detail string) int64 {
		t.Helper()
		node := insertNode(t, m, id, "fact", "confirmed", "")
		payload, _ := json.Marshal(map[string]string{"outcome": outcome, "summary": summary, "detail": detail})
		if _, err := m.pg.Exec(`UPDATE exploration_nodes SET payload=$2, created_at=now()-interval '1 minute' WHERE id=$1`, node, payload); err != nil {
			t.Fatal(err)
		}
		return node
	}
	start := get(0).Next
	answer1 := fact("verified", fmt.Sprintf("Answer to AutoAR's question about finding %d: the same request without a session is refused (1797000003-1203).", invoices), "")
	answer2 := fact("verified", fmt.Sprintf("Answer to operator hint #7 for finding #%d (standalone finding_id 1): a member of another team gets 403.", exports), "")
	write := fact("verified", fmt.Sprintf("WRITE variant of finding %d (add to that report): a user deletes invoices of others.", invoices),
		"DELETE /v1/invoices/7 -> 200 (1797000001-1201), read after (1797000002-1202), again 1797000001-1201.")
	both := fact("verified", fmt.Sprintf("Variants of findings %d/%d, higher impact: the archive has the same gap.", invoices, exports), "")
	for _, text := range []string{
		fmt.Sprintf("Intent 12: one gap confirmed (finding node %d); another variant was refused.", invoices),
		fmt.Sprintf("Record review: finding %d does not name its write variant.", invoices),
		fmt.Sprintf("Finding %d holds for the web client. A variant of the login was refused.", invoices),
		fmt.Sprintf("Variant of finding %d: this one was taken back.", taken),
		"Variant of finding 999999999: from the future.",
	} {
		fact("verified", text, "")
	}
	// The number names the finding of another hunt: none of this one's, unless it was given that hunt.
	_, sourceID := resumeTestTask(t, m)
	foreign := insertNode(t, m, sourceID, "finding", "confirmed", "")
	var foreignID int64
	if err := m.pg.QueryRow(`INSERT INTO findings(task_id,node_id,name,severity) VALUES($1,$2,'f','low') RETURNING id`, sourceID, foreign).Scan(&foreignID); err != nil {
		t.Fatal(err)
	}
	inherited := fact("verified", fmt.Sprintf("Variant of finding %d: the import has it too.", foreign), "")
	last := fact("inferred", fmt.Sprintf("Variant of finding %d: probably also on the export.", invoices), "")
	got := get(start)
	var of []string
	for _, p := range got.Proofs {
		of = append(of, fmt.Sprintf("%d:%d", p.ID, p.FindingID))
	}
	if want := []string{fmt.Sprintf("%d:%d", answer1, invoicesID), fmt.Sprintf("%d:%d", answer2, exportsID), fmt.Sprintf("%d:%d", write, invoicesID), fmt.Sprintf("%d:%d", both, invoicesID), fmt.Sprintf("%d:%d", both, exportsID)}; !slices.Equal(of, want) {
		t.Fatalf("proofs %q, want %q", of, want)
	}
	if p := got.Proofs[2]; !slices.Equal(p.Traffic, []string{"1797000001-1201", "1797000002-1202"}) || p.TaskID != id || p.FindingCreated == "" {
		t.Fatalf("%+v", p)
	}
	if _, err := m.pg.Exec(`INSERT INTO task_relations(task_id, source_task_id) VALUES ($1,$2)`, id, sourceID); err != nil {
		t.Fatal(err)
	}
	if given := get(both); len(given.Proofs) != 1 || given.Proofs[0].ID != inherited || given.Proofs[0].FindingID != foreignID {
		t.Fatalf("the finding of a source: %+v", given.Proofs)
	}
	if got.Next <= both || got.Next > last {
		t.Fatalf("continue from %d", got.Next)
	}
	if again := get(got.Next); len(again.Proofs) != 0 || again.Next != got.Next {
		t.Fatalf("again: %+v", again)
	}
}
