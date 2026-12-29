package db

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

func TestCleanRoomRecordInTheSnapshot(t *testing.T) {
	t.Parallel()
	raw, err := withCleanRoomRecord([]byte(`{"finding":{"id":1},"constraints":[]}`), CleanRoomRecord{EvidenceVersion: 3, PoELevel: 4, Quotes: []string{"a\x00b"}})
	if err != nil {
		t.Fatal(err)
	}
	r := &FindingRetest{Snapshot: raw}
	if got := r.CleanRoom(); got == nil || got.EvidenceVersion != 3 || got.PoELevel != 4 || len(got.Quotes) != 1 || got.Quotes[0] != "ab" || got.Outcome != "" {
		t.Fatalf("record %+v", got)
	}
	if !strings.Contains(string(raw), `"finding":{"id":1}`) || !strings.Contains(string(raw), `"constraints":[]`) {
		t.Fatalf("the snapshot lost something: %s", raw)
	}
	if _, err := withCleanRoomRecord([]byte(`x`), CleanRoomRecord{}); err == nil {
		t.Error("an unreadable snapshot was accepted")
	}
	for _, r := range []*FindingRetest{nil, {}, {Snapshot: json.RawMessage(`{"finding":{}}`)}} {
		if r.CleanRoom() != nil {
			t.Errorf("an ordinary retest has a record: %+v", r)
		}
	}
	for status, want := range map[string]bool{"pending": true, "running": true, "completed": false, "failed": false, "stopped": false} {
		if (&FindingRetest{Status: status}).Active() != want {
			t.Errorf("%s: active=%t", status, !want)
		}
	}
}

// cleanRoomFinding returns a finding with the given evidence version.
func cleanRoomFinding(t *testing.T, d *DB, version int64) int64 {
	t.Helper()
	id, err := d.AddFinding(0, 0, "clean-room", "Named issue", "high", "summary", "proof", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = d.Exec(`DELETE FROM conversations WHERE id IN (SELECT conversation_id FROM finding_retests WHERE finding_id=$1)`, id)
		_, _ = d.DeleteFinding(id)
	})
	if _, err := d.Exec(`UPDATE findings SET evidence_version=$2 WHERE id=$1`, id, version); err != nil {
		t.Fatal(err)
	}
	return id
}

func TestSettleCleanRoom(t *testing.T) {
	d := openTargetDB(t)
	ctx := context.Background()
	for name, tc := range map[string]struct {
		passed       bool
		change       string // an update of the finding during the run
		verification string
		note         string
		promoted     bool
	}{
		"passed":             {true, "", VerificationVerified, "confirmed by clean-room retest #%d (detail)", true},
		"not passed":         {false, "", VerificationUnverified, "clean-room retest #%d did not confirm the finding: detail", false},
		"evidence changed":   {true, "evidence_version=8", VerificationUnverified, "the evidence of the finding changed during the run", false},
		"false positive":     {true, "status='false_positive'", VerificationUnverified, "the finding was closed during the run", false},
		"fixed":              {true, "status='fixed'", VerificationUnverified, "the finding was closed during the run", false},
		"resolved":           {true, "status='resolved'", VerificationUnverified, "the finding was closed during the run", false},
		"confirmed by hand":  {true, "status='confirmed'", VerificationVerified, "confirmed by clean-room retest", true},
		"verified meanwhile": {false, "verification_status='verified',verification_note='kept'", VerificationVerified, "kept", false},
	} {
		t.Run(name, func(t *testing.T) {
			id := cleanRoomFinding(t, d, 7)
			r, c, created, err := d.CreateCleanRoomRetest(ctx, id, CleanRoomRecord{EvidenceVersion: 7, PoELevel: 3, Quotes: []string{"line"}})
			if err != nil || !created {
				t.Fatal(created, err)
			}
			if _, err := d.SettleCleanRoom(ctx, r.ID, true, ""); err == nil {
				t.Fatal("an active retest was settled")
			}
			if started, err := d.StartFindingRetest(ctx, r.ID); err != nil || !started {
				t.Fatal(started, err)
			}
			if err := d.RecordFindingRetestResult(ctx, c.ID, "reproduced", "s", "e", "c"); err != nil {
				t.Fatal(err)
			}
			if err := d.FinishFindingRetest(r.ID, "completed", ""); err != nil {
				t.Fatal(err)
			}
			if tc.change != "" {
				if _, err := d.Exec(`UPDATE findings SET `+tc.change+` WHERE id=$1`, id); err != nil {
					t.Fatal(err)
				}
			}
			promoted, err := d.SettleCleanRoom(ctx, r.ID, tc.passed, "detail")
			if err != nil || promoted != tc.promoted {
				t.Fatalf("promoted=%t err=%v", promoted, err)
			}
			f, err := d.GetFinding(id)
			if err != nil {
				t.Fatal(err)
			}
			want := strings.Replace(tc.note, "%d", jsonNumber(r.ID), 1)
			if f.VerificationStatus != tc.verification || !strings.Contains(f.VerificationNote, want) || tc.promoted && f.PoELevel != 3 {
				t.Fatalf("stored: %s L%d %q", f.VerificationStatus, f.PoELevel, f.VerificationNote)
			}
			// It is settled once.
			if again, err := d.SettleCleanRoom(ctx, r.ID, true, ""); err != nil || again {
				t.Fatalf("settled twice: %t %v", again, err)
			}
			if after, _ := d.GetFinding(id); after.VerificationNote != f.VerificationNote || after.VerificationStatus != f.VerificationStatus {
				t.Fatalf("the second call wrote: %+v", after)
			}
		})
	}
	if promoted, err := d.SettleCleanRoom(ctx, 1<<40, true, ""); promoted || err != nil {
		t.Errorf("a deleted retest: %t %v", promoted, err)
	}
}

func jsonNumber(id int64) string { b, _ := json.Marshal(id); return string(b) }

func TestCleanRoomRetestRowsAndSupersede(t *testing.T) {
	d := openTargetDB(t)
	ctx := context.Background()
	id := cleanRoomFinding(t, d, 1)
	plain, _, _, err := d.CreateFindingRetest(ctx, id, "")
	if err != nil {
		t.Fatal(err)
	}
	if err := d.SupersedeCleanRoom(ctx, id); err != nil { // Leaves a manual retest alone.
		t.Fatal(err)
	}
	if err := d.FinishFindingRetest(plain.ID, "stopped", ""); err != nil {
		t.Fatal(err)
	}
	r, c, created, err := d.CreateCleanRoomRetest(ctx, id, CleanRoomRecord{EvidenceVersion: 1, PoELevel: 3})
	if err != nil || !created {
		t.Fatal(created, err)
	}
	if again, _, created, err := d.CreateCleanRoomRetest(ctx, id, CleanRoomRecord{}); err != nil || created || again.ID != r.ID {
		t.Fatalf("a second active retest: %+v %t %v", again, created, err)
	}
	var message string
	if err := d.QueryRow(`SELECT detail FROM conversation_activities WHERE conversation_id=$1`, c.ID).Scan(&message); err != nil || message != CleanRoomMessage {
		t.Fatalf("message %q %v", message, err)
	}
	loaded, err := d.FindingRetestForConversation(ctx, c.ID)
	if err != nil || loaded.CleanRoom() == nil || loaded.CleanRoom().PoELevel != 3 {
		t.Fatalf("loaded %+v %v", loaded, err)
	}
	if err := d.SupersedeCleanRoom(ctx, id); err != nil {
		t.Fatal(err)
	}
	if err := d.FinishFindingRetest(r.ID, "stopped", ""); err != nil {
		t.Fatal(err)
	}
	if promoted, err := d.SettleCleanRoom(ctx, r.ID, true, ""); promoted || err != nil {
		t.Fatalf("a superseded run promoted: %t %v", promoted, err)
	}
	runs, err := d.CleanRoomRuns(ctx, id)
	if err != nil || len(runs) != 1 || runs[0].RetestID != r.ID || runs[0].Status != "stopped" || runs[0].Record.Outcome != CleanRoomSuperseded {
		t.Fatalf("runs %+v %v", runs, err)
	}

	// A completed-but-unsettled run must also be superseded so a later failed
	// evidence check prevents promotion from the older run, while already-settled
	// historical outcomes are preserved.
	id2 := cleanRoomFinding(t, d, 2)
	settledRun, cSettled, created, err := d.CreateCleanRoomRetest(ctx, id2, CleanRoomRecord{EvidenceVersion: 2, PoELevel: 3})
	if err != nil || !created {
		t.Fatal(created, err)
	}
	if _, err := d.StartFindingRetest(ctx, settledRun.ID); err != nil {
		t.Fatal(err)
	}
	if err := d.RecordFindingRetestResult(ctx, cSettled.ID, "reproduced", "s", "e", "c"); err != nil {
		t.Fatal(err)
	}
	if err := d.FinishFindingRetest(settledRun.ID, "completed", ""); err != nil {
		t.Fatal(err)
	}
	if promoted, err := d.SettleCleanRoom(ctx, settledRun.ID, true, ""); err != nil || !promoted {
		t.Fatalf("initial settle: %t %v", promoted, err)
	}
	// Reset finding to unverified to simulate a new unsettled completed run.
	if err := d.SetFindingVerification(id2, VerificationUnverified, 3, "held"); err != nil {
		t.Fatal(err)
	}
	unsettled, cUnsettled, created, err := d.CreateCleanRoomRetest(ctx, id2, CleanRoomRecord{EvidenceVersion: 2, PoELevel: 3})
	if err != nil || !created {
		t.Fatal(created, err)
	}
	if _, err := d.StartFindingRetest(ctx, unsettled.ID); err != nil {
		t.Fatal(err)
	}
	if err := d.RecordFindingRetestResult(ctx, cUnsettled.ID, "reproduced", "s", "e", "c"); err != nil {
		t.Fatal(err)
	}
	if err := d.FinishFindingRetest(unsettled.ID, "completed", ""); err != nil {
		t.Fatal(err)
	}
	v2 := int64(2)
	v1 := int64(1)
	if _, err := d.ApplyReportVerification(ctx, id2, &v1, VerificationUnverified, 2, "stale version", nil); !errors.Is(err, ErrEvidenceVersionMismatch) {
		t.Fatalf("expected ErrEvidenceVersionMismatch for stale version, got %v", err)
	}
	if _, err := d.ApplyReportVerification(ctx, id2, &v2, VerificationUnverified, 2, "failed evidence check", nil); err != nil {
		t.Fatal(err)
	}
	if promoted, err := d.SettleCleanRoom(ctx, unsettled.ID, true, ""); err != nil || promoted {
		t.Fatalf("superseded completed run promoted: %t %v", promoted, err)
	}
	f2, err := d.GetFinding(id2)
	if err != nil || f2.VerificationStatus != VerificationUnverified {
		t.Fatalf("finding after superseded completed run: %+v %v", f2, err)
	}
	runs2, err := d.CleanRoomRuns(ctx, id2)
	if err != nil || len(runs2) != 2 || runs2[0].Record.Outcome != CleanRoomSuperseded || runs2[1].Record.Outcome != CleanRoomPassed {
		t.Fatalf("expected unsettled superseded and historical passed preserved: %+v %v", runs2, err)
	}

	// Reserving a clean-room run inside ApplyReportVerification ensures an
	// intervening failed report save immediately supersedes it before the
	// worker goroutine even starts.
	id3 := cleanRoomFinding(t, d, 3)
	v3 := int64(3)
	resA, err := d.ApplyReportVerification(ctx, id3, &v3, VerificationVerified, 4, "", func(cur *DBFinding, _ []CleanRoomRun) (string, string, *CleanRoomRecord) {
		return VerificationUnverified, "held for a clean-room re-verification", &CleanRoomRecord{
			EvidenceVersion: cur.EvidenceVersion,
			PoELevel:        4,
			Quotes:          []string{"proof line"},
		}
	})
	if err != nil || resA.ReservedRetest == nil || resA.ReservedConv == nil || resA.Status != VerificationUnverified {
		t.Fatalf("report A reservation: res=%+v err=%v", resA, err)
	}
	// Report B saves without qualifying proof before A's worker starts.
	if _, err := d.ApplyReportVerification(ctx, id3, &v3, VerificationUnverified, 1, "POE L1 below L3", nil); err != nil {
		t.Fatal(err)
	}
	// Even if A's worker later starts, finishes, and attempts settlement, B's
	// superseding write prevents promotion.
	if _, err := d.StartFindingRetest(ctx, resA.ReservedRetest.ID); err != nil {
		t.Fatal(err)
	}
	if err := d.RecordFindingRetestResult(ctx, resA.ReservedConv.ID, "reproduced", "s", "e", "c"); err != nil {
		t.Fatal(err)
	}
	if err := d.FinishFindingRetest(resA.ReservedRetest.ID, "completed", ""); err != nil {
		t.Fatal(err)
	}
	if promoted, err := d.SettleCleanRoom(ctx, resA.ReservedRetest.ID, true, ""); err != nil || promoted {
		t.Fatalf("intervening report B did not invalidate A's reserved run: promoted=%t err=%v", promoted, err)
	}
	if f3, err := d.GetFinding(id3); err != nil || f3.VerificationStatus != VerificationUnverified {
		t.Fatalf("finding after invalidated reserved run: %+v %v", f3, err)
	}

	// A later verified report that is refused (for example because an earlier
	// clean-room run A is still active) must also supersede A so A cannot later
	// settle and promote the refused report.
	id4 := cleanRoomFinding(t, d, 4)
	v4 := int64(4)
	resRunA, err := d.ApplyReportVerification(ctx, id4, &v4, VerificationVerified, 3, "", func(cur *DBFinding, _ []CleanRoomRun) (string, string, *CleanRoomRecord) {
		return VerificationUnverified, "held for a clean-room re-verification", &CleanRoomRecord{
			EvidenceVersion: cur.EvidenceVersion,
			PoELevel:        3,
			Quotes:          []string{"proof line"},
		}
	})
	if err != nil || resRunA.ReservedRetest == nil {
		t.Fatalf("run A reservation: %+v %v", resRunA, err)
	}
	if _, err := d.ApplyReportVerification(ctx, id4, &v4, VerificationVerified, 4, "", func(_ *DBFinding, _ []CleanRoomRun) (string, string, *CleanRoomRecord) {
		return VerificationUnverified, "clean-room retest has not ended; save the report again after it ends", nil
	}); err != nil {
		t.Fatalf("refused report B: %v", err)
	}
	if _, err := d.StartFindingRetest(ctx, resRunA.ReservedRetest.ID); err != nil {
		t.Fatal(err)
	}
	if err := d.RecordFindingRetestResult(ctx, resRunA.ReservedConv.ID, "reproduced", "s", "e", "c"); err != nil {
		t.Fatal(err)
	}
	if err := d.FinishFindingRetest(resRunA.ReservedRetest.ID, "completed", ""); err != nil {
		t.Fatal(err)
	}
	if promoted, err := d.SettleCleanRoom(ctx, resRunA.ReservedRetest.ID, true, ""); err != nil || promoted {
		t.Fatalf("refused report B was promoted by earlier active run A: promoted=%t err=%v", promoted, err)
	}
	if f4, err := d.GetFinding(id4); err != nil || f4.VerificationStatus != VerificationUnverified {
		t.Fatalf("finding after refused report B: %+v %v", f4, err)
	}

	// SetFindingVerificationNoteIfUnverified never overwrites a verified finding.
	if err := d.SetFindingVerification(id2, VerificationVerified, 3, "confirmed"); err != nil {
		t.Fatal(err)
	}
	if updated, err := d.SetFindingVerificationNoteIfUnverified(id2, 3, "stale hold"); err != nil || updated {
		t.Fatalf("SetFindingVerificationNoteIfUnverified on verified: updated=%t err=%v", updated, err)
	}
	if f2, _ := d.GetFinding(id2); f2.VerificationStatus != VerificationVerified || f2.VerificationNote != "confirmed" {
		t.Fatalf("verified finding overwritten: %+v", f2)
	}
}

func TestRestartNotesInterruptedCleanRooms(t *testing.T) {
	d := openTargetDB(t)
	ctx := context.Background()
	id, manual := cleanRoomFinding(t, d, 1), cleanRoomFinding(t, d, 1)
	r, _, _, err := d.CreateCleanRoomRetest(ctx, id, CleanRoomRecord{EvidenceVersion: 1})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := d.CreateFindingRetest(ctx, manual, ""); err != nil {
		t.Fatal(err)
	}
	if err := d.RecoverFindingRetests(); err != nil {
		t.Fatal(err)
	}
	f, err := d.GetFinding(id)
	if err != nil || f.VerificationStatus != VerificationUnverified || !strings.HasPrefix(f.VerificationNote, "clean-room retest #"+jsonNumber(r.ID)+" did not confirm the finding: the server restarted") {
		t.Fatalf("finding %+v %v", f, err)
	}
	if other, _ := d.GetFinding(manual); other.VerificationNote != "" {
		t.Fatalf("a manual retest got a note: %q", other.VerificationNote)
	}
	if runs, err := d.CleanRoomRuns(ctx, id); err != nil || len(runs) != 1 || runs[0].Status != "stopped" || !strings.Contains(runs[0].Record.Outcome, "restarted") {
		t.Fatalf("runs %+v %v", runs, err)
	}
}
