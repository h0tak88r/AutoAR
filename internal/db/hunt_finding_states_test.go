package db

import (
	"fmt"
	"testing"
)

func TestHuntFindingStates(t *testing.T) {
	testDB(t)
	const at = "2026-12-22T10:00:00Z"
	ids := map[int64]int64{}
	for i, status := range []string{"discovered", "rejected", "submitted", "validated"} {
		n := int64(i + 1)
		f := &Finding{Title: fmt.Sprint("Finding ", n), Status: status, Severity: "low", ScanID: fmt.Sprint(at, n), FKey: HuntEngineFindingKey(n, at)}
		if err := CreateFinding(f); err != nil {
			t.Fatal(err)
		}
		ids[n] = f.ID
		if err := SaveHuntEngineFinding(HuntEngineFinding{EngineID: n, EngineCreated: at, FindingID: f.ID}); err != nil {
			t.Fatal(err)
		}
	}
	// Another hunt has found the third one.
	if err := SaveHuntEngineFinding(HuntEngineFinding{EngineID: 5, EngineCreated: at, FindingID: ids[3], Linked: true}); err != nil {
		t.Fatal(err)
	}
	want := func(want ...string) map[int64]HuntFindingState {
		t.Helper()
		states, err := HuntFindingStates()
		if err != nil {
			t.Fatal(err)
		}
		got, by := []string{}, map[int64]HuntFindingState{}
		for _, s := range states {
			got, by[s.EngineID] = append(got, fmt.Sprint(s.EngineID, " ", s.Status, "/", s.Report, " ", s.Spoken)), s
		}
		if fmt.Sprint(got) != fmt.Sprint(want) {
			t.Fatalf("states = %q, want %q", got, want)
		}
		return by
	}
	s := want("1 pending/none false", "2 false_positive/none false", "3 confirmed/submitted true", "4 confirmed/none true", "5 confirmed/submitted true")
	if m := s[5]; m.FindingID != ids[3] || !m.Linked || m.EngineCreated != at || s[3].Linked {
		t.Fatalf("state = %+v", m)
	}
	m := s[1]
	m.Said, m.Seen, m.Sent = "pending/none", "in_progress/none", "confirmed/none"
	if err := SaveHuntFindingState(m); err != nil {
		t.Fatal(err)
	}
	ignored, accepted, answer := "ignored", "accepted", "triaged"
	if err := SetFindingState(ids[1], &ignored, &accepted); err != nil {
		t.Fatal(err)
	}
	if _, err := SetFindingCollab(ids[2], FindingCollabPatch{PlatformStatus: &answer}, "operator"); err != nil {
		t.Fatal(err)
	}
	s = want("1 ignored/accepted true", "2 false_positive/accepted true", "3 confirmed/submitted true", "4 confirmed/none true", "5 confirmed/submitted true")
	if got := s[1]; got.Said != m.Said || got.Seen != m.Seen || got.Sent != m.Sent {
		t.Fatalf("state = %+v", got)
	}

	// Only admins see a private scan's findings; and a deleted one says nothing.
	if err := SetScanPrivate(fmt.Sprint(at, 4), "admin", true); err != nil {
		t.Fatal(err)
	}
	if _, err := DeleteFindings([]int64{ids[3]}); err != nil {
		t.Fatal(err)
	}
	want("1 ignored/accepted true", "2 false_positive/accepted true")

	// The next copy of the finding leaves alone what was seen and sent.
	if err := SaveHuntEngineFinding(HuntEngineFinding{EngineID: 1, EngineCreated: at, FindingID: ids[1], State: "new"}); err != nil {
		t.Fatal(err)
	}
	if got := want("1 ignored/accepted true", "2 false_positive/accepted true")[1]; got.Seen != m.Seen || got.Sent != m.Sent {
		t.Fatalf("state = %+v", got)
	}
}

// A database from before v7.2 keeps its links and gets the new columns.
func TestHuntFindingStatesInAnOldDatabase(t *testing.T) {
	testDB(t)
	c, err := huntEngineDB()
	if err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{`ALTER TABLE hunt_engine_findings DROP COLUMN said`, `ALTER TABLE hunt_engine_findings DROP COLUMN sent`, `ALTER TABLE hunt_engine_findings DROP COLUMN seen`, `ALTER TABLE hunt_engine_findings DROP COLUMN task_id`,
		`INSERT INTO hunt_engine_findings (engine_id, engine_created, finding_id, state) VALUES (7, 'then', 3, 'a')`} {
		if err := c.exec(q); err != nil {
			t.Fatal(err)
		}
	}
	for _, sent := range []string{"", "fixed/none", "fixed/none"} { // the update and two more starts
		huntEngineReady.on = nil
		all, err := HuntEngineFindings()
		if m := all[HuntEngineFindingKey(7, "then")]; err != nil || m.FindingID != 3 || m.State != "a" || m.Sent != sent || m.TaskID != 0 {
			t.Fatalf("links = %+v, %v", all, err)
		}
		if err := SaveHuntFindingState(HuntFindingState{EngineID: 7, EngineCreated: "then", Said: "fixed/none", Seen: "fixed/none", Sent: "fixed/none"}); err != nil {
			t.Fatal(err)
		}
	}
}
