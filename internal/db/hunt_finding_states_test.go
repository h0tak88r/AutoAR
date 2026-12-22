package db

import (
	"fmt"
	"slices"
	"testing"
	"time"
)

func TestChangedHuntFindingWords(t *testing.T) {
	huntEngineTestDBs(t, func(t *testing.T) {
		at := time.Now().UTC().Format(time.RFC3339Nano) // another one in every run
		ids := map[int64]int64{}
		for i, status := range []string{"discovered", "discovered", "rejected", "submitted", "validated"} {
			n := int64(i + 1)
			f := &Finding{Title: fmt.Sprint("Finding ", n), Status: status, Severity: "low", ScanID: fmt.Sprint(at, n), FKey: HuntEngineFindingKey(n, at)}
			if err := CreateFinding(f); err != nil {
				t.Fatal(err)
			}
			ids[n] = f.ID
			if err := SaveHuntEngineFinding(HuntEngineFinding{EngineID: n, EngineCreated: at, FindingID: f.ID, Fields: fmt.Sprint("fields ", n)}); err != nil {
				t.Fatal(err)
			}
		}
		// Two more hunts have found the fourth one.
		for _, n := range []int64{6, 7} {
			if err := SaveHuntEngineFinding(HuntEngineFinding{EngineID: n, EngineCreated: at, FindingID: ids[4], Linked: true, Fields: "not its own"}); err != nil {
				t.Fatal(err)
			}
		}
		changed := func(want ...int64) []HuntFindingWord {
			t.Helper()
			words, err := ChangedHuntFindingWords()
			if err != nil {
				t.Fatal(err)
			}
			got := []int64{}
			for _, w := range words {
				got = append(got, w.EngineID)
			}
			if !slices.Equal(got, want) {
				t.Fatalf("changed = %v, want %v", got, want)
			}
			return words
		}
		look := func(words []HuntFindingWord) {
			t.Helper()
			for _, w := range words {
				w.Said, w.Sent = w.String(), "confirmed/none"
				if err := SaveHuntFindingWord(w); err != nil {
					t.Fatal(err)
				}
			}
		}

		words := changed(3, 4, 5, 6, 7) // about the first two nobody has said anything
		if w := words[3]; w.FindingID != ids[4] || w.Status != "submitted" || w.Fields != "fields 4" || w.EngineCreated != at || w.Said != "" {
			t.Fatalf("word = %+v", w)
		}
		changed(3, 4, 5, 6, 7) // until somebody has looked at them
		look(words)
		changed()

		f, err := GetFinding(ids[1])
		if err != nil {
			t.Fatal(err)
		}
		if err := SetFindingVerdict(f, "true_positive"); err != nil {
			t.Fatal(err)
		}
		if w := changed(1)[0]; w.Label != "true_positive" || w.Said != "discovered||" {
			t.Fatalf("word = %+v", w)
		}
		look(changed(1))
		answer := "triaged"
		if _, err := SetFindingCollab(ids[4], FindingCollabPatch{PlatformStatus: &answer}, "operator"); err != nil {
			t.Fatal(err)
		}
		if w := changed(4, 6, 7)[0]; w.Answer != "triaged" || w.Sent != "confirmed/none" {
			t.Fatalf("word = %+v", w)
		}
		look(changed(4, 6, 7)[:2])
		changed(7)
		if err := UpdateFindingStatus(ids[3], "dup", "", ""); err != nil {
			t.Fatal(err)
		}
		changed(3, 7)

		// Only admins see a private scan's findings; and a deleted one says nothing.
		if err := SetScanPrivate(fmt.Sprint(at, 3), "admin", true); err != nil {
			t.Fatal(err)
		}
		changed(7)
		if err := SetScanPrivate(fmt.Sprint(at, 3), "admin", false); err != nil {
			t.Fatal(err)
		}
		if _, err := DeleteFindings([]int64{ids[4]}); err != nil {
			t.Fatal(err)
		}
		changed(3)

		// The next copy of the finding leaves alone what was sent.
		m := HuntEngineFinding{EngineID: 1, EngineCreated: at, FindingID: ids[1], State: "new"}
		if err := SaveHuntEngineFinding(m); err != nil {
			t.Fatal(err)
		}
		if all, err := HuntEngineFindings(); err != nil || all[HuntEngineFindingKey(1, at)].Sent != "confirmed/none" || all[HuntEngineFindingKey(1, at)].State != "new" {
			t.Fatalf("links = %+v, %v", all, err)
		}
		changed(3)
	})
}

// A database from before v7.2 keeps its links and gets the two columns.
func TestHuntFindingWordsInAnOldDatabase(t *testing.T) {
	huntEngineTestDBs(t, func(t *testing.T) {
		c, err := huntEngineDB()
		if err != nil {
			t.Fatal(err)
		}
		for _, q := range []string{`ALTER TABLE hunt_engine_findings DROP COLUMN said`, `ALTER TABLE hunt_engine_findings DROP COLUMN sent`,
			`INSERT INTO hunt_engine_findings (engine_id, engine_created, finding_id, state) VALUES (7, 'then', 3, 'a')`} {
			if err := c.exec(q); err != nil {
				t.Fatal(err)
			}
		}
		for _, sent := range []string{"", "fixed/none", "fixed/none"} { // the update and two more starts
			huntEngineReadyOn = nil
			all, err := HuntEngineFindings()
			if m := all[HuntEngineFindingKey(7, "then")]; err != nil || m.FindingID != 3 || m.State != "a" || m.Sent != sent {
				t.Fatalf("links = %+v, %v", all, err)
			}
			if err := SaveHuntFindingWord(HuntFindingWord{EngineID: 7, EngineCreated: "then", Said: "fixed||", Sent: "fixed/none"}); err != nil {
				t.Fatal(err)
			}
		}
	})
}
