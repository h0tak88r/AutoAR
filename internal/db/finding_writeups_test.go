package db

import (
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"
)

func writeupTestHit(t *testing.T, key, severity string) int64 {
	t.Helper()
	f := &Finding{Title: "Hit " + key, Severity: severity, Host: "app.example.com", Source: "scan:s1", ScanID: "s1", Module: "nuclei", FKey: key}
	if err := CreateFinding(f); err != nil {
		t.Fatal(err)
	}
	return f.ID
}

// What a person or a hunt asked for comes before the hits nobody asked for, and of these the
// worst first. A finding that has its turn now gets no second one.
func TestFindingWriteupQueueOrder(t *testing.T) {
	testDB(t)
	low, critical, medium := writeupTestHit(t, "low", "low"), writeupTestHit(t, "critical", "Critical"), writeupTestHit(t, "medium", "medium")
	asked, draft := writeupTestHit(t, "asked", "info"), writeupTestHit(t, "draft", "info")
	for _, q := range []struct {
		id  int64
		ask string
	}{{low, WriteupHit}, {critical, WriteupHit}, {medium, WriteupHit}, {asked, WriteupWrite}, {draft, WriteupDraft}} {
		if err := QueueFindingWriteup(q.id, q.ask, false); err != nil {
			t.Fatal(err)
		}
	}
	var got, running []int64
	for {
		w, err := NextFindingWriteup(running...)
		if err != nil {
			t.Fatal(err)
		}
		if w == nil {
			break
		}
		got, running = append(got, w.FindingID), append(running, w.FindingID)
		// Asked again while it runs: it waits for the end of this turn.
		if err := QueueFindingWriteup(w.FindingID, WriteupWrite, false); err != nil {
			t.Fatal(err)
		}
	}
	if want := []int64{draft, asked, critical, medium, low}; !slices.Equal(got, want) {
		t.Fatalf("order = %v, want %v", got, want)
	}
	if err := FinishFindingWriteup(low, ""); err != nil {
		t.Fatal(err)
	}
	if w, err := NextFindingWriteup(running[:len(running)-1]...); err != nil || w == nil || w.FindingID != low || w.Ask != WriteupWrite {
		t.Fatalf("after its turn: %+v %v", w, err)
	}

	// A restart puts back what it interrupted.
	if err := RequeueFindingWriteups(); err != nil {
		t.Fatal(err)
	}
	if w, err := NextFindingWriteup(critical, medium, asked, draft); err != nil || w == nil || w.FindingID != low {
		t.Fatalf("after a restart: %+v %v", w, err)
	}
}

func TestFindingWriteupIsClaimedOnce(t *testing.T) {
	testDB(t)
	const reports = 30
	for i := range reports {
		if err := QueueFindingWriteup(writeupTestHit(t, fmt.Sprint("k", i), "high"), WriteupHit, false); err != nil {
			t.Fatal(err)
		}
	}
	var wg sync.WaitGroup
	var mu sync.Mutex
	claimed := map[int64]int{}
	for range 6 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				w, err := NextFindingWriteup()
				if err != nil {
					t.Error(err)
				}
				if w == nil {
					return
				}
				mu.Lock()
				claimed[w.FindingID]++
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	if len(claimed) != reports {
		t.Errorf("%d reports claimed, want %d", len(claimed), reports)
	}
	for id, n := range claimed {
		if n != 1 {
			t.Errorf("finding %d was claimed %d times", id, n)
		}
	}
}

// The hits an AI looked at before the column was there say it too, and the filter goes by it.
func TestFindingWriteupLook(t *testing.T) {
	testDB(t)
	c, _, err := findingDB()
	if err != nil {
		t.Fatal(err)
	}
	if err := c.exec(`ALTER TABLE finding_writeups DROP COLUMN look`); err != nil {
		t.Fatal(err)
	}
	const answer = `{"exchanges":[{"req_head":"GET / HTTP/1.1","resp_head":"HTTP/1.1 200 OK"}]}`
	ids := map[string]int64{}
	for _, r := range []struct{ name, ask, checked, material, err string }{
		{"shown", "hit", "", answer, ""},
		{"asked", "write", `{"draft":{"not_shown":""},"verdict":"READY TO SUBMIT"}`, answer, ""},
		{"other", "hit", `{"draft":{"not_shown":""},"major":[{"issue":"The answer does not show this bug: It is a login page."}],"not_shown":"It is a login page."}`, answer, ""},
		{"silent", "hit", "", `{"exchanges":[{"req_head":"GET / HTTP/1.1","resp_head":""}]}`, ""},
		{"failed", "hit", "", answer, "the AI is down"},
		{"noai", "write", `{"no_ai":"the AI is down"}`, answer, ""},
	} {
		ids[r.name] = writeupTestHit(t, r.name, "high")
		if err := c.exec(`INSERT INTO finding_writeups (finding_id, ask, checked, material, error, written) VALUES (?, ?, ?, ?, ?, 'x')`, ids[r.name], r.ask, r.checked, r.material, r.err); err != nil {
			t.Fatal(err)
		}
	}
	ids["new"] = writeupTestHit(t, "new", "high")
	hunted := &Finding{Title: "Of a hunt", Module: "hunt", Source: "hunt"}
	if err := CreateFinding(hunted); err != nil {
		t.Fatal(err)
	}
	for range 2 { // the second time it is there already
		if err := addWriteupLook(c); err != nil {
			t.Fatal(err)
		}
	}

	for look, want := range map[string]string{LookConfirmed: "asked shown", LookNotThisBug: "other", LookUndecided: "silent", LookNone: "failed new noai"} {
		list, total, err := ListFindings(FindingFilter{AILook: look})
		if err != nil {
			t.Fatal(err)
		}
		var got []string
		for _, f := range list {
			got = append(got, strings.TrimPrefix(f.Title, "Hit "))
			if look != LookNone && f.AILook != look || look == LookNone && f.AILook != "" {
				t.Errorf("%s: %s says %q", look, f.Title, f.AILook)
			}
			if why := map[bool]string{true: "It is a login page."}[look == LookNotThisBug]; f.AILookWhy != why {
				t.Errorf("%s: why = %q", f.Title, f.AILookWhy)
			}
		}
		slices.Sort(got)
		if s := strings.Join(got, " "); s != want || total != len(got) {
			t.Errorf("%s: %q of %d, want %q", look, s, total, want)
		}
	}
	if _, _, err := ListFindings(FindingFilter{AILook: "nope"}); err == nil || !strings.HasPrefix(err.Error(), "unknown ") {
		t.Errorf("an unknown filter: %v", err)
	}
	if f, err := GetFinding(ids["other"]); err != nil || f.AILook != LookNotThisBug || f.AILookWhy != "It is a login page." || f.BugStatus != "pending" {
		t.Errorf("%+v %v", f, err)
	}
}
