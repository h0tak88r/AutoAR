package db

import (
	"fmt"
	"slices"
	"testing"
)

func TestHuntEngineFindingLinks(t *testing.T) {
	testDB(t)
	if err := SaveHuntEngineFinding(HuntEngineFinding{}); err == nil {
		t.Fatal("a link without an engine id must be refused")
	}
	m := HuntEngineFinding{EngineID: 7, EngineCreated: "2026-12-22T10:00:00Z", FindingID: 3, State: "a"}
	for range 2 {
		if err := SaveHuntEngineFinding(m); err != nil {
			t.Fatal(err)
		}
	}
	// The same number from a replaced engine database is another finding.
	other := HuntEngineFinding{EngineID: 7, EngineCreated: "2027-01-01T00:00:00Z", FindingID: 4, Linked: true, Notified: true, TakenBack: true}
	if err := SaveHuntEngineFinding(other); err != nil {
		t.Fatal(err)
	}
	m.State, m.Fields = "b", "f"
	if err := SaveHuntEngineFinding(m); err != nil {
		t.Fatal(err)
	}
	all, err := HuntEngineFindings()
	if err != nil || len(all) != 2 {
		t.Fatalf("links = %v, %v", all, err)
	}
	got := all[HuntEngineFindingKey(7, m.EngineCreated)]
	if got.FindingID != 3 || got.State != "b" || got.Fields != "f" || got.Linked || got.Notified || got.TakenBack {
		t.Fatalf("link = %+v", got)
	}
	if o := all[HuntEngineFindingKey(7, other.EngineCreated)]; o.FindingID != 4 || !o.Linked || !o.Notified || !o.TakenBack {
		t.Fatalf("other = %+v", o)
	}
}

// The hunt of a link is noted without touching what else is written into it, and a later
// save that does not know the hunt keeps it.
func TestHuntEngineFindingTask(t *testing.T) {
	testDB(t)
	m := HuntEngineFinding{EngineID: 7, EngineCreated: "then", FindingID: 3, State: "a", Fields: "f"}
	for _, step := range []struct {
		do   func() error
		want HuntEngineFinding
	}{
		{func() error { return SaveHuntEngineFinding(m) }, HuntEngineFinding{Fields: "f"}},
		{func() error { return SetHuntEngineFindingTask(7, "then", 12) }, HuntEngineFinding{Fields: "f", TaskID: 12}},
		{func() error { m.Fields = "newer"; return SaveHuntEngineFinding(m) }, HuntEngineFinding{Fields: "newer", TaskID: 12}},
	} {
		if err := step.do(); err != nil {
			t.Fatal(err)
		}
		of, ok, err := HuntEngineFindingOf(3)
		all, err2 := HuntEngineFindings()
		if one := all[HuntEngineFindingKey(7, "then")]; err != nil || err2 != nil || !ok || of != one || of.Fields != step.want.Fields || of.TaskID != step.want.TaskID {
			t.Fatalf("link = %+v and %+v, want %+v (%v %v)", of, one, step.want, err, err2)
		}
	}
}

func TestHuntEngineTasks(t *testing.T) {
	testDB(t)
	// A table from before AutoAR kept the targets and whether a hunt is blind, with a hunt in it.
	c, err := huntEngineDB()
	if err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{`ALTER TABLE hunt_engine_tasks DROP COLUMN targets, DROP COLUMN records`, `INSERT INTO hunt_engine_tasks (task_id, handle) VALUES (5, 'before')`} {
		if err := c.exec(q); err != nil {
			t.Fatal(err)
		}
	}
	huntEngineReady.on = nil
	if got, ok, err := GetHuntEngineTask(5); err != nil || !ok || got.Handle != "before" || got.Targets != nil || got.Records {
		t.Fatalf("a hunt from before = %+v %v %v", got, ok, err)
	}
	if _, ok, err := GetHuntEngineTask(1); ok || err != nil {
		t.Fatalf("unknown task: %v %v", ok, err)
	}
	_ = SaveHuntEngineTask(HuntEngineTask{TaskID: 1, Platform: "h1", Handle: "old", Records: true})
	if got, _, _ := GetHuntEngineTask(1); !got.Records {
		t.Fatalf("task = %+v", got)
	}
	targets := []string{"*.acme.example", `odd "one", with a comma`}
	if err := SaveHuntEngineTask(HuntEngineTask{TaskID: 1, Platform: "bc", Handle: "acme", StartedBy: "alice", Targets: targets}); err != nil {
		t.Fatal(err)
	}
	got, ok, err := GetHuntEngineTask(1)
	if err != nil || !ok || got.Platform != "bc" || got.Handle != "acme" || got.StartedBy != "alice" || !slices.Equal(got.Targets, targets) || got.Records {
		t.Fatalf("task = %+v %v %v", got, ok, err)
	}
}

func TestUpdateHuntFindingOnlyWhileUnedited(t *testing.T) {
	testDB(t)
	f := &Finding{Title: "IDOR in invoices", Host: "app.example.com", Severity: "medium", Notes: "n1", Evidence: "GET /1",
		MatchedAt: "https://app.example.com/v1/invoices", FKey: HuntEngineFindingKey(1, "x")}
	if err := CreateFinding(f); err != nil {
		t.Fatal(err)
	}
	cur, _ := GetFinding(f.ID)
	h := HuntFindingFields(cur)
	h2, ok, err := UpdateHuntFinding(f.ID, h, &Finding{Title: "t", Status: "discovered", Severity: "high", Notes: "n2", Evidence: "GET /2"})
	if err != nil || !ok || h2 == h {
		t.Fatalf("update = %q %v %v", h2, ok, err)
	}
	if cur, _ = GetFinding(f.ID); cur.Severity != "high" || cur.Notes != "n2" || HuntFindingFields(cur) != h2 {
		t.Fatalf("finding = %+v", cur)
	}
	if _, ok, _ := UpdateHuntFinding(f.ID, h, &Finding{Title: "t", Status: "discovered", Severity: "low", Notes: "n3", Evidence: "x"}); ok {
		t.Fatal("an old hash must not update")
	}
	notes := "my note"
	if err := UpdateFindingFields(f.ID, FindingEdit{Notes: &notes}); err != nil {
		t.Fatal(err)
	}
	if _, ok, _ := UpdateHuntFinding(f.ID, h2, &Finding{Title: "t", Status: "discovered", Severity: "low", Notes: "n3", Evidence: "x"}); ok {
		t.Fatal("an edited finding must be left alone")
	}
	if cur, _ = GetFinding(f.ID); cur.Notes != notes || cur.Severity != "high" {
		t.Fatalf("finding = %+v", cur)
	}
	if _, _, err := UpdateHuntFinding(999999, h2, &Finding{Title: "t", Status: "discovered", Severity: "low", Notes: "", Evidence: ""}); err != ErrFindingNotFound {
		t.Fatalf("missing finding: %v", err)
	}
	for host, want := range map[string]int{"app.example.com": 1, "APP.example.com": 1, "example.com": 0, "": 0} {
		if list, err := FindingsOnHost(host); err != nil || len(list) != want {
			t.Errorf("FindingsOnHost(%q) = %d, %v; want %d", host, len(list), err, want)
		}
	}
}

func TestListProgramOutOfScopeAssets(t *testing.T) {
	testDB(t)
	if list, err := ListProgramOutOfScopeAssets("h1", "nobody"); err != nil || len(list) != 0 {
		t.Fatalf("%v %v", list, err)
	}
}

// A long scope is read whole: an exclusion that is left out would be hunted.
func TestLongScopeIsReadWhole(t *testing.T) {
	testDB(t)
	var assets []ProgramScopeAsset
	for i := range 5100 {
		assets = append(assets, ProgramScopeAsset{Platform: "h1", Handle: "longscope", TypeClass: ProgramAssetWeb,
			Asset: fmt.Sprintf("out%d.example.com", i)})
	}
	for i := range 2100 {
		assets = append(assets, ProgramScopeAsset{Platform: "h1", Handle: "longscope", TypeClass: ProgramAssetWeb,
			Asset: fmt.Sprintf("in%d.example.com", i), InScope: true})
	}
	if err := ReplaceProgramScopeFor("h1", "longscope", assets); err != nil {
		t.Fatal(err)
	}
	if out, err := ListProgramOutOfScopeAssets("h1", "LongScope"); err != nil || len(out) != 5100 {
		t.Errorf("excluded: %d of 5100, %v", len(out), err)
	}
	if in, err := AllProgramInScopeAssets("h1", "longscope"); err != nil || len(in) != 2100 {
		t.Errorf("in scope: %d of 2100, %v", len(in), err)
	}
}
