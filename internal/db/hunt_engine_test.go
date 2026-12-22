package db

import (
	"fmt"
	"os"
	"testing"
)

// huntEngineTestDBs runs fn on SQLite, and on Postgres when
// AUTOAR_TEST_DATABASE_URL names a throwaway database.
func huntEngineTestDBs(t *testing.T, fn func(t *testing.T)) {
	t.Run("sqlite", func(t *testing.T) {
		findingsTestDB(t)
		t.Cleanup(func() { SetDB(nil) })
		fn(t)
	})
	t.Run("postgres", func(t *testing.T) {
		url := os.Getenv("AUTOAR_TEST_DATABASE_URL")
		if url == "" {
			t.Skip("AUTOAR_TEST_DATABASE_URL not set")
		}
		SetDB(nil)
		t.Setenv("DB_TYPE", "postgresql")
		t.Setenv("DB_HOST", url)
		t.Setenv("AUTOAR_SILENT", "true")
		if err := Init(); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { SetDB(nil) })
		if err := InitSchema(); err != nil {
			t.Fatal(err)
		}
		c, err := huntEngineDB()
		if err != nil {
			t.Fatal(err)
		}
		if _, _, err := findingDB(); err != nil {
			t.Fatal(err)
		}
		for _, q := range []string{`DELETE FROM hunt_engine_findings`, `DELETE FROM hunt_engine_tasks`, `DELETE FROM findings`} {
			if err := c.exec(q); err != nil {
				t.Fatal(err)
			}
		}
		fn(t)
	})
}

func TestHuntEngineFindingLinks(t *testing.T) {
	huntEngineTestDBs(t, func(t *testing.T) {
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
		other := HuntEngineFinding{EngineID: 7, EngineCreated: "2027-01-01T00:00:00Z", FindingID: 4, Linked: true, Notified: true}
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
		if got.FindingID != 3 || got.State != "b" || got.Fields != "f" || got.Linked || got.Notified {
			t.Fatalf("link = %+v", got)
		}
		if o := all[HuntEngineFindingKey(7, other.EngineCreated)]; o.FindingID != 4 || !o.Linked || !o.Notified {
			t.Fatalf("other = %+v", o)
		}
	})
}

func TestHuntEngineTasks(t *testing.T) {
	huntEngineTestDBs(t, func(t *testing.T) {
		if _, ok, err := GetHuntEngineTask(1); ok || err != nil {
			t.Fatalf("unknown task: %v %v", ok, err)
		}
		_ = SaveHuntEngineTask(HuntEngineTask{TaskID: 1, Platform: "h1", Handle: "old"})
		if err := SaveHuntEngineTask(HuntEngineTask{TaskID: 1, Platform: "bc", Handle: "acme", StartedBy: "alice"}); err != nil {
			t.Fatal(err)
		}
		got, ok, err := GetHuntEngineTask(1)
		if err != nil || !ok || got.Platform != "bc" || got.Handle != "acme" || got.StartedBy != "alice" {
			t.Fatalf("task = %+v %v %v", got, ok, err)
		}
	})
}

func TestUpdateHuntFindingOnlyWhileUnedited(t *testing.T) {
	huntEngineTestDBs(t, func(t *testing.T) {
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
	})
}

func TestListProgramOutOfScopeAssets(t *testing.T) {
	huntEngineTestDBs(t, func(t *testing.T) {
		if list, err := ListProgramOutOfScopeAssets("h1", "nobody"); err != nil || len(list) != 0 {
			t.Fatalf("%v %v", list, err)
		}
	})
}

// A long scope is read whole: an exclusion that is left out would be hunted.
func TestLongScopeIsReadWhole(t *testing.T) {
	huntEngineTestDBs(t, func(t *testing.T) {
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
		t.Cleanup(func() { _ = ReplaceProgramScopeFor("h1", "longscope", nil) })
		if out, err := ListProgramOutOfScopeAssets("h1", "LongScope"); err != nil || len(out) != 5100 {
			t.Errorf("excluded: %d of 5100, %v", len(out), err)
		}
		if in, err := AllProgramInScopeAssets("h1", "longscope"); err != nil || len(in) != 2100 {
			t.Errorf("in scope: %d of 2100, %v", len(in), err)
		}
	})
}
