package db

import "testing"

func TestHuntRunInputsSQLite(t *testing.T) {
	huntStoreSQLite(t)

	run, err := CreateRun(HuntRun{Target: "app.example.com"})
	if err != nil {
		t.Fatal(err)
	}

	// A credential input must carry a ref, never a bare secret.
	if _, err := AddRunInput(HuntRunInput{RunID: run.ID, Kind: InputCredential, Name: "attacker"}); err == nil {
		t.Error("credential input without a ref should be rejected")
	}
	if _, err := AddRunInput(HuntRunInput{RunID: run.ID, Kind: "bogus", Name: "x"}); err == nil {
		t.Error("unknown kind should be rejected")
	}
	if _, err := AddRunInput(HuntRunInput{Kind: InputNote, Detail: "x"}); err == nil {
		t.Error("missing run_id should be rejected")
	}

	file, err := AddRunInput(HuntRunInput{RunID: run.ID, Kind: InputFile, Name: "scope.pdf", Ref: "r2://hunt/scope.pdf"})
	if err != nil {
		t.Fatal(err)
	}
	cred, err := AddRunInput(HuntRunInput{RunID: run.ID, Kind: InputCredential, Name: "attacker@acme", Ref: "testacct:42"})
	if err != nil {
		t.Fatal(err)
	}
	gmail, err := AddRunInput(HuntRunInput{RunID: run.ID, Kind: InputConnector, Name: "gmail", Detail: "read + create-account"})
	if err != nil {
		t.Fatal(err)
	}
	if file.Enabled || cred.Enabled || gmail.Enabled {
		t.Error("inputs should default to disabled")
	}

	all, err := ListRunInputs(run.ID, "")
	if err != nil {
		t.Fatal(err)
	}
	if len(all) != 3 {
		t.Fatalf("inputs = %d, want 3", len(all))
	}
	conns, _ := ListRunInputs(run.ID, InputConnector)
	if len(conns) != 1 || conns[0].Name != "gmail" {
		t.Fatalf("connector inputs = %+v, want [gmail]", conns)
	}

	// Enable the gmail connector, confirm it persists.
	if err := SetRunInputEnabled(gmail.ID, true); err != nil {
		t.Fatal(err)
	}
	conns, _ = ListRunInputs(run.ID, InputConnector)
	if !conns[0].Enabled {
		t.Error("gmail connector should be enabled after SetRunInputEnabled")
	}

	if err := DeleteRunInput(file.ID); err != nil {
		t.Fatal(err)
	}
	all, _ = ListRunInputs(run.ID, "")
	if len(all) != 2 {
		t.Errorf("inputs after delete = %d, want 2", len(all))
	}
}
