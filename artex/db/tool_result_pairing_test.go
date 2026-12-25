package db

import "testing"

// Tool call ids come from the model provider and are not always unique: some
// restart at call_0 in every conversation. A call must pair with its own result,
// not with every result that reuses the id.
func TestToolResultPairingWithReusedToolUseIDs(t *testing.T) {
	d, err := Open(scratchDSN(t, "tool_pairing"))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()

	// Two tasks, and two workers inside the first, all using the id call_0.
	expOf := map[string]int64{}
	for _, c := range []struct{ task, worker, in, out string }{
		{"a", "w1", "in-a1", "out-a1"},
		{"a", "w2", "in-a2", "out-a2"},
		{"b", "w1", "in-b1", "out-b1"},
	} {
		if expOf[c.task] == 0 {
			task, err := d.CreateTask(c.task, "goal", nil, 0, 0)
			if err != nil {
				t.Fatal(err)
			}
			expOf[c.task] = task.ExplorationID
		}
		store := d.Exploration(expOf[c.task])
		for _, a := range []Activity{
			{Worker: c.worker, Kind: "tool_use", Tool: "Bash", ToolUseID: "call_0", Detail: c.in},
			{Worker: c.worker, Kind: "tool_result", Tool: "Bash", ToolUseID: "call_0", Detail: c.out},
		} {
			if _, err := store.AppendActivity(a); err != nil {
				t.Fatal(err)
			}
		}
	}
	check := func(what, in, out string) {
		t.Helper()
		if "out"+in[2:] != out {
			t.Errorf("%s: input %q paired with output %q", what, in, out)
		}
	}

	commands, total, err := d.ListCommands(nil, "", 0, 50)
	if err != nil {
		t.Fatal(err)
	}
	if total != 3 || len(commands) != 3 {
		t.Errorf("ListCommands = %d rows, total %d, want 3 and 3", len(commands), total)
	}
	for _, c := range commands {
		check("ListCommands", c.Command, c.Output)
	}

	stats, err := d.ToolStats(nil, "")
	if err != nil {
		t.Fatal(err)
	}
	if len(stats) != 1 || stats[0].Total != 3 {
		t.Errorf("ToolStats = %+v, want Bash total 3", stats)
	}

	events, err := d.NewToolCallsSince(0)
	if err != nil {
		t.Fatal(err)
	}
	if len(events) != 3 {
		t.Errorf("NewToolCallsSince = %d events, want 3", len(events))
	}
	for _, e := range events {
		check("NewToolCallsSince", e.ToolInput, e.ToolOutput)
	}
}

// A call whose write failed is replayed from activity_outbox after its result
// was stored. The pair still belongs together, also when the id is used again.
func TestToolResultPairingAfterOutboxReplay(t *testing.T) {
	d, err := Open(scratchDSN(t, "tool_pairing_replay"))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	task, err := d.CreateTask("replay", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	store := d.Exploration(task.ExplorationID)

	// Each case is one worker that uses a single id. "u1" is the call of pair 1
	// and "r1" its result, in the order they were stored.
	cases := map[string][]string{
		"in order":              {"u1", "r1", "u2", "r2"},
		"replayed":              {"r1", "u1"},
		"replayed, then reused": {"r1", "u1", "u2", "r2"},
		"reused, then replayed": {"u1", "r1", "r2", "u2"},
		"still running":         {"u1", "r1", "u2"},
		"result lost":           {"u1", "u2", "r2"},
	}
	calls, results := map[string]string{}, map[string]string{}
	for name, rows := range cases {
		stored := map[string]bool{}
		for _, row := range rows {
			stored[row] = true
		}
		for _, row := range rows {
			a := Activity{Worker: name, Kind: "tool_use", Tool: "Bash", ToolUseID: "call_0", Detail: name + " " + row}
			pair := name + " r" + row[1:]
			if row[0] == 'r' {
				a.Kind = "tool_result"
				results[a.Detail] = name + " u" + row[1:]
			} else {
				if !stored["r"+row[1:]] {
					pair = ""
				}
				calls[a.Detail] = pair
			}
			if _, err := store.AppendActivity(a); err != nil {
				t.Fatal(err)
			}
		}
	}

	commands, _, err := d.ListCommands(nil, "", 0, 50)
	if err != nil {
		t.Fatal(err)
	}
	if len(commands) != len(calls) {
		t.Errorf("ListCommands = %d rows, want %d", len(commands), len(calls))
	}
	for _, c := range commands {
		if want := calls[c.Command]; c.Output != want {
			t.Errorf("ListCommands: call %q has result %q, want %q", c.Command, c.Output, want)
		}
	}
	events, err := d.NewToolCallsSince(0)
	if err != nil {
		t.Fatal(err)
	}
	if len(events) != len(results) {
		t.Errorf("NewToolCallsSince = %d events, want %d", len(events), len(results))
	}
	for _, e := range events {
		if want := results[e.ToolOutput]; e.ToolInput != want {
			t.Errorf("NewToolCallsSince: result %q has call %q, want %q", e.ToolOutput, e.ToolInput, want)
		}
	}
}
