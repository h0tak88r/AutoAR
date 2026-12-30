package agent

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

type checkpointFixture struct {
	t    *testing.T
	s    *db.ExplorationStore
	w    *Worker
	as   *db.AssetStore // nil unless the test sets it
	task int64
	step int
}

func newCheckpointFixture(t *testing.T) *checkpointFixture {
	t.Helper()
	d := testDB(t)
	t.Cleanup(func() { d.Close() })
	task, err := d.CreateTask("automatic checkpoint", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	return &checkpointFixture{t: t, s: d.Exploration(task.ExplorationID), w: &Worker{workDir: t.TempDir()}, task: task.ID}
}

// intent adds an intent in state, derived from the given facts.
func (f *checkpointFixture) intent(state string, from ...int64) int64 {
	f.t.Helper()
	id, err := f.s.AddIntent(map[string]any{"summary": "explore the upload form"}, 5, nil, "planner")
	if err != nil {
		f.t.Fatal(err)
	}
	for _, p := range from {
		if err := f.s.Link(p, db.RelDerivedFrom, id); err != nil {
			f.t.Fatal(err)
		}
	}
	f.state(id, state)
	return id
}

func (f *checkpointFixture) state(id int64, state string) {
	f.t.Helper()
	if err := f.s.SetIntentState(id, state); err != nil {
		f.t.Fatal(err)
	}
}

func (f *checkpointFixture) fact(intent int64, payload map[string]any) int64 {
	f.t.Helper()
	id, err := f.s.AddNode(db.KindFact, payload, 5, "confirmed", "worker", nil)
	if err != nil {
		f.t.Fatal(err)
	}
	if intent > 0 {
		if err := f.s.Link(intent, db.RelYields, id); err != nil {
			f.t.Fatal(err)
		}
	}
	return id
}

// call records one tool call; result is "ok", "error", "interrupted", "refused",
// "platform" or "" for a call that was cut off.
func (f *checkpointFixture) call(intent int64, tool string, input map[string]any, result string) {
	f.t.Helper()
	f.step++
	useID := fmt.Sprintf("call-%d", f.step)
	raw, _ := json.Marshal(input)
	acts := []db.Activity{{NodeID: &intent, Kind: "tool_use", Tool: tool, ToolUseID: useID, Summary: tool, Detail: string(raw)}}
	if result != "" {
		res := db.Activity{NodeID: &intent, Kind: "tool_result", Tool: tool, ToolUseID: useID, IsError: result != "ok"}
		switch result {
		case "interrupted":
			res.Summary = interruptedToolResult
		case "refused":
			res.Metadata = json.RawMessage(`{"hook_refused":true}`)
		case "platform":
			res.Metadata = json.RawMessage(`{"platform_refused":true}`)
		}
		acts = append(acts, res)
	}
	for _, a := range acts {
		if _, err := f.s.AppendActivity(a); err != nil {
			f.t.Fatal(err)
		}
	}
}

func (f *checkpointFixture) file(intent int64, name, content string, age time.Duration) {
	f.t.Helper()
	p := filepath.Join(f.w.workDir, "tasks", fmt.Sprint(f.task), fmt.Sprintf("i%d", intent), filepath.FromSlash(name))
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		f.t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		f.t.Fatal(err)
	}
	mod := time.Now().Add(-age)
	if err := os.Chtimes(p, mod, mod); err != nil {
		f.t.Fatal(err)
	}
}

func (f *checkpointFixture) checkpoint(intent int64) int64 {
	f.t.Helper()
	id, err := f.w.CheckpointUnfinished(f.s, f.task, intent, "the turn limit of the run was reached")
	if err != nil {
		f.t.Fatal(err)
	}
	return id
}

func (f *checkpointFixture) payload(id int64) map[string]any {
	f.t.Helper()
	n, err := f.s.GetNode(id)
	if err != nil || n == nil {
		f.t.Fatalf("fact %d: %v", id, err)
	}
	var p map[string]any
	if err := json.Unmarshal(n.Payload, &p); err != nil {
		f.t.Fatal(err)
	}
	return p
}

// candidates returns what the planner sees as work to continue.
func (f *checkpointFixture) candidates() map[int64]bool {
	f.t.Helper()
	out, err := NewToolSet(f.s, "planner").planningContinuations(f.t.Context(), 0, 50, "")
	if err != nil {
		f.t.Fatal(err)
	}
	seen := map[int64]bool{}
	for _, c := range out["candidates"].([]map[string]any) {
		seen[c["id"].(int64)] = true
	}
	if out["total"] != len(seen) {
		f.t.Fatalf("total=%v for %d candidates", out["total"], len(seen))
	}
	return seen
}

func TestExhaustedIntentCheckpointSaysWhatTheRunLeft(t *testing.T) {
	f := newCheckpointFixture(t)
	in := f.intent("exhausted")
	f.file(in, "old.txt", "x", time.Hour)
	f.file(in, "out/result.json", "{}", time.Minute)
	f.file(in, "empty.txt", "", 0)
	f.file(in, "cmd-output/spill.txt", "x", 0)
	f.file(in, ".cache/hidden.txt", "x", 0)
	f.call(in, "Bash", map[string]any{"command": "echo too-old"}, "ok")
	f.call(in, "Bash", map[string]any{"command": "nmap -sV target.test"}, "ok")
	f.call(in, "record_fact", map[string]any{"path": "platform record"}, "ok")
	f.call(in, "TodoWrite", map[string]any{"path": "platform todo"}, "ok")
	f.call(in, "Bash", map[string]any{"command": "curl -u admin:SECRETUSERPASS http://target.test/" + strings.Repeat("z", 300)}, "error")
	f.call(in, "Bash", map[string]any{"command": "echo refused-by-hook"}, "refused")
	f.call(in, "Bash", map[string]any{"command": "echo refused-by-platform"}, "platform")
	f.call(in, "shell_send", map[string]any{"input": "SECRETTYPED"}, "ok")
	f.call(in, "ghidra_decompile", map[string]any{"path": "a.bin"}, "ok")
	f.call(in, "Bash", map[string]any{"command": "python3 exploit.py"}, "")

	id := f.checkpoint(in)
	if id == 0 {
		t.Fatal("no checkpoint recorded")
	}
	p := f.payload(id)
	for key, want := range map[string]string{"outcome": "incomplete", "subtype": "auto_checkpoint", "provenance": "unverified", "source": "inference", "confidence": "inferred"} {
		if p[key] != want {
			t.Errorf("%s=%v, want %s", key, p[key], want)
		}
	}
	cp := p["checkpoint"].(string)
	last := -1
	for _, want := range []string{
		"Stopped: the turn limit of the run was reached.",
		filepath.Join("tasks", fmt.Sprint(f.task), fmt.Sprintf("i%d", in)),
		"out/result.json (2 bytes), old.txt (1 bytes)\n",
		"Next step:",
		"- Bash: nmap -sV target.test\n",
		"- Bash: curl -u [redacted] http://target.test/zzz",
		"... [failed]\n- shell_send\n- ghidra_decompile: a.bin\n",
		"- Bash: python3 exploit.py [cut off, no result]",
	} {
		at := strings.Index(cp, want)
		if at <= last {
			t.Errorf("checkpoint lacks %q, or has it out of order:\n%s", want, cp)
		}
		last = max(last, at)
	}
	for _, no := range []string{"SECRET", "too-old", "platform", "refused", "empty.txt", "spill.txt", "hidden.txt", strings.Repeat("z", 200)} {
		if strings.Contains(cp, no) {
			t.Errorf("checkpoint holds %q:\n%s", no, cp)
		}
	}
	if ids, _ := f.s.FactsYielded(in); len(ids) != 1 || ids[0] != id {
		t.Errorf("facts of the intent=%v, want [%d]", ids, id)
	}
	if !f.candidates()[id] {
		t.Error("the planner does not see the checkpoint as work to continue")
	}
	env := newDataEnvelope()
	overview := renderGraphOverviewWithMode(NewToolSet(f.s, "planner").graphOverviewData(), env, false)
	parts := strings.Split(overview, "exploit.py")
	if len(parts) == 1 {
		t.Errorf("the overview lacks the checkpoint:\n%s", overview)
	}
	for i := range parts[1:] {
		before := strings.Join(parts[:i+1], "")
		if strings.Count(before, dataOpenPrefix) != strings.Count(before, dataClosePrefix)+1 {
			t.Errorf("the checkpoint is shown outside the data envelope:\n%s", overview)
		}
	}
}

func TestExhaustedIntentCheckpointOnlyWhenNoneIsLeft(t *testing.T) {
	f := newCheckpointFixture(t)

	idle := f.intent("exhausted")
	f.call(idle, "list_findings", nil, "ok")
	f.call(idle, "Bash", map[string]any{"command": "id"}, "refused")
	if id := f.checkpoint(idle); id != 0 {
		t.Errorf("an intent that did nothing got checkpoint %d", id)
	}

	explicit := f.intent("exhausted")
	f.call(explicit, "Bash", map[string]any{"command": "id"}, "ok")
	f.fact(explicit, map[string]any{"summary": "half way", "outcome": "incomplete", "checkpoint": "resume at step 3"})
	if id := f.checkpoint(explicit); id != 0 {
		t.Errorf("a second checkpoint %d was added to the one the worker recorded", id)
	}

	// A verified fact is not a checkpoint the planner is shown, whatever it holds.
	verified := f.intent("exhausted")
	f.file(verified, "loot.txt", "x", 0)
	f.fact(verified, map[string]any{"summary": "done", "outcome": "verified", "checkpoint": "none"})
	if id := f.checkpoint(verified); id == 0 {
		t.Error("files alone, next to a verified fact, left no checkpoint")
	}

	// Run again and exhausted again: one checkpoint, the latest.
	again := f.intent("exhausted")
	f.call(again, "Bash", map[string]any{"command": "first"}, "ok")
	first := f.checkpoint(again)
	f.call(again, "Bash", map[string]any{"command": "second"}, "ok")
	second := f.checkpoint(again)
	if seen := f.candidates(); seen[first] || !seen[second] || !strings.Contains(f.payload(second)["checkpoint"].(string), "second") {
		t.Errorf("first=%d second=%d candidates=%v, want only the second", first, second, seen)
	}
}

// Some providers start their call ids over: a call keeps its own result, or none.
func TestCheckpointCallsWithARepeatedID(t *testing.T) {
	f := newCheckpointFixture(t)
	intent := f.intent("exhausted")
	for i, result := range []string{"error", "", "refused", "ok"} {
		f.step = 0
		f.call(intent, "Bash", map[string]any{"command": fmt.Sprint(i)}, result)
	}
	calls, err := lastWorkCalls(f.s, intent)
	if want := []string{"Bash: 0 [failed]", "Bash: 1 [cut off, no result]", "Bash: 3"}; err != nil || !slices.Equal(calls, want) {
		t.Errorf("calls=%q err=%v, want %q", calls, err, want)
	}
}

// Work stays visible behind a long run of the platform's own records, and a call
// made through ExecuteExtraTool goes by the name of its tool.
func TestCheckpointCallsLookPastPlatformRecords(t *testing.T) {
	f := newCheckpointFixture(t)
	intent := f.intent("exhausted")
	f.call(intent, "ExecuteExtraTool", map[string]any{"tool_name": "Fetcher", "params": map[string]any{"url": "http://t/a"}}, "ok")
	for range autoCheckpointPage/2 + 1 {
		f.call(intent, "record_fact", map[string]any{}, "ok")
	}
	if calls, err := lastWorkCalls(f.s, intent); err != nil || !slices.Equal(calls, []string{"Fetcher: http://t/a"}) {
		t.Errorf("calls=%q err=%v", calls, err)
	}
}

// Questions about the tunnels or the directory leave nothing behind: the command before them stays.
// A change of the list of tunnels is work.
func TestCheckpointCallsLookPastQuestions(t *testing.T) {
	f := newCheckpointFixture(t)
	for _, question := range []string{"list_pivots", "ad_attack_paths"} {
		intent := f.intent("exhausted")
		f.call(intent, "register_pivot", map[string]any{"type": "socks5", "port": 1080}, "ok")
		f.call(intent, "Bash", map[string]any{"command": "nmap -sT 10.20.0.5"}, "ok")
		f.call(intent, "remove_pivot", map[string]any{"id": 4}, "ok")
		for range autoCheckpointMaxCalls {
			f.call(intent, question, map[string]any{}, "ok")
		}
		if calls, err := lastWorkCalls(f.s, intent); err != nil || !slices.Equal(calls, []string{"register_pivot", "Bash: nmap -sT 10.20.0.5", "remove_pivot"}) {
			t.Errorf("%s: calls=%q err=%v", question, calls, err)
		}
		if text, _ := f.payload(f.checkpoint(intent))["checkpoint"].(string); !strings.Contains(text, "Bash: nmap -sT 10.20.0.5") {
			t.Errorf("%s: the checkpoint is %s", question, text)
		}
	}
}

// py_exec stands in the worker's tool list next to the record tools, but its
// calls are work, named by their code.
func TestCheckpointCallsShowPyExecCode(t *testing.T) {
	f := newCheckpointFixture(t)
	intent := f.intent("exhausted")
	f.call(intent, "py_exec", map[string]any{"code": "for i in ids:\n    probe(i)", "session": "a"}, "ok")
	if calls, err := lastWorkCalls(f.s, intent); err != nil || !slices.Equal(calls, []string{"py_exec: for i in ids: probe(i)"}) {
		t.Errorf("calls=%q err=%v", calls, err)
	}
	if platformRecordTools()["py_exec"] {
		t.Error("py_exec calls count as platform records")
	}
	if got := describeCall("verify_login", []byte(`{"code":"492871"}`)); got != "verify_login" {
		t.Errorf("the one-time code of another tool is quoted: %q", got)
	}
}

func TestCheckpointPieceIsOnePrintableLine(t *testing.T) {
	t.Parallel()
	if got := checkpointPiece("a\x00b\x1b[31mc\r\nd\xff", 100); got != "a b [31mc d?" {
		t.Errorf("got %q", got)
	}
	if got := checkpointPiece(strings.Repeat("z ", autoCheckpointMaxInput), 100); got != "(too long to quote)" {
		t.Errorf("got %q", got)
	}
}

// The agent's shell writes in the run directory: a link there, or a run directory
// replaced by one, must not make the platform list what lies elsewhere.
func TestExhaustedIntentCheckpointFollowsNoLink(t *testing.T) {
	t.Parallel()
	base, outside := t.TempDir(), t.TempDir()
	if err := os.WriteFile(filepath.Join(outside, "ca.key"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	run := filepath.Join(base, "tasks", "1", "i1")
	if err := os.MkdirAll(run, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(run, "dir")); err != nil {
		t.Skip("no symlinks here:", err)
	}
	if err := os.Symlink(filepath.Join(outside, "ca.key"), filepath.Join(run, "file")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(base, "tasks", "1", "i2")); err != nil {
		t.Fatal(err)
	}
	for _, dir := range []string{"i1", "i2"} {
		if files, more := leftFiles(1, base, filepath.Join(base, "tasks", "1", dir)); len(files) != 0 || more {
			t.Errorf("%s: listed %v through a link", dir, files)
		}
	}
	for i := range autoCheckpointMaxFiles + 1 {
		if err := os.WriteFile(filepath.Join(run, fmt.Sprintf("f%d\n", i)), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	files, more := leftFiles(1, base, run)
	if len(files) != autoCheckpointMaxFiles || !more || strings.Contains(strings.Join(files, ""), "\n") {
		t.Errorf("files=%q more=%v, want %d single-line names and more", files, more, autoCheckpointMaxFiles)
	}
}

func TestPlannerContinuationsLeaveOutClosedCheckpoints(t *testing.T) {
	f := newCheckpointFixture(t)
	incomplete := map[string]any{"summary": "half way", "outcome": "incomplete", "checkpoint": "resume at step 3"}
	for name, tc := range map[string]struct {
		states []string // intents derived from the checkpoint, oldest first
		want   bool
	}{
		"not continued":                 {nil, true},
		"continued to the end":          {[]string{"done"}, false},
		"continuation exhausted":        {[]string{"exhausted"}, true},
		"continuation blocked":          {[]string{"blocked"}, true},
		"continuation stopped":          {[]string{"stopped"}, true},
		"continuation still running":    {[]string{"running"}, true},
		"second continuation succeeded": {[]string{"exhausted", "done"}, false},
		"later continuation failed":     {[]string{"done", "exhausted"}, true},
		"later continuation running":    {[]string{"done", "running"}, false},
	} {
		cp := f.fact(0, incomplete)
		for _, s := range tc.states {
			f.intent(s, cp)
		}
		if got := f.candidates()[cp]; got != tc.want {
			t.Errorf("%s: shown=%v, want %v", name, got, tc.want)
		}
	}

	blocked := f.fact(0, map[string]any{"summary": "locked", "outcome": "blocked", "checkpoint": "log in", "revisit_condition": "after 18:00"})
	f.intent("done", blocked)
	if !f.candidates()[blocked] {
		t.Error("a blocker that waits for its condition was closed by another intent")
	}

	// Dreamer links a relation to its two facts: that continues neither of them.
	related := f.fact(0, incomplete)
	for _, closed := range []bool{false, true} {
		if closed {
			f.intent("done", related)
		}
		if err := f.s.Link(related, db.RelDerivedFrom, f.fact(0, map[string]any{"summary": "a relation"})); err != nil {
			t.Fatal(err)
		}
		if f.candidates()[related] == closed {
			t.Errorf("closed=%v: a fact derived from the checkpoint changed that", closed)
		}
	}

	// The intent of a checkpoint ended done: that closes an automatic one, written
	// for an earlier run, and says nothing of one the worker recorded in that run.
	own := f.intent("done")
	explicit := f.fact(own, incomplete)
	rerun := f.intent("exhausted")
	f.call(rerun, "Bash", map[string]any{"command": "id"}, "ok")
	auto := f.checkpoint(rerun)
	f.intent("exhausted", auto)
	if seen := f.candidates(); !seen[explicit] || !seen[auto] {
		t.Errorf("candidates=%v, want %d and %d", seen, explicit, auto)
	}
	// While its own intent runs again, nobody else has to continue it.
	for state, want := range map[string]bool{"open": false, "running": false, "paused": false, "blocked": true, "stopped": true} {
		f.state(rerun, state)
		if seen := f.candidates(); !seen[explicit] || seen[auto] != want {
			t.Errorf("%s: candidates=%v, want %d shown=%v", state, seen, auto, want)
		}
	}
	other := f.intent("exhausted")
	f.call(other, "Bash", map[string]any{"command": "id"}, "ok")
	continued := f.checkpoint(other)
	f.intent("done", continued)
	if f.candidates()[continued] {
		t.Error("a checkpoint whose work another intent finished is still shown")
	}
	f.state(rerun, "done")
	if seen := f.candidates(); !seen[explicit] || seen[auto] {
		t.Errorf("candidates=%v, want %d without %d", seen, explicit, auto)
	}
}

func TestPlannerContinuationPagesCountOpenCheckpointsOnly(t *testing.T) {
	f := newCheckpointFixture(t)
	open := map[int64]bool{}
	for i := range 130 {
		cp := f.fact(0, map[string]any{"summary": fmt.Sprint(i), "outcome": "incomplete", "checkpoint": "resume"})
		if i >= 60 && i < 125 {
			f.intent("done", cp) // more closed ones in a row than a page of the store
		} else {
			open[cp] = true
		}
	}
	tools := NewToolSet(f.s, "planner")
	seen, cursor := map[int64]bool{}, int64(0)
	for {
		out, err := tools.planningContinuations(t.Context(), cursor, 0, "")
		if err != nil {
			t.Fatal(err)
		}
		page := out["candidates"].([]map[string]any)
		if out["total"] != len(open) || len(page) == 0 || len(page) > 10 {
			t.Fatalf("total=%v with %d candidates, want total %d and 1 to 10", out["total"], len(page), len(open))
		}
		for _, c := range page {
			id := c["id"].(int64)
			if !open[id] || seen[id] {
				t.Fatalf("candidate %d is closed or was already returned", id)
			}
			seen[id] = true
		}
		if out["has_more"] != true {
			break
		}
		cursor = out["next_before"].(int64)
	}
	if len(seen) != len(open) {
		t.Fatalf("%d of %d open checkpoints returned", len(seen), len(open))
	}
}

func TestFactOnlyBlockIgnoresAutomaticCheckpoints(t *testing.T) {
	f := newCheckpointFixture(t)
	proved := f.intent("done")
	f.fact(proved, map[string]any{"summary": "the parameter is reflected"})
	mixed := f.intent("exhausted")
	f.fact(mixed, map[string]any{"summary": "the form accepts svg"})
	f.call(mixed, "Bash", map[string]any{"command": "id"}, "ok")
	f.checkpoint(mixed)
	var only []int64
	for range 12 { // more than the block shows
		in := f.intent("exhausted")
		f.call(in, "Bash", map[string]any{"command": "id"}, "ok")
		f.checkpoint(in)
		only = append(only, in)
	}
	block := factOnlyBlock(f.s, newDataEnvelope())
	for _, id := range []int64{proved, mixed} {
		if !strings.Contains(block, fmt.Sprintf("#%d (", id)) {
			t.Errorf("intent %d with a real fact is missing:\n%s", id, block)
		}
	}
	for _, id := range only {
		if strings.Contains(block, fmt.Sprintf("#%d (", id)) {
			t.Errorf("intent %d with nothing but an automatic checkpoint is listed:\n%s", id, block)
		}
	}
}

// Questions about the stored graph of the cloud do not push the work out of the checkpoint.
func TestCloudQuestionsLeaveTheCheckpointPG(t *testing.T) {
	f := newCheckpointFixture(t)
	in := f.intent("exhausted")
	f.call(in, "Bash", map[string]any{"command": "aws iam get-role --role-name r"}, "ok")
	f.call(in, ingestCloudTool, map[string]any{"exports": []map[string]any{{"path": "role.json"}}}, "ok")
	for range 2 * autoCheckpointMaxCalls {
		f.call(in, cloudPathsTool, map[string]any{"from": "user dana"}, "ok")
	}
	cp, _ := f.payload(f.checkpoint(in))["checkpoint"].(string)
	if !strings.Contains(cp, "- Bash: aws iam get-role --role-name r\n- "+ingestCloudTool) || strings.Contains(cp, cloudPathsTool) {
		t.Errorf("the checkpoint is:\n%s", cp)
	}
}
