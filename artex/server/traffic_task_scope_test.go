package server

import (
	"context"
	"fmt"
	"strconv"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
)

// With capture and automatic binding on by default, a worker's traffic tools
// must only see the calling task's exchanges, a triggered chat run must use its
// server-owned source task scope, and automatic binding must reject foreign
// traffic and foreign findings in both task and chat contexts.
func TestTrafficToolsAndBindingAreTaskScoped(t *testing.T) {
	s, findingA, _ := trafficEvidenceServer(t)
	pg := s.m.pg
	ctx := context.Background()
	if _, err := pg.Exec(`DELETE FROM settings WHERE key IN ($1,$2)`, settingTrafficCapture, settingAgentTrafficBinding); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		s.m.SetTrafficEnabled(false)
		_, _ = pg.Exec(`DELETE FROM settings WHERE key=$1`, settingAgentTrafficBinding)
	})
	if _, err := s.m.SetTrafficEnabled(true); err != nil {
		t.Fatal(err)
	}
	taskAID := findingTaskID(t, s, findingA.FindingID)

	taskB, err := s.m.CreateTask("task-scope fixture B", "second task", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	taskBID, _ := strconv.ParseInt(taskB.ID, 10, 64)
	t.Cleanup(func() {
		_, _ = pg.DeleteFindingsByTask(taskBID)
		_ = pg.DeleteTask(taskBID)
	})
	findingB, err := s.evidenceStore().Record(ctx, db.RecordFindingInput{
		TaskID: taskBID, ExplorationID: taskB.ExpID, Worker: "test",
		VulnClass: "TEST", Name: "Side B", Severity: "low", Summary: "second finding",
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = pg.DeleteFinding(findingB.FindingID) })

	seedServerEvidenceFlow(t, s, taskAID, "exA", []byte("alpha-only-payload"))
	seedServerEvidenceFlow(t, s, taskBID, "exB", []byte("beta-only-payload"))

	workerCtxA := agent.WithRunInfo(ctx, agent.RunInfo{TaskID: taskAID})
	toolsA, _, cleanupA := agent.AugmentTools(workerCtxA, "worker", nil)
	defer cleanupA()
	searchA := workflowTool(t, toolsA, "traffic_search")
	getA := workflowTool(t, toolsA, "traffic_get")
	result := workflowCall(t, workerCtxA, searchA, map[string]any{"host": "evidence.local"}, false)
	if !strings.Contains(result, `"exA"`) || strings.Contains(result, `"exB"`) {
		t.Fatalf("worker search leaked or lost task traffic: %s", result)
	}
	if out := workflowCall(t, workerCtxA, getA, map[string]any{"id": "exA"}, false); !strings.Contains(out, "alpha-only-payload") {
		t.Fatalf("worker could not read own traffic: %s", out)
	}
	if out := workflowCall(t, workerCtxA, getA, map[string]any{"id": "exB"}, true); !strings.Contains(out, "not available in this task") {
		t.Fatalf("worker read foreign traffic or wrong error: %s", out)
	}

	// A triggered reporter chat run carries its source task server-side, not in
	// tool arguments.
	reporterCtxB := agent.WithSourceTasks(ctx, []int64{taskBID})
	toolsB, _, cleanupB := agent.AugmentTools(reporterCtxB, "reporter", nil)
	defer cleanupB()
	searchB := workflowTool(t, toolsB, "traffic_search")
	getB := workflowTool(t, toolsB, "traffic_get")
	result = workflowCall(t, reporterCtxB, searchB, map[string]any{"host": "evidence.local"}, false)
	if !strings.Contains(result, `"exB"`) || strings.Contains(result, `"exA"`) {
		t.Fatalf("reporter chat search did not follow source task scope: %s", result)
	}
	if out := workflowCall(t, reporterCtxB, getB, map[string]any{"id": "exA"}, true); !strings.Contains(out, "not available in this task") {
		t.Fatalf("reporter chat read foreign traffic or wrong error: %s", out)
	}
	// No task context at all fails closed.
	toolsNone, _, cleanupNone := agent.AugmentTools(ctx, "worker", nil)
	defer cleanupNone()
	if out := workflowCall(t, ctx, workflowTool(t, toolsNone, "traffic_search"), map[string]any{"host": "evidence.local"}, true); !strings.Contains(out, "require a task context") {
		t.Fatalf("unscoped traffic_search did not fail closed: %s", out)
	}

	bind := s.toolBindFindingTraffic()
	// Foreign traffic cannot be bound to a task's finding, even with a valid
	// worker/chat context for that finding.
	if out := workflowCall(t, workerCtxA, bind, map[string]any{"finding_id": findingA.FindingID, "traffic_refs": []db.TrafficRef{{TrafficID: "exB"}}}, true); !strings.Contains(out, "does not belong to this task") {
		t.Fatalf("foreign traffic was bindable (worker path): %s", out)
	}
	// A chat run may only bind findings of its source task.
	if out := workflowCall(t, reporterCtxB, bind, map[string]any{"finding_id": findingA.FindingID, "traffic_refs": []db.TrafficRef{{TrafficID: "exA"}}}, true); !strings.Contains(out, "cannot read this finding") {
		t.Fatalf("chat bound a foreign finding or wrong error: %s", out)
	}
	if out := workflowCall(t, reporterCtxB, bind, map[string]any{"finding_id": findingB.FindingID, "traffic_refs": []db.TrafficRef{{TrafficID: "exB"}}}, false); !strings.Contains(out, `"exB"`) {
		t.Fatalf("chat could not bind its own finding traffic: %s", out)
	}
	// The report_finding recorder path uses the same task ownership check.
	_, err = s.evidenceStore().Record(ctx, db.RecordFindingInput{
		TaskID: taskAID, ExplorationID: 0, Worker: "test", VulnClass: "TEST", Summary: "foreign ref", Severity: "low",
	}, []db.TrafficRef{{TrafficID: "exB"}})
	if err == nil || !strings.Contains(err.Error(), "does not belong to this task") {
		t.Fatalf("Record accepted foreign traffic: %v", err)
	}
}

// A settings read error must fail closed even though the missing-key default is
// true; only an absent key gets the default.
func TestBoolSettingDefaultsAndReadErrors(t *testing.T) {
	t.Parallel()
	const key = "traffic_capture"
	fake := func(value string, ok bool, err error) boolSettingReader {
		return fakeSettingReader{value: value, ok: ok, err: err}
	}
	if got, err := readBoolSetting(fake("", false, nil), key, true); err != nil || !got {
		t.Fatalf("absent setting = (%v, %v), want default true", got, err)
	}
	if got, err := readBoolSetting(fake("false", true, nil), key, true); err != nil || got {
		t.Fatalf("saved false = (%v, %v), want false", got, err)
	}
	if got, err := readBoolSetting(fake("", false, fmt.Errorf("store down")), key, true); err == nil || got {
		t.Fatalf("read error = (%v, %v), want fail-closed false with error", got, err)
	}
	if boolSettingOrFailClosed(fake("", false, fmt.Errorf("store down")), key, true) {
		t.Fatal("boolSettingOrFailClosed returned true on a read error")
	}
}

type fakeSettingReader struct {
	value string
	ok    bool
	err   error
}

func (f fakeSettingReader) GetSetting(string) (string, bool, error) {
	return f.value, f.ok, f.err
}
