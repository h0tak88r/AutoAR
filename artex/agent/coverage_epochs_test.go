package agent

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

func TestFrontierBlockSaysWhatGates(t *testing.T) {
	t.Parallel()
	rep := db.BuildFrontierSummary(db.TaskModeCoverage, "", []string{"injection"}, []db.FrontierCell{
		{Surface: "https://a.test/old", RiskArea: "injection", State: db.FrontierStateUntested},
		{Surface: "https://a.test/new", RiskArea: "injection", State: db.FrontierStateUntested, Late: true},
	}, 10)
	block := func() string { return renderCoverageFrontierForDevice(rep, false, newDataEnvelope(), false) }
	if text := block(); strings.Contains(text, "epoch") {
		t.Errorf("no epoch is frozen yet: %s", text)
	}
	rep.Epoch, rep.MaxEpochs = 2, 4
	text := block()
	if !strings.Contains(text, "Coverage epoch 2 of at most 4 is frozen: 1 open cell(s) gate completion. 1 open cell(s) marked [late]") || !strings.Contains(text, "gate the next epoch") || strings.Count(text, " [late]\n") != 1 {
		t.Error(text)
	}
	tools := NewToolSet(nil, "planner")
	tools.frontierSummaryFn = func(int64) (*db.CoverageFrontierReport, error) { return rep, nil }
	if refusal, err := tools.coverageFrontierBlocker(); err != nil || !strings.Contains(refusal, "https://a.test/old") || strings.Contains(refusal, "https://a.test/new") {
		t.Errorf("the refusal names what gates: %q %v", refusal, err)
	}
	rep.Epoch = 4
	if text = block(); !strings.Contains(text, "no longer gate completion") || strings.Contains(text, "next epoch") {
		t.Error(text)
	}
	rep.LateOpenCount = 0
	if text = block(); strings.Contains(text, "epoch") {
		t.Errorf("nothing is late: %s", text)
	}
}

// A target that shows five new routes after every veto cannot hold the task for
// ever. What the frozen routes hold is asked about once each, as before.
func TestGateRouteEpochs(t *testing.T) {
	t.Parallel()
	e, prompted := &gateRouteEpochs{}, map[string]bool{}
	asked := func(s FrontierBlindSpot) bool { return prompted[s.Key] }
	var spots []FrontierBlindSpot
	found := func(n int) {
		for range n {
			spots = append(spots, FrontierBlindSpot{Kind: "unprobed_route", Key: fmt.Sprint("r", len(spots))})
		}
	}
	found(12)
	vetoes := 0
	for ; vetoes < 100; vetoes++ {
		held, late := e.split(spots, asked)
		if len(held)+len(late) != len(spots) {
			t.Fatal("a spot is lost")
		}
		fresh := slices.DeleteFunc(held, asked)
		if len(fresh) == 0 {
			break
		}
		for _, s := range fresh[:min(5, len(fresh))] {
			prompted[s.Key] = true
		}
		found(5)
	}
	// 12 routes take 3 vetoes and bring 15, which take 3 and bring 15, and so on.
	if vetoes != 12 || e.n != frontierGateMaxRouteEpochs || len(prompted) != 12+15*3 {
		t.Errorf("%d vetoes, %d epochs, %d routes asked about", vetoes, e.n, len(prompted))
	}

	// What rests on something observed always holds.
	spots = append(spots, FrontierBlindSpot{Kind: "vhost", Key: "v"})
	held, late := e.split(spots, asked)
	if !slices.ContainsFunc(held, func(s FrontierBlindSpot) bool { return s.Key == "v" }) || len(late) != 15 {
		t.Errorf("%d held, %d late", len(held), len(late))
	}
}

func TestResetFrontierGateClearsTaskState(t *testing.T) {
	t.Parallel()
	p := &Planner{
		frontierGateRoutes: map[int64]*gateRouteEpochs{
			10: {n: frontierGateMaxRouteEpochs, frozen: map[string]bool{"k1": true}},
			20: {n: 2, frozen: map[string]bool{"k2": true}},
		},
		frontierGatePrompted: map[int64]map[string]bool{
			10: {"k1": true},
			20: {"k2": true},
		},
		frontierGateStalled: map[int64]map[string]bool{
			10: {"k1": true},
			20: {"k2": true},
		},
	}
	p.ResetFrontierGate(10)
	if _, ok := p.frontierGateRoutes[10]; ok {
		t.Fatal("task 10 route epochs survived ResetFrontierGate")
	}
	if _, ok := p.frontierGatePrompted[10]; ok {
		t.Fatal("task 10 prompted map survived ResetFrontierGate")
	}
	if _, ok := p.frontierGateStalled[10]; ok {
		t.Fatal("task 10 stalled map survived ResetFrontierGate")
	}
	if p.frontierGateRoutes[20] == nil || !p.frontierGatePrompted[20]["k2"] || !p.frontierGateStalled[20]["k2"] {
		t.Fatal("ResetFrontierGate touched another task's state")
	}
}

func TestNewRoutesDoNotHoldThePlannerForEverPG(t *testing.T) {
	d, task, s, _ := gateTask(t, "gate-epochs.test", 1)
	tools := NewToolSet(s, "worker-1")
	tools.SetTaskID(task.ID)
	tools.SetAssetStore(d.Assets(), d.Assets().Companies())
	p := &Planner{}
	for i := 1; i <= frontierGateMaxRouteEpochs+1; i++ {
		veto, stalled := p.evaluateFrontierCompletenessGate(t.Context(), task.ID, d.Assets(), s, map[string]any{}, nil, nil, nil)
		if i <= frontierGateMaxRouteEpochs {
			if veto == nil || len(veto.Spots) != 1 {
				t.Fatalf("round %d: %+v", i, veto)
			}
		} else if last := stalled[len(stalled)-1]; veto != nil || !strings.HasPrefix(last.MissingVector, db.DispositionUntestedAtFinish) || !strings.Contains(last.Route, routeName(i-1)) {
			t.Fatalf("a route found after the last epoch: veto %+v, stalled %+v", veto, stalled)
		} else if veto, stalled = p.evaluateFrontierCompletenessGate(t.Context(), task.ID, d.Assets(), s, map[string]any{}, nil, nil, nil); veto != nil || len(stalled) != 0 {
			t.Fatalf("it is reported once: veto %+v, stalled %+v", veto, stalled)
		}
		if res := callGuardTool(t, tools.insertAssets(), fmt.Sprintf(`{"assets":[{"type":"endpoint","method":"GET","url":"https://app.gate-epochs.test%s"}]}`, routeName(i))); res.IsError {
			t.Fatal(res.Flatten())
		}
	}
}
