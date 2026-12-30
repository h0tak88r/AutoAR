package agent

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/artex/traffic"
	actool "github.com/Autumn-27/norma/tool"
)

func TestStateTwinToolWiringAndBoundaries(t *testing.T) {
	tr, err := traffic.Open(t.TempDir(), "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = tr.Close() })

	// Tool is exposed through ScopedTools and SeedToolMetas, is read-only, and
	// declares zero outbound network targets to the target gate.
	scoped := tr.ScopedTools(func(ctx context.Context) []int64 {
		if ri := RunInfoFrom(ctx); ri.TaskID > 0 {
			return []int64{ri.TaskID}
		}
		return nil
	})
	var stateTwin actool.CoreTool
	for _, tool := range scoped {
		if tool.Name() == "traffic_state_twin" {
			stateTwin = tool
			break
		}
	}
	if stateTwin == nil {
		t.Fatal("traffic_state_twin missing from traffic.ScopedTools")
	}
	if !stateTwin.IsReadOnly(nil) {
		t.Fatal("traffic_state_twin must be read-only")
	}
	if targets := intercept.ExtractTargets("traffic_state_twin", []byte(`{"host":"https://api.example.com:8443"}`)); len(targets) != 0 {
		t.Fatalf("traffic_state_twin must be in noTargetTools, got targets: %+v", targets)
	}

	// findingWorkflowTools keeps traffic_state_twin for workers and strips it
	// for reporter when traffic binding is off (matching other traffic_* tools).
	prev := FindingTrafficBindingEnabled()
	t.Cleanup(func() { SetFindingTrafficBindingEnabled(prev) })
	SetFindingTrafficBindingEnabled(func() bool { return false })

	workerOut, _ := findingWorkflowTools("worker", []actool.CoreTool{stateTwin})
	if len(workerOut) != 1 || workerOut[0].Name() != "traffic_state_twin" {
		t.Fatalf("worker findingWorkflowTools dropped traffic_state_twin: %+v", workerOut)
	}
	reporterOut, _ := findingWorkflowTools("reporter", []actool.CoreTool{stateTwin})
	if len(reporterOut) != 0 {
		t.Fatalf("reporter with traffic binding off should strip traffic_state_twin, got %d tools", len(reporterOut))
	}
	// Verify restoring the previous hook does not cause recursive self-invocation.
	SetFindingTrafficBindingEnabled(prev)
	_ = findingTrafficBindingEnabled()

	// Without task context, the scoped tool fails closed.
	res, err := stateTwin.Call(context.Background(), json.RawMessage(`{"host":"api.shop.test"}`), nil)
	if err != nil {
		t.Fatalf("tool call transport error: %v", err)
	}
	if !res.IsError || !strings.Contains(res.Flatten(), "task context") {
		t.Fatalf("expected fail-closed task context error, got isErr=%v out=%s", res.IsError, res.Flatten())
	}

	// With task context + recorded wire exchange + live SessionVault jar, returns
	// structured report referencing the jar label without leaking secrets.
	const vaultCookie = "SUPER_SECRET_AGENT_COOKIE_VALUE_777"
	if _, err := tr.Sessions().Upsert(traffic.SessionUpsert{
		Label: "bob_live",
		Jar:   "incognito",
		Sites: []string{"api.shop.test"},
		Cookies: []traffic.SessionCookie{{
			Name: "sid", Value: vaultCookie, Domain: "api.shop.test", Path: "/", HostOnly: true,
		}},
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := tr.RecordWireExchange(traffic.WireExchange{
		TaskID:       "7",
		Method:       "POST",
		URL:          "https://api.shop.test/v1/orders",
		Status:       201,
		RequestHead:  []byte("POST /v1/orders HTTP/1.1\r\nHost: api.shop.test\r\nAuthorization: Bearer secret-alice-token\r\nContent-Type: application/json\r\n\r\n"),
		RequestBody:  []byte(`{"item":"book"}`),
		ResponseHead: []byte("HTTP/1.1 201 Created\r\nContent-Type: application/json\r\n\r\n"),
		ResponseBody: []byte(`{"order_id":"ord_77","status":"draft","is_admin":false}`),
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := tr.RecordWireExchange(traffic.WireExchange{
		TaskID:       "7",
		Method:       "PATCH",
		URL:          "https://api.shop.test/v1/orders/ord_77",
		Status:       200,
		RequestHead:  []byte("PATCH /v1/orders/ord_77 HTTP/1.1\r\nHost: api.shop.test\r\nAuthorization: Bearer secret-alice-token\r\nContent-Type: application/json\r\n\r\n"),
		RequestBody:  []byte(`{"status":"approved"}`),
		ResponseHead: []byte("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n"),
		ResponseBody: []byte(`{"order_id":"ord_77","status":"approved","is_admin":false}`),
	}); err != nil {
		t.Fatal(err)
	}

	ctx := WithRunInfo(context.Background(), RunInfo{TaskID: 7})
	res, err = stateTwin.Call(ctx, json.RawMessage(`{"host":"shop.test"}`), nil)
	if err != nil {
		t.Fatalf("scoped stateTwin call failed: %v", err)
	}
	if res.IsError {
		t.Fatalf("scoped stateTwin returned error: %s", res.Flatten())
	}
	out := res.Flatten()
	if strings.Contains(out, vaultCookie) || strings.Contains(out, "secret-alice-token") {
		t.Fatalf("secret leaked in traffic_state_twin tool output: %s", out)
	}
	for _, want := range []string{"workflow_step_skip", "mass_assignment_candidate", "cross_actor_state_mutation", "bob_live", "AuthMatrix"} {
		if !strings.Contains(out, want) {
			t.Errorf("expected %q in traffic_state_twin output: %s", want, out)
		}
	}
}
