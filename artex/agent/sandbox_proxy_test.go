package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/artex/sandbox"
)

type proxyHostsRunner struct{ hosts []string }

func (r proxyHostsRunner) Exec(context.Context, string, sandbox.ExecRequest) (sandbox.ExecResponse, error) {
	return sandbox.ExecResponse{ProxyHosts: r.hosts}, nil
}

func (r proxyHostsRunner) CancelExec(context.Context, string, string) error { return nil }

// execReportingProxy runs one sandboxed command for taskID through a runner
// that reports the task's egress proxy address, as artex-runner does.
func execReportingProxy(t *testing.T, taskID string, hosts ...string) {
	t.Helper()
	SetSandboxExecutor(&SandboxExecutor{Mode: sandbox.ModeRequired, Runner: proxyHostsRunner{hosts}})
	t.Cleanup(func() { SetSandboxExecutor(nil) })
	ctx := WithSandboxRunInfo(context.Background(), SandboxRunInfo{TaskID: taskID})
	if _, err := ExecInSandbox(ctx, []string{"true"}, "", 1000, nil); err != nil {
		t.Fatal(err)
	}
}

// The proxy name is known as soon as a sandboxed run starts; its address once
// the runner reports it. A retest sandbox is never recorded.
func TestSandboxRunRecordsProxy(t *testing.T) {
	SetSandboxExecutor(&SandboxExecutor{Mode: sandbox.ModeRequired})
	WithSandboxRunInfo(context.Background(), SandboxRunInfo{TaskID: "9000"})
	SetSandboxExecutor(nil)
	if !isSandboxProxy(9000, "artex-egress-9000:3128") {
		t.Fatal("the proxy name was not recorded when the run started")
	}

	execReportingProxy(t, "9001", "172.29.0.2")
	for _, h := range []string{"artex-egress-9001:3128", "172.29.0.2/32"} {
		if !isSandboxProxy(9001, h) {
			t.Errorf("%s is not recorded as task 9001's proxy", h)
		}
	}
	execReportingProxy(t, "retest-9002", "172.30.0.2")
	if _, ok := sandboxProxies["retest-9002"]; ok {
		t.Error("a retest sandbox was recorded")
	}
}

func TestSandboxProxyRotationReplacesOldAddress(t *testing.T) {
	execReportingProxy(t, "9004", "192.0.2.21")
	if !isSandboxProxy(9004, "192.0.2.21") {
		t.Fatal("initial proxy address was not recorded")
	}
	execReportingProxy(t, "9004", "192.0.2.22")
	if isSandboxProxy(9004, "192.0.2.21") {
		t.Fatal("retired proxy address remained classified as proxy after rotation")
	}
	if !isSandboxProxy(9004, "192.0.2.22") {
		t.Fatal("new proxy address was not recorded after rotation")
	}
	if !isSandboxProxy(9004, "artex-egress-9004:3128") {
		t.Fatal("stable proxy name was lost after rotation")
	}
}

func TestNetworkAccessOwnProxyIsNotRequested(t *testing.T) {
	previous := CurrentSandboxExecutor()
	SetSandboxExecutor(&SandboxExecutor{Mode: sandbox.ModeRequired})
	t.Cleanup(func() { SetSandboxExecutor(previous) })
	recordSandboxProxy("9003", "172.29.0.2")
	ctx := WithSandboxRunInfo(t.Context(), SandboxRunInfo{TaskID: "9003", NetworkAccessRules: func(context.Context) ([]db.AssetInterceptRule, error) { return nil, nil }})
	store := &networkScopeRecorder{}
	result, err := declareNetworkAccess(ctx, 9003, store, []byte(`{"host":"172.29.0.2","reason":"probe"}`))
	if err != nil || result.IsError || !strings.Contains(result.Flatten(), `"status":"platform_proxy"`) || len(store.rows) != 0 {
		t.Fatalf("own proxy: %v %s rows=%+v", err, result.Flatten(), store.rows)
	}
	result, _ = declareNetworkAccess(ctx, 9003, store, []byte(`{"host":"other.invalid","reason":"probe"}`))
	if !strings.Contains(result.Flatten(), `"status":"approval_pending"`) || len(store.rows) != 1 {
		t.Fatalf("real target: %s rows=%+v", result.Flatten(), store.rows)
	}
}

// The task's own egress proxy is infrastructure: no scope writer records it,
// while a real target, including one reached at the proxy's address, still lands.
func TestSandboxProxyNeverTaskScopePG(t *testing.T) {
	d := testDB(t)
	t.Cleanup(func() { _ = d.Close() })
	task, err := d.CreateTaskWithOptions("sandbox proxy scope", "goal", db.TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	stamp := time.Now().UnixNano()
	app := fmt.Sprintf("app-%d.invalid", stamp)
	intent := fmt.Sprintf("intent-%d.invalid", stamp)
	t.Cleanup(func() {
		_ = d.DeleteTask(task.ID)
		_, _ = d.Exec(`DELETE FROM assets WHERE domain IN ($1,$2) OR ip = '172.29.0.2'`, app, intent)
	})
	id := strconv.FormatInt(task.ID, 10)
	execReportingProxy(t, id, "172.29.0.2")

	store := d.Exploration(task.ExplorationID)
	tsx := NewToolSet(store, "planner")
	tsx.SetTaskID(task.ID)
	tsx.SetAssetStore(d.Assets(), d.Companies())

	in, _ := json.Marshal(map[string]any{"reason": "probe", "entries": []any{
		map[string]any{"kind": "ip", "value": "172.29.0.2"},
		map[string]any{"kind": "cidr", "value": "172.29.0.2/32"},
		map[string]any{"kind": "subdomain", "value": "artex-egress-" + id},
		map[string]any{"kind": "ip", "value": "203.0.113.7"},
	}})
	res := callGuardTool(t, tsx.addTaskScope(), string(in))
	var out struct {
		Added  []map[string]any  `json:"added"`
		Errors map[string]string `json:"errors"`
	}
	if err := json.Unmarshal([]byte(res.Flatten()), &out); err != nil {
		t.Fatal(err)
	}
	if len(out.Added) != 1 || len(out.Errors) != 3 || !strings.Contains(out.Errors["0"], "egress proxy") {
		t.Fatalf("add_task_scope = %s, want only 203.0.113.7 added", res.Flatten())
	}

	callInsertAssets(t, tsx, map[string]any{"assets": []any{
		map[string]any{"type": "ip", "ip": "172.29.0.2"},
		map[string]any{"type": "service", "url": "http://artex-egress-" + id + ":3128/"},
		map[string]any{"type": "service", "url": "https://" + app + "/", "service_ip": "172.29.0.2"},
	}})
	writeIntentAutoScope(d.Assets(), task.ID, []*db.Asset{
		{Type: "ip", IP: "172.29.0.2"},
		{Type: "service", URL: "http://artex-egress-" + id + ":3128/", IP: "172.29.0.2"},
		{Type: "service", URL: "https://" + intent + "/", IP: "172.29.0.2"},
	}, true)

	scope, err := d.Assets().ListTaskScope(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]bool{}
	for _, row := range scope {
		got[row.Net+row.Domain] = true
	}
	want := map[string]bool{"203.0.113.7/32": true, app: true, intent: true}
	if len(got) != len(want) || !got["203.0.113.7/32"] || !got[app] || !got[intent] {
		t.Fatalf("scope = %v, want %v", got, want)
	}
}

func TestADBEndpointNotWrittenByAutoScopeFilter(t *testing.T) {
	t.Setenv(intercept.ADBEndpointsEnv, "192.168.1.50:5555,tcp:127.0.0.1:5037")
	for _, exempt := range []string{
		"192.168.1.50:5555",
		"tcp:192.168.1.50:5555",
		"http://192.168.1.50:5555/",
		"127.0.0.1:5037",
	} {
		if got := notSandboxProxy(9005, exempt); got != "" {
			t.Errorf("notSandboxProxy(%q) = %q, want empty", exempt, got)
		}
	}
	// Different port or bare IP on the same host is not silently dropped.
	for _, keep := range []string{
		"http://192.168.1.50:8080/",
		"192.168.1.50",
		"192.168.1.51:5555",
		"https://app.example.com/",
	} {
		if got := notSandboxProxy(9005, keep); got != keep {
			t.Errorf("notSandboxProxy(%q) = %q, want %q", keep, got, keep)
		}
	}
}
