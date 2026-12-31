package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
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
	if hosts := sandboxProxyHosts(9001); !slices.Equal(hosts, []string{"172.29.0.2"}) {
		t.Errorf("sandboxProxyHosts(9001) = %q, want the reported address for the target gate", hosts)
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
	if hosts := sandboxProxyHosts(9004); !slices.Equal(hosts, []string{"192.0.2.22"}) {
		t.Fatalf("sandboxProxyHosts(9004) = %q, want only the new address for the target gate", hosts)
	}
}

// revisionRunner reports the proxy address and revision a command names in its
// argv ("report", revision, address). A command whose revision has a gate
// finishes only once the gate is closed.
type revisionRunner struct{ gates map[string]chan struct{} }

func (r revisionRunner) Exec(_ context.Context, _ string, req sandbox.ExecRequest) (sandbox.ExecResponse, error) {
	if g := r.gates[req.Argv[1]]; g != nil {
		<-g
	}
	rev, err := strconv.ParseInt(req.Argv[1], 10, 64)
	return sandbox.ExecResponse{ProxyHosts: []string{req.Argv[2]}, ProxyRevision: rev}, err
}

func (revisionRunner) CancelExec(context.Context, string, string) error { return nil }

func forgetSandboxProxy(t *testing.T, taskID string) {
	t.Cleanup(func() {
		sandboxProxyMu.Lock()
		delete(sandboxProxies, taskID)
		sandboxProxyMu.Unlock()
	})
}

func reportProxy(ctx context.Context, revision int64, addr string) error {
	_, err := ExecInSandbox(ctx, []string{"report", strconv.FormatInt(revision, 10), addr}, "", 1000, nil)
	return err
}

// A response that reports an older proxy revision than one already recorded
// is stale: it must not bring back the retired address.
func TestSandboxProxyIgnoresStaleRevision(t *testing.T) {
	gates := map[string]chan struct{}{"1": make(chan struct{})}
	SetSandboxExecutor(&SandboxExecutor{Mode: sandbox.ModeRequired, Runner: revisionRunner{gates}})
	t.Cleanup(func() { SetSandboxExecutor(nil) })
	forgetSandboxProxy(t, "9005")
	ctx := WithSandboxRunInfo(context.Background(), SandboxRunInfo{TaskID: "9005"})

	// The first command reads the proxy before a restart and its response
	// arrives after the response of a command that ran after the restart.
	stale := make(chan error, 1)
	go func() { stale <- reportProxy(ctx, 1, "192.0.2.31") }()
	if err := reportProxy(ctx, 2, "192.0.2.32"); err != nil {
		t.Fatal(err)
	}
	close(gates["1"])
	if err := <-stale; err != nil {
		t.Fatal(err)
	}
	if hosts := sandboxProxyHosts(9005); !slices.Equal(hosts, []string{"192.0.2.32"}) {
		t.Fatalf("after a stale response: sandboxProxyHosts = %q, want only the newer address", hosts)
	}
	if isSandboxProxy(9005, "192.0.2.31") {
		t.Fatal("the retired address is classified as the proxy again")
	}

	steps := []struct {
		revision int64
		addr     string
		want     string
	}{
		{2, "192.0.2.33", "192.0.2.33"}, // same instance: a newly read address is kept
		{0, "192.0.2.34", "192.0.2.33"}, // unnumbered: cannot replace a numbered report
		{1, "192.0.2.31", "192.0.2.33"}, // still stale after an unnumbered report
		{3, "192.0.2.35", "192.0.2.35"},
	}
	for _, s := range steps {
		if err := reportProxy(ctx, s.revision, s.addr); err != nil {
			t.Fatal(err)
		}
		if hosts := sandboxProxyHosts(9005); !slices.Equal(hosts, []string{s.want}) {
			t.Fatalf("after revision %d %s: sandboxProxyHosts = %q, want %s", s.revision, s.addr, hosts, s.want)
		}
	}
}

// Unnumbered reports are applied in arrival order until the task has a
// numbered one, and are ignored from then on.
func TestSandboxProxyUnnumberedReports(t *testing.T) {
	SetSandboxExecutor(&SandboxExecutor{Mode: sandbox.ModeRequired, Runner: revisionRunner{}})
	t.Cleanup(func() { SetSandboxExecutor(nil) })
	type step struct {
		revision   int64
		addr, want string
	}
	for _, tc := range []struct {
		name, taskID string
		steps        []step
	}{
		{"only unnumbered", "9008", []step{
			{0, "192.0.2.51", "192.0.2.51"},
			{0, "192.0.2.52", "192.0.2.52"},
			{0, "192.0.2.51", "192.0.2.51"},
		}},
		{"numbered in between", "9009", []step{
			{0, "192.0.2.61", "192.0.2.61"},
			{5, "192.0.2.62", "192.0.2.62"},
			{0, "192.0.2.63", "192.0.2.62"},
			{0, "artex-egress-9009", "192.0.2.62"},
			{6, "192.0.2.64", "192.0.2.64"},
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			forgetSandboxProxy(t, tc.taskID)
			ctx := WithSandboxRunInfo(context.Background(), SandboxRunInfo{TaskID: tc.taskID})
			id, err := strconv.ParseInt(tc.taskID, 10, 64)
			if err != nil {
				t.Fatal(err)
			}
			for i, s := range tc.steps {
				if err := reportProxy(ctx, s.revision, s.addr); err != nil {
					t.Fatal(err)
				}
				if hosts := sandboxProxyHosts(id); !slices.Equal(hosts, []string{s.want}) {
					t.Fatalf("step %d, revision %d %s: sandboxProxyHosts = %q, want %s", i, s.revision, s.addr, hosts, s.want)
				}
			}
		})
	}
}

// While the runner replaces the proxy it reports only the name, with a revision
// one past the retired address's: a late report of the old address must not
// bring it back.
func TestSandboxProxyReplacementDropsLateOldAddress(t *testing.T) {
	SetSandboxExecutor(&SandboxExecutor{Mode: sandbox.ModeRequired, Runner: revisionRunner{}})
	t.Cleanup(func() { SetSandboxExecutor(nil) })
	forgetSandboxProxy(t, "9007")
	ctx := WithSandboxRunInfo(context.Background(), SandboxRunInfo{TaskID: "9007"})
	for _, r := range []struct {
		revision int64
		host     string
	}{
		{100, "192.0.2.41"},
		{101, "artex-egress-9007"},
		{100, "192.0.2.41"},
	} {
		if err := reportProxy(ctx, r.revision, r.host); err != nil {
			t.Fatal(err)
		}
	}
	if hosts := sandboxProxyHosts(9007); isSandboxProxy(9007, "192.0.2.41") || !slices.Equal(hosts, []string{"artex-egress-9007"}) {
		t.Fatalf("sandboxProxyHosts = %q, want only the name, the retired address gone", hosts)
	}
}

// Concurrent responses in any order leave the address of the newest revision.
func TestSandboxProxyConcurrentReportsKeepNewestRevision(t *testing.T) {
	SetSandboxExecutor(&SandboxExecutor{Mode: sandbox.ModeRequired, Runner: revisionRunner{}})
	t.Cleanup(func() { SetSandboxExecutor(nil) })
	forgetSandboxProxy(t, "9006")
	ctx := WithSandboxRunInfo(context.Background(), SandboxRunInfo{TaskID: "9006"})
	const n = 64
	for round := 0; round < 20; round++ {
		base := int64(round*n + 1)
		start := make(chan struct{})
		errs := make(chan error, n)
		for i := n - 1; i >= 0; i-- {
			go func(rev int64) {
				<-start
				errs <- reportProxy(ctx, rev, fmt.Sprintf("198.51.100.%d", rev%n+1))
			}(base + int64(i))
		}
		close(start)
		for range n {
			if err := <-errs; err != nil {
				t.Fatal(err)
			}
		}
		want := fmt.Sprintf("198.51.100.%d", (base+n-1)%n+1)
		if hosts := sandboxProxyHosts(9006); !slices.Equal(hosts, []string{want}) {
			t.Fatalf("round %d: sandboxProxyHosts = %q, want %s from the newest revision", round, hosts, want)
		}
	}
}

// A sandboxed run gives the target gate the address the runner reported, so a
// worker command naming it on a proxy port needs no approval.
func TestSandboxRunExemptsReportedProxyAddressPG(t *testing.T) {
	d := testDB(t)
	t.Cleanup(func() { _ = d.Close() })
	task, err := d.CreateTaskWithOptions("sandbox proxy address", "goal", db.TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	id := strconv.FormatInt(task.ID, 10)
	other := strconv.FormatInt(task.ID+1_000_000, 10)
	t.Cleanup(func() {
		sandboxProxyMu.Lock()
		delete(sandboxProxies, other)
		sandboxProxyMu.Unlock()
	})
	execReportingProxy(t, other, "172.29.0.9")
	execReportingProxy(t, id, "172.29.0.2")
	if hosts := sandboxProxyHosts(task.ID); slices.Contains(hosts, "172.29.0.9") {
		t.Fatalf("sandboxProxyHosts(%d) = %q, includes another task's proxy address", task.ID, hosts)
	}
	scope := gatedScope(t, d, id)
	ctx := WithSandboxRunInfo(intercept.WithTargetScope(t.Context(), scope), SandboxRunInfo{TaskID: id})
	check := func(addr string) []intercept.TargetRequest {
		input, _ := json.Marshal(map[string]string{"command": "curl -x http://" + addr + ":3128 https://app.invalid/"})
		reqs, res := scope.Interceptor.CheckTargets(ctx, scope, "shell_open", input)
		if res.Code != "" {
			t.Fatalf("%s: result=%+v", addr, res)
		}
		return reqs
	}
	if reqs := check("172.29.0.2"); len(reqs) != 1 || reqs[0].Host != "app.invalid" {
		t.Fatalf("own proxy address: requests=%+v, want only app.invalid", reqs)
	}
	if reqs := check("172.29.0.9"); !slices.ContainsFunc(reqs, func(r intercept.TargetRequest) bool { return r.Host == "172.29.0.9" && r.Port == 3128 }) {
		t.Fatalf("another task's proxy address: requests=%+v, want 172.29.0.9:3128 requested", reqs)
	}
}

func TestNetworkAccessOwnProxyIsNotRequested(t *testing.T) {
	previous := CurrentSandboxExecutor()
	SetSandboxExecutor(&SandboxExecutor{Mode: sandbox.ModeRequired})
	t.Cleanup(func() { SetSandboxExecutor(previous) })
	recordSandboxProxy("9003", 0, "172.29.0.2")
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
	writeIntentAutoScope(d.Assets(), task.ID, 0, []*db.Asset{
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
