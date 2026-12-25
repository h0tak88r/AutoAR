package server

import (
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	actool "github.com/Autumn-27/norma/tool"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/scopeguard"
)

// cve_lookup reads one fixed public address. Behind the scope guard nobody is asked to
// approve it: the agent would wait for minutes, and the approval would open that host to
// every command of the hunt. A block rule still stops it.
func TestCVELookupAsksNobodyBehindTheScopeGuard(t *testing.T) {
	g := newGateServer(t)
	on := true
	task := g.newTask(t, db.TaskCreateOptions{TargetGate: &on})
	id, err := strconv.ParseInt(task.ID, 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	var sent atomic.Int32
	recorder := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodConnect && r.Host == "raw.githubusercontent.com:443" {
			sent.Add(1)
		}
		w.WriteHeader(http.StatusBadGateway) // nothing leaves the test
	}))
	defer recorder.Close()
	g.m.interceptor.SetDerivedExemptions(func() []string { return []string{recorder.URL} })

	tools := agent.NewToolSet(nil, "worker")
	tools.SetProxy(recorder.URL, "")
	all := tools.WorkerTools()
	lookup := all[slices.IndexFunc(all, func(t actool.CoreTool) bool { return t.Name() == "cve_lookup" })]
	call := func() string {
		out, _ := callTool(t, lookup, gatedCtx(task, 300*time.Millisecond), `{"cve_id":"CVE-2025-23296"}`, nil)
		return out
	}
	waiting := func() int {
		t.Helper()
		open, err := g.m.pg.ListPendingIntercepts()
		if err != nil {
			t.Fatal(err)
		}
		n := 0
		for _, p := range open {
			if p.TaskID != nil && *p.TaskID == task.ID {
				n++
			}
		}
		return n
	}

	agent.SetNetworkGuard(&agent.NetworkGuard{})
	t.Cleanup(func() { agent.SetNetworkGuard(nil) })
	if out := call(); sent.Load() != 1 || waiting() != 0 {
		t.Errorf("behind the guard: %d requests, %d approvals open\n%s", sent.Load(), waiting(), out)
	}
	p, err := g.s.scopePolicy(scopeguard.Owner{TaskID: id}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := p.CheckName(t.Context(), "raw.githubusercontent.com", 443); err == nil || len(p.Approved) != 0 {
		t.Errorf("the lookup opened the host to the hunt's commands: %v, %v", err, p.Approved)
	}

	// Without the guard a person decides about it, as in the original.
	agent.SetNetworkGuard(nil)
	if out := call(); sent.Load() != 1 || waiting() != 1 || !strings.Contains(out, "TARGET_APPROVAL_PENDING") {
		t.Errorf("without the guard: %d requests, %d approvals open\n%s", sent.Load(), waiting(), out)
	}

	agent.SetNetworkGuard(&agent.NetworkGuard{})
	if code, out := g.do(t, "POST", "/api/tasks/"+task.ID+"/intercept-rules",
		`{"enabled":true,"action":"block","kind":"exact_domain","pattern":"raw.githubusercontent.com"}`); code >= 300 {
		t.Fatalf("rule: %d %v", code, out)
	}
	if out := call(); sent.Load() != 1 || !strings.Contains(out, "blocked by an asset rule") {
		t.Errorf("with a block rule: %d requests\n%s", sent.Load(), out)
	}
}
