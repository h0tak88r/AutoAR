//go:build unix

package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/traffic"
	"github.com/Autumn-27/norma/llm"
	actool "github.com/Autumn-27/norma/tool"
)

func needPython(t *testing.T) {
	t.Helper()
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("python3 unavailable")
	}
}

// pyExecRun runs one worker of the task that makes a py_exec call for each code,
// and returns the id of its intent and the results.
func pyExecRun(t *testing.T, g *gateServer, task *Task, codes ...string) (int64, []string) {
	t.Helper()
	p := &toolScript{results: make(chan string, len(codes))}
	for _, code := range codes {
		in, err := json.Marshal(map[string]string{"code": code})
		if err != nil {
			t.Fatal(err)
		}
		p.calls = append(p.calls, scriptedCall{tool: "py_exec", input: string(in)})
	}
	if _, err := task.Store.AddIntent(map[string]any{"summary": "run Python"}, 1, nil, "planner"); err != nil {
		t.Fatal(err)
	}
	intent, token, claimedAt := g.s.engine.claimNext(task, "work#1")
	if intent == nil {
		t.Fatal("no intent claimed")
	}
	worker := agent.NewWorker(p, "test-model", g.m.dir, nil, 0, 8)
	worker.SetProxy(g.m.ProxyAddr(), g.m.ProxyCACert())
	g.s.engine.runIntent(context.Background(), task, "work#1", worker, intent, token, claimedAt, "", "")
	out := make([]string, len(codes))
	for i := range out {
		out[i] = p.next(t)
	}
	return intent.ID, out
}

func pyExecPID(t *testing.T, g *gateServer, task *Task) int {
	t.Helper()
	_, res := pyExecRun(t, g, task, "import os; print('pid', os.getpid())")
	_, pidText, _ := strings.Cut(res[0], "pid ")
	pid, err := strconv.Atoi(strings.SplitN(pidText, "\n", 2)[0])
	if err != nil {
		t.Fatalf("no pid in %q", res)
	}
	return pid
}

// An interpreter outlives the worker that started it and no longer than the task
// runs.
func TestPyExecLivesAsLongAsTheTaskRuns(t *testing.T) {
	needPython(t)
	g := newGateServer(t)
	for _, tc := range []struct {
		how    string
		end    func(*Task)
		resume func(*Task)
	}{
		{"pause", func(task *Task) { g.s.engine.Pause(task.ID, agent.AbortPausedByUser) }, g.s.engine.Resume},
		{"cancelled without a kill", func(task *Task) { g.s.engine.cancelExec(task.ID, agent.AbortPausedByUser) }, func(*Task) {}},
		{"terminal status", func(task *Task) {
			if err := g.m.SetTaskStatus(task.ID, "done"); err != nil {
				t.Fatal(err)
			}
		}, func(task *Task) {
			if err := g.m.SetTaskStatus(task.ID, "running"); err != nil {
				t.Fatal(err)
			}
		}},
		{"stop", func(task *Task) { g.s.engine.StopTask(task.ID) }, nil},
	} {
		t.Run(tc.how, func(t *testing.T) {
			task := g.newTask(t, db.TaskCreateOptions{})
			t.Cleanup(func() { agent.ClosePyExecSessions(task.ID) })
			pid := pyExecPID(t, g, task)
			if again := pyExecPID(t, g, task); again != pid {
				t.Fatalf("the next worker got interpreter %d, want %d", again, pid)
			}
			if err := syscall.Kill(pid, 0); err != nil {
				t.Fatalf("the interpreter ended with its worker: %v", err)
			}
			tc.end(task)
			assertAllPIDsDeadWithin(t, []int{pid}, 5*time.Second)
			if tc.resume == nil {
				return
			}
			tc.resume(task)
			if again := pyExecPID(t, g, task); again == pid {
				t.Fatal("the resumed task got the old interpreter")
			}
		})
	}
}

// Each call is recorded for the task and its own intent, also when it uses a client
// that a call of another intent made.
func TestPyExecTrafficBelongsToTheCallingIntent(t *testing.T) {
	needPython(t)
	addr := recordingProxyTestAddr(t)
	g := newGateServerWithProxy(t, addr)
	t.Cleanup(g.m.Enrich().Close)
	if _, err := g.m.SetTrafficEnabled(true); err != nil {
		t.Fatal(err)
	}
	waitUntil(t, "recording proxy", func() bool {
		conn, err := net.DialTimeout("tcp", addr, 100*time.Millisecond)
		if err == nil {
			_ = conn.Close()
		}
		return err == nil
	})
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.SetCookie(w, &http.Cookie{Name: "sid", Value: "1"})
		fmt.Fprintf(w, "cookie=%s", r.Header.Get("Cookie"))
	}))
	t.Cleanup(target.Close)
	var mu sync.Mutex
	seen := map[string]int64{}
	g.m.Traffic().SetObserver(func(o traffic.Observed) {
		mu.Lock()
		defer mu.Unlock()
		seen[o.TaskID+strings.TrimPrefix(o.URL, target.URL)] = o.IntentID
	})
	task := g.newTask(t, db.TaskCreateOptions{})
	t.Cleanup(func() { agent.ClosePyExecSessions(task.ID) })

	// Without -I requests is also found where it is installed for the user only.
	agent.SetPyExecCommand(func(_ context.Context, args []string) (string, []string, error) {
		return "python3", slices.DeleteFunc(slices.Clone(args), func(a string) bool { return a == "-I" }), nil
	})
	hasRequests := exec.Command("python3", "-c", "import requests").Run() == nil
	t.Logf("requests is installed: %v", hasRequests)
	use := func(n int) string {
		code := fmt.Sprintf("base = %q\nprint(urllib.request.urlopen(base + '/open%d').read())\nprint(opener.open(base + '/kept%d').read())\n", target.URL, n, n)
		if hasRequests {
			code += fmt.Sprintf("print(http.get(base + '/session%d').text)\n", n)
		}
		return code
	}
	id1, first := pyExecRun(t, g, task, "import urllib.request, http.cookiejar as jar\nopener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar.CookieJar()))", use(1))
	id2, second := pyExecRun(t, g, task, use(2))
	if strings.Contains(first[1], "[error]") || strings.Count(second[0], "cookie=sid=1") < 1 {
		t.Fatalf("results: %q %q", first, second)
	}
	paths := []string{"/open", "/kept"}
	if hasRequests {
		paths = append(paths, "/session")
	}
	waitUntil(t, "the exchanges", func() bool { mu.Lock(); defer mu.Unlock(); return len(seen) >= 2*len(paths) })
	mu.Lock()
	defer mu.Unlock()
	for _, path := range paths {
		for i, id := range []int64{id1, id2} {
			if got := seen[fmt.Sprintf("%s%s%d", task.ID, path, i+1)]; got != id {
				t.Errorf("%s%d is recorded for intent %d, want %d (all: %v)", path, i+1, got, id, seen)
			}
		}
	}
}

// The model of a worker sees the tool, unless the deployment or an operator switched
// it off.
func TestPyExecIsOfferedToTheModelUnlessOff(t *testing.T) {
	g := newGateServer(t)
	t.Cleanup(func() { g.do(t, "POST", "/api/tools/py_exec/reset", "") })
	for _, tc := range []struct {
		env, row string
		want     bool
	}{
		{"", "", true},
		{"off", "", false},
		{"", `{"agents":["worker"],"enabled":false}`, false},
		{"", `{"agents":["planner"],"enabled":true}`, false},
		{"", `{"agents":["worker"],"enabled":true}`, true},
	} {
		t.Setenv(agent.PyExecEnv, tc.env)
		if tc.row != "" {
			if code, out := g.do(t, "PUT", "/api/tools/py_exec", tc.row); code != 200 {
				t.Fatalf("PUT /api/tools/py_exec: %d %v", code, out)
			}
		}
		task := g.newTask(t, db.TaskCreateOptions{})
		offered := map[string]bool{}
		p := &planningLoopProvider{response: func(_ int, req llm.CompletionRequest) (llm.Message, string, error) {
			for _, tool := range req.Tools {
				offered[tool.Name] = true
			}
			return planningText("done"), "end_turn", nil
		}}
		if _, err := task.Store.AddIntent(map[string]any{"summary": "look"}, 1, nil, "planner"); err != nil {
			t.Fatal(err)
		}
		intent, token, claimedAt := g.s.engine.claimNext(task, "work#1")
		if intent == nil {
			t.Fatal("no intent claimed")
		}
		worker := agent.NewWorker(p, "test-model", g.m.dir, nil, 0, 8)
		worker.SetNonStreaming(func() bool { return true })
		g.s.engine.runIntent(context.Background(), task, "work#1", worker, intent, token, claimedAt, "", "")
		if !offered["Bash"] || offered["py_exec"] != tc.want {
			t.Errorf("%+v: Bash %v, py_exec %v", tc, offered["Bash"], offered["py_exec"])
		}
	}
}

// The catalog must not bring back a tool that the worker dropped. Its row stays
// for the day it is switched on again.
func TestPyExecOffIsNotBroughtBackByTheCatalog(t *testing.T) {
	pg := openToolsPG(t)
	wireTestToolCatalog(t, pg)
	base := slices.DeleteFunc(agent.NewToolSet(nil, "").WorkerTools(), func(tool actool.CoreTool) bool { return tool.Name() == "py_exec" })
	resolved := names(agent.ToolResolve()(t.Context(), "worker", base))
	if resolved["py_exec"] != nil {
		t.Error("the catalog brought py_exec back")
	}
	if resolved["record_fact"] == nil {
		t.Error("control: the worker tools are gone")
	}
	tools, err := pg.ListTools()
	if err != nil {
		t.Fatal(err)
	}
	if !slices.ContainsFunc(tools, func(tool *db.Tool) bool { return tool.Key == "py_exec" }) {
		t.Error("py_exec has no row in the catalog")
	}
}
