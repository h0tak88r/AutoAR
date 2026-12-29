package sandbox

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func writeMCPInspect(w http.ResponseWriter, id string, labels map[string]string, limit int64) {
	_ = json.NewEncoder(w).Encode(map[string]any{
		"Id": id, "Config": map[string]any{"Labels": labels},
		"HostConfig": map[string]int64{"Memory": limit, "MemorySwap": limit},
	})
}

func TestMCPHeavyLimit(t *testing.T) {
	for _, tc := range []struct {
		profile        WorkerMemoryProfile
		override, want int64
	}{
		{"standard", 1024, 536870912}, {" HEAVY ", 1024, 1073741824}, {"heavy", 0, 536870912},
	} {
		f := &fakeDocker{execStream: mcpFrame(t, MCPResponse{})}
		created := make(chan [2]int64, 1)
		var labels atomic.Value
		b := newFakeDockerBackendWithConfig(t, DockerConfig{WorkerHeavyMemoryMiB: 6144}, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/containers/"+budgetID+"/json" {
				writeMCPInspect(w, budgetID, labels.Load().(map[string]string), tc.want)
				return
			}
			if r.URL.Path == "/containers/create" {
				var spec struct {
					Labels     map[string]string
					HostConfig struct{ Memory, MemorySwap int64 }
				}
				if err := json.NewDecoder(r.Body).Decode(&spec); err != nil {
					t.Error(err)
				}
				labels.Store(spec.Labels)
				created <- [2]int64{spec.HostConfig.Memory, spec.HostConfig.MemorySwap}
				fmt.Fprint(w, `{"Id":"`+budgetID+`"}`)
				return
			}
			f.ServeHTTP(w, r)
		}))
		task := seedMCP(t, b)
		if tc.profile != "standard" {
			task.workerMemoryProfile = "heavy"
		}
		p := b.cfg.MCPProfiles["fixture"]
		p.HeavyMemoryMiB = tc.override
		b.cfg.MCPProfiles["fixture"] = p
		task.mcps["fixture"].id = ""
		if _, err := b.MCP(t.Context(), "t1", MCPRequest{Method: "list", Server: "fixture", TimeoutMS: 2000, WorkerMemoryProfile: tc.profile}); err != nil {
			t.Fatal(err)
		}
		select {
		case got := <-created:
			if got != [2]int64{tc.want, tc.want} {
				t.Errorf("profile %q override %d: memory/swap=%v", tc.profile, tc.override, got)
			}
		default:
			t.Fatal("MCP was not created")
		}
	}
}

const budgetID = "1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef"
const budgetList = `[{"Id":"` + budgetID + `","Labels":{"artex.managed_by":"artex-runner","artex.component":"mcp"}}]`

// Fixed inspect response for the t1 fixture profile, independent of the create request.
const budgetInspect = `{"Id":"` + budgetID + `","Config":{"Labels":{"artex.managed_by":"artex-runner","artex.component":"mcp","artex.task":"t1","artex.mcp":"fixture","artex.mcp_config":"c87a5b82cf0221c4b144d45fb75bbc487bd14250b7ae62373126d8bf622373d9"}},"HostConfig":{"Memory":536870912,"MemorySwap":536870912}}`

func TestMCPVerifyBeforeStart(t *testing.T) {
	uncapped := strings.Replace(budgetInspect, `"Memory":536870912,"MemorySwap":536870912`, `"Memory":0,"MemorySwap":-1`, 1)
	for _, tt := range []struct {
		name, inspect         string
		conflict, failRemoval bool
		budget                int64
	}{
		{"uncapped", uncapped, false, false, 512},
		{"retry after conflict", uncapped, true, true, 512},
		{"no budget", uncapped, false, true, 0},
		{"swap", strings.Replace(budgetInspect, `"MemorySwap":536870912`, `"MemorySwap":-1`, 1), false, false, 512},
		{"identity", strings.Replace(budgetInspect, budgetID, strings.Repeat("f", 64), 1), false, false, 512},
		{"task", strings.Replace(budgetInspect, "t1", "t2", 1), false, false, 512},
		{"profile", strings.Replace(budgetInspect, "c87a5", "00000", 1), false, false, 512},
		{"unreadable", "{", false, false, 512},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var created, inspected, removed atomic.Int32
			f := &fakeDocker{}
			b := newFakeDockerBackendWithConfig(t, DockerConfig{MCPMemoryBudgetMiB: tt.budget}, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/containers/json":
					fmt.Fprint(w, "[]")
				case "/containers/create":
					if created.Add(1) == 1 && tt.conflict {
						w.WriteHeader(409)
						return
					}
					w.WriteHeader(201)
					fmt.Fprint(w, `{"Id":"`+budgetID+`","Warnings":["memory limit ignored"]}`)
				case "/containers/" + mcpContainerName("t1", "fixture") + "/json":
					w.WriteHeader(404)
				case "/containers/" + budgetID + "/json":
					inspected.Add(1)
					fmt.Fprint(w, tt.inspect)
				case "/containers/" + budgetID:
					if r.Method != http.MethodDelete {
						t.Error("expected DELETE")
					}
					if removed.Add(1) == 1 && tt.failRemoval {
						w.WriteHeader(500)
						return
					}
					w.WriteHeader(204)
				default:
					f.ServeHTTP(w, r)
				}
			}))
			task := seedMCP(t, b)
			m := &mcpContainer{}
			task.mcps["fixture"] = m
			_, err := b.ensureMCP(t.Context(), task, "fixture", m, b.cfg.MCPProfiles["fixture"], task.admissionSnapshot())
			if err == nil || inspected.Load() != 1 || removed.Load() != 1 || f.seen("POST /containers/") ||
				m.admitted || (m.id == budgetID) != tt.failRemoval {
				t.Fatalf("unverified MCP: err=%v inspected=%d removed=%d tracked=%q admitted=%v", err, inspected.Load(), removed.Load(), m.id, m.admitted)
			}
			if tt.failRemoval {
				if err := b.Kill(t.Context(), "t1"); err != nil || removed.Load() != 2 {
					t.Fatalf("stop did not retry removal: %v", err)
				}
			}
		})
	}
}

func TestMCPBudgetRejectsUncertainInventory(t *testing.T) {
	for _, tc := range []struct{ name, list, inspect string }{
		{"redirect", "", ""},
		{"duplicate memory", budgetList, strings.Replace(budgetInspect, `"Memory":`, `"Memory":1073741824,"Memory":`, 1)},
		{"folded memory", budgetList, strings.Replace(budgetInspect, `"Memory":`, `"memory":1073741824,"Memory":`, 1)},
		{"folded swap", budgetList, strings.Replace(budgetInspect, `"MemorySwap":`, `"memorySWAP":-1,"MemorySwap":`, 1)},
		{"missing labels", `[{"Id":"` + budgetID + `","Labels":{}}]`, ""},
		{"short ID", `[{"Id":"a","Labels":{"artex.managed_by":"artex-runner","artex.component":"mcp"}}]`, budgetInspect},
		{"different ID", budgetList, `{"Id":"other","Config":{"Labels":{"artex.managed_by":"artex-runner","artex.component":"mcp"}},"HostConfig":{"Memory":134217728}}`},
		{"wrong component", budgetList, `{"Id":"` + budgetID + `","Config":{"Labels":{"artex.managed_by":"artex-runner","artex.component":"worker"}},"HostConfig":{"Memory":134217728}}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := newFakeDockerBackendWithConfig(t, DockerConfig{MCPMemoryBudgetMiB: 1024}, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/containers/json":
					if tc.list == "" {
						http.Redirect(w, r, "/empty", http.StatusFound)
						return
					}
					fmt.Fprint(w, tc.list)
				case "/empty":
					t.Error("followed a redirected inventory request")
					fmt.Fprint(w, "[]")
				default:
					fmt.Fprint(w, tc.inspect)
				}
			}))
			if fits, _, err := b.mcpMemoryFits(t.Context(), "", 536870912); err == nil || fits {
				t.Fatalf("admitted with uncertain inventory: fits=%t err=%v", fits, err)
			}
		})
	}
}

func TestMCPBudgetTaskLockHandoff(t *testing.T) {
	f := &fakeDocker{execStream: mcpFrame(t, MCPResponse{})}
	listed, release := make(chan struct{}), make(chan struct{})
	var first atomic.Bool
	b := newFakeDockerBackendWithConfig(t, DockerConfig{MCPMemoryBudgetMiB: 1024}, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/containers/json":
			if !first.Swap(true) {
				close(listed)
				select {
				case <-release:
				case <-r.Context().Done():
					return
				}
			}
			fmt.Fprint(w, "[]")
		case "/containers/" + budgetID + "/json":
			fmt.Fprint(w, strings.Replace(budgetInspect, "t1", "t2", 1))
		case "/containers/create":
			fmt.Fprint(w, `{"Id":"`+budgetID+`"}`)
		default:
			f.ServeHTTP(w, r)
		}
	}))
	task := seedMCP(t, b)
	task.mcps = nil
	other := seedTask(b, "t2", "worker-2", "proxy-2", "artex-task-t2")
	other.scopeHash = scopeFingerprint(nil, nil, nil)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		_, err := b.MCP(ctx, "t1", MCPRequest{Server: "fixture", Method: "list", TimeoutMS: 5000})
		done <- err
	}()
	select {
	case <-listed:
	case <-time.After(3 * time.Second):
		t.Fatal("missing inventory check")
	}
	// Simulate another operation on t1 taking the task lock during the check.
	task.cleanupMu.Lock()
	defer task.cleanupMu.Unlock()
	close(release)
	if _, err := b.MCP(t.Context(), "t2", MCPRequest{Server: "fixture", Method: "list", TimeoutMS: 1000}); err != nil {
		t.Errorf("unrelated task blocked on t1: %v", err)
	}
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Errorf("unexpected handoff result: %v", err)
		}
	case <-time.After(time.Second):
		t.Error("cancellation waited for the task lock")
	}
}

func TestMCPBudgetWaiting(t *testing.T) {
	for _, stop := range []string{"cancel", "pause"} {
		t.Run(stop, func(t *testing.T) {
			f := &fakeDocker{}
			checked := make(chan struct{}, 1)
			b := newFakeDockerBackendWithConfig(t, DockerConfig{MCPMemoryBudgetMiB: 768}, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/containers/json":
					fmt.Fprint(w, budgetList)
				case "/containers/" + budgetID + "/json":
					fmt.Fprint(w, budgetInspect)
					checked <- struct{}{}
				default:
					f.ServeHTTP(w, r)
				}
			}))
			task := seedMCP(t, b)
			task.mcps = nil
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			done := make(chan error, 1)
			go func() {
				_, err := b.MCP(ctx, "t1", MCPRequest{Method: "list", Server: "fixture", TimeoutMS: 5000})
				done <- err
			}()
			select {
			case <-checked:
			case <-time.After(3 * time.Second):
				t.Fatal("missing inventory check")
			}
			want := context.Canceled
			if stop == "pause" {
				want = ErrNotFound
				if err := b.Kill(t.Context(), "t1"); err != nil {
					t.Fatal(err)
				}
			} else {
				cancel()
			}
			if err := <-done; !errors.Is(err, want) || f.seen("POST /containers/create") || f.seen("DELETE /containers/"+budgetID) {
				t.Fatalf("queued call after %s: %v", stop, err)
			}
		})
	}
}

// Race two cold starts against one slot. Completing a call does not release
// the session. Failed cleanup must not admit a waiter either.
func TestMCPBudgetConcurrentStarts(t *testing.T) {
	f := &fakeDocker{execStream: mcpFrame(t, MCPResponse{})}
	var live, fail, verifying atomic.Bool
	var labels atomic.Value
	checked := make(chan struct{}, 4)
	b := newFakeDockerBackendWithConfig(t, DockerConfig{MCPMemoryBudgetMiB: 512}, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/containers/json":
			if live.Load() {
				fmt.Fprint(w, budgetList)
			} else {
				fmt.Fprint(w, "[]")
			}
		case "/containers/" + budgetID + "/json":
			writeMCPInspect(w, budgetID, labels.Load().(map[string]string), 536870912)
			if !verifying.Swap(false) {
				checked <- struct{}{}
			}
		case "/containers/create":
			var spec struct{ Labels map[string]string }
			if err := json.NewDecoder(r.Body).Decode(&spec); err != nil {
				t.Error(err)
			}
			labels.Store(spec.Labels)
			verifying.Store(true)
			if live.Swap(true) {
				t.Error("two MCP containers admitted")
			}
			fmt.Fprint(w, `{"Id":"`+budgetID+`"}`)
		case "/containers/" + budgetID:
			if fail.Load() {
				w.WriteHeader(500)
				return
			}
			live.Store(false)
			w.WriteHeader(204)
		default:
			f.ServeHTTP(w, r)
		}
	}))
	first := seedMCP(t, b)
	first.mcps = nil
	second := seedTask(b, "t2", "worker-2", "proxy-2", "artex-task-t2")
	second.scopeHash = scopeFingerprint(nil, nil, nil)
	done := make(chan string, 2)
	for _, id := range []string{"t1", "t2"} {
		go func() {
			if _, err := b.MCP(t.Context(), id, MCPRequest{Method: "call", Server: "fixture", TimeoutMS: 5000}); err != nil {
				t.Errorf("%s: %v", id, err)
			}
			done <- id
		}()
	}
	select {
	case <-checked:
	case <-time.After(3 * time.Second):
		t.Fatal("second request did not check capacity")
	}
	owner := <-done
	fail.Store(true)
	if err := b.Delete(t.Context(), owner); err == nil {
		t.Fatal("failed removal reported success")
	}
	select {
	case <-checked:
	case <-done:
		t.Fatal("unconfirmed delete freed memory")
	case <-time.After(3 * time.Second):
		t.Fatal("waiter did not recheck inventory")
	}
	fail.Store(false)
	if err := b.Delete(t.Context(), owner); err != nil {
		t.Fatal(err)
	}
	if id := <-done; id == owner || !live.Load() {
		t.Fatal("waiter did not start")
	}
}

func TestMCPRecoveredWithoutBudgetVerifiesLimit(t *testing.T) {
	f := &fakeDocker{execStream: mcpFrame(t, MCPResponse{})}
	var fixed atomic.Bool
	b := newFakeDockerBackend(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/containers/"+budgetID+"/json" {
			if fixed.Load() {
				fmt.Fprint(w, budgetInspect)
			} else {
				fmt.Fprint(w, strings.Replace(budgetInspect, `"Memory":536870912`, `"Memory":0`, 1))
			}
			return
		}
		f.ServeHTTP(w, r)
	}))
	m := seedMCP(t, b).mcps["fixture"]
	m.id, m.admitted = budgetID, false
	req := MCPRequest{Method: "list", Server: "fixture", TimeoutMS: 2000}
	if _, err := b.MCP(t.Context(), "t1", req); err == nil || f.seen("POST /containers/"+budgetID) || m.admitted {
		t.Fatal("reused an uncapped session after restart")
	}
	fixed.Store(true)
	if _, err := b.MCP(t.Context(), "t1", req); err != nil || !f.seen("POST /containers/"+budgetID+"/exec") {
		t.Fatalf("valid session did not recover: %v", err)
	}
}

func TestMCPBudgetRecoveredSession(t *testing.T) {
	f := &fakeDocker{execStream: mcpFrame(t, MCPResponse{})}
	var unknown, rejectRemoval, created atomic.Bool
	var labels atomic.Value
	replacement := strings.Repeat("b", 64)
	unknown.Store(true)
	b := newFakeDockerBackendWithConfig(t, DockerConfig{MCPMemoryBudgetMiB: 512}, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/containers/json":
			fmt.Fprint(w, budgetList)
		case "/containers/create":
			created.Store(true)
			var spec struct{ Labels map[string]string }
			if err := json.NewDecoder(r.Body).Decode(&spec); err != nil {
				t.Error(err)
			}
			labels.Store(spec.Labels)
			fmt.Fprint(w, `{"Id":"`+replacement+`"}`)
		case "/containers/" + replacement + "/json":
			writeMCPInspect(w, replacement, labels.Load().(map[string]string), 268435456)
		case "/containers/" + budgetID:
			if r.Method == http.MethodDelete && rejectRemoval.Load() {
				w.WriteHeader(http.StatusInternalServerError)
				return
			}
			f.ServeHTTP(w, r)
		case "/containers/" + budgetID + "/json":
			if unknown.Load() {
				fmt.Fprint(w, `{"HostConfig":{}}`)
				return
			}
			fmt.Fprint(w, budgetInspect)
		default:
			f.ServeHTTP(w, r)
		}
	}))
	seedMCP(t, b).mcps["fixture"].id = budgetID
	req := MCPRequest{Method: "list", Server: "fixture", TimeoutMS: 2000}
	if _, err := b.MCP(t.Context(), "t1", req); err == nil || f.seen("POST /containers/"+budgetID+"/start") || f.seen("DELETE /containers/"+budgetID) {
		t.Fatalf("unknown limit should leave the recovered MCP untouched, got %v", err)
	}
	unknown.Store(false)
	if _, err := b.MCP(t.Context(), "t1", req); err != nil || !f.seen("POST /containers/"+budgetID+"/exec") || created.Load() {
		t.Fatalf("recovered MCP should fit exactly once, got %v", err)
	}

	// Shrinking a resident session frees space only after confirmed removal.
	p := b.cfg.MCPProfiles["fixture"]
	p.MemoryMiB = 256
	b.cfg.MCPProfiles["fixture"] = p
	changed := b.mcpChanged
	rejectRemoval.Store(true)
	if _, err := b.MCP(t.Context(), "t1", req); err == nil || b.mcpChanged != changed || created.Load() {
		t.Fatal("failed replacement signalled free capacity")
	}
	rejectRemoval.Store(false)
	if _, err := b.MCP(t.Context(), "t1", req); err != nil || !created.Load() || !f.seen("POST /containers/"+replacement+"/exec") {
		t.Fatalf("expected execution on the smaller replacement: %v", err)
	}
	select {
	case <-changed:
	default:
		t.Fatal("replacement did not wake budget waiters")
	}
}

func TestMCPQueuedCallRejectsReplacedProxy(t *testing.T) {
	f := &fakeDocker{}
	b := newFakeDockerBackend(t, f)
	tc := seedMCP(t, b)
	var admitted taskAdmission
	if _, err := b.ensureTaskStateCaptureAdmitted(t.Context(), tc, nil, nil, nil, nil, nil, WorkerMemoryProfileStandard, &admitted); err != nil {
		t.Fatal(err)
	}
	// A different request installed a new proxy while this call waited for the session.
	tc.proxyID = "proxy-2"
	m := tc.mcps["fixture"]
	if _, err := b.ensureMCP(t.Context(), tc, "fixture", m, b.cfg.MCPProfiles["fixture"], admitted); !errors.Is(err, ErrNotFound) || f.seen("POST /containers/mcp-1/start") {
		t.Fatalf("stale proxy admission reused the MCP session: %v", err)
	}
}

func TestMCPBudgetLostCreate(t *testing.T) {
	f := &fakeDocker{execStream: mcpFrame(t, MCPResponse{})}
	var live, lost, unavailable atomic.Bool
	b := newFakeDockerBackendWithConfig(t, DockerConfig{MCPMemoryBudgetMiB: 512}, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/containers/json":
			if live.Load() {
				fmt.Fprint(w, budgetList)
			} else {
				fmt.Fprint(w, "[]")
			}
		case "/containers/create":
			if live.Swap(true) {
				t.Error("old container not removed before replacement")
			}
			w.WriteHeader(201)
			if !lost.Swap(true) {
				unavailable.Store(true)
				fmt.Fprint(w, `{"Id":`)
				return
			}
			fmt.Fprint(w, `{"Id":"`+budgetID+`"}`)
		case "/containers/" + mcpContainerName("t1", "fixture") + "/json":
			if unavailable.Load() {
				w.WriteHeader(503)
				return
			}
			fmt.Fprint(w, `{"Id":"`+budgetID+`","Config":{"Labels":{"artex.managed_by":"artex-runner","artex.task":"t1","artex.component":"mcp","artex.mcp":"fixture"}}}`)
		case "/containers/" + budgetID + "/json":
			fmt.Fprint(w, budgetInspect)
		case "/containers/" + budgetID:
			if r.Method == http.MethodDelete {
				live.Store(false)
				w.WriteHeader(204)
				return
			}
			f.ServeHTTP(w, r)
		default:
			f.ServeHTTP(w, r)
		}
	}))
	seedMCP(t, b).mcps = nil
	req := MCPRequest{Method: "list", Server: "fixture", TimeoutMS: 1500}
	if _, err := b.MCP(t.Context(), "t1", req); err == nil || !live.Load() {
		t.Fatal("expected lost create response with a resident container")
	}
	if err := b.Kill(t.Context(), "t1"); err == nil {
		t.Error("Kill confirmed cleanup without locating the container")
	}
	unavailable.Store(false)
	if _, err := b.MCP(t.Context(), "t1", req); err != nil {
		t.Fatalf("session blocked by its own memory reservation: %v", err)
	}
	if err := b.Kill(t.Context(), "t1"); err != nil || live.Load() {
		t.Fatalf("cleanup after recovery: %v", err)
	}
}

// A request received while the stop owns the task lock must not mistake the
// post-sweep worker for an admission to run again.
func TestHeavyWorkerQueuedDuringKill(t *testing.T) {
	f := &fakeDocker{execStream: mcpFrame(t, MCPResponse{})}
	sweeping, release := make(chan struct{}), make(chan struct{})
	var first atomic.Bool
	b := newFakeDockerBackendWithConfig(t, DockerConfig{WorkerHeavyMemoryMiB: 6144}, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/containers/worker-1/exec" && !first.Swap(true) {
			close(sweeping)
			select {
			case <-release:
			case <-r.Context().Done():
				return
			}
		}
		f.ServeHTTP(w, r)
	}))
	tc := seedMCP(t, b)
	tc.workerMemoryProfile = "heavy"
	tc.mcps = nil
	stopped := make(chan error, 1)
	go func() { stopped <- b.Kill(t.Context(), "t1") }()
	select {
	case <-sweeping:
	case <-time.After(3 * time.Second):
		t.Fatal("worker sweep did not start")
	}
	req := ExecRequest{Argv: []string{"true"}, TimeoutMS: 1000, WorkerMemoryProfile: "heavy"}
	exec, call := make(chan error, 1), make(chan error, 1)
	go func() { _, err := b.Exec(t.Context(), "t1", req); exec <- err }()
	go func() {
		_, err := b.MCP(t.Context(), "t1", MCPRequest{Server: "fixture", Method: "list", TimeoutMS: 2000, WorkerMemoryProfile: "heavy"})
		call <- err
	}()
	for op, done := range map[string]<-chan error{"Exec": exec, "MCP": call} {
		select {
		case err := <-done:
			if !errors.Is(err, ErrNotFound) {
				t.Errorf("%s during stop: %v", op, err)
			}
		case <-time.After(500 * time.Millisecond):
			t.Errorf("%s queued to start after the sweep", op)
		}
	}
	close(release)
	if err := <-stopped; err != nil {
		t.Fatal(err)
	}
	if f.seen("POST /containers/worker-1/start") || f.seen("POST /containers/create") {
		t.Fatal("old request restarted a stopped task")
	}
	if _, err := b.Exec(t.Context(), "t1", req); err != nil {
		t.Fatalf("new request after stop: %v", err)
	}
}

// Docker can accept the POST before cancellation and publish the container
// after the first inspection. Both admission and cleanup must account for it.
func TestMCPBudgetLateCreate(t *testing.T) {
	for _, action := range []string{"retry", "kill"} {
		t.Run(action, func(t *testing.T) {
			f := &fakeDocker{execStream: mcpFrame(t, MCPResponse{})}
			var live, started atomic.Bool
			accepted, release, committed := make(chan struct{}), make(chan struct{}), make(chan struct{})
			b := newFakeDockerBackendWithConfig(t, DockerConfig{MCPMemoryBudgetMiB: 512}, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/containers/create":
					if !started.Swap(true) {
						var spec struct{ HostConfig struct{ Memory int64 } }
						if json.NewDecoder(r.Body).Decode(&spec) != nil || spec.HostConfig.Memory != 536870912 {
							t.Error("unexpected create request")
						}
						close(accepted)
						<-release
						live.Store(true)
						close(committed)
					} else if live.Swap(true) {
						t.Error("created a replacement before removing the late container")
					}
					fmt.Fprint(w, `{"Id":"`+budgetID+`"}`)
				case "/containers/json":
					if live.Load() {
						fmt.Fprint(w, budgetList)
					} else {
						fmt.Fprint(w, "[]")
					}
				case "/containers/" + mcpContainerName("t1", "fixture") + "/json":
					if !live.Load() {
						http.NotFound(w, r)
						return
					}
					fmt.Fprint(w, `{"Id":"`+budgetID+`","Config":{"Labels":{"artex.managed_by":"artex-runner","artex.task":"t1","artex.component":"mcp","artex.mcp":"fixture"}}}`)
				case "/containers/" + budgetID + "/json":
					fmt.Fprint(w, budgetInspect)
				case "/containers/" + budgetID:
					live.Store(false)
					w.WriteHeader(http.StatusNoContent)
				default:
					f.ServeHTTP(w, r)
				}
			}))
			seedMCP(t, b).mcps = nil
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			req := MCPRequest{Server: "fixture", Method: "list", TimeoutMS: 500}
			done := make(chan error, 1)
			go func() { _, err := b.MCP(ctx, "t1", req); done <- err }()
			select {
			case <-accepted:
			case <-time.After(3 * time.Second):
				close(release)
				t.Fatal("missing create")
			}
			cancel()
			select {
			case err := <-done:
				if !errors.Is(err, context.Canceled) {
					t.Errorf("create cancellation: %v", err)
				}
			case <-time.After(time.Second):
				close(release)
				t.Fatal("waited for Docker to finish creating the container")
			}
			if fits, _, err := b.mcpMemoryFits(t.Context(), "", 536870912); err != nil || fits {
				t.Errorf("pending creation freed the budget: fits=%v err=%v", fits, err)
			}
			if err := b.Kill(t.Context(), "t1"); err == nil {
				t.Error("stop confirmed absence before create settled")
			}
			close(release)
			<-committed
			if action == "retry" {
				if _, err := b.MCP(t.Context(), "t1", req); err != nil {
					t.Errorf("session blocked on its own container: %v", err)
				}
			}
			if err := b.Kill(t.Context(), "t1"); err != nil || live.Load() {
				t.Errorf("late container survived stop: err=%v live=%t", err, live.Load())
			}
			if fits, _, err := b.mcpMemoryFits(t.Context(), "", 536870912); err != nil || !fits {
				t.Errorf("cleanup leaked budget: fits=%v err=%v", fits, err)
			}
		})
	}
}

func TestMCPBudgetPendingReservation(t *testing.T) {
	f := &fakeDocker{}
	var live, truncated atomic.Bool
	b := newFakeDockerBackendWithConfig(t, DockerConfig{MCPMemoryBudgetMiB: 1024}, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/containers/json":
			if live.Load() {
				fmt.Fprint(w, budgetList)
			} else {
				fmt.Fprint(w, "[]")
			}
		case "/containers/" + budgetID + "/json":
			fmt.Fprint(w, `{"Id":"`+budgetID+`","Config":{"Labels":{"artex.managed_by":"artex-runner","artex.task":"t1","artex.component":"mcp","artex.mcp":"fixture"}},"HostConfig":{"Memory":536870912}}`)
		case "/containers/create":
			if truncated.Load() {
				fmt.Fprint(w, `{"Id":`)
				return
			}
			http.Error(w, "invalid image", http.StatusBadRequest)
		default:
			f.ServeHTTP(w, r)
		}
	}))
	seedMCP(t, b).mcps["fixture"].id = ""
	key := mcpContainerName("t1", "fixture")
	check := func(want int64, fits bool) {
		t.Helper()
		if got, _, err := b.mcpMemoryFits(t.Context(), "", want); err != nil || got != fits {
			t.Fatalf("requested %d bytes, fits=%v want=%v err=%v", want, got, fits, err)
		}
	}
	req := MCPRequest{Server: "fixture", Method: "list", TimeoutMS: 1000}
	if _, err := b.MCP(t.Context(), "t1", req); err == nil {
		t.Fatal("accepted rejected container creation")
	}
	check(1073741824, true)
	// An unconfirmed POST holds just its own 512 MiB. Once visible, it
	// must not be counted both as a pending and a resident container.
	truncated.Store(true)
	if _, err := b.MCP(t.Context(), "t1", req); err == nil {
		t.Fatal("accepted truncated create response")
	}
	check(536870912, true)
	check(805306368, false)
	live.Store(true)
	check(536870912, true)
	check(805306368, false)
	// Advance the reservation past its deadline without waiting for a
	// wall-clock timeout. A fresh 404 now allows stop to finish.
	live.Store(false)
	pending := b.mcpPending[key]
	pending.until = time.Now().Add(-time.Second)
	b.mcpPending[key] = pending
	check(1073741824, true)
	if err := b.Kill(t.Context(), "t1"); err != nil || len(b.mcpPending) != 0 {
		t.Fatalf("uncommitted creation survived cleanup: err=%v pending=%d", err, len(b.mcpPending))
	}
}
