package sandbox

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestMCPProfilesAreAdministratorConfiguration(t *testing.T) {
	for _, raw := range []string{
		`{"rea":{"image":"tools:local","command":"/usr/bin/rea","memory_mib":4096}}`,
		`{"rea":{"image":"tools:local","command":"rea","memory_mib":4096}}`,
		`{"rea":{"image":"tools:local","command":"/usr/bin/rea","memory_mib":0}}`,
		`{"rea":{"image":"tools:local","command":"/usr/bin/rea","memory_mib":4096,"privileged":true}}`,
		`{"rea":{"image":"tools:local","command":"/usr/bin/rea","memory_mib":4096,"env":{"ARTEX_RUNNER_TOKEN":"do-not-forward"}}}`,
		`{} {}`,
	} {
		p := filepath.Join(t.TempDir(), "profiles.json")
		if err := os.WriteFile(p, []byte(raw), 0600); err != nil {
			t.Fatal(err)
		}
		_, err := LoadMCPProfiles(p)
		wantOK := raw == `{"rea":{"image":"tools:local","command":"/usr/bin/rea","memory_mib":4096}}`
		if (err == nil) != wantOK {
			t.Fatalf("load %s: %v", raw, err)
		}
	}
}

// An administrator-owned profile may set WGETRC for its MCP server; the
// capture restriction that reserves WGETRC applies to task exec env, and
// refusing the profile would stop unrelated profiles in the same file from
// loading.
func TestMCPProfileEnvAllowsWgetRC(t *testing.T) {
	p := filepath.Join(t.TempDir(), "profiles.json")
	raw := `{"rea":{"image":"tools:local","command":"/usr/bin/rea","memory_mib":4096,"env":{"WGETRC":"/opt/mcp/wgetrc"}}}`
	if err := os.WriteFile(p, []byte(raw), 0600); err != nil {
		t.Fatal(err)
	}
	profiles, err := LoadMCPProfiles(p)
	if err != nil {
		t.Fatalf("profile with WGETRC refused: %v", err)
	}
	if got := profiles["rea"].Env["WGETRC"]; got != "/opt/mcp/wgetrc" {
		t.Fatalf("profile WGETRC = %q", got)
	}
}

func TestMCPRouteRejectsRuntimeOverrides(t *testing.T) {
	b := NewDockerBackend(DockerConfig{})
	rs, _ := NewRunnerServer("token", "test", b)
	base := `{"server":"rea","method":"list","timeout_ms":1000`
	for _, extra := range []string{`,"image":"attacker:latest"`, `,"command":"/bin/sh"`, `,"env":{"PATH":"/workspace"}`, `,"mounts":["/:/host"]`, `,"memory_mib":32768`, `,"heavy_memory_mib":32768`} {
		r := httptest.NewRequest("POST", "/v1/tasks/task/mcp", strings.NewReader(base+extra+`}`))
		r.Header.Set("Authorization", "Bearer token")
		w := httptest.NewRecorder()
		rs.Handler().ServeHTTP(w, r)
		if w.Code != 400 {
			t.Fatalf("override accepted: %s (%d)", extra, w.Code)
		}
	}
	r := httptest.NewRequest("POST", "/v1/tasks/task/mcp", strings.NewReader(base+`}`))
	w := httptest.NewRecorder()
	rs.Handler().ServeHTTP(w, r)
	if w.Code != 401 {
		t.Fatal("unauthenticated MCP accepted")
	}
	if _, err := b.MCP(t.Context(), "task", MCPRequest{Server: "unconfigured"}); !errors.Is(err, ErrBadRequest) {
		t.Fatalf("missing profile: %v", err)
	}
}

func mcpFrame(t *testing.T, v any) []byte {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	buf.Write([]byte{1, 0, 0, 0})
	_ = binary.Write(&buf, binary.BigEndian, uint32(len(raw)))
	buf.Write(raw)
	return buf.Bytes()
}

func seedMCP(t *testing.T, b *DockerBackend) *taskContainers {
	t.Helper()
	p := MCPProfile{Image: "test:local", Command: "/usr/bin/python3", MemoryMiB: 512}
	b.cfg.MCPProfiles = map[string]MCPProfile{"fixture": p}
	raw, _ := json.Marshal(p)
	tc := seedTask(b, "t1", "worker-1", "proxy-1", "artex-task-t1")
	tc.scopeHash = scopeFingerprint(nil, nil, nil)
	tc.mcps = map[string]*mcpContainer{"fixture": {id: "mcp-1", fingerprint: fmtMCPHash(raw), admitted: b.cfg.MCPMemoryBudgetMiB == 0}}
	return tc
}

func fmtMCPHash(raw []byte) string { return fmt.Sprintf("%x", sha256.Sum256(raw)) }

func TestMCPResetRemovesOnlyMCP(t *testing.T) {
	f := &fakeDocker{execStream: mcpFrame(t, MCPResponse{Error: "child failed", Reset: true})}
	b := newFakeDockerBackend(t, f)
	tc := seedMCP(t, b)
	out, err := b.MCP(t.Context(), "t1", MCPRequest{Server: "fixture", Method: "call", TimeoutMS: 1000})
	if err != nil || !out.Reset {
		t.Fatalf("reset=%+v %v", out, err)
	}
	if !f.seen("DELETE /containers/mcp-1") || f.seen("DELETE /containers/worker-1") || tc.workerID != "worker-1" {
		t.Fatal("MCP failure disturbed Bash or left MCP running")
	}
}

func TestMCPQueuedTimeoutPreservesActiveSession(t *testing.T) {
	f := &fakeDocker{execStream: mcpFrame(t, MCPResponse{Tools: []MCPTool{{Name: "fixture"}}})}
	b := newFakeDockerBackend(t, f)
	tc := seedMCP(t, b)
	m := tc.mcps["fixture"]
	m.gate = make(chan struct{}, 1)
	m.gate <- struct{}{} // another request owns the session
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		_, err := b.MCP(ctx, "t1", MCPRequest{Server: "fixture", Method: "list", TimeoutMS: 100})
		done <- err
	}()
	select {
	case err := <-done:
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("queue timeout: %v", err)
		}
	case <-time.After(time.Second):
		cancel()
		<-done
		t.Fatal("queued request ignored timeout_ms")
	}
	if m.id != "mcp-1" || f.seen("DELETE /containers/") || f.seen("POST /containers/mcp-1/exec") {
		t.Fatal("queued timeout disturbed the active session")
	}
	<-m.gate
	if out, err := b.MCP(t.Context(), "t1", MCPRequest{Server: "fixture", Method: "list", TimeoutMS: 1000}); err != nil || len(out.Tools) != 1 || m.id != "mcp-1" {
		t.Fatalf("session not reusable: %+v %v", out, err)
	}
}

func TestMCPActiveTimeoutResetsOnlyMCP(t *testing.T) {
	f := &fakeDocker{streamReady: make(chan struct{})}
	b := newFakeDockerBackend(t, f)
	tc := seedMCP(t, b)
	out, err := b.MCP(t.Context(), "t1", MCPRequest{Server: "fixture", Method: "call", TimeoutMS: 100})
	if !errors.Is(err, context.DeadlineExceeded) || !out.Reset || tc.mcps["fixture"].id != "" {
		t.Fatalf("active timeout: %+v %v", out, err)
	}
	if !f.seen("DELETE /containers/mcp-1") || f.seen("DELETE /containers/worker-1") {
		t.Fatal("active timeout cleaned the wrong container")
	}
}

func TestMCPSetupTimeoutIsNotRunnerOutage(t *testing.T) {
	b := newFakeDockerBackend(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { <-r.Context().Done() }))
	seedMCP(t, b)
	rs, _ := NewRunnerServer("token", "test", b)
	r := httptest.NewRequest("POST", "/v1/tasks/t1/mcp", strings.NewReader(`{"server":"fixture","method":"list","timeout_ms":20}`))
	r.Header.Set("Authorization", "Bearer token")
	w := httptest.NewRecorder()
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	rs.Handler().ServeHTTP(w, r.WithContext(ctx))
	if ctx.Err() != nil {
		t.Fatal("setup ignored timeout_ms")
	}
	var out MCPResponse
	if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &out) != nil || out.Error == "" || out.Reset {
		t.Fatalf("setup timeout became runner outage/reset: HTTP %d %s", w.Code, w.Body.String())
	}
}

func TestMCPPauseDeleteAndRetry(t *testing.T) {
	for _, op := range []string{"kill", "delete"} {
		t.Run(op, func(t *testing.T) {
			f := &fakeDocker{deleteCode: map[string]int{"mcp-1": 500}}
			b := newFakeDockerBackend(t, f)
			tc := seedMCP(t, b)
			old := tc.mcps["fixture"]
			admitted := tc.admissionSnapshot()
			epoch := admitted.epoch
			assertStopped := func() {
				t.Helper()
				f.mu.Lock()
				before := len(f.calls)
				f.mu.Unlock()
				if _, err := b.ensureTaskState(t.Context(), tc, nil, nil, nil, &epoch); !errors.Is(err, ErrNotFound) {
					t.Fatal("stale MCP call reinitialized stopped task")
				}
				f.mu.Lock()
				defer f.mu.Unlock()
				if len(f.calls) != before {
					t.Fatal("stale MCP call touched Docker after task stop")
				}
			}
			stop := b.Kill
			if op == "delete" {
				stop = b.Delete
			}
			if err := stop(t.Context(), "t1"); err == nil || tc.mcps["fixture"].id != "mcp-1" {
				t.Fatal("failed cleanup was forgotten")
			}
			assertStopped()
			if _, err := b.ensureMCP(t.Context(), tc, "fixture", old, b.cfg.MCPProfiles["fixture"], admitted); !errors.Is(err, ErrNotFound) {
				t.Fatal("queued call reused a session after failed stop")
			}
			f.deleteCode = nil
			if err := stop(t.Context(), "t1"); err != nil {
				t.Fatal(err)
			}
			if len(tc.mcps) != 0 {
				t.Fatal("MCP survived task stop")
			}
			assertStopped()
			if _, err := b.ensureMCP(t.Context(), tc, "fixture", old, b.cfg.MCPProfiles["fixture"], admitted); !errors.Is(err, ErrNotFound) {
				t.Fatal("queued call resurrected stopped session")
			}
		})
	}
}

func TestMCPLostCreateResponseRetainsOnlyOwnedContainer(t *testing.T) {
	for _, owner := range []string{ManagedByRunner, "another-service"} {
		t.Run(owner, func(t *testing.T) {
			f := &fakeDocker{}
			b := newFakeDockerBackend(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/containers/create":
					_, _ = w.Write([]byte(`{"Id":`)) // daemon created it; response was truncated
				case "/containers/" + mcpContainerName("t1", "fixture") + "/json":
					_ = json.NewEncoder(w).Encode(map[string]any{"Id": budgetID, "Config": map[string]any{"Labels": map[string]string{LabelManagedBy: owner, LabelTask: "t1", LabelComponent: componentMCP, labelMCPName: "fixture"}}})
				default:
					f.ServeHTTP(w, r)
				}
			}))
			tc := seedMCP(t, b)
			m := tc.mcps["fixture"]
			m.id = ""
			if _, err := b.ensureMCP(t.Context(), tc, "fixture", m, b.cfg.MCPProfiles["fixture"], tc.admissionSnapshot()); err == nil {
				t.Fatal("lost create response succeeded")
			}
			if (m.id == budgetID) != (owner == ManagedByRunner) {
				t.Fatal("container ownership not respected")
			}
			if err := b.Delete(t.Context(), "t1"); err != nil {
				t.Fatal(err)
			}
			if f.seen("DELETE /containers/"+budgetID) != (owner == ManagedByRunner) {
				t.Fatal("cleanup affected the wrong owner")
			}
		})
	}
}

func TestMCPCancelResetsCapturedContainer(t *testing.T) {
	f := &fakeDocker{streamReady: make(chan struct{})}
	b := newFakeDockerBackend(t, f)
	seedMCP(t, b)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		_, err := b.MCP(ctx, "t1", MCPRequest{Server: "fixture", Method: "call", TimeoutMS: 1000})
		done <- err
	}()
	<-f.streamReady
	cancel()
	if err := <-done; err == nil {
		t.Fatal("cancel did not fail call")
	}
	if !f.seen("DELETE /containers/mcp-1") || f.seen("DELETE /containers/worker-1") {
		t.Fatal("cancel cleaned wrong container")
	}
}

func TestMCPCancelDuringContainerStart(t *testing.T) {
	for _, removalFails := range []bool{false, true} {
		t.Run(fmt.Sprintf("removalFails=%t", removalFails), func(t *testing.T) {
			starting := make(chan struct{})
			f := &fakeDocker{}
			if removalFails {
				f.deleteCode = map[string]int{budgetID: 500}
			}
			b := newFakeDockerBackend(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/containers/create":
					_ = json.NewEncoder(w).Encode(map[string]string{"Id": budgetID})
				case "/containers/" + budgetID + "/json":
					fmt.Fprint(w, budgetInspect)
				case "/containers/" + budgetID + "/start":
					close(starting) // Docker may have started it before the response arrives.
					<-r.Context().Done()
				default:
					f.ServeHTTP(w, r)
				}
			}))
			tc := seedMCP(t, b)
			tc.mcps["fixture"].id = ""
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			done := make(chan error, 1)
			go func() {
				_, err := b.MCP(ctx, "t1", MCPRequest{Server: "fixture", Method: "list", TimeoutMS: 1000})
				done <- err
			}()
			select {
			case <-starting:
			case err := <-done:
				t.Fatalf("did not reach start: %v", err)
			}
			cancel()
			if err := <-done; err == nil || !f.seen("DELETE /containers/"+budgetID) || (tc.mcps["fixture"].id != "") != removalFails {
				t.Fatalf("cancel did not clean up or retain the failed removal: id=%q err=%v", tc.mcps["fixture"].id, err)
			}
			if f.seen("DELETE /containers/worker-1") {
				t.Fatal("startup cancellation removed Bash")
			}
			f.deleteCode = nil
			if err := b.Delete(t.Context(), "t1"); err != nil || len(tc.mcps) != 0 {
				t.Fatalf("task deletion did not retry cleanup: %v", err)
			}
		})
	}
}

func TestMCPContainerHardening(t *testing.T) {
	f := &fakeDocker{}
	created := make(chan struct {
		Env        []string
		HostConfig struct{ Tmpfs map[string]string }
	}, 1)
	b := newFakeDockerBackend(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/containers/"+budgetID+"/json" {
			fmt.Fprint(w, budgetInspect)
			return
		}
		if r.URL.Path == "/containers/create" {
			var spec struct {
				Env        []string
				HostConfig struct{ Tmpfs map[string]string }
			}
			if err := json.NewDecoder(r.Body).Decode(&spec); err != nil {
				t.Error(err)
				http.Error(w, "invalid create", http.StatusBadRequest)
				return
			}
			created <- spec
			_ = json.NewEncoder(w).Encode(map[string]string{"Id": budgetID})
			return
		}
		f.ServeHTTP(w, r)
	}))
	tc := seedMCP(t, b)
	m := tc.mcps["fixture"]
	m.id = ""
	if _, err := b.ensureMCP(t.Context(), tc, "fixture", m, b.cfg.MCPProfiles["fixture"], tc.admissionSnapshot()); err != nil {
		t.Fatal(err)
	}
	spec := <-created
	for _, dir := range []string{"/tmp", "/home/exec"} {
		if !slices.Contains(strings.Split(spec.HostConfig.Tmpfs[dir], ","), "noexec") {
			t.Errorf("%s permits execution", dir)
		}
	}
	for _, want := range []string{"PYTHONPYCACHEPREFIX=" + WorkerPycachePrefix, "PYTHONDONTWRITEBYTECODE=1", "PYTHONNOUSERSITE=1"} {
		if !slices.Contains(spec.Env, want) {
			t.Errorf("missing %s", want)
		}
	}
}

func TestMCPRecoveryRetainsUnknownProfileForCleanup(t *testing.T) {
	f := &fakeDocker{}
	b := newFakeDockerBackend(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/networks" {
			w.Write([]byte("[]"))
			return
		}
		if r.URL.Path == "/containers/json" {
			_ = json.NewEncoder(w).Encode([]any{
				map[string]any{"Id": "mcp-1", "Labels": map[string]string{LabelManagedBy: ManagedByRunner, LabelTask: "t1", LabelComponent: componentMCP, labelMCPName: "removed-profile", labelMCPConfig: "old"}},
				map[string]any{"Id": "proxy-1", "Labels": map[string]string{LabelManagedBy: ManagedByRunner, LabelTask: "t1", LabelComponent: ComponentProxy}},
			})
			return
		}
		f.ServeHTTP(w, r)
	}))
	if _, err := b.Recover(t.Context()); err != nil {
		t.Fatal(err)
	}
	if !f.seen("DELETE /containers/proxy-1") || f.seen("DELETE /containers/mcp-1") {
		t.Fatal("recovery must discard the obsolete proxy and retain the MCP session")
	}
	if err := b.Delete(t.Context(), "t1"); err != nil {
		t.Fatal(err)
	}
	if !f.seen("DELETE /containers/mcp-1") {
		t.Fatal("recovery orphaned removed profile")
	}
}

// Opt-in: uses only uniquely named test containers and temporary directories.
// The image must contain python3, artex-exec-wrap and artex-mcp-bridge.
func TestDockerMCPIsolation(t *testing.T) {
	image := os.Getenv("ARTEX_MCP_TEST_IMAGE")
	if image == "" {
		t.Skip("set ARTEX_MCP_TEST_IMAGE to a locally built MCP runtime image")
	}
	root := t.TempDir()
	_ = os.Chmod(root, 0755)
	task := fmt.Sprintf("mcp-test-%d", time.Now().UnixNano())
	other := task + "-b"
	profile := MCPProfile{Image: image, Command: "/usr/bin/python3", Args: []string{"/workspace/fixture.py"}, MemoryMiB: 256, HeavyMemoryMiB: 512}
	cfg := DockerConfig{WorkspaceRoot: root, HostWorkspaceRoot: root, AuditRoot: filepath.Join(root, "audit"), HostAuditRoot: filepath.Join(root, "audit"), WorkerImage: image, ProxyImage: os.Getenv("ARTEX_MCP_TEST_PROXY_IMAGE"), EgressNet: task + "-egress", MCPProfiles: map[string]MCPProfile{"fixture": profile}}
	cfg.WorkerHeavyMemoryMiB = 3072
	b := NewDockerBackend(cfg)
	t.Cleanup(func() {
		for _, id := range []string{task, other} {
			if err := b.Delete(context.Background(), id); err != nil && !strings.Contains(err.Error(), ErrNotFound.Error()) {
				t.Errorf("cleanup: %v", err)
			}
		}
		if err := b.removeNetwork(context.Background(), cfg.EgressNet); err != nil {
			t.Errorf("egress cleanup: %v", err)
		}
	})
	for _, id := range []string{task, other} {
		dir := filepath.Join(root, id)
		if err := os.MkdirAll(dir, 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "fixture.py"), []byte(mcpFixture), 0644); err != nil {
			t.Fatal(err)
		}
	}
	invoke := func(id, method, name string, timeout int) MCPResponse {
		t.Helper()
		req := MCPRequest{Server: "fixture", Method: method, Name: "mcp__fixture__" + name, Input: json.RawMessage(`{}`), TimeoutMS: timeout}
		if id == other {
			req.WorkerMemoryProfile = "heavy"
		}
		out, err := b.MCP(t.Context(), id, req)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	list := invoke(task, "list", "", 30000)
	if len(list.Tools) != 6 || list.Error != "" {
		t.Fatalf("list: %+v", list)
	}
	tc := b.tasks[task]
	mcpID := tc.mcps["fixture"].id
	workerID := tc.workerID
	inspect := func(id string) map[string]any {
		t.Helper()
		resp, err := b.dockerDo(t.Context(), http.MethodGet, "/containers/"+id+"/json", nil)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var v map[string]any
		if json.NewDecoder(resp.Body).Decode(&v) != nil {
			t.Fatal("inspect decode")
		}
		return v
	}
	v := inspect(mcpID)
	host := v["HostConfig"].(map[string]any)
	if host["Memory"].(float64) != float64(256<<20) || host["ReadonlyRootfs"] != true || host["Init"] != true || host["NetworkMode"] != b.cfg.TaskNetPrefix+task {
		t.Fatalf("limits/network=%v", host)
	}
	if v["Config"].(map[string]any)["User"] != "10001:10001" {
		t.Fatal("MCP is privileged")
	}
	mounts := v["Mounts"].([]any)
	if len(mounts) != 1 || mounts[0].(map[string]any)["Destination"] != "/workspace" || mounts[0].(map[string]any)["Source"] != filepath.Join(root, task) {
		t.Fatalf("unexpected mounts: %+v", mounts)
	}
	if len(v["NetworkSettings"].(map[string]any)["Networks"].(map[string]any)) != 1 {
		t.Fatal("MCP has an extra network")
	}
	// Bash and MCP share files, not processes or memory cgroups.
	res, err := b.Exec(t.Context(), task, ExecRequest{Argv: []string{"sh", "-c", "echo bash > marker.txt"}, Workdir: "/workspace", TimeoutMS: 1000})
	if err != nil || res.ExitCode != 0 {
		t.Fatalf("Bash: %+v %v", res, err)
	}
	for n := 1; n <= 2; n++ {
		out := invoke(task, "call", "step", 5000)
		if out.Error != "" || !strings.Contains(string(out.Result), fmt.Sprintf("counter=%d;marker=bash", n)) {
			t.Fatalf("state/workspace: %+v", out)
		}
	}
	// Reconstruct state through Docker labels, then reuse the SAME MCP process.
	recovered := NewDockerBackend(cfg)
	// Recover removes obsolete proxies: limit discovery to this fixture so the
	// live test cannot adopt or remove another runner's task containers.
	transport := recovered.http.Transport
	recovered.http.Transport = mcpTestTransport(func(r *http.Request) (*http.Response, error) {
		// Keep the unfiltered network listing for proxy subnet discovery.
		if r.URL.Path == "/containers/json" || (r.URL.Path == "/networks" && r.URL.Query().Has("filters")) {
			r = r.Clone(r.Context())
			query := r.URL.Query()
			query.Set("filters", fmt.Sprintf(`{"label":[%q,%q]}`, LabelManagedBy+"="+ManagedByRunner, LabelTask+"="+task))
			r.URL.RawQuery = query.Encode()
		}
		return transport.RoundTrip(r)
	})
	if _, err := recovered.Recover(t.Context()); err != nil {
		t.Fatal(err)
	}
	if len(recovered.tasks) != 1 || recovered.tasks[task] == nil {
		t.Fatal("recovery escaped the test task")
	}
	b = recovered
	if out := invoke(task, "call", "step", 5000); !strings.Contains(string(out.Result), "counter=3;") {
		t.Fatalf("recovery lost session: %+v", out)
	}
	if b.tasks[task].mcps["fixture"].id != mcpID {
		t.Fatal("recovery recreated MCP")
	}
	if out := invoke(other, "call", "step", 30000); !strings.Contains(string(out.Result), "counter=1;marker=absent") {
		t.Fatalf("cross-task leak: %+v", out)
	}
	heavy := inspect(b.tasks[other].mcps["fixture"].id)["HostConfig"].(map[string]any)
	if heavy["Memory"] != float64(512<<20) || heavy["MemorySwap"] != float64(512<<20) {
		t.Fatal("wrong heavy MCP memory or swap limit")
	}
	// Simultaneous callers share a serialized stateful server.
	var wg sync.WaitGroup
	var responses [4]MCPResponse
	for i := range responses {
		wg.Go(func() {
			out, err := b.MCP(t.Context(), task, MCPRequest{Server: "fixture", Method: "call", Name: "mcp__fixture__step", Input: json.RawMessage(`{}`), TimeoutMS: 5000})
			if err != nil || out.Error != "" {
				t.Errorf("concurrent MCP: %+v %v", out, err)
			}
			responses[i] = out
		})
	}
	wg.Wait()
	seen := map[string]bool{}
	for _, out := range responses {
		seen[string(out.Result)] = true
	}
	if len(seen) != 4 {
		t.Fatal("concurrent calls lost session state")
	}
	// Payloads above Linux's per-argument limit still reach the stdio server.
	large, _ := json.Marshal(map[string]string{"text": strings.Repeat("x", 180<<10)})
	if out, err := b.MCP(t.Context(), task, MCPRequest{Server: "fixture", Method: "call", Name: "mcp__fixture__step", Input: large, TimeoutMS: 5000}); err != nil || out.Error != "" {
		t.Fatalf("large request: %+v %v", out, err)
	}
	// A server's ordinary tool error retains state; a crashed/OOM server does not.
	if out := invoke(task, "call", "error", 5000); out.Reset || !strings.Contains(string(out.Result), "expected tool error") {
		t.Fatalf("tool error discarded session: %+v", out)
	}
	// Real proxy refusal: no scope is granted to the synthetic documentation IP.
	out := invoke(task, "call", "network", 5000)
	if !strings.Contains(string(out.Result), "403") {
		t.Fatalf("egress not denied: %+v", out)
	}
	// The slow fixture forks a child. Reset must remove its whole PID namespace,
	// preserving the Bash worker and the workspace.
	for _, failure := range []string{"slow", "crash", "oom"} {
		failedID := b.tasks[task].mcps["fixture"].id
		timeout := 10000
		if failure == "slow" {
			timeout = 300
		}
		out, callErr := b.MCP(t.Context(), task, MCPRequest{Server: "fixture", Method: "call", Name: "mcp__fixture__" + failure, Input: json.RawMessage(`{}`), TimeoutMS: timeout})
		if !out.Reset || (callErr != nil && (failure != "slow" || !errors.Is(callErr, context.DeadlineExceeded))) {
			t.Fatalf("%s did not reset: %+v %v", failure, out, callErr)
		}
		resp, err := b.dockerDo(t.Context(), http.MethodGet, "/containers/"+failedID+"/json", nil)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != 404 || b.tasks[task].workerID != workerID {
			t.Fatalf("%s isolation failed", failure)
		}
		if out := invoke(task, "call", "step", 30000); !strings.Contains(string(out.Result), "counter=1;marker=bash") {
			t.Fatalf("%s recovery: %+v", failure, out)
		}
	}
	if err := b.Kill(t.Context(), task); err != nil {
		t.Fatal(err)
	}
	if len(b.tasks[task].mcps) != 0 {
		t.Fatal("pause retained MCP")
	}
	if out := invoke(task, "call", "step", 30000); !strings.Contains(string(out.Result), "counter=1;") {
		t.Fatalf("resume: %+v", out)
	}
	if err := b.Delete(t.Context(), task); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(root, task, "marker.txt")); err != nil {
		t.Fatal("delete removed task files")
	}
}

func TestDockerREAImage(t *testing.T) {
	image := os.Getenv("ARTEX_REA_TEST_IMAGE")
	if image == "" {
		t.Skip("set ARTEX_REA_TEST_IMAGE to the optional REA image")
	}
	root := t.TempDir()
	_ = os.Chmod(root, 0755)
	task := fmt.Sprintf("rea-test-%d", time.Now().UnixNano())
	dir := filepath.Join(root, task)
	if err := os.MkdirAll(dir, 0755); err != nil {
		t.Fatal(err)
	}
	// A synthetic resource-only APK; no customer application or external target.
	var apk bytes.Buffer
	z := zip.NewWriter(&apk)
	w, err := z.Create("AndroidManifest.xml")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = w.Write([]byte(`<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="org.artex.fixture"><uses-sdk android:minSdkVersion="21"/><application android:label="fixture"/></manifest>`))
	if err := z.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "fixture.apk"), apk.Bytes(), 0644); err != nil {
		t.Fatal(err)
	}
	cfg := DockerConfig{WorkspaceRoot: root, HostWorkspaceRoot: root, AuditRoot: filepath.Join(root, "audit"), HostAuditRoot: filepath.Join(root, "audit"), WorkerImage: image, ProxyImage: os.Getenv("ARTEX_MCP_TEST_PROXY_IMAGE"), EgressNet: task + "-egress", MCPProfiles: map[string]MCPProfile{"rea": {Image: image, Command: "/usr/local/bin/rea-task", Args: []string{"mcp"}, Env: map[string]string{"REA_JADX_HEAP_MIB": "512"}, MemoryMiB: 1536}}}
	b := NewDockerBackend(cfg)
	t.Cleanup(func() {
		if err := b.Delete(context.Background(), task); err != nil {
			t.Errorf("cleanup: %v", err)
		}
		if err := b.removeNetwork(context.Background(), cfg.EgressNet); err != nil {
			t.Errorf("egress cleanup: %v", err)
		}
	})
	list, err := b.MCP(t.Context(), task, MCPRequest{Server: "rea", Method: "list", TimeoutMS: 120000})
	if err != nil || list.Error != "" || len(list.Tools) == 0 {
		t.Fatalf("REA discovery: %+v %v", list, err)
	}
	t.Logf("REA tools: %d", len(list.Tools))
	for range 2 {
		out, err := b.MCP(t.Context(), task, MCPRequest{Server: "rea", Method: "call", Name: "mcp__rea__inspect_android_package", Input: json.RawMessage(`{"path":"/workspace/fixture.apk","detail":"summary"}`), TimeoutMS: 120000})
		if err != nil || out.Error != "" || !strings.Contains(string(out.Result), "org.artex.fixture") || strings.Contains(string(out.Result), `"IsError":true`) {
			t.Fatalf("REA/JADX APK inspection: %s %s %v", out.Result, out.Error, err)
		}
	}
}

type mcpTestTransport func(*http.Request) (*http.Response, error)

func (f mcpTestTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

const mcpFixture = `import json,sys,pathlib,time,subprocess,urllib.request,urllib.error,shutil
assert sys.dont_write_bytecode and sys.flags.no_user_site
assert sys.pycache_prefix == '/usr/local/lib/artex-pycache'
for directory in ['/tmp', '/home/exec']:
 p=pathlib.Path(directory)/'noexec-fixture'
 shutil.copy('/bin/true',p)
 try:
  subprocess.run([str(p)],check=True)
 except PermissionError:
  pass
 else:
  raise AssertionError('executable scratch directory: '+directory)
 finally:
  p.unlink()
counter=0
for line in sys.stdin:
 r=json.loads(line)
 if 'id' not in r: continue
 method=r['method']
 if method=='initialize':
  result={'protocolVersion':'2024-11-05','capabilities':{'tools':{}},'serverInfo':{'name':'fixture','version':'1'}}
 elif method=='tools/list':
  result={'tools':[{'name':n,'description':n,'inputSchema':{'type':'object'}} for n in ['step','slow','network','error','crash','oom']]}
 elif method=='tools/call':
  name=r['params']['name']
  if name=='crash': sys.exit(1)
  if name=='oom': data=bytearray(400*1024*1024)
  if name=='error':
   print(json.dumps({'jsonrpc':'2.0','id':r['id'],'result':{'isError':True,'content':[{'type':'text','text':'expected tool error'}]}}),flush=True)
   continue
  if name=='slow':
   subprocess.Popen(['sleep','300'],start_new_session=True)
   time.sleep(30)
  if name=='network':
   try: text=str(urllib.request.urlopen('http://198.51.100.10/',timeout=2).status)
   except urllib.error.HTTPError as e: text=str(e.code)
  else:
   counter+=1
   p=pathlib.Path('/workspace/marker.txt')
   text='counter=%d;marker=%s'%(counter,p.read_text().strip() if p.exists() else 'absent')
  result={'content':[{'type':'text','text':text}]}
 else: result={}
 print(json.dumps({'jsonrpc':'2.0','id':r['id'],'result':result}),flush=True)
`

func TestMCPNamesDoNotCollideAcrossTaskBoundaries(t *testing.T) {
	if mcpContainerName("task-a", "b") == mcpContainerName("task", "a-b") {
		t.Fatal("ambiguous task/name pair")
	}
}
func TestMCPDeadPIDResetsContainer(t *testing.T) {
	f := &fakeDocker{execStatus: http.StatusConflict}
	b := newFakeDockerBackend(t, f)
	tc := seedMCP(t, b)
	if _, err := b.MCP(t.Context(), "t1", MCPRequest{Server: "fixture", Method: "list", TimeoutMS: 1000}); err == nil {
		t.Fatal("dead PID accepted")
	}
	if !f.seen("DELETE /containers/mcp-1") || tc.mcps["fixture"].id != "" || f.seen("DELETE /containers/worker-1") {
		t.Fatal("dead MCP not cleaned up independently")
	}
}
func TestMCPProfilesRejectControlCharacters(t *testing.T) {
	for _, field := range []string{"image", "command", "args"} {
		for _, control := range []string{"\x00", "\n", "\u202e"} {
			profile := map[string]any{"image": "tools:local", "command": "/usr/bin/rea", "memory_mib": 512}
			if field == "args" {
				profile[field] = []string{"arg" + control}
			} else {
				profile[field] = profile[field].(string) + control
			}
			raw, _ := json.Marshal(map[string]any{"test": profile})
			path := filepath.Join(t.TempDir(), "profiles.json")
			os.WriteFile(path, raw, 0600)
			if _, err := LoadMCPProfiles(path); err == nil {
				t.Fatalf("accepted control in %s", field)
			}
		}
	}
}
