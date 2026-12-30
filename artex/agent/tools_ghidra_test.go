package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf8"

	actool "github.com/Autumn-27/norma/tool"
)

func ghidraToolSet(t *testing.T) *ToolSet {
	t.Helper()
	ts := NewToolSet(nil, "")
	ts.SetWorkBase(t.TempDir())
	return ts
}

// ghidraTool returns a tool as a worker gets it.
func ghidraTool(t *testing.T, ts *ToolSet, name string) actool.CoreTool {
	t.Helper()
	for _, tool := range ts.WorkerTools() {
		if tool.Name() == name {
			return tool
		}
	}
	t.Fatalf("%s is not a worker tool", name)
	return nil
}

func TestGhidraTools_ReportNotConfigured(t *testing.T) {
	t.Setenv("ARTEX_GHIDRA_URL", "")
	ts := ghidraToolSet(t)
	for _, name := range []string{
		"ghidra_status", "ghidra_analyze", "ghidra_job",
		"ghidra_functions", "ghidra_decompile", "ghidra_strings", "ghidra_attack_surface",
		"ghidra_summary", "ghidra_imports", "ghidra_xrefs", "ghidra_jobs", "ghidra_cancel",
	} {
		tool := ghidraTool(t, ts, name)
		res := callGuardTool(t, tool, `{"path":"a.bin","job_id":"j1","addr":"0x401000"}`)
		if !res.IsError {
			t.Fatalf("%s succeeded without a URL", tool.Name())
		}
		if !strings.Contains(res.Flatten(), "ARTEX_GHIDRA_URL") {
			t.Fatalf("%s does not name the setting: %q", tool.Name(), res.Flatten())
		}
	}
}

func TestGhidraAnalyze_UploadsFileFromWorkingDir(t *testing.T) {
	base := t.TempDir()
	runDir := filepath.Join(base, "tasks", "1", "worker")
	if err := os.MkdirAll(runDir, 0o755); err != nil {
		t.Fatal(err)
	}
	payload := "\x7fELF fake"
	if err := os.WriteFile(filepath.Join(runDir, "libfoo.so"), []byte(payload), 0o644); err != nil {
		t.Fatal(err)
	}

	var uploaded string
	var gotName string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/jobs" {
			t.Errorf("path = %q", r.URL.Path)
		}
		file, header, err := r.FormFile("file")
		if err != nil {
			t.Errorf("form file: %v", err)
			return
		}
		defer file.Close()
		gotName = header.Filename
		b, _ := io.ReadAll(file)
		uploaded = string(b)
		_, _ = io.WriteString(w, `{"job_id":"job-42","status":"queued"}`)
	}))
	defer srv.Close()
	t.Setenv("ARTEX_GHIDRA_URL", srv.URL)

	ts := NewToolSet(nil, "")
	ts.SetWorkBase(base)
	res, err := ts.ghidraAnalyze().Call(context.Background(), json.RawMessage(`{"path":"libfoo.so"}`), &actool.ToolContext{WorkingDir: runDir})
	if err != nil {
		t.Fatal(err)
	}
	if res.IsError {
		t.Fatalf("analyze failed: %s", res.Flatten())
	}
	if uploaded != payload {
		t.Fatalf("uploaded body = %q", uploaded)
	}
	if gotName != "libfoo.so" {
		t.Fatalf("filename = %q", gotName)
	}
	if !strings.Contains(res.Flatten(), "job-42") {
		t.Fatalf("result = %s", res.Flatten())
	}
}

func TestGhidraAnalyze_RequiresRunDirectory(t *testing.T) {
	t.Setenv("ARTEX_GHIDRA_URL", "http://127.0.0.1:1")
	res := callGuardTool(t, ghidraToolSet(t).ghidraAnalyze(), `{"path":"a.bin"}`)
	if !res.IsError || !strings.Contains(res.Flatten(), "working directory") {
		t.Fatalf("upload without a run directory was not refused: %s", res.Flatten())
	}
}

func TestGhidraAnalyze_RefusesPathOutsideWorkingDir(t *testing.T) {
	base := t.TempDir()
	runDir := filepath.Join(base, "run")
	if err := os.MkdirAll(runDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(base, "secret.bin"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}

	called := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		called = true
		_, _ = io.WriteString(w, `{}`)
	}))
	defer srv.Close()
	t.Setenv("ARTEX_GHIDRA_URL", srv.URL)

	ts := NewToolSet(nil, "")
	ts.SetWorkBase(base)
	tool := ts.ghidraAnalyze()
	res, err := tool.Call(context.Background(), json.RawMessage(`{"path":"../secret.bin"}`), &actool.ToolContext{WorkingDir: runDir})
	if err != nil {
		t.Fatal(err)
	}
	if !res.IsError {
		t.Fatalf("escaped the run directory: %s", res.Flatten())
	}
	if called {
		t.Fatal("the sidecar was called for an out-of-tree path")
	}
}

func TestGhidraFunctions_ClampsPageSize(t *testing.T) {
	var query string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		query = r.URL.RawQuery
		_, _ = io.WriteString(w, `{"functions":[]}`)
	}))
	defer srv.Close()
	t.Setenv("ARTEX_GHIDRA_URL", srv.URL)

	ts := ghidraToolSet(t)
	res := callGuardTool(t, ts.ghidraFunctions(), `{"job_id":"j1","limit":5000,"search":"main"}`)
	if res.IsError {
		t.Fatalf("functions failed: %s", res.Flatten())
	}
	if !strings.Contains(query, "limit=200") {
		t.Fatalf("page size not clamped: %q", query)
	}
	if !strings.Contains(query, "q=main") {
		t.Fatalf("search dropped: %q", query)
	}
}

func TestGhidraTools_ClipOversizedResult(t *testing.T) {
	big := `{"blob":"` + strings.Repeat("a", ghidraMaxToolBytes) + `"}`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, big)
	}))
	defer srv.Close()
	t.Setenv("ARTEX_GHIDRA_URL", srv.URL)

	ts := ghidraToolSet(t)
	out := callGuardTool(t, ts.ghidraFunctions(), `{"job_id":"j1"}`).Flatten()
	if !strings.Contains(out, "truncated") {
		t.Fatalf("oversized result was not marked as truncated (len %d)", len(out))
	}
	if len(out) > ghidraMaxToolBytes+256 {
		t.Fatalf("result not clipped: %d bytes", len(out))
	}
}

func TestGhidraStatus_ReportsEndpointAndHealth(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/health":
			_, _ = io.WriteString(w, `{"status":"ok"}`)
		case "/v1/version":
			_, _ = io.WriteString(w, `{"version":"1.2.1"}`)
		case "/v1/capabilities":
			_, _ = io.WriteString(w, `{"decompile":true}`)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()
	t.Setenv("ARTEX_GHIDRA_URL", srv.URL)

	out := callGuardTool(t, ghidraToolSet(t).ghidraStatus(), `{}`).Flatten()
	for _, want := range []string{srv.URL, `"status":"ok"`, `"version":"1.2.1"`, `"decompile":true`} {
		if !strings.Contains(out, want) {
			t.Fatalf("status output lacks %q: %s", want, out)
		}
	}
}

func TestGhidraTools_ValidateFiltersAndRejectTraversalAddr(t *testing.T) {
	called := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		called = true
		_, _ = io.WriteString(w, `{}`)
	}))
	defer srv.Close()
	t.Setenv("ARTEX_GHIDRA_URL", srv.URL)

	ts := ghidraToolSet(t)
	res := callGuardTool(t, ts.ghidraDecompile(), `{"job_id":"j1","addr":"../strings"}`)
	if !res.IsError {
		t.Fatalf("traversal addr accepted: %s", res.Flatten())
	}
	longSearch := `{"job_id":"j1","search":"` + strings.Repeat("a", 300) + `"}`
	res = callGuardTool(t, ts.ghidraFunctions(), longSearch)
	if !res.IsError {
		t.Fatalf("oversized search accepted: %s", res.Flatten())
	}
	if called {
		t.Fatal("sidecar was called despite invalid tool arguments")
	}
}

func TestDropUnconfiguredGhidraTools(t *testing.T) {
	ts := ghidraToolSet(t)
	all := ts.WorkerTools()

	t.Setenv("ARTEX_GHIDRA_URL", "")
	filtered := ts.DropUnconfiguredGhidraTools(all)
	for _, tool := range filtered {
		if strings.HasPrefix(tool.Name(), "ghidra_") {
			t.Fatalf("unexpected ghidra tool %q when ARTEX_GHIDRA_URL is unset", tool.Name())
		}
	}
	if len(all)-len(filtered) != 12 {
		t.Fatalf("expected the 12 ghidra tools to be removed: got %d of %d", len(filtered), len(all))
	}

	t.Setenv("ARTEX_GHIDRA_URL", "http://127.0.0.1:9090")
	kept := ts.DropUnconfiguredGhidraTools(all)
	if len(kept) != len(all) {
		t.Fatalf("expected all %d tools when configured, got %d", len(all), len(kept))
	}
}

func TestGhidraJob_WaitsServerSideUntilDone(t *testing.T) {
	oldInterval := ghidraJobPollInterval
	ghidraJobPollInterval = 5 * time.Millisecond
	t.Cleanup(func() { ghidraJobPollInterval = oldInterval })

	var polls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := polls.Add(1)
		switch n {
		case 1:
			_, _ = io.WriteString(w, `{"job_id":"j1","status":"queued"}`)
		case 2:
			_, _ = io.WriteString(w, `{"job_id":"j1","status":"running"}`)
		default:
			_, _ = io.WriteString(w, `{"job_id":"j1","status":"done"}`)
		}
	}))
	defer srv.Close()
	t.Setenv("ARTEX_GHIDRA_URL", srv.URL)

	ts := ghidraToolSet(t)
	res := callGuardTool(t, ts.ghidraJob(), `{"job_id":"j1","wait_seconds":5}`)
	if res.IsError {
		t.Fatalf("ghidra_job failed: %s", res.Flatten())
	}
	if !strings.Contains(res.Flatten(), `"status":"done"`) {
		t.Fatalf("expected done status after waiting, got %s", res.Flatten())
	}
	if polls.Load() != 3 {
		t.Fatalf("expected 3 polls until done, got %d", polls.Load())
	}

	// wait_seconds=0 performs a single instant check even when running.
	polls.Store(0)
	res0 := callGuardTool(t, ts.ghidraJob(), `{"job_id":"j1","wait_seconds":0}`)
	if res0.IsError {
		t.Fatalf("ghidra_job instant check failed: %s", res0.Flatten())
	}
	if !strings.Contains(res0.Flatten(), `"status":"queued"`) || polls.Load() != 1 {
		t.Fatalf("expected 1 instant queued poll, got polls=%d body=%s", polls.Load(), res0.Flatten())
	}
}

func TestClipToolJSONRespectsUTF8RuneBoundary(t *testing.T) {
	t.Parallel()
	out := clipToolJSON(json.RawMessage(strings.Repeat("a", ghidraMaxToolBytes-1) + "€tail"))
	if !utf8.ValidString(out) {
		t.Fatalf("clipToolJSON produced invalid UTF-8")
	}
	if !strings.HasPrefix(out, strings.Repeat("a", ghidraMaxToolBytes-1)+"\n") {
		t.Fatalf("expected cut cleanly before multi-byte rune, got %q", out[ghidraMaxToolBytes-5:ghidraMaxToolBytes+15])
	}
}

// fakeGhidra is a sidecar that answers each "METHOD path" with a fixed status and
// body and records what it was asked.
type fakeGhidra struct {
	mu       sync.Mutex
	answers  map[string]string
	status   map[string]int
	requests []string
	conns    int
}

func newFakeGhidra(t *testing.T) *fakeGhidra {
	t.Helper()
	f := &fakeGhidra{answers: map[string]string{}, status: map[string]int{}}
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		f.mu.Lock()
		defer f.mu.Unlock()
		f.requests = append(f.requests, r.Method+" "+r.URL.RequestURI())
		key := r.Method + " " + r.URL.Path
		if code := f.status[key]; code != 0 {
			w.WriteHeader(code)
		}
		_, _ = io.WriteString(w, f.answers[key])
	}))
	srv.Config.ConnState = func(_ net.Conn, st http.ConnState) {
		if st == http.StateNew {
			f.mu.Lock()
			f.conns++
			f.mu.Unlock()
		}
	}
	srv.Start()
	t.Cleanup(srv.Close)
	t.Setenv("ARTEX_GHIDRA_URL", srv.URL)
	return f
}

func (f *fakeGhidra) answer(key string, status int, body string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.status[key], f.answers[key] = status, body
}

// sent returns the requests since the last call.
func (f *fakeGhidra) sent() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := f.requests
	f.requests = nil
	return out
}

func ghidraTaskTools(t *testing.T, taskID int64) *ToolSet {
	t.Helper()
	ts := ghidraToolSet(t)
	ts.SetTaskID(taskID)
	return ts
}

// upload runs ghidra_analyze for a task and lets the sidecar answer body.
func (f *fakeGhidra) upload(t *testing.T, taskID int64, body string) {
	t.Helper()
	f.answer("POST /v1/jobs", http.StatusOK, body)
	ts := ghidraTaskTools(t, taskID)
	runDir := filepath.Join(ts.workBase, "run")
	if err := os.MkdirAll(runDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(runDir, "a.bin"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	res, err := ts.ghidraAnalyze().Call(context.Background(), json.RawMessage(`{"path":"a.bin"}`), &actool.ToolContext{WorkingDir: runDir})
	if err != nil || res.IsError {
		t.Fatalf("analyze failed: %v %s", err, res.Flatten())
	}
	f.sent()
}

func TestGhidraReadTools_RequestAndResult(t *testing.T) {
	f := newFakeGhidra(t)
	ts := ghidraToolSet(t)
	for _, tc := range []struct{ tool, input, request string }{
		{"ghidra_summary", `{"job_id":"j1"}`, "GET /v1/results/j1/summary"},
		{"ghidra_imports", `{"job_id":"j1"}`, "GET /v1/results/j1/imports?limit=50"},
		{"ghidra_imports", `{"job_id":"j1","offset":40,"limit":5000}`, "GET /v1/results/j1/imports?limit=200&offset=40"},
		{"ghidra_imports", `{"job_id":"j1","offset":-3,"limit":7}`, "GET /v1/results/j1/imports?limit=7"},
		{"ghidra_xrefs", `{"job_id":"j1","addr":"0x401000"}`, "GET /v1/results/j1/xrefs/0x401000"},
	} {
		tool := ghidraTool(t, ts, tc.tool)
		if !tool.IsReadOnly(nil) {
			t.Errorf("%s is not a read tool", tc.tool)
		}
		path, _, _ := strings.Cut(tc.request, "?")
		body := `{"of":"` + tc.tool + `"}`
		f.answer(path, http.StatusOK, body)
		if res := callGuardTool(t, tool, tc.input); res.IsError || res.Flatten() != body {
			t.Errorf("%s: %s", tc.tool, res.Flatten())
		}
		if got := f.sent(); !slices.Equal(got, []string{tc.request}) {
			t.Errorf("%s sent %q, want %q", tc.tool, got, tc.request)
		}
		f.answer(path, http.StatusOK, `"`+strings.Repeat("a", ghidraMaxToolBytes)+`"`)
		if out := callGuardTool(t, tool, tc.input).Flatten(); !strings.Contains(out, "truncated") {
			t.Errorf("%s does not mark a cut result", tc.tool)
		}
		f.answer(path, http.StatusNotFound, "no such result")
		if res := callGuardTool(t, tool, tc.input); !res.IsError || !strings.Contains(res.Flatten(), "404") {
			t.Errorf("%s hides the failure: %s", tc.tool, res.Flatten())
		}
		f.sent()
	}
	if res := callGuardTool(t, ghidraTool(t, ts, "ghidra_xrefs"), `{"job_id":"j1","addr":"../summary"}`); !res.IsError || len(f.sent()) != 0 {
		t.Errorf("traversal addr accepted: %s", res.Flatten())
	}
}

func TestGhidraTools_ShareOneConnection(t *testing.T) {
	f := newFakeGhidra(t)
	for _, key := range []string{"GET /v1/health", "GET /v1/version", "GET /v1/capabilities", "GET /v1/results/j1/functions", "GET /v1/results/j1/strings"} {
		f.answer(key, http.StatusOK, `{}`)
	}
	for _, name := range []string{"ghidra_status", "ghidra_functions", "ghidra_strings"} {
		// Every worker run has a tool set of its own.
		if res := callGuardTool(t, ghidraTool(t, ghidraToolSet(t), name), `{"job_id":"j1"}`); res.IsError {
			t.Fatalf("%s: %s", name, res.Flatten())
		}
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.requests) != 5 || f.conns != 1 {
		t.Fatalf("%d requests on %d connections, want 5 on 1", len(f.requests), f.conns)
	}
}

func TestGhidraCancel_OnlyTheTasksOwnJob(t *testing.T) {
	resetGhidraOwners(t)
	f := newFakeGhidra(t)
	f.upload(t, 1, `{"job_id":"own","status":"queued"}`)
	f.upload(t, 1, `{"cache_hit":true,"reused_job_id":"own"}`) // the same task again
	f.upload(t, 1, `{"job_id":"shared","status":"queued"}`)
	f.upload(t, 2, `{"cache_hit":true,"reused_job_id":"shared"}`)
	f.upload(t, 1, `{"job_id":"joined","status":"queued"}`)
	f.upload(t, 2, `{"job_id":"joined","status":"running"}`) // deduplicated without saying so
	f.upload(t, 1, `{"job_id":"original","status":"queued"}`)
	f.upload(t, 2, `{"job_id":"copy","cache_hit":true,"reused_job_id":"original"}`)
	f.upload(t, 1, `{"job_id":"with-taskless","status":"queued"}`)
	f.upload(t, 0, `{"job_id":"with-taskless","cache_hit":true}`)
	f.upload(t, 1, `{"job_id":"cached","cache_hit":true}`)
	f.upload(t, 1, `{"job_id":"reused","reused_job_id":"older"}`)
	f.upload(t, 1, `{"job_id":"odd","cache_hit":"yes"}`)
	f.upload(t, 0, `{"job_id":"taskless","status":"queued"}`)
	// Task 2 is told of the job before the answer of the upload that started it is recorded.
	f.upload(t, 2, `{"job_id":"late","cache_hit":true}`)
	f.upload(t, 1, `{"job_id":"late","status":"queued"}`)

	for _, tc := range []struct {
		task int64
		job  string
		want string
	}{
		{2, "own", "not known to have started"},
		{1, "shared", "another task uploaded the same binary"},
		{2, "shared", "not known to have started"},
		{1, "joined", "another task uploaded the same binary"},
		{1, "original", "another task uploaded the same binary"},
		{1, "with-taskless", "another task uploaded the same binary"},
		{1, "late", "another task uploaded the same binary"},
		{1, "cached", "not known to have started"},
		{1, "reused", "not known to have started"},
		{1, "odd", "not known to have started"},
		{1, "never-seen", "restarted"},
		{0, "taskless", "not known to have started"},
		{0, "never-seen", "not known to have started"},
	} {
		tool := ghidraTool(t, ghidraTaskTools(t, tc.task), "ghidra_cancel")
		res := callGuardTool(t, tool, `{"job_id":"`+tc.job+`"}`)
		if !res.IsError || !strings.Contains(res.Flatten(), tc.want) {
			t.Errorf("task %d, job %s: %s", tc.task, tc.job, res.Flatten())
		}
		if got := f.sent(); len(got) != 0 {
			t.Errorf("task %d, job %s: refused but sent %q", tc.task, tc.job, got)
		}
	}

	cancel := ghidraTool(t, ghidraTaskTools(t, 1), "ghidra_cancel")
	if cancel.IsReadOnly(nil) {
		t.Error("ghidra_cancel is marked as a read tool")
	}
	f.answer("POST /v1/jobs/own/cancel", http.StatusOK, `{"job_id":"own","status":"cancelled"}`)
	res := callGuardTool(t, cancel, `{"job_id":" own "}`)
	if res.IsError || res.Flatten() != `{"job_id":"own","status":"cancelled"}` {
		t.Fatalf("own job: %s", res.Flatten())
	}
	if got := f.sent(); !slices.Equal(got, []string{"POST /v1/jobs/own/cancel"}) {
		t.Fatalf("own job sent %q, want one cancel", got)
	}
	f.answer("POST /v1/jobs/own/cancel", http.StatusAccepted, "")
	if res := callGuardTool(t, cancel, `{"job_id":"own"}`); res.IsError || !strings.Contains(res.Flatten(), "accepted") {
		t.Fatalf("empty answer: %q", res.Flatten())
	}
	f.answer("POST /v1/jobs/own/cancel", http.StatusConflict, `{"detail":"job already done"}`)
	if res := callGuardTool(t, cancel, `{"job_id":"own"}`); !res.IsError || !strings.Contains(res.Flatten(), "HTTP 409") || !strings.Contains(res.Flatten(), "job already done") {
		t.Fatalf("finished job: %s", res.Flatten())
	}
}

func TestGhidraJobs_ShowsOnlyTheTasksJobs(t *testing.T) {
	resetGhidraOwners(t)
	f := newFakeGhidra(t)
	f.upload(t, 1, `{"job_id":"mine","status":"queued"}`)
	f.upload(t, 1, `{"job_id":"mine-cached","cache_hit":true}`)
	f.upload(t, 2, `{"job_id":"foreign","status":"queued"}`)
	f.upload(t, 0, `{"job_id":"taskless","status":"queued"}`)
	list := `[{"job_id":"foreign","filename":"SECRET.bin"},{"job_id":"mine","filename":"a.bin","status":"done"},` +
		`{"job_id":"mine-cached"},{"job_id":"taskless","filename":"SECRET.bin"},{"job_id":"before-restart","filename":"SECRET.bin"}]`

	for _, name := range []string{"items", "jobs"} {
		f.answer("GET /v1/jobs", http.StatusOK, `{"`+name+`":`+list+`,"next":"SECRET"}`)
		tool := ghidraTool(t, ghidraTaskTools(t, 1), "ghidra_jobs")
		if !tool.IsReadOnly(nil) {
			t.Error("ghidra_jobs is not a read tool")
		}
		want := `{"jobs":[{"job_id":"mine","filename":"a.bin","status":"done"},{"job_id":"mine-cached"}],"left_out":3}`
		if res := callGuardTool(t, tool, `{"limit":999}`); res.IsError || res.Flatten() != want {
			t.Errorf("%s: got %s, want %s", name, res.Flatten(), want)
		}
		if got := f.sent(); !slices.Equal(got, []string{"GET /v1/jobs?limit=200"}) {
			t.Errorf("sent %q", got)
		}
		if out := callGuardTool(t, ghidraTool(t, ghidraTaskTools(t, 0), "ghidra_jobs"), `{}`).Flatten(); out != `{"jobs":[],"left_out":5}` {
			t.Errorf("without a task: %s", out)
		}
		if got := f.sent(); !slices.Equal(got, []string{"GET /v1/jobs?limit=50"}) {
			t.Errorf("sent %q", got)
		}
	}

	tool := ghidraTool(t, ghidraTaskTools(t, 1), "ghidra_jobs")
	f.answer("GET /v1/jobs", http.StatusOK, `{"items":[]}`)
	if res := callGuardTool(t, tool, `{}`); res.IsError || res.Flatten() != `{"jobs":[],"left_out":0}` {
		t.Errorf("empty list: %s", res.Flatten())
	}
	for _, body := range []string{
		list, `{"results":` + list + `}`, `{"items":{"SECRET":1}}`, `{"items":["SECRET"]}`,
		`{"items":[{"job_id":"mine"},{"id":"SECRET"}]}`, `{"items":null,"SECRET":1}`, `SECRET`, ``,
	} {
		f.answer("GET /v1/jobs", http.StatusOK, body)
		res := callGuardTool(t, tool, `{}`)
		if out := res.Flatten(); !res.IsError || strings.Contains(out, "SECRET") || strings.Contains(out, "mine") || !strings.Contains(out, "not shown") {
			t.Errorf("answer %s: %s", body, out)
		}
	}
	f.answer("GET /v1/jobs", http.StatusBadGateway, "sidecar down")
	if res := callGuardTool(t, tool, `{}`); !res.IsError || !strings.Contains(res.Flatten(), "502") {
		t.Errorf("failure: %s", res.Flatten())
	}
	f.answer("GET /v1/jobs", http.StatusOK, `{"items":[{"job_id":"mine","filename":"`+strings.Repeat("a", ghidraMaxToolBytes)+`"}]}`)
	if out := callGuardTool(t, tool, `{}`).Flatten(); !strings.Contains(out, "truncated") || len(out) > ghidraMaxToolBytes+256 {
		t.Errorf("oversized list not clipped: %d bytes", len(out))
	}
}

func TestGhidraOwners_AreBoundedWithoutEviction(t *testing.T) {
	resetGhidraOwners(t)
	record := func(taskID int64, id string) {
		recordGhidraUpload(taskID, json.RawMessage(`{"job_id":"`+id+`"}`))
	}
	for i := range ghidraMaxOwnedJobs - 1 {
		record(1, fmt.Sprintf("j%d", i))
	}
	record(1, "last")
	record(1, "too-many")
	record(2, "j0")
	if n := len(ghidraOwners.jobs); n != ghidraMaxOwnedJobs {
		t.Fatalf("%d jobs recorded, want %d", n, ghidraMaxOwnedJobs)
	}
	if ghidraCancelRefusal(1, "last") != "" {
		t.Error("the last job that fits was not recorded")
	}
	if ghidraCancelRefusal(1, "too-many") == "" || ghidraUploadedBy(1, "too-many") {
		t.Error("a job over the bound was recorded")
	}
	if ghidraCancelRefusal(1, "j0") == "" || !ghidraUploadedBy(2, "j0") {
		t.Error("a full table missed the second task of a job it holds")
	}
}

func TestGhidraOwners_ParallelRuns(t *testing.T) {
	resetGhidraOwners(t)
	f := newFakeGhidra(t)
	f.answer("GET /v1/jobs", http.StatusOK, `{"items":[{"job_id":"j1"},{"job_id":"j2"}]}`)
	start := make(chan struct{})
	var wg sync.WaitGroup
	for task := int64(1); task <= 8; task++ {
		jobs, cancel := ghidraTaskTools(t, task).ghidraJobs(), ghidraTaskTools(t, task).ghidraCancel()
		wg.Go(func() {
			<-start
			for i := range 2000 {
				recordGhidraUpload(task, json.RawMessage(fmt.Sprintf(`{"job_id":"t%d-%d"}`, task, i%50)))
			}
			recordGhidraUpload(task, json.RawMessage(`{"job_id":"j1"}`))
			if out := callGuardTool(t, jobs, `{}`).Flatten(); out != `{"jobs":[{"job_id":"j1"}],"left_out":1}` {
				t.Errorf("task %d: %s", task, out)
			}
			callGuardTool(t, cancel, `{"job_id":"j2"}`)
		})
	}
	close(start)
	wg.Wait()
	if n := len(ghidraOwners.jobs["j1"].tasks); n != 8 {
		t.Errorf("%d tasks recorded, want 8", n)
	}
}

// resetGhidraOwners gives a test a table of its own.
func resetGhidraOwners(t *testing.T) {
	t.Helper()
	old := ghidraOwners.jobs
	ghidraOwners.jobs = nil
	t.Cleanup(func() { ghidraOwners.jobs = old })
}

func TestGhidraReadTools_EnforcePollTimeout(t *testing.T) {
	old := ghidraPollTimeout
	ghidraPollTimeout = 40 * time.Millisecond
	t.Cleanup(func() { ghidraPollTimeout = old })

	unblock := make(chan struct{})
	t.Cleanup(func() { close(unblock) })
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-r.Context().Done():
		case <-unblock:
		case <-time.After(300 * time.Millisecond):
			_, _ = io.WriteString(w, `{"items":[]}`)
		}
	}))
	defer srv.Close()
	t.Setenv("ARTEX_GHIDRA_URL", srv.URL)

	ts := ghidraToolSet(t)
	cases := []struct {
		name string
		tool actool.CoreTool
		in   string
	}{
		{"ghidra_functions", ts.ghidraFunctions(), `{"job_id":"j1"}`},
		{"ghidra_strings", ts.ghidraStrings(), `{"job_id":"j1"}`},
		{"ghidra_attack_surface", ts.ghidraAttackSurface(), `{"job_id":"j1"}`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			res, err := tc.tool.Call(context.Background(), json.RawMessage(tc.in), nil)
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if !res.IsError || !strings.Contains(res.Flatten(), "deadline exceeded") {
				t.Fatalf("%s did not enforce ghidraPollTimeout: isError=%v out=%s", tc.name, res.IsError, res.Flatten())
			}
		})
	}
}

func TestGhidraAnalyze_SupportsSharedDirAndRefusesEscape(t *testing.T) {
	resetGhidraOwners(t)
	base := t.TempDir()
	runDir := filepath.Join(base, "tasks", "1", "i1")
	sharedDir := filepath.Join(base, "tasks", "1", "shared")
	otherShared := filepath.Join(base, "tasks", "2", "shared")
	for _, d := range []string{runDir, sharedDir, otherShared} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	payload := "\x7fELF shared-binary"
	if err := os.WriteFile(filepath.Join(sharedDir, "libtarget.so"), []byte(payload), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(otherShared, "other.so"), []byte("other"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(base, "tasks", "1", "secret.bin"), []byte("secret"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(base, "tasks", "1", "secret.bin"), filepath.Join(sharedDir, "escape.so")); err != nil {
		t.Fatal(err)
	}

	var uploaded, gotName string
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		file, header, err := r.FormFile("file")
		if err != nil {
			t.Errorf("form file: %v", err)
			return
		}
		defer file.Close()
		gotName = header.Filename
		b, _ := io.ReadAll(file)
		uploaded = string(b)
		_, _ = io.WriteString(w, `{"job_id":"job-shared","status":"queued"}`)
	}))
	defer srv.Close()
	t.Setenv("ARTEX_GHIDRA_URL", srv.URL)

	ts := NewToolSet(nil, "")
	ts.SetWorkBase(base)
	ts.SetTaskID(1)
	tool := ts.ghidraAnalyze()

	// Valid binary inside ../shared of the same task must upload cleanly with basename only.
	res, err := tool.Call(context.Background(), json.RawMessage(`{"path":"../shared/libtarget.so"}`), &actool.ToolContext{WorkingDir: runDir})
	if err != nil {
		t.Fatal(err)
	}
	if res.IsError {
		t.Fatalf("shared upload failed: %s", res.Flatten())
	}
	if uploaded != payload || gotName != "libtarget.so" {
		t.Fatalf("shared upload got name=%q body=%q", gotName, uploaded)
	}

	// Out-of-scope paths (parent secret, another task's shared dir, escaping symlink) must be refused.
	callsBefore := calls.Load()
	for _, bad := range []string{"../secret.bin", "../../2/shared/other.so", "../shared/escape.so"} {
		res, err := tool.Call(context.Background(), json.RawMessage(fmt.Sprintf(`{"path":%q}`, bad)), &actool.ToolContext{WorkingDir: runDir})
		if err != nil {
			t.Fatal(err)
		}
		if !res.IsError {
			t.Errorf("expected refusal for %q, got success: %s", bad, res.Flatten())
		}
	}
	if calls.Load() != callsBefore {
		t.Errorf("sidecar was called %d times for refused paths", calls.Load()-callsBefore)
	}
}

func TestGhidraJob_RespectsParentCancellation(t *testing.T) {
	oldInterval := ghidraJobPollInterval
	ghidraJobPollInterval = 200 * time.Millisecond
	t.Cleanup(func() { ghidraJobPollInterval = oldInterval })

	firstPoll := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-firstPoll:
		default:
			close(firstPoll)
		}
		_, _ = io.WriteString(w, `{"job_id":"j1","status":"running"}`)
	}))
	defer srv.Close()
	t.Setenv("ARTEX_GHIDRA_URL", srv.URL)

	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		<-firstPoll
		time.Sleep(15 * time.Millisecond)
		cancel()
	}()

	ts := ghidraToolSet(t)
	res, err := ts.ghidraJob().Call(ctx, json.RawMessage(`{"job_id":"j1","wait_seconds":5}`), nil)
	if err != nil {
		t.Fatal(err)
	}
	if !res.IsError || !strings.Contains(res.Flatten(), "canceled") {
		t.Fatalf("cancelled ghidra_job returned success: isError=%v out=%s", res.IsError, res.Flatten())
	}
}

func TestGhidraOwners_TrimmedIDsAndNonTaskStarter(t *testing.T) {
	resetGhidraOwners(t)
	// Padded job_id from sidecar must match trimmed cancel/jobs lookups.
	recordGhidraUpload(7, json.RawMessage(`{"job_id":" job-trim ","status":"queued"}`))
	if refusal := ghidraCancelRefusal(7, "job-trim"); refusal != "" {
		t.Errorf("trimmed owner refused cancel: %s", refusal)
	}
	own, leftOut, ok := ownGhidraJobs(7, json.RawMessage(`{"items":[{"job_id":" job-trim "},{"job_id":"other"}]}`))
	if !ok || len(own) != 1 || leftOut != 1 {
		t.Errorf("ownGhidraJobs padded = (len=%d, leftOut=%d, ok=%v), want (1, 1, true)", len(own), leftOut, ok)
	}

	// A job first uploaded by a non-task run (taskID=0) must not let a later
	// task claim starter ownership even if the sidecar omits cache_hit.
	recordGhidraUpload(0, json.RawMessage(`{"job_id":"job-notask","status":"running"}`))
	recordGhidraUpload(9, json.RawMessage(`{"job_id":"job-notask","status":"running"}`))
	if got := ghidraOwners.jobs["job-notask"].starter; got != 0 {
		t.Errorf("non-task job starter was hijacked by task %d, want 0", got)
	}
	if refusal := ghidraCancelRefusal(9, "job-notask"); refusal == "" {
		t.Error("task 9 was allowed to cancel a job first uploaded by task 0")
	}
}
