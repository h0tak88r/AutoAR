package server

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/sandbox"
	actool "github.com/Autumn-27/norma/tool"
)

type fakeScopeRow struct {
	taskID             int64
	kind               string
	domain             string
	netStr             string
	value              string
	companyID          int64
	port               int64
	expanded           bool
	approvedByOperator bool
}

type fakeScopeDB struct {
	mu   sync.Mutex
	rows []fakeScopeRow
}

func (f *fakeScopeDB) setApproved(taskID int64, domain string, approved bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for i := range f.rows {
		if f.rows[i].taskID == taskID && f.rows[i].domain == domain {
			f.rows[i].approvedByOperator = approved
		}
	}
}

func (f *fakeScopeDB) Connect(context.Context) (driver.Conn, error) {
	return &fakeScopeConn{store: f}, nil
}

func (f *fakeScopeDB) Driver() driver.Driver { return fakeScopeDriver{} }

type fakeScopeDriver struct{}

func (fakeScopeDriver) Open(string) (driver.Conn, error) {
	return nil, errors.New("fakeScopeDriver must be opened through Connector")
}

type fakeScopeConn struct {
	store *fakeScopeDB
}

func (c *fakeScopeConn) Prepare(string) (driver.Stmt, error) {
	return nil, errors.New("not supported")
}
func (c *fakeScopeConn) Close() error              { return nil }
func (c *fakeScopeConn) Begin() (driver.Tx, error) { return nil, errors.New("not supported") }

func (c *fakeScopeConn) QueryContext(_ context.Context, query string, args []driver.NamedValue) (driver.Rows, error) {
	c.store.mu.Lock()
	defer c.store.mu.Unlock()

	if strings.HasPrefix(query, "SELECT EXISTS (") && strings.Contains(query, "FROM task_path_scope ") {
		// This fixture has network approvals only. EXISTS always returns one row.
		return &fakeScopeRows{cols: []string{"exists"}, data: [][]driver.Value{{false}}}, nil
	}
	if strings.Contains(query, "FROM task_scope ") {
		var tid int64
		if len(args) > 0 {
			if v, ok := args[0].Value.(int64); ok {
				tid = v
			}
		}
		var out [][]driver.Value
		for _, r := range c.store.rows {
			if r.taskID == tid && r.approvedByOperator && !r.expanded {
				out = append(out, []driver.Value{
					r.kind,
					r.domain,
					r.netStr,
					r.value,
					r.companyID,
					r.port,
				})
			}
		}
		return &fakeScopeRows{
			cols: []string{"kind", "domain", "net", "value", "company_id", "port"},
			data: out,
		}, nil
	}
	if strings.Contains(query, "FROM task_intercept_rules") {
		return &fakeScopeRows{
			cols: []string{"kind", "pattern"},
		}, nil
	}
	return &fakeScopeRows{cols: []string{"kind", "value"}}, nil
}

type fakeScopeRows struct {
	cols []string
	data [][]driver.Value
	idx  int
}

func (r *fakeScopeRows) Columns() []string { return r.cols }
func (r *fakeScopeRows) Close() error      { return nil }
func (r *fakeScopeRows) Next(dest []driver.Value) error {
	if r.idx >= len(r.data) {
		return io.EOF
	}
	copy(dest, r.data[r.idx])
	r.idx++
	return nil
}

func openFakeScopePG(t *testing.T, initial []fakeScopeRow) (*db.DB, *fakeScopeDB) {
	t.Helper()
	store := &fakeScopeDB{rows: append([]fakeScopeRow(nil), initial...)}
	sqlDB := sql.OpenDB(store)
	t.Cleanup(func() { _ = sqlDB.Close() })
	return &db.DB{DB: sqlDB}, store
}

// TestEngineTaskSandboxRefreshesApprovedRootDomainMidRun reproduces #968:
// an intent/round starts with an unapproved root_domain row in task_scope, and
// the operator subsequently approves it without restarting the task. Bash
// (ExecInSandbox), WebFetch, sharedBrowserTool, and custom HTTP tools sharing
// the in-flight context must pick up the newly approved domain immediately (and
// drop it again if revoked).
func TestEngineTaskSandboxRefreshesApprovedRootDomainMidRun(t *testing.T) {
	prev := agent.CurrentSandboxExecutor()
	t.Cleanup(func() { agent.SetSandboxExecutor(prev) })

	stub := &stubSandboxClient{
		execResp: sandbox.ExecResponse{ExitCode: 0, Stdout: "ok"},
	}
	agent.SetSandboxExecutor(&agent.SandboxExecutor{
		Mode:   sandbox.ModeRequired,
		Runner: stub,
	})

	pg, store := openFakeScopePG(t, []fakeScopeRow{
		{
			taskID:             6,
			kind:               "root_domain",
			domain:             "xxx.com",
			approvedByOperator: false,
		},
		{
			taskID:             6,
			kind:               "ip",
			netStr:             "127.0.0.1/32",
			approvedByOperator: true,
		},
	})

	e := NewEngine(&Manager{pg: pg})
	e.SetSandbox(stub, sandbox.ModeRequired, t.TempDir())

	// Freeze-avoidance test: ctx is created once when the intent/round begins.
	baseCtx := e.withTaskSandbox(context.Background(), "6")

	var proxyHits atomic.Int32
	proxySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		proxyHits.Add(1)
		if r.URL.String() == "http://xxx.com/redir-ok" {
			http.Redirect(w, r, "http://sub.xxx.com/probe", http.StatusFound)
			return
		}
		if r.URL.String() == "http://xxx.com/redir-evil" {
			http.Redirect(w, r, "http://evil-xxx.com/probe", http.StatusFound)
			return
		}
		_, _ = w.Write([]byte("PROXIED_BODY"))
	}))
	t.Cleanup(proxySrv.Close)

	ctx := sandbox.WithResolver(baseCtx, dnsTable(map[string][]string{
		"xxx.com":       {"203.0.113.10"},
		"sub.xxx.com":   {"203.0.113.10"},
		"evil-xxx.com":  {"203.0.113.66"},
		"other.invalid": {"203.0.113.77"},
	}))

	wf := agent.NewWebFetchTool(ctx, proxySrv.URL, "")
	browserCalls := 0
	browser := &sharedBrowserTool{
		CoreTool: actool.Build(actool.Spec{
			Name:        "browser_navigate",
			Description: "navigate",
			Run: func(_ context.Context, _ json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
				browserCalls++
				return actool.Text("NAVIGATED"), nil
			},
		}),
	}
	httpSpec, _ := json.Marshal(map[string]any{
		"method": "GET",
		"url":    "http://xxx.com/probe",
		"proxy":  proxySrv.URL,
	})
	wfInput, _ := json.Marshal(map[string]any{"url": "http://xxx.com/probe"})
	wfSubInput, _ := json.Marshal(map[string]any{"url": "http://sub.xxx.com/probe"})
	wfRedirOKInput, _ := json.Marshal(map[string]any{"url": "http://xxx.com/redir-ok"})
	wfRedirEvilInput, _ := json.Marshal(map[string]any{"url": "http://xxx.com/redir-evil"})
	wfLookalikeInput, _ := json.Marshal(map[string]any{"url": "http://evil-xxx.com/probe"})
	browserInput, _ := json.Marshal(map[string]any{"url": "https://xxx.com/app"})

	// 1. Before operator approval: xxx.com must NOT be in ScopeDomains and all tools must deny it.
	if _, err := agent.ExecInSandbox(ctx, []string{"curl", "https://xxx.com"}, "", 5000, nil); err != nil {
		t.Fatalf("ExecInSandbox before approval: %v", err)
	}
	if len(stub.execs) != 1 || len(stub.execs[0].ScopeDomains) != 0 {
		t.Fatalf("expected empty ScopeDomains before approval, got %+v", stub.execs[0].ScopeDomains)
	}
	if res, err := wf.Call(ctx, wfInput, &actool.ToolContext{}); err != nil || !res.IsError || !strings.Contains(res.Flatten(), "not in task scope") {
		t.Fatalf("WebFetch before approval: res=%+v err=%v", res, err)
	}
	if res, err := browser.Call(ctx, browserInput, &actool.ToolContext{}); err != nil || !res.IsError || !strings.Contains(res.Flatten(), "not in task scope") {
		t.Fatalf("sharedBrowser before approval: res=%+v err=%v", res, err)
	}
	if res, err := (&Server{}).runHTTPTool(ctx, "probe", httpSpec, map[string]any{}, nil); err != nil || !res.IsError || !strings.Contains(res.Flatten(), "not in task scope") {
		t.Fatalf("runHTTPTool before approval: res=%+v err=%v", res, err)
	}
	if proxyHits.Load() != 0 || browserCalls != 0 {
		t.Fatalf("unapproved domain leaked outbound traffic: proxyHits=%d browserCalls=%d", proxyHits.Load(), browserCalls)
	}

	// 2. Operator approves root_domain xxx.com while the same intent/round ctx is active.
	store.setApproved(6, "xxx.com", true)

	if _, err := agent.ExecInSandbox(ctx, []string{"curl", "https://xxx.com"}, "", 5000, nil); err != nil {
		t.Fatalf("ExecInSandbox after approval: %v", err)
	}
	if len(stub.execs) != 2 || len(stub.execs[1].ScopeDomains) != 1 || stub.execs[1].ScopeDomains[0] != "xxx.com" {
		t.Fatalf("ExecInSandbox did not pick up newly approved root_domain xxx.com: got %+v", stub.execs[1].ScopeDomains)
	}

	for name, payload := range map[string]json.RawMessage{
		"apex":      wfInput,
		"subdomain": wfSubInput,
		"redirect":  wfRedirOKInput,
	} {
		res, err := wf.Call(ctx, payload, &actool.ToolContext{})
		if err != nil || res.IsError || !strings.Contains(res.Flatten(), "PROXIED_BODY") {
			t.Fatalf("WebFetch (%s) after approval failed on same session tool: isErr=%v text=%q err=%v", name, res.IsError, res.Flatten(), err)
		}
	}
	if res, err := wf.Call(ctx, wfRedirEvilInput, &actool.ToolContext{}); err != nil || !res.IsError || !strings.Contains(res.Flatten(), "sandbox WebFetch blocked redirect") {
		t.Fatalf("WebFetch out-of-scope redirect should remain blocked, got isErr=%v text=%q err=%v", res.IsError, res.Flatten(), err)
	}
	if res, err := wf.Call(ctx, wfLookalikeInput, &actool.ToolContext{}); err != nil || !res.IsError || !strings.Contains(res.Flatten(), "not in task scope") {
		t.Fatalf("WebFetch lookalike domain should remain blocked, got isErr=%v text=%q err=%v", res.IsError, res.Flatten(), err)
	}

	if res, err := browser.Call(ctx, browserInput, &actool.ToolContext{}); err != nil || res.IsError || res.Flatten() != "NAVIGATED" {
		t.Fatalf("sharedBrowser after approval failed: isErr=%v text=%q err=%v", res.IsError, res.Flatten(), err)
	}

	if res, err := (&Server{}).runHTTPTool(ctx, "probe", httpSpec, map[string]any{}, nil); err != nil || res.IsError || !strings.Contains(res.Flatten(), "PROXIED_BODY") {
		t.Fatalf("runHTTPTool after approval failed: isErr=%v text=%q err=%v", res.IsError, res.Flatten(), err)
	}

	// 3. Operator revokes xxx.com while the same intent/round ctx is active: must fail closed again.
	store.setApproved(6, "xxx.com", false)

	if _, err := agent.ExecInSandbox(ctx, []string{"curl", "https://xxx.com"}, "", 5000, nil); err != nil {
		t.Fatalf("ExecInSandbox after revocation: %v", err)
	}
	if len(stub.execs) != 3 || len(stub.execs[2].ScopeDomains) != 0 {
		t.Fatalf("ExecInSandbox retained revoked domain: %+v", stub.execs[2].ScopeDomains)
	}
	if res, err := wf.Call(ctx, wfInput, &actool.ToolContext{}); err != nil || !res.IsError || !strings.Contains(res.Flatten(), "not in task scope") {
		t.Fatalf("WebFetch retained revoked domain: res=%+v err=%v", res, err)
	}
	if res, err := browser.Call(ctx, browserInput, &actool.ToolContext{}); err != nil || !res.IsError || !strings.Contains(res.Flatten(), "not in task scope") {
		t.Fatalf("sharedBrowser retained revoked domain: res=%+v err=%v", res, err)
	}
	if res, err := (&Server{}).runHTTPTool(ctx, "probe", httpSpec, map[string]any{}, nil); err != nil || !res.IsError || !strings.Contains(res.Flatten(), "not in task scope") {
		t.Fatalf("runHTTPTool retained revoked domain: res=%+v err=%v", res, err)
	}
}
