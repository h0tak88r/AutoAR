package api

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"

	"github.com/h0tak88r/AutoAR/internal/db"
	"github.com/h0tak88r/AutoAR/internal/scanner/portmonitor"
)

func portMonitorRouter(t *testing.T) *gin.Engine {
	t.Helper()
	withTestSQLite(t)
	gin.SetMode(gin.TestMode)
	r := gin.New()
	registerPortMonitorRoutes(r.Group("/api"))
	return r
}

func pmDo(t *testing.T, r *gin.Engine, method, path string, body any) (int, map[string]any) {
	t.Helper()
	var rd *bytes.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	} else {
		rd = bytes.NewReader(nil)
	}
	req := httptest.NewRequest(method, path, rd)
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	out := map[string]any{}
	_ = json.Unmarshal(w.Body.Bytes(), &out)
	return w.Code, out
}

func TestPortMonitorAddValidates(t *testing.T) {
	r := portMonitorRouter(t)
	for _, body := range []any{
		map[string]any{},
		map[string]any{"target": "192.0.2.0/24"},
		map[string]any{"target": "*.example.com"},
		map[string]any{"target": "example.com", "interval_seconds": 3600},
		map[string]any{"target": "example.com", "top_ports": "full"},
	} {
		if code, out := pmDo(t, r, http.MethodPost, "/api/monitor/port-targets", body); code != http.StatusBadRequest || out["error"] == "" {
			t.Errorf("POST %v = %d %v, want 400 with an error", body, code, out)
		}
	}
	if list, _ := db.ListPortMonitorTargets(); len(list) != 0 {
		t.Fatalf("a refused add saved %d target(s)", len(list))
	}
}

func TestPortMonitorAddListPauseResumeDelete(t *testing.T) {
	r := portMonitorRouter(t)

	code, out := pmDo(t, r, http.MethodPost, "/api/monitor/port-targets", map[string]any{"target": "https://Example.com/"})
	if code != http.StatusOK || out["created"] != true {
		t.Fatalf("add = %d %v", code, out)
	}
	tgt := out["target"].(map[string]any)
	if tgt["target"] != "example.com" || tgt["kind"] != "domain" || tgt["interval_seconds"].(float64) != 43200 ||
		tgt["include_subdomains"] != true || tgt["top_ports"] != "100" || tgt["is_running"] != true || tgt["runs"].(float64) != 0 {
		t.Fatalf("defaults = %v", tgt)
	}
	id := int64(tgt["id"].(float64))

	// The same target again updates it; an IP never takes subdomains.
	code, out = pmDo(t, r, http.MethodPost, "/api/monitor/port-targets", map[string]any{"target": "example.com", "interval_seconds": 21600, "top_ports": "1000"})
	if code != http.StatusOK || out["created"] != false || out["target"].(map[string]any)["interval_seconds"].(float64) != 21600 {
		t.Fatalf("re-add = %d %v", code, out)
	}
	code, out = pmDo(t, r, http.MethodPost, "/api/monitor/port-targets", map[string]any{"target": "192.0.2.10", "include_subdomains": true, "start": false, "interval_seconds": 86400})
	if code != http.StatusOK {
		t.Fatalf("add ip = %d %v", code, out)
	}
	ip := out["target"].(map[string]any)
	if ip["kind"] != "ip" || ip["include_subdomains"] != false || ip["is_running"] != false {
		t.Fatalf("ip target = %v", ip)
	}

	code, out = pmDo(t, r, http.MethodGet, "/api/monitor/port-targets", nil)
	if code != http.StatusOK || out["total"].(float64) != 2 || out["host_cap"].(float64) != float64(portmonitor.HostCap) {
		t.Fatalf("list = %d %v", code, out)
	}
	if iv := out["intervals"].([]any); len(iv) != 3 || iv[1].(float64) != 43200 {
		t.Fatalf("intervals = %v", iv)
	}

	path := fmt.Sprintf("/api/monitor/port-targets/%d", id)
	if code, out := pmDo(t, r, http.MethodPost, path+"/pause", nil); code != http.StatusOK || out["running"] != false {
		t.Fatalf("pause = %d %v", code, out)
	}
	if got, _ := db.GetPortMonitorTarget(id); got.IsRunning {
		t.Fatal("pause not saved")
	}
	if code, out := pmDo(t, r, http.MethodPost, path+"/resume", nil); code != http.StatusOK || out["running"] != true {
		t.Fatalf("resume = %d %v", code, out)
	}

	// Scan now queues the run (no scheduler runs in tests).
	t.Cleanup(func() { portmonitor.Forget(id) })
	code, out = pmDo(t, r, http.MethodPost, path+"/scan", nil)
	if code != http.StatusOK || out["queued"] != true {
		t.Fatalf("scan = %d %v", code, out)
	}
	_, out = pmDo(t, r, http.MethodGet, "/api/monitor/port-targets", nil)
	var queued bool
	for _, raw := range out["targets"].([]any) {
		if v := raw.(map[string]any); int64(v["id"].(float64)) == id {
			queued = v["queued"] == true
		}
	}
	if !queued {
		t.Fatalf("the target is not shown as queued: %v", out["targets"])
	}

	for _, bad := range []string{"/api/monitor/port-targets/abc/pause", "/api/monitor/port-targets/0/resume"} {
		if code, _ := pmDo(t, r, http.MethodPost, bad, nil); code != http.StatusBadRequest {
			t.Errorf("%s = %d, want 400", bad, code)
		}
	}
	for _, method := range []string{http.MethodPost, http.MethodGet, http.MethodDelete} {
		p := "/api/monitor/port-targets/999/pause"
		switch method {
		case http.MethodGet:
			p = "/api/monitor/port-targets/999/ports"
		case http.MethodDelete:
			p = "/api/monitor/port-targets/999"
		}
		if code, _ := pmDo(t, r, method, p, nil); code != http.StatusNotFound {
			t.Errorf("%s %s = %d, want 404", method, p, code)
		}
	}

	if code, _ := pmDo(t, r, http.MethodDelete, path, nil); code != http.StatusOK {
		t.Fatalf("delete = %d", code)
	}
	if st := portmonitor.CurrentStatus(); len(st.Queued) != 0 {
		t.Fatalf("delete left the run queued: %v", st.Queued)
	}
	if code, _ := pmDo(t, r, http.MethodGet, path+"/ports", nil); code != http.StatusNotFound {
		t.Fatalf("ports after delete = %d, want 404", code)
	}
}

func TestPortMonitorPortsGroupsByHost(t *testing.T) {
	r := portMonitorRouter(t)
	_, out := pmDo(t, r, http.MethodPost, "/api/monitor/port-targets", map[string]any{"target": "example.com"})
	id := int64(out["target"].(map[string]any)["id"].(float64))
	p := func(host string, port int) db.PortMonitorPort {
		return db.PortMonitorPort{Host: host, Port: port, Protocol: "tcp"}
	}
	t0 := int64(1_700_000_000)
	if err := db.SavePortMonitorRun(id, db.PortMonitorRun{At: t0, NextRunAt: t0 + 43200, HostsScanned: 3, HostsTotal: 3, Baseline: true,
		Opened: []db.PortMonitorPort{p("a.example.com", 22), p("a.example.com", 443), p("b.example.com", 3306)}}); err != nil {
		t.Fatal(err)
	}
	t1 := t0 + 43200
	if err := db.SavePortMonitorRun(id, db.PortMonitorRun{At: t1, NextRunAt: t1 + 43200, HostsScanned: 3, HostsTotal: 3,
		Opened: []db.PortMonitorPort{p("b.example.com", 6379)},
		Seen:   []db.PortMonitorPort{p("a.example.com", 443), p("b.example.com", 3306)},
		Closed: []db.PortMonitorPort{p("a.example.com", 22)}}); err != nil {
		t.Fatal(err)
	}

	code, out := pmDo(t, r, http.MethodGet, fmt.Sprintf("/api/monitor/port-targets/%d/ports", id), nil)
	if code != http.StatusOK || out["open_ports"].(float64) != 3 || out["closed_ports"].(float64) != 1 {
		t.Fatalf("ports = %d %v", code, out)
	}
	hosts := out["hosts"].([]any)
	if len(hosts) != 2 {
		t.Fatalf("hosts = %v", hosts)
	}
	// The host with a newly opened port comes first.
	b, a := hosts[0].(map[string]any), hosts[1].(map[string]any)
	if b["host"] != "b.example.com" || b["new"].(float64) != 1 || a["host"] != "a.example.com" {
		t.Fatalf("host order = %v, %v", b["host"], a["host"])
	}
	bp := b["ports"].([]any)
	if len(bp) != 2 || bp[1].(map[string]any)["port"].(float64) != 6379 || bp[1].(map[string]any)["new"] != true ||
		bp[1].(map[string]any)["service"] != "redis" || bp[0].(map[string]any)["new"] != false {
		t.Fatalf("b ports = %v", bp)
	}
	if b["first_seen"].(float64) != float64(t0) || b["last_seen"].(float64) != float64(t1) {
		t.Fatalf("b times = %v / %v", b["first_seen"], b["last_seen"])
	}
	ac := a["closed"].([]any)
	if len(a["ports"].([]any)) != 1 || len(ac) != 1 || ac[0].(map[string]any)["port"].(float64) != 22 ||
		ac[0].(map[string]any)["closed_at"].(float64) != float64(t1) || ac[0].(map[string]any)["service"] != "ssh" {
		t.Fatalf("a = %v", a)
	}
	tv := out["target"].(map[string]any)
	if tv["last_opened"].(float64) != 1 || tv["last_closed"].(float64) != 1 || tv["runs"].(float64) != 2 {
		t.Fatalf("target summary = %v", tv)
	}
}

func TestPortMonitorRoutesAreOpenToMembers(t *testing.T) {
	for _, rt := range [][2]string{
		{"GET", "/api/monitor/port-targets"},
		{"POST", "/api/monitor/port-targets"},
		{"GET", "/api/monitor/port-targets/:id/ports"},
		{"POST", "/api/monitor/port-targets/:id/scan"},
		{"POST", "/api/monitor/port-targets/:id/pause"},
		{"POST", "/api/monitor/port-targets/:id/resume"},
		{"DELETE", "/api/monitor/port-targets/:id"},
	} {
		if memberAdminOnlyPath(rt[0], rt[1]) {
			t.Errorf("%s %s must be open to members", rt[0], rt[1])
		}
	}
}
