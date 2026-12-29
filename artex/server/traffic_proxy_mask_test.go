package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/traffic"
)

// GET /api/traffic names the proxy agents use. With capture off that is the
// global egress proxy, which may carry user:pass: it is masked as in
// GET /api/settings. With capture on it is the local recording proxy, shown
// as is.
func TestGetTrafficMasksGlobalProxy(t *testing.T) {
	t.Parallel()
	tr, err := traffic.Open(t.TempDir(), ":0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { tr.Close() })
	get := func(m *Manager) string {
		t.Helper()
		w := httptest.NewRecorder()
		(&Server{m: m}).getTraffic(w, httptest.NewRequest(http.MethodGet, "/api/traffic", nil))
		if w.Code != http.StatusOK || strings.Contains(w.Body.String(), "gp-secret") {
			t.Fatalf("GET /api/traffic: HTTP %d or the proxy password returned in clear: %s", w.Code, w.Body.String())
		}
		var body struct {
			Proxy string `json:"proxy"`
		}
		if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
			t.Fatal(err)
		}
		return body.Proxy
	}
	const gp = "http://user:gp-secret@lab-proxy:8080"
	if got := get(&Manager{traffic: tr, globalProxy: gp}); got != "__masked__" {
		t.Fatalf("capture off: proxy = %q, want __masked__", got)
	}
	if got := get(&Manager{traffic: tr}); got != "" {
		t.Fatalf("capture off, no global proxy: proxy = %q, want empty", got)
	}
	if got := get(&Manager{traffic: tr, globalProxy: gp, trafficOn: true}); got != tr.ProxyAddr() {
		t.Fatalf("capture on: proxy = %q, want the recording proxy %q", got, tr.ProxyAddr())
	}
}

// The proxy value GET /api/traffic returns, sent back to PUT /api/settings,
// keeps the stored global proxy; a refused proxy does not echo its password.
func TestTrafficProxyRoundTripKeepsGlobalProxy(t *testing.T) {
	s, _, request := trafficEvidenceServer(t)
	pg := s.m.PG()
	t.Cleanup(func() { pg.Exec(`DELETE FROM settings WHERE key IN ('global_proxy','traffic_capture')`) })
	const gp = "http://user:gp-secret@lab-proxy:8080"
	if w := request("PUT", "/api/settings", `{"global_proxy":"`+gp+`","traffic_capture":false}`); w.Code != 200 {
		t.Fatalf("PUT /api/settings: HTTP %d %s", w.Code, w.Body.String())
	}
	w := request("GET", "/api/traffic", "")
	if w.Code != 200 || strings.Contains(w.Body.String(), "gp-secret") {
		t.Fatalf("GET /api/traffic: HTTP %d or the proxy password returned in clear: %s", w.Code, w.Body.String())
	}
	var got struct {
		Proxy string `json:"proxy"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if w := request("PUT", "/api/settings", `{"global_proxy":"`+got.Proxy+`"}`); w.Code != 200 {
		t.Fatalf("PUT /api/settings with the value read back: HTTP %d %s", w.Code, w.Body.String())
	}
	if v, _, err := pg.GetSetting("global_proxy"); err != nil || v != gp || s.m.GlobalProxy() != gp {
		t.Fatalf("stored global proxy after the round trip = %q / %q (%v), want it unchanged", v, s.m.GlobalProxy(), err)
	}
	for _, bad := range []string{"http://user:gp-secret@", "user:gp-secret@lab-proxy:8080", "http://user:gp-secret@lab proxy:8080", "ftp://user:gp-secret@lab-proxy:21"} {
		w := request("PUT", "/api/settings", `{"global_proxy":"`+bad+`"}`)
		if w.Code != 400 || strings.Contains(w.Body.String(), "gp-secret") || strings.Contains(w.Body.String(), "user") {
			t.Fatalf("PUT /api/settings %q: HTTP %d %s, want a 400 that does not quote the address", bad, w.Code, w.Body.String())
		}
	}
	if v, _, _ := pg.GetSetting("global_proxy"); v != gp {
		t.Fatalf("a refused proxy replaced the stored one: %q", v)
	}
}
