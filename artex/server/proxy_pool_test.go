package server

import (
	"encoding/json"
	"strconv"
	"strings"
	"testing"
)

func decodeProxyPoolDTO(t *testing.T, body []byte) proxyPoolDTO {
	t.Helper()
	var out proxyPoolDTO
	if err := json.Unmarshal(body, &out); err != nil {
		t.Fatalf("decode %s: %v", body, err)
	}
	return out
}

// Activating an entry makes it the global proxy and reports each apply step;
// a new address on the active entry follows; setting the global proxy by hand
// deactivates the pool, and echoing the masked value does not.
func TestProxyPoolActivateAPI(t *testing.T) {
	s, _, request := trafficEvidenceServer(t)
	pg := s.m.PG()
	clean := func() { pg.Exec(`DELETE FROM proxy_pool WHERE label LIKE 't-ppact-%'`) }
	clean()
	t.Cleanup(func() {
		if err := s.m.SetGlobalProxy(""); err != nil {
			t.Errorf("clear the global proxy: %v", err)
		}
		clean()
	})
	const secret = "ppact-plain-pass-0001"
	create := func(label, addr string, enabled bool) proxyPoolDTO {
		t.Helper()
		body := `{"label":"` + label + `","address":"` + addr + `","enabled":` + strconv.FormatBool(enabled) + `}`
		resp := request("POST", "/api/proxy-pool", body)
		if resp.Code != 200 {
			t.Fatalf("create %s: HTTP %d %s", label, resp.Code, resp.Body.String())
		}
		return decodeProxyPoolDTO(t, resp.Body.Bytes())
	}
	a := create("t-ppact-a", "http://u:"+secret+"@ppact-a.example:3128", true)
	b := create("t-ppact-b", "socks5://ppact-b.example", true)
	off := create("t-ppact-off", "http://ppact-off.example", false)
	path := func(id int64, suffix string) string { return "/api/proxy-pool/" + strconv.FormatInt(id, 10) + suffix }
	stored := func(id int64) string {
		t.Helper()
		e, err := pg.GetProxyPoolEntry(id)
		if err != nil {
			t.Fatal(err)
		}
		return e.Address
	}

	resp := request("POST", path(a.ID, "/activate"), "")
	if resp.Code != 200 || strings.Contains(resp.Body.String(), secret) {
		t.Fatalf("activate a: HTTP %d, or the address returned: %s", resp.Code, resp.Body.String())
	}
	got := decodeProxyPoolDTO(t, resp.Body.Bytes())
	if !got.Active || got.Applied == nil || !got.Applied.Saved || got.Applied.Recorder != applyOK || got.Applied.BrowserSync != applyOK {
		t.Fatalf("activate a = %+v applied=%+v", got, got.Applied)
	}
	if s.m.GlobalProxy() != stored(a.ID) {
		t.Fatal("the active entry is not the global proxy")
	}
	settings := request("GET", "/api/settings", "").Body.String()
	if strings.Contains(settings, secret) || !strings.Contains(settings, `"global_proxy_pool_entry":{"id":`+strconv.FormatInt(a.ID, 10)) {
		t.Fatalf("settings do not name the active entry, or return its address: %s", settings)
	}

	if resp := request("POST", path(b.ID, "/activate"), ""); resp.Code != 200 {
		t.Fatalf("activate b: HTTP %d %s", resp.Code, resp.Body.String())
	}
	if s.m.GlobalProxy() != stored(b.ID) {
		t.Fatal("switching entries did not switch the global proxy")
	}

	// A new address on the active entry follows; a label change does not apply anything.
	resp = request("PATCH", path(b.ID, ""), `{"address":"socks5://ppact-b2.example:9050"}`)
	if got := decodeProxyPoolDTO(t, resp.Body.Bytes()); resp.Code != 200 || got.Applied == nil || !got.Applied.Saved {
		t.Fatalf("move the active entry: HTTP %d %s", resp.Code, resp.Body.String())
	}
	if s.m.GlobalProxy() != "socks5://ppact-b2.example:9050" {
		t.Fatalf("the active entry moved but the global proxy is %q", s.m.GlobalProxy())
	}
	resp = request("PATCH", path(b.ID, ""), `{"label":"t-ppact-b-renamed","address":"__masked__"}`)
	if resp.Code != 200 || strings.Contains(resp.Body.String(), `"applied"`) {
		t.Fatalf("relabel the active entry: HTTP %d %s", resp.Code, resp.Body.String())
	}

	// Echoing the masked global proxy back keeps the pool active.
	if resp := request("PUT", "/api/settings", `{"global_proxy":"__masked__"}`); resp.Code != 200 {
		t.Fatalf("PUT masked: HTTP %d %s", resp.Code, resp.Body.String())
	}
	if act, _ := pg.ActiveProxyPoolEntry(); act == nil || act.ID != b.ID {
		t.Fatal("a masked echo of the global proxy deactivated the pool")
	}
	// A value typed in deactivates it.
	if resp := request("PUT", "/api/settings", `{"global_proxy":"http://manual.example:8080"}`); resp.Code != 200 {
		t.Fatalf("PUT manual: HTTP %d %s", resp.Code, resp.Body.String())
	}
	if act, _ := pg.ActiveProxyPoolEntry(); act != nil {
		t.Fatal("a manual global proxy left an entry active")
	}
	if s.m.GlobalProxy() != "http://manual.example:8080" || !strings.Contains(request("GET", "/api/settings", "").Body.String(), `"global_proxy_pool_entry":null`) {
		t.Fatal("the manual global proxy is not the one in force")
	}

	for _, c := range []struct {
		path string
		want int
	}{
		{path(off.ID, "/activate"), 409},
		{"/api/proxy-pool/4611686018427387904/activate", 404},
		{"/api/proxy-pool/abc/activate", 400},
	} {
		if resp := request("POST", c.path, ""); resp.Code != c.want {
			t.Errorf("POST %s: HTTP %d, want %d (%s)", c.path, resp.Code, c.want, resp.Body.String())
		}
	}
	if s.m.GlobalProxy() != "http://manual.example:8080" {
		t.Fatal("a refused activation changed the global proxy")
	}
}
