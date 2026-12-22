package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestTestGlobalProxyUsesSavedProxyAndHidesCredentials(t *testing.T) {
	// A forward proxy that answers every request with an egress IP.
	var gotAuth string
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Proxy-Authorization")
		_, _ = w.Write([]byte("203.0.113.7\n"))
	}))
	defer proxy.Close()
	old := globalProxyTestURL
	globalProxyTestURL = "http://egress.test/"
	defer func() { globalProxyTestURL = old }()

	saved := strings.Replace(proxy.URL, "http://", "http://user:s3cret@", 1)
	s := &Server{m: &Manager{globalProxy: saved}}
	call := func(body string) map[string]any {
		rec := httptest.NewRecorder()
		s.testGlobalProxy(rec, httptest.NewRequest("POST", "/api/settings/global-proxy/test", strings.NewReader(body)))
		if strings.Contains(rec.Body.String(), "s3cret") {
			t.Fatalf("response leaks credentials: %s", rec.Body.String())
		}
		var out map[string]any
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
			t.Fatal(err)
		}
		return out
	}

	out := call(`{"global_proxy":"` + maskedSecret(saved) + `"}`)
	if out["ok"] != true || out["ip"] != "203.0.113.7" {
		t.Fatalf("masked placeholder should test the saved proxy: %v", out)
	}
	if gotAuth == "" {
		t.Fatal("saved proxy credentials were not sent to the proxy")
	}

	if out := call(`{"global_proxy":"ftp://user:s3cret@host:21"}`); out["ok"] != false {
		t.Fatalf("invalid scheme should fail: %v", out)
	}
	if out := call(`{"global_proxy":"socks5://user:s3cret@127.0.0.1:1"}`); out["ok"] != false {
		t.Fatalf("unreachable proxy should fail: %v", out)
	}
}

func TestTestGlobalProxyMapsProxyAuthRequired(t *testing.T) {
	// A proxy that rejects every request with 407 and a proxy-specific body.
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusProxyAuthRequired)
		_, _ = w.Write([]byte("Proxy Authentication Required by squid/6.1\n"))
	}))
	defer proxy.Close()
	old := globalProxyTestURL
	globalProxyTestURL = "http://egress.test/"
	defer func() { globalProxyTestURL = old }()

	saved := strings.Replace(proxy.URL, "http://", "http://user:s3cret@", 1)
	s := &Server{m: &Manager{globalProxy: saved}}
	rec := httptest.NewRecorder()
	s.testGlobalProxy(rec, httptest.NewRequest("POST", "/api/settings/global-proxy/test", strings.NewReader(`{"global_proxy":"`+maskedSecret(saved)+`"}`)))

	respBody := rec.Body.String()
	if strings.Contains(respBody, "s3cret") || strings.Contains(respBody, "squid") {
		t.Fatalf("response leaks the proxy address or its raw response: %s", respBody)
	}
	var out map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if out["ok"] != false || out["error"] != "proxy authentication failed" {
		t.Fatalf("407 should map to the fixed message: %v", out)
	}
}
