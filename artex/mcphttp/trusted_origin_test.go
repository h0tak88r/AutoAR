package mcphttp

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
)

func TestTrustedOriginMayBeOnLoopback(t *testing.T) {
	t.Setenv(AllowLocalTargetsEnv, "")
	t.Cleanup(func() { SetTrustedOrigin(nil) })
	h := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(204) })
	autoar, other := httptest.NewServer(h), httptest.NewServer(h)
	defer autoar.Close()
	defer other.Close()
	reach := func(raw string) bool {
		u, _ := url.Parse(raw)
		tr := mcpTransport(u, false)
		defer tr.CloseIdleConnections()
		resp, err := (&http.Client{Transport: tr}).Get(raw)
		if err == nil {
			resp.Body.Close()
		}
		return err == nil
	}
	if reach(autoar.URL) {
		t.Fatal("loopback is open before an origin is trusted")
	}
	u, _ := url.Parse(autoar.URL)
	SetTrustedOrigin(u)
	if !reach(autoar.URL + "/mcp") {
		t.Fatal("the trusted origin is refused")
	}
	if reach(other.URL) {
		t.Fatal("another loopback port is open")
	}
	if err := dialControl(u)("tcp", "169.254.169.254:80", nil); err == nil {
		t.Fatal("the trusted origin may resolve to the metadata address")
	}
}
