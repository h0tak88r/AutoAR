package traffic

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

// A tested target sending a malformed HTTP status line on one port must not
// disable MITM interception or recording for subsequent requests on that port
// or on any other port of the same hostname.
func TestMalformedTargetResponseDoesNotDisableRecording(t *testing.T) {
	var brokenSent atomic.Bool
	portA := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if brokenSent.CompareAndSwap(false, true) {
			if hj, ok := w.(http.Hijacker); ok {
				c, _, err := hj.Hijack()
				if err == nil {
					_, _ = io.WriteString(c, "HTTP/1.1 banana\r\n\r\n")
					_ = c.Close()
					return
				}
			}
		}
		w.Header().Set("Content-Type", "text/plain")
		_, _ = io.WriteString(w, "port-a-secret-body-"+r.URL.Path)
	}))
	defer portA.Close()

	portB := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		_, _ = io.WriteString(w, "port-b-secret-body-"+r.URL.Path)
	}))
	defer portB.Close()

	tr, _, _ := startProxy(t)
	client := proxyClient(t, tr, tr.PanelProxyURL())
	client.Transport.(*http.Transport).DisableKeepAlives = true

	urlA := localhostURL(portA.URL)
	urlB := localhostURL(portB.URL)

	// Trigger malformed HTTP response on port A; the affected request must fail with 502.
	resp, err := client.Get(urlA + "/trigger")
	if err != nil {
		t.Fatalf("malformed target reply GET error = %v, want HTTP 502", err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadGateway {
		t.Fatalf("malformed target reply status = %d, want 502", resp.StatusCode)
	}
	if !brokenSent.Load() {
		t.Fatal("port A never sent the malformed HTTP reply")
	}
	if tr.tunneling("localhost") {
		t.Fatal("malformed target response enabled unrecorded passthrough for localhost")
	}

	// Valid requests on BOTH port A and port B must succeed and be recorded in full.
	for _, tc := range []struct {
		url, wantBody string
	}{
		{urlA + "/after-1", "port-a-secret-body-/after-1"},
		{urlA + "/after-2", "port-a-secret-body-/after-2"},
		{urlB + "/shop-1", "port-b-secret-body-/shop-1"},
		{urlB + "/shop-2", "port-b-secret-body-/shop-2"},
	} {
		r, gerr := client.Get(tc.url)
		if gerr != nil {
			t.Fatalf("GET %s failed: %v", tc.url, gerr)
		}
		body, _ := io.ReadAll(r.Body)
		r.Body.Close()
		if r.StatusCode != http.StatusOK || string(body) != tc.wantBody {
			t.Fatalf("GET %s = %d %q, want 200 %q", tc.url, r.StatusCode, body, tc.wantBody)
		}
		var id string
		waitFor(t, "recorded "+tc.url, func() bool {
			return tr.DB().QueryRow(`SELECT id FROM exchanges WHERE url=?`, tc.url).Scan(&id) == nil
		})
		_, rawResp, err := tr.Get(id)
		if err != nil {
			t.Fatalf("Get(%s): %v", id, err)
		}
		if !strings.Contains(rawResp, tc.wantBody) {
			t.Fatalf("recorded response for %s missing %q: %s", tc.url, tc.wantBody, rawResp)
		}
	}
	if tr.tunneling("localhost") {
		t.Fatal("localhost unexpectedly marked for passthrough after valid traffic")
	}
}
