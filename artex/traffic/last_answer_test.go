package traffic

import (
	"crypto/tls"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
)

// A client that asks to close after the answer still gets it, body or not, also
// when it is the server that closes.
func TestLastAnswerArrives(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/closes" {
			w.Header().Set("Connection", "close")
		}
		w.Header().Set("Location", "/elsewhere")
		w.WriteHeader(http.StatusFound)
	}))
	defer srv.Close()
	tr, _, proxyURL := startProxy(t)
	proxyURL = tr.PanelProxyURL()
	c := proxyClient(t, tr, proxyURL)
	c.Transport.(*http.Transport).TLSClientConfig = &tls.Config{InsecureSkipVerify: true} // it is the library's certificate
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	for _, path := range []string{"/", "/closes"} {
		lost := ""
		for range 20 {
			req, _ := http.NewRequest(http.MethodGet, srv.URL+path, nil)
			req.Close = path == "/"
			resp, err := c.Do(req)
			if err != nil {
				lost = fmt.Sprint(lost, " ", err)
				continue
			}
			resp.Body.Close()
			if resp.StatusCode != http.StatusFound {
				t.Fatalf("%s: %s", path, resp.Status)
			}
		}
		if lost != "" {
			t.Errorf("%s: lost answers:%s", path, lost)
		}
	}
}
