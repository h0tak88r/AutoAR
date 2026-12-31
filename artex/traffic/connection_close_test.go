package traffic

import (
	"bufio"
	"crypto/tls"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// Python's urllib, and the scanners built on it, ask for the end of the connection with
// every request. A target may do that without saying so in its answer, and the proxy
// library then ended the client's side too, before the answer was written: the target
// had done what was asked, and the program saw nothing.
func TestAnswerOfATargetThatClosesArrives(t *testing.T) {
	helper := httptest.NewUnstartedServer(nil)
	helper.StartTLS()
	defer helper.Close()
	ln, err := tls.Listen("tcp", "127.0.0.1:0", helper.TLS)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	seen := make(chan string, 8)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				for r := bufio.NewReader(c); ; {
					req, err := http.ReadRequest(r)
					if err != nil {
						return
					}
					seen <- req.Header.Get("X-Case") + " " + strings.Join(req.Header["Connection"], "|")
					_, _ = io.WriteString(c, "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello")
					if req.Close {
						return
					}
				}
			}()
		}
	}()
	tr, _, proxyURL := startProxy(t)
	proxyURL = tr.PanelProxyURL()
	for name, header := range map[string]string{"asked": "close", "kept": "", "hop-by-hop": "X-Forwarded-For"} {
		req, _ := http.NewRequest("GET", "https://"+strings.Replace(ln.Addr().String(), "127.0.0.1", "localhost", 1)+"/", nil)
		req.Header.Set("X-Case", name)
		if header != "" {
			req.Header.Set("Connection", header)
		}
		resp, err := proxyClient(t, tr, proxyURL).Do(req)
		if err != nil {
			t.Errorf("%s: no answer: %v", name, err)
			<-seen
			continue
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != 200 || string(body) != "hello" {
			t.Errorf("%s: %d %q", name, resp.StatusCode, body)
		}
		// Any other list names headers, which is a test of its own.
		if got, want := <-seen, name+" "+map[bool]string{true: header}[header != "close"]; got != want {
			t.Errorf("the target saw %q, want %q", got, want)
		}
	}
}
