package traffic

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// evidenceBodies reads an exchange the way the evidence store does, which refuses a
// body of another length than the exchange says.
func evidenceBodies(t *testing.T, tr *Traffic, id string) (req, resp string) {
	t.Helper()
	if err := tr.ReadEvidence(context.Background(), []string{id}, func(e EvidenceExchange) error {
		a, err := io.ReadAll(e.Request)
		if err != nil {
			return err
		}
		b, err := io.ReadAll(e.Response)
		if err != nil {
			return err
		}
		if int64(len(a)) != e.ReqLen || int64(len(b)) != e.RespLen {
			t.Errorf("request %d of %d bytes, response %d of %d", len(a), e.ReqLen, len(b), e.RespLen)
		}
		req, resp = string(a), string(b)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	return req, resp
}

func TestEventStreamAsEvidence(t *testing.T) {
	tr, _, proxyURL := startProxy(t)
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream; charset=utf-8")
		_, _ = io.WriteString(w, ": hi\n\nretry: 1500\nid: 1\nevent: greet\ndata: hello\ndata: world\n\ndata: {\"log\":\"canary-7\"}\n\n")
	}))
	t.Cleanup(srv.Close)
	resp, err := proxyClient(t, tr, proxyURL).Post(localhostURL(srv.URL)+"/chat", "application/json", strings.NewReader(`{"q":"logs"}`))
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	var id string
	waitFor(t, "both events", func() bool {
		exs := streamExchanges(t, tr, "%event-stream%")
		if len(exs) != 1 {
			return false
		}
		id = exs[0].id
		return len(allMessages(t, tr, id)) == 2
	})
	req, body := evidenceBodies(t, tr, id)
	if req != `{"q":"logs"}` || body != "event: greet\nid: 1\nretry: 1500\ndata: hello\ndata: world\n\ndata: {\"log\":\"canary-7\"}\n\n" {
		t.Fatalf("request %q\nresponse %q", req, body)
	}
}

func TestWebSocketAsEvidence(t *testing.T) {
	tr, s, f := unitStream(t, "ws.acme.example")
	long := strings.Repeat("x", maxStreamInline) + " the end"
	addWS(f, true, wsText, []byte(`{"subscribe":"other-account"}`))
	addWS(f, false, wsText, []byte(`{"secret":"canary-7"}`))
	addWS(f, false, wsBinary, []byte{0, 1, 255})
	addWS(f, false, wsText, []byte(long))
	addWS(f, false, wsText, []byte(strings.Repeat("y", maxStreamPayload+5)))
	s.WebSocketMessage(f)
	id := onlyExchange(t, tr)
	for range 2 { // while it is open, and after its end
		req, resp := evidenceBodies(t, tr, id)
		if req != `{"subscribe":"other-account"}`+"\n" {
			t.Fatalf("request %q", req)
		}
		if !strings.HasPrefix(resp, `{"secret":"canary-7"}`+"\nhex:0001ff\n"+long+"\nyyy") || !strings.HasSuffix(resp, "yyy\n[1048576 of 1048581 bytes recorded]\n") {
			t.Fatalf("response %.200q … %q", resp, resp[max(0, len(resp)-80):])
		}
		s.WebSocketEnd(f)
	}
}

// Another recorder than the proxy keeps the answer itself.
func TestEventStreamWithAnOrdinaryBody(t *testing.T) {
	tr, err := Open(t.TempDir(), "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = tr.Close() })
	f := newFlow("sse.acme.example", "GET", "/events", nil, []byte("data: canary-7\n\n"))
	f.Response.Header = http.Header{"Content-Type": {"text/event-stream"}}
	tr.proxy.Addons[0].(*sink).Response(f)
	var id string
	if err := tr.db.QueryRow(`SELECT id FROM exchanges`).Scan(&id); err != nil {
		t.Fatal(err)
	}
	if _, resp := evidenceBodies(t, tr, id); resp != "data: canary-7\n\n" {
		t.Fatalf("response %q", resp)
	}
}
