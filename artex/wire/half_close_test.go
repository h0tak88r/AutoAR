package wire

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

// A server that watches for the client leaving must still answer. net/http
// cancels the request context when the client closes its write side.
func TestPlainHTTPKeepsWriteSideOpen(t *testing.T) {
	t.Parallel()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-r.Context().Done():
			http.Error(w, "client left", http.StatusInternalServerError)
		case <-time.After(200 * time.Millisecond):
			_, _ = io.WriteString(w, "done")
		}
	}))
	defer srv.Close()
	dial := (&net.Dialer{}).DialContext
	req := RawHTTPRequest{URL: srv.URL + "/slow"}

	res, err := DoRawHTTP(context.Background(), req, dial)
	if err != nil || res.StatusCode != http.StatusOK || string(res.Body) != "done" {
		t.Errorf("RawHTTP: status=%d body=%q err=%v", res.StatusCode, res.Body, err)
	}
	race, err := RaceHTTP(context.Background(), RaceHTTPRequest{Single: &req, Count: 3}, dial)
	if err != nil || race.StatusDistribution[http.StatusOK] != 3 {
		t.Errorf("RaceHTTP: statuses=%v err=%v, want 3x200", race.StatusDistribution, err)
	}
}

// readSent returns what the client sent, taking 150 ms of silence as the end: the
// client keeps its write side open, so there is no EOF to wait for.
func readSent(conn net.Conn) []byte {
	var data []byte
	buf := make([]byte, 32<<10)
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	for {
		n, err := conn.Read(buf)
		data = append(data, buf[:n]...)
		if err != nil {
			return data
		}
		_ = conn.SetReadDeadline(time.Now().Add(150 * time.Millisecond))
	}
}
