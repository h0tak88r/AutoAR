package traffic

import (
	"bytes"
	"compress/gzip"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// Replaying a captured request keeps its Accept-Encoding; the response shown
// to the operator must still be readable.
func TestReplayRawIsReadable(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		w.Header().Set("Content-Encoding", "gzip")
		gz := gzip.NewWriter(w)
		io.WriteString(gz, "<h1>Welcome admin</h1>")
		gz.Close()
	}))
	defer target.Close()
	tr, _, _ := startProxy(t)
	res, err := tr.Replay(context.Background(), ReplayRequest{Method: "GET", URL: target.URL,
		Headers: []ReplayHeader{{Name: "Accept-Encoding", Value: "gzip, deflate, br"}}})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(res.Raw, "Welcome admin") {
		t.Fatalf("replay response is unreadable: %q", res.Raw)
	}
}

// A body cut in the middle, or longer than the limit, must not look complete.
func TestDecodeBodyFullReportsCompleteness(t *testing.T) {
	gz := func(s string) []byte {
		var b bytes.Buffer
		w := gzip.NewWriter(&b)
		_, _ = io.WriteString(w, s)
		_ = w.Close()
		return b.Bytes()
	}
	h := http.Header{"Content-Encoding": {"gzip"}}
	text := gz("0123456789")
	for _, c := range []struct {
		name     string
		body     []byte
		limit    int
		want     string
		complete bool
	}{
		{"whole", text, 100, "0123456789", true},
		{"exactly the limit", text, 10, "0123456789", true},
		{"over the limit", text, 9, "012345678", false},
		{"cut stream", text[:len(text)-8], 100, "0123456789", false},
	} {
		out, complete, ok := decodeBodyFull(h, bytes.NewReader(c.body), c.limit)
		if !ok || string(out) != c.want || complete != c.complete {
			t.Errorf("%s: %q complete=%v ok=%v", c.name, out, complete, ok)
		}
	}
}
