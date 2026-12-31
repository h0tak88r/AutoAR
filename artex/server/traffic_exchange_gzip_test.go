package server

import (
	"bytes"
	"compress/gzip"
	"encoding/base64"
	"encoding/json"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/traffic"
)

// The console's exchange view must show the text of a gzip response.
func TestExchangeViewShowsGzipText(t *testing.T) {
	t.Parallel()
	tr, err := traffic.Open(t.TempDir(), "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tr.Close()
	var gz bytes.Buffer
	w := gzip.NewWriter(&gz)
	w.Write([]byte("<h1>Welcome admin</h1>"))
	w.Close()
	har := `{"log":{"version":"1.2","entries":[{"startedDateTime":"2026-12-25T10:00:00Z","_artexExchangeId":"x1",
	"request":{"method":"GET","url":"http://a.test/","headers":[{"name":"Accept-Encoding","value":"gzip"}]},
	"response":{"status":200,"headers":[{"name":"Content-Type","value":"text/html"},{"name":"Content-Encoding","value":"gzip"}],
	"content":{"mimeType":"text/html","encoding":"base64","text":"` + base64.StdEncoding.EncodeToString(gz.Bytes()) + `"}}}]}}`
	if res, err := tr.ImportHAR([]byte(har), traffic.HARImportOptions{}); err != nil || res.Imported != 1 {
		t.Fatal(res, err)
	}
	s := &Server{m: &Manager{traffic: tr}}
	rec := httptest.NewRecorder()
	s.getTrafficExchange(rec, httptest.NewRequest("GET", "/api/traffic/exchange?id="+url.QueryEscape("x1"), nil))
	var out struct{ Resp string }
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatal(rec.Body.String())
	}
	if !strings.Contains(out.Resp, "Welcome admin") {
		t.Fatalf("GET /api/traffic/exchange shows unreadable body: %q", out.Resp)
	}
}
