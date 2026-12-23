package dns

import (
	"compress/gzip"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/h0tak88r/AutoAR/internal/scanner/nuclei"
)

// TestTakeoverScanCapsResponseSize: the takeover engine is built here, not by
// nuclei.buildEngine, and must stop reading a page at the same size.
func TestTakeoverScanCapsResponseSize(t *testing.T) {
	if testing.Short() {
		t.Skip("builds a real nuclei engine")
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Encoding", "gzip")
		zw := gzip.NewWriter(w)
		_, _ = io.WriteString(zw, "autoar-start"+strings.Repeat("a", nuclei.MaxResponseRead)+"autoar-end")
		_ = zw.Close()
	}))
	defer srv.Close()

	dir := t.TempDir()
	tpl := "id: autoar-takeover-tpl\ninfo:\n  name: size\n  author: autoar\n  severity: high\n" +
		"http:\n  - method: GET\n    path:\n      - \"{{BaseURL}}/\"\n    matchers:\n"
	for _, m := range []string{"start", "end"} {
		tpl += "      - type: word\n        name: " + m + "\n        words:\n          - \"autoar-" + m + "\"\n"
	}
	targets, out := filepath.Join(dir, "targets.txt"), filepath.Join(dir, "out.json")
	tplDir := filepath.Join(dir, "takeovers")
	if err := os.Mkdir(tplDir, 0o700); err != nil {
		t.Fatal(err)
	}
	for path, data := range map[string]string{targets: srv.URL + "\n", filepath.Join(tplDir, "size.yaml"): tpl} {
		if err := os.WriteFile(path, []byte(data), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := runNucleiTakeoverSDK(targets, tplDir, out); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(got), `"matcher-name":"start"`) || strings.Contains(string(got), `"matcher-name":"end"`) {
		t.Fatalf("want a match at the start of the page and none past %d bytes, got: %s", nuclei.MaxResponseRead, got)
	}
}
