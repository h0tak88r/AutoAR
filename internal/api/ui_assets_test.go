package api

import (
	"bytes"
	"compress/gzip"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/h0tak88r/AutoAR/internal/version"
)

func uiGet(t *testing.T, target string, headers map[string]string) *httptest.ResponseRecorder {
	t.Helper()
	gin.SetMode(gin.TestMode)
	r := gin.New()
	r.GET("/ui", serveDashboardUI)
	r.GET("/ui/*filepath", serveDashboardUI)
	req := httptest.NewRequest(http.MethodGet, target, nil)
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	return w
}

// A browser that asks for gzip must get gzip: the dashboard used to ship
// roughly a megabyte of uncompressed JS and CSS on every page load.
func TestUIAssetsGzipped(t *testing.T) {
	plain := uiGet(t, "/ui/styles.css", nil)
	if plain.Code != http.StatusOK {
		t.Fatalf("styles.css: status = %d, want 200", plain.Code)
	}
	if enc := plain.Header().Get("Content-Encoding"); enc != "" {
		t.Errorf("client sent no Accept-Encoding but got Content-Encoding = %q", enc)
	}

	gz := uiGet(t, "/ui/styles.css", map[string]string{"Accept-Encoding": "gzip, deflate, br"})
	if gz.Code != http.StatusOK {
		t.Fatalf("styles.css gzip: status = %d, want 200", gz.Code)
	}
	if enc := gz.Header().Get("Content-Encoding"); enc != "gzip" {
		t.Fatalf("Content-Encoding = %q, want gzip", enc)
	}
	if v := gz.Header().Get("Vary"); !strings.Contains(v, "Accept-Encoding") {
		t.Errorf("Vary = %q, must include Accept-Encoding", v)
	}
	if gz.Body.Len() >= plain.Body.Len() {
		t.Errorf("gzip body %d bytes is not smaller than plain %d", gz.Body.Len(), plain.Body.Len())
	}

	zr, err := gzip.NewReader(bytes.NewReader(gz.Body.Bytes()))
	if err != nil {
		t.Fatalf("gzip reader: %v", err)
	}
	got, err := io.ReadAll(zr)
	if err != nil {
		t.Fatalf("gzip read: %v", err)
	}
	if !bytes.Equal(got, plain.Body.Bytes()) {
		t.Error("decompressed body differs from the uncompressed response")
	}
}

// "gzip;q=0" is a refusal, not a request.
func TestUIAssetsGzipQZeroRefused(t *testing.T) {
	w := uiGet(t, "/ui/styles.css", map[string]string{"Accept-Encoding": "gzip;q=0, identity"})
	if enc := w.Header().Get("Content-Encoding"); enc != "" {
		t.Errorf("gzip;q=0 should be honoured as a refusal, got Content-Encoding = %q", enc)
	}
}

// A reload must cost a 304, not the whole file again — the old handler set
// Cache-Control: no-cache with no validator at all, so nothing could 304.
func TestUIAssetsETagRevalidates(t *testing.T) {
	for _, enc := range []string{"", "gzip"} {
		hdr := map[string]string{}
		if enc != "" {
			hdr["Accept-Encoding"] = enc
		}
		first := uiGet(t, "/ui/styles.css", hdr)
		etag := first.Header().Get("ETag")
		if etag == "" {
			t.Fatalf("Accept-Encoding=%q: no ETag on the first response", enc)
		}

		hdr["If-None-Match"] = etag
		second := uiGet(t, "/ui/styles.css", hdr)
		if second.Code != http.StatusNotModified {
			t.Errorf("Accept-Encoding=%q: revalidation status = %d, want 304", enc, second.Code)
		}
		if second.Body.Len() != 0 {
			t.Errorf("Accept-Encoding=%q: 304 carried %d bytes of body", enc, second.Body.Len())
		}
		if got := second.Header().Get("ETag"); got != etag {
			t.Errorf("Accept-Encoding=%q: 304 ETag = %q, want %q", enc, got, etag)
		}
	}

	// The gzip and identity bodies are different representations, so they must
	// not share a tag — otherwise a shared cache can hand a client the wrong one.
	plain := uiGet(t, "/ui/styles.css", nil).Header().Get("ETag")
	gz := uiGet(t, "/ui/styles.css", map[string]string{"Accept-Encoding": "gzip"}).Header().Get("ETag")
	if plain == gz {
		t.Errorf("gzip and identity share ETag %q", plain)
	}
}

// The entry HTML stamps its own asset URLs with the release version, and a
// stamped URL is what earns the far-future cache lifetime.
func TestUIAssetsStampedAndImmutable(t *testing.T) {
	idx := uiGet(t, "/ui", nil)
	if idx.Code != http.StatusOK {
		t.Fatalf("/ui: status = %d, want 200", idx.Code)
	}
	body := idx.Body.String()
	want := "/ui/styles.css?v=" + version.Version
	if !strings.Contains(body, want) {
		t.Errorf("index.html does not reference %q", want)
	}
	if strings.Contains(body, `href="/ui/styles.css"`) {
		t.Error("index.html still references an unstamped styles.css")
	}
	if cc := idx.Header().Get("Cache-Control"); cc != "no-cache" {
		t.Errorf("index.html Cache-Control = %q, want no-cache — it is the entry point", cc)
	}

	stamped := uiGet(t, "/ui/styles.css?v="+version.Version, nil)
	cc := stamped.Header().Get("Cache-Control")
	if !strings.Contains(cc, "immutable") || !strings.Contains(cc, "max-age=31536000") {
		t.Errorf("stamped asset Cache-Control = %q, want a far-future immutable policy", cc)
	}

	// A stale or absent stamp must not be cached hard, or a deploy could leave
	// a browser pinned to last release's JavaScript.
	for _, target := range []string{"/ui/styles.css", "/ui/styles.css?v=0.0.0-old"} {
		if cc := uiGet(t, target, nil).Header().Get("Cache-Control"); cc != "no-cache" {
			t.Errorf("GET %s: Cache-Control = %q, want no-cache", target, cc)
		}
	}
}

// Nothing in the page bundle may block the parser.
func TestUIScriptsDeferred(t *testing.T) {
	body := uiGet(t, "/ui", nil).Body.String()
	if n := strings.Count(body, "<script src="); n != 0 {
		t.Errorf("%d blocking <script src> tags remain in index.html", n)
	}
	if n := strings.Count(body, "<script defer src="); n < 50 {
		t.Errorf("only %d deferred script tags found; expected the whole bundle", n)
	}
}

// Already-compressed formats must not be re-compressed.
func TestUIAssetsSkipsIncompressible(t *testing.T) {
	for _, ct := range []string{"image/png", "font/woff2", "image/webp", "application/zip"} {
		if compressibleContentType(ct) {
			t.Errorf("compressibleContentType(%q) = true, want false", ct)
		}
	}
	for _, ct := range []string{"text/css; charset=utf-8", "text/javascript", "application/javascript", "image/svg+xml", "application/json"} {
		if !compressibleContentType(ct) {
			t.Errorf("compressibleContentType(%q) = false, want true", ct)
		}
	}
}
