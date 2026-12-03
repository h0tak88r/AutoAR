package api

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"io/fs"
	"mime"
	"path/filepath"
	"regexp"
	"strings"
	"sync"

	"github.com/gin-gonic/gin"
	"github.com/h0tak88r/AutoAR/internal/version"
)

// The dashboard UI is compiled into the binary, so every asset is immutable
// for the life of the process. That lets us do the expensive work once, on
// first request, and keep it:
//
//   - gzip the bytes (the dashboard shipped ~1 MB of uncompressed JS/CSS on
//     every single page load, with nothing in front of it compressing);
//   - hash the bytes into a strong ETag, so a reload that does revalidate
//     costs a 304 instead of the whole file;
//   - rewrite the entry HTML's own asset references to carry ?v=<version>,
//     which lets those URLs be cached hard — the browser stops asking for
//     them at all until the next deploy changes the stamp.
//
// A deploy changes the binary, so it changes both the hashes and the stamp:
// there is no way to end up with a stale stylesheet against fresh markup,
// which is what the old blanket "Cache-Control: no-cache" was guarding
// against at the cost of re-downloading everything, forever.

type uiAsset struct {
	raw          []byte
	gz           []byte // nil when compression was not worth it
	etag         string
	gzETag       string
	contentType  string
	compressible bool
}

var (
	uiAssetMu    sync.RWMutex
	uiAssetCache = map[string]*uiAsset{}
)

// uiAssetStamp is the ?v= value stamped onto the entry HTML's asset URLs.
// It changes with every release, which is exactly when the embedded files
// can change.
func uiAssetStamp() string { return version.Version }

// uiStampRe matches an absolute /ui/... asset reference in an src= or href=
// attribute. Only static asset extensions are stamped — never a route, never
// a URL that already carries a query or fragment.
var uiStampRe = regexp.MustCompile(`(src|href)="(/ui/[^"?#]+\.(?:js|css|svg|png|webp|ico|woff2?))"`)

// stampUIHTML rewrites /ui/x.js to /ui/x.js?v=<version> so the asset can be
// served with a far-future immutable cache lifetime.
func stampUIHTML(data []byte) []byte {
	stamp := []byte("${1}=\"${2}?v=" + uiAssetStamp() + "\"")
	return uiStampRe.ReplaceAll(data, stamp)
}

// compressibleContentType reports whether gzipping a body of this type is
// worth the CPU. Images, fonts and archives are already compressed.
func compressibleContentType(ct string) bool {
	base := ct
	if i := strings.IndexByte(base, ';'); i >= 0 {
		base = base[:i]
	}
	base = strings.ToLower(strings.TrimSpace(base))
	if strings.HasPrefix(base, "text/") {
		return true
	}
	switch base {
	case "application/javascript", "text/javascript", "application/json",
		"application/xml", "application/wasm", "image/svg+xml",
		"application/manifest+json", "application/x-ndjson":
		return true
	}
	return false
}

// gzipMinBytes is the floor below which compression costs more in framing and
// CPU than it saves on the wire.
const gzipMinBytes = 1024

func buildUIAsset(fsys fs.FS, filePath string) (*uiAsset, error) {
	data, err := fs.ReadFile(fsys, filePath)
	if err != nil {
		return nil, err
	}

	contentType := mime.TypeByExtension(filepath.Ext(filePath))
	if contentType == "" {
		contentType = "application/octet-stream"
	}

	// The entry documents are the one thing the browser must re-fetch after a
	// deploy, so they carry the version stamp for everything else.
	if strings.HasSuffix(strings.ToLower(filePath), ".html") {
		data = stampUIHTML(data)
	}

	a := &uiAsset{raw: data, contentType: contentType}
	sum := sha256.Sum256(data)
	a.etag = `"` + hex.EncodeToString(sum[:16]) + `"`
	a.compressible = compressibleContentType(contentType)

	if a.compressible && len(data) >= gzipMinBytes {
		var buf bytes.Buffer
		zw, zerr := gzip.NewWriterLevel(&buf, gzip.BestCompression)
		if zerr == nil {
			if _, werr := zw.Write(data); werr == nil {
				if cerr := zw.Close(); cerr == nil && buf.Len() < len(data) {
					a.gz = append([]byte(nil), buf.Bytes()...)
					a.gzETag = `"` + hex.EncodeToString(sum[:16]) + `-gz"`
				}
			} else {
				_ = zw.Close()
			}
		}
	}
	return a, nil
}

func uiAssetFor(fsys fs.FS, filePath string) (*uiAsset, error) {
	uiAssetMu.RLock()
	a := uiAssetCache[filePath]
	uiAssetMu.RUnlock()
	if a != nil {
		return a, nil
	}
	built, err := buildUIAsset(fsys, filePath)
	if err != nil {
		return nil, err
	}
	uiAssetMu.Lock()
	// Another request may have built it first; either copy is equivalent.
	if existing := uiAssetCache[filePath]; existing != nil {
		a = existing
	} else {
		uiAssetCache[filePath] = built
		a = built
	}
	uiAssetMu.Unlock()
	return a, nil
}

// clientAcceptsGzip reports whether the client advertised gzip. Parsed rather
// than substring-matched so "gzip;q=0" is honoured as a refusal.
func clientAcceptsGzip(h string) bool {
	for _, part := range strings.Split(h, ",") {
		name := strings.TrimSpace(part)
		q := ""
		if i := strings.IndexByte(name, ';'); i >= 0 {
			q = strings.ToLower(strings.TrimSpace(name[i+1:]))
			name = strings.TrimSpace(name[:i])
		}
		if !strings.EqualFold(name, "gzip") {
			continue
		}
		if strings.HasPrefix(q, "q=") {
			switch strings.TrimSpace(strings.TrimPrefix(q, "q=")) {
			case "0", "0.0", "0.00", "0.000":
				return false
			}
		}
		return true
	}
	return false
}

// etagMatches reports whether an If-None-Match header covers the ETag we are
// about to serve. "*" matches anything; a W/ prefix is ignored, as the weak
// and strong forms of our own tag are the same representation.
func etagMatches(header, etag string) bool {
	if header == "" || etag == "" {
		return false
	}
	for _, part := range strings.Split(header, ",") {
		cand := strings.TrimSpace(part)
		if cand == "*" {
			return true
		}
		cand = strings.TrimPrefix(cand, "W/")
		if cand == etag {
			return true
		}
	}
	return false
}

// uiCacheControl picks the caching policy for one request. A URL carrying the
// current version stamp names a representation that cannot change, so it is
// cached hard; everything else revalidates, which the ETag makes cheap.
func uiCacheControl(c *gin.Context, filePath string) string {
	if strings.HasSuffix(strings.ToLower(filePath), ".html") {
		return "no-cache"
	}
	if c.Query("v") == uiAssetStamp() {
		return "public, max-age=31536000, immutable"
	}
	return "no-cache"
}
