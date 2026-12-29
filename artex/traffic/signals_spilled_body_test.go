package traffic

import (
	"bytes"
	"compress/zlib"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/iotest"

	"github.com/andybalholm/brotli"
)

// A response body above maxInlineBody goes to the blob store and keeps only a
// preview inline. The passive detectors promise to look at the first
// signalMaxBodyParse bytes of every text response, so they must read the blob,
// not the preview.
func TestTrafficSignalsReadSpilledResponseBody(t *testing.T) {
	t.Parallel()
	tr, _ := openTraffic(t)
	const aws = "AKIAIOSFODNN7SPILLED"
	// The key sits past the 8 KiB inline preview but well inside the 128 KiB
	// the detectors cover; the padding pushes the body past maxInlineBody.
	head := strings.Repeat("var a=1;\n", 2000) // ~18 KiB
	body := head + `var k="` + aws + `";` + "\n" + strings.Repeat("/* pad */\n", (maxInlineBody/10)+100)
	if len(body) <= maxInlineBody || len(head) <= blobPreview || len(head) >= signalMaxBodyParse {
		t.Fatalf("fixture sizes wrong: body=%d head=%d", len(body), len(head))
	}
	plain := ExternalExchange{
		Method:          "GET",
		URL:             "https://spill.example.test/static/app.js",
		Status:          200,
		ResponseHeaders: map[string]string{"Content-Type": "application/javascript"},
		ResponseBody:    body,
	}
	gz := ExternalExchange{
		Method:          "GET",
		URL:             "https://spillgz.example.test/static/app.js",
		Status:          200,
		ResponseHeaders: map[string]string{"Content-Type": "application/javascript", "Content-Encoding": "gzip"},
		// Compressible padding: a gzip body above maxInlineBody needs
		// incompressible bytes, so build it from a pseudo-random tail.
		ResponseBody: gzipBytes(t, `var k="`+aws+`";`+"\n"+pseudoRandomText(maxInlineBody*2)),
	}
	if len(gz.ResponseBody) <= maxInlineBody {
		t.Fatalf("gzip fixture not spilled: %d bytes", len(gz.ResponseBody))
	}
	for _, e := range []ExternalExchange{plain, gz} {
		if err := tr.RecordExternal(e); err != nil {
			t.Fatal(err)
		}
	}
	for _, host := range []string{"spill.example.test", "spillgz.example.test"} {
		rep, err := tr.Signals(context.Background(), host, 50)
		if err != nil {
			t.Fatal(err)
		}
		found := false
		for _, s := range rep.Signals {
			if s.Kind == "secret_leak" && s.Param == "aws_access_key" {
				found = true
			}
		}
		if !found {
			t.Errorf("%s: no aws_access_key secret_leak signal for a spilled response body; got %+v", host, rep.Signals)
		}
	}
}

// When the blob of a spilled body cannot be opened, the detectors still scan
// the inline preview, as they did before spilled bodies were read.
func TestTrafficSignalsFallBackToPreviewWhenBlobMissing(t *testing.T) {
	t.Parallel()
	tr, _ := openTraffic(t)
	const aws = "AKIAIOSFODNN7PREVIEW"
	// The key sits inside the inline preview; the padding spills the body.
	body := `var k="` + aws + `";` + "\n" + strings.Repeat("/* pad */\n", (maxInlineBody/10)+100)
	if err := tr.RecordExternal(ExternalExchange{
		Method:          "GET",
		URL:             "https://noblob.example.test/static/app.js",
		Status:          200,
		ResponseHeaders: map[string]string{"Content-Type": "application/javascript"},
		ResponseBody:    body,
	}); err != nil {
		t.Fatal(err)
	}
	if err := os.RemoveAll(filepath.Join(tr.dir, "_blobs")); err != nil {
		t.Fatal(err)
	}
	rep, err := tr.Signals(context.Background(), "noblob.example.test", 50)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range rep.Signals {
		if s.Kind == "secret_leak" && s.Param == "aws_access_key" {
			return
		}
	}
	t.Errorf("no aws_access_key secret_leak signal from the inline preview with the blob missing; got %+v", rep.Signals)
}

// A report built from the preview because a blob was missing is not cached:
// once the blob is back, the next scan reads it and finds what lies past the
// preview.
func TestTrafficSignalsRescanAfterBlobRestored(t *testing.T) {
	t.Parallel()
	tr, _ := openTraffic(t)
	const aws = "AKIAIOSFODNN7RESTORE"
	head := strings.Repeat("var a=1;\n", 2000) // past the inline preview
	body := head + `var k="` + aws + `";` + "\n" + strings.Repeat("/* pad */\n", (maxInlineBody/10)+100)
	if err := tr.RecordExternal(ExternalExchange{
		Method:          "GET",
		URL:             "https://restore.example.test/static/app.js",
		Status:          200,
		ResponseHeaders: map[string]string{"Content-Type": "application/javascript"},
		ResponseBody:    body,
	}); err != nil {
		t.Fatal(err)
	}
	blobs := filepath.Join(tr.dir, "_blobs")
	moved := blobs + ".moved"
	if err := os.Rename(blobs, moved); err != nil {
		t.Fatal(err)
	}
	hasKey := func() bool {
		rep, err := tr.Signals(context.Background(), "restore.example.test", 50)
		if err != nil {
			t.Fatal(err)
		}
		for _, s := range rep.Signals {
			if s.Kind == "secret_leak" && s.Param == "aws_access_key" {
				return true
			}
		}
		return false
	}
	if hasKey() {
		t.Fatal("key past the preview found with the blob missing")
	}
	if err := os.Rename(moved, blobs); err != nil {
		t.Fatal(err)
	}
	if !hasKey() {
		t.Error("no aws_access_key secret_leak signal after the blob was restored; preview-only report was served from the cache")
	}
}

// An unavailable blob keeps the report out of the cache even when the
// exchange has no inline preview to fall back on, so the body is scanned once
// the blob is back.
func TestTrafficSignalsRescanAfterBlobRestoredWithoutPreview(t *testing.T) {
	t.Parallel()
	tr, _ := openTraffic(t)
	const aws = "AKIAIOSFODNN7NOPREVW"
	body := `var k="` + aws + `";` + "\n" + strings.Repeat("/* pad */\n", (maxInlineBody/10)+100)
	if err := tr.RecordExternal(ExternalExchange{
		Method:          "GET",
		URL:             "https://nopreview.example.test/static/app.js",
		Status:          200,
		ResponseHeaders: map[string]string{"Content-Type": "application/javascript"},
		ResponseBody:    body,
	}); err != nil {
		t.Fatal(err)
	}
	// An imported exchange may carry a blob reference with no preview.
	if _, err := tr.db.Exec(`UPDATE exchange_bodies SET resp_body = X'' WHERE resp_blob IS NOT NULL`); err != nil {
		t.Fatal(err)
	}
	blobs := filepath.Join(tr.dir, "_blobs")
	moved := blobs + ".moved"
	if err := os.Rename(blobs, moved); err != nil {
		t.Fatal(err)
	}
	hasKey := func() bool {
		rep, err := tr.Signals(context.Background(), "nopreview.example.test", 50)
		if err != nil {
			t.Fatal(err)
		}
		for _, s := range rep.Signals {
			if s.Kind == "secret_leak" && s.Param == "aws_access_key" {
				return true
			}
		}
		return false
	}
	if hasKey() {
		t.Fatal("key found with the blob missing and no preview")
	}
	if err := os.Rename(moved, blobs); err != nil {
		t.Fatal(err)
	}
	if !hasKey() {
		t.Error("no aws_access_key secret_leak signal after the blob was restored; the no-preview report was served from the cache")
	}
}

// A healthy blob whose Content-Encoding the scanner cannot decode is a
// permanent condition, not a storage fallback: the report stays cacheable.
func TestTrafficSignalsCacheUnsupportedEncodingSpill(t *testing.T) {
	t.Parallel()
	tr, _ := openTraffic(t)
	if err := tr.RecordExternal(ExternalExchange{
		Method:          "GET",
		URL:             "https://compress.example.test/static/app.js",
		Status:          200,
		ResponseHeaders: map[string]string{"Content-Type": "application/javascript", "Content-Encoding": "compress"},
		ResponseBody:    pseudoRandomText(maxInlineBody * 2),
	}); err != nil {
		t.Fatal(err)
	}
	var blobs int
	if err := tr.db.QueryRow(`SELECT COUNT(*) FROM exchange_bodies WHERE resp_blob IS NOT NULL`).Scan(&blobs); err != nil || blobs != 1 {
		t.Fatalf("fixture not spilled: blobs=%d err=%v", blobs, err)
	}
	if _, err := tr.Signals(context.Background(), "compress.example.test", 50); err != nil {
		t.Fatal(err)
	}
	tr.sigCacheMu.Lock()
	cached := len(tr.sigCache)
	tr.sigCacheMu.Unlock()
	if cached != 1 {
		t.Errorf("report for a healthy blob with an unsupported encoding was not cached (entries=%d)", cached)
	}
}

// A blob read that fails part way (a storage error, not EOF) is reported as
// not ok, for both plain and gzip bodies, so the scan does not cache a report
// built from a partial prefix.
func TestReadSignalBlobPrefixReportsReadErrors(t *testing.T) {
	t.Parallel()
	failing := func(data []byte) io.Reader {
		return io.MultiReader(bytes.NewReader(data), iotest.ErrReader(errors.New("i/o error")))
	}
	plain := []byte(strings.Repeat("var a=1;\n", 100))
	if out, ok := readSignalBlobPrefix(failing(plain), "", signalMaxBodyParse); ok {
		t.Errorf("plain: ok=true after a read error (got %d bytes)", len(out))
	}
	gz := []byte(gzipBytes(t, string(plain)))
	if out, ok := readSignalBlobPrefix(failing(gz[:len(gz)/2]), "gzip", signalMaxBodyParse); ok {
		t.Errorf("gzip: ok=true after a read error (got %d bytes)", len(out))
	}
	var zl, br bytes.Buffer
	zw := zlib.NewWriter(&zl)
	if _, err := zw.Write(plain); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	bw := brotli.NewWriter(&br)
	if _, err := bw.Write(plain); err != nil {
		t.Fatal(err)
	}
	if err := bw.Close(); err != nil {
		t.Fatal(err)
	}
	for enc, body := range map[string][]byte{"deflate": zl.Bytes(), "br": br.Bytes()} {
		if out, ok := readSignalBlobPrefix(failing(body[:len(body)/2]), enc, signalMaxBodyParse); ok {
			t.Errorf("%s: ok=true after a read error (got %d bytes)", enc, len(out))
		}
	}
	// A healthy blob is still ok, and a truncated gzip body without a storage
	// error stays ok: that is a property of the data, not of the storage.
	if out, ok := readSignalBlobPrefix(bytes.NewReader(plain), "", signalMaxBodyParse); !ok || len(out) != len(plain) {
		t.Errorf("plain healthy: ok=%v len=%d", ok, len(out))
	}
	if _, ok := readSignalBlobPrefix(bytes.NewReader(gz[:len(gz)/2]), "gzip", signalMaxBodyParse); !ok {
		t.Error("truncated gzip without a read error: ok=false")
	}
}

// pseudoRandomText returns n printable bytes that gzip cannot shrink much.
func pseudoRandomText(n int) string {
	const alphabet = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789+/"
	b := make([]byte, n)
	x := uint32(2463534242)
	for i := range b {
		x ^= x << 13
		x ^= x >> 17
		x ^= x << 5
		b[i] = alphabet[x%uint32(len(alphabet))]
	}
	return string(b)
}
