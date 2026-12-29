package server

import (
	"bytes"
	"compress/flate"
	"compress/gzip"
	"compress/zlib"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"testing/iotest"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/evidence"
	"github.com/andybalholm/brotli"
)

const (
	decodeGzipHead = "HTTP 200\nContent-Type: text/html\nContent-Encoding: gzip\n"
	decodeHTML     = "<html>\n  <body>user   admin:\tx7\n  end of dump</body>\n</html>"
	decodeQuote    = "user admin: x7 end of dump"
)

// compressBody runs data through the compressor built by newWriter.
func compressBody(t *testing.T, newWriter func(io.Writer) io.WriteCloser, data []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	w := newWriter(&buf)
	if _, err := w.Write(data); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func gzipBody(t *testing.T, data []byte) []byte {
	return compressBody(t, func(w io.Writer) io.WriteCloser { return gzip.NewWriter(w) }, data)
}

// decodeSnapshot stores raw as a response body in a database-less evidence
// store (same layout as evidence.hashPath) and returns the snapshot bound to it.
func decodeSnapshot(t *testing.T, respHead string, raw []byte) (*evidence.Store, db.TrafficEvidenceSnapshot) {
	t.Helper()
	sum := sha256.Sum256(raw)
	hash := hex.EncodeToString(sum[:])
	dir := t.TempDir()
	path := filepath.Join(dir, "blobs", hash[:2], hash+".bin")
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, raw, 0o644); err != nil {
		t.Fatal(err)
	}
	return &evidence.Store{Dir: dir}, db.TrafficEvidenceSnapshot{RespHead: respHead, RespHash: hash, RespLen: int64(len(raw))}
}

func TestDecodeEvidenceBodyGzipQuoteFound(t *testing.T) {
	t.Parallel()
	// A body of a few dozen bytes is not worth deflating: some encoders emit a
	// stored block instead, and then the round trip below tests nothing. Give
	// the fixture enough redundancy that any encoder compresses it, and assert
	// the compression itself by size rather than by looking for a word in the
	// output: a stored block is larger than its input by construction, so size
	// states the real invariant without assuming how a particular flate version
	// picks between stored and compressed blocks (#276).
	body := strings.Repeat(decodeHTML, 200)
	raw := gzipBody(t, []byte(body))
	if !bytes.HasPrefix(raw, []byte{0x1f, 0x8b}) {
		t.Fatal("fixture is not gzip")
	}
	if len(raw) >= len(body)/2 {
		t.Fatalf("fixture is not compressed: %d bytes in, %d bytes out", len(body), len(raw))
	}
	out, truncated, err := decodeEvidenceBody(decodeGzipHead, bytes.NewReader(raw), verificationReadCap)
	if err != nil || truncated {
		t.Fatalf("decode: truncated=%v err=%v", truncated, err)
	}
	if !bytes.Equal(out, []byte(body)) {
		t.Fatalf("decoded %d bytes, want the %d byte body", len(out), len(body))
	}
	if !strings.Contains(normalizeEvidenceText(string(out)), normalizeEvidenceText(decodeQuote)) {
		t.Fatalf("quote %q not found in decoded body", decodeQuote)
	}
}

func TestDecodeEvidenceBodyFoldedContentEncoding(t *testing.T) {
	t.Parallel()
	body := []byte(strings.Repeat(decodeHTML, 20))
	raw := gzipBody(t, body)

	out, truncated, err := decodeEvidenceBody(
		"HTTP/1.1 200 OK\r\nContent-Encoding:\r\n gzip\r\n",
		bytes.NewReader(raw),
		verificationReadCap,
	)
	if err != nil || truncated || !bytes.Equal(out, body) {
		t.Fatalf("folded gzip: len=%d truncated=%v err=%v, want %d decoded bytes", len(out), truncated, err, len(body))
	}

	for name, head := range map[string]string{
		"folded unknown":              "HTTP/1.1 200 OK\r\nContent-Encoding:\r\n zstd\r\n",
		"folded stacked":              "HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Encoding:\r\n br\r\n",
		"whitespace line before zstd": "HTTP/1.1 200 OK\r\n \r\nContent-Encoding: zstd\r\n\r\nbody",
		"whitespace fold before zstd": "HTTP/1.1 200 OK\r\nX-Note: a\r\n\t\r\n b\r\nContent-Encoding: zstd\r\n\r\nbody",
	} {
		t.Run(name, func(t *testing.T) {
			out, _, err := decodeEvidenceBody(head, bytes.NewReader(raw), verificationReadCap)
			if err == nil || !strings.Contains(err.Error(), "unsupported content-encoding") || out != nil {
				t.Fatalf("head %q: out=%d bytes err=%v, want unsupported content-encoding", head, len(out), err)
			}
		})
	}

	t.Run("whitespace line before gzip", func(t *testing.T) {
		head := "HTTP/1.1 200 OK\r\nX-Note: a\r\n \r\nContent-Encoding: gzip\r\n\r\nContent-Encoding: zstd"
		out, truncated, err := decodeEvidenceBody(head, bytes.NewReader(raw), verificationReadCap)
		if err != nil || truncated || !bytes.Equal(out, body) {
			t.Fatalf("len=%d truncated=%v err=%v, want %d decoded bytes", len(out), truncated, err, len(body))
		}
		store, snap := decodeSnapshot(t, head, raw)
		bb, err := readBoundResponse(store, snap)
		if err != nil {
			t.Fatalf("readBoundResponse: %v", err)
		}
		if slices.ContainsFunc(bb.head, func(h string) bool { return strings.Contains(h, "zstd") }) {
			t.Fatalf("readBoundResponse parsed past separator: head=%q", bb.head)
		}
		if !slices.Contains(bb.head, "Content-Encoding: gzip") {
			t.Fatalf("readBoundResponse missed gzip header: head=%q", bb.head)
		}
	})
}

func TestDecodeEvidenceBodyTruncatedGzipFails(t *testing.T) {
	t.Parallel()
	raw := gzipBody(t, []byte(strings.Repeat(decodeHTML, 50)))
	for _, cut := range []int{5, len(raw) / 2, len(raw) - 1} {
		out, truncated, err := decodeEvidenceBody(decodeGzipHead, bytes.NewReader(raw[:cut]), verificationReadCap)
		if err == nil || out != nil || truncated {
			t.Fatalf("cut at %d: out=%d bytes truncated=%v err=%v, want an error and no bytes", cut, len(out), truncated, err)
		}
	}
	// Not gzip at all: the raw bytes must not come back either.
	out, _, err := decodeEvidenceBody(decodeGzipHead, bytes.NewReader([]byte(decodeHTML)), verificationReadCap)
	if err == nil || out != nil {
		t.Fatalf("plain text declared as gzip: out=%q err=%v, want an error and no bytes", out, err)
	}
}

func TestDecodeEvidenceBodyIdentityAndNoHeaderUnchanged(t *testing.T) {
	t.Parallel()
	raw := []byte(decodeHTML)
	for _, head := range []string{
		"",
		"HTTP 200\nContent-Type: text/html\n",
		"HTTP 200\nContent-Encoding: identity\n",
		"HTTP 200\r\ncontent-encoding:  Identity \r\n",
	} {
		out, truncated, err := decodeEvidenceBody(head, bytes.NewReader(raw), verificationReadCap)
		if err != nil || truncated || !bytes.Equal(out, raw) {
			t.Fatalf("head %q: out=%q truncated=%v err=%v, want the raw bytes", head, out, truncated, err)
		}
	}
}

func TestDecodeEvidenceBodyUnknownEncodingFails(t *testing.T) {
	t.Parallel()
	raw := gzipBody(t, []byte(decodeHTML))
	for _, head := range []string{
		"HTTP 200\nContent-Encoding: zstd\n",
		"HTTP 200\nContent-Encoding: gzip, br\n",
		"HTTP 200\nContent-Encoding: gzip\nContent-Encoding: zstd\n",
	} {
		out, _, err := decodeEvidenceBody(head, bytes.NewReader(raw), verificationReadCap)
		if err == nil || !strings.Contains(err.Error(), "unsupported content-encoding") || out != nil {
			t.Fatalf("head %q: out=%d bytes err=%v, want unsupported content-encoding", head, len(out), err)
		}
	}
}

func TestDecodeEvidenceBodyTwoLayersFails(t *testing.T) {
	t.Parallel()
	raw := gzipBody(t, gzipBody(t, []byte(decodeHTML)))
	for _, head := range []string{
		"HTTP 200\nContent-Encoding: gzip, gzip\n",
		"HTTP 200\nContent-Encoding: gzip\nContent-Encoding: deflate\n",
	} {
		out, _, err := decodeEvidenceBody(head, bytes.NewReader(raw), verificationReadCap)
		if err == nil || !strings.Contains(err.Error(), "unsupported content-encoding") || out != nil {
			t.Fatalf("head %q: out=%d bytes err=%v, want unsupported content-encoding", head, len(out), err)
		}
	}
}

func TestDecodeEvidenceBodyOverLimitTruncated(t *testing.T) {
	t.Parallel()
	const limit = 1000
	plain := []byte(strings.Repeat("0123456789", 500))
	out, truncated, err := decodeEvidenceBody(decodeGzipHead, bytes.NewReader(gzipBody(t, plain)), limit)
	if err != nil || !truncated || len(out) != limit || !bytes.Equal(out, plain[:limit]) {
		t.Fatalf("over limit: len=%d truncated=%v err=%v, want %d bytes truncated", len(out), truncated, err, limit)
	}
	// Exactly at the limit is complete, not truncated.
	out, truncated, err = decodeEvidenceBody(decodeGzipHead, bytes.NewReader(gzipBody(t, plain[:limit])), limit)
	if err != nil || truncated || len(out) != limit {
		t.Fatalf("at limit: len=%d truncated=%v err=%v, want %d bytes not truncated", len(out), truncated, err, limit)
	}
}

func TestDecodeEvidenceBodyUppercaseHeader(t *testing.T) {
	t.Parallel()
	raw := gzipBody(t, []byte(decodeHTML))
	for _, head := range []string{
		"HTTP 200\nContent-Encoding: GZIP\n",
		"HTTP 200\r\nCONTENT-ENCODING: GZIP\r\n",
	} {
		out, truncated, err := decodeEvidenceBody(head, bytes.NewReader(raw), verificationReadCap)
		if err != nil || truncated || string(out) != decodeHTML {
			t.Fatalf("head %q: out=%q truncated=%v err=%v", head, out, truncated, err)
		}
	}
}

func TestDecodeEvidenceBodyDeflate(t *testing.T) {
	t.Parallel()
	const head = "HTTP 200\nContent-Encoding: deflate\n"
	bodies := map[string][]byte{
		"zlib": compressBody(t, func(w io.Writer) io.WriteCloser { return zlib.NewWriter(w) }, []byte(decodeHTML)),
		"raw": compressBody(t, func(w io.Writer) io.WriteCloser {
			fw, err := flate.NewWriter(w, flate.DefaultCompression)
			if err != nil {
				t.Fatal(err)
			}
			return fw
		}, []byte(decodeHTML)),
	}
	for name, raw := range bodies {
		out, truncated, err := decodeEvidenceBody(head, bytes.NewReader(raw), verificationReadCap)
		if err != nil || truncated || string(out) != decodeHTML {
			t.Fatalf("%s deflate: out=%q truncated=%v err=%v", name, out, truncated, err)
		}
		if out, _, err := decodeEvidenceBody(head, bytes.NewReader(raw[:len(raw)-1]), verificationReadCap); err == nil || out != nil {
			t.Fatalf("truncated %s deflate: out=%d bytes err=%v, want an error and no bytes", name, len(out), err)
		}
	}
}

func TestDecodeBoundResponseGzipTextIsSearchable(t *testing.T) {
	t.Parallel()
	store, snap := decodeSnapshot(t, decodeGzipHead, gzipBody(t, []byte(decodeHTML)))
	bb, err := readBoundResponse(store, snap)
	if err != nil {
		t.Fatal(err)
	}
	if bb.nonText || bb.truncated {
		t.Fatalf("gzip html: nonText=%v truncated=%v", bb.nonText, bb.truncated)
	}
	if !quoteInBodies(normalizeEvidenceText(decodeQuote), []boundBody{bb}) {
		t.Fatalf("quote %q not found in %q", decodeQuote, bb.text)
	}
}

func TestDecodeBoundResponseGzipBinaryStaysNonText(t *testing.T) {
	t.Parallel()
	binary := append([]byte("PNG\x00\x01\x02 user admin: x7 end of dump "), 0xff, 0xfe)
	store, snap := decodeSnapshot(t, decodeGzipHead, gzipBody(t, binary))
	bb, err := readBoundResponse(store, snap)
	if err != nil {
		t.Fatal(err)
	}
	if !bb.nonText || bb.text != "" {
		t.Fatalf("gzip binary: nonText=%v text=%q, want non-text", bb.nonText, bb.text)
	}
	if quoteInBodies(normalizeEvidenceText(decodeQuote), []boundBody{bb}) {
		t.Fatal("quote matched inside a non-text body")
	}
}

func TestDecodeBoundResponseBadGzipIsAnError(t *testing.T) {
	t.Parallel()
	raw := gzipBody(t, []byte(decodeHTML))
	store, snap := decodeSnapshot(t, decodeGzipHead, raw[:len(raw)-4])
	if bb, err := readBoundResponse(store, snap); err == nil {
		t.Fatalf("truncated gzip: got %+v, want an error", bb)
	}
	store, snap = decodeSnapshot(t, "HTTP 200\nContent-Encoding: zstd\n", raw)
	if bb, err := readBoundResponse(store, snap); err == nil || !strings.Contains(err.Error(), "unsupported content-encoding") {
		t.Fatalf("zstd: got %+v err=%v, want unsupported content-encoding", bb, err)
	}
}

func brotliBody(t *testing.T, data []byte) []byte {
	return compressBody(t, func(w io.Writer) io.WriteCloser { return brotli.NewWriter(w) }, data)
}

func TestDecodeEvidenceBodyBrotli(t *testing.T) {
	t.Parallel()
	const head = "HTTP 200\nContent-Type: text/html\nContent-Encoding: br\n"
	body := strings.Repeat(decodeHTML, 200)
	raw := brotliBody(t, []byte(body))
	if len(raw) >= len(body)/2 {
		t.Fatalf("fixture is not compressed: %d bytes in, %d bytes out", len(body), len(raw))
	}
	out, truncated, err := decodeEvidenceBody(head, bytes.NewReader(raw), verificationReadCap)
	if err != nil || truncated || !bytes.Equal(out, []byte(body)) {
		t.Fatalf("br decode: len=%d truncated=%v err=%v", len(out), truncated, err)
	}
	if !strings.Contains(normalizeEvidenceText(string(out)), normalizeEvidenceText(decodeQuote)) {
		t.Fatalf("quote %q not found in decoded brotli body", decodeQuote)
	}

	// Size cap enforces truncation consistently with gzip/deflate.
	const limit = 1000
	plain := []byte(strings.Repeat("0123456789", 500))
	out, truncated, err = decodeEvidenceBody(head, bytes.NewReader(brotliBody(t, plain)), limit)
	if err != nil || !truncated || len(out) != limit || !bytes.Equal(out, plain[:limit]) {
		t.Fatalf("br over limit: len=%d truncated=%v err=%v, want %d bytes truncated", len(out), truncated, err, limit)
	}
	out, truncated, err = decodeEvidenceBody(head, bytes.NewReader(brotliBody(t, plain[:limit])), limit)
	if err != nil || truncated || len(out) != limit {
		t.Fatalf("br at limit: len=%d truncated=%v err=%v, want %d bytes not truncated", len(out), truncated, err, limit)
	}

	// Corrupt/truncated brotli fails closed with no bytes returned.
	if out, _, err := decodeEvidenceBody(head, bytes.NewReader(raw[:len(raw)/2]), verificationReadCap); err == nil || out != nil {
		t.Fatalf("truncated br: out=%d bytes err=%v, want error and nil bytes", len(out), err)
	}
	if out, _, err := decodeEvidenceBody(head, bytes.NewReader(gzipBody(t, []byte(decodeHTML))), verificationReadCap); err == nil || out != nil {
		t.Fatalf("gzip bytes declared as br: out=%d bytes err=%v, want error and nil bytes", len(out), err)
	}

	// Empty body with br header stays empty without error.
	if out, truncated, err := decodeEvidenceBody(head, bytes.NewReader(nil), verificationReadCap); err != nil || truncated || len(out) != 0 {
		t.Fatalf("empty br: out=%q truncated=%v err=%v", out, truncated, err)
	}

	// End-to-end readBoundResponse finds quotes inside br HTML.
	store, snap := decodeSnapshot(t, head, brotliBody(t, []byte(decodeHTML)))
	bb, err := readBoundResponse(store, snap)
	if err != nil || bb.nonText || bb.truncated {
		t.Fatalf("readBoundResponse br: bb=%+v err=%v", bb, err)
	}
	if !quoteInBodies(normalizeEvidenceText(decodeQuote), []boundBody{bb}) {
		t.Fatalf("quote %q not found in decoded br bound response %q", decodeQuote, bb.text)
	}
}

// A response captured with Content-Encoding: gzip and no body at all (HEAD,
// 304) is not a decode failure: it stays an empty body, without error.
func TestDecodeEvidenceBodyEmptyBodyWithEncodingStaysEmpty(t *testing.T) {
	t.Parallel()
	for _, head := range []string{
		decodeGzipHead,
		"HTTP 304\r\nCONTENT-ENCODING: GZIP\r\n",
		"HTTP 200\nContent-Encoding: deflate\n",
	} {
		for _, raw := range [][]byte{nil, {}} {
			out, truncated, err := decodeEvidenceBody(head, bytes.NewReader(raw), verificationReadCap)
			if err != nil || truncated || len(out) != 0 {
				t.Fatalf("head %q: out=%q truncated=%v err=%v, want an empty body and no error", head, out, truncated, err)
			}
		}
	}
}

// An empty bound body, compressed or not, is read without error but can never
// satisfy a quote. In assessFindingVerification a quote that matches no body
// only leads to unverified or not_assessed, never verified, so this is what
// keeps an empty response (HEAD, 304) from verifying a finding.
func TestDecodeBoundResponseEmptyBodyNeverMatchesQuote(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name string
		head string
		raw  []byte
	}{
		{"gzip header, no bytes", decodeGzipHead, nil},
		{"deflate header, no bytes", "HTTP 200\nContent-Encoding: deflate\n", nil},
		{"identity header, no bytes", "HTTP 200\nContent-Encoding: identity\n", nil},
		{"no encoding header, no bytes", "HTTP 304\nContent-Type: text/html\n", nil},
		{"gzip stream of an empty payload", decodeGzipHead, gzipBody(t, nil)},
	}
	quotes := []string{
		decodeQuote,
		"x",
		// Present in the response head: the head is not searchable text.
		"Content-Encoding: gzip",
		"HTTP 200",
	}
	for _, c := range cases {
		store, snap := decodeSnapshot(t, c.head, c.raw)
		bb, err := readBoundResponse(store, snap)
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if bb.text != "" || bb.nonText || bb.truncated {
			t.Fatalf("%s: got %+v, want an empty text body", c.name, bb)
		}
		for _, q := range quotes {
			nq := normalizeEvidenceText(q)
			if nq == "" {
				t.Fatalf("quote %q normalizes to nothing", q)
			}
			if quoteInBodies(nq, []boundBody{bb}) {
				t.Fatalf("%s: quote %q matched an empty body", c.name, q)
			}
		}
	}
}

// storedGzip and storedBrotli wrap data in uncompressed blocks, so that the
// stream is as long as its content.
func storedGzip(t *testing.T, data []byte) []byte {
	return compressBody(t, func(w io.Writer) io.WriteCloser {
		zw, err := gzip.NewWriterLevel(w, gzip.NoCompression)
		if err != nil {
			t.Fatal(err)
		}
		return zw
	}, data)
}

func storedBrotli(data []byte) []byte {
	var out []byte
	shift := 1 // the first block header follows the one-bit window size
	for block := range slices.Chunk(data, 1<<16) {
		// not last (1 bit), four nibbles (2), length-1 (16), uncompressed (1)
		head := uint32(len(block)-1)<<3 | 1<<19
		out = append(binary.LittleEndian.AppendUint32(out, head<<shift)[:len(out)+3], block...)
		shift = 0
	}
	return append(out, 3) // last and empty
}

func TestCompressedBodyAboveReadCapIsReadToTheCap(t *testing.T) {
	t.Parallel()
	filler := strings.Repeat("0123456789abcde ", (verificationReadCap+1<<20)/16)
	const late = "text behind the cap"
	text := []byte(decodeHTML + filler + late)
	for name, tc := range map[string]struct {
		head string
		raw  []byte
	}{
		"gzip":  {decodeGzipHead, storedGzip(t, text)},
		"br":    {"HTTP 200\nContent-Encoding: br\n", storedBrotli(text)},
		"plain": {"HTTP 200\n", text},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if len(tc.raw) <= verificationReadCap {
				t.Fatalf("fixture has only %d bytes", len(tc.raw))
			}
			if status, note := assessResponse(t, headURL, tc.head, tc.raw, decodeQuote); status != db.VerificationVerified {
				t.Errorf("quote before the cap: status=%s note=%q", status, note)
			}
			if status, note := assessResponse(t, headURL, tc.head, tc.raw, late); status != db.VerificationNotAssessed || !strings.Contains(note, "incomplete") {
				t.Errorf("quote behind the cap: status=%s note=%q", status, note)
			}
			if name == "plain" {
				return
			}
			store, snap := decodeSnapshot(t, tc.head, tc.raw[:verificationReadCap/2])
			if bb, err := readBoundResponse(store, snap); err == nil {
				t.Errorf("stream that ends before the cap: %d bytes of text, want an error", len(bb.text))
			}
		})
	}
}

func TestDecodeEvidenceBodyReadsNoFurtherThanTheLimit(t *testing.T) {
	t.Parallel()
	const limit = 1000
	text := []byte(strings.Repeat("0123456789", 1<<20))
	for _, tc := range []struct {
		head string
		raw  []byte
	}{
		{"HTTP 200\n", text},
		{decodeGzipHead, storedGzip(t, text)},
		{"HTTP 200\nContent-Encoding: br\n", storedBrotli(text)},
	} {
		body := bytes.NewReader(tc.raw)
		out, truncated, err := decodeEvidenceBody(tc.head, body, limit)
		if err != nil || !truncated || !bytes.Equal(out, text[:limit]) {
			t.Fatalf("head %q: len=%d truncated=%v err=%v", tc.head, len(out), truncated, err)
		}
		if read := len(tc.raw) - body.Len(); read > 1<<20 {
			t.Fatalf("head %q: read %d bytes for %d", tc.head, read, limit)
		}
	}
}

func TestDecodeEvidenceBodyShortOrUnreadable(t *testing.T) {
	t.Parallel()
	const deflate = "HTTP 200\nContent-Encoding: deflate\n"
	if out, _, err := decodeEvidenceBody(deflate, strings.NewReader("\x78"), verificationReadCap); err == nil || out != nil {
		t.Fatalf("one-byte deflate body: out=%q err=%v, want an error and no bytes", out, err)
	}
	// The second read fails once: what follows must not pass for the body.
	for _, head := range []string{"HTTP 200\n", deflate, decodeGzipHead} {
		body := iotest.TimeoutReader(iotest.OneByteReader(bytes.NewReader(gzipBody(t, []byte(decodeHTML)))))
		if out, _, err := decodeEvidenceBody(head, body, verificationReadCap); !errors.Is(err, iotest.ErrTimeout) || out != nil {
			t.Fatalf("head %q: out=%d bytes err=%v, want the read error", head, len(out), err)
		}
	}
}
