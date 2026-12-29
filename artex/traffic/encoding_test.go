package traffic

import (
	"bytes"
	"compress/gzip"
	"compress/zlib"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/andybalholm/brotli"
	"github.com/klauspost/compress/zstd"
)

const compressedPage = "<html><body>Welcome admin. root:x:0:0:root:/root:/bin/bash</body></html>"

// TestCompressedResponseIsSearchable records a gzip response through the real
// proxy, as a Go client (nuclei, httpx, ffuf) fetches it: Accept-Encoding gzip
// is sent by default and the proxy keeps the body as it crossed the wire. Body
// search and fact evidence must still see its text.
func TestCompressedResponseIsSearchable(t *testing.T) {
	t.Parallel()
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		if !strings.Contains(r.Header.Get("Accept-Encoding"), "gzip") {
			io.WriteString(w, compressedPage)
			return
		}
		w.Header().Set("Content-Encoding", "gzip")
		gz := gzip.NewWriter(w)
		io.WriteString(gz, compressedPage)
		gz.Close()
	}))
	defer target.Close()
	tr, _, _ := startProxy(t)
	pu, _ := url.Parse(tr.PanelProxyURL())
	client := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(pu)}}
	resp, err := client.Get(target.URL + "/passwd")
	if err != nil {
		t.Fatal(err)
	}
	io.Copy(io.Discard, resp.Body)
	resp.Body.Close()

	host := strings.TrimPrefix(target.URL, "http://")
	var rows []ExchangeMeta
	for deadline := time.Now().Add(5 * time.Second); len(rows) == 0 && time.Now().Before(deadline); {
		rows, _ = tr.query(host, "", "", 0, 10)
		time.Sleep(10 * time.Millisecond)
	}
	if len(rows) != 1 {
		t.Fatalf("exchange not recorded: %d rows", len(rows))
	}
	if _, r, _ := tr.Get(rows[0].ID); !strings.Contains(r, "Content-Encoding: gzip") {
		t.Fatalf("test needs a gzip capture, got response %q", r)
	}

	hits, err := tr.query(host, "", "root:x:0", 0, 10)
	if err != nil || len(hits) != 1 {
		t.Fatalf("body search for text of a gzip response: %d rows, err=%v; want 1", len(hits), err)
	}
	id, ok, err := tr.ResponseContaining([]string{"root:x:0:0:root"}, 0, time.Now().Unix()+1)
	if err != nil || !ok || id != rows[0].ID {
		t.Fatalf("ResponseContaining on a gzip response = (%q, %v, %v), want (%q, true, nil)", id, ok, err, rows[0].ID)
	}
}

func TestCompressedBodyIndexEncodings(t *testing.T) {
	t.Parallel()
	var br, zl, zs bytes.Buffer
	bw := brotli.NewWriter(&br)
	io.WriteString(bw, compressedPage)
	bw.Close()
	zw := zlib.NewWriter(&zl)
	io.WriteString(zw, compressedPage)
	zw.Close()
	zsw, err := zstd.NewWriter(&zs)
	if err != nil {
		t.Fatal(err)
	}
	io.WriteString(zsw, compressedPage)
	zsw.Close()

	for _, tc := range []struct {
		enc  string
		body []byte
	}{{"br", br.Bytes()}, {"deflate", zl.Bytes()}, {"zstd", zs.Bytes()}} {
		t.Run(tc.enc, func(t *testing.T) {
			tr, _ := openTraffic(t)
			f := newFlow("api.example.com", "GET", "/"+tc.enc, nil, tc.body)
			f.Response.Header.Set("Content-Type", "text/html")
			f.Response.Header.Set("Content-Encoding", tc.enc)
			tr.record(f)
			hits, err := tr.query("api.example.com", "", "root:x:0", 0, 10)
			if err != nil || len(hits) != 1 {
				t.Fatalf("body search for text of a %s response: %d rows, err=%v; want 1", tc.enc, len(hits), err)
			}
			got, err := identityResponseBody(bytes.NewReader(tc.body), tc.enc)
			if err != nil || string(got) != compressedPage {
				t.Fatalf("identityResponseBody of a %s response = %q, %v", tc.enc, got, err)
			}
			if got := decodeSignalReaderPrefix(bytes.NewReader(tc.body), tc.enc, 1<<20); string(got) != compressedPage {
				t.Fatalf("decodeSignalReaderPrefix of a %s response = %q", tc.enc, got)
			}
		})
	}
}

// TestDecodeBodyIsBounded keeps a compression bomb from a target from being
// expanded beyond the index limit.
func TestDecodeBodyIsBounded(t *testing.T) {
	t.Parallel()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	gz.Write(make([]byte, 4*maxIndexBody))
	gz.Close()
	out, ok := decodeBody(http.Header{"Content-Encoding": {"gzip"}}, buf.Bytes(), maxIndexBody)
	if !ok || len(out) != maxIndexBody {
		t.Fatalf("decodeBody returned %d bytes, ok=%v; want %d", len(out), ok, maxIndexBody)
	}
}

// TestTruncatedCompressedBodyIsIndexed covers a capture cut short mid-stream:
// the text decoded before the cut is still indexed.
func TestTruncatedCompressedBodyIsIndexed(t *testing.T) {
	t.Parallel()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	io.WriteString(gz, compressedPage)
	for i := range 4096 {
		fmt.Fprintf(gz, "row %d\n", i)
	}
	gz.Close()
	cut := buf.Bytes()[:buf.Len()/2]

	tr, _ := openTraffic(t)
	f := newFlow("api.example.com", "GET", "/cut", nil, cut)
	f.Response.Header.Set("Content-Type", "text/html")
	f.Response.Header.Set("Content-Encoding", "gzip")
	tr.record(f)
	hits, err := tr.query("api.example.com", "", "root:x:0", 0, 10)
	if err != nil || len(hits) != 1 {
		t.Fatalf("body search for text of a truncated gzip response: %d rows, err=%v; want 1", len(hits), err)
	}
}

// TestIndexBodySkipsBinaryContentType keeps an encoded body with a binary
// content type out of the index without decoding it.
func TestIndexBodySkipsBinaryContentType(t *testing.T) {
	t.Parallel()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	io.WriteString(gz, compressedPage)
	gz.Close()
	h := http.Header{"Content-Encoding": {"gzip"}, "Content-Type": {"image/png"}}
	if text, ok := indexBody(h, buf.Bytes()); ok || text != "" {
		t.Fatalf("indexBody on an image/png body = (%q, %v), want (\"\", false)", text, ok)
	}
}

// TestTrafficGetShowsDecodedResponse keeps traffic_get readable for a capture
// that body search found through its decoded text.
func TestTrafficGetShowsDecodedResponse(t *testing.T) {
	t.Parallel()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	io.WriteString(gz, compressedPage)
	for i := range 64 {
		fmt.Fprintf(gz, "row %d\n", i)
	}
	gz.Close()

	tr, _ := openTraffic(t)
	f := newFlow("api.example.com", "GET", "/passwd", nil, buf.Bytes())
	f.Response.Header.Set("Content-Type", "text/html")
	f.Response.Header.Set("Content-Encoding", "gzip")
	tr.record(f)
	hits, err := tr.query("api.example.com", "", "root:x:0", 0, 10)
	if err != nil || len(hits) != 1 {
		t.Fatalf("body search: %d rows, err=%v; want 1", len(hits), err)
	}
	out := toolText(t, tr, "traffic_get", `{"id":"`+hits[0].ID+`"}`)
	if !strings.Contains(out, "root:x:0:0:root") {
		t.Fatalf("traffic_get does not show the decoded body:\n%s", out)
	}
}

// A gzip body with a bad checksum still yields the text that decoded.
func TestDecodeBodyKeepsTextOnBadGzipChecksum(t *testing.T) {
	t.Parallel()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	io.WriteString(gz, compressedPage)
	gz.Close()
	b := buf.Bytes()
	b[len(b)-8] ^= 0xff
	out, ok := decodeBody(http.Header{"Content-Encoding": {"gzip"}}, b, maxIndexBody)
	if !ok || string(out) != compressedPage {
		t.Fatalf("decodeBody on a bad gzip checksum = (%q, %v), want the decoded text", out, ok)
	}
}

// decodedResponse reads only the response side, so a spilled request body is
// never loaded, and its loss does not hide the decoded response.
func TestDecodedResponseSkipsRequestBlob(t *testing.T) {
	t.Parallel()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	io.WriteString(gz, compressedPage)
	gz.Close()

	tr, _ := openTraffic(t)
	f := newFlow("api.example.com", "POST", "/upload", bytes.Repeat([]byte("a"), maxInlineBody+1), buf.Bytes())
	f.Response.Header.Set("Content-Type", "text/html")
	f.Response.Header.Set("Content-Encoding", "gzip")
	tr.record(f)
	id := onlyExchangeID(t, tr)

	var reqBlob string
	if err := tr.db.QueryRow(`SELECT req_blob FROM exchange_bodies WHERE id=?`, id).Scan(&reqBlob); err != nil || reqBlob == "" {
		t.Fatalf("test needs a spilled request body: blob=%q err=%v", reqBlob, err)
	}
	p, err := tr.blobPath(reqBlob)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(p); err != nil {
		t.Fatal(err)
	}

	head, body, ok := tr.decodedResponse(id)
	if !ok || string(body) != compressedPage || !strings.Contains(head, "Content-Encoding: gzip") {
		t.Fatalf("decodedResponse = (%q, %q, %v), want the decoded page", head, body, ok)
	}
}

func TestDecodedResponseSkipsUnencoded(t *testing.T) {
	t.Parallel()
	tr, _ := openTraffic(t)
	f := newFlow("api.example.com", "GET", "/plain", nil, []byte(compressedPage))
	f.Response.Header.Set("Content-Type", "text/html")
	tr.record(f)
	if _, _, ok := tr.decodedResponse(onlyExchangeID(t, tr)); ok {
		t.Fatal("decodedResponse on an unencoded body returned ok=true")
	}
}

// A compressed PDF often has no NUL in its first 512 bytes, so the content
// type, not the NUL check, has to keep traffic_get from showing it as text.
func TestTrafficGetKeepsCompressedPDFEncoded(t *testing.T) {
	t.Parallel()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	io.WriteString(gz, "%PDF-1.7\n1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n")
	gz.Close()

	tr, _ := openTraffic(t)
	f := newFlow("api.example.com", "GET", "/doc.pdf", nil, buf.Bytes())
	f.Response.Header.Set("Content-Type", "application/pdf")
	f.Response.Header.Set("Content-Encoding", "gzip")
	tr.record(f)
	id := onlyExchangeID(t, tr)

	if _, _, ok := tr.decodedResponse(id); ok {
		t.Fatal("decodedResponse on an application/pdf body returned ok=true")
	}
	if out := toolText(t, tr, "traffic_get", `{"id":"`+id+`"}`); strings.Contains(out, "decoded from its Content-Encoding") {
		t.Fatalf("traffic_get decoded an application/pdf body:\n%s", out)
	}
}

func TestDecodeBodyFullMultipleContentEncodingLines(t *testing.T) {
	t.Parallel()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	_, _ = io.WriteString(gz, compressedPage)
	_ = gz.Close()

	// Two separate Content-Encoding lines must be treated as stacked, not just the first line.
	stacked := http.Header{"Content-Encoding": {"gzip", "br"}}
	if out, complete, ok := decodeBodyFull(stacked, bytes.NewReader(buf.Bytes()), maxIndexBody); ok || complete || out != nil {
		t.Fatalf("stacked lines: out=%d complete=%v ok=%v, want rejected", len(out), complete, ok)
	}
	if archiveIndexDecodes(stacked) {
		t.Fatal("archiveIndexDecodes accepted stacked Content-Encoding lines")
	}

	// A trailing unknown encoding on a second line must also be rejected.
	unknownSecond := http.Header{"Content-Encoding": {"gzip", "zstd"}}
	if out, _, ok := decodeBodyFull(unknownSecond, bytes.NewReader(buf.Bytes()), maxIndexBody); ok || out != nil {
		t.Fatalf("gzip + zstd lines: out=%d ok=%v, want rejected", len(out), ok)
	}

	// An identity/empty first line before gzip still decodes the single gzip layer.
	identityThenGzip := http.Header{"Content-Encoding": {"identity", "gzip"}}
	out, complete, ok := decodeBodyFull(identityThenGzip, bytes.NewReader(buf.Bytes()), maxIndexBody)
	if !ok || !complete || string(out) != compressedPage {
		t.Fatalf("identity + gzip lines: out=%q complete=%v ok=%v, want decoded page", out, complete, ok)
	}
	if !archiveIndexDecodes(identityThenGzip) {
		t.Fatal("archiveIndexDecodes rejected identity + gzip lines")
	}

	// Comma-separated stacked encodings remain rejected.
	if _, _, ok := decodeBodyFull(http.Header{"Content-Encoding": {"gzip, br"}}, bytes.NewReader(buf.Bytes()), maxIndexBody); ok {
		t.Fatal("comma-separated gzip, br should be rejected")
	}
}

func TestDecodedResponseFullReadsAllContentEncodingLines(t *testing.T) {
	t.Parallel()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	_, _ = io.WriteString(gz, compressedPage)
	_ = gz.Close()

	tr, _ := openTraffic(t)
	if _, err := tr.db.Exec(`INSERT INTO exchange_bodies(id,resp_head,resp_body) VALUES(?,?,?)`,
		"ex-id-gzip", "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Encoding: identity\r\nContent-Encoding: gzip\r\n\r\n", buf.Bytes()); err != nil {
		t.Fatal(err)
	}
	if _, body, complete, ok := tr.decodedResponseFull("ex-id-gzip"); !ok || !complete || string(body) != compressedPage {
		t.Fatalf("identity + gzip stored response: ok=%v complete=%v body=%q", ok, complete, body)
	}

	if _, err := tr.db.Exec(`INSERT INTO exchange_bodies(id,resp_head,resp_body) VALUES(?,?,?)`,
		"ex-gzip-br", "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Encoding: gzip\r\nContent-Encoding: br\r\n\r\n", buf.Bytes()); err != nil {
		t.Fatal(err)
	}
	if _, _, _, ok := tr.decodedResponseFull("ex-gzip-br"); ok {
		t.Fatal("gzip + br stored response should be rejected")
	}
}
