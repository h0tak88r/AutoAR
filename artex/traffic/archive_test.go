package traffic

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"os/user"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestTrafficArchiveRoundTripAndCurrentRowWins(t *testing.T) {
	trafficDir := t.TempDir()
	tr, err := Open(trafficDir, "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tr.Close()
	const (
		id   = "archive-exchange-1"
		host = "archive.example"
	)
	requestHead := "POST /v1/test HTTP/1.1\nHost: archive.example"
	responseHead := "HTTP/1.1 200 OK\nContent-Type: application/json"
	if _, err := tr.DB().Exec(`INSERT INTO exchanges(id,ts,host,method,url_template,url,status,content_type,req_len,resp_len,path)
VALUES(?,?,?,?,?,?,?,?,?,?,?)`, id, 1, host, "POST", "/v1/test", "https://archive.example/v1/test", 200,
		"application/json", 7, 11, ""); err != nil {
		t.Fatal(err)
	}
	if _, err := tr.DB().Exec(`INSERT INTO exchange_bodies(id,req_head,req_body,resp_head,resp_body)
VALUES(?,?,?,?,?)`, id, requestHead, []byte("payload"), responseHead, []byte(`{"ok":true}`)); err != nil {
		t.Fatal(err)
	}

	archiveDir := filepath.Join(t.TempDir(), "traffic")
	count, err := tr.ExportHosts([]string{host, host}, archiveDir)
	if err != nil || count != 1 {
		t.Fatalf("ExportHosts count=%d err=%v", count, err)
	}
	if _, err := os.Stat(filepath.Join(archiveDir, "traffic.json")); err != nil {
		t.Fatal(err)
	}
	stage, err := tr.StageDeleteHostsExact([]string{host})
	if err != nil {
		t.Fatal(err)
	}
	if stage.Deleted() != 1 {
		t.Fatalf("staged deleted=%d, want 1", stage.Deleted())
	}
	if err := stage.Commit(); err != nil {
		t.Fatal(err)
	}
	if _, _, err := tr.Get(id); err == nil {
		t.Fatal("deleted exchange remained readable")
	}
	imported, err := tr.ImportArchive(archiveDir)
	if err != nil || imported != 1 {
		t.Fatalf("ImportArchive imported=%d err=%v", imported, err)
	}
	req, resp, err := tr.Get(id)
	if err != nil || !strings.Contains(req, "payload") || !strings.Contains(resp, `{"ok":true}`) {
		t.Fatalf("restored exchange req=%q resp=%q err=%v", req, resp, err)
	}
	if _, err := tr.DB().Exec(`UPDATE exchange_bodies SET resp_body=? WHERE id=?`, []byte(`{"current":true}`), id); err != nil {
		t.Fatal(err)
	}
	imported, err = tr.ImportArchive(archiveDir)
	if err != nil || imported != 0 {
		t.Fatalf("idempotent import imported=%d err=%v", imported, err)
	}
	_, resp, err = tr.Get(id)
	if err != nil || !strings.Contains(resp, `{"current":true}`) || strings.Contains(resp, `{"ok":true}`) {
		t.Fatalf("archive overwrote current exchange resp=%q err=%v", resp, err)
	}
}

func TestTrafficArchiveExportVerifiesBinaryBlob(t *testing.T) {
	src, err := Open(t.TempDir(), "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer src.Close()
	const host = "binary.example"
	body := make([]byte, maxInlineBody+513)
	for i := range body {
		body[i] = byte(i)
	}
	if err := src.RecordExternal(ExternalExchange{
		Method: "POST", URL: "https://" + host + "/file", Status: 200,
		RequestBody: string(body), ResponseBody: string(body),
	}); err != nil {
		t.Fatal(err)
	}
	hash := archiveTestHash(body)
	source, err := src.blobPath(hash)
	if err != nil {
		t.Fatal(err)
	}
	flipped := bytes.Clone(body)
	flipped[len(flipped)-1] ^= 1
	for _, tc := range []struct {
		name string
		data []byte
	}{
		{"truncated", body[:len(body)-1]},
		{"same size", flipped},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := os.WriteFile(source, tc.data, 0o600); err != nil {
				t.Fatal(err)
			}
			dir := t.TempDir()
			count, err := src.ExportHosts([]string{host}, dir)
			if err == nil || count != 0 || !strings.Contains(err.Error(), "checksum mismatch: "+hash) {
				t.Fatalf("ExportHosts = (%d, %v), want a checksum error for %s", count, err, hash)
			}
			if _, err := os.Stat(filepath.Join(dir, "traffic.json")); !os.IsNotExist(err) {
				t.Fatalf("unexpected manifest after failed export: %v", err)
			}
			if files, err := os.ReadDir(filepath.Join(dir, "blobs")); err != nil || len(files) != 0 {
				t.Fatalf("failed export left files %v, err=%v", files, err)
			}
		})
	}
	// Repair the source and retry. Both sides share a single binary blob.
	if err := os.WriteFile(source, body, 0o600); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if count, err := src.ExportHosts([]string{host}, dir); err != nil || count != 1 {
		t.Fatalf("ExportHosts = (%d, %v), want (1, nil)", count, err)
	}
	dst, err := Open(t.TempDir(), "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer dst.Close()
	if count, err := dst.ImportArchive(dir); err != nil || count != 1 {
		t.Fatalf("ImportArchive = (%d, %v), want (1, nil)", count, err)
	}
	var reqHash, respHash string
	if err := dst.DB().QueryRow("SELECT req_blob, resp_blob FROM exchange_bodies").Scan(&reqHash, &respHash); err != nil {
		t.Fatal(err)
	}
	if reqHash != hash || respHash != hash {
		t.Fatalf("restored blob references = %q and %q, want %q", reqHash, respHash, hash)
	}
	path, err := dst.blobPath(hash)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := os.ReadFile(path); err != nil || !bytes.Equal(got, body) {
		t.Fatalf("restored %d bytes, want original binary content, err=%v", len(got), err)
	}
}

func TestTrafficArchiveRestoreKeepsSpilledBodySearchable(t *testing.T) {
	for _, tc := range []struct {
		name        string
		contentType string
		wantHits    int
	}{
		{name: "text", contentType: "text/plain", wantHits: 1},
		{name: "binary", contentType: "application/octet-stream", wantHits: 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			src, err := Open(t.TempDir(), "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer src.Close()
			if !src.fts {
				t.Skip("driver does not have FTS5 enabled")
			}

			const host = "archive-search.example"
			marker := "RESTORE-SEARCH-" + strings.ToUpper(tc.name) + "-MARKER"
			body := []byte(strings.Repeat("archive body padding ", maxInlineBody/20+2) + marker)
			if len(body) <= maxInlineBody || bytes.Contains(body[:blobPreview], []byte(marker)) {
				t.Fatalf("invalid large-body fixture: len=%d marker in preview=%v", len(body), bytes.Contains(body[:blobPreview], []byte(marker)))
			}
			if err := src.RecordExternal(ExternalExchange{
				Method:          "GET",
				URL:             "https://" + host + "/large",
				Status:          200,
				ResponseHeaders: map[string]string{"content-type": tc.contentType},
				ResponseBody:    string(body),
			}); err != nil {
				t.Fatal(err)
			}

			archiveDir := filepath.Join(t.TempDir(), "traffic")
			if count, err := src.ExportHosts([]string{host}, archiveDir); err != nil || count != 1 {
				t.Fatalf("ExportHosts = (%d, %v), want (1, nil)", count, err)
			}
			raw, err := os.ReadFile(filepath.Join(archiveDir, "traffic.json"))
			if err != nil {
				t.Fatal(err)
			}
			var snapshot ArchiveSnapshot
			if err := json.Unmarshal(raw, &snapshot); err != nil {
				t.Fatal(err)
			}
			archived := snapshot.Exchanges[0]
			if tc.name == "binary" {
				// Exercise response content_type directly rather than its head fallback.
				snapshot.Exchanges[0].RespHead = "HTTP/1.1 200 OK"
				archived.RespHead = snapshot.Exchanges[0].RespHead
				raw, err = json.Marshal(snapshot)
				if err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(archiveDir, "traffic.json"), raw, 0o600); err != nil {
					t.Fatal(err)
				}
			}
			dst, err := Open(t.TempDir(), "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer dst.Close()
			if imported, err := dst.ImportArchive(archiveDir); err != nil || imported != 1 {
				t.Fatalf("ImportArchive = (%d, %v), want (1, nil)", imported, err)
			}
			var inline []byte
			var hash string
			if err := dst.DB().QueryRow(`SELECT resp_body,resp_blob FROM exchange_bodies WHERE id=?`, archived.ID).Scan(&inline, &hash); err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(inline, archived.RespBody) || hash != archived.RespBlob {
				t.Fatalf("restored preview/hash changed: inline_equal=%v hash=%q want %q", bytes.Equal(inline, archived.RespBody), hash, archived.RespBlob)
			}

			rows, total, err := dst.Page(PageQuery{Body: marker, RespMin: -1, RespMax: -1}, 0, 10)
			if err != nil || total != tc.wantHits || len(rows) != tc.wantHits {
				t.Fatalf("restored body search = (%d rows, total %d, %v), want (%d, %d, nil)", len(rows), total, err, tc.wantHits, tc.wantHits)
			}
		})
	}
}

func TestTrafficArchiveRoundTripPreservesCapturedContentTypeForFTS(t *testing.T) {
	const (
		host           = "archive-content-type.example"
		requestMarker  = "ARCHIVEREQUESTFIXEDORDERMARKER"
		responseMarker = "ARCHIVERESPONSEFIXEDORDERMARKER"
	)
	requestBody := strings.Repeat("searchable request padding ", maxInlineBody/27+2) + requestMarker
	responseBody := strings.Repeat("searchable response padding ", maxInlineBody/28+2) + responseMarker
	src, err := Open(t.TempDir(), "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer src.Close()
	if !src.fts {
		t.Skip("driver does not have FTS5 enabled")
	}
	// Capture selects the exact lowercase value, as required by
	// externalContentType. Map rendering order is deliberately unspecified; the
	// fixed-order archiveBodyHeaders case is covered separately below.
	if err := src.RecordExternal(ExternalExchange{
		Method: "GET", URL: "https://" + host + "/fixed-order", Status: 200,
		RequestHeaders: map[string]string{
			"Content-Type": "application/pdf",
			"content-type": "text/plain",
		},
		RequestBody: requestBody,
		ResponseHeaders: map[string]string{
			"Content-Type": "application/pdf",
			"content-type": "text/plain",
		},
		ResponseBody: responseBody,
	}); err != nil {
		t.Fatal(err)
	}
	for _, marker := range []string{requestMarker, responseMarker} {
		_, before, err := src.Page(PageQuery{Body: marker, RespMin: -1, RespMax: -1}, 0, 10)
		if err != nil || before != 1 {
			t.Fatalf("captured body %q matches = %d, err=%v; want 1, nil", marker, before, err)
		}
	}

	archiveDir := filepath.Join(t.TempDir(), "traffic")
	if count, err := src.ExportHosts([]string{host}, archiveDir); err != nil || count != 1 {
		t.Fatalf("ExportHosts = (%d, %v), want (1, nil)", count, err)
	}
	dst, err := Open(t.TempDir(), "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer dst.Close()
	if imported, err := dst.ImportArchive(archiveDir); err != nil || imported != 1 {
		t.Fatalf("ImportArchive = (%d, %v), want (1, nil)", imported, err)
	}
	for _, marker := range []string{requestMarker, responseMarker} {
		_, after, err := dst.Page(PageQuery{Body: marker, RespMin: -1, RespMax: -1}, 0, 10)
		if err != nil || after != 1 {
			t.Fatalf("restored body %q matches = %d, err=%v; want 1, nil", marker, after, err)
		}
	}
	var reqInline, respInline []byte
	if err := dst.DB().QueryRow(`SELECT req_body,resp_body FROM exchange_bodies`).Scan(&reqInline, &respInline); err != nil {
		t.Fatal(err)
	}
	if strings.HasPrefix(string(reqInline), "[binary ") || strings.HasPrefix(string(respInline), "[binary ") {
		t.Fatalf("restored spill used rendered header instead of captured content type: req=%q resp=%q", reqInline, respInline)
	}
}

func TestArchiveBodyHeadersPreferCapturedContentType(t *testing.T) {
	item := ArchiveExchange{
		ReqHead:     "POST / HTTP/1.1\nContent-Type: application/pdf\ncontent-type: text/plain",
		RespHead:    "HTTP/1.1 200 OK\nContent-Type: application/pdf\ncontent-type: text/plain",
		ContentType: "text/plain",
	}

	request, response := archiveBodyHeaders(item)
	if got := request.Get("Content-Type"); got != "text/plain" {
		t.Fatalf("request Content-Type = %q, want %q", got, "text/plain")
	}
	if got := response.Get("Content-Type"); got != "text/plain" {
		t.Fatalf("response Content-Type = %q, want %q", got, "text/plain")
	}
}

func TestTrafficArchiveV1LargeInlineBodyUsesSpillPath(t *testing.T) {
	body := bytes.Repeat([]byte("legacy-large-body-"), maxInlineBody/18+1)
	body = body[:maxInlineBody+1]
	for _, tc := range []struct {
		name       string
		item       ArchiveExchange
		wantBinary bool
	}{
		{
			name: "request",
			item: ArchiveExchange{
				ID: "v1-large-request", TS: 1, Host: "legacy-request.example", Method: "POST",
				URLTemplate: "/upload", URL: "https://legacy-request.example/upload", Status: 204,
				ReqLen: len(body), ReqHead: "POST /upload HTTP/1.1\ncOnTeNt-TyPe: text/plain", ReqBody: body,
				RespHead: "HTTP/1.1 204 No Content",
			},
		},
		{
			name: "response",
			item: ArchiveExchange{
				ID: "v1-large-response", TS: 2, Host: "legacy-response.example", Method: "GET",
				URLTemplate: "/download", URL: "https://legacy-response.example/download", Status: 200,
				RespLen: len(body), ReqHead: "GET /download HTTP/1.1", RespHead: "HTTP/1.1 200 OK\ncOnTeNt-TyPe: text/plain", RespBody: body,
			},
		},
		{
			name:       "binary request content type from mixed-case header",
			wantBinary: true,
			item: ArchiveExchange{
				ID: "v1-large-binary-request", TS: 3, Host: "legacy-binary-request.example", Method: "POST",
				URLTemplate: "/upload", URL: "https://legacy-binary-request.example/upload", Status: 204,
				ReqLen: len(body), ReqHead: "POST /upload HTTP/1.1\ncOnTeNt-TyPe: application/octet-stream", ReqBody: body,
				RespHead: "HTTP/1.1 204 No Content",
			},
		},
		{
			name:       "binary response content type from header fallback",
			wantBinary: true,
			item: ArchiveExchange{
				ID: "v1-large-binary-response", TS: 4, Host: "legacy-binary-response.example", Method: "GET",
				URLTemplate: "/download", URL: "https://legacy-binary-response.example/download", Status: 200,
				RespLen: len(body), ReqHead: "GET /download HTTP/1.1", RespHead: "HTTP/1.1 200 OK\ncOnTeNt-TyPe: application/octet-stream", RespBody: body,
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "traffic")
			if err := os.MkdirAll(dir, 0o700); err != nil {
				t.Fatal(err)
			}
			raw, err := json.Marshal(ArchiveSnapshot{Version: archiveVersionV1, Exchanges: []ArchiveExchange{tc.item}})
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(dir, "traffic.json"), raw, 0o600); err != nil {
				t.Fatal(err)
			}

			tr, err := Open(t.TempDir(), "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer tr.Close()
			if imported, err := tr.ImportArchive(dir); err != nil || imported != 1 {
				t.Fatalf("ImportArchive = (%d, %v), want (1, nil)", imported, err)
			}

			column := "resp"
			if len(tc.item.ReqBody) > 0 {
				column = "req"
			}
			var inline []byte
			var hash sql.NullString
			if err := tr.DB().QueryRow(`SELECT `+column+`_body,`+column+`_blob FROM exchange_bodies WHERE id=?`, tc.item.ID).Scan(&inline, &hash); err != nil {
				t.Fatal(err)
			}
			if len(inline) > blobPreview || !hash.Valid || hash.String == "" {
				t.Fatalf("stored body = (inline %d, blob %q), want inline <= %d and non-empty blob", len(inline), hash.String, blobPreview)
			}
			if got := strings.HasPrefix(string(inline), "[binary application/octet-stream,"); got != tc.wantBinary {
				t.Fatalf("binary preview = %v, want %v: %q", got, tc.wantBinary, inline)
			}
			reqHead, reqBody, respHead, respBody, err := tr.loadFullExchange(tc.item.ID, "")
			if err != nil {
				t.Fatal(err)
			}
			got := respBody
			if len(tc.item.ReqBody) > 0 {
				got = reqBody
			}
			if !bytes.Equal(got, body) {
				t.Fatalf("restored full body differs: got %d bytes, want %d (req_head=%q resp_head=%q)", len(got), len(body), reqHead, respHead)
			}
		})
	}
}

func TestTrafficArchiveSpillFailureAbortsImport(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("directory permissions are not enforced this way on Windows")
	}
	if current, err := user.Current(); err == nil && current.Uid == "0" {
		t.Skip("root can write through the read-only directory fixture")
	}
	body := bytes.Repeat([]byte("spill-failure-"), maxInlineBody/14+1)
	body = body[:maxInlineBody+1]
	item := ArchiveExchange{ID: "spill-failure", TS: 1, Host: "spill-failure.example", Method: "POST",
		URLTemplate: "/", URL: "https://spill-failure.example/", Status: 200, ReqLen: len(body),
		ReqHead: "POST / HTTP/1.1\nContent-Type: text/plain", ReqBody: body, RespHead: "HTTP/1.1 200 OK"}
	archiveDir := writeTrafficArchive(t, ArchiveSnapshot{Version: archiveVersionV1, Exchanges: []ArchiveExchange{item}})
	store := t.TempDir()
	tr, err := Open(store, "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tr.Close()
	blobRoot := filepath.Join(store, "_blobs", "sha256")
	if err := os.MkdirAll(blobRoot, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(blobRoot, 0o500); err != nil {
		t.Fatal(err)
	}
	defer os.Chmod(blobRoot, 0o700) //nolint:errcheck
	if imported, err := tr.ImportArchive(archiveDir); err == nil || imported != 0 {
		t.Fatalf("ImportArchive = (%d, %v), want (0, spill error)", imported, err)
	}
	var count int
	if err := tr.DB().QueryRow(`SELECT count(*) FROM exchanges WHERE id=?`, item.ID).Scan(&count); err != nil || count != 0 {
		t.Fatalf("exchange count=%d err=%v, want 0", count, err)
	}
}

func TestTrafficArchiveRestoreIndexesSpilledGzipText(t *testing.T) {
	plain := make([]byte, maxIndexBody)
	var x uint32 = 1
	for i := range plain {
		x ^= x << 13
		x ^= x >> 17
		x ^= x << 5
		if i%65 == 64 {
			plain[i] = '\n'
		} else {
			plain[i] = "0123456789abcdef"[x&15]
		}
	}
	marker := []byte("RESTORED-GZIP-SEARCH-MARKER")
	copy(plain[len(plain)-len(marker):], marker)
	var compressed bytes.Buffer
	zw, err := gzip.NewWriterLevel(&compressed, gzip.NoCompression)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := zw.Write(plain); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	if compressed.Len() <= maxIndexBody {
		t.Fatalf("compressed fixture is %d bytes, want more than %d", compressed.Len(), maxIndexBody)
	}
	const host = "gzip.example"
	src, err := Open(t.TempDir(), "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer src.Close()
	if !src.fts {
		t.Skip("driver does not have FTS5 enabled")
	}
	f := newFlow(host, "GET", "/", nil, compressed.Bytes(), withRespType("text/plain"))
	f.Response.Header.Set("Content-Encoding", "gzip")
	src.record(f)
	src.ftsq.wait()
	rows, total, err := src.Page(PageQuery{Body: string(marker), RespMin: -1, RespMax: -1}, 0, 10)
	if err != nil || total != 1 || len(rows) != 1 {
		t.Fatalf("recorded gzip body search = (%d rows, total %d, %v), want (1, 1, nil)", len(rows), total, err)
	}

	archiveDir := filepath.Join(t.TempDir(), "traffic")
	if count, err := src.ExportHosts([]string{host}, archiveDir); err != nil || count != 1 {
		t.Fatalf("ExportHosts = (%d, %v), want (1, nil)", count, err)
	}
	dst, err := Open(t.TempDir(), "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer dst.Close()
	if imported, err := dst.ImportArchive(archiveDir); err != nil || imported != 1 {
		t.Fatalf("ImportArchive = (%d, %v), want (1, nil)", imported, err)
	}
	rows, total, err = dst.Page(PageQuery{Body: string(marker), RespMin: -1, RespMax: -1}, 0, 10)
	if err != nil || total != 1 || len(rows) != 1 {
		t.Fatalf("restored gzip body search = (%d rows, total %d, %v), want (1, 1, nil)", len(rows), total, err)
	}
}

func TestArchiveIndexBlobBoundsCompressedInput(t *testing.T) {
	var member bytes.Buffer
	zw := gzip.NewWriter(&member)
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	const margin = 64 * 1024
	memberCount := (maxIndexCompressedInput+margin)/member.Len() + 1
	compressed := bytes.Repeat(member.Bytes(), memberCount)
	if len(compressed) <= maxIndexCompressedInput+margin {
		t.Fatalf("compressed fixture is %d bytes, want more than %d", len(compressed), maxIndexCompressedInput+margin)
	}
	tracked := &trackingReadSeeker{ReadSeeker: bytes.NewReader(compressed)}
	if _, err := archiveIndexBlob(tracked, http.Header{
		"Content-Type":     {"text/plain"},
		"Content-Encoding": {"gzip"},
	}); err != nil {
		t.Fatal(err)
	}
	decodeRead := tracked.read
	if tracked.seeks > 0 {
		decodeRead = tracked.readBeforeSeek
	}
	if decodeRead > maxIndexCompressedInput {
		t.Fatalf("archiveIndexBlob decode read %d compressed bytes, want at most %d", decodeRead, maxIndexCompressedInput)
	}
	if decodeRead <= maxIndexBody {
		t.Fatalf("archiveIndexBlob decode read %d compressed bytes, want more than %d", decodeRead, maxIndexBody)
	}
}

type trackingReadSeeker struct {
	io.ReadSeeker
	read           int
	readBeforeSeek int
	seeks          int
}

func (r *trackingReadSeeker) Read(p []byte) (int, error) {
	n, err := r.ReadSeeker.Read(p)
	r.read += n
	return n, err
}

func (r *trackingReadSeeker) Seek(offset int64, whence int) (int64, error) {
	if r.seeks == 0 {
		r.readBeforeSeek = r.read
	}
	r.seeks++
	return r.ReadSeeker.Seek(offset, whence)
}

func TestTrafficArchiveSkipsExistingLargeBodyWithoutOrphan(t *testing.T) {
	skipped := bytes.Repeat([]byte("skipped-body-"), maxInlineBody/13+1)[:maxInlineBody+1]
	inserted := bytes.Repeat([]byte("inserted-body-"), maxInlineBody/14+1)[:maxInlineBody+1]
	items := []ArchiveExchange{
		{ID: "already-here", TS: 1, Host: "existing.example", Method: "POST", URL: "https://existing.example/", ReqHead: "POST / HTTP/1.1", ReqBody: skipped},
		{ID: "new-row", TS: 2, Host: "new.example", Method: "POST", URL: "https://new.example/", ReqHead: "POST / HTTP/1.1", ReqBody: inserted},
	}
	archiveDir := writeTrafficArchive(t, ArchiveSnapshot{Version: archiveVersionV1, Exchanges: items})
	store := t.TempDir()
	tr, err := Open(store, "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tr.Close()
	if _, err := tr.DB().Exec(`INSERT INTO exchanges(id,ts,host,method,url_template,url,status,content_type,req_len,resp_len,path) VALUES(?,?,?,?,?,?,?,?,?,?,?)`,
		items[0].ID, 0, "current.example", "GET", "/", "https://current.example/", 200, "", 0, 0, ""); err != nil {
		t.Fatal(err)
	}
	if imported, err := tr.ImportArchive(archiveDir); err != nil || imported != 1 {
		t.Fatalf("ImportArchive = (%d, %v), want (1, nil)", imported, err)
	}
	for body, wantExists := range map[string]bool{string(skipped): false, string(inserted): true} {
		hash := archiveTestHash([]byte(body))
		_, err := os.Stat(filepath.Join(store, "_blobs", "sha256", hash[:2], hash+".bin"))
		if (err == nil) != wantExists {
			t.Fatalf("blob %s exists=%v err=%v, want %v", hash, err == nil, err, wantExists)
		}
	}
}

func TestTrafficArchiveRestoreKeepsBlobDirectoryPrivate(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("requires POSIX permissions")
	}
	data := []byte("archived body")
	hash := archiveTestHash(data)
	item := ArchiveExchange{
		ID: "restore-mode", TS: 1, Host: "archive.example", Method: "GET",
		URLTemplate: "/", URL: "https://archive.example/", Status: 200,
		RespBlob: hash, RespLen: len(data), ContentType: "text/plain",
	}
	dir := writeTrafficArchive(t, ArchiveSnapshot{
		Version: archiveVersionV2, Blobs: []string{hash}, Exchanges: []ArchiveExchange{item},
	})
	if err := os.MkdirAll(filepath.Join(dir, "blobs"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "blobs", hash+".bin"), data, 0o600); err != nil {
		t.Fatal(err)
	}
	store := t.TempDir()
	tr, err := Open(store, "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tr.Close()
	if count, err := tr.ImportArchive(dir); err != nil || count != 1 {
		t.Fatalf("ImportArchive = (%d, %v), want (1, nil)", count, err)
	}
	shard := filepath.Join(store, "_blobs", "sha256", hash[:2])
	info, err := os.Stat(shard)
	if err != nil {
		t.Fatal(err)
	}
	if got := info.Mode().Perm(); got&0o077 != 0 {
		t.Fatalf("restored blob directory mode %o grants group or other access", got)
	}
}

func TestTrafficArchiveImportFailureRemovesOnlyNewBlobs(t *testing.T) {
	newData := []byte("new archived blob")
	newHash := archiveTestHash(newData)
	archiveDir := writeTrafficArchive(t, ArchiveSnapshot{Version: archiveVersionV2, Blobs: []string{newHash, "invalid"}})
	if err := os.MkdirAll(filepath.Join(archiveDir, "blobs"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(archiveDir, "blobs", newHash+".bin"), newData, 0o600); err != nil {
		t.Fatal(err)
	}
	store := t.TempDir()
	tr, err := Open(store, "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tr.Close()
	preexisting := bytes.Repeat([]byte("preexisting"), maxInlineBody/11+1)
	preexistingBody := tr.spill(preexisting, "text/plain")
	preexistingPath, err := tr.blobPath(preexistingBody.hash)
	if err != nil {
		t.Fatal(err)
	}
	if imported, err := tr.ImportArchive(archiveDir); err == nil || imported != 0 {
		t.Fatalf("ImportArchive = (%d, %v), want (0, invalid blob error)", imported, err)
	}
	if _, err := os.Stat(filepath.Join(store, "_blobs", "sha256", newHash[:2], newHash+".bin")); !os.IsNotExist(err) {
		t.Fatalf("new blob survived failed import: %v", err)
	}
	if _, err := os.Stat(preexistingPath); err != nil {
		t.Fatalf("pre-existing blob was removed: %v", err)
	}
}

func TestTrafficArchiveUnlistedBlobUsesPreviewOrStoreCopy(t *testing.T) {
	full := []byte(strings.Repeat("full stored body padding ", maxInlineBody/25+1) + "UNLISTED-STORED-MARKER")
	hash := archiveTestHash(full)
	preview := []byte("UNLISTED-PREVIEW-MARKER")
	for _, tc := range []struct {
		name   string
		seed   bool
		marker string
	}{
		{name: "missing uses archived preview", marker: string(preview)},
		{name: "existing uses store copy", seed: true, marker: "UNLISTED-STORED-MARKER"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			item := ArchiveExchange{ID: "unlisted-" + tc.name, TS: 1, Host: "unlisted.example", Method: "GET", URL: "https://unlisted.example/",
				Status: 200, RespHead: "HTTP/1.1 200 OK\nContent-Type: text/plain", RespBody: preview, RespBlob: hash}
			archiveDir := writeTrafficArchive(t, ArchiveSnapshot{Version: archiveVersionV1, Exchanges: []ArchiveExchange{item}})
			tr, err := Open(t.TempDir(), "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer tr.Close()
			if !tr.fts {
				t.Skip("driver does not have FTS5 enabled")
			}
			if tc.seed {
				if stored := tr.spill(full, "text/plain"); stored.hash != hash {
					t.Fatalf("seeded hash=%q, want %q", stored.hash, hash)
				}
			}
			if imported, err := tr.ImportArchive(archiveDir); err != nil || imported != 1 {
				t.Fatalf("ImportArchive = (%d, %v), want (1, nil)", imported, err)
			}
			rows, total, err := tr.Page(PageQuery{Body: tc.marker, RespMin: -1, RespMax: -1}, 0, 10)
			if err != nil || total != 1 || len(rows) != 1 {
				t.Fatalf("body search = (%d rows, total %d, %v), want (1, 1, nil)", len(rows), total, err)
			}
		})
	}
}

func TestTrafficArchiveUnlistedUnreadableBlobAborts(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("file permissions are not enforced this way on Windows")
	}
	if current, err := user.Current(); err == nil && current.Uid == "0" {
		t.Skip("root can read through the unreadable file fixture")
	}
	full := bytes.Repeat([]byte("unreadable stored body "), maxInlineBody/23+1)
	hash := archiveTestHash(full)
	item := ArchiveExchange{ID: "unreadable-unlisted", TS: 1, Host: "unreadable.example", Method: "GET", URL: "https://unreadable.example/",
		Status: 200, RespHead: "HTTP/1.1 200 OK\nContent-Type: text/plain", RespBody: []byte("archived preview"), RespBlob: hash}
	archiveDir := writeTrafficArchive(t, ArchiveSnapshot{Version: archiveVersionV1, Exchanges: []ArchiveExchange{item}})
	tr, err := Open(t.TempDir(), "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tr.Close()
	if !tr.fts {
		t.Skip("driver does not have FTS5 enabled")
	}
	stored := tr.spill(full, "text/plain")
	if stored.hash != hash {
		t.Fatalf("seeded hash=%q, want %q", stored.hash, hash)
	}
	path, err := tr.blobPath(hash)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0); err != nil {
		t.Fatal(err)
	}
	defer os.Chmod(path, 0o600) //nolint:errcheck
	if imported, err := tr.ImportArchive(archiveDir); err == nil || imported != 0 {
		t.Fatalf("ImportArchive = (%d, %v), want (0, permission error)", imported, err)
	}
	var count int
	if err := tr.DB().QueryRow(`SELECT count(*) FROM exchanges WHERE id=?`, item.ID).Scan(&count); err != nil || count != 0 {
		t.Fatalf("exchange count=%d err=%v, want 0", count, err)
	}
}

func writeTrafficArchive(t *testing.T, snapshot ArchiveSnapshot) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "traffic")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(snapshot)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "traffic.json"), raw, 0o600); err != nil {
		t.Fatal(err)
	}
	return dir
}

func archiveTestHash(body []byte) string {
	sum := sha256.Sum256(body)
	return hex.EncodeToString(sum[:])
}

func TestRecoverArchiveHostDeleteStageRollsBackBeforePostgresCommit(t *testing.T) {
	trafficDir := t.TempDir()
	tr, err := Open(trafficDir, "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tr.Close()
	const host = "rollback-archive.example"
	insertArchiveRecoveryExchange(t, tr, "rollback-exchange", host)
	legacyDir := filepath.Join(trafficDir, sanitize(host))
	if err := os.MkdirAll(legacyDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(legacyDir, "request.http"), []byte("request"), 0o600); err != nil {
		t.Fatal(err)
	}
	stage, err := tr.StageDeleteHostsExactForArchive([]string{host}, 17, 42)
	if err != nil {
		t.Fatal(err)
	}
	simulateTrafficStageProcessExit(t, stage)
	if err := tr.RecoverHostDeleteStages(func(id, taskID int64) (bool, error) {
		if id != 17 || taskID != 42 {
			t.Fatalf("archive id=%d task=%d, want 17/42", id, taskID)
		}
		return false, nil
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(legacyDir, "request.http")); err != nil {
		t.Fatalf("legacy traffic tree not restored: %v", err)
	}
	var count int
	if err := tr.DB().QueryRow(`SELECT count(*) FROM exchanges WHERE host=?`, host).Scan(&count); err != nil || count != 1 {
		t.Fatalf("exchange count=%d err=%v, want 1", count, err)
	}
}

func TestRecoverArchiveHostDeleteStageCompletesAfterPostgresCommit(t *testing.T) {
	trafficDir := t.TempDir()
	tr, err := Open(trafficDir, "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tr.Close()
	const host = "committed-archive.example"
	insertArchiveRecoveryExchange(t, tr, "committed-exchange", host)
	legacyDir := filepath.Join(trafficDir, sanitize(host))
	if err := os.MkdirAll(legacyDir, 0o755); err != nil {
		t.Fatal(err)
	}
	stage, err := tr.StageDeleteHostsExactForArchive([]string{host}, 18, 43)
	if err != nil {
		t.Fatal(err)
	}
	simulateTrafficStageProcessExit(t, stage)
	if err := tr.RecoverHostDeleteStages(func(id, taskID int64) (bool, error) { return id == 18 && taskID == 43, nil }); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(legacyDir); !os.IsNotExist(err) {
		t.Fatalf("committed legacy traffic tree remains: %v", err)
	}
	var count int
	if err := tr.DB().QueryRow(`SELECT count(*) FROM exchanges WHERE host=?`, host).Scan(&count); err != nil || count != 0 {
		t.Fatalf("exchange count=%d err=%v, want 0", count, err)
	}
}

func insertArchiveRecoveryExchange(t *testing.T, tr *Traffic, id, host string) {
	t.Helper()
	if _, err := tr.DB().Exec(`INSERT INTO exchanges(id,ts,host,method,url_template,url,status,content_type,req_len,resp_len,path)
VALUES(?,?,?,?,?,?,?,?,?,?,?)`, id, 1, host, "GET", "/", "https://"+host+"/", 200, "text/plain", 0, 0, ""); err != nil {
		t.Fatal(err)
	}
}

func simulateTrafficStageProcessExit(t *testing.T, stage *HostDeleteStage) {
	t.Helper()
	if err := stage.tx.Rollback(); err != nil {
		t.Fatal(err)
	}
	stage.done = true
	stage.traffic.wmu.Unlock()
}

func callTrafficGetTool(t *testing.T, tr *Traffic, id string) string {
	t.Helper()
	for _, tool := range tr.Tools() {
		if tool.Name() != "traffic_get" {
			continue
		}
		res, err := tool.Call(context.Background(), json.RawMessage(`{"id":`+mustJSON(t, id)+`}`), nil)
		if err != nil {
			t.Fatalf("traffic_get(%s) error: %v", id, err)
		}
		if res.IsError {
			t.Fatalf("traffic_get(%s) tool error: %s", id, res.Flatten())
		}
		return res.Flatten()
	}
	t.Fatal("traffic_get tool not found")
	return ""
}

func mustJSON(t *testing.T, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestTrafficArchiveV2RewriteProvenanceRoundTripAndByteIdentical(t *testing.T) {
	src, err := Open(t.TempDir(), "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer src.Close()

	const host = "v2-provenance.example"
	insertEx := func(id string, ts int64, urlPath string) {
		t.Helper()
		if _, err := src.DB().Exec(`INSERT INTO exchanges(id,ts,host,method,url_template,url,status,content_type,req_len,resp_len,path,ordinal)
VALUES(?,?,?,?,?,?,?,?,?,?,?,?)`, id, ts, host, "GET", urlPath, "https://"+host+urlPath, 200, "text/plain", 0, 2, "", src.nextOrdinal(time.Unix(ts, 0))); err != nil {
			t.Fatal(err)
		}
		if _, err := src.DB().Exec(`INSERT INTO exchange_bodies(id,req_head,req_body,resp_head,resp_body)
VALUES(?,?,?,?,?)`, id, "GET "+urlPath+" HTTP/1.1\nHost: "+host, []byte{}, "HTTP/1.1 200 OK", []byte("ok")); err != nil {
			t.Fatal(err)
		}
	}

	// 1. Rewritten exchange with out-of-order + duplicate applied rule IDs plus skipped/error rows.
	insertEx("ex-rewritten", 10, "/rewritten")
	for seq, row := range []struct {
		phase   string
		ruleID  any
		outcome string
	}{
		{"request", 7, "applied"},
		{"request", 99, "skipped"},
		{"response", 2, "applied"},
		{"response", 7, "applied"},
		{"response", 88, "error"},
	} {
		if _, err := src.DB().Exec(`INSERT INTO exchange_rewrites(exchange_id,seq,phase,rule_id,rule_snapshot,outcome,reason)
VALUES(?,?,?,?,?,?,?)`, "ex-rewritten", seq, row.phase, row.ruleID, `{"id":1}`, row.outcome, ""); err != nil {
			t.Fatal(err)
		}
	}

	// 2. Rewritten exchange with applied row carrying NULL rule_id.
	insertEx("ex-rewritten-null-rule", 20, "/rewritten-null")
	if _, err := src.DB().Exec(`INSERT INTO exchange_rewrites(exchange_id,seq,phase,rule_id,outcome,reason)
VALUES('ex-rewritten-null-rule',0,'request',NULL,'applied','')`); err != nil {
		t.Fatal(err)
	}

	// 3. Exchange with only skipped/error rows -> NOT rewritten.
	insertEx("ex-skipped-only", 30, "/skipped")
	if _, err := src.DB().Exec(`INSERT INTO exchange_rewrites(exchange_id,seq,phase,rule_id,outcome,reason)
VALUES('ex-skipped-only',0,'request',5,'skipped','not rewritten: binary'),('ex-skipped-only',1,'response',6,'error','boom')`); err != nil {
		t.Fatal(err)
	}

	// 4. Plain original exchange with no rewrite rows.
	insertEx("ex-plain", 40, "/plain")

	export1Dir := filepath.Join(t.TempDir(), "export1")
	count, err := src.ExportHosts([]string{host}, export1Dir)
	if err != nil || count != 4 {
		t.Fatalf("ExportHosts = (%d, %v), want (4, nil)", count, err)
	}
	raw1, err := os.ReadFile(filepath.Join(export1Dir, "traffic.json"))
	if err != nil {
		t.Fatal(err)
	}
	var snap ArchiveSnapshot
	if err := json.Unmarshal(raw1, &snap); err != nil {
		t.Fatal(err)
	}
	if snap.Version != 2 {
		t.Fatalf("archive version = %d, want 2", snap.Version)
	}
	if len(snap.Exchanges) != 4 {
		t.Fatalf("archive exchanges = %d, want 4", len(snap.Exchanges))
	}
	if !snap.Exchanges[0].Rewritten || !slices.Equal(snap.Exchanges[0].RewriteRuleIDs, []int64{2, 7}) {
		t.Fatalf("ex-rewritten exported = (%v, %v), want (true, [2 7])", snap.Exchanges[0].Rewritten, snap.Exchanges[0].RewriteRuleIDs)
	}
	if !snap.Exchanges[1].Rewritten || len(snap.Exchanges[1].RewriteRuleIDs) != 0 {
		t.Fatalf("ex-rewritten-null-rule exported = (%v, %v), want (true, nil)", snap.Exchanges[1].Rewritten, snap.Exchanges[1].RewriteRuleIDs)
	}
	if snap.Exchanges[2].Rewritten || len(snap.Exchanges[2].RewriteRuleIDs) != 0 {
		t.Fatalf("ex-skipped-only exported = (%v, %v), want (false, nil)", snap.Exchanges[2].Rewritten, snap.Exchanges[2].RewriteRuleIDs)
	}
	if snap.Exchanges[3].Rewritten || len(snap.Exchanges[3].RewriteRuleIDs) != 0 {
		t.Fatalf("ex-plain exported = (%v, %v), want (false, nil)", snap.Exchanges[3].Rewritten, snap.Exchanges[3].RewriteRuleIDs)
	}

	// Import into a fresh store and verify RewriteInfo, reconstructed rows, traffic_get, and Page.
	dst, err := Open(t.TempDir(), "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer dst.Close()

	imported, err := dst.ImportArchive(export1Dir)
	if err != nil || imported != 4 {
		t.Fatalf("ImportArchive = (%d, %v), want (4, nil)", imported, err)
	}

	if rw, ids, err := dst.RewriteInfo("ex-rewritten"); err != nil || !rw || !slices.Equal(ids, []int64{2, 7}) {
		t.Fatalf("dst RewriteInfo(ex-rewritten) = (%v, %v, %v), want (true, [2 7], nil)", rw, ids, err)
	}
	if rw, ids, err := dst.RewriteInfo("ex-rewritten-null-rule"); err != nil || !rw || len(ids) != 0 {
		t.Fatalf("dst RewriteInfo(ex-rewritten-null-rule) = (%v, %v, %v), want (true, nil, nil)", rw, ids, err)
	}
	for _, id := range []string{"ex-skipped-only", "ex-plain"} {
		if rw, ids, err := dst.RewriteInfo(id); err != nil || rw || len(ids) != 0 {
			t.Fatalf("dst RewriteInfo(%s) = (%v, %v, %v), want (false, nil, nil)", id, rw, ids, err)
		}
	}

	// Reconstructed rows must not fabricate a rule_snapshot.
	var snapCount int
	if err := dst.DB().QueryRow(`SELECT COUNT(*) FROM exchange_rewrites WHERE exchange_id='ex-rewritten' AND rule_snapshot IS NOT NULL`).Scan(&snapCount); err != nil || snapCount != 0 {
		t.Fatalf("reconstructed rows should have NULL rule_snapshot, got count=%d err=%v", snapCount, err)
	}
	var phase, outcome string
	var rid sql.NullInt64
	if err := dst.DB().QueryRow(`SELECT phase, outcome, rule_id FROM exchange_rewrites WHERE exchange_id='ex-rewritten' AND seq=0`).Scan(&phase, &outcome, &rid); err != nil {
		t.Fatal(err)
	}
	if phase != "archived" || outcome != "applied" || !rid.Valid || rid.Int64 != 2 {
		t.Fatalf("reconstructed row 0 = (%q, %q, %+v), want ('archived', 'applied', 2)", phase, outcome, rid)
	}

	// traffic_get shows === REWRITTEN === for rewritten exchange and not for plain/skipped-only.
	if out := callTrafficGetTool(t, dst, "ex-rewritten"); !strings.HasPrefix(out, "=== REWRITTEN === rewrite rules [2 7] ") {
		t.Fatalf("traffic_get(ex-rewritten) = %q, want REWRITTEN header", out)
	}
	if out := callTrafficGetTool(t, dst, "ex-plain"); strings.Contains(out, "REWRITTEN") {
		t.Fatalf("traffic_get(ex-plain) unexpectedly contained REWRITTEN: %q", out)
	}
	if out := callTrafficGetTool(t, dst, "ex-skipped-only"); strings.Contains(out, "REWRITTEN") {
		t.Fatalf("traffic_get(ex-skipped-only) unexpectedly contained REWRITTEN: %q", out)
	}

	// Re-export from the imported store must be byte-identical.
	export2Dir := filepath.Join(t.TempDir(), "export2")
	if count2, err := dst.ExportHosts([]string{host}, export2Dir); err != nil || count2 != 4 {
		t.Fatalf("re-export ExportHosts = (%d, %v), want (4, nil)", count2, err)
	}
	raw2, err := os.ReadFile(filepath.Join(export2Dir, "traffic.json"))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(raw1, raw2) {
		t.Fatalf("re-exported traffic.json differs:\nfirst:  %s\nsecond: %s", string(raw1), string(raw2))
	}

	// Re-importing over the original hot store must preserve the original live trace rows.
	if importedAgain, err := src.ImportArchive(export1Dir); err != nil || importedAgain != 0 {
		t.Fatalf("ImportArchive over hot store = (%d, %v), want (0, nil)", importedAgain, err)
	}
	var liveTraceRows int
	if err := src.DB().QueryRow(`SELECT COUNT(*) FROM exchange_rewrites WHERE exchange_id='ex-rewritten'`).Scan(&liveTraceRows); err != nil || liveTraceRows != 5 {
		t.Fatalf("hot store live trace rows = %d err=%v, want 5", liveTraceRows, err)
	}
}

func TestTrafficArchiveV1FixtureImportsWithoutRewritten(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "traffic")
	if err := os.MkdirAll(filepath.Join(dir, "blobs"), 0o700); err != nil {
		t.Fatal(err)
	}
	// v1 fixture: first entry is standard v1 without rewrite fields; second entry
	// tries to smuggle rewrite fields under version 1 and must still import as unrewritten.
	v1JSON := `{
		"version": 1,
		"exchanges": [
			{
				"id": "v1-plain",
				"ts": 100,
				"host": "legacy.example",
				"method": "GET",
				"url_template": "/legacy",
				"url": "https://legacy.example/legacy",
				"status": 200,
				"content_type": "text/plain",
				"req_len": 0,
				"resp_len": 2,
				"req_head": "GET /legacy HTTP/1.1\nHost: legacy.example",
				"resp_head": "HTTP/1.1 200 OK",
				"resp_body": "b2s="
			},
			{
				"id": "v1-ignored-fields",
				"ts": 101,
				"host": "legacy.example",
				"method": "GET",
				"url_template": "/legacy2",
				"url": "https://legacy.example/legacy2",
				"status": 200,
				"content_type": "text/plain",
				"req_len": 0,
				"resp_len": 2,
				"req_head": "GET /legacy2 HTTP/1.1\nHost: legacy.example",
				"resp_head": "HTTP/1.1 200 OK",
				"resp_body": "b2s=",
				"rewritten": true,
				"rewrite_rule_ids": [3, 9]
			}
		],
		"blobs": []
	}`
	if err := os.WriteFile(filepath.Join(dir, "traffic.json"), []byte(v1JSON), 0o600); err != nil {
		t.Fatal(err)
	}

	tr, err := Open(t.TempDir(), "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tr.Close()

	imported, err := tr.ImportArchive(dir)
	if err != nil || imported != 2 {
		t.Fatalf("ImportArchive(v1) = (%d, %v), want (2, nil)", imported, err)
	}
	for _, id := range []string{"v1-plain", "v1-ignored-fields"} {
		if rw, ids, err := tr.RewriteInfo(id); err != nil || rw || len(ids) != 0 {
			t.Fatalf("v1 RewriteInfo(%s) = (%v, %v, %v), want (false, nil, nil)", id, rw, ids, err)
		}
		if out := callTrafficGetTool(t, tr, id); strings.Contains(out, "REWRITTEN") {
			t.Fatalf("v1 traffic_get(%s) unexpectedly has REWRITTEN: %q", id, out)
		}
	}
	rows, total, err := tr.Page(PageQuery{RespMin: -1, RespMax: -1}, 0, 10)
	if err != nil || total != 2 || len(rows) != 2 {
		t.Fatalf("Page after v1 import = (%d, %d, %v), want (2, 2, nil)", len(rows), total, err)
	}
	for _, r := range rows {
		if r.Rewritten {
			t.Fatalf("v1 row %s marked rewritten", r.ID)
		}
	}
}

func TestTrafficArchiveUnknownVersionRefused(t *testing.T) {
	tr, err := Open(t.TempDir(), "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tr.Close()

	for _, ver := range []int{-1, 0, 4, 99} {
		dir := filepath.Join(t.TempDir(), "traffic")
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		payload := mustJSON(t, ArchiveSnapshot{Version: ver})
		if err := os.WriteFile(filepath.Join(dir, "traffic.json"), []byte(payload), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := tr.ImportArchive(dir); err == nil || !strings.Contains(err.Error(), "unsupported traffic archive version") {
			t.Fatalf("ImportArchive(version=%d) err = %v, want unsupported version error", ver, err)
		}
	}
}

func TestArchiveRoundTripMultiLineContentEncoding(t *testing.T) {
	reqH, respH := archiveBodyHeaders(ArchiveExchange{
		ReqHead:  "POST / HTTP/1.1\r\nContent-Type: text/plain\r\nContent-Encoding: identity\r\nContent-Encoding: gzip\r\n\r\n",
		RespHead: "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Encoding: gzip\r\nContent-Encoding: br\r\n\r\n",
	})
	if got := reqH.Values("Content-Encoding"); len(got) != 2 || got[0] != "identity" || got[1] != "gzip" {
		t.Fatalf("req Content-Encoding values = %q, want [identity gzip]", got)
	}
	if got := respH.Values("Content-Encoding"); len(got) != 2 || got[0] != "gzip" || got[1] != "br" {
		t.Fatalf("resp Content-Encoding values = %q, want [gzip br]", got)
	}

	const host = "multi-enc.example.test"
	inlineMarker := "ARCHIVE_MULTI_ENC_INLINE_913"
	blobMarker := "ARCHIVE_MULTI_ENC_BLOB_914"
	reqMarker := "ARCHIVE_MULTI_ENC_REQ_915"
	stackedMarker := "ARCHIVE_MULTI_ENC_STACKED_916"
	gzipOf := func(data []byte) []byte {
		var buf bytes.Buffer
		zw := gzip.NewWriter(&buf)
		if _, err := zw.Write(data); err != nil {
			t.Fatal(err)
		}
		if err := zw.Close(); err != nil {
			t.Fatal(err)
		}
		return buf.Bytes()
	}

	src, err := Open(t.TempDir(), "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer src.Close()
	if !src.fts {
		t.Skip("driver does not have FTS5 enabled")
	}

	fInline := newFlow(host, "GET", "/inline", nil, gzipOf([]byte("ok "+inlineMarker)), withRespType("text/plain"))
	fInline.Response.Header.Add("Content-Encoding", "identity")
	fInline.Response.Header.Add("Content-Encoding", "gzip")
	src.record(fInline)

	// Use stored gzip blocks so the compressed body exceeds the spill threshold.
	gzipStored := func(data []byte) []byte {
		var buf bytes.Buffer
		zw, err := gzip.NewWriterLevel(&buf, gzip.NoCompression)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := zw.Write(data); err != nil {
			t.Fatal(err)
		}
		if err := zw.Close(); err != nil {
			t.Fatal(err)
		}
		return buf.Bytes()
	}
	blobPayload := append([]byte(blobMarker+" "), bytes.Repeat([]byte("0123456789abcdef"), (maxInlineBody+64*1024)/16)...)
	fBlob := newFlow(host, "GET", "/blob", nil, gzipStored(blobPayload), withRespType("text/plain"))
	fBlob.Response.Header.Add("Content-Encoding", "identity")
	fBlob.Response.Header.Add("Content-Encoding", "gzip")
	src.record(fBlob)

	fReq := newFlow(host, "POST", "/req", gzipOf([]byte("body "+reqMarker)), []byte("ok"), withRespType("text/plain"))
	fReq.Request.Header.Set("Content-Type", "text/plain")
	fReq.Request.Header.Add("Content-Encoding", "identity")
	fReq.Request.Header.Add("Content-Encoding", "gzip")
	src.record(fReq)

	fStacked := newFlow(host, "GET", "/stacked", nil, gzipOf([]byte("bad "+stackedMarker)), withRespType("text/plain"))
	fStacked.Response.Header.Add("Content-Encoding", "gzip")
	fStacked.Response.Header.Add("Content-Encoding", "br")
	src.record(fStacked)
	src.ftsq.wait()

	check := func(tr *Traffic, label string) {
		t.Helper()
		for marker, want := range map[string]int{
			inlineMarker:  1,
			blobMarker:    1,
			reqMarker:     1,
			stackedMarker: 0,
		} {
			rows, total, err := tr.Page(PageQuery{Body: marker, RespMin: -1, RespMax: -1}, 0, 10)
			if err != nil || total != want || len(rows) != want {
				t.Fatalf("%s search %s = (%d rows, total %d, %v), want %d", label, marker, len(rows), total, err, want)
			}
		}
	}
	var blobCount int
	if err := src.db.QueryRow(`SELECT count(*) FROM exchange_bodies WHERE COALESCE(resp_blob,'') <> ''`).Scan(&blobCount); err != nil || blobCount != 1 {
		t.Fatalf("expected 1 spilled resp_blob before export, got count=%d err=%v", blobCount, err)
	}
	check(src, "recorded")

	archiveDir := filepath.Join(t.TempDir(), "traffic")
	if count, err := src.ExportHosts([]string{host}, archiveDir); err != nil || count != 4 {
		t.Fatalf("ExportHosts = (%d, %v), want (4, nil)", count, err)
	}
	dst, err := Open(t.TempDir(), "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer dst.Close()
	if imported, err := dst.ImportArchive(archiveDir); err != nil || imported != 4 {
		t.Fatalf("ImportArchive = (%d, %v), want (4, nil)", imported, err)
	}
	check(dst, "restored")
}
