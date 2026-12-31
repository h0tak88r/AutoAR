package archivestore

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"testing"
)

func TestS3UploadVerifiesUploadedVersionID(t *testing.T) {
	t.Parallel()
	uploaded := bytes.Repeat([]byte{0x11}, 128)
	otherVersion := bytes.Repeat([]byte{0x99}, 128)
	sum := sha256.Sum256(uploaded)
	checksum := hex.EncodeToString(sum[:])

	var mu sync.Mutex
	var headVersionID, getVersionID string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		vid := r.URL.Query().Get("versionId")
		switch r.Method {
		case http.MethodPut:
			w.Header().Set("ETag", `"v1-etag"`)
			w.Header().Set("x-amz-version-id", "v1")
			w.WriteHeader(http.StatusOK)
		case http.MethodHead:
			headVersionID = vid
			w.Header().Set("X-Amz-Server-Side-Encryption", "AES256")
			w.Header().Set("ETag", `"etag-for-`+vid+`"`)
			w.Header().Set("Content-Length", strconv.Itoa(len(uploaded)))
		case http.MethodGet:
			getVersionID = vid
			data := otherVersion
			etag := `"etag-for-` + vid + `"`
			if vid == "v1" {
				data = uploaded
			}
			w.Header().Set("ETag", etag)
			w.Header().Set("Content-Length", strconv.Itoa(len(data)))
			w.Header().Set("Content-Range", "bytes 0-127/128")
			w.WriteHeader(http.StatusPartialContent)
			_, _ = w.Write(data)
		case http.MethodDelete:
			w.WriteHeader(http.StatusNoContent)
		default:
			t.Errorf("unexpected %s %s", r.Method, r.URL)
			w.WriteHeader(http.StatusBadRequest)
		}
	}))
	defer srv.Close()

	store := testRangeStore(t, srv.URL)
	src := filepath.Join(t.TempDir(), "archive.tar.zst")
	if err := os.WriteFile(src, uploaded, 0o600); err != nil {
		t.Fatal(err)
	}
	uri := store.URI(1, 2, checksum)
	err := store.Upload(context.Background(), uri, src, checksum)
	mu.Lock()
	defer mu.Unlock()
	if err != nil {
		t.Fatalf("Upload failed (head versionId=%q, get versionId=%q): %v", headVersionID, getVersionID, err)
	}
	if headVersionID != "v1" || getVersionID != "v1" {
		t.Fatalf("readback versionId head=%q get=%q, want v1", headVersionID, getVersionID)
	}
}

func TestS3MultipartUploadRetriesRangeWithVersionID(t *testing.T) {
	t.Parallel()
	uploaded := append(bytes.Repeat([]byte{0x22}, int(archiveReadChunkSize)), bytes.Repeat([]byte{0x33}, 1024)...)
	otherVersion := bytes.Repeat([]byte{0x88}, len(uploaded))
	sum := sha256.Sum256(uploaded)
	checksum := hex.EncodeToString(sum[:])

	var mu sync.Mutex
	var headVersionID string
	var getVersionIDs []string
	var getRanges []string
	parts := map[int][]byte{}
	var completed []byte
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		q := r.URL.Query()
		vid := q.Get("versionId")
		switch {
		case r.Method == http.MethodPost && q.Has("uploads"):
			_, _ = fmt.Fprint(w, `<InitiateMultipartUploadResult><UploadId>u1</UploadId></InitiateMultipartUploadResult>`)
		case r.Method == http.MethodPut && q.Has("partNumber"):
			n, _ := strconv.Atoi(q.Get("partNumber"))
			parts[n], _ = io.ReadAll(r.Body)
			w.Header().Set("ETag", `"p-etag"`)
		case r.Method == http.MethodPost && q.Has("uploadId"):
			for i := 1; i <= len(parts); i++ {
				completed = append(completed, parts[i]...)
			}
			w.Header().Set("x-amz-version-id", "v2")
			_, _ = fmt.Fprint(w, `<CompleteMultipartUploadResult><ETag>"v2-etag"</ETag></CompleteMultipartUploadResult>`)
		case r.Method == http.MethodHead:
			headVersionID = vid
			w.Header().Set("X-Amz-Server-Side-Encryption", "AES256")
			w.Header().Set("ETag", `"v2-etag"`)
			w.Header().Set("Content-Length", strconv.Itoa(len(completed)))
		case r.Method == http.MethodGet:
			getVersionIDs = append(getVersionIDs, vid)
			getRanges = append(getRanges, r.Header.Get("Range"))
			var start, end int64
			_, _ = fmt.Sscanf(r.Header.Get("Range"), "bytes=%d-%d", &start, &end)
			data := otherVersion
			if vid == "v2" {
				data = completed
			}
			w.Header().Set("ETag", `"v2-etag"`)
			w.Header().Set("Content-Length", strconv.FormatInt(end-start+1, 10))
			w.Header().Set("Content-Range", fmt.Sprintf("bytes %d-%d/%d", start, end, len(data)))
			w.WriteHeader(http.StatusPartialContent)
			if len(getRanges) == 2 {
				_, _ = w.Write(data[start : start+64])
				return
			}
			_, _ = w.Write(data[start : end+1])
		case http.MethodDelete == r.Method:
			w.WriteHeader(http.StatusNoContent)
		default:
			t.Errorf("unexpected %s %s", r.Method, r.URL)
			w.WriteHeader(http.StatusBadRequest)
		}
	}))
	defer srv.Close()

	store := testRangeStore(t, srv.URL)
	src := filepath.Join(t.TempDir(), "multipart.tar.zst")
	if err := os.WriteFile(src, uploaded, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := store.Upload(context.Background(), store.URI(1, 3, checksum), src, checksum); err != nil {
		t.Fatalf("multipart Upload failed: %v", err)
	}
	mu.Lock()
	defer mu.Unlock()
	if headVersionID != "v2" || len(getVersionIDs) != 3 {
		t.Fatalf("headVersionID=%q getVersionIDs=%v, want v2 x3", headVersionID, getVersionIDs)
	}
	for i, vid := range getVersionIDs {
		if vid != "v2" {
			t.Fatalf("GET %d versionId=%q, want v2", i, vid)
		}
	}
	if getRanges[1] != getRanges[2] {
		t.Fatalf("retry did not stay on interrupted range: %v", getRanges)
	}
}
