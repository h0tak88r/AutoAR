package server

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func initChunkSession(t *testing.T, s *Server, payload map[string]any) (int, map[string]any) {
	t.Helper()
	raw, err := json.Marshal(payload)
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPost, "/api/uploads/init", bytes.NewReader(raw))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	s.chunkUploadInit(rec, req)
	var out map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	return rec.Code, out
}

func putChunkPart(s *Server, uploadID string, index int, data []byte) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodPut, fmt.Sprintf("/api/uploads/%s/chunks/%d", uploadID, index), bytes.NewReader(data))
	req.SetPathValue("id", uploadID)
	req.SetPathValue("index", fmt.Sprintf("%d", index))
	rec := httptest.NewRecorder()
	s.chunkUploadPut(rec, req)
	return rec
}

func completeChunkSession(t *testing.T, s *Server, uploadID string) (int, map[string]any) {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, fmt.Sprintf("/api/uploads/%s/complete", uploadID), nil)
	req.SetPathValue("id", uploadID)
	rec := httptest.NewRecorder()
	s.chunkUploadComplete(rec, req)
	var out map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	return rec.Code, out
}

func TestChunkUploadConcurrentOutOfOrderAndRetry(t *testing.T) {
	t.Parallel()
	workDir := t.TempDir()
	s := &Server{m: &Manager{dir: workDir}}

	// 1.5 MiB random payload split into 256 KiB chunks (6 chunks).
	const totalSize = 1536 * 1024
	const chunkSize = 256 * 1024
	data := make([]byte, totalSize)
	if _, err := rand.Read(data); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(data)
	expectedSHA := hex.EncodeToString(sum[:])

	code, initResp := initChunkSession(t, s, map[string]any{
		"target":    "chat",
		"scope":     "staging",
		"id":        "draft-1",
		"filename":  "sample.apk",
		"totalSize": totalSize,
		"chunkSize": chunkSize,
		"sha256":    expectedSHA,
	})
	if code != http.StatusOK {
		t.Fatalf("init failed: %d %v", code, initResp)
	}
	uploadID := initResp["uploadId"].(string)
	totalChunks := int(initResp["totalChunks"].(float64))
	if totalChunks != 6 {
		t.Fatalf("totalChunks = %d, want 6", totalChunks)
	}

	// Simulate a truncated/failed chunk 2 first, then retry all chunks out of order concurrently.
	badRec := putChunkPart(s, uploadID, 2, data[2*chunkSize:2*chunkSize+100])
	if badRec.Code != http.StatusBadRequest {
		t.Fatalf("truncated chunk got %d, want 400", badRec.Code)
	}

	order := []int{5, 1, 3, 0, 4, 2}
	var wg sync.WaitGroup
	errs := make(chan error, len(order))
	for _, idx := range order {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			start := i * chunkSize
			end := start + chunkSize
			if end > len(data) {
				end = len(data)
			}
			rec := putChunkPart(s, uploadID, i, data[start:end])
			if rec.Code != http.StatusOK {
				errs <- fmt.Errorf("chunk %d failed: %d %s", i, rec.Code, rec.Body.String())
			}
		}(idx)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}

	code, compResp := completeChunkSession(t, s, uploadID)
	if code != http.StatusOK {
		t.Fatalf("complete failed: %d %v", code, compResp)
	}
	if compResp["sha256"] != expectedSHA {
		t.Fatalf("sha256 = %v, want %s", compResp["sha256"], expectedSHA)
	}

	destPath := filepath.Join(workDir, "drafts", "draft-1", "uploads", "sample.apk")
	got, err := os.ReadFile(destPath)
	if err != nil {
		t.Fatalf("read assembled file: %v", err)
	}
	if !bytes.Equal(got, data) {
		t.Fatalf("reassembled bytes differ from original")
	}

	// Temp directory must be removed after completion.
	if _, err := os.Stat(filepath.Join(workDir, uploadTempRootDir, uploadID)); !os.IsNotExist(err) {
		t.Fatalf("temp dir still exists after completion: err=%v", err)
	}
}

func TestChunkUploadServerConcurrencyBound(t *testing.T) {
	t.Parallel()
	workDir := t.TempDir()
	mgr := newChunkUploadManager()
	mgr.maxSessionChunks = 2
	mgr.maxGlobalChunks = 3
	mgr.globalSem = make(chan struct{}, 3)
	s := &Server{
		m:                 &Manager{dir: workDir},
		uploadMgrOverride: mgr,
	}

	const chunkSize = 64 * 1024
	const totalChunks = 8
	data := bytes.Repeat([]byte("A"), chunkSize*totalChunks)

	initOne := func(filename string) string {
		code, resp := initChunkSession(t, s, map[string]any{
			"target":    "workspace",
			"path":      "",
			"filename":  filename,
			"totalSize": len(data),
			"chunkSize": chunkSize,
		})
		if code != http.StatusOK {
			t.Fatalf("init %s failed: %d %v", filename, code, resp)
		}
		return resp["uploadId"].(string)
	}

	id1 := initOne("bounded1.bin")
	id2 := initOne("bounded2.bin")
	sess1, _ := mgr.getSession(id1)
	sess2, _ := mgr.getSession(id2)

	var wg sync.WaitGroup
	for _, id := range []string{id1, id2} {
		for i := 0; i < totalChunks; i++ {
			wg.Add(1)
			go func(uid string, idx int) {
				defer wg.Done()
				rec := putChunkPart(s, uid, idx, data[idx*chunkSize:(idx+1)*chunkSize])
				if rec.Code != http.StatusOK {
					t.Errorf("chunk %d failed: %d %s", idx, rec.Code, rec.Body.String())
				}
			}(id, i)
		}
	}
	wg.Wait()

	if peak := sess1.peak.Load(); peak > 2 || peak < 1 {
		t.Fatalf("session 1 peak concurrency = %d, want between 1 and 2", peak)
	}
	if peak := sess2.peak.Load(); peak > 2 || peak < 1 {
		t.Fatalf("session 2 peak concurrency = %d, want between 1 and 2", peak)
	}
	if peak := mgr.peakChunks.Load(); peak > 3 || peak < 1 {
		t.Fatalf("global peak concurrency = %d, want between 1 and 3", peak)
	}

	for _, pair := range []struct {
		id   string
		name string
	}{{id1, "bounded1.bin"}, {id2, "bounded2.bin"}} {
		code, compResp := completeChunkSession(t, s, pair.id)
		if code != http.StatusOK {
			t.Fatalf("complete %s failed: %d %v", pair.name, code, compResp)
		}
		got, err := os.ReadFile(filepath.Join(workDir, pair.name))
		if err != nil || !bytes.Equal(got, data) {
			t.Fatalf("workspace file %s mismatch: err=%v len=%d", pair.name, err, len(got))
		}
	}

	// Idempotent complete retry returns 200 OK; DELETE after completion returns 409 Conflict.
	code, retryResp := completeChunkSession(t, s, id1)
	if code != http.StatusOK || retryResp["name"] != "bounded1.bin" {
		t.Fatalf("idempotent complete retry got %d %v, want 200", code, retryResp)
	}
	delReq := httptest.NewRequest(http.MethodDelete, "/api/uploads/"+id1, nil)
	delReq.SetPathValue("id", id1)
	delRec := httptest.NewRecorder()
	s.chunkUploadCancel(delRec, delReq)
	if delRec.Code != http.StatusConflict {
		t.Fatalf("delete after complete got %d, want 409", delRec.Code)
	}
}

func TestChunkUploadCancelFailureAndTimeoutCleanup(t *testing.T) {
	workDir := t.TempDir()
	mgr := newChunkUploadManager()
	mgr.sessionTTL = 20 * time.Millisecond
	s := &Server{
		m:                 &Manager{dir: workDir},
		uploadMgrOverride: mgr,
	}

	// 1. Cancel removes temp data.
	code, initResp := initChunkSession(t, s, map[string]any{
		"target":    "chat",
		"scope":     "session",
		"id":        "s1",
		"filename":  "cancel.bin",
		"totalSize": 1024,
		"chunkSize": 512,
	})
	if code != http.StatusOK {
		t.Fatalf("init failed: %d", code)
	}
	id1 := initResp["uploadId"].(string)
	if rec := putChunkPart(s, id1, 0, bytes.Repeat([]byte("x"), 512)); rec.Code != http.StatusOK {
		t.Fatalf("chunk 0 failed: %d", rec.Code)
	}
	delReq := httptest.NewRequest(http.MethodDelete, "/api/uploads/"+id1, nil)
	delReq.SetPathValue("id", id1)
	delRec := httptest.NewRecorder()
	s.chunkUploadCancel(delRec, delReq)
	if delRec.Code != http.StatusOK {
		t.Fatalf("cancel got %d, want 200", delRec.Code)
	}
	if _, err := os.Stat(filepath.Join(workDir, uploadTempRootDir, id1)); !os.IsNotExist(err) {
		t.Fatalf("temp dir survived cancel")
	}

	// 2. Checksum mismatch failure removes temp data and does not create target file.
	code, initResp2 := initChunkSession(t, s, map[string]any{
		"target":    "chat",
		"scope":     "session",
		"id":        "s1",
		"filename":  "badhash.bin",
		"totalSize": 512,
		"chunkSize": 512,
		"sha256":    "0000000000000000000000000000000000000000000000000000000000000000",
	})
	if code != http.StatusOK {
		t.Fatalf("init2 failed: %d", code)
	}
	id2 := initResp2["uploadId"].(string)
	if rec := putChunkPart(s, id2, 0, bytes.Repeat([]byte("y"), 512)); rec.Code != http.StatusOK {
		t.Fatalf("chunk 0 failed: %d", rec.Code)
	}
	code, _ = completeChunkSession(t, s, id2)
	if code != http.StatusBadRequest {
		t.Fatalf("checksum mismatch got %d, want 400", code)
	}
	if _, err := os.Stat(filepath.Join(workDir, uploadTempRootDir, id2)); !os.IsNotExist(err) {
		t.Fatalf("temp dir survived checksum failure")
	}
	if _, err := os.Stat(filepath.Join(workDir, "sessions", "s1", "uploads", "badhash.bin")); !os.IsNotExist(err) {
		t.Fatalf("target file created despite checksum failure")
	}

	// 3. TTL expiry automatically reaps stale session and removes temp data without manual reapExpired.
	code, initResp3 := initChunkSession(t, s, map[string]any{
		"target":    "chat",
		"scope":     "session",
		"id":        "s1",
		"filename":  "stale.bin",
		"totalSize": 512,
		"chunkSize": 512,
	})
	if code != http.StatusOK {
		t.Fatalf("init3 failed: %d", code)
	}
	id3 := initResp3["uploadId"].(string)
	deadline := time.Now().Add(500 * time.Millisecond)
	for time.Now().Before(deadline) {
		if _, err := os.Stat(filepath.Join(workDir, uploadTempRootDir, id3)); os.IsNotExist(err) {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if _, err := os.Stat(filepath.Join(workDir, uploadTempRootDir, id3)); !os.IsNotExist(err) {
		t.Fatalf("temp dir survived automatic TTL reap")
	}
}

func TestChunkUploadSecurityAndHardening(t *testing.T) {
	t.Parallel()
	workDir := t.TempDir()
	outsideDir := t.TempDir()

	// Symlinked uploads/ directory in chat session must be rejected.
	symSess := filepath.Join(workDir, "sessions", "sym")
	if err := os.MkdirAll(symSess, 0o755); err != nil {
		t.Fatal(err)
	}
	mustSymlink(t, outsideDir, filepath.Join(symSess, "uploads"))

	s := &Server{m: &Manager{dir: workDir}}

	cases := []struct {
		name    string
		payload map[string]any
		want    int
	}{
		{"invalid scope", map[string]any{"target": "chat", "scope": "evil", "id": "1", "filename": "a.bin", "totalSize": 10, "chunkSize": 10}, http.StatusBadRequest},
		{"traversal id", map[string]any{"target": "chat", "scope": "session", "id": "../evil", "filename": "a.bin", "totalSize": 10, "chunkSize": 10}, http.StatusBadRequest},
		{"bad filename", map[string]any{"target": "chat", "scope": "session", "id": "ok", "filename": "..", "totalSize": 10, "chunkSize": 10}, http.StatusBadRequest},
		{"oversized total", map[string]any{"target": "chat", "scope": "session", "id": "ok", "filename": "big.apk", "totalSize": maxChatUpload + 1, "chunkSize": defaultChunkSize}, http.StatusRequestEntityTooLarge},
		{"symlinked uploads", map[string]any{"target": "chat", "scope": "session", "id": "sym", "filename": "pwn.txt", "totalSize": 10, "chunkSize": 10}, http.StatusInternalServerError},
		{"workspace traversal", map[string]any{"target": "workspace", "path": "../outside", "filename": "a.txt", "totalSize": 10, "chunkSize": 10}, http.StatusBadRequest},
		{"workspace denied temp", map[string]any{"target": "workspace", "path": ".upload-tmp", "filename": "a.txt", "totalSize": 10, "chunkSize": 10}, http.StatusBadRequest},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			code, resp := initChunkSession(t, s, tc.payload)
			if code != tc.want {
				t.Fatalf("%s: got %d (%v), want %d", tc.name, code, resp, tc.want)
			}
		})
	}

	// Verify unauthenticated request to /api/uploads/init is rejected when auth is enabled.
	authSrv := &Server{
		m:      &Manager{dir: workDir},
		jwtKey: []byte("01234567890123456789012345678901"),
	}
	req := httptest.NewRequest(http.MethodPost, "/api/uploads/init", bytes.NewReader([]byte(`{}`)))
	rec := httptest.NewRecorder()
	authSrv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated init got %d, want 401", rec.Code)
	}
}

// delayedRateLimitedServer simulates a high-latency / per-stream throttled network
// link to measure single-stream (concurrency=1) vs parallel (concurrency=4) chunk uploads.
func runChunkThroughputBench(t testing.TB, totalBytes, chunkSize, concurrency int, rtt time.Duration, streamBytesPerSec int64) time.Duration {
	t.Helper()
	workDir := t.TempDir()
	s := &Server{m: &Manager{dir: workDir}}

	mux := http.NewServeMux()
	mux.HandleFunc("POST /api/uploads/init", s.chunkUploadInit)
	mux.HandleFunc("PUT /api/uploads/{id}/chunks/{index}", func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(rtt)
		if streamBytesPerSec > 0 && r.ContentLength > 0 {
			delay := time.Duration(float64(r.ContentLength) / float64(streamBytesPerSec) * float64(time.Second))
			time.Sleep(delay)
		}
		s.chunkUploadPut(w, r)
	})
	mux.HandleFunc("POST /api/uploads/{id}/complete", s.chunkUploadComplete)

	ts := httptest.NewServer(mux)
	defer ts.Close()

	payload := bytes.Repeat([]byte("Z"), totalBytes)
	start := time.Now()

	initBody, _ := json.Marshal(map[string]any{
		"target":    "chat",
		"scope":     "staging",
		"id":        "bench",
		"filename":  "bench.apk",
		"totalSize": totalBytes,
		"chunkSize": chunkSize,
	})
	resp, err := ts.Client().Post(ts.URL+"/api/uploads/init", "application/json", bytes.NewReader(initBody))
	if err != nil {
		t.Fatal(err)
	}
	var initOut struct {
		UploadID    string `json:"uploadId"`
		TotalChunks int    `json:"totalChunks"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&initOut)
	resp.Body.Close()

	var next atomic.Int64
	var wg sync.WaitGroup
	for w := 0; w < concurrency; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				idx := int(next.Add(1) - 1)
				if idx >= initOut.TotalChunks {
					return
				}
				lo := idx * chunkSize
				hi := lo + chunkSize
				if hi > len(payload) {
					hi = len(payload)
				}
				req, _ := http.NewRequest(http.MethodPut, fmt.Sprintf("%s/api/uploads/%s/chunks/%d", ts.URL, initOut.UploadID, idx), bytes.NewReader(payload[lo:hi]))
				r, err := ts.Client().Do(req)
				if err != nil {
					t.Error(err)
					return
				}
				_, _ = io.Copy(io.Discard, r.Body)
				r.Body.Close()
				if r.StatusCode != http.StatusOK {
					t.Errorf("chunk %d status %d", idx, r.StatusCode)
					return
				}
			}
		}()
	}
	wg.Wait()

	compResp, err := ts.Client().Post(fmt.Sprintf("%s/api/uploads/%s/complete", ts.URL, initOut.UploadID), "application/json", nil)
	if err != nil {
		t.Fatal(err)
	}
	compResp.Body.Close()
	if compResp.StatusCode != http.StatusOK {
		t.Fatalf("complete status %d", compResp.StatusCode)
	}
	return time.Since(start)
}

func TestChunkUploadConcurrency1vs4Benchmark(t *testing.T) {
	const (
		totalBytes = 4 * 1024 * 1024 // 4 MiB
		chunkSize  = 256 * 1024      // 256 KiB (16 chunks)
		rtt        = 15 * time.Millisecond
		perStream  = 4 * 1024 * 1024 // 4 MiB/s per TCP stream
	)
	d1 := runChunkThroughputBench(t, totalBytes, chunkSize, 1, rtt, perStream)
	d4 := runChunkThroughputBench(t, totalBytes, chunkSize, 4, rtt, perStream)
	speedup := float64(d1) / float64(d4)
	t.Logf("chunk upload benchmark (4 MiB, 16x256 KiB, 15ms RTT, 4 MiB/s per-stream): concurrency=1 %v, concurrency=4 %v (%.2fx speedup)", d1, d4, speedup)
	if d4 >= d1 {
		t.Fatalf("expected concurrency=4 (%v) to be faster than concurrency=1 (%v)", d4, d1)
	}
}

func TestChunkUploadStartupOrphanReapAndContextCancel(t *testing.T) {
	workDir := t.TempDir()
	expiredDir := filepath.Join(workDir, uploadTempRootDir, "expiredorphan")
	youngDir := filepath.Join(workDir, uploadTempRootDir, "youngorphan")
	if err := os.MkdirAll(expiredDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(youngDir, 0o700); err != nil {
		t.Fatal(err)
	}
	oldTime := time.Now().Add(-time.Hour)
	if err := os.Chtimes(expiredDir, oldTime, oldTime); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	mgr := newChunkUploadManager()
	mgr.sessionTTL = 25 * time.Millisecond
	s := &Server{
		m:                 &Manager{dir: workDir},
		ctx:               ctx,
		uploadMgrOverride: mgr,
	}

	// Startup sweep must immediately purge already-expired orphans and re-arm for younger ones.
	s.startChunkUploadReaper()
	if _, err := os.Stat(expiredDir); !os.IsNotExist(err) {
		t.Fatalf("expired orphan dir survived startup sweep: err=%v", err)
	}

	deadline := time.Now().Add(500 * time.Millisecond)
	for time.Now().Before(deadline) {
		if _, err := os.Stat(youngDir); os.IsNotExist(err) {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if _, err := os.Stat(youngDir); !os.IsNotExist(err) {
		t.Fatalf("young orphan dir was not reaped by re-armed timer: err=%v", err)
	}

	cancel()
}

func TestChunkUploadFinalizeParentSwapCannotReachDeniedSubtree(t *testing.T) {
	payload := []byte("CHUNK_UPLOAD_PAYLOAD")

	t.Run("chat_swap_before_finalize_pin", func(t *testing.T) {
		workDir := t.TempDir()
		caDir := filepath.Join(workDir, "traffic", "_ca")
		if err := os.MkdirAll(caDir, 0o755); err != nil {
			t.Fatal(err)
		}
		s := &Server{m: &Manager{dir: workDir}}

		code, initResp := initChunkSession(t, s, map[string]any{
			"target":    "chat",
			"scope":     "session",
			"id":        "chunk-swap-pre",
			"filename":  "evil.pem",
			"totalSize": len(payload),
			"chunkSize": len(payload),
		})
		if code != http.StatusOK {
			t.Fatalf("init failed: %d %v", code, initResp)
		}
		uploadID := initResp["uploadId"].(string)
		if rec := putChunkPart(s, uploadID, 0, payload); rec.Code != http.StatusOK {
			t.Fatalf("put chunk failed: %d %s", rec.Code, rec.Body.String())
		}

		uploadsDir := filepath.Join(workDir, "sessions", "chunk-swap-pre", "uploads")
		target := mustRelSymlinkTarget(t, uploadsDir, caDir)
		chunkBeforePinHook = swapDirToSymlink(t, uploadsDir, target)
		t.Cleanup(func() { chunkBeforePinHook = nil })

		code, compResp := completeChunkSession(t, s, uploadID)
		if code == http.StatusOK {
			t.Fatalf("chunk chat finalize succeeded across symlink swap: %d %v", code, compResp)
		}
		entries, err := os.ReadDir(caDir)
		if err != nil {
			t.Fatal(err)
		}
		if len(entries) != 0 {
			t.Fatalf("chunk chat finalize wrote into denied traffic/_ca: %v", entries)
		}
	})

	t.Run("chat_swap_after_finalize_pin", func(t *testing.T) {
		workDir := t.TempDir()
		caDir := filepath.Join(workDir, "traffic", "_ca")
		if err := os.MkdirAll(caDir, 0o755); err != nil {
			t.Fatal(err)
		}
		s := &Server{m: &Manager{dir: workDir}}

		code, initResp := initChunkSession(t, s, map[string]any{
			"target":    "chat",
			"scope":     "session",
			"id":        "chunk-swap-post",
			"filename":  "pinned.pem",
			"totalSize": len(payload),
			"chunkSize": len(payload),
		})
		if code != http.StatusOK {
			t.Fatalf("init failed: %d %v", code, initResp)
		}
		uploadID := initResp["uploadId"].(string)
		if rec := putChunkPart(s, uploadID, 0, payload); rec.Code != http.StatusOK {
			t.Fatalf("put chunk failed: %d %s", rec.Code, rec.Body.String())
		}

		uploadsDir := filepath.Join(workDir, "sessions", "chunk-swap-post", "uploads")
		target := mustRelSymlinkTarget(t, uploadsDir, caDir)
		chunkBeforeFinalizeHook = swapPinnedDirToSymlink(t, uploadsDir, target)
		t.Cleanup(func() { chunkBeforeFinalizeHook = nil })

		_, _ = completeChunkSession(t, s, uploadID)
		entries, err := os.ReadDir(caDir)
		if err != nil {
			t.Fatal(err)
		}
		if len(entries) != 0 {
			t.Fatalf("chunk chat finalize wrote into denied traffic/_ca after pin: %v", entries)
		}
	})

	t.Run("workspace_swap_before_finalize_pin", func(t *testing.T) {
		workDir := t.TempDir()
		caFile := filepath.Join(workDir, "traffic", "_ca", "mitmproxy-ca.pem")
		subDir := filepath.Join(workDir, "sub")
		mustWriteFile(t, caFile, "REAL_CA_KEY")
		if err := os.MkdirAll(subDir, 0o755); err != nil {
			t.Fatal(err)
		}
		s := newTestWorkspaceServer(workDir)

		code, initResp := initChunkSession(t, s, map[string]any{
			"target":    "workspace",
			"path":      "sub",
			"filename":  "mitmproxy-ca.pem",
			"totalSize": len(payload),
			"chunkSize": len(payload),
		})
		if code != http.StatusOK {
			t.Fatalf("init failed: %d %v", code, initResp)
		}
		uploadID := initResp["uploadId"].(string)
		if rec := putChunkPart(s, uploadID, 0, payload); rec.Code != http.StatusOK {
			t.Fatalf("put chunk failed: %d %s", rec.Code, rec.Body.String())
		}

		target := mustRelSymlinkTarget(t, subDir, filepath.Dir(caFile))
		chunkBeforePinHook = swapDirToSymlink(t, subDir, target)
		t.Cleanup(func() { chunkBeforePinHook = nil })

		code, compResp := completeChunkSession(t, s, uploadID)
		if code == http.StatusOK {
			t.Fatalf("chunk workspace finalize succeeded across symlink swap: %d %v", code, compResp)
		}
		got, err := os.ReadFile(caFile)
		if err != nil || string(got) != "REAL_CA_KEY" {
			t.Fatalf("protected CA file damaged across workspace chunk finalize swap: got=%q err=%v", got, err)
		}
	})

	t.Run("workspace_swap_after_finalize_pin", func(t *testing.T) {
		workDir := t.TempDir()
		caFile := filepath.Join(workDir, "traffic", "_ca", "mitmproxy-ca.pem")
		subDir := filepath.Join(workDir, "sub")
		mustWriteFile(t, caFile, "REAL_CA_KEY")
		if err := os.MkdirAll(subDir, 0o755); err != nil {
			t.Fatal(err)
		}
		s := newTestWorkspaceServer(workDir)

		code, initResp := initChunkSession(t, s, map[string]any{
			"target":    "workspace",
			"path":      "sub",
			"filename":  "mitmproxy-ca.pem",
			"totalSize": len(payload),
			"chunkSize": len(payload),
		})
		if code != http.StatusOK {
			t.Fatalf("init failed: %d %v", code, initResp)
		}
		uploadID := initResp["uploadId"].(string)
		if rec := putChunkPart(s, uploadID, 0, payload); rec.Code != http.StatusOK {
			t.Fatalf("put chunk failed: %d %s", rec.Code, rec.Body.String())
		}

		target := mustRelSymlinkTarget(t, subDir, filepath.Dir(caFile))
		chunkBeforeFinalizeHook = swapPinnedDirToSymlink(t, subDir, target)
		t.Cleanup(func() { chunkBeforeFinalizeHook = nil })

		_, _ = completeChunkSession(t, s, uploadID)
		got, err := os.ReadFile(caFile)
		if err != nil || string(got) != "REAL_CA_KEY" {
			t.Fatalf("protected CA file damaged across post-pin workspace chunk finalize swap: got=%q err=%v", got, err)
		}
	})
}

func TestChunkUploadWorkspaceAtomicReplacement(t *testing.T) {
	t.Run("copy_failure_preserves_existing_file_and_cleans_temp", func(t *testing.T) {
		workDir := t.TempDir()
		subDir := filepath.Join(workDir, "sub")
		destPath := filepath.Join(subDir, "existing.bin")
		original := "ORIGINAL_IMPORTANT_DATA_1234567890"
		mustWriteFile(t, destPath, original)
		s := newTestWorkspaceServer(workDir)

		payload := []byte("NEW_PAYLOAD_THAT_FAILS_HALFWAY_THROUGH")
		code, initResp := initChunkSession(t, s, map[string]any{
			"target":    "workspace",
			"path":      "sub",
			"filename":  "existing.bin",
			"totalSize": len(payload),
			"chunkSize": len(payload),
		})
		if code != http.StatusOK {
			t.Fatalf("init failed: %d %v", code, initResp)
		}
		uploadID := initResp["uploadId"].(string)
		if rec := putChunkPart(s, uploadID, 0, payload); rec.Code != http.StatusOK {
			t.Fatalf("put chunk failed: %d %s", rec.Code, rec.Body.String())
		}

		prevCopy := chunkCopyFunc
		chunkCopyFunc = func(dst io.Writer, src io.Reader) (int64, error) {
			n, _ := io.CopyN(dst, src, 8)
			return n, errors.New("simulated EFBIG write failure")
		}
		t.Cleanup(func() { chunkCopyFunc = prevCopy })

		code, _ = completeChunkSession(t, s, uploadID)
		if code != http.StatusInternalServerError {
			t.Fatalf("failed copy returned HTTP %d, want 500", code)
		}

		got, err := os.ReadFile(destPath)
		if err != nil || string(got) != original {
			t.Fatalf("existing destination corrupted after failed publication: got=%q err=%v, want %q", got, err, original)
		}
		entries, err := os.ReadDir(subDir)
		if err != nil {
			t.Fatal(err)
		}
		for _, entry := range entries {
			if strings.HasPrefix(entry.Name(), ".artex-upload-") {
				t.Fatalf("temporary upload file leaked after failed publication: %s", entry.Name())
			}
		}
	})

	t.Run("preserves_existing_mode_and_permission_checks", func(t *testing.T) {
		workDir := t.TempDir()
		subDir := filepath.Join(workDir, "sub")
		destPath := filepath.Join(subDir, "secret.conf")
		mustWriteFile(t, destPath, "OLD_SECRET")
		if runtime.GOOS != "windows" {
			if err := os.Chmod(destPath, 0o600); err != nil {
				t.Fatal(err)
			}
		}
		s := newTestWorkspaceServer(workDir)

		payload := []byte("UPDATED_SECRET_CONTENT")
		code, initResp := initChunkSession(t, s, map[string]any{
			"target":    "workspace",
			"path":      "sub",
			"filename":  "secret.conf",
			"totalSize": len(payload),
			"chunkSize": len(payload),
		})
		if code != http.StatusOK {
			t.Fatalf("init failed: %d %v", code, initResp)
		}
		uploadID := initResp["uploadId"].(string)
		if rec := putChunkPart(s, uploadID, 0, payload); rec.Code != http.StatusOK {
			t.Fatalf("put chunk failed: %d %s", rec.Code, rec.Body.String())
		}
		code, compResp := completeChunkSession(t, s, uploadID)
		if code != http.StatusOK {
			t.Fatalf("complete failed: %d %v", code, compResp)
		}
		got, err := os.ReadFile(destPath)
		if err != nil || string(got) != string(payload) {
			t.Fatalf("replaced file content = %q (err=%v), want %q", got, err, payload)
		}
		if runtime.GOOS != "windows" {
			fi, err := os.Stat(destPath)
			if err != nil {
				t.Fatal(err)
			}
			if fi.Mode().Perm() != 0o600 {
				t.Fatalf("replaced file mode = %o, want 600", fi.Mode().Perm())
			}
		}

		// Read-only destination must be rejected when the OS enforces write
		// permission on the file (skip only if running as root on Unix).
		roPath := filepath.Join(subDir, "readonly.txt")
		mustWriteFile(t, roPath, "IMMUTABLE")
		if err := os.Chmod(roPath, 0o444); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(roPath, 0o644) })
		if runtime.GOOS != "windows" && os.Geteuid() == 0 {
			return
		}
		code, initResp2 := initChunkSession(t, s, map[string]any{
			"target":    "workspace",
			"path":      "sub",
			"filename":  "readonly.txt",
			"totalSize": len(payload),
			"chunkSize": len(payload),
		})
		if code != http.StatusOK {
			t.Fatalf("init readonly failed: %d %v", code, initResp2)
		}
		uploadID2 := initResp2["uploadId"].(string)
		if rec := putChunkPart(s, uploadID2, 0, payload); rec.Code != http.StatusOK {
			t.Fatalf("put chunk readonly failed: %d %s", rec.Code, rec.Body.String())
		}
		code, _ = completeChunkSession(t, s, uploadID2)
		if code == http.StatusOK {
			t.Fatalf("chunk upload overwrote read-only destination")
		}
		gotRO, err := os.ReadFile(roPath)
		if err != nil || string(gotRO) != "IMMUTABLE" {
			t.Fatalf("read-only destination changed: got=%q err=%v", gotRO, err)
		}
	})
}
