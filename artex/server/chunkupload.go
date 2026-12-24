package server

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Autumn-27/artex/agent"
)

const (
	uploadTempRootDir             = ".upload-tmp"
	defaultChunkSize        int64 = 4 << 20  // 4 MiB
	maxChunkSize            int64 = 32 << 20 // 32 MiB
	maxChunkCount                 = 4096
	defaultMaxSessionChunks       = 8
	defaultMaxGlobalChunks        = 32
	maxActiveUploadSessions       = 256
	maxTotalStagedBytes     int64 = 2 << 30 // 2 GiB across active staging sessions
	maxUploadReceipts             = 512
	defaultUploadSessionTTL       = time.Hour
)

type uploadReceipt struct {
	completed bool
	cancelled bool
	payload   map[string]any
	createdAt time.Time
}

// chunkUploadManager coordinates bounded-parallel chunked upload sessions,
// enforcing per-session and global concurrency limits and cleaning up stale
// temporary chunk directories.
type chunkUploadManager struct {
	mu               sync.Mutex
	placeMu          sync.Mutex // serializes unique filename selection + placement
	sessions         map[string]*chunkUploadSession
	receipts         map[string]uploadReceipt
	maxSessionChunks int
	maxGlobalChunks  int
	globalSem        chan struct{}
	sessionTTL       time.Duration
	reapTimer        *time.Timer
	reapStopOnce     sync.Once
	tmpSeq           atomic.Uint64

	// Concurrency observability counters (used by tests and diagnostics).
	activeChunks atomic.Int64
	peakChunks   atomic.Int64
}

type chunkUploadSession struct {
	id             string
	target         string // "chat" | "workspace"
	scope          string // for chat: "task" | "session" | "staging"
	scopeID        string // for chat: concrete resolved task/session/staging id
	wsPath         string // for workspace: original relative directory path
	wsDirRel       string // for workspace: canonical directory relative to realRoot at init
	filename       string
	totalSize      int64
	chunkSize      int64
	totalChunks    int
	expectedSHA256 string

	mu           sync.Mutex
	chunkMu      sync.Mutex // serializes final chunk-<i>.part replacement with metadata update
	chunks       map[int]chunkPartMeta
	sem          chan struct{}
	active       atomic.Int64
	peak         atomic.Int64
	inFlight     int
	completing   bool
	completed    bool
	cancelled    bool
	createdAt    time.Time
	lastActivity time.Time
}

type chunkPartMeta struct {
	Size   int64  `json:"size"`
	SHA256 string `json:"sha256"`
}

func newChunkUploadManager() *chunkUploadManager {
	return &chunkUploadManager{
		sessions:         make(map[string]*chunkUploadSession),
		receipts:         make(map[string]uploadReceipt),
		maxSessionChunks: defaultMaxSessionChunks,
		maxGlobalChunks:  defaultMaxGlobalChunks,
		globalSem:        make(chan struct{}, defaultMaxGlobalChunks),
		sessionTTL:       defaultUploadSessionTTL,
	}
}

func (s *Server) uploadMgr() *chunkUploadManager {
	s.uploadMgrOnce.Do(func() {
		if s.uploadMgrOverride != nil {
			s.uploadMgrInst = s.uploadMgrOverride
			return
		}
		s.uploadMgrInst = newChunkUploadManager()
	})
	return s.uploadMgrInst
}

// acquireSlot acquires the per-session slot before the global slot so a session
// waiting on its own concurrency limit never holds a global write slot.
func (m *chunkUploadManager) acquireSlot(ctx context.Context, sess *chunkUploadSession) error {
	select {
	case sess.sem <- struct{}{}:
	case <-ctx.Done():
		return ctx.Err()
	}
	select {
	case m.globalSem <- struct{}{}:
	case <-ctx.Done():
		<-sess.sem
		return ctx.Err()
	}
	scur := sess.active.Add(1)
	for {
		speak := sess.peak.Load()
		if scur <= speak || sess.peak.CompareAndSwap(speak, scur) {
			break
		}
	}
	cur := m.activeChunks.Add(1)
	for {
		peak := m.peakChunks.Load()
		if cur <= peak || m.peakChunks.CompareAndSwap(peak, cur) {
			break
		}
	}
	return nil
}

func (m *chunkUploadManager) releaseSlot(sess *chunkUploadSession) {
	sess.active.Add(-1)
	m.activeChunks.Add(-1)
	<-m.globalSem
	<-sess.sem
}

type chunkUploadInitRequest struct {
	Target    string `json:"target"`
	Scope     string `json:"scope"`
	ID        string `json:"id"`
	Path      string `json:"path"`
	Filename  string `json:"filename"`
	TotalSize int64  `json:"totalSize"`
	ChunkSize int64  `json:"chunkSize"`
	SHA256    string `json:"sha256,omitempty"`
}

// POST /api/uploads/init
func (s *Server) chunkUploadInit(w http.ResponseWriter, r *http.Request) {
	var req chunkUploadInitRequest
	if err := decode(w, r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
		return
	}

	name := filepath.Base(req.Filename)
	if name == "" || name == "." || name == ".." || strings.ContainsAny(name, `/\`) {
		writeErr(w, http.StatusBadRequest, "invalid filename")
		return
	}

	var maxAllowed int64
	switch req.Target {
	case "chat":
		maxAllowed = maxChatUpload
	case "workspace":
		maxAllowed = maxWorkspaceUpload
	default:
		writeErr(w, http.StatusBadRequest, "target must be chat or workspace")
		return
	}

	if req.TotalSize < 0 {
		writeErr(w, http.StatusBadRequest, "totalSize must be non-negative")
		return
	}
	if req.TotalSize > maxAllowed {
		writeErr(w, http.StatusRequestEntityTooLarge, chatUploadLimitMessage)
		return
	}

	chunkSize := req.ChunkSize
	if chunkSize == 0 {
		chunkSize = defaultChunkSize
	}
	if chunkSize < 1 || chunkSize > maxChunkSize {
		writeErr(w, http.StatusBadRequest, fmt.Sprintf("chunkSize must be between 1 and %d bytes", maxChunkSize))
		return
	}

	totalChunks := 0
	if req.TotalSize > 0 {
		totalChunks = int((req.TotalSize + chunkSize - 1) / chunkSize)
	}
	if totalChunks > maxChunkCount {
		writeErr(w, http.StatusBadRequest, fmt.Sprintf("chunk count %d exceeds maximum %d", totalChunks, maxChunkCount))
		return
	}

	expectedSHA := strings.ToLower(strings.TrimSpace(req.SHA256))
	if expectedSHA != "" {
		if len(expectedSHA) != 64 {
			writeErr(w, http.StatusBadRequest, "sha256 must be a 64-character hex digest")
			return
		}
		if _, err := hex.DecodeString(expectedSHA); err != nil {
			writeErr(w, http.StatusBadRequest, "sha256 must be valid hex")
			return
		}
	}

	// Validate target confinement and bind concrete task ID / canonical workspace dir up front.
	resolvedID := req.ID
	wsDirRel := ""
	switch req.Target {
	case "chat":
		var taskGuardID string
		if req.Scope == "task" {
			if !safeChatID.MatchString(req.ID) {
				writeErr(w, http.StatusBadRequest, "invalid id")
				return
			}
			t := s.m.ResolveTask(req.ID)
			if t == nil {
				writeErr(w, http.StatusNotFound, "task not found")
				return
			}
			resolvedID = t.ID
			taskGuardID = t.ID
			if s.engine != nil {
				if !s.engine.beginTaskOperation(taskGuardID) {
					writeErr(w, http.StatusConflict, "Task is being deleted; cannot upload attachments")
					return
				}
				defer s.engine.decInflight(taskGuardID)
			}
		}
		relBase, errCode, errMsg := s.resolveChatUploadDir(req.Scope, resolvedID)
		if errCode != 0 {
			writeErr(w, errCode, errMsg)
			return
		}
		root, err := os.OpenRoot(s.m.dir)
		if err != nil {
			writeErr(w, http.StatusInternalServerError, "failed to open workspace root: "+err.Error())
			return
		}
		err = ensureRootRealDir(root, filepath.Join(relBase, "uploads"), 0o755)
		_ = root.Close()
		if err != nil {
			writeErr(w, http.StatusInternalServerError, "failed to create directory: "+err.Error())
			return
		}
	case "workspace":
		dir, ok := s.wsResolveFor(r, req.Path)
		if !ok {
			writeErr(w, http.StatusBadRequest, "invalid path")
			return
		}
		dirRootRel, err := wsConfinedRel(dir)
		if err != nil {
			writeErr(w, http.StatusBadRequest, "invalid path")
			return
		}
		root, err := os.OpenRoot(dir.realRoot)
		if err != nil {
			writeErr(w, http.StatusInternalServerError, safeFSErr(err))
			return
		}
		if dirRootRel != "." {
			err = verifyRootRealDir(root, dirRootRel)
		} else if fi, stErr := root.Stat("."); stErr != nil || !fi.IsDir() {
			err = errors.New("target directory does not exist")
		}
		_ = root.Close()
		if err != nil {
			writeErr(w, http.StatusBadRequest, "target directory does not exist")
			return
		}
		dirRel := s.wsRel(dir.realPath)
		destRel := name
		if dirRel != "" {
			destRel = dirRel + "/" + name
		}
		if dest, okd := s.wsResolveFor(r, destRel); !okd || dest.realPath == dest.realRoot {
			writeErr(w, http.StatusBadRequest, "invalid path")
			return
		}
		wsDirRel = dirRootRel
	}

	mgr := s.uploadMgr()
	mgr.reapExpired(s.m.dir)

	var idBytes [16]byte
	if _, err := rand.Read(idBytes[:]); err != nil {
		writeErr(w, http.StatusInternalServerError, "failed to generate upload id")
		return
	}
	uploadID := hex.EncodeToString(idBytes[:])

	root, err := os.OpenRoot(s.m.dir)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "failed to open workspace root: "+err.Error())
		return
	}
	defer root.Close()
	if err := ensureRootRealDir(root, filepath.Join(uploadTempRootDir, uploadID), 0o700); err != nil {
		writeErr(w, http.StatusInternalServerError, "failed to prepare upload staging: "+err.Error())
		return
	}

	now := time.Now()
	sess := &chunkUploadSession{
		id:             uploadID,
		target:         req.Target,
		scope:          req.Scope,
		scopeID:        resolvedID,
		wsPath:         req.Path,
		wsDirRel:       wsDirRel,
		filename:       name,
		totalSize:      req.TotalSize,
		chunkSize:      chunkSize,
		totalChunks:    totalChunks,
		expectedSHA256: expectedSHA,
		chunks:         make(map[int]chunkPartMeta, totalChunks),
		sem:            make(chan struct{}, mgr.maxSessionChunks),
		createdAt:      now,
		lastActivity:   now,
	}

	mgr.mu.Lock()
	var stagedBytes int64
	for _, existing := range mgr.sessions {
		stagedBytes += existing.totalSize
	}
	if len(mgr.sessions) >= maxActiveUploadSessions || stagedBytes+req.TotalSize > maxTotalStagedBytes {
		mgr.mu.Unlock()
		_ = root.RemoveAll(filepath.Join(uploadTempRootDir, uploadID))
		writeErr(w, http.StatusTooManyRequests, "too many active upload sessions or staged bytes")
		return
	}
	mgr.sessions[uploadID] = sess
	mgr.scheduleReapLocked(s.m.dir, s.ctx)
	mgr.mu.Unlock()

	writeJSON(w, http.StatusOK, map[string]any{
		"uploadId":       uploadID,
		"chunkSize":      chunkSize,
		"totalChunks":    totalChunks,
		"maxConcurrency": mgr.maxSessionChunks,
	})
}

// PUT /api/uploads/{id}/chunks/{index}
// POST /api/uploads/{id}/chunks/{index}
func (s *Server) chunkUploadPut(w http.ResponseWriter, r *http.Request) {
	uploadID := r.PathValue("id")
	if !safeChatID.MatchString(uploadID) {
		writeErr(w, http.StatusBadRequest, "invalid upload id")
		return
	}
	indexStr := r.PathValue("index")
	index, err := strconv.Atoi(indexStr)
	if err != nil || index < 0 {
		writeErr(w, http.StatusBadRequest, "invalid chunk index")
		return
	}

	mgr := s.uploadMgr()
	sess, ok := mgr.getSession(uploadID)
	if !ok {
		writeErr(w, http.StatusNotFound, "upload session not found")
		return
	}

	sess.mu.Lock()
	if sess.cancelled || sess.completed || sess.completing {
		sess.mu.Unlock()
		writeErr(w, http.StatusConflict, "upload session is no longer active")
		return
	}
	if index >= sess.totalChunks {
		sess.mu.Unlock()
		writeErr(w, http.StatusBadRequest, "chunk index out of range")
		return
	}
	sess.inFlight++
	sess.lastActivity = time.Now()
	sess.mu.Unlock()

	defer func() {
		sess.mu.Lock()
		sess.inFlight--
		shouldCleanup := sess.cancelled && sess.inFlight == 0
		sess.mu.Unlock()
		if shouldCleanup {
			s.removeUploadTempDir(uploadID)
		}
	}()

	if err := mgr.acquireSlot(r.Context(), sess); err != nil {
		writeErr(w, http.StatusRequestTimeout, "upload cancelled")
		return
	}
	defer mgr.releaseSlot(sess)

	// Re-check after waiting on concurrency slot.
	sess.mu.Lock()
	cancelled := sess.cancelled || sess.completing || sess.completed
	sess.mu.Unlock()
	if cancelled {
		writeErr(w, http.StatusConflict, "upload session is no longer active")
		return
	}

	expectedSize := sess.chunkSize
	if index == sess.totalChunks-1 {
		expectedSize = sess.totalSize - int64(index)*sess.chunkSize
	}

	root, err := os.OpenRoot(s.m.dir)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "failed to open workspace root: "+err.Error())
		return
	}
	defer root.Close()

	// Unique per-attempt temp filename isolates overlapping retries for the same index.
	attemptID := mgr.tmpSeq.Add(1)
	sessDir := filepath.Join(uploadTempRootDir, uploadID)
	tmpRel := filepath.Join(sessDir, fmt.Sprintf("chunk-%d-%d.tmp", index, attemptID))
	partRel := filepath.Join(sessDir, fmt.Sprintf("chunk-%d.part", index))

	out, err := root.OpenFile(tmpRel, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "failed to open chunk file: "+err.Error())
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, expectedSize+1)
	h := sha256.New()
	written, copyErr := io.Copy(io.MultiWriter(out, h), r.Body)
	closeErr := out.Close()
	if copyErr != nil {
		_ = root.Remove(tmpRel)
		var maxErr *http.MaxBytesError
		if errors.As(copyErr, &maxErr) {
			writeErr(w, http.StatusRequestEntityTooLarge, "chunk exceeds expected size")
			return
		}
		writeErr(w, http.StatusBadRequest, "failed to read chunk body: "+copyErr.Error())
		return
	}
	if closeErr != nil {
		_ = root.Remove(tmpRel)
		writeErr(w, http.StatusInternalServerError, "failed to close chunk file: "+closeErr.Error())
		return
	}
	if written != expectedSize {
		_ = root.Remove(tmpRel)
		writeErr(w, http.StatusBadRequest, fmt.Sprintf("chunk size mismatch: got %d bytes, expected %d", written, expectedSize))
		return
	}

	sumHex := hex.EncodeToString(h.Sum(nil))

	// Serialize publication of chunk-<i>.part with recording its metadata so
	// overlapping retries cannot mismatch the published file and recorded hash.
	sess.chunkMu.Lock()
	sess.mu.Lock()
	if sess.cancelled || sess.completing || sess.completed {
		sess.mu.Unlock()
		sess.chunkMu.Unlock()
		_ = root.Remove(tmpRel)
		writeErr(w, http.StatusConflict, "upload session is no longer active")
		return
	}
	if err := root.Rename(tmpRel, partRel); err != nil {
		sess.mu.Unlock()
		sess.chunkMu.Unlock()
		_ = root.Remove(tmpRel)
		writeErr(w, http.StatusInternalServerError, "failed to commit chunk file: "+err.Error())
		return
	}
	sess.chunks[index] = chunkPartMeta{Size: written, SHA256: sumHex}
	sess.lastActivity = time.Now()
	sess.mu.Unlock()
	sess.chunkMu.Unlock()

	writeJSON(w, http.StatusOK, map[string]any{
		"index":  index,
		"size":   written,
		"sha256": sumHex,
	})
}

// GET /api/uploads/{id}
func (s *Server) chunkUploadStatus(w http.ResponseWriter, r *http.Request) {
	uploadID := r.PathValue("id")
	if !safeChatID.MatchString(uploadID) {
		writeErr(w, http.StatusBadRequest, "invalid upload id")
		return
	}
	mgr := s.uploadMgr()
	sess, ok := mgr.getSession(uploadID)
	if !ok {
		if rc, okR := mgr.getReceipt(uploadID); okR {
			resp := map[string]any{
				"uploadId":  uploadID,
				"completed": rc.completed,
				"cancelled": rc.cancelled,
			}
			for k, v := range rc.payload {
				resp[k] = v
			}
			writeJSON(w, http.StatusOK, resp)
			return
		}
		writeErr(w, http.StatusNotFound, "upload session not found")
		return
	}
	sess.mu.Lock()
	received := make([]int, 0, len(sess.chunks))
	for idx := range sess.chunks {
		received = append(received, idx)
	}
	sort.Ints(received)
	resp := map[string]any{
		"uploadId":       sess.id,
		"filename":       sess.filename,
		"totalSize":      sess.totalSize,
		"chunkSize":      sess.chunkSize,
		"totalChunks":    sess.totalChunks,
		"receivedChunks": received,
		"completed":      sess.completed,
		"cancelled":      sess.cancelled,
	}
	sess.mu.Unlock()
	writeJSON(w, http.StatusOK, resp)
}

// POST /api/uploads/{id}/complete
func (s *Server) chunkUploadComplete(w http.ResponseWriter, r *http.Request) {
	uploadID := r.PathValue("id")
	if !safeChatID.MatchString(uploadID) {
		writeErr(w, http.StatusBadRequest, "invalid upload id")
		return
	}
	mgr := s.uploadMgr()
	sess, ok := mgr.getSession(uploadID)
	if !ok {
		if rc, okR := mgr.getReceipt(uploadID); okR && rc.completed {
			writeJSON(w, http.StatusOK, rc.payload)
			return
		}
		writeErr(w, http.StatusNotFound, "upload session not found")
		return
	}

	sess.mu.Lock()
	if sess.cancelled || sess.completed {
		sess.mu.Unlock()
		writeErr(w, http.StatusConflict, "upload session is no longer active")
		return
	}
	if sess.completing {
		sess.mu.Unlock()
		writeErr(w, http.StatusConflict, "upload completion already in progress")
		return
	}
	if sess.inFlight > 0 {
		sess.mu.Unlock()
		writeErr(w, http.StatusConflict, "chunks still in flight")
		return
	}
	var missing []int
	for i := 0; i < sess.totalChunks; i++ {
		if _, exists := sess.chunks[i]; !exists {
			missing = append(missing, i)
		}
	}
	if len(missing) > 0 {
		sess.mu.Unlock()
		writeErr(w, http.StatusBadRequest, fmt.Sprintf("missing %d chunk(s), first missing: %d", len(missing), missing[0]))
		return
	}
	sess.completing = true
	sess.lastActivity = time.Now()
	sess.mu.Unlock()

	cleanupFailure := func() {
		sess.mu.Lock()
		sess.cancelled = true
		sess.mu.Unlock()
		mgr.saveReceipt(uploadID, uploadReceipt{cancelled: true, createdAt: time.Now()})
		mgr.deleteSession(uploadID)
		s.removeUploadTempDir(uploadID)
	}

	root, err := os.OpenRoot(s.m.dir)
	if err != nil {
		cleanupFailure()
		writeErr(w, http.StatusInternalServerError, "failed to open workspace root: "+err.Error())
		return
	}
	defer root.Close()

	sessDir := filepath.Join(uploadTempRootDir, uploadID)
	assembledRel := filepath.Join(sessDir, "assembled")
	// Use 0o644 inside the 0o700 staging dir so the process umask filters new file permissions.
	assembled, err := root.OpenFile(assembledRel, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o644)
	if err != nil {
		cleanupFailure()
		writeErr(w, http.StatusInternalServerError, "failed to create assembled file: "+err.Error())
		return
	}

	h := sha256.New()
	var totalWritten int64
	for i := 0; i < sess.totalChunks; i++ {
		partRel := filepath.Join(sessDir, fmt.Sprintf("chunk-%d.part", i))
		partFile, err := root.Open(partRel)
		if err != nil {
			_ = assembled.Close()
			cleanupFailure()
			writeErr(w, http.StatusInternalServerError, "failed to read chunk: "+err.Error())
			return
		}
		n, copyErr := io.Copy(io.MultiWriter(assembled, h), partFile)
		_ = partFile.Close()
		if copyErr != nil {
			_ = assembled.Close()
			cleanupFailure()
			writeErr(w, http.StatusInternalServerError, "failed to assemble chunk: "+copyErr.Error())
			return
		}
		totalWritten += n
	}
	if err := assembled.Close(); err != nil {
		cleanupFailure()
		writeErr(w, http.StatusInternalServerError, "failed to finalize assembled file: "+err.Error())
		return
	}

	if totalWritten != sess.totalSize {
		cleanupFailure()
		writeErr(w, http.StatusBadRequest, fmt.Sprintf("assembled size %d does not match expected %d", totalWritten, sess.totalSize))
		return
	}

	actualSHA := hex.EncodeToString(h.Sum(nil))
	if sess.expectedSHA256 != "" && actualSHA != sess.expectedSHA256 {
		cleanupFailure()
		writeErr(w, http.StatusBadRequest, fmt.Sprintf("checksum mismatch: got %s, want %s", actualSHA, sess.expectedSHA256))
		return
	}

	switch sess.target {
	case "chat":
		if sess.scope == "task" && s.engine != nil {
			if !s.engine.beginTaskOperation(sess.scopeID) {
				cleanupFailure()
				writeErr(w, http.StatusConflict, "Task is being deleted; cannot upload attachments")
				return
			}
			defer s.engine.decInflight(sess.scopeID)
		}
		relBase, errCode, errMsg := s.resolveChatUploadDir(sess.scope, sess.scopeID)
		if errCode != 0 {
			cleanupFailure()
			writeErr(w, errCode, errMsg)
			return
		}
		relUploads := filepath.Join(relBase, "uploads")
		if err := ensureRootRealDir(root, relUploads, 0o755); err != nil {
			cleanupFailure()
			writeErr(w, http.StatusInternalServerError, "failed to create directory: "+err.Error())
			return
		}

		mgr.placeMu.Lock()
		var relDest, finalName string
		for attempt := 0; attempt < 16; attempt++ {
			relDest, finalName, err = uniqueRootUploadPath(root, relUploads, sess.filename)
			if err != nil {
				break
			}
			// Link atomically fails with os.ErrExist if relDest exists, preserving O_EXCL semantics.
			err = root.Link(assembledRel, relDest)
			if err == nil {
				_ = root.Remove(assembledRel)
				break
			}
			if errors.Is(err, os.ErrExist) {
				continue
			}
			// Exclusive copy fallback when hardlinks are unsupported by the underlying filesystem.
			err = exclusiveCopyInRoot(root, assembledRel, relDest, 0o644)
			if errors.Is(err, os.ErrExist) {
				continue
			}
			break
		}
		mgr.placeMu.Unlock()
		if err != nil {
			cleanupFailure()
			writeErr(w, http.StatusInternalServerError, "Save failed: "+err.Error())
			return
		}

		if sess.scope == "task" {
			s.clearPausedSandboxSeen(sess.scopeID)
		}
		abs := filepath.Join(s.m.dir, relDest)
		payload := map[string]any{
			"attachment": chatAttachment{
				Name: finalName,
				Path: "uploads/" + finalName,
				Size: sess.totalSize,
				Abs:  abs,
			},
			"sha256": actualSHA,
		}
		sess.mu.Lock()
		sess.completed = true
		sess.mu.Unlock()
		mgr.saveReceipt(uploadID, uploadReceipt{completed: true, payload: payload, createdAt: time.Now()})
		mgr.deleteSession(uploadID)
		_ = root.RemoveAll(sessDir)

		writeJSON(w, http.StatusOK, payload)

	case "workspace":
		wsRoot, err := os.OpenRoot(s.m.dir)
		if err != nil {
			cleanupFailure()
			writeErr(w, http.StatusInternalServerError, safeFSErr(err))
			return
		}
		defer wsRoot.Close()
		dirRootRel := sess.wsDirRel
		if dirRootRel == "" {
			dirRootRel = "."
		}
		if dirRootRel != "." {
			if err := verifyRootRealDir(wsRoot, dirRootRel); err != nil {
				cleanupFailure()
				writeErr(w, http.StatusBadRequest, "target directory does not exist")
				return
			}
		}
		destRel := sess.filename
		if dirRootRel != "." {
			destRel = filepath.Join(dirRootRel, sess.filename)
		}
		if workspaceRelativePathDenied(filepath.ToSlash(destRel)) {
			cleanupFailure()
			writeErr(w, http.StatusBadRequest, "invalid path")
			return
		}
		if wsBeforeWriteHook != nil {
			wsBeforeWriteHook()
		}
		if parent := filepath.Dir(destRel); parent != "." {
			if err := verifyRootRealDir(wsRoot, parent); err != nil {
				cleanupFailure()
				writeErr(w, http.StatusInternalServerError, safeFSErr(err))
				return
			}
		}

		existing, statErr := wsRoot.Lstat(destRel)
		if statErr == nil {
			if existing.Mode()&os.ModeSymlink != 0 {
				cleanupFailure()
				writeErr(w, http.StatusInternalServerError, safeFSErr(errPathEscape))
				return
			}
			if existing.IsDir() {
				cleanupFailure()
				writeErr(w, http.StatusInternalServerError, safeFSErr(errWorkspaceTargetIsDir))
				return
			}
			if !existing.Mode().IsRegular() {
				cleanupFailure()
				writeErr(w, http.StatusInternalServerError, "refusing to write a non-regular file")
				return
			}
			if wsFileHasMultipleLinks(existing) {
				cleanupFailure()
				writeErr(w, http.StatusInternalServerError, safeFSErr(errWorkspaceMultipleLinks))
				return
			}
			// Enforce file-level write permission check matching wsOpenWriteTarget.
			wf, openErr := wsRoot.OpenFile(destRel, os.O_WRONLY, 0)
			if openErr != nil {
				cleanupFailure()
				writeErr(w, http.StatusInternalServerError, safeFSErr(openErr))
				return
			}
			_ = wf.Close()
		} else if !errors.Is(statErr, os.ErrNotExist) {
			cleanupFailure()
			writeErr(w, http.StatusInternalServerError, safeFSErr(statErr))
			return
		}

		// Move assembled file from s.m.dir/.upload-tmp/<id>/assembled into wsRoot/destRel,
		// falling back to wsOpenWriteTarget copy if the target is on another filesystem.
		// A file that is there already is written in place, as POST /api/workspace/upload
		// does: it belongs to the user of its hunt (runowner_unix.go), and one moved over
		// it would be the engine's, closed to that hunt.
		if existing != nil || wsRoot.Rename(assembledRel, destRel) != nil {
			if copyErr := copyAssembledToWorkspace(wsRoot, assembledRel, destRel); copyErr != nil {
				cleanupFailure()
				writeErr(w, http.StatusInternalServerError, safeFSErr(copyErr))
				return
			}
		}

		payload := map[string]any{
			"uploaded": 1,
			"name":     sess.filename,
			"path":     destRel,
			"size":     sess.totalSize,
			"sha256":   actualSHA,
		}
		sess.mu.Lock()
		sess.completed = true
		sess.mu.Unlock()
		mgr.saveReceipt(uploadID, uploadReceipt{completed: true, payload: payload, createdAt: time.Now()})
		mgr.deleteSession(uploadID)
		_ = root.RemoveAll(sessDir)

		writeJSON(w, http.StatusOK, payload)
	}
}

// DELETE /api/uploads/{id}
func (s *Server) chunkUploadCancel(w http.ResponseWriter, r *http.Request) {
	uploadID := r.PathValue("id")
	if !safeChatID.MatchString(uploadID) {
		writeErr(w, http.StatusBadRequest, "invalid upload id")
		return
	}
	mgr := s.uploadMgr()
	sess, ok := mgr.getSession(uploadID)
	if !ok {
		if rc, okR := mgr.getReceipt(uploadID); okR && rc.completed {
			writeErr(w, http.StatusConflict, "upload already completed")
			return
		}
		writeErr(w, http.StatusNotFound, "upload session not found")
		return
	}

	sess.mu.Lock()
	if sess.completed || sess.completing {
		sess.mu.Unlock()
		writeErr(w, http.StatusConflict, "upload already completing or completed")
		return
	}
	sess.cancelled = true
	inFlight := sess.inFlight
	sess.mu.Unlock()

	mgr.saveReceipt(uploadID, uploadReceipt{cancelled: true, createdAt: time.Now()})
	mgr.deleteSession(uploadID)
	if inFlight == 0 {
		s.removeUploadTempDir(uploadID)
	}
	writeJSON(w, http.StatusOK, map[string]any{"cancelled": true})
}

func copyAssembledToWorkspace(wsRoot *os.Root, assembledRel, destRel string) error {
	src, err := wsRoot.Open(assembledRel)
	if err != nil {
		return err
	}
	defer src.Close()
	dst, err := wsOpenWriteTarget(wsRoot, destRel)
	if err != nil {
		return err
	}
	_, copyErr := io.Copy(dst, src)
	closeErr := dst.Close()
	if copyErr != nil {
		return copyErr
	}
	if closeErr != nil {
		return closeErr
	}
	_ = wsRoot.Remove(assembledRel)
	return nil
}

func exclusiveCopyInRoot(root *os.Root, srcRel, dstRel string, perm os.FileMode) error {
	src, err := root.Open(srcRel)
	if err != nil {
		return err
	}
	defer src.Close()
	dst, err := root.OpenFile(dstRel, os.O_WRONLY|os.O_CREATE|os.O_EXCL, perm)
	if err != nil {
		return err
	}
	if _, err := io.Copy(dst, src); err != nil {
		_ = dst.Close()
		_ = root.Remove(dstRel)
		return err
	}
	if err := dst.Close(); err != nil {
		_ = root.Remove(dstRel)
		return err
	}
	_ = root.Remove(srcRel)
	return nil
}

func (s *Server) resolveChatUploadDir(scope, id string) (relBase string, errCode int, errMsg string) {
	var sub string
	taskScoped := false
	switch scope {
	case "task":
		sub = "tasks"
		taskScoped = true
	case "session":
		sub = "sessions"
	case "staging":
		sub = "drafts"
	default:
		return "", http.StatusBadRequest, "scope must be task / session / staging"
	}
	if !safeChatID.MatchString(id) {
		return "", http.StatusBadRequest, "invalid id"
	}
	base := filepath.Join(s.m.dir, sub, id)
	if taskScoped {
		t := s.m.ResolveTask(id)
		if t == nil {
			return "", http.StatusNotFound, "task not found"
		}
		taskID, _ := strconv.ParseInt(t.ID, 10, 64)
		base = agent.EnsureRunDir(s.m.dir, taskID, 0)
	} else if sub == "sessions" {
		base = agent.EnsureSessionDir(s.m.dir, id)
	}
	rel, err := filepath.Rel(s.m.dir, base)
	if err != nil || rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || filepath.IsAbs(rel) {
		return "", http.StatusInternalServerError, "invalid upload base directory"
	}
	return rel, 0, ""
}

func (s *Server) removeUploadTempDir(uploadID string) {
	root, err := os.OpenRoot(s.m.dir)
	if err != nil {
		return
	}
	defer root.Close()
	_ = root.RemoveAll(filepath.Join(uploadTempRootDir, uploadID))
}

func (m *chunkUploadManager) getSession(id string) (*chunkUploadSession, bool) {
	m.mu.Lock()
	sess, ok := m.sessions[id]
	m.mu.Unlock()
	return sess, ok
}

func (m *chunkUploadManager) deleteSession(id string) {
	m.mu.Lock()
	delete(m.sessions, id)
	m.mu.Unlock()
}

func (m *chunkUploadManager) saveReceipt(id string, rc uploadReceipt) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(m.receipts) >= maxUploadReceipts {
		now := time.Now()
		for k, v := range m.receipts {
			if now.Sub(v.createdAt) > m.sessionTTL {
				delete(m.receipts, k)
			}
		}
		for k := range m.receipts {
			if len(m.receipts) < maxUploadReceipts {
				break
			}
			delete(m.receipts, k)
		}
	}
	m.receipts[id] = rc
}

func (m *chunkUploadManager) getReceipt(id string) (uploadReceipt, bool) {
	m.mu.Lock()
	rc, ok := m.receipts[id]
	m.mu.Unlock()
	return rc, ok
}

func (m *chunkUploadManager) reapIntervalLocked() time.Duration {
	d := m.sessionTTL
	if d <= 0 {
		d = defaultUploadSessionTTL
	}
	if d > time.Minute {
		return time.Minute
	}
	return d
}

// startChunkUploadReaper runs an immediate cleanup sweep on server startup and
// arms the deadline reaper if any active sessions, receipts, or younger orphaned
// staging directories exist on disk.
func (s *Server) startChunkUploadReaper() {
	if s.m == nil || s.m.dir == "" {
		return
	}
	mgr := s.uploadMgr()
	if s.ctx != nil {
		mgr.reapStopOnce.Do(func() {
			context.AfterFunc(s.ctx, func() {
				mgr.stopReaper()
			})
		})
	}
	hasOrphans := mgr.reapExpired(s.m.dir)
	mgr.mu.Lock()
	if len(mgr.sessions) > 0 || len(mgr.receipts) > 0 || hasOrphans {
		mgr.scheduleReapLocked(s.m.dir, s.ctx)
	}
	mgr.mu.Unlock()
}

func (m *chunkUploadManager) stopReaper() {
	m.mu.Lock()
	if m.reapTimer != nil {
		m.reapTimer.Stop()
		m.reapTimer = nil
	}
	m.mu.Unlock()
}

// scheduleReapLocked ensures a bounded deadline timer is armed while sessions,
// receipts, or younger orphaned staging directories exist, so abandoned staging
// data is reaped even when no new uploads start.
func (m *chunkUploadManager) scheduleReapLocked(workDir string, ctx context.Context) {
	if m.reapTimer != nil || workDir == "" {
		return
	}
	if ctx != nil && ctx.Err() != nil {
		return
	}
	interval := m.reapIntervalLocked()
	m.reapTimer = time.AfterFunc(interval, func() {
		if ctx != nil && ctx.Err() != nil {
			m.mu.Lock()
			m.reapTimer = nil
			m.mu.Unlock()
			return
		}
		hasOrphans := m.reapExpired(workDir)
		m.mu.Lock()
		if (len(m.sessions) > 0 || len(m.receipts) > 0 || hasOrphans) && (ctx == nil || ctx.Err() == nil) {
			m.reapTimer.Reset(m.reapIntervalLocked())
		} else {
			m.reapTimer = nil
		}
		m.mu.Unlock()
	})
}

func (m *chunkUploadManager) reapExpired(workDir string) bool {
	now := time.Now()
	var expired []string
	m.mu.Lock()
	for id, sess := range m.sessions {
		sess.mu.Lock()
		isExpired := now.Sub(sess.lastActivity) > m.sessionTTL && sess.inFlight == 0 && !sess.completing
		if isExpired {
			sess.cancelled = true
			expired = append(expired, id)
		}
		sess.mu.Unlock()
	}
	for _, id := range expired {
		delete(m.sessions, id)
		m.receipts[id] = uploadReceipt{cancelled: true, createdAt: now}
	}
	for id, rc := range m.receipts {
		if now.Sub(rc.createdAt) > m.sessionTTL {
			delete(m.receipts, id)
		}
	}
	m.mu.Unlock()

	root, err := os.OpenRoot(workDir)
	if err != nil {
		return false
	}
	defer root.Close()
	for _, id := range expired {
		_ = root.RemoveAll(filepath.Join(uploadTempRootDir, id))
	}

	// Reconcile orphaned staging directories left on disk (e.g. from a prior restart).
	tmpDir, err := root.Open(uploadTempRootDir)
	if err != nil {
		return false
	}
	entries, err := tmpDir.ReadDir(-1)
	_ = tmpDir.Close()
	if err != nil {
		return false
	}
	hasYoungerOrphans := false
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		name := entry.Name()
		if !safeChatID.MatchString(name) {
			continue
		}
		if _, active := m.getSession(name); active {
			continue
		}
		fi, err := entry.Info()
		if err != nil {
			continue
		}
		if now.Sub(fi.ModTime()) > m.sessionTTL {
			_ = root.RemoveAll(filepath.Join(uploadTempRootDir, name))
		} else {
			hasYoungerOrphans = true
		}
	}
	return hasYoungerOrphans
}
