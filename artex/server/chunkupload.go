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

// Optional test hooks for deterministic chunk-upload finalize TOCTOU and
// publication failure tests (always nil / io.Copy in production).
var (
	chunkBeforePinHook      func()
	chunkBeforeFinalizeHook func()
	chunkCopyFunc           = io.Copy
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
	stageRoot, err := openRootRealDir(root, sessDir, false, 0)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "failed to open upload staging directory: "+err.Error())
		return
	}
	defer stageRoot.Close()
	tmpName := fmt.Sprintf("chunk-%d-%d.tmp", index, attemptID)
	partName := fmt.Sprintf("chunk-%d.part", index)

	out, err := stageRoot.OpenFile(tmpName, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "failed to open chunk file: "+err.Error())
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, expectedSize+1)
	h := sha256.New()
	written, copyErr := io.Copy(io.MultiWriter(out, h), r.Body)
	closeErr := out.Close()
	if copyErr != nil {
		_ = stageRoot.Remove(tmpName)
		var maxErr *http.MaxBytesError
		if errors.As(copyErr, &maxErr) {
			writeErr(w, http.StatusRequestEntityTooLarge, "chunk exceeds expected size")
			return
		}
		writeErr(w, http.StatusBadRequest, "failed to read chunk body: "+copyErr.Error())
		return
	}
	if closeErr != nil {
		_ = stageRoot.Remove(tmpName)
		writeErr(w, http.StatusInternalServerError, "failed to close chunk file: "+closeErr.Error())
		return
	}
	if written != expectedSize {
		_ = stageRoot.Remove(tmpName)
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
		_ = stageRoot.Remove(tmpName)
		writeErr(w, http.StatusConflict, "upload session is no longer active")
		return
	}
	if err := stageRoot.Rename(tmpName, partName); err != nil {
		sess.mu.Unlock()
		sess.chunkMu.Unlock()
		_ = stageRoot.Remove(tmpName)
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

	var stageRoot *os.Root
	closeStageRoot := func() {
		if stageRoot != nil {
			_ = stageRoot.Close()
			stageRoot = nil
		}
	}
	defer closeStageRoot()

	cleanupFailure := func() {
		closeStageRoot()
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
	stageRoot, err = openRootRealDir(root, sessDir, false, 0)
	if err != nil {
		cleanupFailure()
		writeErr(w, http.StatusInternalServerError, "failed to open upload staging directory: "+err.Error())
		return
	}
	// Use 0o644 inside the 0o700 staging dir so the process umask filters new file permissions.
	assembled, err := stageRoot.OpenFile("assembled", os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o644)
	if err != nil {
		cleanupFailure()
		writeErr(w, http.StatusInternalServerError, "failed to create assembled file: "+err.Error())
		return
	}

	h := sha256.New()
	var totalWritten int64
	for i := 0; i < sess.totalChunks; i++ {
		partName := fmt.Sprintf("chunk-%d.part", i)
		partFile, err := stageRoot.Open(partName)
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
		if chunkBeforePinHook != nil {
			chunkBeforePinHook()
		}

		mgr.placeMu.Lock()
		var finalName string
		uploadsRoot, pinErr := openRootRealDir(root, relUploads, true, 0o755)
		if pinErr != nil {
			mgr.placeMu.Unlock()
			cleanupFailure()
			writeErr(w, http.StatusInternalServerError, "failed to create directory: "+pinErr.Error())
			return
		}
		if chunkBeforeFinalizeHook != nil {
			chunkBeforeFinalizeHook()
		}
		for attempt := 0; attempt < 16; attempt++ {
			_, finalName, err = uniqueRootUploadPath(uploadsRoot, ".", sess.filename)
			if err != nil {
				break
			}
			err = exclusiveCopyBetweenRoots(stageRoot, "assembled", uploadsRoot, finalName, 0o644)
			if errors.Is(err, os.ErrExist) {
				continue
			}
			break
		}
		_ = uploadsRoot.Close()
		mgr.placeMu.Unlock()
		if err != nil {
			cleanupFailure()
			writeErr(w, http.StatusInternalServerError, "Save failed: "+err.Error())
			return
		}

		if sess.scope == "task" {
			s.clearPausedSandboxSeen(sess.scopeID)
		}
		relDest := filepath.Join(relUploads, finalName)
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
		closeStageRoot()
		_ = root.RemoveAll(sessDir)

		writeJSON(w, http.StatusOK, payload)

	case "workspace":
		if !validSingleSegment(sess.filename) {
			cleanupFailure()
			writeErr(w, http.StatusBadRequest, "invalid filename")
			return
		}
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
		if chunkBeforePinHook != nil {
			chunkBeforePinHook()
		}
		parentRoot, err := openRootRealDir(wsRoot, dirRootRel, false, 0)
		if err != nil {
			cleanupFailure()
			writeErr(w, http.StatusInternalServerError, safeFSErr(err))
			return
		}
		defer parentRoot.Close()
		if wsBeforeWriteOpenHook != nil {
			wsBeforeWriteOpenHook()
		}
		if chunkBeforeFinalizeHook != nil {
			chunkBeforeFinalizeHook()
		}

		if copyErr := copyAssembledToWorkspace(stageRoot, "assembled", parentRoot, sess.filename); copyErr != nil {
			cleanupFailure()
			writeErr(w, http.StatusInternalServerError, safeFSErr(copyErr))
			return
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
		closeStageRoot()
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

func createExclusiveTempFile(parentRoot *os.Root, perm os.FileMode) (string, *os.File, os.FileInfo, error) {
	var rnd [12]byte
	for attempt := 0; attempt < 16; attempt++ {
		if _, err := rand.Read(rnd[:]); err != nil {
			return "", nil, nil, err
		}
		name := ".artex-upload-" + hex.EncodeToString(rnd[:]) + ".tmp"
		f, err := parentRoot.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, perm)
		if errors.Is(err, os.ErrExist) {
			continue
		}
		if err != nil {
			return "", nil, nil, err
		}
		fi, statErr := f.Stat()
		if statErr != nil || !fi.Mode().IsRegular() || wsFileHasMultipleLinks(fi) {
			_ = f.Close()
			removeIfSameFile(parentRoot, name, fi)
			if statErr != nil {
				return "", nil, nil, statErr
			}
			return "", nil, nil, fmt.Errorf("refusing to write a non-regular or multiply-linked file")
		}
		return name, f, fi, nil
	}
	return "", nil, nil, fmt.Errorf("failed to allocate temporary upload file")
}

func copyAssembledToWorkspace(stageRoot *os.Root, assembledName string, parentRoot *os.Root, destName string) error {
	if !validSingleSegment(assembledName) || !validSingleSegment(destName) {
		return errPathEscape
	}
	src, err := stageRoot.Open(assembledName)
	if err != nil {
		return err
	}
	defer src.Close()

	parentInfo, err := parentRoot.Stat(".")
	if err != nil {
		return err
	}
	if !parentInfo.IsDir() {
		return fmt.Errorf("parent is not a directory")
	}

	before, lstatErr := parentRoot.Lstat(destName)
	existed := lstatErr == nil
	if lstatErr != nil && !errors.Is(lstatErr, os.ErrNotExist) {
		return lstatErr
	}
	var destMode os.FileMode
	if existed {
		if before.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("refusing to write through a symlink")
		}
		if before.IsDir() {
			return errWorkspaceTargetIsDir
		}
		if !before.Mode().IsRegular() {
			return fmt.Errorf("refusing to write a non-regular file")
		}
		if wsFileHasMultipleLinks(before) {
			return errWorkspaceMultipleLinks
		}
		// Open without truncation to enforce destination write-permission
		// checks and verify the inode matches before creating the replacement.
		checkFile, openErr := parentRoot.OpenFile(destName, os.O_WRONLY, 0)
		if openErr != nil {
			return openErr
		}
		opened, statErr := checkFile.Stat()
		_ = checkFile.Close()
		if statErr != nil {
			return statErr
		}
		if !opened.Mode().IsRegular() {
			return fmt.Errorf("refusing to write a non-regular file")
		}
		if !os.SameFile(before, opened) {
			return errWorkspaceTargetChanged
		}
		if wsFileHasMultipleLinks(opened) {
			return errWorkspaceMultipleLinks
		}
		destMode = opened.Mode().Perm()
	}

	createPerm := os.FileMode(0o644)
	if existed {
		createPerm = 0o600
	}
	tmpName, tmpFile, tmpInfo, err := createExclusiveTempFile(parentRoot, createPerm)
	if err != nil {
		return err
	}
	cleanupTmp := func() {
		removeIfSameFile(parentRoot, tmpName, tmpInfo)
	}

	if _, err := chunkCopyFunc(tmpFile, src); err != nil {
		_ = tmpFile.Close()
		cleanupTmp()
		return err
	}
	if existed {
		if err := errors.Join(keepOwner(tmpFile, before), tmpFile.Chmod(destMode)); err != nil { // AutoAR: keepOwner
			_ = tmpFile.Close()
			cleanupTmp()
			return err
		}
	}
	if err := tmpFile.Close(); err != nil {
		cleanupTmp()
		return err
	}

	afterParent, err := parentRoot.Stat(".")
	if err != nil {
		cleanupTmp()
		return err
	}
	if !os.SameFile(parentInfo, afterParent) {
		cleanupTmp()
		return errWorkspaceTargetChanged
	}
	cur, curErr := parentRoot.Lstat(destName)
	if existed {
		if curErr != nil {
			cleanupTmp()
			if errors.Is(curErr, os.ErrNotExist) {
				return errWorkspaceTargetChanged
			}
			return curErr
		}
		if cur.Mode()&os.ModeSymlink != 0 || !cur.Mode().IsRegular() || !os.SameFile(before, cur) {
			cleanupTmp()
			return errWorkspaceTargetChanged
		}
		if wsFileHasMultipleLinks(cur) {
			cleanupTmp()
			return errWorkspaceMultipleLinks
		}
	} else if curErr == nil {
		cleanupTmp()
		return errWorkspaceTargetChanged
	} else if !errors.Is(curErr, os.ErrNotExist) {
		cleanupTmp()
		return curErr
	}

	if err := parentRoot.Rename(tmpName, destName); err != nil {
		cleanupTmp()
		return err
	}
	_ = stageRoot.Remove(assembledName)
	return nil
}

func exclusiveCopyBetweenRoots(srcRoot *os.Root, srcName string, dstRoot *os.Root, dstName string, perm os.FileMode) error {
	if !validSingleSegment(srcName) || !validSingleSegment(dstName) {
		return errPathEscape
	}
	src, err := srcRoot.Open(srcName)
	if err != nil {
		return err
	}
	defer src.Close()
	dst, err := dstRoot.OpenFile(dstName, os.O_WRONLY|os.O_CREATE|os.O_EXCL, perm)
	if err != nil {
		return err
	}
	fi, statErr := dst.Stat()
	if statErr != nil || !fi.Mode().IsRegular() || wsFileHasMultipleLinks(fi) {
		_ = dst.Close()
		removeIfSameFile(dstRoot, dstName, fi)
		if statErr != nil {
			return statErr
		}
		return fmt.Errorf("refusing to write a non-regular or multiply-linked file")
	}
	if _, err := io.Copy(dst, src); err != nil {
		_ = dst.Close()
		removeIfSameFile(dstRoot, dstName, fi)
		return err
	}
	if err := dst.Close(); err != nil {
		removeIfSameFile(dstRoot, dstName, fi)
		return err
	}
	_ = srcRoot.Remove(srcName)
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
