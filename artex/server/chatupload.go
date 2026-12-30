package server

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
)

const (
	// maxChatUpload caps the combined file data in one attachment upload.
	maxChatUpload = 512 << 20 // 512 MiB
	// Allow multipart headers and boundaries in addition to the file data.
	chatUploadMultipartOverhead = 1 << 20 // 1 MiB
	// chatUploadParseMem caps the in-memory multipart buffer before spilling to disk.
	chatUploadParseMem     = 32 << 20 // 32 MiB
	chatUploadLimitMessage = "files exceed the 512 MiB upload limit"
	// maxUploadNameTries bounds the name-1, name-2, … search. A Stat error that
	// is not "not exist" (a component the filesystem rejects) must stop the
	// search instead of spinning.
	maxUploadNameTries = 10000
)

func chatUploadLimitError(limit int64) string {
	if limit == maxChatUpload {
		return chatUploadLimitMessage
	}
	if limit > 0 && limit%(1<<20) == 0 {
		return fmt.Sprintf("files exceed the %d MiB upload limit", limit>>20)
	}
	return fmt.Sprintf("files exceed the %d B upload limit", limit)
}

// safeChatID guards the {id} path segment against traversal — task ids are numeric,
// session ids are alnum/_/- ; anything with "/" or ".." is rejected.
var safeChatID = regexp.MustCompile(`^[A-Za-z0-9_-]+$`)

// Optional test hooks for deterministic chat-upload TOCTOU regression tests
// (always nil in production).
var (
	chatBeforeSaveHook func()
	chatAfterPinHook   func()
)

// chatAttachment is one uploaded file as the frontend + agent see it. Path is relative
// to the chat's working dir (e.g. "uploads/report.txt"), which is the agent's CWD, so
// it can Read/Bash the file directly; Name/Size drive the UI card.
type chatAttachment struct {
	Name string `json:"name"`
	Path string `json:"path"`
	Size int64  `json:"size"`
	// Abs is the absolute on-disk path (m.dir is already absolute). For pre-task staging
	// (scope=staging) the frontend uses it to write the prompt into the description; task/session use composeAgentMessage, which builds the path in the backend.
	Abs string `json:"abs,omitempty"`
}

// draftsDir holds the files uploaded for a task before it exists.
const draftsDir = "drafts"

// chatUpload implements method-1 file support: it saves one or more files into a chat's
// working dir under uploads/, so the agent opens them with its existing Read/Bash tools
// and the sent message carries their paths. No LLM-layer change, no multimodal.
//
// POST /api/chat/upload?scope=task|session|staging&id=<id>, multipart field "file"
// (repeatable). Returns {attachments:[{name,path,size,abs}]}. Target dir mirrors the
// agent CWD layout (the run directory is created like the agent creates it):
//
//	scope=task    → <workDir>/tasks/<id>/main/uploads/   (the main agent's run directory)
//	scope=session → <workDir>/sessions/<id>/uploads/
//	scope=staging → <workDir>/drafts/<id>/uploads/   (pre-task staging: the task has no ID yet;
//	                files land here first and the frontend writes their abs paths into the task description)
func (s *Server) chatUpload(w http.ResponseWriter, r *http.Request) {
	s.chatUploadWithLimit(w, r, maxChatUpload, chatUploadParseMem)
}

func (s *Server) chatUploadWithLimit(w http.ResponseWriter, r *http.Request, limit, parseMem int64) {
	var sub string
	taskScoped := false
	switch r.URL.Query().Get("scope") {
	case "task":
		sub = "tasks"
		taskScoped = true
	case "session":
		sub = "sessions"
	case "staging":
		sub = draftsDir
	default:
		writeErr(w, 400, "scope must be task / session / staging")
		return
	}
	id := r.URL.Query().Get("id")
	if !safeChatID.MatchString(id) {
		writeErr(w, 400, "invalid id")
		return
	}
	base := filepath.Join(s.m.dir, sub, id) // the directory uploads/ goes in
	if taskScoped {
		t := s.m.ResolveTask(id)
		if t == nil {
			writeErr(w, 404, "task not found")
			return
		}
		id = t.ID // Pin the resolved task even when the request used "active".
		if !s.engine.beginTaskOperation(id) {
			writeErr(w, http.StatusConflict, "Task is being deleted; cannot upload attachments")
			return
		}
		defer s.engine.decInflight(id)
		if current, _ := s.m.Task(id); current != t {
			writeErr(w, http.StatusNotFound, "task not found")
			return
		}
		taskID, _ := strconv.ParseInt(t.ID, 10, 64)
		base = agent.EnsureRunDir(s.m.dir, taskID, 0)
	} else if sub == "sessions" {
		base = agent.EnsureSessionDir(s.m.dir, id)
	}
	root, err := os.OpenRoot(s.m.dir)
	if err != nil {
		writeErr(w, 500, "failed to open workspace root: "+err.Error())
		return
	}
	defer root.Close()
	relBase, err := filepath.Rel(s.m.dir, base)
	if err != nil || relBase == "." || relBase == ".." || strings.HasPrefix(relBase, ".."+string(filepath.Separator)) || filepath.IsAbs(relBase) {
		writeErr(w, 500, "invalid upload base directory")
		return
	}
	relDir := filepath.Join(relBase, "uploads")
	if err := ensureRootRealDir(root, relDir, 0o755); err != nil {
		writeErr(w, 500, "failed to create directory: "+err.Error())
		return
	}
	limitMsg := chatUploadLimitError(limit)
	r.Body = http.MaxBytesReader(w, r.Body, limit+chatUploadMultipartOverhead)
	if err := r.ParseMultipartForm(parseMem); err != nil {
		var sizeErr *http.MaxBytesError
		if errors.As(err, &sizeErr) {
			writeErr(w, http.StatusRequestEntityTooLarge, limitMsg)
			return
		}
		writeErr(w, 400, "failed to parse the upload: "+err.Error())
		return
	}
	defer r.MultipartForm.RemoveAll()
	files := r.MultipartForm.File["file"]
	if len(files) == 0 {
		writeErr(w, 400, "missing upload file (form field file)")
		return
	}
	var totalSize int64
	for _, hdr := range files {
		totalSize += hdr.Size
	}
	if totalSize > limit {
		writeErr(w, http.StatusRequestEntityTooLarge, limitMsg)
		return
	}
	out := make([]chatAttachment, 0, len(files))
	for _, hdr := range files {
		name := filepath.Base(hdr.Filename) // strip any path component
		if name == "" || name == "." || name == ".." || strings.ContainsAny(name, `/\`) {
			continue
		}
		if chatBeforeSaveHook != nil {
			chatBeforeSaveHook()
		}
		finalName, err := saveRootChatUpload(root, relDir, name, hdr)
		if err != nil {
			writeErr(w, 500, "Save failed: "+err.Error())
			return
		}
		abs := filepath.Join(base, "uploads", finalName)
		out = append(out, chatAttachment{Name: finalName, Path: "uploads/" + finalName, Size: hdr.Size, Abs: abs})
	}
	if taskScoped && len(out) > 0 {
		s.clearPausedSandboxSeen(id)
	}
	writeJSON(w, 200, map[string]any{"attachments": out})
}

// taskChatAttachmentBase is the directory the main agent sees its uploaded
// attachments in. The task main-agent chat always runs inside the task sandbox
// (withTaskSandbox), where tasks/<id> is mounted at /workspace and the main run
// directory is /workspace/main; outside required-sandbox mode the agent works on
// the host run directory. Mirrors workerUploadPath in draft_promote.go.
func taskChatAttachmentBase(mainDir string) string {
	if agent.SandboxRequired() {
		return "/workspace/main"
	}
	return mainDir
}

// composeAgentMessage appends an attachment manifest to the user's message so the agent
// knows which files were uploaded and where to Read them. baseDir is the agent's working
// dir (its CWD); we emit ABSOLUTE paths (baseDir + relative) so the agent can Read/Bash
// them unambiguously regardless of how it interprets relative paths.
func composeAgentMessage(msg string, atts []chatAttachment, baseDir string) string {
	if len(atts) == 0 {
		return msg
	}
	var b strings.Builder
	b.WriteString(msg)
	b.WriteString("\n\n[User-uploaded attachments] (absolute paths; use Read/Bash to view them):")
	for _, a := range atts {
		fmt.Fprintf(&b, "\n- %s (%s)", filepath.Join(baseDir, a.Path), humanBytes(a.Size))
	}
	return b.String()
}

// userActivityWithAttachments builds the persisted 'user' activity. With attachments,
// Detail holds JSON {text, attachments} so the transcript renders text + attachment
// cards; Summary stays the plain text (the list payload omits Detail, lazy-loaded).
func userActivityWithAttachments(worker, text string, atts []chatAttachment) db.Activity {
	a := db.Activity{Worker: worker, Kind: "user", Summary: text}
	if len(atts) > 0 {
		blob, _ := json.Marshal(map[string]any{"text": text, "attachments": atts})
		a.Detail = string(blob)
	}
	return a
}

func humanBytes(n int64) string {
	switch {
	case n >= 1<<20:
		return fmt.Sprintf("%.1f MB", float64(n)/(1<<20))
	case n >= 1<<10:
		return fmt.Sprintf("%.1f KB", float64(n)/(1<<10))
	default:
		return fmt.Sprintf("%d B", n)
	}
}

// ensureRootRealDir creates each missing component of relDir inside root and
// verifies via no-follow directory pinning that every component (including the
// final directory) is a real directory, never a symlink.
func ensureRootRealDir(root *os.Root, relDir string, perm os.FileMode) error {
	clean := filepath.Clean(relDir)
	if clean == "." || clean == ".." || strings.HasPrefix(clean, ".."+string(filepath.Separator)) || filepath.IsAbs(clean) || filepath.VolumeName(clean) != "" {
		return fmt.Errorf("invalid relative directory %q", relDir)
	}
	dirRoot, err := openRootRealDir(root, clean, true, perm)
	if err != nil {
		return err
	}
	return dirRoot.Close()
}

// saveRootChatUpload re-verifies and pins root/relDir without following
// symlinks immediately before saving, chooses a free single-segment filename
// inside that pinned directory, and writes via O_WRONLY|O_CREATE|O_EXCL so a
// parent swapped during multipart parsing or between files cannot redirect the
// write into a denied subtree or outside the workspace.
func saveRootChatUpload(root *os.Root, relDir, name string, hdr *multipart.FileHeader) (string, error) {
	uploadsRoot, err := openRootRealDir(root, relDir, true, 0o755)
	if err != nil {
		return "", err
	}
	defer uploadsRoot.Close()
	if chatAfterPinHook != nil {
		chatAfterPinHook()
	}
	src, err := hdr.Open()
	if err != nil {
		return "", err
	}
	defer src.Close()
	var out *os.File
	var finalName string
	for attempt := 0; attempt < 16; attempt++ {
		_, finalName, err = uniqueRootUploadPath(uploadsRoot, ".", name)
		if err != nil {
			return "", err
		}
		if !validSingleSegment(finalName) {
			return "", errPathEscape
		}
		out, err = uploadsRoot.OpenFile(finalName, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
		if errors.Is(err, os.ErrExist) {
			continue
		}
		if err != nil {
			return "", err
		}
		break
	}
	if out == nil {
		return "", fmt.Errorf("no free name for upload %q", name)
	}
	fi, statErr := out.Stat()
	if statErr != nil || !fi.Mode().IsRegular() || wsFileHasMultipleLinks(fi) {
		_ = out.Close()
		removeIfSameFile(uploadsRoot, finalName, fi)
		if statErr != nil {
			return "", statErr
		}
		return "", fmt.Errorf("refusing to write a non-regular or multiply-linked file")
	}
	if _, err := io.Copy(out, src); err != nil {
		_ = out.Close()
		removeIfSameFile(uploadsRoot, finalName, fi)
		return "", err
	}
	if err := out.Close(); err != nil {
		removeIfSameFile(uploadsRoot, finalName, fi)
		return "", err
	}
	return finalName, nil
}

func uniqueRootUploadPath(root *os.Root, relDir, name string) (relPath, finalName string, err error) {
	if ok, err := rootUploadPathFree(root, filepath.Join(relDir, name)); err != nil {
		return "", "", err
	} else if ok {
		return filepath.Join(relDir, name), name, nil
	}
	ext := filepath.Ext(name)
	stem := strings.TrimSuffix(name, ext)
	for i := 1; i <= maxUploadNameTries; i++ {
		candName := fmt.Sprintf("%s-%d%s", stem, i, ext)
		candRel := filepath.Join(relDir, candName)
		ok, err := rootUploadPathFree(root, candRel)
		if err != nil {
			return "", "", err
		}
		if ok {
			return candRel, candName, nil
		}
	}
	return "", "", fmt.Errorf("no free name for upload %q", name)
}

func rootUploadPathFree(root *os.Root, relPath string) (bool, error) {
	_, err := root.Lstat(relPath)
	if errors.Is(err, os.ErrNotExist) {
		return true, nil
	}
	if err != nil {
		return false, err
	}
	return false, nil
}
