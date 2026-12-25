package server

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"unicode/utf8"
)

// Workspace file manager — browse / view / edit / download / upload / delete the
// shared work dir (s.m.dir), where all agents write their artifacts. Every path is
// confined to the work dir root (traversal via ".." is neutralised). All routes sit
// behind requireAuth (see Handler()).

const (
	maxWorkspaceRead   = 2 << 20   // 2 MiB: files bigger than this aren't inlined for view/edit (download instead)
	maxWorkspaceUpload = 512 << 20 // 512 MiB per upload request
)

var errWorkspaceTargetIsDir = errors.New("target is a directory")
var errWorkspaceTargetChanged = errors.New("workspace target changed during access")
var errWorkspaceMultipleLinks = errors.New("refusing a multiply-linked workspace file")

// wsBeforeWriteHook is an optional test hook invoked after wsResolveConfined
// succeeds and immediately before the root-anchored write executes, allowing
// deterministic TOCTOU regression tests (always nil in production).
var wsBeforeWriteHook func()

// wsBeforeIOHook is an optional test hook invoked after wsResolveConfined
// succeeds and immediately before the root-anchored read/list/delete/download
// executes, allowing deterministic TOCTOU regression tests (always nil in
// production).
var wsBeforeIOHook func()

// wsRelToRoot converts an absolute path into a clean name relative to realRoot
// suitable for os.Root operations. It returns "." when path == realRoot.
func wsRelToRoot(realRoot, path string) (string, error) {
	rel, err := filepath.Rel(realRoot, path)
	if err != nil {
		return "", errPathEscape
	}
	if rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || filepath.IsAbs(rel) {
		return "", errPathEscape
	}
	return rel, nil
}

// wsConfinedRel converts cp.realPath into a clean path relative to cp.realRoot
// suitable for os.Root operations. It returns "." when cp.realPath == cp.realRoot.
func wsConfinedRel(cp confinedPath) (string, error) {
	return wsRelToRoot(cp.realRoot, cp.realPath)
}

// wsEntryRel converts cp.entryPath into a clean path relative to cp.realRoot.
// Unlike cp.realPath, entryPath keeps a symlink in the final component, so a
// delete removes the link itself rather than the target it points at.
func wsEntryRel(cp confinedPath) (string, error) {
	return wsRelToRoot(cp.realRoot, cp.entryPath)
}

// verifyRootRealDir verifies that every path component of relDir beneath root
// already exists as a real directory (not a symlink).
func verifyRootRealDir(root *os.Root, relDir string) error {
	clean := filepath.Clean(relDir)
	if clean == "" || clean == "." {
		return nil
	}
	if clean == ".." || strings.HasPrefix(clean, ".."+string(filepath.Separator)) || filepath.IsAbs(clean) {
		return fmt.Errorf("invalid relative directory %q", relDir)
	}
	parts := strings.Split(clean, string(filepath.Separator))
	cur := ""
	for _, part := range parts {
		if part == "" || part == "." {
			continue
		}
		if cur == "" {
			cur = part
		} else {
			cur = filepath.Join(cur, part)
		}
		fi, err := root.Lstat(cur)
		if err != nil {
			return err
		}
		if fi.Mode()&os.ModeSymlink != 0 || !fi.IsDir() {
			return fmt.Errorf("path %q is not a real directory", cur)
		}
	}
	return nil
}

// wsOpenWriteTarget opens a workspace file without giving a path race a chance
// to redirect the write. Existing files are opened without truncation first so
// their descriptor can be checked against the Lstat result; only then are they
// truncated. New files use O_EXCL and the parent directory is checked again
// after opening. A multiply-linked file is refused because its pathname can be
// an alias for a protected inode outside the visible workspace tree.
func wsOpenWriteTarget(root *os.Root, rel string) (*os.File, error) {
	parent := filepath.Dir(rel)
	parentInfo, err := root.Stat(parent)
	if err != nil {
		return nil, err
	}
	if !parentInfo.IsDir() {
		return nil, fmt.Errorf("parent is not a directory")
	}

	before, lstatErr := root.Lstat(rel)
	existed := lstatErr == nil
	if lstatErr != nil && !errors.Is(lstatErr, os.ErrNotExist) {
		return nil, lstatErr
	}
	if existed {
		if before.Mode()&os.ModeSymlink != 0 {
			return nil, fmt.Errorf("refusing to write through a symlink")
		}
		if before.IsDir() {
			return nil, errWorkspaceTargetIsDir
		}
		if !before.Mode().IsRegular() {
			return nil, fmt.Errorf("refusing to write a non-regular file")
		}
		if wsFileHasMultipleLinks(before) {
			return nil, errWorkspaceMultipleLinks
		}
	}

	flags := os.O_WRONLY
	if !existed {
		flags |= os.O_CREATE | os.O_EXCL
	}
	out, err := root.OpenFile(rel, flags, 0o644)
	if err != nil {
		return nil, err
	}
	closeOnError := func(err error) (*os.File, error) {
		_ = out.Close()
		return nil, err
	}

	opened, err := out.Stat()
	if err != nil {
		return closeOnError(err)
	}
	if !opened.Mode().IsRegular() {
		return closeOnError(fmt.Errorf("refusing to write a non-regular file"))
	}
	if existed && !os.SameFile(before, opened) {
		return closeOnError(errWorkspaceTargetChanged)
	}
	if wsFileHasMultipleLinks(opened) {
		return closeOnError(errWorkspaceMultipleLinks)
	}
	afterParent, err := root.Stat(parent)
	if err != nil || !os.SameFile(parentInfo, afterParent) {
		if err != nil {
			return closeOnError(err)
		}
		return closeOnError(errWorkspaceTargetChanged)
	}
	if existed {
		if err := out.Truncate(0); err != nil {
			return closeOnError(err)
		}
	}
	return out, nil
}

func wsWriteInRoot(realRoot, rel string, content []byte) error {
	root, err := os.OpenRoot(realRoot)
	if err != nil {
		return err
	}
	defer root.Close()
	if parent := filepath.Dir(rel); parent != "." {
		if err := ensureRootRealDir(root, parent, 0o755); err != nil {
			return err
		}
	}
	out, err := wsOpenWriteTarget(root, rel)
	if err != nil {
		return err
	}
	_, writeErr := out.Write(content)
	closeErr := out.Close()
	if writeErr != nil {
		return writeErr
	}
	return closeErr
}

func wsMkdirInRoot(realRoot, rel string) error {
	root, err := os.OpenRoot(realRoot)
	if err != nil {
		return err
	}
	defer root.Close()
	return ensureRootRealDir(root, rel, 0o755)
}

func saveRootUpload(root *os.Root, rel string, hdr *multipart.FileHeader) error {
	if parent := filepath.Dir(rel); parent != "." {
		if err := verifyRootRealDir(root, parent); err != nil {
			return err
		}
	}
	src, err := hdr.Open()
	if err != nil {
		return err
	}
	defer src.Close()
	out, err := wsOpenWriteTarget(root, rel)
	if err != nil {
		return err
	}
	_, copyErr := io.Copy(out, src)
	closeErr := out.Close()
	if copyErr != nil {
		return copyErr
	}
	return closeErr
}

// wsResolveConfined maps a user-supplied relative path to a canonicalized path
// inside the work dir, resolving symlinks in every component and rejecting any
// traversal, broken symlink, symlink loop, or target that escapes s.m.dir.
func (s *Server) wsResolveConfined(rel string) (confinedPath, bool) {
	cp, err := resolveWithinRoot(s.m.dir, rel, true)
	if err != nil {
		return confinedPath{}, false
	}
	if workspacePathDenied(cp.realRoot, cp.realPath) {
		return confinedPath{}, false
	}
	return cp, true
}

// wsResolveFor is wsResolveConfined for the person who sent r. A member gets
// the files of tasks and chats only, and lists the root without being able to
// change anything in it.
func (s *Server) wsResolveFor(r *http.Request, rel string) (confinedPath, bool) {
	cp, ok := s.wsResolveConfined(rel)
	if !ok || !isMember(r) {
		return cp, ok
	}
	for _, resolve := range []func(confinedPath) (string, error){wsConfinedRel, wsEntryRel} {
		got, err := resolve(cp)
		if err != nil || !memberWorkspacePath(filepath.ToSlash(got), r.Method != http.MethodGet) {
			return confinedPath{}, false
		}
	}
	return cp, true
}

// workspaceDeniedPrefixes are platform-internal subtrees under the data dir
// that the workspace file manager must not expose. traffic/_ca holds the
// capture proxy CA private key; traffic/_index holds the SQLite exchange index;
// traffic/_blobs holds the captured bodies the index refers to by hash;
// traffic/_delete_staging holds private recovery journals and staged trees;
// archives holds task archives; egress-audit holds proxy audit logs, the
// runner-owned resolver file, and capture CA certificates; transcripts, noa,
// exec-scripts, and .exec-permissions-v1 hold server-internal session transcripts
// and execution-privilege state; jepa holds the transition archive of the
// world model (jepa.go).
var workspaceDeniedPrefixes = []string{
	"traffic/_ca", "traffic/_index", "traffic/_blobs", "traffic/_delete_staging",
	"archives", "egress-audit", "transcripts", "noa", "exec-scripts", ".exec-permissions-v1",
	jepaDirName, uploadTempRootDir,
}

// workspacePathDenied reports whether realPath lands in a platform-internal
// subtree. It compares the canonicalized path relative to the real root, so a
// symlink alias cannot reach a denied directory. Segments are lower-cased and
// trailing dots/spaces are trimmed because Windows resolves those spellings to
// the same directory.
func workspacePathDenied(realRoot, realPath string) bool {
	rel, err := filepath.Rel(realRoot, realPath)
	if err != nil {
		return true // fail closed
	}
	return workspaceRelativePathDenied(filepath.ToSlash(rel))
}

func workspaceRelativePathDenied(rel string) bool {
	if rel == ".." || strings.HasPrefix(rel, "../") || strings.HasPrefix(rel, "/") {
		return true // outside the root: fail closed
	}
	segs := strings.Split(rel, "/")
	for i, seg := range segs {
		segs[i] = strings.ToLower(strings.TrimRight(seg, ". "))
	}
	rel = strings.Join(segs, "/")
	for _, prefix := range workspaceDeniedPrefixes {
		if rel == prefix || strings.HasPrefix(rel, prefix+"/") {
			return true
		}
	}
	return false
}

// workspaceHoldsDenied reports whether a platform-internal subtree lies beneath
// path, so that removing path would remove it too. Segments are normalised as
// in workspacePathDenied.
func workspaceHoldsDenied(realRoot, path string) bool {
	rel, err := filepath.Rel(realRoot, path)
	if err != nil {
		return true // fail closed
	}
	segs := strings.Split(filepath.ToSlash(rel), "/")
	for i, seg := range segs {
		segs[i] = strings.ToLower(strings.TrimRight(seg, ". "))
	}
	rel = strings.Join(segs, "/")
	for _, prefix := range workspaceDeniedPrefixes {
		if strings.HasPrefix(prefix, rel+"/") {
			return true
		}
	}
	return false
}

// wsRel renders an absolute path back as a workspace-relative path (forward slashes).
func (s *Server) wsRel(abs string) string {
	base, err := resolveRealRoot(s.m.dir)
	if err != nil {
		base = filepath.Clean(s.m.dir)
	}
	rel, err := filepath.Rel(base, abs)
	if err != nil || rel == "." {
		return ""
	}
	return filepath.ToSlash(rel)
}

type wsEntry struct {
	Name  string `json:"name"`
	Path  string `json:"path"`
	Dir   bool   `json:"dir"`
	Size  int64  `json:"size"`
	MTime int64  `json:"mtime"` // unix millis
}

// GET /api/workspace/list?path=<rel>
func (s *Server) wsList(w http.ResponseWriter, r *http.Request) {
	cp, ok := s.wsResolveFor(r, r.URL.Query().Get("path"))
	if !ok {
		writeErr(w, 400, "invalid path")
		return
	}
	rel, err := wsConfinedRel(cp)
	if err != nil {
		writeErr(w, 400, "invalid path")
		return
	}
	if wsBeforeIOHook != nil {
		wsBeforeIOHook()
	}
	root, err := os.OpenRoot(cp.realRoot)
	if err != nil {
		writeErr(w, 500, safeFSErr(err))
		return
	}
	defer root.Close()
	fi, err := root.Lstat(rel)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			writeErr(w, 404, "path does not exist")
			return
		}
		writeErr(w, 500, safeFSErr(err))
		return
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		writeErr(w, 400, "invalid path")
		return
	}
	if !fi.IsDir() {
		writeErr(w, 400, "not a directory")
		return
	}
	expectedDir := fi
	// os.Root follows symlinks that stay inside cp.realRoot, so a parent
	// swapped for a link to a denied subtree after wsResolveConfined would be
	// followed. Require every component of rel to still be a real directory.
	if err := verifyRootRealDir(root, rel); err != nil {
		writeErr(w, 400, "invalid path")
		return
	}
	dir, err := root.Open(rel)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			writeErr(w, 404, "path does not exist")
			return
		}
		writeErr(w, 500, safeFSErr(err))
		return
	}
	defer dir.Close()
	fi, err = dir.Stat()
	if err != nil {
		writeErr(w, 500, safeFSErr(err))
		return
	}
	if !fi.IsDir() || !os.SameFile(expectedDir, fi) {
		writeErr(w, 400, "not a directory")
		return
	}
	ents, err := dir.ReadDir(-1)
	if err != nil {
		writeErr(w, 500, safeFSErr(err))
		return
	}
	out := make([]wsEntry, 0, len(ents))
	for _, e := range ents {
		// rel already comes from the verified directory. Avoid resolving the
		// workspace root again for each child, and hide private metadata too.
		child := filepath.ToSlash(filepath.Join(rel, e.Name()))
		if workspaceRelativePathDenied(child) || (isMember(r) && !memberWorkspacePath(child, false)) {
			continue
		}
		info, err := e.Info()
		if err != nil {
			continue
		}
		out = append(out, wsEntry{
			Name:  e.Name(),
			Path:  child,
			Dir:   e.IsDir(),
			Size:  info.Size(),
			MTime: info.ModTime().UnixMilli(),
		})
	}
	// Directories first, each sorted by name (case-insensitively, with a
	// deterministic tie-breaker for names that differ only in case).
	sort.Slice(out, func(i, j int) bool {
		if out[i].Dir != out[j].Dir {
			return out[i].Dir
		}
		li, lj := strings.ToLower(out[i].Name), strings.ToLower(out[j].Name)
		if li != lj {
			return li < lj
		}
		return out[i].Name < out[j].Name
	})
	if rel == "." {
		rel = ""
	}
	writeJSON(w, 200, map[string]any{"path": filepath.ToSlash(rel), "entries": out})
}

// GET /api/workspace/read?path=<rel> — inline text for view/edit. Binary or oversize
// files return {binary:true}/{too_large:true} with no content (use download instead).
func (s *Server) wsRead(w http.ResponseWriter, r *http.Request) {
	cp, ok := s.wsResolveFor(r, r.URL.Query().Get("path"))
	if !ok {
		writeErr(w, 400, "invalid path")
		return
	}
	abs := cp.realPath
	rel, err := wsConfinedRel(cp)
	if err != nil {
		writeErr(w, 400, "invalid path")
		return
	}
	if wsBeforeIOHook != nil {
		wsBeforeIOHook()
	}
	root, err := os.OpenRoot(cp.realRoot)
	if err != nil {
		writeErr(w, 500, safeFSErr(err))
		return
	}
	defer root.Close()
	// os.Root follows in-root symlinks and opening a FIFO blocks until a writer
	// appears, so reject a raced final symlink, a directory and any other
	// non-regular entry before opening. The parent components must still be real
	// directories: a parent swapped to a denied subtree would otherwise be
	// followed by root.Open.
	fi, err := root.Lstat(rel)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			writeErr(w, 404, "file does not exist")
			return
		}
		writeErr(w, 500, safeFSErr(err))
		return
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		writeErr(w, 400, "invalid path")
		return
	}
	if fi.IsDir() {
		writeErr(w, 400, "is a directory, cannot be read as a file")
		return
	}
	if !fi.Mode().IsRegular() {
		writeErr(w, 400, "not a regular file")
		return
	}
	expected := fi
	if wsFileHasMultipleLinks(expected) {
		writeErr(w, 400, "refusing a multiply-linked file")
		return
	}
	if err := verifyRootRealDir(root, filepath.Dir(rel)); err != nil {
		writeErr(w, 400, "invalid path")
		return
	}
	file, err := root.Open(rel)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			writeErr(w, 404, "file does not exist")
			return
		}
		writeErr(w, 500, safeFSErr(err))
		return
	}
	defer file.Close()
	// Stat and read from the same descriptor so a file swapped in after the
	// path lookup cannot bypass maxWorkspaceRead.
	fi, err = file.Stat()
	if err != nil {
		writeErr(w, 500, safeFSErr(err))
		return
	}
	if !fi.Mode().IsRegular() {
		writeErr(w, 400, "not a regular file")
		return
	}
	if !os.SameFile(expected, fi) {
		writeErr(w, 400, "workspace target changed during access")
		return
	}
	if wsFileHasMultipleLinks(fi) {
		writeErr(w, 400, "refusing a multiply-linked file")
		return
	}
	if fi.Size() > maxWorkspaceRead {
		writeJSON(w, 200, map[string]any{"path": s.wsRel(abs), "size": fi.Size(), "too_large": true, "binary": true})
		return
	}
	data, err := io.ReadAll(io.LimitReader(file, maxWorkspaceRead+1))
	if err != nil {
		writeErr(w, 500, safeFSErr(err))
		return
	}
	if len(data) > maxWorkspaceRead {
		writeJSON(w, 200, map[string]any{"path": s.wsRel(abs), "size": fi.Size(), "too_large": true, "binary": true})
		return
	}
	if bytes.IndexByte(data, 0) >= 0 || !utf8.Valid(data) {
		writeJSON(w, 200, map[string]any{"path": s.wsRel(abs), "size": fi.Size(), "binary": true})
		return
	}
	writeJSON(w, 200, map[string]any{"path": s.wsRel(abs), "size": fi.Size(), "binary": false, "content": string(data)})
}

// POST /api/workspace/write  {path, content} — create/overwrite a text file.
func (s *Server) wsWrite(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Path    string `json:"path"`
		Content string `json:"content"`
	}
	if err := decode(w, r, &req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	cp, rel, ok := s.wsWriteTarget(w, r, req.Path)
	if !ok {
		return
	}
	if err := wsWriteInRoot(cp.realRoot, rel, []byte(req.Content)); err != nil {
		if errors.Is(err, errWorkspaceTargetIsDir) {
			writeErr(w, 400, "target is a directory")
			return
		}
		writeErr(w, 500, safeFSErr(err))
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "path": s.wsRel(cp.realPath)})
}

// POST /api/workspace/mkdir  {path}
func (s *Server) wsMkdir(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Path string `json:"path"`
	}
	if err := decode(w, r, &req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	cp, rel, ok := s.wsWriteTarget(w, r, req.Path)
	if !ok {
		return
	}
	if err := wsMkdirInRoot(cp.realRoot, rel); err != nil {
		writeErr(w, 500, safeFSErr(err))
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "path": s.wsRel(cp.realPath)})
}

// DELETE /api/workspace/delete?path=<rel> — removes a file or a directory tree
// (confined to the work dir; the root itself can't be deleted).
func (s *Server) wsDelete(w http.ResponseWriter, r *http.Request) {
	cp, ok := s.wsResolveFor(r, r.URL.Query().Get("path"))
	if !ok {
		writeErr(w, 400, "invalid path")
		return
	}
	if cp.realPath == cp.realRoot {
		writeErr(w, 400, "cannot delete the workspace root directory")
		return
	}
	// entryPath is what RemoveAll removes: a symlink is removed as a link, a
	// directory with everything beneath it.
	if workspaceHoldsDenied(cp.realRoot, cp.entryPath) {
		writeErr(w, 400, "cannot delete a directory that holds platform data (the capture CA, index and blob store)")
		return
	}
	if !cp.exists {
		writeErr(w, 404, "path does not exist")
		return
	}
	rel, err := wsEntryRel(cp)
	if err != nil || rel == "." {
		writeErr(w, 400, "invalid path")
		return
	}
	if wsBeforeIOHook != nil {
		wsBeforeIOHook()
	}
	root, err := os.OpenRoot(cp.realRoot)
	if err != nil {
		writeErr(w, 500, safeFSErr(err))
		return
	}
	defer root.Close()
	// os.Root.RemoveAll follows in-root symlink parents, so a parent swapped for
	// a link to a denied subtree after wsResolveConfined would be removed. The
	// final component stays unverified: a symlink there is unlinked, never
	// dereferenced.
	if err := verifyRootRealDir(root, filepath.Dir(rel)); err != nil {
		writeErr(w, 400, "invalid path")
		return
	}
	if err := root.RemoveAll(rel); err != nil {
		writeErr(w, 500, safeFSErr(err))
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}

// GET /api/workspace/download?path=<rel> — stream a file as an attachment.
func (s *Server) wsDownload(w http.ResponseWriter, r *http.Request) {
	cp, ok := s.wsResolveFor(r, r.URL.Query().Get("path"))
	if !ok {
		writeErr(w, 400, "invalid path")
		return
	}
	rel, err := wsConfinedRel(cp)
	if err != nil {
		writeErr(w, 400, "invalid path")
		return
	}
	if wsBeforeIOHook != nil {
		wsBeforeIOHook()
	}
	root, err := os.OpenRoot(cp.realRoot)
	if err != nil {
		writeErr(w, 500, safeFSErr(err))
		return
	}
	defer root.Close()
	// Reject a raced final symlink, non-regular entries (opening a FIFO blocks
	// until a writer appears) and a parent swapped for a link to a denied
	// subtree before opening the file.
	fi, err := root.Lstat(rel)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			writeErr(w, 404, "file does not exist")
			return
		}
		writeErr(w, 500, safeFSErr(err))
		return
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		writeErr(w, 400, "invalid path")
		return
	}
	if !fi.Mode().IsRegular() {
		writeErr(w, 404, "file does not exist")
		return
	}
	expected := fi
	if wsFileHasMultipleLinks(expected) {
		writeErr(w, 400, "refusing a multiply-linked file")
		return
	}
	if err := verifyRootRealDir(root, filepath.Dir(rel)); err != nil {
		writeErr(w, 400, "invalid path")
		return
	}
	file, err := root.Open(rel)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			writeErr(w, 404, "file does not exist")
			return
		}
		writeErr(w, 500, safeFSErr(err))
		return
	}
	defer file.Close()
	fi, err = file.Stat()
	if err != nil || !fi.Mode().IsRegular() {
		writeErr(w, 404, "file does not exist")
		return
	}
	if !os.SameFile(expected, fi) {
		writeErr(w, 400, "workspace target changed during access")
		return
	}
	if wsFileHasMultipleLinks(fi) {
		writeErr(w, 400, "refusing a multiply-linked file")
		return
	}
	name := filepath.Base(cp.entryPath)
	// RFC 5987 filename* keeps non-ASCII names intact; plain filename is the fallback.
	w.Header().Set("Content-Disposition", "attachment; filename=\""+sanitizeFilename(name)+"\"; filename*=UTF-8''"+url.PathEscape(name))
	http.ServeContent(w, r, name, fi.ModTime(), file)
}

// POST /api/workspace/upload?path=<dir> — multipart form field "file" (one or more).
func (s *Server) wsUpload(w http.ResponseWriter, r *http.Request) {
	dir, ok := s.wsResolveFor(r, r.URL.Query().Get("path"))
	if !ok {
		writeErr(w, 400, "invalid path")
		return
	}
	dirRootRel, err := wsConfinedRel(dir)
	if err != nil {
		writeErr(w, 400, "invalid path")
		return
	}
	root, err := os.OpenRoot(dir.realRoot)
	if err != nil {
		writeErr(w, 500, safeFSErr(err))
		return
	}
	defer root.Close()
	if dirRootRel != "." {
		if err := verifyRootRealDir(root, dirRootRel); err != nil {
			writeErr(w, 400, "target directory does not exist")
			return
		}
	} else if fi, err := root.Stat("."); err != nil || !fi.IsDir() {
		writeErr(w, 400, "target directory does not exist")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxWorkspaceUpload)
	if err := r.ParseMultipartForm(32 << 20); err != nil {
		writeErr(w, 400, "failed to parse upload or size limit exceeded: "+err.Error())
		return
	}
	// net/http only cleans up its own request, not the copy the auth middleware
	// passes on.
	defer r.MultipartForm.RemoveAll()
	files := r.MultipartForm.File["file"]
	if len(files) == 0 {
		writeErr(w, 400, "missing upload file (form field file)")
		return
	}
	dirRel := s.wsRel(dir.realPath)
	saved := 0
	for _, hdr := range files {
		name := filepath.Base(hdr.Filename) // strip any path component
		if name == "" || name == "." || name == ".." {
			continue
		}
		destRel := name
		if dirRel != "" {
			destRel = dirRel + "/" + name
		}
		dest, okd := s.wsResolveFor(r, destRel)
		if !okd || dest.realPath == dest.realRoot {
			writeErr(w, 400, "invalid path")
			return
		}
		rel, err := wsConfinedRel(dest)
		if err != nil || rel == "." {
			writeErr(w, 400, "invalid path")
			return
		}
		if wsBeforeWriteHook != nil {
			wsBeforeWriteHook()
		}
		if err := saveRootUpload(root, rel, hdr); err != nil {
			writeErr(w, 500, safeFSErr(err))
			return
		}
		saved++
	}
	writeJSON(w, 200, map[string]any{"uploaded": saved})
}

// sanitizeFilename strips characters unsafe for a Content-Disposition filename token.
func sanitizeFilename(name string) string {
	name = strings.ReplaceAll(name, "\"", "")
	name = strings.ReplaceAll(name, "\\", "")
	name = strings.ReplaceAll(name, "\n", "")
	name = strings.ReplaceAll(name, "\r", "")
	return name
}

func (s *Server) wsWriteTarget(w http.ResponseWriter, r *http.Request, path string) (confinedPath, string, bool) {
	cp, ok := s.wsResolveFor(r, path)
	if !ok || cp.realPath == cp.realRoot {
		writeErr(w, 400, "invalid path")
		return confinedPath{}, "", false
	}
	rel, err := wsConfinedRel(cp)
	if err != nil || rel == "." {
		writeErr(w, 400, "invalid path")
		return confinedPath{}, "", false
	}
	if wsBeforeWriteHook != nil {
		wsBeforeWriteHook()
	}
	return cp, rel, true
}
