package server

import (
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/Autumn-27/artex/agent"
)

// stagedUploadDir matches the directory part of a pre-task staging path in a
// task description: <workDir>/drafts/<draftID>/uploads/. The draft id is the
// same safe charset chatUpload accepts.
//
// The file name is deliberately not part of this pattern. The upload endpoint
// keeps the name the browser sent (filepath.Base of it), so a name may carry
// spaces, commas, brackets, parentheses and quotes; no character class can tell
// where such a name ends and the sentence around it resumes. The names are read
// from the staging directory instead, and a reference is rewritten only when it
// names a file that is really there.
func stagedUploadDir(workDir string) *regexp.Regexp {
	prefix := regexp.QuoteMeta(filepath.Join(workDir, "drafts") + string(filepath.Separator))
	return regexp.MustCompile(prefix + `([A-Za-z0-9_-]+)/uploads/`)
}

// promoteStagedUploads copies the files a description references out of the
// pre-task staging area into the task's run directory and rewrites the paths to
// the form the worker can reach.
//
// The new-task form attaches files before the task exists, so chatUpload stages
// them under <workDir>/drafts/<draftID>/uploads/ and the form writes that
// absolute path into the description. A worker only mounts its own task
// directory at /workspace, so that staging path does not exist for it and the
// task runs on without the file. Promoting into the run directory puts the file
// where the task-scoped upload path already puts attachments, and the rewritten
// path is inside /workspace, which Bash reaches.
//
// Mounting drafts/ into every worker was the alternative and is worse: it would
// show every draft of every task to every worker, where promotion keeps the file
// inside the run directory the task already owns.
//
// Two drafts can stage files of the same name and the run directory holds one
// uploads/ directory, so the destination is allocated per staged source: the
// first keeps its name and a later source of that name is prefixed with its
// draft id. Every reference to one source gets that source's destination, so a
// description that names the same file twice still names one file.
//
// A reference that cannot be promoted (gone, not a regular file, too large,
// unreadable, or a symlink out of the workspace) keeps its original path in the
// description and is reported in the returned error; the task itself is not
// failed, because a missing attachment must not lose the task.
func (s *Server) promoteStagedUploads(taskID int64, description string) (string, error) {
	if s == nil || s.m == nil || s.m.dir == "" || !strings.Contains(description, "drafts") {
		return description, nil
	}
	dirs := stagedUploadDir(s.m.dir).FindAllStringSubmatchIndex(description, -1)
	if len(dirs) == 0 {
		return description, nil
	}
	root, err := os.OpenRoot(s.m.dir)
	if err != nil {
		return description, fmt.Errorf("open workspace root: %w", err)
	}
	defer root.Close()
	destDir := filepath.Join(agent.EnsureRunDir(s.m.dir, taskID, 0), "uploads")
	if err := os.MkdirAll(destDir, 0o755); err != nil {
		return description, fmt.Errorf("create uploads directory: %w", err)
	}
	type stagedRef struct {
		start, end int
		src        string
		name       string
	}
	// Only a file the description actually names is promoted, and only where the
	// name is complete. Both come from the listing plus what the writer put after
	// the name, never from a character class: a name may contain spaces, commas,
	// brackets and quotes, and the text after it may end the sentence with a full
	// stop.
	var refs []stagedRef
	scanned := map[string]bool{}
	for _, m := range dirs {
		draftID := description[m[2]:m[3]]
		if scanned[draftID] {
			// One pass over the description per draft: every reference to a name
			// in it is found by the scan below, so listing and scanning again for
			// the same draft only multiplies the work by the number of references.
			continue
		}
		scanned[draftID] = true
		dirRef := description[m[0]:m[1]]
		staged := filepath.Join("drafts", draftID, "uploads")
		names, err := stagedUploadNames(root, staged)
		if err != nil {
			continue
		}
		for _, name := range names {
			ref := dirRef + name
			for off := 0; off < len(description); {
				i := strings.Index(description[off:], ref)
				if i < 0 {
					break
				}
				start := off + i
				off = start + len(ref)
				if referenceEnds(description, off) {
					refs = append(refs, stagedRef{start: start, end: off, src: filepath.Join(staged, name), name: name})
				}
			}
		}
	}
	// Walk the references left to right and drop any that overlaps one already
	// taken, longest first at the same start, so a shorter name cannot rewrite
	// part of a longer reference.
	sort.Slice(refs, func(i, j int) bool {
		if refs[i].start != refs[j].start {
			return refs[i].start < refs[j].start
		}
		return refs[i].end > refs[j].end
	})
	kept := make([]stagedRef, 0, len(refs))
	last := -1
	for _, r := range refs {
		if r.start < last {
			continue
		}
		kept = append(kept, r)
		last = r.end
	}
	destOf := map[string]string{} // staged source -> destination name
	owner := map[string]string{}  // destination name -> staged source
	var failures []string
	var b strings.Builder
	prev := 0
	for _, r := range kept {
		dest, copied := destOf[r.src]
		if !copied {
			dest = r.name
			if prevSrc, taken := owner[dest]; taken && prevSrc != r.src {
				dest = filepath.Base(filepath.Dir(filepath.Dir(r.src))) + "-" + r.name
				for n := 2; owner[dest] != "" && owner[dest] != r.src; n++ {
					dest = fmt.Sprintf("%s-%d-%s", filepath.Base(filepath.Dir(filepath.Dir(r.src))), n, r.name)
				}
			}
			if err := copyStagedUpload(root, r.src, filepath.Join(destDir, dest)); err != nil {
				failures = append(failures, fmt.Sprintf("%s: %v", r.name, err))
				continue
			}
			owner[dest] = r.src
			destOf[r.src] = dest
		}
		b.WriteString(description[prev:r.start])
		b.WriteString(workerUploadPath(destDir, dest))
		prev = r.end
	}
	b.WriteString(description[prev:])
	out := b.String()
	// Whatever is still a staging reference was not promoted. Report it, so a
	// file that is gone, is not a regular file, or that the workspace root
	// refused does not pass as a working attachment.
	for _, m := range stagedUploadDir(s.m.dir).FindAllStringSubmatchIndex(out, -1) {
		start := m[1]
		if start >= len(out) || isReferenceSpace(out[start]) {
			continue
		}
		// An uploaded basename cannot contain a slash, so the name stops at one:
		// without that a description of repeated prefixes made every reference
		// rescan the rest of the text.
		end := start + 1
		for end < len(out) && out[end] != '/' && !referenceEnds(out, end) {
			end++
		}
		name := out[start:end]
		failures = append(failures, fmt.Sprintf("%s: %s", name, stagedUploadFailure(root, filepath.Join("drafts", out[m[2]:m[3]], "uploads", name))))
	}
	if len(failures) > 0 {
		return out, fmt.Errorf("some attachments could not be promoted: %s", strings.Join(failures, "; "))
	}
	return out, nil
}

// stagedUploadNames lists the regular files staged for one draft. Anything else
// in the directory, a symlink included, is not a promotable file and stays out of
// the rewrite.
func stagedUploadNames(root *os.Root, staged string) ([]string, error) {
	dir, err := root.Open(staged)
	if err != nil {
		return nil, err
	}
	entries, err := dir.ReadDir(-1)
	dir.Close()
	if err != nil {
		return nil, err
	}
	names := make([]string, 0, len(entries))
	for _, e := range entries {
		if e.Type().IsRegular() {
			names = append(names, e.Name())
		}
	}
	// Longest first, so a name that is a prefix of another cannot claim the
	// other's reference.
	sort.Slice(names, func(i, j int) bool {
		if len(names[i]) != len(names[j]) {
			return len(names[i]) > len(names[j])
		}
		return names[i] < names[j]
	})
	return names, nil
}

// stagedUploadFailure says why one staged reference was left in place.
func stagedUploadFailure(root *os.Root, staged string) string {
	// Stat before open: a FIFO with no writer makes Open block, and this runs
	// while task creation holds the promotion gate.
	if fi, err := root.Stat(staged); err == nil && !fi.Mode().IsRegular() {
		return "not a regular file"
	}
	f, err := openStaged(root, staged)
	if err != nil {
		return err.Error()
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return err.Error()
	}
	if !fi.Mode().IsRegular() {
		return "not a regular file"
	}
	if fi.Size() > maxChatUpload {
		return fmt.Sprintf("larger than the %d-byte upload limit", int64(maxChatUpload))
	}
	return "could not be promoted"
}

// workerUploadPath is the reference a worker can reach for a promoted upload. In
// sandbox mode the run directory is mounted at /workspace and main is the main
// agent's run directory. Outside sandbox mode there is no mount at all and the
// agent works on the host paths (promptWorkDir makes the same distinction), so
// the host path is the one that resolves.
func workerUploadPath(destDir, name string) string {
	if agent.SandboxRequired() {
		return "/workspace/main/uploads/" + name
	}
	return filepath.Join(destDir, name)
}

// copyStagedUpload copies one staged file to its destination, refusing anything
// that is not a regular file and anything over the upload limit. Both paths are
// resolved through the workspace root, so a symlink inside the draft that points
// outside the workspace is refused rather than followed.
func copyStagedUpload(root *os.Root, relSrc, dest string) error {
	// Non-blocking on unix: a FIFO swapped in after the listing would block the
	// open, and the type check below is what rejects it.
	f, err := openStaged(root, relSrc)
	if err != nil {
		return err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return err
	}
	if !fi.Mode().IsRegular() {
		return fmt.Errorf("not a regular file")
	}
	if fi.Size() > maxChatUpload {
		return fmt.Errorf("larger than the %d-byte upload limit", int64(maxChatUpload))
	}
	dst, err := os.OpenFile(dest, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o644)
	if err != nil {
		return err
	}
	if _, err := io.Copy(dst, io.LimitReader(f, maxChatUpload)); err != nil {
		dst.Close()
		os.Remove(dest)
		return err
	}
	return dst.Close()
}

// promoteTaskUploads promotes staged uploads for a freshly created task and
// persists the rewritten description, so the text every worker reads names a
// path the worker can reach.
func (s *Server) promoteTaskUploads(taskID int64, description string) string {
	rewritten, err := s.promoteStagedUploads(taskID, description)
	if err != nil {
		log.Printf("[task] #%d: promoting staged uploads: %v", taskID, err)
	}
	if rewritten == description {
		return description
	}
	if s.m.pg != nil {
		if err := s.m.pg.UpdateTaskDescription(taskID, rewritten); err != nil {
			log.Printf("[task] #%d: saving the rewritten description: %v", taskID, err)
			return description
		}
	}
	return rewritten
}

// isReferenceSpace reports whether b is whitespace, which can never start a name.
func isReferenceSpace(b byte) bool {
	switch b {
	case ' ', '\t', '\r', '\n':
		return true
	}
	return false
}

// referenceEnds reports whether the text at i ends a staged reference instead of
// continuing it: a separator, a quote, a closing bracket, a comma, or a full
// stop that ends the sentence. The name itself is free-form, so what the writer
// put after it is the only boundary that can be trusted.
func referenceEnds(s string, i int) bool {
	if i >= len(s) {
		return true
	}
	switch s[i] {
	case ' ', '\t', '\r', '\n', '"', '\'', '`', ',', ')', ']', '}', '>', ';', ':', '!', '?':
		return true
	case '.':
		return i+1 >= len(s) || strings.ContainsRune(" \t\r\n\"'`,)]}>;:!?", rune(s[i+1]))
	}
	return false
}
