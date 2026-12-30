package gitobj

import (
	"bytes"
	"fmt"
	"strconv"
	"strings"
)

const (
	maxPatchFiles = 20_000
	maxPatchHunks = 200_000
	maxLineNumber = 1 << 30
	devNull       = "/dev/null"
)

// FilePatch is one file of a patch.
type FilePatch struct {
	Status  string // Added, Modified, Deleted or Renamed; a copy is Added
	Path    string
	OldPath string // only of a renamed or copied file
	Binary  bool
	Hunks   []Hunk // the changed lines only, also when the patch has context lines
	Skipped string // why the lines were not read, empty when they were
}

// PatchBlock is what stands below one "@@" line: both sides with their context lines.
type PatchBlock struct {
	Before   int // lines of the new file in front of it
	Old, New string
}

type patchReader struct {
	rest  []byte
	line  int
	files []FilePatch
	text  [][]PatchBlock // of files
	hunks int

	file     FilePatch
	blocks   []PatchBlock
	old, now string // names of the file
	open     bool   // file is one
	header   bool   // in the lines between "diff --git" and the first hunk
	body     bool   // hunks may follow
	link     bool   // file is a symbolic link or a submodule, which Changes leaves out as well
}

// ParsePatch reads the text of git diff, git show, git format-patch or diff -u. Text
// around the files, such as a commit message, is passed over. A file whose lines are
// not read is still listed, with the reason in Skipped. As in Changes, links and
// submodules are no files.
func ParsePatch(data []byte) ([]FilePatch, error) {
	files, _, err := ParsePatchText(data)
	return files, err
}

// ParsePatchText is ParsePatch with the text of each file.
func ParsePatchText(data []byte) ([]FilePatch, [][]PatchBlock, error) {
	p := patchReader{rest: data}
	for len(p.rest) > 0 {
		line := strings.TrimSuffix(string(p.next()), "\r")
		var err error
		if names, ok := strings.CutPrefix(line, "diff --git "); ok {
			err = p.start()
			p.header = true
			p.old, p.now = gitNames(names)
		} else if name, ok := cutAny(line, "diff --cc ", "diff --combined "); ok {
			err = p.start()
			p.now = patchName(name)
			p.file.Skipped = "the diff of a merge has no single old side"
		} else if p.file.Skipped != "" {
			continue
		} else if name, ok := strings.CutPrefix(line, "--- "); ok && bytes.HasPrefix(p.rest, []byte("+++ ")) {
			err = p.names(name, strings.TrimSuffix(string(p.next()[4:]), "\r"))
		} else if p.body && strings.HasPrefix(line, "@@ -") {
			err = p.hunk(line)
		} else if p.header {
			p.extended(line)
		}
		if err != nil {
			return nil, nil, err
		}
	}
	p.finish()
	return p.files, p.text, nil
}

func cutAny(line string, prefixes ...string) (string, bool) {
	for _, prefix := range prefixes {
		if rest, ok := strings.CutPrefix(line, prefix); ok {
			return rest, true
		}
	}
	return "", false
}

func (p *patchReader) next() []byte {
	line, rest, _ := bytes.Cut(p.rest, []byte("\n"))
	p.rest = rest
	p.line++
	return line
}

func (p *patchReader) bad(what string) error {
	return fmt.Errorf("%w: line %d of the patch: %s", ErrCorrupt, p.line, what)
}

// start ends the file before and begins a new one.
func (p *patchReader) start() error {
	p.finish()
	if len(p.files) == maxPatchFiles {
		return fmt.Errorf("%w: the patch has more than %d files", ErrTooLarge, maxPatchFiles)
	}
	p.file, p.open, p.header, p.body, p.link = FilePatch{Status: Modified}, true, false, false, false
	p.old, p.now, p.blocks = "", "", nil
	return nil
}

func (p *patchReader) finish() {
	if !p.open || p.link {
		p.open = false
		return
	}
	f := p.file
	f.Path = p.now
	if f.OldPath != "" {
		f.OldPath = p.old
	}
	if !usablePath(f.Path) || f.OldPath != "" && !usablePath(f.OldPath) {
		f = FilePatch{Status: f.Status, Skipped: "its path is not one of a file in a work tree"}
	}
	p.files, p.text = append(p.files, f), append(p.text, p.blocks)
	p.open = false
}

// extended reads a line between "diff --git" and the hunks.
func (p *patchReader) extended(line string) {
	if name, ok := cutAny(line, "rename from ", "copy from "); ok {
		p.old = patchName(name)
		p.file.OldPath = p.old
		p.file.Status = Renamed
		if line[0] == 'c' {
			p.file.Status = Added
		}
	} else if name, ok := cutAny(line, "rename to ", "copy to "); ok {
		p.now = patchName(name)
	} else if mode, ok := strings.CutPrefix(line, "new file mode "); ok {
		p.file.Status, p.link = Added, isLink(mode)
	} else if mode, ok := strings.CutPrefix(line, "deleted file mode "); ok {
		p.file.Status, p.link = Deleted, isLink(mode)
	} else if strings.HasPrefix(line, "index ") { // the mode stands here when it is the same on both sides
		p.link = p.link || isLink(line[strings.LastIndexByte(line, ' ')+1:])
	} else if strings.HasPrefix(line, "Binary files ") || line == "GIT binary patch" {
		p.file.Binary = true
	}
}

// isLink reports whether git gives a file this mode when it is a link or a submodule.
func isLink(mode string) bool { return mode == "120000" || mode == "160000" }

// names reads the two lines before the hunks. After "diff --git" they say nothing
// new, except when its names could not be told apart.
func (p *patchReader) names(old, now string) error {
	if !p.header {
		if err := p.start(); err != nil {
			return err
		}
	}
	p.header, p.body = false, true
	old, now = patchName(old), patchName(now)
	switch {
	case old == devNull:
		p.file.Status = Added
		now = strings.TrimPrefix(now, "b/")
		old = now
	case now == devNull:
		p.file.Status = Deleted
		old = strings.TrimPrefix(old, "a/")
		now = old
	default:
		old, now = stripPrefixes(old, now)
	}
	if p.now == "" {
		p.old, p.now = old, now
	}
	return nil
}

// hunk reads the lines of a hunk. The number of lines in its header decides where it
// ends: a removed line "-- x" looks like the header of a file.
func (p *patchReader) hunk(header string) error {
	f := strings.SplitN(header, " ", 5)
	if len(f) < 4 || f[3] != "@@" {
		return p.bad("not the header of a hunk")
	}
	oldDone, oldLeft, ok1 := lineRange(f[1], "-")
	newDone, newLeft, ok2 := lineRange(f[2], "+")
	if !ok1 || !ok2 {
		return p.bad("not the header of a hunk")
	}
	removed, added := 0, 0
	flush := func() error {
		if removed+added == 0 {
			return nil
		}
		if p.hunks++; p.hunks > maxPatchHunks {
			return fmt.Errorf("%w: the patch has more than %d hunks", ErrTooLarge, maxPatchHunks)
		}
		p.file.Hunks = append(p.file.Hunks, newHunk(oldDone-removed, removed, newDone-added, added))
		removed, added = 0, 0
		return nil
	}
	before := newDone
	var oldText, newText []byte
	for oldLeft > 0 || newLeft > 0 {
		if len(p.rest) == 0 {
			return p.bad("the patch ends inside a hunk")
		}
		line := p.next()
		mark := byte(' ') // some programs strip the space of an empty context line
		if len(line) > 0 && line[0] != '\r' {
			mark, line = line[0], line[1:]
		}
		if mark == ' ' || mark == '-' {
			oldText = append(append(oldText, line...), '\n')
		}
		if mark == ' ' || mark == '+' {
			newText = append(append(newText, line...), '\n')
		}
		switch mark {
		case ' ':
			if err := flush(); err != nil {
				return err
			}
			oldDone, oldLeft = oldDone+1, oldLeft-1
			newDone, newLeft = newDone+1, newLeft-1
		case '-':
			oldDone, oldLeft = oldDone+1, oldLeft-1
			removed++
		case '+':
			newDone, newLeft = newDone+1, newLeft-1
			added++
		case '\\': // No newline at end of file
		default:
			return p.bad("neither a changed nor a context line")
		}
		if oldLeft < 0 || newLeft < 0 {
			return p.bad("a hunk has more lines than its header says")
		}
	}
	p.blocks = append(p.blocks, PatchBlock{before, string(oldText), string(newText)})
	return flush()
}

// lineRange reads "-12,3" and gives the lines before the range and in it.
func lineRange(s, sign string) (before, lines int, ok bool) {
	s, ok = strings.CutPrefix(s, sign)
	first, count, two := strings.Cut(s, ",")
	start, err := strconv.ParseUint(first, 10, 32)
	n := uint64(1)
	if err == nil && two {
		n, err = strconv.ParseUint(count, 10, 32)
	}
	if !ok || err != nil || start > maxLineNumber || n > maxLineNumber || n > 0 && start == 0 {
		return 0, 0, false
	}
	if n > 0 {
		start--
	}
	return int(start), int(n), true
}

// patchName reads the name in a header line: git puts quotes around an unusual one,
// and other programs write the time after a tab.
func patchName(s string) string {
	if quoted, err := strconv.QuotedPrefix(s); err == nil && s[0] == '"' {
		s, _ = strconv.Unquote(quoted)
		return s
	}
	s, _, _ = strings.Cut(s, "\t")
	return s
}

// gitNames splits the names after "diff --git". They are empty when that is not
// possible: a name can have a space, and only an unusual one is in quotes.
func gitNames(s string) (old, now string) {
	if quoted, err := strconv.QuotedPrefix(s); err == nil && s[0] == '"' {
		return stripPrefixes(patchName(quoted), patchName(strings.TrimPrefix(s[len(quoted):], " ")))
	}
	if i := strings.Index(s, ` "`); i > 0 {
		return stripPrefixes(s[:i], patchName(s[i+1:]))
	}
	// Without a rename the two names are the same, so they have the same length.
	if mid := len(s) / 2; mid > 0 && s[mid] == ' ' {
		if old, now = stripPrefixes(s[:mid], s[mid+1:]); old == now {
			return old, now
		}
	}
	if old, now, _ = strings.Cut(s, " "); strings.Contains(now, " ") {
		return "", ""
	}
	return stripPrefixes(old, now)
}

// stripPrefixes takes away a/ and b/, or the other letters that git can write there.
// With --no-prefix there are none.
func stripPrefixes(old, now string) (string, string) {
	has := func(s string) bool { return len(s) > 2 && s[1] == '/' && strings.IndexByte("abciow12", s[0]) >= 0 }
	if has(old) && has(now) && old[0] != now[0] {
		return old[2:], now[2:]
	}
	return old, now
}
