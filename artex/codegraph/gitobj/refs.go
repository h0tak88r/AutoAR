package gitobj

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"path"
	"strconv"
	"strings"
)

const (
	maxRevision = 256 // bytes
	maxSymref   = 5   // symbolic refs in a row, as in git
	maxTags     = 20  // tags of tags
	maxShort    = 32  // objects that begin with one short id
	minShort    = 4   // digits of a short id
)

// Resolve finds the commit of a revision: HEAD, a branch, a remote branch, a tag, a
// full ref name or a full or short id, and then any number of ~N, ^N and ^{commit}.
func (r *Repo) Resolve(rev string) (Commit, error) {
	if len(rev) > maxRevision {
		return Commit{}, fmt.Errorf("%w: longer than %d bytes", ErrUnknownRevision, maxRevision)
	}
	name, steps := rev, ""
	if i := strings.IndexAny(rev, "~^"); i >= 0 {
		name, steps = rev[:i], rev[i:]
	}
	if name == "@" {
		name = "HEAD"
	}
	if !validName(name) {
		return Commit{}, fmt.Errorf("%w: %q is not a name of a branch, a tag or a commit", ErrUnknownRevision, rev)
	}
	id, err := r.lookup(name)
	if err != nil {
		return Commit{}, err
	}
	c, err := r.peel(id)
	if err != nil {
		return Commit{}, err
	}
	looked := 0
	for steps != "" {
		if rest, ok := strings.CutPrefix(steps, "^{commit}"); ok {
			steps = rest
			continue
		}
		op := steps[0]
		digits := len(steps) - 1 - len(strings.TrimLeft(steps[1:], "0123456789"))
		n := 1
		if digits > 0 {
			n, err = strconv.Atoi(steps[1 : 1+digits])
		}
		if err != nil || op != '~' && op != '^' {
			return Commit{}, fmt.Errorf("%w: cannot read %q in %q", ErrUnknownRevision, steps, rev)
		}
		steps = steps[1+digits:]
		// ~N is the first parent N times, ^N is the parent N once, ^0 the commit itself.
		parent, times := 1, n
		if op == '^' {
			parent, times = n, min(n, 1)
		}
		for range times {
			if parent > len(c.Parents) {
				return Commit{}, fmt.Errorf("%w: %q: commit %s has %d parents", ErrUnknownRevision, rev, c.ID, len(c.Parents))
			}
			if looked++; looked > r.lim.MaxCommits {
				return Commit{}, fmt.Errorf("%w: %q goes back more than %d commits", ErrBudget, rev, r.lim.MaxCommits)
			}
			if c, err = r.commit(c.Parents[parent-1]); err != nil {
				return Commit{}, err
			}
		}
	}
	return c, nil
}

// validName tells whether a ref can have this name. It is then also a path that
// stays below the directory it is joined to.
func validName(name string) bool {
	if len(name) > maxRevision || strings.HasPrefix(name, "-") || strings.Contains(name, "..") ||
		strings.Contains(name, "@{") || strings.ContainsAny(name, " ~^:?*[\\") || hasControl(name) {
		return false
	}
	for part := range strings.SplitSeq(name, "/") {
		if part == "" || part[0] == '.' {
			return false
		}
	}
	return true
}

func hasControl(s string) bool {
	return strings.ContainsFunc(s, func(c rune) bool { return c < ' ' || c == 0x7f })
}

// lookup finds the object that a name stands for, in the order of git.
func (r *Repo) lookup(name string) (ID, error) {
	if id, ok := parseID([]byte(name)); ok {
		return id, nil
	}
	refs := []string{"refs/" + name, "refs/tags/" + name, "refs/heads/" + name, "refs/remotes/" + name, "refs/remotes/" + name + "/HEAD"}
	if strings.HasPrefix(name, "refs/") || strings.Trim(name, "ABCDEFGHIJKLMNOPQRSTUVWXYZ_") == "" {
		refs = append([]string{name}, refs...)
	}
	for _, ref := range refs {
		if id, ok, err := r.readRef(ref); ok || err != nil {
			return id, err
		}
	}
	if len(name) >= minShort && len(name) < 2*len(ID{}) && strings.Trim(name, "0123456789abcdefABCDEF") == "" {
		return r.short(strings.ToLower(name))
	}
	return ID{}, fmt.Errorf("%w: %q", ErrUnknownRevision, name)
}

// readRef reads a ref, and follows it when it is a symbolic one. It is false when
// the ref is not there, or leads to one that is not there.
func (r *Repo) readRef(name string) (ID, bool, error) {
	for range maxSymref + 1 {
		text, err := r.looseRef(name)
		if err != nil {
			return ID{}, false, err
		}
		if text == nil {
			return r.packedRef(name)
		}
		if to, ok := bytes.CutPrefix(text, []byte("ref:")); ok {
			name = string(bytes.TrimSpace(to))
			if !strings.HasPrefix(name, "refs/") || !validName(name) {
				return ID{}, false, fmt.Errorf("%w: a symbolic ref leads to %.100q", ErrCorrupt, name)
			}
			continue
		}
		// FETCH_HEAD has more text after the id.
		id, ok := parseID(text[:min(len(text), 40)])
		if !ok || len(text) > 40 && !strings.ContainsRune(" \t\r\n", rune(text[40])) {
			return ID{}, false, fmt.Errorf("%w: the file of the ref %s has no id", ErrCorrupt, name)
		}
		return id, true, nil
	}
	return ID{}, false, fmt.Errorf("%w: more than %d symbolic refs in a row", ErrCorrupt, maxSymref)
}

// looseRef reads the start of the file of a ref. It is nil when there is none.
func (r *Repo) looseRef(name string) ([]byte, error) {
	dir := r.dir
	if strings.HasPrefix(name, "refs/") {
		dir = r.common
	}
	f, _, err := r.openFile(path.Join(dir, name))
	if errors.Is(err, fs.ErrPermission) {
		return nil, err
	}
	if err != nil {
		// Nothing there, or a directory: feature is one beside the branch feature/x.
		return nil, nil
	}
	defer f.Close()
	return io.ReadAll(io.LimitReader(f, 1024))
}

func (r *Repo) packedRef(name string) (ID, bool, error) {
	if r.packedRefs == nil {
		data, err := r.readFile(path.Join(r.common, "packed-refs"), maxListFile)
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			return ID{}, false, err
		}
		r.packedRefs = append(data, '\n')
	}
	// A line is the id, a space and the name, which has no space in it.
	line := []byte(" " + name + "\n")
	for rest := r.packedRefs; ; {
		i := bytes.Index(rest, line)
		if i < 0 {
			return ID{}, false, nil
		}
		if i == 40 || i > 40 && rest[i-41] == '\n' {
			if id, ok := parseID(rest[i-40 : i]); ok {
				return id, true, nil
			}
		}
		rest = rest[i+len(line)-1:]
	}
}

// short finds the one object whose id begins with these digits. When there are more,
// the ones that are no commit and no tag do not count.
func (r *Repo) short(digits string) (ID, error) {
	found := map[ID]bool{}
	add := func(id ID) error {
		found[id] = true
		if len(found) > maxShort {
			return fmt.Errorf("%w: more than %d objects begin with %s", ErrAmbiguous, maxShort, digits)
		}
		return nil
	}
	first, _ := parseID([]byte(digits + strings.Repeat("0", 40-len(digits))))
	for _, p := range r.packs {
		i, err := p.search(first)
		for ; err == nil && i < p.count; i++ {
			var id ID
			if id, err = p.id(i); err != nil || !strings.HasPrefix(id.String(), digits) {
				break
			}
			err = add(id)
		}
		if err != nil {
			return ID{}, err
		}
	}
	err := r.eachName(path.Join(r.common, "objects", digits[:2]), func(name string) error {
		if id, ok := parseID([]byte(digits[:2] + name)); ok && strings.HasPrefix(id.String(), digits) {
			return add(id)
		}
		return nil
	})
	if err != nil {
		return ID{}, err
	}
	if len(found) == 0 {
		return ID{}, fmt.Errorf("%w: %q", ErrUnknownRevision, digits)
	}
	var commits []ID
	for id := range found {
		if len(found) > 1 {
			k, err := r.kindOf(id)
			if err != nil {
				return ID{}, err
			}
			if k != kindCommit && k != kindTag {
				continue
			}
		}
		commits = append(commits, id)
	}
	if len(commits) != 1 {
		return ID{}, fmt.Errorf("%w: %d objects begin with %s", ErrAmbiguous, len(found), digits)
	}
	return commits[0], nil
}

// peel gives the commit of an id: the one itself, or the one a tag was put on.
func (r *Repo) peel(id ID) (Commit, error) {
	for range maxTags {
		k, err := r.kindOf(id)
		switch {
		case err != nil:
			return Commit{}, err
		case k == kindCommit:
			return r.commit(id)
		case k != kindTag:
			return Commit{}, fmt.Errorf("%w: %s is a %s, not a commit", ErrUnknownRevision, id, k)
		}
		data, err := r.read(id, kindTag, r.lim.MaxObject)
		if err != nil {
			return Commit{}, err
		}
		next, _, ok := idLine(data, "object ")
		if !ok {
			return Commit{}, fmt.Errorf("%w: tag %s names no object", ErrCorrupt, id)
		}
		id = next
	}
	return Commit{}, fmt.Errorf("%w: more than %d tags in a row", ErrCorrupt, maxTags)
}

// idLine reads a line of a commit or a tag that has a key and an id.
func idLine(data []byte, key string) (id ID, rest []byte, ok bool) {
	line, rest, _ := bytes.Cut(data, []byte("\n"))
	if line, ok = bytes.CutPrefix(line, []byte(key)); ok {
		id, ok = parseID(line)
	}
	return id, rest, ok
}
