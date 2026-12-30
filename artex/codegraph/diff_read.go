package codegraph

import (
	"cmp"
	"errors"
	"fmt"
	"path"
	"regexp"
	"slices"
	"strings"

	"github.com/Autumn-27/artex/codegraph/gitobj"
	"github.com/Autumn-27/artex/sourceintel"
)

const (
	diffBinary    = "binary"
	diffTooLarge  = "too large"
	diffNotStored = "not in the repository (a shallow or partial clone?)"
	diffOutput    = "dependency or build output"
	diffLineEnds  = "only line ends changed"
	diffUnread    = "not read: a limit was reached"
	diffNotInTree = "not in the source tree"
	diffMisfit    = "the patch does not fit the file"
)

// diffText makes the two sides of a file comparable: a change of the line ends alone is
// no change of the code.
func diffText(content string) string {
	content = strings.ReplaceAll(content, "\r\n", "\n")
	if content != "" && !strings.HasSuffix(content, "\n") {
		content += "\n"
	}
	return content
}

// diffSkips reports whether Load does not enter a directory of the path.
func diffSkips(p string) bool {
	dirs := strings.Split(p, "/")
	return slices.ContainsFunc(dirs[:len(dirs)-1], sourceintel.SkipDir)
}

// readCommits reads the tree of head, the changed files first, and both sides of these.
func (d *diffRun) readCommits(repo *gitobj.Repo, base, head gitobj.Commit) (*Source, error) {
	changes, err := repo.Changes(base, head)
	if err != nil {
		return nil, fmt.Errorf("compare the commits: %w", err)
	}
	src := &Source{}
	if len(changes) == 0 {
		return src, nil
	}
	tree, err := repo.Files(head)
	if err != nil {
		return nil, fmt.Errorf("list the files: %w", err)
	}
	if n := repo.Skipped(); n > 0 {
		d.missing(fmt.Sprintf("%d entries of the trees have names that no file can have", n))
	}
	var oldSize, size int64
	spent := false // the budget of the repository
	// read returns the content of a file, or why there is none. size is of its side.
	read := func(id gitobj.ID, size *int64) (string, string) {
		if spent || d.late() || *size >= d.lim.MaxTreeBytes || len(src.Files) >= d.lim.MaxFiles {
			return "", diffUnread
		}
		data, err := repo.Blob(id, d.lim.MaxFileBytes)
		switch {
		case errors.Is(err, gitobj.ErrTooLarge):
			return "", diffTooLarge
		case errors.Is(err, gitobj.ErrBudget):
			spent = true
			return "", diffUnread
		case err != nil:
			return "", diffNotStored
		case slices.Contains(data[:min(len(data), 512)], 0):
			return "", diffBinary
		}
		*size += int64(len(data))
		return string(data), ""
	}
	changed := map[string]bool{}
	for _, c := range changes {
		f := &diffChange{DiffFile: DiffFile{Status: c.Status, Path: c.Path, OldPath: c.OldPath}, oldPath: cmp.Or(c.OldPath, c.Path)}
		d.files = append(d.files, f)
		changed[c.Path] = true
		if diffSkips(c.Path) {
			f.Note = diffOutput
			continue
		}
		var note string
		if c.Status != gitobj.Added {
			f.old, f.Note = read(c.Old, &oldSize)
		}
		if c.Status != gitobj.Deleted {
			if f.now, note = read(c.New, &size); note != "" {
				f.Note = note
			} else if Wanted(c.Path) {
				src.Files = append(src.Files, File{c.Path, diffText(f.now)})
			}
		}
		d.setText(f)
	}
	passed, missing := 0, 0
	for _, f := range tree {
		if changed[f.Path] || !Wanted(f.Path) || diffSkips(f.Path) {
			continue
		}
		text, note := read(f.ID, &size)
		switch note {
		case "":
			src.Files = append(src.Files, File{f.Path, text})
		case diffNotStored:
			missing++
		case diffUnread:
			src.Truncated = true
		default:
			passed++
		}
		if src.Truncated {
			break
		}
	}
	if passed > 0 {
		d.res.Truncated = append(d.res.Truncated, fmt.Sprintf("%d unchanged source files are too large or binary", passed))
	}
	if missing > 0 {
		d.missing(fmt.Sprintf("%d unchanged source files are %s", missing, diffNotStored))
	}
	return src, nil
}

// setText compares the sides of a file, as far as they were read.
func (d *diffRun) setText(f *diffChange) {
	source := sourceintel.LanguageOf(f.Path) != "" && !diffSkips(f.Path)
	if f.Note != "" {
		if source && f.Note != diffBinary {
			d.unread[f.Note] = append(d.unread[f.Note], f.Path)
		}
		return
	}
	same := f.old == f.now
	f.old, f.now, f.code = diffText(f.old), diffText(f.now), source
	f.compare()
	if len(f.hunks) == 0 && !same {
		f.Note = diffLineEnds
	}
	if !source {
		f.old, f.now = "", ""
	}
}

func (f *diffChange) compare() {
	f.Added, f.Removed, f.hunks = 0, 0, gitobj.DiffLines([]byte(f.old), []byte(f.now))
	for _, h := range f.hunks {
		f.Added, f.Removed = f.Added+h.NewLines, f.Removed+h.OldLines
	}
}

// readPatch finds the files of a patch in the tree and makes their old side from it.
func (d *diffRun) readPatch(src *Source, patch []byte) (*Source, error) {
	if int64(len(patch)) > d.lim.MaxTreeBytes {
		return nil, fmt.Errorf("the patch: %w of %d bytes", gitobj.ErrTooLarge, d.lim.MaxTreeBytes)
	}
	files, text, err := gitobj.ParsePatchText(patch)
	if err != nil {
		return nil, fmt.Errorf("the patch: %w", err)
	}
	if len(files) == 0 {
		return nil, errors.New("the patch holds no regular file")
	}
	tree := &Source{Files: slices.Clone(src.Files), Truncated: src.Truncated}
	at := map[string]int{}
	for i, f := range tree.Files {
		at[f.Path] = i
	}
	seen := map[string]bool{}
	fits, misfits := 0, 0
	for i, p := range files {
		f := &diffChange{DiffFile: DiffFile{Status: p.Status, Path: p.Path, Note: p.Skipped}, oldPath: p.Path}
		d.files = append(d.files, f)
		if seen[p.Path] && p.Path != "" {
			return nil, fmt.Errorf("the patch changes %.200q twice: it has to be one diff of the whole change", p.Path)
		}
		seen[p.Path] = true
		if p.Status == gitobj.Renamed {
			f.OldPath, f.oldPath = p.OldPath, p.OldPath
		}
		for _, h := range p.Hunks {
			f.Added, f.Removed = f.Added+h.NewLines, f.Removed+h.OldLines
		}
		switch n, there := at[p.Path]; {
		case p.Skipped != "":
		case p.Binary:
			f.Note = diffBinary
		case diffSkips(p.Path):
			f.Note = diffOutput
		case sourceintel.LanguageOf(p.Path) == "":
			continue // the tree holds no such file
		case d.late():
			f.Note = diffUnread
		case p.Status == gitobj.Deleted && !there:
			for _, b := range text[i] {
				f.old += b.Old
			}
		case p.Status != gitobj.Deleted && !there:
			f.Note = diffNotInTree
			misfits++
		default:
			f.now = diffText(tree.Files[n].Content)
			tree.Files[n].Content = f.now
			copied := p.Status == gitobj.Added && p.OldPath != ""
			old, ok := diffUnapply(f.now, text[i])
			if ok = ok && p.Status != gitobj.Deleted && (copied || p.Status != gitobj.Added || old == ""); !ok {
				f.Note = diffMisfit
				misfits++
			} else if !copied {
				f.old = old
			}
		}
		if f.Note == "" {
			fits++
		}
		d.setText(f)
	}
	if fits == 0 && misfits > 0 {
		return nil, errors.New("the patch does not lead to this tree: the tree has to be the one after the change")
	}
	return tree, nil
}

// diffUnapply takes a patch back. ok is false when the text is not its result.
func diffUnapply(now string, blocks []gitobj.PatchBlock) (old string, ok bool) {
	lines := strings.SplitAfter(now, "\n")
	lines = lines[:len(lines)-1] // now ends with a line break, or is empty
	var b strings.Builder
	at := 0
	for _, block := range blocks {
		want := strings.SplitAfter(diffText(block.New), "\n")
		want = want[:len(want)-1]
		if block.Before < at || block.Before+len(want) > len(lines) || !slices.Equal(lines[block.Before:block.Before+len(want)], want) {
			return "", false
		}
		for _, line := range lines[at:block.Before] {
			b.WriteString(line)
		}
		b.WriteString(diffText(block.Old))
		at = block.Before + len(want)
	}
	for _, line := range lines[at:] {
		b.WriteString(line)
	}
	return b.String(), true
}

// maxDiffPairLines is how many lines are compared to find files that were renamed and changed
// at once.
const maxDiffPairLines = 3_000_000

// pairRenames joins a deleted and an added source file that have at least half of their
// text in common. The object store only tells the ones that did not change.
func (d *diffRun) pairRenames() {
	type pair struct {
		score    int
		old, now *diffChange
	}
	var pairs []pair
	work := 0
	for _, old := range d.files {
		if !old.code || old.Status != gitobj.Deleted {
			continue
		}
		lines := map[string]int{}
		for line := range strings.Lines(old.old) {
			lines[line]++
		}
		for _, now := range d.files {
			size := max(len(old.old), len(now.now))
			if !now.code || now.Status != gitobj.Added || path.Ext(now.Path) != path.Ext(old.Path) || 2*min(len(old.old), len(now.now)) < size {
				continue
			}
			if work += strings.Count(now.now, "\n"); work > maxDiffPairLines {
				break
			}
			common := 0
			used := map[string]int{}
			for line := range strings.Lines(now.now) {
				if used[line] < lines[line] {
					used[line]++
					common += len(line)
				}
			}
			if 2*common >= size {
				pairs = append(pairs, pair{common * 100 / size, old, now})
			}
		}
	}
	if work > maxDiffPairLines {
		d.res.Truncated = append(d.res.Truncated, "there are too many files to find every one that was renamed and changed")
	}
	slices.SortStableFunc(pairs, func(a, b pair) int {
		same := func(p pair) int {
			if path.Base(p.old.Path) == path.Base(p.now.Path) {
				return 1
			}
			return 0
		}
		return cmp.Or(b.score-a.score, same(b)-same(a))
	})
	for _, p := range pairs {
		if p.old.Status == "" || p.now.Status != gitobj.Added {
			continue
		}
		p.now.Status, p.now.OldPath, p.now.oldPath, p.now.old = gitobj.Renamed, p.old.Path, p.old.Path, p.old.old
		p.now.compare()
		p.old.Status = ""
	}
	d.files = slices.DeleteFunc(d.files, func(f *diffChange) bool { return f.Status == "" })
	slices.SortStableFunc(d.files, func(a, b *diffChange) int {
		return cmp.Or(strings.Compare(a.Path, b.Path), strings.Compare(a.Status, b.Status))
	})
}

var diffConfigKinds = []struct {
	kind string
	re   *regexp.Regexp
}{
	{"ci", regexp.MustCompile(`(?i)^(?:\.github/(?:workflows|actions)/.+|\.circleci/.+|(?:.*/)?(?:\.gitlab-ci\.ya?ml|\.travis\.yml|jenkinsfile[^/]*|azure-pipelines[^/]*\.ya?ml|bitbucket-pipelines\.yml|\.drone\.yml))$`)},
	{"container", regexp.MustCompile(`(?i)(?:^|/)(?:(?:docker|container)file[^/]*|[^/]+\.dockerfile|(?:docker-)?compose[^/]*\.ya?ml|\.dockerignore)$`)},
	{"environment", regexp.MustCompile(`(?i)(?:^|/)(?:\.env(?:\.[^/]*)?|[^/]+\.env(?:\.(?:example|sample|template|dist))?|env\.(?:example|sample|template))$`)},
	{"permissions", regexp.MustCompile(`(?i)(?:^|/)(?:codeowners|androidmanifest\.xml|[^/]+\.entitlements|[^/]*(?:rbac|permission|policy|policies|clusterrole|rolebinding)[^/]*\.(?:ya?ml|json|csv|conf|toml|xml|rego|tf)|[^/]+\.rego|sudoers[^/]*|\.htaccess)$`)},
	{"dependencies", regexp.MustCompile(`(?i)(?:^|/)(?:go\.(?:mod|sum|work)|package(?:-lock)?\.json|npm-shrinkwrap\.json|yarn\.lock|pnpm-lock\.yaml|\.npmrc|bun\.lockb?|[^/]*requirements[^/]*\.(?:txt|in)|pipfile(?:\.lock)?|poetry\.lock|uv\.lock|pyproject\.toml|setup\.(?:py|cfg)|gemfile(?:\.lock)?|[^/]+\.gemspec|cargo\.(?:toml|lock)|pom\.xml|(?:build|settings)\.gradle(?:\.kts)?|gradle\.lockfile|composer\.(?:json|lock)|[^/]+\.(?:cs|fs|vb)proj|packages\.(?:config|lock\.json)|directory\.packages\.props|nuget\.config|conanfile\.(?:txt|py)|vcpkg\.json)$`)},
}

// diffConfigKind returns what a file decides by its name, "" for others.
func diffConfigKind(p string) string {
	if diffSkips(p) {
		return ""
	}
	for _, k := range diffConfigKinds {
		if k.re.MatchString(p) {
			return k.kind
		}
	}
	return ""
}
