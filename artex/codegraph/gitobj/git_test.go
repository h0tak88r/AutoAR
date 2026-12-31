package gitobj

import (
	"bytes"
	"errors"
	"fmt"
	"math/rand/v2"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

// The answers for a repository that git made, before and after it was packed, against
// the ones of git.
func TestAgainstGit(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git is not installed")
	}
	dir := t.TempDir()
	clock := 1_700_000_000
	try := func(args ...string) (string, error) {
		cmd := exec.Command("git", args...)
		cmd.Dir = dir
		cmd.Env = []string{
			"PATH=" + os.Getenv("PATH"), "HOME=" + dir, "GIT_CONFIG_GLOBAL=" + os.DevNull, "GIT_CONFIG_NOSYSTEM=1", "LC_ALL=C",
			"GIT_AUTHOR_NAME=A", "GIT_AUTHOR_EMAIL=a@example.test", "GIT_COMMITTER_NAME=C", "GIT_COMMITTER_EMAIL=c@example.test",
			fmt.Sprintf("GIT_AUTHOR_DATE=%d +0000", clock), fmt.Sprintf("GIT_COMMITTER_DATE=%d +0000", clock),
		}
		out, err := cmd.Output()
		return string(out), err
	}
	git := func(args ...string) string {
		t.Helper()
		out, err := try(args...)
		if err != nil {
			t.Fatalf("git %v: %v", args, err)
		}
		return out
	}
	write := func(name, text string) {
		t.Helper()
		name = filepath.Join(dir, name)
		os.MkdirAll(filepath.Dir(name), 0o755)
		if err := os.WriteFile(name, []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	git("init", "-q", "--initial-branch=main", ".")
	rnd := rand.New(rand.NewPCG(5, 5))
	texts := map[string][]string{}
	next := 0
	edit := func(name string) {
		lines := texts[name]
		for range 1 + rnd.IntN(4) {
			next++
			line := fmt.Sprintf("line %d", next) // each one is new, so there is one best diff
			at := rnd.IntN(len(lines) + 1)
			switch {
			case at < len(lines) && rnd.IntN(3) == 0:
				lines = append(lines[:at:at], lines[at+1:]...)
			case at < len(lines) && rnd.IntN(2) == 0:
				lines[at] = line
			default:
				lines = append(lines[:at:at], append([]string{line}, lines[at:]...)...)
			}
		}
		texts[name] = lines
		text := strings.Join(lines, "\n")
		if rnd.IntN(4) > 0 {
			text += "\n"
		}
		write(name, text)
	}
	names := []string{"main.go", "lib/a.go", "lib/b.go", "lib/deep/c.go", "lib-x/d.go", "docs/caf\u00e9 menu.md"}
	for _, name := range names {
		for range 12 {
			edit(name)
		}
	}
	commit := func(what string) {
		t.Helper()
		clock += 60
		git("add", "-A")
		git("commit", "-q", "--allow-empty", "-m", what)
	}
	commit("first")
	git("branch", "topic")
	for i := range 40 {
		branch := []string{"main", "topic"}[rnd.IntN(2)]
		git("checkout", "-q", branch)
		for name := range texts { // what the branch has
			if data, err := os.ReadFile(filepath.Join(dir, name)); err != nil {
				delete(texts, name)
			} else {
				texts[name] = strings.Split(strings.TrimSuffix(string(data), "\n"), "\n")
			}
		}
		for _, name := range names {
			if _, ok := texts[name]; ok && rnd.IntN(3) == 0 {
				edit(name)
			}
		}
		write(fmt.Sprintf("new/%d.txt", i), fmt.Sprintf("file %d\n", i))
		if i == 11 {
			git("mv", "lib/deep/c.go", "lib/c.go")
		}
		if i == 15 {
			git("rm", "-q", "lib-x/d.go")
		}
		commit(fmt.Sprint("change ", i))
		if i%5 == 4 {
			clock += 60
			git("tag", "-a", "-m", "tag", fmt.Sprintf("v%d", i))
			git("tag", fmt.Sprintf("light%d", i))
			git("merge", "-q", "-s", "ours", "-m", "merge", map[string]string{"main": "topic", "topic": "main"}[branch])
		}
	}
	git("update-ref", "refs/remotes/origin/main", "topic~3")

	check := func(t *testing.T) {
		s := &store{t, dir, ".git"}
		r := s.open(Limits{})
		revs := strings.Fields(git("log", "--all", "--format=%H"))
		if len(revs) < 45 {
			t.Fatalf("%d commits", len(revs))
		}
		for _, rev := range append(revs[:12:12], "HEAD", "main", "topic", "origin/main", "v4", "light9", "refs/tags/v14", "tags/v4~2", "main~3^2", "topic^^", "HEAD~7", revs[3][:9]) {
			want, err := try("rev-parse", "--verify", "-q", rev+"^{commit}")
			got, ours := r.Resolve(rev)
			if (err == nil) != (ours == nil) || err == nil && got.ID.String() != strings.TrimSpace(want) {
				t.Errorf("%s: %s, %v, git says %s, %v", rev, got.ID, ours, want, err)
			}
		}
		for range 60 {
			a, b := revs[rnd.IntN(len(revs))], revs[rnd.IntN(len(revs))]
			all, _ := try("merge-base", "--all", a, b)
			got, ok := mergeBase(t, r, resolve(t, r, a).ID, resolve(t, r, b).ID)
			if ok != (all != "") || ok && !strings.Contains(all, got.ID.String()) {
				t.Errorf("merge base of %s and %s: %s, git says %s", a, b, got.ID, all)
			}
		}
		for range 25 {
			a, b := revs[rnd.IntN(len(revs))], revs[rnd.IntN(len(revs))]
			base, head := resolve(t, r, a), resolve(t, r, b)

			files, err := r.Files(head)
			if err != nil {
				t.Fatal(err)
			}
			var list strings.Builder
			for _, f := range files {
				fmt.Fprintf(&list, "%o blob %s\t%s\x00", f.Mode, f.ID, f.Path)
			}
			if want := git("ls-tree", "-r", "-z", "--full-tree", b); list.String() != want {
				t.Fatalf("files of %s:\n%q\ngit says\n%q", b, list.String(), want)
			}

			changes, err := r.Changes(base, head)
			if err != nil {
				t.Fatal(err)
			}
			got := map[string]string{}
			var ours []FilePatch
			for _, c := range changes {
				var old, new []byte
				if c.Status != Added {
					if old, err = r.Blob(c.Old, 0); err != nil {
						t.Fatal(err)
					}
				}
				if c.Status != Deleted {
					if new, err = r.Blob(c.New, 0); err != nil {
						t.Fatal(err)
					}
				}
				hunks := DiffLines(old, new)
				if !bytes.Equal(apply(t, old, new, hunks), new) {
					t.Fatalf("%s: the hunks do not lead to the new file", c.Path)
				}
				ours = append(ours, FilePatch{Status: c.Status, Path: c.Path, OldPath: c.OldPath, Hunks: hunks})
				switch c.Status {
				case Renamed:
					got[c.OldPath], got[c.Path] = "D", "A"
				default:
					got[c.Path] = strings.ToUpper(c.Status[:1])
				}
			}
			want := map[string]string{}
			fields := strings.Split(git("diff", "--no-renames", "--name-status", "-z", a, b), "\x00")
			for i := 0; i+1 < len(fields); i += 2 {
				want[fields[i+1]] = fields[i]
			}
			if !reflect.DeepEqual(got, want) {
				t.Fatalf("%s to %s: %v, git says %v", a, b, got, want)
			}
			// The same changes from the text of git, with and without context lines.
			for _, context := range []string{"-U0", "-U3"} {
				theirs, err := ParsePatch([]byte(git("diff", "--find-renames=100%", context, a, b)))
				if err != nil {
					t.Fatal(err)
				}
				if len(theirs) != len(ours) {
					t.Fatalf("%d files in the patch, %d changes", len(theirs), len(ours))
				}
				for i := range theirs {
					if !reflect.DeepEqual(theirs[i], ours[i]) {
						t.Fatalf("%s %s to %s: %+v, git says %+v", context, a, b, ours[i], theirs[i])
					}
				}
			}
		}
	}
	t.Run("loose", check)
	git("gc", "-q", "--aggressive", "--prune=now")
	if loose, _ := filepath.Glob(filepath.Join(dir, ".git/objects/[0-9a-f][0-9a-f]")); len(loose) > 0 {
		t.Fatalf("still loose: %v", loose)
	}
	t.Run("packed", check)
	git("clone", "-q", "--depth=2", "--no-single-branch", "file://"+filepath.ToSlash(dir), filepath.Join(dir, "clone"))
	t.Run("shallow", func(t *testing.T) {
		r := (&store{t, filepath.Join(dir, "clone"), ".git"}).open(Limits{})
		c := resolve(t, r, "origin/topic")
		if _, err := r.Files(c); err != nil {
			t.Fatal(err)
		}
		cut := 0
		for id := range r.shallow {
			if _, err := r.Resolve(id.String() + "~1"); errors.Is(err, ErrMissing) {
				cut++
			}
		}
		if cut == 0 {
			t.Fatalf("no history was cut at %v", r.shallow)
		}
		if _, _, err := r.MergeBase(c, resolve(t, r, "origin/main")); err != nil {
			t.Fatal(err)
		}
	})
}
