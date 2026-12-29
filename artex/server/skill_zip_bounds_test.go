package server

import (
	"archive/zip"
	"bytes"
	"strconv"
	"strings"
	"testing"
)

// zipWith builds an archive from raw entries, so a header can declare a size the
// payload does not have: that is what a small upload which expands to gigabytes
// looks like on the wire.
type rawEntry struct {
	name string
	size uint64
	body string
}

func buildBoundedZip(t *testing.T, entries []rawEntry) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for _, e := range entries {
		h := &zip.FileHeader{Name: e.name, Method: zip.Store}
		h.UncompressedSize64 = e.size
		h.CompressedSize64 = uint64(len(e.body))
		w, err := zw.CreateRaw(h)
		if err != nil {
			t.Fatalf("CreateRaw %q: %v", e.name, err)
		}
		if _, err := w.Write([]byte(e.body)); err != nil {
			t.Fatalf("write %q: %v", e.name, err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
	return buf.Bytes()
}

func checkZip(t *testing.T, raw []byte) error {
	t.Helper()
	zr, err := newSkillZipReader(raw)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	return checkSkillZipMethods(skillZipEntries(zr))
}

// A skill archive is a handful of markdown files. An upload that declares
// gigabytes, or thousands of entries, was accepted and read.
func TestSkillZipRefusesAnOversizedArchive(t *testing.T) {
	t.Parallel()
	bomb := buildBoundedZip(t, []rawEntry{{name: "SKILL.md", size: 4 << 30, body: "x"}})
	if err := checkZip(t, bomb); err == nil {
		t.Fatal("an entry declaring 4 GiB was accepted")
	} else if !strings.Contains(err.Error(), "expands to") {
		t.Fatalf("error = %v, want the size limit", err)
	}

	many := make([]rawEntry, maxSkillEntries+1)
	for i := range many {
		many[i] = rawEntry{name: "f" + strconv.Itoa(i) + ".md", size: 1, body: "x"}
	}
	if err := checkZip(t, buildBoundedZip(t, many)); err == nil {
		t.Fatalf("%d entries were accepted", len(many))
	}
}

// Two entries at the same path, and a path that climbs out of the archive, are
// not a skill either.
func TestSkillZipRefusesDuplicateAndUnsafeNames(t *testing.T) {
	t.Parallel()
	dup := buildBoundedZip(t, []rawEntry{
		{name: "SKILL.md", size: 1, body: "a"},
		{name: "skill.md", size: 1, body: "b"},
	})
	if err := checkZip(t, dup); err == nil || !strings.Contains(err.Error(), "more than once") {
		t.Fatalf("duplicate entry: %v, want the duplicate refusal", err)
	}
	for _, name := range []string{"../escape.md", "/abs/SKILL.md", "a/../../b.md"} {
		unsafe := buildBoundedZip(t, []rawEntry{{name: name, size: 1, body: "a"}})
		if err := checkZip(t, unsafe); err == nil {
			t.Errorf("entry %q was accepted", name)
		}
	}
}

// The ordinary archive still loads.
func TestSkillZipAcceptsAnOrdinaryArchive(t *testing.T) {
	t.Parallel()
	ok := buildBoundedZip(t, []rawEntry{
		{name: "SKILL.md", size: 4, body: "body"},
		{name: "docs/notes.md", size: 4, body: "note"},
	})
	if err := checkZip(t, ok); err != nil {
		t.Fatalf("an ordinary archive was refused: %v", err)
	}
}

// Case-insensitive duplicate paths have to fold the way a filesystem does: a
// Greek final sigma is the same letter as sigma, so Σ.md and ς.md are one path.
func TestSkillZipRefusesFoldedDuplicateNames(t *testing.T) {
	t.Parallel()
	dup := buildBoundedZip(t, []rawEntry{
		{name: "Σ.md", size: 1, body: "a"},
		{name: "ς.md", size: 1, body: "b"},
	})
	if err := checkZip(t, dup); err == nil || !strings.Contains(err.Error(), "more than once") {
		t.Fatalf("folded duplicate: %v, want the duplicate refusal", err)
	}
}

// A Windows host drops trailing dots and spaces from a name, so "a" and "a." are
// one file there: an archive holding both writes two bodies to one path, and
// which one wins depends on the order of the entries.
func TestSkillZipRefusesWindowsEquivalentNames(t *testing.T) {
	t.Parallel()
	dup := buildBoundedZip(t, []rawEntry{
		{name: "docs/notes.md", size: 1, body: "a"},
		{name: "docs/notes.md. ", size: 1, body: "b"},
	})
	if err := checkZip(t, dup); err == nil || !strings.Contains(err.Error(), "more than once") {
		t.Fatalf("windows-equivalent duplicate: %v, want the duplicate refusal", err)
	}
}
