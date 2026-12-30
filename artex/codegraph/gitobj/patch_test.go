package gitobj

import (
	"fmt"
	"reflect"
	"strings"
	"testing"
)

const bigPatch = `commit 0123456789012345678901234567890123456789
Author: A <a@example.test>

    Change the login

    --- a/not/a/file
    @@ -1 +1 @@

diff --git a/login.go b/login.go
index 1111111..2222222 100644
--- a/login.go
+++ b/login.go
@@ -1,8 +1,9 @@ package login
 one
-two
+TWO
+two and a half
 three

--- four
+++ four
 five
 six
-seven
\ No newline at end of file
+seven
@@ -20,0 +22 @@ func f() {
+x
diff --git a/my file.txt b/my file.txt
new file mode 100644
index 0000000..3333333
--- /dev/null
+++ b/my file.txt	
@@ -0,0 +1,2 @@
+a
+b
diff --git a/old name.go b/new.go
similarity index 90%
rename from old name.go
rename to new.go
index 1111111..2222222 100644
--- a/old name.go
+++ b/new.go
@@ -5 +5 @@
-x
+y
diff --git a/moved/a b.go b/moved/c d.go
similarity index 100%
rename from moved/a b.go
rename to moved/c d.go
diff --git a/first.go b/second.go
similarity index 100%
copy from first.go
copy to second.go
diff --git "a/caf\303\251 \"x\".go" "b/caf\303\251 \"x\".go"
deleted file mode 100644
--- "a/caf\303\251 \"x\".go"
+++ /dev/null
@@ -1,2 +0,0 @@
-a
-b
diff --git a/logo.png b/logo.png
index 1111111..2222222 100644
Binary files a/logo.png and b/logo.png differ
diff --git a/pic x.png b/pic x.png
new file mode 100644
GIT binary patch
literal 10
RcmZQz00961

diff --git a/run.sh b/run.sh
old mode 100644
new mode 100755
diff --cc both.go
index 1111111,2222222..3333333
--- a/both.go
+++ b/both.go
@@@ -1,2 -1,2 +1,3 @@@
  a
- b
 -c
--- a
+++ b
@@ -1 +1 @@
diff --combined "tab\there.go"
diff --git a/../../etc/passwd b/../../etc/passwd
--- a/../../etc/passwd
+++ b/../../etc/passwd
@@ -1 +1 @@
-a
+b
diff --git a/last b/last
--- a/last
+++ b/last
@@ -3,2 +2,0 @@
-a
-b
-- 
2.43.0
`

func bigPatchFiles() []FilePatch {
	merge := "the diff of a merge has no single old side"
	path := "its path is not one of a file in a work tree"
	return []FilePatch{
		{Status: Modified, Path: "login.go", Hunks: []Hunk{{2, 1, 2, 2}, {5, 1, 6, 1}, {8, 1, 9, 1}, {20, 0, 22, 1}}},
		{Status: Added, Path: "my file.txt", Hunks: []Hunk{{0, 0, 1, 2}}},
		{Status: Renamed, Path: "new.go", OldPath: "old name.go", Hunks: []Hunk{{5, 1, 5, 1}}},
		{Status: Renamed, Path: "moved/c d.go", OldPath: "moved/a b.go"},
		{Status: Added, Path: "second.go", OldPath: "first.go"},
		{Status: Deleted, Path: "caf\xc3\xa9 \"x\".go", Hunks: []Hunk{{1, 2, 0, 0}}},
		{Status: Modified, Path: "logo.png", Binary: true},
		{Status: Added, Path: "pic x.png", Binary: true},
		{Status: Modified, Path: "run.sh"},
		{Status: Modified, Path: "both.go", Skipped: merge},
		{Status: Modified, Skipped: path}, // a tab in the name
		{Status: Modified, Skipped: path},
		{Status: Modified, Path: "last", Hunks: []Hunk{{3, 2, 2, 0}}},
	}
}

func TestParsePatch(t *testing.T) {
	for name, text := range map[string]string{
		"LF": bigPatch, "CRLF": strings.ReplaceAll(bigPatch, "\n", "\r\n"), "no line break at the end": strings.TrimSuffix(bigPatch, "\n"),
	} {
		got, err := ParsePatch([]byte(text))
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		want := bigPatchFiles()
		for i := range max(len(got), len(want)) {
			if i >= len(got) || i >= len(want) || !reflect.DeepEqual(got[i], want[i]) {
				t.Fatalf("%s: file %d:\n%+v\nwant\n%+v", name, i, got[min(i, len(got)):], want[min(i, len(want)):])
			}
		}
	}
}

func TestParsePatchNames(t *testing.T) {
	body := "@@ -1 +1 @@\n-a\n+b\n"
	hunks := []Hunk{{1, 1, 1, 1}}
	for _, c := range []struct {
		text string
		want FilePatch
	}{
		{"--- a.c.orig\t2026-01-01 10:00:00.000000000 +0100\n+++ a.c\t2026-01-02 10:00:00.000000000 +0100\n" + body, FilePatch{Status: Modified, Path: "a.c"}},
		{"diff -u old/a.c new/a.c\n--- old/a.c\n+++ new/a.c\n" + body, FilePatch{Status: Modified, Path: "new/a.c"}},
		{"--- a/x/a.c\n+++ b/x/a.c\n" + body, FilePatch{Status: Modified, Path: "x/a.c"}},
		{"--- /dev/null\n+++ b/x.c\n" + body, FilePatch{Status: Added, Path: "x.c"}},
		{"--- a/x.c\n+++ /dev/null\n" + body, FilePatch{Status: Deleted, Path: "x.c"}},
		{"diff --git x/a.c x/a.c\n--- x/a.c\n+++ x/a.c\n" + body, FilePatch{Status: Modified, Path: "x/a.c"}},
		{"diff --git a/a.c a/a.c\n--- a/a.c\n+++ a/a.c\n" + body, FilePatch{Status: Modified, Path: "a/a.c"}}, // --no-prefix
		{"diff --git i/a.c w/a.c\n--- i/a.c\n+++ w/a.c\n" + body, FilePatch{Status: Modified, Path: "a.c"}},
		{"diff --git a/old.c b/longer.c\n--- a/old.c\n+++ b/longer.c\n" + body, FilePatch{Status: Modified, Path: "longer.c"}},
		{"diff --git a/an old.c b/longer.c\n--- a/an old.c\n+++ b/longer.c\n" + body, FilePatch{Status: Modified, Path: "longer.c"}},
		{"diff --git a/a b/b\n--- a/a\n+++ b/b\n" + body, FilePatch{Status: Modified, Path: "b"}},
		{"diff --git a/x.c \"b/\\303\\251.c\"\nrename from x.c\nrename to \"\\303\\251.c\"\n--- a/x.c\n+++ \"b/\\303\\251.c\"\n" + body,
			FilePatch{Status: Renamed, Path: "\xc3\xa9.c", OldPath: "x.c"}},
		{"diff --git \"a/\\303\\251.c\" b/x.c\n--- \"a/\\303\\251.c\"\n+++ b/x.c\n" + body, FilePatch{Status: Modified, Path: "x.c"}},
		{"diff --git a/x b/x\nrename from ../x\nrename to x\n--- a/x\n+++ b/x\n" + body, FilePatch{Status: Renamed, Skipped: "its path is not one of a file in a work tree"}},
		{"--- /etc/a.c\n+++ /etc/a.c\n" + body, FilePatch{Status: Modified, Skipped: "its path is not one of a file in a work tree"}},
		{"--- a/.GIT/config\n+++ b/.GIT/config\n" + body, FilePatch{Status: Modified, Skipped: "its path is not one of a file in a work tree"}},
		{"--- a/" + strings.Repeat("d/", 101) + "x\n+++ b/" + strings.Repeat("d/", 101) + "x\n" + body, FilePatch{Status: Modified, Skipped: "its path is not one of a file in a work tree"}},
	} {
		if c.want.Skipped == "" {
			c.want.Hunks = hunks
		}
		got, err := ParsePatch([]byte("Some text\n+++ no\n" + body + c.text))
		if err != nil || !reflect.DeepEqual(got, []FilePatch{c.want}) {
			t.Errorf("%s%v\n%+v\nwant\n%+v", c.text, err, got, c.want)
		}
	}
}

// Links and submodules are left out, as in Changes.
func TestParsePatchLinks(t *testing.T) {
	entry := func(lines string) string { return "diff --git a/x b/x\n" + lines + "@@ -1 +1 @@\n-a\n+b\n" }
	for lines, want := range map[string]string{
		"new file mode 120000\nindex 0000000..1111111\n--- /dev/null\n+++ b/x\n":       "",
		"deleted file mode 120000\nindex 1111111..0000000\n--- a/x\n+++ /dev/null\n":   "",
		"index 1111111..2222222 120000\n--- a/x\n+++ b/x\n":                            "",
		"index 1111111..2222222 160000\n--- a/x\n+++ b/x\n":                            "",
		"new file mode 160000\nindex 0000000..1111111\n--- /dev/null\n+++ b/x\n":       "",
		"new file mode 100644\nindex 0000000..1111111\n--- /dev/null\n+++ b/x\n":       Added,
		"deleted file mode 100755\nindex 1111111..0000000\n--- a/x\n+++ /dev/null\n":   Deleted,
		"index 1111111..2222222 100755\n--- a/x\n+++ b/x\n":                            Modified,
		"old mode 100644\nnew mode 100755\nindex 1111111..2222222\n--- a/x\n+++ b/x\n": Modified,
	} {
		// The entry behind it is read as always.
		got, err := ParsePatch([]byte(entry(lines) + "diff --git a/y b/y\n--- a/y\n+++ b/y\n@@ -1 +1 @@\n-a\n+b\n"))
		if err != nil {
			t.Fatal(err)
		}
		statuses := ""
		for _, f := range got[:len(got)-1] {
			statuses += f.Status
		}
		if statuses != want || got[len(got)-1].Path != "y" {
			t.Errorf("%q: %+v", lines, got)
		}
	}
}

func TestParsePatchWithoutFiles(t *testing.T) {
	for _, text := range []string{"", "hello\n", "\n\n", "@@ -1 +1 @@\n-a\n+b\n", "@@ -1 +1 @@\nhello\n", "--- a\n"} {
		if got, err := ParsePatch([]byte(text)); err != nil || len(got) != 0 {
			t.Errorf("%q: %v, %v", text, got, err)
		}
	}
}

func TestParsePatchBroken(t *testing.T) {
	for text, want := range map[string]string{
		"@@ -1,2 +1 @@\n-a\n":                          "line 4 of the patch: the patch ends inside a hunk",
		"@@ -1,2 +1 @@\n-a\nx\n":                       "line 5 of the patch: neither",
		"@@ -1 +1,2 @@\n-a\n-b\n+c\n":                  "more lines than its header",
		"@@ -1,2 +1 @@\n+a\n+b\n":                      "more lines than its header",
		"@@ -1 @@\n":                                   "not the header",
		"@@ -1 +x @@\n":                                "not the header",
		"@@ -1 1 @@\n":                                 "not the header",
		"@@ -1,-1 +1 @@\n":                             "not the header",
		"@@ -0,1 +1 @@\n-a\n+b\n":                      "not the header",
		"@@ -1 +1 @\n-a\n+b\n":                         "not the header",
		"@@ -1073741825 +1 @@\n-a\n+b\n":               "not the header",
		"@@ -1 +1,1073741825 @@\n-a\n+b\n":             "not the header",
		"@@ -99999999999999999999 +1 @@\n-a\n+b\n":     "not the header",
		"@@ -1 +1 @@\n-a\n+b\n@@ -5,3 +5 @@\n a\n-b\n": "ends inside",
	} {
		_, err := ParsePatch([]byte("--- a/x\n+++ b/x\n" + text))
		t.Run(want, func(t *testing.T) { wantErr(t, err, ErrCorrupt, want) })
	}
}

func TestParsePatchLimits(t *testing.T) {
	files := strings.Repeat("diff --git a/x b/x\n", maxPatchFiles)
	if got, err := ParsePatch([]byte(files)); err != nil || len(got) != maxPatchFiles {
		t.Fatal(len(got), err)
	}
	_, err := ParsePatch([]byte(files + "--- a/x\n+++ b/x\n--- a/x\n+++ b/x\n"))
	wantErr(t, err, ErrTooLarge, "20000 files")

	hunk := func(n int) string { return fmt.Sprintf("@@ -1,%d +1,%d @@\n%s", n, 2*n, strings.Repeat("+a\n b\n", n)) }
	got, err := ParsePatch([]byte("--- a/x\n+++ b/x\n" + hunk(maxPatchHunks)))
	if err != nil || len(got[0].Hunks) != maxPatchHunks || got[0].Hunks[maxPatchHunks-1] != (Hunk{maxPatchHunks - 1, 0, 2*maxPatchHunks - 1, 1}) {
		t.Fatal(err)
	}
	_, err = ParsePatch([]byte("--- a/x\n+++ b/x\n" + hunk(maxPatchHunks/2) + hunk(maxPatchHunks/2+1)))
	wantErr(t, err, ErrTooLarge, "200000 hunks")
	_, err = ParsePatch([]byte("--- a/x\n+++ b/x\n" + hunk(maxPatchHunks) + "@@ -1 +1 @@\n-a\n+b\n"))
	wantErr(t, err, ErrTooLarge, "200000 hunks")
}
