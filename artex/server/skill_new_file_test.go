package server

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// "New file" sends create=true. A name that is already taken must be refused and
// must not empty the existing file; saving in the editor still overwrites.
func TestFSWriteFileCreateKeepsExistingFile(t *testing.T) {
	root := t.TempDir()
	skillMD := filepath.Join(root, "demo", "SKILL.md")
	if err := os.MkdirAll(filepath.Dir(skillMD), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(skillMD, []byte("ORIGINAL"), 0o644); err != nil {
		t.Fatal(err)
	}
	s := &Server{skillDir: root}
	for _, tc := range []struct {
		name, file, content string
		create              bool
		status              int
		want                string
	}{
		{"create on an existing file", "SKILL.md", "", true, http.StatusConflict, "ORIGINAL"},
		{"create a new file", "scripts/run.sh", "", true, http.StatusOK, ""},
		{"save the new file", "scripts/run.sh", "echo ok", false, http.StatusOK, "echo ok"},
		{"create again after saving", "scripts/run.sh", "", true, http.StatusConflict, "echo ok"},
		{"create with content", "SKILL.md", "CONTENT", true, http.StatusBadRequest, "ORIGINAL"},
		{"save an existing file", "SKILL.md", "EDITED", false, http.StatusOK, "EDITED"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rr := httptest.NewRecorder()
			s.fsWriteFile(rr, skillReq(http.MethodPut, "demo", tc.file, map[string]any{"content": tc.content, "create": tc.create}))
			if rr.Code != tc.status {
				t.Fatalf("status = %d (%s), want %d", rr.Code, rr.Body, tc.status)
			}
			got, err := os.ReadFile(filepath.Join(root, "demo", tc.file))
			if err != nil {
				t.Fatal(err)
			}
			if string(got) != tc.want {
				t.Fatalf("content = %q, want %q", got, tc.want)
			}
		})
	}
}

// A regular file cannot hold other files. That is a conflict with what exists, not
// a server failure.
func TestFSCreateUnderFileConflicts(t *testing.T) {
	root := t.TempDir()
	skillMD := filepath.Join(root, "demo", "SKILL.md")
	if err := os.MkdirAll(filepath.Dir(skillMD), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(skillMD, []byte("ORIGINAL"), 0o644); err != nil {
		t.Fatal(err)
	}
	s := &Server{skillDir: root}
	check := func(name string, h http.HandlerFunc, req *http.Request) {
		t.Run(name, func(t *testing.T) {
			rr := httptest.NewRecorder()
			h(rr, req)
			if rr.Code != http.StatusConflict {
				t.Errorf("status = %d (%s), want 409", rr.Code, rr.Body)
			}
			if got, err := os.ReadFile(skillMD); err != nil || string(got) != "ORIGINAL" {
				t.Errorf("SKILL.md = %q, %v, want it unchanged", got, err)
			}
		})
	}
	for _, file := range []string{"SKILL.md/note.txt", "SKILL.md/a/b.txt"} {
		check("create "+file, s.fsWriteFile, skillReq(http.MethodPut, "demo", file, map[string]any{"create": true}))
		check("save "+file, s.fsWriteFile, skillReq(http.MethodPut, "demo", file, map[string]any{"content": "x"}))
	}
	for _, dir := range []string{"SKILL.md", "SKILL.md/a", "SKILL.md/a/b"} {
		check("folder "+dir, s.fsCreateDir, skillReq(http.MethodPost, "demo", "", map[string]any{"path": dir}))
	}
}

func TestFSCreateKeepsServerErrorForIOFailure(t *testing.T) {
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("needs a folder this user cannot write to")
	}
	root := t.TempDir()
	locked := filepath.Join(root, "demo", "locked")
	if err := os.MkdirAll(locked, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(locked, 0o555); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(locked, 0o755) })
	s := &Server{skillDir: root}
	for _, file := range []string{"locked/note.txt", "locked/a/b.txt"} {
		for _, create := range []bool{true, false} {
			rr := httptest.NewRecorder()
			s.fsWriteFile(rr, skillReq(http.MethodPut, "demo", file, map[string]any{"create": create}))
			if rr.Code != http.StatusInternalServerError {
				t.Errorf("%s create=%v: status = %d (%s), want 500", file, create, rr.Code, rr.Body)
			}
		}
	}
}

// The web app encodes each segment of a file name. The routes must see the plain
// name again, and a character that skill paths do not allow must be refused, not cut.
func TestSkillFileRoutesDecodeNames(t *testing.T) {
	root := t.TempDir()
	skill := filepath.Join(root, "demo")
	if err := os.Mkdir(skill, 0o755); err != nil {
		t.Fatal(err)
	}
	s := &Server{skillDir: root, jwtKey: []byte("0123456789abcdef0123456789abcdef")}
	tok, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatal(err)
	}
	h := s.Handler()
	do := func(method, file, body string) *httptest.ResponseRecorder {
		segs := strings.Split(file, "/")
		for i := range segs {
			segs[i] = url.PathEscape(segs[i])
		}
		req := httptest.NewRequest(method, "/api/skills/demo/files/"+strings.Join(segs, "/"), strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+tok)
		rr := httptest.NewRecorder()
		h.ServeHTTP(rr, req)
		return rr
	}
	const create, save = `{"content":"","create":true}`, `{"content":"saved"}`

	for _, file := range []string{"a b+c & d.txt", "\u7b14\u8bb0/\u00e9t\u00e9 1.md"} {
		for _, step := range []struct{ method, body string }{
			{http.MethodPut, create}, {http.MethodPut, save}, {http.MethodGet, ""},
		} {
			rr := do(step.method, file, step.body)
			if rr.Code != http.StatusOK {
				t.Fatalf("%s %q %s: status = %d (%s), want 200", step.method, file, step.body, rr.Code, rr.Body)
			}
			if step.method == http.MethodGet && !strings.Contains(rr.Body.String(), "saved") {
				t.Errorf("read %q = %s, want the saved text", file, rr.Body)
			}
		}
		if got, err := os.ReadFile(filepath.Join(skill, file)); err != nil || string(got) != "saved" {
			t.Errorf("%q on disk = %q, %v, want the saved text", file, got, err)
		}
		if rr := do(http.MethodDelete, file, ""); rr.Code != http.StatusOK {
			t.Errorf("delete %q: status = %d (%s), want 200", file, rr.Code, rr.Body)
		}
		if _, err := os.Stat(filepath.Join(skill, file)); !os.IsNotExist(err) {
			t.Errorf("%q still exists after delete: %v", file, err)
		}
	}

	short := filepath.Join(skill, "invoice")
	if err := os.WriteFile(short, []byte("ORIGINAL"), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, file := range []string{"invoice#1.txt", "invoice?1.txt", "invoice%1.txt"} {
		for _, step := range []struct{ method, body string }{
			{http.MethodPut, create}, {http.MethodPut, save}, {http.MethodGet, ""}, {http.MethodDelete, ""},
		} {
			rr := do(step.method, file, step.body)
			if rr.Code != http.StatusBadRequest || !strings.Contains(rr.Body.String(), "illegal character") {
				t.Errorf("%s %q %s: status = %d (%s), want 400", step.method, file, step.body, rr.Code, rr.Body)
			}
		}
	}
	if got, err := os.ReadFile(short); err != nil || string(got) != "ORIGINAL" {
		t.Errorf("invoice = %q, %v, want it unchanged", got, err)
	}
}
