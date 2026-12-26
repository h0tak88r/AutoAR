package api

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/h0tak88r/AutoAR/internal/db"
	"github.com/h0tak88r/AutoAR/internal/utils"
)

// scanWithURLs is a finished URL scan as the collector leaves it, with n pages, one script
// and one address that signs in.
func scanWithURLs(t *testing.T, id string, n int) {
	t.Helper()
	if err := db.CreateScan(&db.ScanRecord{ScanID: id, ScanType: "urls", Target: "example.com", Status: "completed", StartedAt: time.Now(), LastUpdate: time.Now()}); err != nil {
		t.Fatal(err)
	}
	urls := []string{"https://example.com/app.js", "https://example.com/cb?access_token=s3cretvalue123"}
	for i := range n {
		urls = append(urls, fmt.Sprintf("https://example.com/page/%d", i))
	}
	if err := utils.WriteLinesAsJSON(id, "example.com", "urls", "urls.json", urls); err != nil {
		t.Fatal(err)
	}
}

func TestMCPScanResultsOfURLScan(t *testing.T) {
	t.Chdir(t.TempDir())
	r, adminTok := mcpTestSetup(t)
	_, memberTok := mcpMemberIssue(t, "scans")
	admin, member := mcpCaller(t, r, adminTok), mcpCaller(t, r, memberTok)
	scanWithURLs(t, "urls-1", 298)

	type rows struct {
		Total    int `json:"total_hits"`
		Next     int `json:"next_offset"`
		Returned []struct{ Host, Module, File string }
	}
	first := mcpDecode[rows](t, admin, "scan_results", map[string]any{"scan_id": "urls-1"})
	if first.Total != fileIngestRowCap || len(first.Returned) != 20 || first.Next != 20 || first.Returned[0].Host != "https://example.com/app.js" || first.Returned[0].File != "urls.json" {
		t.Fatalf("rows of a URL scan = %+v", first)
	}
	second := mcpDecode[rows](t, admin, "scan_results", map[string]any{"scan_id": "urls-1", "offset": first.Next, "limit": 100})
	if len(second.Returned) != 100 || second.Next != 120 || second.Returned[0].Host != "https://example.com/page/18" {
		t.Errorf("the second part = %+v", second)
	}
	last := mcpDecode[rows](t, admin, "scan_results", map[string]any{"scan_id": "urls-1", "offset": fileIngestRowCap - 5})
	if len(last.Returned) != 5 || last.Next != 0 {
		t.Errorf("the last part = %+v", last)
	}

	// The rows stop at 250 of a file; the URLs do not.
	type urls struct {
		Total int
		Next  int `json:"next_offset"`
		URLs  []URLEntry
	}
	all := mcpDecode[urls](t, member, "scan_results", map[string]any{"scan_id": "urls-1", "what": "urls", "limit": 5000})
	if all.Total != 300 || len(all.URLs) != 300 || all.Next != 0 {
		t.Errorf("urls: total %d, %d here, next %d", all.Total, len(all.URLs), all.Next)
	}
	js := mcpDecode[urls](t, member, "scan_results", map[string]any{"scan_id": "urls-1", "what": "urls", "type": "js"})
	if js.Total != 1 || js.URLs[0].URL != "https://example.com/app.js" {
		t.Errorf("js urls = %+v", js)
	}
	for _, what := range []string{"rows", "urls", "file"} {
		args := map[string]any{"scan_id": "urls-1", "what": what, "file": "urls.json", "q": "access_token"}
		if text, isErr := member("scan_results", args); isErr || strings.Contains(text, "s3cretvalue123") || !strings.Contains(text, "access_token=") {
			t.Errorf("%s shows a member a token: %s", what, text)
		}
		if text, _ := admin("scan_results", args); !strings.Contains(text, "s3cretvalue123") {
			t.Errorf("%s hides it from the admin too", what)
		}
	}
}

func TestMCPScanFiles(t *testing.T) {
	t.Chdir(t.TempDir())
	r, adminTok := mcpTestSetup(t)
	_, memberTok := mcpMemberIssue(t, "files")
	admin, member := mcpCaller(t, r, adminTok), mcpCaller(t, r, memberTok)
	scanWithURLs(t, "files-1", 3)
	dir := utils.GetScanResultsDir("files-1")
	write := func(name, text string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(filepath.Join(dir, name)), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, name), []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	var notes strings.Builder
	for i := range 3000 {
		fmt.Fprintf(&notes, "line %04d of a long file é\n", i)
	}
	notes.WriteString(`{"password": "hunter2hunter2"}` + "\n")
	write("notes.md", notes.String())
	write("one-line.md", strings.Repeat("é", 30001))
	write("shot.md", "a\x00b")
	write("phase-logs/urls.jsonl", `{"timestamp":"2026-12-24T10:00:00Z","level":"info","message":"collected 5 urls"}`+"\n"+`{"timestamp":"2026-12-24T10:00:01Z","level":"info","message":"done"}`+"\n")

	files := mcpDecode[struct {
		Total int
		Files []map[string]any
	}](t, member, "scan_results", map[string]any{"scan_id": "files-1", "what": "files"})
	names := mcpJSON(files.Files)
	if files.Total != len(files.Files) || files.Files[0]["file_name"] != "urls.json" || !strings.Contains(names, "notes.md") || strings.Contains(names, "local_path") {
		t.Errorf("files = %s", names)
	}
	for _, f := range files.Files {
		if text, isErr := member("scan_results", map[string]any{"scan_id": "files-1", "what": "file", "file": f["file_name"]}); isErr && f["file_name"] != "shot.md" {
			t.Errorf("%v is listed, but: %s", f["file_name"], text)
		}
	}

	type part struct {
		Text   string
		Size   int
		Offset int
		Next   int `json:"next_offset"`
		Left   int
	}
	read := func(call func(string, map[string]any) (string, bool), name string) (string, int) {
		t.Helper()
		text, parts := "", 0
		for offset := 0; ; parts++ {
			p := mcpDecode[part](t, call, "scan_results", map[string]any{"scan_id": "files-1", "what": "file", "file": name, "offset": offset})
			text += p.Text
			if len(p.Text) > mcpFilePart || p.Left != 0 && p.Left != p.Size-p.Next || parts > 9 {
				t.Fatalf("%s at %d: %d bytes, next %d, left %d", name, offset, len(p.Text), p.Next, p.Left)
			}
			if p.Next == 0 {
				return text, parts + 1
			}
			if name == "notes.md" && !strings.HasSuffix(p.Text, "\n") {
				t.Errorf("a part of %s ends within a line", name)
			}
			offset = p.Next
		}
	}
	if text, parts := read(admin, "notes.md"); text != notes.String() || parts != 3 {
		t.Errorf("notes.md came back in %d parts with %d bytes, want 3 with %d", parts, len(text), notes.Len())
	}
	if text, parts := read(admin, "one-line.md"); text != strings.Repeat("é", 30001) || parts != 2 {
		t.Errorf("one-line.md came back in %d parts with %d bytes", parts, len(text))
	}
	if text, _ := read(member, "notes.md"); !strings.Contains(text, "line 2999") || strings.Contains(text, "hunter2") {
		t.Errorf("a member read the password, or not the whole file (%d bytes)", len(text))
	}
	// A part that starts within the password shows no rest of it.
	for offset := notes.Len() - 25; offset < notes.Len(); offset += 3 {
		text, _ := member("scan_results", map[string]any{"scan_id": "files-1", "what": "file", "file": "notes.md", "offset": offset})
		if strings.Contains(text, "ter2") {
			t.Fatalf("offset %d: %s", offset, text)
		}
	}
	// An odd byte in the file changes nothing about that.
	write("answer.md", "caf\xe9\n"+`{"password": "hunter2hunter2"}`+"\n")
	if text, _ := read(member, "answer.md"); !strings.HasPrefix(text, "caf") || strings.Contains(text, "hunter2") {
		t.Errorf("a file that is not all UTF-8 shows a member: %s", text)
	}
	// Gone from the disk, it is read from the database.
	if err := os.Remove(filepath.Join(dir, "urls.json")); err != nil {
		t.Fatal(err)
	}
	for _, call := range []func(string, map[string]any) (string, bool){admin, member} {
		if text, _ := read(call, "urls.json"); !strings.Contains(text, "https://example.com/page/2") {
			t.Errorf("urls.json from the database: %s", text)
		}
	}
	for name, want := range map[string]string{"": "file is required", "missing.md": "no file missing.md", "../../secret.md": "no file", "shot.md": "is no text"} {
		if text, isErr := admin("scan_results", map[string]any{"scan_id": "files-1", "what": "file", "file": name}); !isErr || !strings.Contains(text, want) {
			t.Errorf("file %q: %s", name, text)
		}
	}

	if text, isErr := member("scan_results", map[string]any{"scan_id": "files-1", "what": "logs", "module": "urls", "offset": 1}); isErr || !strings.Contains(text, "10:00:01 info done") || strings.Contains(text, "collected") {
		t.Errorf("logs: %s", text)
	}
	if text, isErr := member("scan_results", map[string]any{"scan_id": "files-1", "what": "manifest"}); isErr || !strings.Contains(text, `"scan_type": "urls"`) {
		t.Errorf("manifest: %s", text)
	}
	if text, isErr := member("scan_results", map[string]any{"scan_id": "files-1", "what": "assets"}); isErr || !strings.Contains(text, `"assets"`) {
		t.Errorf("assets: %s", text)
	}
	if text, isErr := admin("scan_results", map[string]any{"scan_id": "files-1", "what": "all"}); !isErr {
		t.Errorf("an unknown what: %s", text)
	}
}

// An admin's private scan does not exist for a member, whatever is asked of it.
func TestMCPScanResultsHidePrivateScan(t *testing.T) {
	t.Chdir(t.TempDir())
	r, adminTok := mcpTestSetup(t)
	_, memberTok := mcpMemberIssue(t, "outsider")
	admin, member := mcpCaller(t, r, adminTok), mcpCaller(t, r, memberTok)
	scanWithURLs(t, "private-1", 3)
	if err := db.SetScanPrivate("private-1", "admin", true); err != nil {
		t.Fatal(err)
	}
	for _, what := range []string{"", "rows", "files", "file", "urls", "assets", "manifest", "logs"} {
		args := map[string]any{"scan_id": "private-1", "what": what, "file": "urls.json"}
		private, isErr := member("scan_results", args)
		if !isErr || private != "error: scan not found" {
			t.Errorf("%q answers a member: %s", what, private)
		}
		if text, isErr := admin("scan_results", args); isErr {
			t.Errorf("%q answers the admin: %s", what, text)
		}
	}
}
