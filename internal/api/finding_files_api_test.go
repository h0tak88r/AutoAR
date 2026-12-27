package api

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"math/rand"
	"mime"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gin-gonic/gin"

	"github.com/h0tak88r/AutoAR/internal/db"
	"github.com/h0tak88r/AutoAR/internal/db/dbtest"
	"github.com/h0tak88r/AutoAR/internal/utils"
)

type findingFilesTest struct {
	memberPagesEnv
	r              *gin.Engine
	id, private    int64
	mcpAdmin, mcpM string
}

func newFindingFilesTest(t *testing.T) *findingFilesTest {
	t.Helper()
	x := &findingFilesTest{memberPagesEnv: newMemberPagesEnv(t)}
	x.r = SetupAPI()
	t.Setenv("TMPDIR", t.TempDir()) // shows what an upload leaves behind
	shared := &db.Finding{Title: "IDOR in /api/invoices", Host: "app.example.com"}
	private := &db.Finding{Title: "Private bug", Host: "app.example.com", ScanID: "scan-private"}
	for _, f := range []*db.Finding{shared, private} {
		if err := db.CreateFinding(f); err != nil {
			t.Fatal(err)
		}
	}
	x.id, x.private = shared.ID, private.ID
	if err := db.SetScanPrivate("scan-private", "adm", true); err != nil {
		t.Fatal(err)
	}
	x.mcpAdmin = "mcp_test_token_123"
	if err := db.SetSetting("mcp_token", x.mcpAdmin); err != nil {
		t.Fatal(err)
	}
	_, x.mcpM = mcpMemberIssue(t, "mia")
	uploadTicketMu.Lock()
	clear(uploadTickets)
	uploadTicketMu.Unlock()
	return x
}

// path is /api/findings/<id>/files and what follows.
func (x *findingFilesTest) path(rest ...any) string {
	return fmt.Sprintf("/api/findings/%d/files%s", x.id, fmt.Sprint(rest...))
}

// send uploads a form with one part and returns the answer. Without a body length, as a
// browser would give one, when length is false.
func (x *findingFilesTest) send(path, token, part, name string, content io.Reader, length bool) *httptest.ResponseRecorder {
	x.t.Helper()
	var head bytes.Buffer
	form := multipart.NewWriter(&head)
	if _, err := form.CreateFormFile(part, name); err != nil {
		x.t.Fatal(err)
	}
	start := head.Len()
	if err := form.Close(); err != nil {
		x.t.Fatal(err)
	}
	var body io.Reader = io.MultiReader(bytes.NewReader(head.Bytes()[:start]), content, bytes.NewReader(head.Bytes()[start:]))
	if length {
		all, err := io.ReadAll(body)
		if err != nil {
			x.t.Fatal(err)
		}
		body = bytes.NewReader(all)
	}
	rq := httptest.NewRequest(http.MethodPost, path, body)
	rq.Header.Set("Content-Type", form.FormDataContentType())
	if token != "" {
		rq.Header.Set("Authorization", "Bearer "+token)
	}
	w := httptest.NewRecorder()
	x.r.ServeHTTP(w, rq)
	return w
}

func (x *findingFilesTest) add(token, name, content string) db.FindingFile {
	x.t.Helper()
	w := x.send(x.path(), token, "file", name, strings.NewReader(content), true)
	if w.Code != http.StatusCreated {
		x.t.Fatalf("add %s = %d %s", name, w.Code, w.Body)
	}
	var out struct{ File db.FindingFile }
	decodeJSON(x.t, w.Body.Bytes(), &out)
	return out.File
}

func (x *findingFilesTest) list(token string) []db.FindingFile {
	x.t.Helper()
	w := req(x.t, x.r, http.MethodGet, x.path(), token, nil)
	if w.Code != http.StatusOK {
		x.t.Fatalf("list = %d %s", w.Code, w.Body)
	}
	var out struct{ Files []db.FindingFile }
	decodeJSON(x.t, w.Body.Bytes(), &out)
	return out.Files
}

// nothingLeft fails when an upload left a temporary file.
func (x *findingFilesTest) nothingLeft() {
	x.t.Helper()
	if left, err := os.ReadDir(os.TempDir()); err != nil || len(left) != 0 {
		x.t.Errorf("temporary files are left: %v, %v", left, err)
	}
}

func (x *findingFilesTest) audited(want string) {
	x.t.Helper()
	events, err := db.ListAuditEvents(100, "", "")
	if err != nil {
		x.t.Fatal(err)
	}
	var got []string
	for i := len(events) - 1; i >= 0; i-- {
		if e := events[i]; strings.HasPrefix(e.Action, "finding.file") {
			got = append(got, e.Actor+" "+e.Action+" "+e.Target+" "+e.Detail)
		}
	}
	if s := strings.Join(got, "\n"); s != want {
		x.t.Errorf("audit log:\n%s\nwant\n%s", s, want)
	}
}

const testPNG = "\x89PNG\r\n\x1a\n and so on"

func TestFindingFilesAPI(t *testing.T) {
	x := newFindingFilesTest(t)
	if w := req(t, x.r, http.MethodGet, x.path(), x.member, nil); w.Code != http.StatusOK || w.Body.String() != `{"files":[]}` {
		t.Errorf("no files = %d %s", w.Code, w.Body)
	}
	random := make([]byte, 9<<20) // three parts in the store
	rand.New(rand.NewSource(5)).Read(random)
	poc := x.add(x.admin, "poc.png", testPNG)
	big := x.add(x.member, "C:\\shots\\all of it.bin", string(random))
	if poc.ID == 0 || poc.Name != "poc.png" || poc.Type != "image/png" || poc.Size != int64(len(testPNG)) || poc.Author != "adm" || time.Now().Unix()-poc.CreatedAt > 60 {
		t.Errorf("poc = %+v", poc)
	}
	if big.Name != "all of it.bin" || big.Type != "application/octet-stream" || big.Author != "mbr" {
		t.Errorf("big = %+v", big)
	}
	if list := x.list(x.member); len(list) != 2 || list[0] != poc || list[1] != big {
		t.Errorf("list = %+v", list)
	}
	for _, who := range []string{x.admin, x.member} {
		if w := req(t, x.r, http.MethodGet, x.path("/", big.ID), who, nil); w.Code != http.StatusOK || !bytes.Equal(w.Body.Bytes(), random) {
			t.Errorf("big came back with %d, %d bytes", w.Code, w.Body.Len())
		}
	}
	x.nothingLeft()

	// Another finding, one that is not there, and one that a member does not see.
	other := func(id int64, rest string) string { return fmt.Sprintf("/api/findings/%d/files%s", id, rest) }
	one := fmt.Sprintf("/%d", poc.ID)
	for _, c := range []struct {
		method, path, who string
		want              int
	}{
		{"GET", other(x.private, one), x.admin, 404},
		{"DELETE", other(x.private, one), x.admin, 404},
		{"GET", other(x.private, ""), x.admin, 200},
		{"GET", other(x.private, ""), x.member, 404},
		{"GET", other(999, ""), x.admin, 404},
		{"GET", other(999, one), x.admin, 404},
		{"GET", x.path("/999"), x.admin, 404},
		{"GET", x.path("/x"), x.admin, 400},
		{"DELETE", x.path("/999"), x.admin, 404},
		{"GET", x.path(), "", 401},
		{"GET", x.path(one), "", 401},
		{"DELETE", x.path(one), "", 401},
	} {
		if w := req(t, x.r, c.method, c.path, c.who, nil); w.Code != c.want {
			t.Errorf("%s %s = %d %s, want %d", c.method, c.path, w.Code, w.Body, c.want)
		}
	}
	for path, want := range map[string]int{other(999, ""): 404, other(x.private, ""): 404} {
		if w := x.send(path, x.member, "file", "a.txt", strings.NewReader("a"), true); w.Code != want {
			t.Errorf("add to %s = %d, want %d", path, w.Code, want)
		}
	}
	if w := x.send(x.path(), "", "file", "a.txt", strings.NewReader("a"), true); w.Code != http.StatusUnauthorized {
		t.Errorf("add without a sign-in = %d", w.Code)
	}

	if w := req(t, x.r, http.MethodDelete, x.path(one), x.member, nil); w.Code != http.StatusOK || w.Body.String() != `{"ok":true}` {
		t.Errorf("delete = %d %s", w.Code, w.Body)
	}
	if w := req(t, x.r, http.MethodGet, x.path(one), x.member, nil); w.Code != http.StatusNotFound {
		t.Errorf("a deleted file = %d", w.Code)
	}
	x.audited(fmt.Sprintf(`adm finding.file IDOR in /api/invoices #%d poc.png
mbr finding.file IDOR in /api/invoices #%d all of it.bin
mbr finding.file_delete IDOR in /api/invoices #%d/%d poc.png`, x.id, x.id, x.id, poc.ID))

	// The finding goes, and its files with it.
	if w := req(t, x.r, http.MethodPost, "/api/findings/bulk-delete", x.admin, map[string]any{"ids": []int64{x.id}}); w.Code != http.StatusOK {
		t.Fatalf("delete the finding = %d %s", w.Code, w.Body)
	}
	if n := storedFiles(t); n != 0 {
		t.Errorf("%d files are stored after the finding went", n)
	}
}

func storedFiles(t *testing.T) (n int) {
	t.Helper()
	if err := dbtest.SQL(t).QueryRow(`SELECT COUNT(*) FROM scan_files`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// The type is what the content is. Only pictures and videos are shown, and nothing runs.
func TestFindingFileHeaders(t *testing.T) {
	x := newFindingFilesTest(t)
	const down = "application/octet-stream"
	for _, c := range []struct{ name, content, kind, sent, how string }{
		{"poc.png", testPNG, "image/png", "image/png", "inline"},
		{"no-ending", "\xff\xd8\xff\xe0 JFIF", "image/jpeg", "image/jpeg", "inline"},
		{"a.gif", "GIF89a and so on", "image/gif", "image/gif", "inline"},
		{"a.webp", "RIFF\x10\x00\x00\x00WEBPVP8 and so on", "image/webp", "image/webp", "inline"},
		{"a.mp4", "\x00\x00\x00\x18ftypmp42\x00\x00\x00\x00mp42isom", "video/mp4", "video/mp4", "inline"},
		{"a.webm", "\x1a\x45\xdf\xa3 and so on", "video/webm", "video/webm", "inline"},
		{"x.png", "<!DOCTYPE html><script>alert(1)</script>", "text/html", down, "attachment"},
		{"picture.svg", `<svg xmlns="http://www.w3.org/2000/svg" onload="alert(1)"/>`, "text/plain", down, "attachment"},
		{"xml.svg", `<?xml version="1.0"?><svg xmlns="http://www.w3.org/2000/svg"/>`, "text/xml", down, "attachment"},
		{"a.pdf", "%PDF-1.7 and so on", "application/pdf", down, "attachment"},
		{"لقطة.txt", "text", "text/plain", down, "attachment"},
	} {
		f := x.add(x.member, c.name, c.content)
		if f.Type != c.kind {
			t.Errorf("%s is %q, want %q", c.name, f.Type, c.kind)
		}
		for query, how := range map[string]string{"": c.how, "?download=1": "attachment"} {
			w := req(t, x.r, http.MethodGet, x.path("/", f.ID, query), x.member, nil)
			h := w.Result().Header
			gotHow, params, err := mime.ParseMediaType(h.Get("Content-Disposition"))
			if err != nil || gotHow != how || params["filename"] != c.name {
				t.Errorf("%s%s: Content-Disposition is %q, %v", c.name, query, h.Get("Content-Disposition"), err)
			}
			if w.Code != http.StatusOK || w.Body.String() != c.content {
				t.Errorf("%s%s = %d %q", c.name, query, w.Code, w.Body)
			}
			for name, want := range map[string]string{
				"Content-Type": c.sent, "Content-Length": fmt.Sprint(len(c.content)), "X-Content-Type-Options": "nosniff",
				"Content-Security-Policy": "default-src 'none'; sandbox", "Cache-Control": "private, max-age=3600",
			} {
				if got := h[name]; len(got) != 1 || got[0] != want {
					t.Errorf("%s%s: %s is %q, want %q", c.name, query, name, got, want)
				}
			}
		}
	}
	if f := x.add(x.member, "../a\"b';\r\nx.txt", "text"); f.Name != "ab;%0D%0Ax.txt" { // a form sends the line break so
		t.Errorf("name = %q", f.Name)
	}
}

func TestFindingFileUploadsThatAreRefused(t *testing.T) {
	x := newFindingFilesTest(t)
	refused := func(w *httptest.ResponseRecorder, want int, says string) {
		t.Helper()
		var out struct{ Error string }
		_ = json.Unmarshal(w.Body.Bytes(), &out)
		if w.Code != want || !strings.Contains(out.Error, says) {
			t.Errorf("got %d %s, want %d and %q", w.Code, w.Body, want, says)
		}
		x.nothingLeft()
	}
	refused(x.send(x.path(), x.admin, "file", "a.txt", strings.NewReader(""), true), 400, "empty")
	refused(x.send(x.path(), x.admin, "document", "a.txt", strings.NewReader("a"), true), 400, `named "file"`)
	refused(req(t, x.r, http.MethodPost, x.path(), x.admin, map[string]string{"file": "a"}), 400, "multipart/form-data")
	refused(x.send(x.path(), x.admin, "file", "a.txt", io.MultiReader(strings.NewReader("a"), brokenUpload{}), false), 400, "broke off")
	refused(x.send(x.path(), x.admin, "file", "a.txt", io.LimitReader(endless{}, db.MaxFindingFile+1), false), 413, "100 MB")
	refused(x.send(x.path(), x.admin, "file", "a.txt", io.LimitReader(endless{}, db.MaxFindingFile+2<<20), false), 413, "100 MB")
	rq := httptest.NewRequest(http.MethodPost, x.path(), strings.NewReader("--x"))
	rq.Header.Set("Content-Type", "multipart/form-data; boundary=x")
	rq.Header.Set("Authorization", "Bearer "+x.admin)
	rq.ContentLength = db.MaxFindingFile + 2<<20
	w := httptest.NewRecorder()
	x.r.ServeHTTP(w, rq)
	refused(w, 413, "100 MB")
	if list := x.list(x.admin); len(list) != 0 || storedFiles(t) != 0 {
		t.Errorf("a refused file is kept: %+v", list)
	}

	for i := range db.MaxFindingFiles {
		x.add(x.admin, fmt.Sprintf("%d.txt", i), fmt.Sprint(i))
	}
	refused(x.send(x.path(), x.admin, "file", "one-more.txt", strings.NewReader("a"), true), 409, "at most 50 files")
	if list := x.list(x.admin); len(list) != db.MaxFindingFiles || list[0].Name != "0.txt" || list[49].Name != "49.txt" {
		t.Errorf("%d files", len(list))
	}
}

type brokenUpload struct{}

func (brokenUpload) Read([]byte) (int, error) { return 0, io.ErrUnexpectedEOF }

// The largest file there may be goes in and comes out.
func TestLargestFindingFile(t *testing.T) {
	x := newFindingFilesTest(t)
	w := x.send(x.path(), x.admin, "file", "largest.bin", io.LimitReader(endless{}, db.MaxFindingFile), false)
	if w.Code != http.StatusCreated {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	file := x.list(x.admin)[0]
	if w := req(t, x.r, http.MethodGet, x.path("/", file.ID), x.admin, nil); file.Size != db.MaxFindingFile || w.Body.Len() != db.MaxFindingFile {
		t.Errorf("%d bytes are stored, %d came back", file.Size, w.Body.Len())
	}
	x.nothingLeft()
}

// "Clear all" takes the scans with their files, and leaves what a finding has.
func TestClearAllScansLeavesTheFilesOfFindings(t *testing.T) {
	x := newFindingFilesTest(t)
	withFakeScanDelete(t, scanDeleteFn, scanDeleteActive) // the real ones: only to forget the job afterwards
	for id, body := range map[string]string{"scan-a": "in both", "scan-b": "only the scan's"} {
		if err := db.CreateScan(&db.ScanRecord{ScanID: id, Target: "example.com", ScanType: "subdomain_run", Status: "completed"}); err != nil {
			t.Fatal(err)
		}
		if err := utils.WriteTextToScanDir(id, "urls.txt", []byte(body)); err != nil {
			t.Fatal(err)
		}
	}
	file := x.add(x.admin, "urls.txt", "in both")
	if n := storedFiles(t); n != 2 {
		t.Fatalf("%d files are stored, want 2", n)
	}
	if w := req(t, x.r, http.MethodPost, "/api/scans/clear-all", x.admin, map[string]any{}); w.Code != http.StatusAccepted {
		t.Fatalf("clear all = %d %s", w.Code, w.Body)
	}
	if job := waitScanDeleteIdle(t); job == nil || job.Deleted != 2 {
		t.Fatalf("job = %+v", job)
	}
	if w := req(t, x.r, http.MethodGet, x.path("/", file.ID), x.admin, nil); w.Body.String() != "in both" {
		t.Errorf("the finding's file = %d %q", w.Code, w.Body)
	}
	if n := storedFiles(t); n != 1 {
		t.Errorf("%d files are stored, want 1", n)
	}
}

// call runs finding_files with a token and returns the answer.
func (x *findingFilesTest) call(token string, args map[string]any) (text string, failed bool) {
	x.t.Helper()
	if args["finding_id"] == nil {
		args["finding_id"] = x.id
	}
	_, out := mcpCall(x.t, x.r, token, "tools/call", map[string]any{"name": "finding_files", "arguments": args}, 1)
	return mcpRPCText(x.t, out)
}

func TestMCPFindingFiles(t *testing.T) {
	x := newFindingFilesTest(t)
	type answer struct {
		File  db.FindingFile
		Files []db.FindingFile
		Text  string
		Left  int64
		Page  string
	}
	page := fmt.Sprintf("http://example.com/findings/%d", x.id) // httptest's host
	for _, who := range []struct{ token, actor string }{{x.mcpAdmin, "mcp-admin"}, {x.mcpM, "mcp-member:mia"}} {
		ask := func(args map[string]any) (a answer) {
			t.Helper()
			text, failed := x.call(who.token, args)
			if failed {
				t.Fatalf("%s: %v: %s", who.actor, args, text)
			}
			decodeJSON(t, []byte(text), &a)
			return a
		}
		note := ask(map[string]any{"action": "add", "name": "dir/note.txt", "text": " line 1\nline 2\n"}).File
		shot := ask(map[string]any{"action": "add", "name": "shot.png", "base64": "data:image/png;base64," + base64.StdEncoding.EncodeToString([]byte(testPNG))}).File
		if note.Name != "note.txt" || note.Author != who.actor || shot.Type != "image/png" || shot.Size != int64(len(testPNG)) {
			t.Errorf("added %+v and %+v", note, shot)
		}
		if a := ask(map[string]any{"action": "list"}); len(a.Files) != 2 || a.Files[0] != note || a.Files[1] != shot || a.Page != page {
			t.Errorf("list = %+v", a)
		}
		if a := ask(map[string]any{"action": "get", "id": note.ID}); a.Text != " line 1\nline 2\n" || a.Left != 0 || a.File != note || a.Page != page {
			t.Errorf("get the note = %+v", a)
		}
		if a := ask(map[string]any{"action": "get", "id": shot.ID}); a.Text != "" || a.File != shot || a.Page != page {
			t.Errorf("get the picture = %+v", a)
		}
		long := x.add(x.admin, "long.txt", strings.Repeat("a line\n", 10_000))
		if a := ask(map[string]any{"action": "get", "id": long.ID}); len(a.Text) == 0 || len(a.Text) > mcpFilePart || int64(len(a.Text))+a.Left != long.Size || !strings.HasSuffix(a.Text, "\n") {
			t.Errorf("get the long one = %d bytes and %d left", len(a.Text), a.Left)
		}

		// get_finding says which files there are.
		_, out := mcpCall(t, x.r, who.token, "tools/call", map[string]any{"name": "get_finding", "arguments": map[string]any{"id": x.id}}, 1)
		text, _ := mcpRPCText(t, out)
		var f struct{ Files []map[string]any }
		decodeJSON(t, []byte(text[strings.Index(text, "{"):]), &f)
		if len(f.Files) != 3 || len(f.Files[0]) != 4 || f.Files[1]["name"] != "shot.png" || f.Files[1]["type"] != "image/png" || f.Files[1]["size"] != float64(shot.Size) || f.Files[1]["id"] != float64(shot.ID) {
			t.Errorf("get_finding has the files %v", f.Files)
		}

		for _, c := range []struct {
			args map[string]any
			says string
		}{
			{map[string]any{"action": "delete", "id": note.ID}, "note.txt, once more in confirm"},
			{map[string]any{"action": "delete", "id": note.ID, "confirm": "shot.png"}, "once more in confirm"},
			{map[string]any{"action": "delete", "id": 999, "confirm": "note.txt"}, "no such file"},
			{map[string]any{"action": "get", "id": 999}, "no such file"},
			{map[string]any{"action": "get"}, "no such file"},
			{map[string]any{"action": "get", "id": note.ID, "finding_id": 999}, "finding 999 not found"},
			{map[string]any{"action": "add", "text": "a"}, "name is required"},
			{map[string]any{"action": "add", "name": "a", "text": "a", "base64": "YQ=="}, "not both"},
			{map[string]any{"action": "add", "name": "a", "base64": "%%"}, "base64"},
			{map[string]any{"action": "add", "name": "a.har", "text": map[string]any{"log": map[string]any{}}}, "text must be a string"},
			{map[string]any{"action": "add", "name": "a.json", "base64": []any{1}}, "base64 must be a string"},
			{map[string]any{"action": "send"}, "list | get | add | delete"},
		} {
			if text, failed := x.call(who.token, c.args); !failed || !strings.Contains(text, c.says) {
				t.Errorf("%s: %v: %s", who.actor, c.args, text)
			}
		}
		// A name that was cut is said once more as list gives it.
		cut := x.add(x.admin, strings.Repeat("d", 149)+" and more", "a")
		for _, f := range []db.FindingFile{note, shot, long, cut} {
			if text, failed := x.call(who.token, map[string]any{"action": "delete", "id": f.ID, "confirm": f.Name}); failed {
				t.Error(text)
			}
		}
	}
	if list := x.list(x.admin); len(list) != 0 {
		t.Errorf("left: %+v", list)
	}

	// A private finding does not exist for a member's token.
	file, err := db.AddFindingFile(x.private, "adm", "secret.txt", db.ContentOf([]byte("private")))
	if err != nil {
		t.Fatal(err)
	}
	for _, action := range []string{"list", "get", "add", "delete"} {
		args := map[string]any{"action": action, "finding_id": x.private, "id": file.ID, "name": "a.txt", "confirm": "secret.txt"}
		if text, failed := x.call(x.mcpM, args); !failed || text != fmt.Sprintf("error: finding %d not found", x.private) {
			t.Errorf("a member's %s on a private finding: %s", action, text)
		}
	}
	if text, failed := x.call(x.mcpAdmin, map[string]any{"action": "get", "finding_id": x.private, "id": file.ID}); failed || !strings.Contains(text, "private") {
		t.Errorf("the admin's: %s", text)
	}
}

// A member's token reads a text without what only an admin sees.
func TestMCPFindingFileHidesFromMembers(t *testing.T) {
	x := newFindingFilesTest(t)
	key := "ghp_" + strings.Repeat("a1B2", 9) // built here: no real token
	file := x.add(x.admin, "run.log", "Authorization: Bearer "+key+"\nthe answer was 200\n")
	args := map[string]any{"action": "get", "id": file.ID}
	if text, failed := x.call(x.mcpAdmin, args); failed || !strings.Contains(text, key) {
		t.Errorf("admin reads %s", text)
	}
	if text, failed := x.call(x.mcpM, args); failed || strings.Contains(text, key) || !strings.Contains(text, "the answer was 200") {
		t.Errorf("member reads %s", text)
	}
	large := x.add(x.admin, "large.log", strings.Repeat("a line of a log\n", mcpFindingFileHidden/16+1))
	if text, failed := x.call(x.mcpM, map[string]any{"action": "get", "id": large.ID}); failed || strings.Contains(text, "a line") || !strings.Contains(text, "/findings/") {
		t.Errorf("a member's large file: %.200s", text)
	}
}

type lockedBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lockedBuffer) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

func TestFindingUploadTicket(t *testing.T) {
	var logged lockedBuffer
	logger := utils.GetLogger()
	old := logger.Out
	logger.SetOutput(&logged)
	defer logger.SetOutput(old)
	x := newFindingFilesTest(t)

	var tickets []string
	address := func(token, name string) string {
		t.Helper()
		text, failed := x.call(token, map[string]any{"action": "add", "name": name})
		if failed {
			t.Fatal(text)
		}
		var a struct{ Name, Upload, Curl string }
		decodeJSON(t, []byte(text), &a)
		ticket, ok := strings.CutPrefix(a.Upload, "http://example.com/api/finding-upload/")
		if !ok || !regexp.MustCompile(`^[0-9a-f]{64}$`).MatchString(ticket) || a.Name != name || a.Curl != "curl -F file=@PATH_OF_THE_FILE "+a.Upload {
			t.Fatalf("address = %s", text)
		}
		tickets = append(tickets, ticket)
		return strings.TrimPrefix(a.Upload, "http://example.com")
	}
	notFound := func(w *httptest.ResponseRecorder, why string) {
		t.Helper()
		if w.Code != http.StatusNotFound || w.Body.Len() != 0 {
			t.Errorf("%s = %d %q", why, w.Code, w.Body)
		}
	}
	put := func(path, name, content string) *httptest.ResponseRecorder {
		t.Helper()
		return x.send(path, "", "file", name, strings.NewReader(content), true)
	}

	// Both roles. It is used up by the first file that is accepted, not by a refused one.
	for _, who := range []struct{ token, actor string }{{x.mcpAdmin, "mcp-admin"}, {x.mcpM, "mcp-member:mia"}} {
		to := address(who.token, "poc.mp4")
		if w := put(to, "a", ""); w.Code != http.StatusBadRequest {
			t.Errorf("an empty one = %d", w.Code)
		}
		if w := x.send(to, "", "file", "a", io.LimitReader(endless{}, db.MaxFindingFile+1), false); w.Code != http.StatusRequestEntityTooLarge {
			t.Errorf("a too large one = %d", w.Code)
		}
		w := put(to, "../other name.html", "content of "+who.actor)
		var out struct{ File db.FindingFile }
		decodeJSON(t, w.Body.Bytes(), &out)
		if w.Code != http.StatusCreated || out.File.Name != "poc.mp4" || out.File.Author != who.actor {
			t.Errorf("upload = %d %s", w.Code, w.Body)
		}
		notFound(put(to, "poc.mp4", "again"), "a used one")
	}
	if list := x.list(x.admin); len(list) != 2 {
		t.Errorf("files = %+v", list)
	}

	notFound(put("/api/finding-upload/"+strings.Repeat("0", 64), "a", "a"), "an unknown one")
	notFound(put("/api/finding-upload/x", "a", "a"), "no ticket")

	// Two at once: one of them gets it.
	to := address(x.mcpAdmin, "slow.txt")
	hold, release := make(chan struct{}), make(chan struct{})
	first := make(chan *httptest.ResponseRecorder)
	go func() {
		first <- x.send(to, "", "file", "a", io.MultiReader(strings.NewReader("slow"), &waitingReader{hold, release}), false)
	}()
	<-hold
	notFound(put(to, "a", "fast"), "one that is in use")
	close(release)
	if w := <-first; w.Code != http.StatusCreated {
		t.Errorf("the slow one = %d %s", w.Code, w.Body)
	}

	// Old, and of a finding that a member does not see any more or that is gone.
	to = address(x.mcpAdmin, "old.txt")
	uploadTicketMu.Lock()
	for _, one := range uploadTickets {
		if d := time.Until(one.until); d > uploadTicketFor || d < uploadTicketFor-time.Minute {
			t.Errorf("a ticket is good for %s", d)
		}
		one.until = time.Now()
	}
	uploadTicketMu.Unlock()
	notFound(put(to, "a", "a"), "an old one")
	hidden := &db.Finding{Title: "Hidden later", ScanID: "scan-later"}
	if err := db.CreateFinding(hidden); err != nil {
		t.Fatal(err)
	}
	was := x.id
	x.id = hidden.ID
	to, admins := address(x.mcpM, "a.txt"), address(x.mcpAdmin, "a.txt")
	if err := db.SetScanPrivate("scan-later", "adm", true); err != nil {
		t.Fatal(err)
	}
	notFound(put(to, "a", "a"), "a member's one of a private finding")
	if _, err := db.DeleteFindings([]int64{hidden.ID}); err != nil {
		t.Fatal(err)
	}
	notFound(put(admins, "a", "a"), "one of a finding that is gone")
	x.id = was

	// The assistant's chats are stored, so it gets no address.
	if text, failed := mcpToolText(t, mcpFindingFiles(mcpRoleMember, mcpInAppAgent, "", map[string]any{"action": "add", "finding_id": float64(x.id), "name": "a.txt"})); !failed || strings.Contains(text, "finding-upload") {
		t.Errorf("the assistant gets %s", text)
	}

	// No more than so many, and old ones make room.
	uploadTicketMu.Lock()
	clear(uploadTickets)
	uploadTicketMu.Unlock()
	for range uploadTicketMax {
		if _, err := newUploadTicket(uploadTicket{finding: x.id}); err != nil {
			t.Fatal(err)
		}
	}
	if text, failed := x.call(x.mcpAdmin, map[string]any{"action": "add", "name": "a.txt"}); !failed || !strings.Contains(text, "200 upload addresses are open") {
		t.Errorf("one more: %s", text)
	}
	uploadTicketMu.Lock()
	for key, one := range uploadTickets {
		if one.until = time.Now(); len(key) != 64 {
			t.Errorf("kept as %q", key)
		}
	}
	uploadTicketMu.Unlock()
	address(x.mcpAdmin, "a.txt")
	uploadTicketMu.Lock()
	if n := len(uploadTickets); n != 1 {
		t.Errorf("%d are open, want 1", n)
	}
	uploadTicketMu.Unlock()

	// No ticket is in a log.
	events, err := db.ListAuditEvents(1000, "", "")
	if err != nil {
		t.Fatal(err)
	}
	audit, _ := json.Marshal(events)
	if !strings.Contains(logged.String(), "/api/finding-upload/REDACTED") || !strings.Contains(string(audit), "poc.mp4") {
		t.Error("the logs do not have the uploads")
	}
	for _, ticket := range tickets {
		if strings.Contains(logged.String(), ticket) || strings.Contains(string(audit), ticket) {
			t.Error("a ticket is in a log")
		}
	}
	x.nothingLeft()
}

// waitingReader says that it is asked, and ends when it may.
type waitingReader struct{ asked, end chan struct{} }

func (r *waitingReader) Read([]byte) (int, error) {
	if r.asked != nil {
		close(r.asked)
		r.asked = nil
	}
	<-r.end
	return 0, io.EOF
}
