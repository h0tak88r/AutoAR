package api

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"

	"github.com/h0tak88r/AutoAR/internal/db"
)

// mcpCaller calls tools over /mcp with one token. A call the endpoint itself refuses
// answers its message, as an error.
func mcpCaller(t *testing.T, r *gin.Engine, tok string) func(tool string, args map[string]any) (string, bool) {
	t.Helper()
	return func(tool string, args map[string]any) (string, bool) {
		t.Helper()
		_, out := mcpCall(t, r, tok, "tools/call", map[string]any{"name": tool, "arguments": args}, 1)
		if refused, _ := out["error"].(map[string]any); refused != nil {
			return mcpStrArg(refused["message"]), true
		}
		return mcpRPCText(t, out)
	}
}

// mcpDecode reads a tool's JSON answer. What comes in front of it is left out.
func mcpDecode[T any](t *testing.T, call func(string, map[string]any) (string, bool), tool string, args map[string]any) T {
	t.Helper()
	text, isErr := call(tool, args)
	var v T
	if i := strings.IndexAny(text, "{["); isErr || i < 0 || json.Unmarshal([]byte(text[i:]), &v) != nil {
		t.Fatalf("%s %v: %s", tool, args, text)
	}
	return v
}

func TestMCPAnnouncements(t *testing.T) {
	f := newFakeAnnouncements(t)
	r, adminTok := mcpTestEngine(t)
	_, memberTok := mcpMemberIssue(t, "reader")
	admin, member := mcpCaller(t, r, adminTok), mcpCaller(t, r, memberTok)
	f.post("acme", "a1", "Old news", f.now.Add(-time.Hour))
	f.run(t, 0) // what the first sync finds is history
	f.post("acme", "a2", "Scope has grown", f.now.Add(time.Hour))
	f.post("beta", "b2", "Double bounties", f.now.Add(2*time.Hour))
	f.run(t, 25*time.Hour)

	type list struct {
		Items         []db.Announcement
		Total, Unread int
		Newest        int64
		Programs      any
	}
	l := mcpDecode[list](t, member, "announcements", map[string]any{"action": "list", "unread": true, "limit": 1})
	if l.Total != 2 || l.Unread != 2 || len(l.Items) != 1 || l.Programs != nil {
		t.Fatalf("list = %+v", l)
	}
	l = mcpDecode[list](t, member, "announcements", map[string]any{"action": "list", "q": "bounties"})
	if len(l.Items) != 1 || l.Items[0].Read {
		t.Fatalf("search = %+v", l)
	}
	// One token's marks are not another's.
	if got := mcpDecode[list](t, member, "announcements", map[string]any{"action": "read", "ids": []any{l.Items[0].ID}}); got.Unread != 1 {
		t.Errorf("unread after one was read: %d", got.Unread)
	}
	if got := mcpDecode[list](t, admin, "announcements", map[string]any{"action": "list"}); got.Unread != 2 {
		t.Errorf("a member's mark counts for the admin: %d", got.Unread)
	}
	// The only admin sees on the page what the token has read.
	mustCreateUser(t, "boss", "correct horse battery", roleAdmin)
	mcpDecode[list](t, admin, "announcements", map[string]any{"action": "read", "all": true, "up_to": l.Newest})
	if n, err := db.CountUnreadAnnouncements("boss"); err != nil || n != 0 {
		t.Errorf("unread on the page: %d %v", n, err)
	}
	if text, isErr := member("announcements", map[string]any{"action": "read"}); !isErr {
		t.Errorf("read without ids: %s", text)
	}
	announcementsRunning.Store(true) // no sync of its own in a test
	defer announcementsRunning.Store(false)
	if text, isErr := member("announcements", map[string]any{"action": "sync"}); isErr || !strings.Contains(text, `"syncing": true`) {
		t.Errorf("sync: %s", text)
	}
	if text, isErr := member("announcements", map[string]any{"action": "status"}); isErr || !strings.Contains(text, `"last_sync"`) || strings.Contains(text, bcToken()) {
		t.Errorf("status: %s", text)
	}
}

func TestMCPFindingComments(t *testing.T) {
	r, adminTok := mcpTestSetup(t)
	_, memberTok := mcpMemberIssue(t, "talker")
	admin, member := mcpCaller(t, r, adminTok), mcpCaller(t, r, memberTok)
	add := func(f *db.Finding) int64 {
		t.Helper()
		if err := db.CreateFinding(f); err != nil {
			t.Fatal(err)
		}
		return f.ID
	}
	id := add(&db.Finding{Title: "IDOR in /invoices", Host: "app.example.com", Notes: "keep"})
	type finding struct {
		Notes    string
		Comments []db.FindingComment
	}
	f := mcpDecode[finding](t, member, "update_finding", map[string]any{"id": id, "comment": "Still works after the fix"})
	if len(f.Comments) != 1 || f.Comments[0].Body != "Still works after the fix" || f.Comments[0].Author != mcpMemberScanActor || f.Notes != "keep" {
		t.Fatalf("after a member's comment: %+v", f)
	}
	mcpDecode[finding](t, admin, "update_finding", map[string]any{"id": id, "comment": "Logged in with password=hunter2hunter2", "notes": "new"})
	f = mcpDecode[finding](t, member, "get_finding", map[string]any{"id": id})
	if len(f.Comments) != 2 || f.Notes != "new" || strings.Contains(f.Comments[1].Body, "hunter2") {
		t.Fatalf("a member reads %+v", f)
	}
	if f = mcpDecode[finding](t, admin, "get_finding", map[string]any{"id": id}); !strings.Contains(f.Comments[1].Body, "hunter2hunter2") {
		t.Errorf("the admin reads %+v", f)
	}
	// Whoever reads a thread may tidy it, as on the page.
	if f = mcpDecode[finding](t, member, "update_finding", map[string]any{"id": id, "delete_comment": f.Comments[1].ID}); len(f.Comments) != 1 {
		t.Errorf("after deleting one: %+v", f)
	}
	if text, isErr := member("update_finding", map[string]any{"id": id, "delete_comment": 999, "notes": "too early"}); !isErr || !strings.Contains(text, "no comment 999") {
		t.Errorf("deleting a missing comment: %s", text)
	}
	if f = mcpDecode[finding](t, admin, "get_finding", map[string]any{"id": id}); f.Notes != "new" {
		t.Errorf("a refused call changed the notes to %q", f.Notes)
	}
	if text, isErr := member("update_finding", map[string]any{"id": 4711, "comment": "x"}); !isErr {
		t.Errorf("a comment on a missing finding: %s", text)
	}

	if err := db.CreateScan(&db.ScanRecord{ScanID: "hidden-1", ScanType: "nuclei", Target: "example.com", Status: "completed", StartedAt: time.Now()}); err != nil {
		t.Fatal(err)
	}
	if err := db.SetScanPrivate("hidden-1", "admin", true); err != nil {
		t.Fatal(err)
	}
	private := add(&db.Finding{Title: "Private", Host: "b.example.com", ScanID: "hidden-1"})
	if text, isErr := member("update_finding", map[string]any{"id": private, "comment": "x"}); !isErr || !strings.Contains(text, "not found") {
		t.Errorf("a member comments on a private scan's finding: %s", text)
	}
}
