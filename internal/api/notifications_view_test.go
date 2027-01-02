package api

import (
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/h0tak88r/AutoAR/internal/db"
)

// The news of reports is on the bell of the admins only, whoever is on the report.
func TestReportNewsGoesToAdmins(t *testing.T) {
	env := newMemberPagesEnv(t)
	r := gin.New()
	g := r.Group("/api", supabaseJWTAuth())
	g.GET("/notifications", apiListNotifications)
	g.POST("/notifications/read", apiReadNotifications)

	rows := []db.PlatformSubmission{
		{Platform: "h1", ReportID: "1", Title: "alone", Reporter: "team-x", Me: "team-x"},
		{Platform: "h1", ReportID: "2", Title: "together", Reporter: "team-x", Me: "team-x", People: []string{"MBR"}},
		{Platform: "ywh", ReportID: "3", Title: "sent by a member", Reporter: "mbr", Me: "mbr"},
	}
	if _, err := db.UpsertPlatformSubmissions(rows); err != nil {
		t.Fatal(err)
	}
	for _, s := range rows {
		submissionsAnnounce(db.SubmissionChange{Moved: true, From: "new", Submission: s})
	}
	if err := db.CreateNotification(db.Notification{Kind: "port_change", Title: "a port opened", Body: "port"}); err != nil {
		t.Fatal(err)
	}
	type news struct {
		List   []db.Notification `json:"notifications"`
		Unread int               `json:"unread"`
	}
	bell := func(token string) (out news) {
		t.Helper()
		decodeJSON(t, req(t, r, http.MethodGet, "/api/notifications", token, nil).Body.Bytes(), &out)
		return out
	}
	sees := func(who, token string, want ...string) {
		t.Helper()
		var got []string
		out := bell(token)
		for _, n := range out.List {
			got = append(got, n.Body)
		}
		slices.Sort(got)
		slices.Sort(want)
		if !slices.Equal(got, want) || out.Unread != len(want) {
			t.Errorf("%s sees %q, %d unread, want %q", who, got, out.Unread, want)
		}
	}
	sees("the admin", env.admin, "alone", "together", "sent by a member", "port")
	sees("mbr", env.member, "port")
	sees("mbr2", env.member2, "port")

	// A member marks no news of a report either, and what one has read is unread for the others.
	for _, n := range bell(env.admin).List {
		if n.Kind != db.SubmissionNotifKind {
			continue
		}
		if w := req(t, r, http.MethodPost, "/api/notifications/read", env.member, map[string]any{"id": n.ID}); w.Code != http.StatusNotFound {
			t.Errorf("a member reads %q: %d", n.Body, w.Code)
		}
	}
	req(t, r, http.MethodPost, "/api/notifications/read", env.member, map[string]any{"all": true})
	if mine, theirs := bell(env.member).Unread, bell(env.admin).Unread; mine != 0 || theirs != 4 {
		t.Errorf("%d and %d unread, want 0 and 4", mine, theirs)
	}

	// A token reads the bell of its user.
	over := func(role, actor string) string {
		return mcpCallToolAs(role, actor, "notifications", map[string]any{"action": "list"})["content"].([]map[string]any)[0]["text"].(string)
	}
	for actor, unread := range map[string]string{"mcp-member:mbr": "0 unread", "mcp-member:MBR": "0 unread", "mcp-member:mbr2": "1 unread", "mcp-member:laptop": "1 unread"} {
		if text := over(mcpRoleMember, actor); !strings.HasPrefix(text, unread) || strings.Contains(text, "report:") {
			t.Errorf("%s: %s", actor, text)
		}
	}
	if text := over(mcpRoleAdmin, "mcp-admin"); !strings.HasPrefix(text, "4 unread") {
		t.Errorf("the admin token: %s", text)
	}
}
