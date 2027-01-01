package api

import (
	"net/http"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/h0tak88r/AutoAR/internal/db"
)

// The news of a report is on the bell of the people on it, and of nobody else.
func TestReportNewsGoesToItsPeople(t *testing.T) {
	env := newMemberPagesEnv(t)
	r := gin.New()
	g := r.Group("/api", supabaseJWTAuth())
	g.GET("/notifications", apiListNotifications)
	g.POST("/notifications/read", apiReadNotifications)
	g.PUT("/users/:id", requireAdmin(), apiUpdateUser)

	rows := []db.PlatformSubmission{
		{Platform: "h1", ReportID: "1", Title: "alone", Reporter: "team-x", Me: "team-x"},
		{Platform: "h1", ReportID: "2", Title: "together", Reporter: "team-x", Me: "team-x", People: []string{"MBR", "stranger"}},
		{Platform: "h1", ReportID: "3", Title: "invited", Reporter: "mbr", Me: "team-x", People: []string{"mbr"}},
		{Platform: "ywh", ReportID: "4", Title: "elsewhere", Reporter: "second-name", Me: "second-name"},
		{Platform: "bc", ReportID: "5", Title: "no names"},
	}
	if _, err := db.UpsertPlatformSubmissions(rows); err != nil {
		t.Fatal(err)
	}
	for _, s := range append(rows, db.PlatformSubmission{Platform: "h1", ReportID: "6", Title: "gone"}) {
		submissionsAnnounce(db.SubmissionChange{Moved: true, From: "new", Submission: s})
	}
	for _, n := range []db.Notification{{Kind: db.SubmissionNotifKind, Title: "old", Body: "old"}, {Kind: "port_change", Title: "a port opened", Body: "port"}} {
		if err := db.CreateNotification(n); err != nil {
			t.Fatal(err)
		}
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
		for _, n := range bell(token).List {
			got = append(got, n.Body)
		}
		slices.Sort(got)
		slices.Sort(want)
		if !slices.Equal(got, want) {
			t.Errorf("%s sees %q, want %q", who, got, want)
		}
	}
	// team-x and second-name are nobody's yet, so their news goes to the admin.
	sees("the admin", env.admin, "alone", "together", "invited", "elsewhere", "no names", "gone", "old", "port")
	sees("mbr", env.member, "together", "invited", "port")
	sees("mbr2", env.member2, "port")

	name := func(user, token string, want int, names ...string) {
		t.Helper()
		u, err := db.GetUserByUsername(user)
		if err != nil {
			t.Fatal(err)
		}
		if w := req(t, r, http.MethodPut, "/api/users/"+strconv.FormatInt(u.ID, 10), token, map[string]any{"platform_names": append([]string{}, names...)}); w.Code != want {
			t.Fatalf("names of %s: %d %s", user, w.Code, w.Body)
		}
	}
	name("mbr2", env.member2, http.StatusForbidden, "team-x")
	name("mbr2", env.admin, http.StatusOK, " Second-Name ", "", "second-name")
	sees("the admin", env.admin, "alone", "together", "invited", "no names", "gone", "old", "port")
	sees("mbr2, still signed in", env.member2, "elsewhere", "port")
	if u, _ := db.GetUserByUsername("mbr2"); u == nil || !slices.Equal(u.PlatformNames, []string{"Second-Name"}) {
		t.Errorf("names kept: %+v", u)
	}
	name("adm", env.admin, http.StatusOK, "team-x")
	sees("the admin", env.admin, "alone", "together", "invited", "no names", "gone", "old", "port")
	name("adm", env.admin, http.StatusOK)
	name("mbr2", env.admin, http.StatusOK, "second-name", "team-x")
	sees("the admin", env.admin, "no names", "gone", "old", "port")
	sees("mbr2", env.member2, "alone", "together", "invited", "elsewhere", "port")

	// A disabled user gets no news, so the admin does.
	u, _ := db.GetUserByUsername("mbr2")
	if err := db.SetUserDisabled(u.ID, true); err != nil {
		t.Fatal(err)
	}
	sees("the admin", env.admin, "alone", "together", "invited", "elsewhere", "no names", "gone", "old", "port")

	// What one has read is unread for the others. A token reads the bell of its user.
	over := func(role, actor string) string {
		return mcpCallToolAs(role, actor, "notifications", map[string]any{"action": "list"})["content"].([]map[string]any)[0]["text"].(string)
	}
	req(t, r, http.MethodPost, "/api/notifications/read", env.member, map[string]any{"all": true})
	if mine, theirs := bell(env.member).Unread, bell(env.admin).Unread; mine != 0 || theirs != 8 {
		t.Errorf("%d and %d unread, want 0 and 8", mine, theirs)
	}
	if text := over(mcpRoleMember, "mcp-member:mbr"); !strings.HasPrefix(text, "0 unread") || !strings.Contains(text, "invited") || strings.Contains(text, "alone") {
		t.Errorf("the token of mbr: %s", text)
	}
	if text := over(mcpRoleMember, "mcp-member:MBR"); !strings.HasPrefix(text, "0 unread") || !strings.Contains(text, "invited") {
		t.Errorf("the token of mbr in capitals: %s", text)
	}
	if text := over(mcpRoleMember, "mcp-member:mbr2"); strings.Contains(text, "report:") {
		t.Errorf("the token of a disabled user: %s", text)
	}
	if text := over(mcpRoleMember, "mcp-member:laptop"); !strings.HasPrefix(text, "1 unread") || strings.Contains(text, "report:") {
		t.Errorf("a token of nobody: %s", text)
	}
	if text := over(mcpRoleAdmin, "mcp-admin"); !strings.HasPrefix(text, "8 unread") {
		t.Errorf("the admin token: %s", text)
	}
}
