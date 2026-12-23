package api

import (
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"testing"

	"github.com/gin-gonic/gin"

	"github.com/h0tak88r/AutoAR/internal/db"
)

func findingsTableRouter(role string) *gin.Engine {
	r := gin.New()
	r.Use(func(c *gin.Context) { c.Set("auth_sub", "alice"); c.Set("auth_role", role); c.Next() })
	r.GET("/api/findings", apiListFindings)
	r.GET("/api/findings/groups", apiFindingGroups)
	r.POST("/api/findings", apiCreateFinding)
	r.PATCH("/api/findings/:id", apiUpdateFinding)
	return r
}

// What the Findings page asks for: the two columns, their counts, the groups and the
// short text, and nothing of a private scan for a member.
func TestFindingsTableAPI(t *testing.T) {
	withTestDB(t)
	admin, member := findingsTableRouter("admin"), findingsTableRouter("member")
	for _, f := range []*db.Finding{
		{Title: "a", Module: "hunt", HuntID: 7, HuntName: "acme web", HuntCheck: "verified", Host: "app.example.com", Severity: "low", Notes: "## Found\nReads **any** invoice", Evidence: "seen", FKey: "a"},
		{Title: "b", Module: "hunt", HuntID: 7, HuntName: "acme web", Host: "app.example.com", Severity: "low", Status: "submitted", FKey: "b"},
		{Title: "c", ScanID: "scan-private", Host: "secret.example.com", Severity: "high", FKey: "c"},
	} {
		if err := db.CreateFinding(f); err != nil {
			t.Fatal(err)
		}
	}
	if err := db.SetScanPrivate("scan-private", "admin", true); err != nil {
		t.Fatal(err)
	}
	get := func(r *gin.Engine, path string, want int) map[string]any {
		t.Helper()
		code, out := coverageDo(t, r, http.MethodGet, path, nil)
		if code != want {
			t.Fatalf("%s: %d %v", path, code, out)
		}
		return out
	}

	if _, err := db.AddFindingComment(1, "alice", "Retested"); err != nil {
		t.Fatal(err)
	}

	out := get(member, "/api/findings?sort=title&brief=1&counts=1&facets=1", 200)
	rows := out["findings"].([]any)
	if a, b := rows[0].(map[string]any)["comments"], rows[1].(map[string]any)["comments"]; a != 1.0 || b != nil {
		t.Fatalf("comments = %v, %v", a, b)
	}
	first := rows[0].(map[string]any)
	if len(rows) != 2 || first["short"] != "Found Reads any invoice" || first["notes"] != nil || first["evidence"] != nil || first["hunt_name"] != "acme web" ||
		first["hunt_check"] != "verified" || first["bug_status"] != "pending" || first["report_state"] != "none" {
		t.Fatalf("rows = %v", rows)
	}
	if got := fmt.Sprint(out["counts"]); got != "map[bug_status:map[confirmed:1 pending:1] report_state:map[none:1 submitted:1]]" {
		t.Fatalf("counts = %s", got)
	}
	if got := fmt.Sprint(out["facets"].(map[string]any)["hunts"]); got != "[map[count:2 id:7 name:acme web]]" {
		t.Fatalf("hunts = %s", got)
	}
	out = get(admin, "/api/findings?bug_status=pending,ignored&report_state=none&counts=1", 200)
	if out["total"] != 2.0 || fmt.Sprint(out["counts"]) != "map[bug_status:map[pending:2] report_state:map[none:2]]" {
		t.Fatalf("filtered = %v", out)
	}
	if out = get(member, "/api/findings/groups?by=host", 200); out["total"] != 1.0 {
		t.Fatalf("a member sees the host of a private scan: %v", out)
	}
	if out = get(admin, "/api/findings/groups?by=host&finder=scans", 200); out["total"] != 1.0 || out["groups"].([]any)[0].(map[string]any)["key"] != "secret.example.com" {
		t.Fatalf("groups = %v", out)
	}
	if out = get(admin, "/api/findings?group_by=host&group="+url.QueryEscape("app.example.com"), 200); out["total"] != 2.0 {
		t.Fatalf("one group = %v", out)
	}
	for _, bad := range []string{"/api/findings?bug_status=nope", "/api/findings?report_state=pending", "/api/findings?finder=hunt:x", "/api/findings?group_by=id&group=1",
		"/api/findings/groups?by=id", "/api/findings/groups"} {
		get(admin, bad, http.StatusBadRequest)
	}

	// Each column changes for itself, and a field with them.
	path := "/api/findings/" + strconv.Itoa(int(first["id"].(float64)))
	for _, step := range []struct {
		body map[string]any
		want string
	}{
		{map[string]any{"report_state": "accepted"}, "pending accepted resolved"},
		{map[string]any{"bug_status": "fixed", "title": "a new"}, "fixed accepted resolved"},
		{map[string]any{"report_state": "none"}, "fixed none fixed"},
		{map[string]any{"bug_status": "confirmed", "report_state": "submitted"}, "confirmed submitted submitted"},
	} {
		code, out := coverageDo(t, member, http.MethodPatch, path, step.body)
		f, _ := out["finding"].(map[string]any)
		if code != 200 || fmt.Sprint(f["bug_status"], " ", f["report_state"], " ", f["status"]) != step.want {
			t.Fatalf("%v: %d %v, want %s", step.body, code, out, step.want)
		}
	}
	if code, _ := coverageDo(t, member, http.MethodPatch, path, map[string]any{"bug_status": "done"}); code != http.StatusBadRequest {
		t.Fatalf("an unknown status: %d", code)
	}
	if out = get(member, "/api/findings?q=new", 200); out["total"] != 1.0 {
		t.Fatalf("the title was not saved: %v", out)
	}

	// Nobody can say that a hunt has found it.
	code, out := coverageDo(t, member, http.MethodPost, "/api/findings", map[string]any{"title": "d", "hunt_id": 7, "hunt_name": "x", "hunt_check": "verified"})
	if f := out["finding"].(map[string]any); code != 200 || f["hunt_id"] != nil || f["hunt_name"] != nil || f["hunt_check"] != nil {
		t.Fatalf("created %d %v", code, out)
	}
}
