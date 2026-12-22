package api

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"

	"github.com/h0tak88r/AutoAR/internal/db"
)

func visCtx(t *testing.T, role, user string) *gin.Context {
	t.Helper()
	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Set("auth_role", role)
	c.Set("auth_sub", user)
	return c
}

// Every signed-in user reads and controls every scan that is not private,
// whoever started it; a private scan is the admin's alone.
func TestScanVisibleAndControllable(t *testing.T) {
	setupUsersTestDB(t)
	mine := &db.ScanRecord{ScanID: "s1", CreatedBy: "alice"}
	other := &db.ScanRecord{ScanID: "s2", CreatedBy: "bob"}
	sys := &db.ScanRecord{ScanID: "s3", CreatedBy: "system"}
	legacy := &db.ScanRecord{ScanID: "s4", CreatedBy: ""}

	for _, rec := range []*db.ScanRecord{mine, other, sys, legacy, nil} {
		if !scanVisible(visCtx(t, "admin", "root"), rec) || !scanControllable(visCtx(t, "admin", "root"), rec) {
			t.Errorf("admin must see and control scan %v", rec)
		}
	}
	member := visCtx(t, "member", "alice")
	for _, rec := range []*db.ScanRecord{mine, other, sys, legacy} {
		if !scanVisible(member, rec) {
			t.Errorf("member must see the shared scan started by %q", rec.CreatedBy)
		}
	}
	if scanVisible(member, nil) {
		t.Error("a missing scan is not visible")
	}
	for _, rec := range []*db.ScanRecord{mine, other, sys, legacy} {
		if !scanControllable(member, rec) {
			t.Errorf("member must control the shared scan started by %q", rec.CreatedBy)
		}
	}
	if scanControllable(member, nil) {
		t.Error("a missing scan is not controllable")
	}
	if err := db.SetScanPrivate("s2", "root", true); err != nil {
		t.Fatal(err)
	}
	if scanVisible(member, other) || scanControllable(member, other) {
		t.Error("a private scan must stay the admin's")
	}
	if !scanControllable(visCtx(t, "admin", "root"), other) {
		t.Error("admin controls a private scan")
	}
}

func TestFilterScansForViewer(t *testing.T) {
	setupUsersTestDB(t)
	in := func() []*db.ScanRecord {
		return []*db.ScanRecord{
			{ScanID: "a", CreatedBy: "alice"},
			{ScanID: "b", CreatedBy: "system"},
			{ScanID: "c", CreatedBy: "bob"},
			{ScanID: "d", CreatedBy: ""},
			{ScanID: "e", CreatedBy: "root"},
		}
	}
	for _, who := range []string{"alice", "bob"} {
		if got := filterScansForViewer(visCtx(t, "member", who), in()); len(got) != 5 {
			t.Fatalf("member %s sees %d scans, want all 5 shared ones", who, len(got))
		}
	}
	if got := filterScansForViewer(visCtx(t, "admin", "root"), in()); len(got) != 5 {
		t.Fatalf("admin filter must keep all 5, got %d", len(got))
	}
}

func TestScanGateAdminPassesThrough(t *testing.T) {
	gin.SetMode(gin.TestMode)
	called := false
	h := scanGate(func(c *gin.Context) { called = true })

	// Admin passes through without a DB lookup.
	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Params = gin.Params{{Key: "id", Value: "anything"}}
	c.Request = httptest.NewRequest(http.MethodPost, "/", nil)
	c.Set("auth_role", "admin")
	h(c)
	if !called {
		t.Error("admin request must reach the handler")
	}
}

// An admin's private scan is gone for members — even the member who started
// it — and marked for admins.
func TestPrivateScanVisibility(t *testing.T) {
	setupUsersTestDB(t)
	if err := db.SetScanPrivate("a", "admin", true); err != nil {
		t.Fatal(err)
	}
	in := func() []*db.ScanRecord {
		return []*db.ScanRecord{{ScanID: "a", CreatedBy: "alice"}, {ScanID: "b", CreatedBy: "alice"}, {ScanID: "c", CreatedBy: "bob"}}
	}
	got := filterScansForViewer(visCtx(t, "member", "alice"), in())
	if len(got) != 2 || got[0].ScanID != "b" || got[1].ScanID != "c" {
		t.Fatalf("member filter = %v; want the shared scans b and c", got)
	}
	priv := &db.ScanRecord{ScanID: "a", CreatedBy: "alice"}
	if scanVisible(visCtx(t, "member", "alice"), priv) || scanControllable(visCtx(t, "member", "alice"), priv) {
		t.Error("member must neither see nor control a private scan, even their own")
	}
	all := filterScansForViewer(visCtx(t, "admin", "root"), in())
	if len(all) != 3 || !all[0].Private || all[1].Private {
		t.Fatalf("admin filter = %+v; want all three, a marked private", all)
	}
	if err := db.SetScanPrivate("a", "admin", false); err != nil {
		t.Fatal(err)
	}
	if got := filterScansForViewer(visCtx(t, "member", "alice"), in()); len(got) != 3 {
		t.Fatalf("after sharing again the member sees %d scans, want 3", len(got))
	}
}

// A finding of a private scan stays the admin's however a member asks for it:
// by the search box, and by an id that only starts with its number.
func TestPrivateFindingStaysHidden(t *testing.T) {
	env := newMemberPagesEnv(t)
	r := SetupAPI()
	f := &db.Finding{Title: "private coupon bug", Host: "b.example.com", ScanID: "scan-private", Severity: "low"}
	if err := db.CreateFinding(f); err != nil {
		t.Fatal(err)
	}
	if err := db.SetScanPrivate("scan-private", "adm", true); err != nil {
		t.Fatal(err)
	}
	const search = "/api/search?q=coupon"
	if w := req(t, r, http.MethodGet, search, env.admin, nil); !strings.Contains(w.Body.String(), f.Title) {
		t.Errorf("admin search = %d %s", w.Code, w.Body.String())
	}
	if w := req(t, r, http.MethodGet, search, env.member, nil); w.Code != http.StatusOK || strings.Contains(w.Body.String(), f.Title) {
		t.Errorf("member search = %d %s", w.Code, w.Body.String())
	}
	for _, id := range []string{"%d", "%dx", "%d.0", "%%20%d"} {
		for _, path := range []string{"", "/comments"} {
			at := "/api/findings/" + fmt.Sprintf(id, f.ID) + path
			if w := req(t, r, http.MethodGet, at, env.member, nil); w.Code == http.StatusOK {
				t.Errorf("member GET %s = %d %s", at, w.Code, w.Body.String())
			}
		}
	}
}
