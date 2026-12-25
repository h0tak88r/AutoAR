package api

import (
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"

	"github.com/h0tak88r/AutoAR/internal/db"
)

func ownProgramRouter(role string) *gin.Engine {
	r := gin.New()
	r.Use(func(c *gin.Context) { c.Set("auth_role", role); c.Next() })
	registerOwnProgramRoutes(r.Group("/api"))
	return r
}

func ownProgramBody(t *testing.T, p ownProgram) string {
	t.Helper()
	b, err := json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestOwnScopeLines(t *testing.T) {
	text := "*.acme.example.com\r\n- https://app.acme.com/login (web app)\n* shop.acme.com;\n\n1. 203.0.113.0/24\n203.0.113.9, a.acme.com,b.acme.com\nNode.js services of Acme\nhttps://github.com/acme/tool\nhttps://apps.apple.com/us/app/acme/id1000000001"
	var got []string
	for _, a := range ownScopeLines(text, true) {
		if a.InScope == nil || !*a.InScope {
			t.Errorf("%s is not in scope", a.Asset)
		}
		got = append(got, a.Asset+" "+a.Type)
	}
	want := []string{"*.acme.example.com WILDCARD", "https://app.acme.com/login URL", "shop.acme.com URL", "203.0.113.0/24 CIDR", "203.0.113.9 IP_ADDRESS",
		"a.acme.com URL", "b.acme.com URL", "Node.js services of Acme OTHER", "https://github.com/acme/tool SOURCE_CODE", "https://apps.apple.com/us/app/acme/id1000000001 APPLE_STORE_APP_ID"}
	if !slices.Equal(got, want) {
		t.Errorf("got\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

// A program that somebody writes down can be hunted at once, edited and deleted.
func TestOwnProgramIsAddedEditedAndDeleted(t *testing.T) {
	withTestDB(t)
	r := ownProgramRouter(roleMember)
	in := ownProgram{Name: "Acme Private", URL: "https://acme.com/security", InScope: "*.acme.com\nacme.com\nblog.acme.com", OutOfScope: "blog.acme.com", Rules: "No scanners. Header X-Bounty: hunter-7"}

	for _, bad := range []ownProgram{{InScope: "acme.com"}, {Name: "Acme"}, {Name: "Acme", OutOfScope: "acme.com"}, {Name: "Acme", InScope: "acme.com", URL: "javascript:alert(1)"}} {
		if w, _ := doJSON(r, http.MethodPost, "/api/programs/own", ownProgramBody(t, bad)); w.Code != http.StatusBadRequest {
			t.Errorf("%+v: %d %s", bad, w.Code, w.Body)
		}
	}

	w, out := doJSON(r, http.MethodPost, "/api/programs/own", ownProgramBody(t, in))
	if w.Code != http.StatusCreated || out["platform"] != "manual" || out["handle"] != "acme_private" || out["in_scope"] != float64(2) || out["out_of_scope"] != float64(1) {
		t.Fatalf("add: %d %s", w.Code, w.Body)
	}
	p, err := loadHuntProgram("manual", "acme_private")
	if err != nil {
		t.Fatal(err)
	}
	if got := huntAssetNames(p.In); len(got) != 2 || p.Name != "Acme Private" || !strings.Contains(p.policy, "No scanners") {
		t.Errorf("the hunt gets %v %q %q", got, p.Name, p.policy)
	}
	if p.verdict("shop.acme.com") != "in" || p.verdict("blog.acme.com") != "out" {
		t.Errorf("shop %s, blog %s", p.verdict("shop.acme.com"), p.verdict("blog.acme.com"))
	}
	if hits := searchHuntPrograms("acme", 5); len(hits) != 1 || hits[0]["handle"] != "acme_private" {
		t.Errorf("New hunt lists %v", hits)
	}

	// The same one again: nothing is overwritten, and the answer names it.
	again := in
	again.InScope = "evil.example.com"
	if w, out = doJSON(r, http.MethodPost, "/api/programs/own", ownProgramBody(t, again)); w.Code != http.StatusConflict || out["handle"] != "acme_private" || out["platform"] != "manual" {
		t.Errorf("again: %d %s", w.Code, w.Body)
	}

	// The form shows all of it, and what is taken out there is gone.
	var form ownProgram
	w, _ = doJSON(r, http.MethodGet, "/api/programs/own/acme_private", "")
	if err := json.Unmarshal(w.Body.Bytes(), &form); err != nil || form.Rules != in.Rules || form.OutOfScope != in.OutOfScope || form.URL != in.URL ||
		!strings.Contains(form.InScope, "*.acme.com") || form.Platform != "Self-hosted" {
		t.Fatalf("form: %s", w.Body)
	}
	form.URL = "acme.com/security"
	doJSON(r, http.MethodPut, "/api/programs/own/acme_private", ownProgramBody(t, form))
	if got := loadImportedPrograms()[0].URL; got != "https://acme.com/security" {
		t.Errorf("a link without https: %q", got)
	}
	form.Name, form.URL, form.OutOfScope, form.Rules, form.InScope = "Acme", "", "", "", "acme.com"
	if w, _ = doJSON(r, http.MethodPut, "/api/programs/own/acme_private", ownProgramBody(t, form)); w.Code != http.StatusOK {
		t.Fatalf("edit: %d %s", w.Code, w.Body)
	}
	p, err = loadHuntProgram("manual", "acme_private")
	if err != nil {
		t.Fatal(err)
	}
	if got := huntAssetNames(p.In); !slices.Equal(got, []string{"acme.com"}) || len(p.Out) != 0 || p.policy != "" || p.URL != "" || p.Name != "Acme" {
		t.Errorf("after the edit: in %v out %v policy %q url %q name %q", got, huntAssetNames(p.Out), p.policy, p.URL, p.Name)
	}
	if len(loadImportedPrograms()) != 1 {
		t.Errorf("programs: %+v", loadImportedPrograms())
	}

	if w, _ = doJSON(r, http.MethodDelete, "/api/programs/own/acme_private", ""); w.Code != http.StatusOK {
		t.Fatalf("delete: %d %s", w.Code, w.Body)
	}
	if hits := searchHuntPrograms("acme", 5); len(hits) != 0 {
		t.Errorf("still listed: %v", hits)
	}
	for _, m := range []string{http.MethodGet, http.MethodPut, http.MethodDelete} {
		if w, _ = doJSON(r, m, "/api/programs/own/acme_private", ownProgramBody(t, in)); w.Code != http.StatusNotFound {
			t.Errorf("%s after the delete: %d", m, w.Code)
		}
	}
	// Added again without rules, it does not have those of before.
	in.Rules = ""
	if w, _ = doJSON(r, http.MethodPost, "/api/programs/own", ownProgramBody(t, in)); w.Code != http.StatusCreated {
		t.Fatalf("add again: %d %s", w.Code, w.Body)
	}
	if pol, there, _ := db.GetProgramPolicy("manual", "acme_private"); there {
		t.Errorf("old rules came back: %q", pol.Policy)
	}
}

// An invitation of a platform has the platform's own handle, so a sync that brings it later
// brings the same program. One that a sync brought already is not added a second time.
func TestOwnProgramOfAPlatform(t *testing.T) {
	withTestDB(t)
	r := ownProgramRouter(roleAdmin)
	for _, c := range []struct{ platform, url, want string }{
		{"HackerOne", "https://hackerone.com/acme-vdp/policy?type=team", "acme-vdp"},
		{"Bugcrowd", "https://bugcrowd.com/engagements/acme-og", "acme-og"},
		{"Intigriti", "https://app.intigriti.com/researcher/programs/acme/acmebounty/detail", "acmebounty"},
		{"YesWeHack", "https://yeswehack.com/programs/acme-shop", "acme-shop"},
		{"", "https://hackerone.com/acme-vdp", "the_program"},
		{"HackerOne", "", "the_program"},
	} {
		if got := ownProgramHandle(ownProgram{Name: "The Program", Platform: c.platform, URL: c.url, InScope: "acme.com"}); got != c.want {
			t.Errorf("%s %s: %q, want %q", c.platform, c.url, got, c.want)
		}
	}
	if got := ownProgramHandle(ownProgram{Name: "برنامج", InScope: "*.acme.com\nacme.org"}); got != "acme_com" {
		t.Errorf("a name in another script: %q", got)
	}
	w, _ := doJSON(r, http.MethodPost, "/api/programs/own", ownProgramBody(t, ownProgram{Name: "Acme VDP", Platform: "HackerOne", URL: "https://hackerone.com/acme-vdp", InScope: "acme.com"}))
	if w.Code != http.StatusCreated {
		t.Fatalf("add: %d %s", w.Code, w.Body)
	}
	p, err := loadHuntProgram("manual", "acme-vdp")
	if err != nil || p.id.own() != "h1" {
		t.Fatalf("own platform %+v %v", p, err)
	}

	saveProgramsCache(programsCachePayload{Programs: []ProgramSummary{{Platform: "h1", Handle: "synced", Name: "Synced Inc"}}})
	w, out := doJSON(r, http.MethodPost, "/api/programs/own", ownProgramBody(t, ownProgram{Name: "Synced", Platform: "HackerOne", URL: "https://hackerone.com/synced", InScope: "synced.example.com"}))
	if w.Code != http.StatusConflict || out["platform"] != "h1" || out["handle"] != "synced" || !strings.Contains(w.Body.String(), "Synced Inc") {
		t.Errorf("a synced program: %d %s", w.Code, w.Body)
	}
	if len(loadImportedPrograms()) != 1 {
		t.Errorf("programs: %+v", loadImportedPrograms())
	}
}
