package api

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"

	"github.com/h0tak88r/AutoAR/internal/db"
)

func findingsAs(t *testing.T, role, method, path string, body any) string {
	t.Helper()
	r := gin.New()
	r.Use(func(c *gin.Context) { c.Set("auth_sub", "u"); c.Set("auth_role", role) })
	r.GET("/findings", apiListFindings)
	r.POST("/findings", apiCreateFinding)
	r.POST("/findings/bulk-add", apiFindingsBulkAdd)
	r.GET("/findings/:id", apiGetFinding)
	r.PATCH("/findings/:id", apiUpdateFinding)
	r.POST("/findings/:id/stage", apiFindingSetStage)
	r.GET("/collabs", apiListCollabFindings)
	raw, _ := json.Marshal(body)
	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, httptest.NewRequest(method, path, bytes.NewReader(raw)))
	if rec.Code != http.StatusOK {
		t.Fatalf("%s %s as %s: %d %s", method, path, role, rec.Code, rec.Body)
	}
	return rec.Body.String()
}

func createdID(t *testing.T, res map[string]any) (id int64) {
	t.Helper()
	if _, err := fmt.Sscanf(mcpOK(t, res), "created finding #%d", &id); err != nil {
		t.Fatal(err)
	}
	return id
}

// Agents leave the tokens of the test accounts in the evidence: only an admin reads them.
func TestMemberReadsEvidenceWithoutTokens(t *testing.T) {
	huntTestDB(t)
	if _, _, err := db.SaveTargetTestAccount(db.TargetTestAccount{Host: "app.acme.example", Program: "acme", Platform: "h1", Role: "attacker", Login: "alice@example.com", Secret: `al"ice-pass-1`}); err != nil {
		t.Fatal(err)
	}
	secrets := []string{"opaque-bearer-0123456789", "quoted-cookie", "ice-pass-1", "login-answer-0123456789", "by-its-name", "second-cookie", "header-of-a-curl"}
	id := createdID(t, mcpCallTool("create_finding", map[string]any{"title": "Admin API answers anyone", "host": "app.acme.example", "severity": "medium",
		"evidence": map[string]any{
			"shows": "alice sees the order of bob", "password": "by-its-name", "Set-Cookie": []any{"b=second-cookie"},
			"exchanges": []any{map[string]any{"kind": "login", "request": "POST /login HTTP/1.1\r\nHost: app.acme.example\r\n\r\n" + `{"user":"alice","value":"al\"ice-pass-1"}`,
				"response": "HTTP/1.1 200 OK\r\n\r\n" + `{"token":"login-answer-0123456789"}`}}},
		"request": "GET /orders/7 HTTP/1.1\r\nHost: app.acme.example\r\nCookie: a=\"quoted-cookie\"; b=2\r\nAuthorization: Bearer opaque-bearer-0123456789\r\n\r\n",
		"curl":    `curl -H "X-Api-Key: ` + secrets[6] + `" https://app.acme.example/orders/7`}))
	stored, err := db.GetFinding(id)
	if err != nil {
		t.Fatal(err)
	}
	text := "GET /orders/7 HTTP/1.1\nAuthorization: Bearer opaque-bearer-0123456789\nCookie: a=quoted-cookie\n\nbob's order"
	typed := &db.Finding{Title: "Typed in", Host: "app.acme.example", Evidence: text, Notes: text} // as the page's dialog does it
	if err := db.CreateFinding(typed); err != nil {
		t.Fatal(err)
	}

	for _, shared := range []int64{id, typed.ID} {
		if _, err := db.SetFindingCollab(shared, db.FindingCollabPatch{Collaborators: &[]db.Collaborator{{Name: "bob", Split: 50}}}, "u"); err != nil {
			t.Fatal(err)
		}
	}
	one, mcpOne := fmt.Sprintf("/findings/%d", id), map[string]any{"id": float64(id)}
	other := map[string]any{"id": float64(typed.ID)}
	reads := func(role, mcpRole string) map[string]string {
		mcp := func(tool string, args map[string]any) string { return mcpOK(t, mcpCallToolRole(mcpRole, tool, args)) }
		return map[string]string{
			"GET":                     findingsAs(t, role, http.MethodGet, one, nil),
			"GET typed":               findingsAs(t, role, http.MethodGet, fmt.Sprintf("/findings/%d", typed.ID), nil),
			"PATCH":                   findingsAs(t, role, http.MethodPatch, one, map[string]any{"owner": "u"}),
			"stage":                   findingsAs(t, role, http.MethodPost, one+"/stage", map[string]any{"stage": "not_reviewed"}),
			"stage typed":             findingsAs(t, role, http.MethodPost, fmt.Sprintf("/findings/%d/stage", typed.ID), map[string]any{"stage": "not_reviewed"}),
			"shared":                  findingsAs(t, role, http.MethodGet, "/collabs", nil),
			"list":                    findingsAs(t, role, http.MethodGet, "/findings", nil),
			"brief list":              findingsAs(t, role, http.MethodGet, "/findings?brief=1", nil),
			"get_finding":             mcp("get_finding", mcpOne),
			"get_finding typed":       mcp("get_finding", other),
			"update_finding":          mcp("update_finding", map[string]any{"id": float64(id), "cve": ""}),
			"list_findings":           mcp("list_findings", map[string]any{}),
			"set_finding_stage":       mcp("set_finding_stage", map[string]any{"id": float64(id), "stage": "not_reviewed"}),
			"set_finding_stage typed": mcp("set_finding_stage", map[string]any{"id": float64(typed.ID), "stage": "not_reviewed"}),
		}
	}
	for where, got := range reads("user", mcpRoleMember) {
		for _, s := range secrets {
			if strings.Contains(got, s) {
				t.Errorf("a member reads %q through %s: %s", s, where, got)
			}
		}
	}
	admin := reads("admin", mcpRoleAdmin)
	for _, where := range []string{"GET", "PATCH", "get_finding", "update_finding"} {
		for _, s := range secrets {
			if !strings.Contains(admin[where], s) {
				t.Errorf("an admin does not read %q through %s", s, where)
			}
		}
	}

	// What is left is still the evidence, and still JSON.
	var got struct {
		Finding db.Finding `json:"finding"`
	}
	if err := json.Unmarshal([]byte(findingsAs(t, "user", http.MethodGet, one, nil)), &got); err != nil {
		t.Fatal(err)
	}
	if _, ok := evidenceJSON(got.Finding.Evidence); !ok || !strings.Contains(got.Finding.Evidence, "alice sees the order of bob") {
		t.Errorf("evidence for a member: %s", got.Finding.Evidence)
	}
	if list, _ := storedExchanges(&got.Finding); len(list) != 2 {
		t.Errorf("%d requests left for a member, want 2", len(list))
	}
	if now, _ := db.GetFinding(id); now.Evidence != stored.Evidence {
		t.Errorf("reading changed what is stored: %s", now.Evidence)
	}
}

func TestHideFromMembersKeepsWhatIsHarmless(t *testing.T) {
	huntTestDB(t)
	plain := `{"note": "a <b> & 1.50", "request": "GET /x HTTP/1.1\r\nHost: a.example\r\nCookie: s=<ATTACKER_SESSION>"}`
	f := &db.Finding{Evidence: plain, Notes: "Two accounts, one order.", Short: "Two accounts, one order."}
	hideFromMembers(false, f, nil)
	if f.Evidence != plain || f.Notes != "Two accounts, one order." || f.Short != f.Notes {
		t.Errorf("changed: %+v", f)
	}
	if got := hideInEvidence(`{"order":9007199254740993,"password":"x"}`, memberMask()); got != `{"order":9007199254740993,"password":"(hidden)"}` {
		t.Errorf("a long id lost its digits: %s", got)
	}
	db.SetDB(nil) // the accounts cannot be read
	t.Setenv("DB_HOST", "postgres://127.0.0.1:1/none")
	if hide := memberMask(); hide("x") != "(hidden)" || hide("") != "" {
		t.Errorf("without the accounts a member reads %q", hide("x"))
	}
}

// A retest repeats the evidence: what it looked for, and what came back.
func TestMemberReadsARetestWithoutTokens(t *testing.T) {
	huntTestDB(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"access_token":"came-back-0123456789"}`))
	}))
	defer srv.Close()
	oldURL, oldClient := retestValidateURL, retestClient
	retestValidateURL, retestClient = func(string) error { return nil }, func() *http.Client { return srv.Client() }
	t.Cleanup(func() { retestValidateURL, retestClient = oldURL, oldClient })
	id := createdID(t, mcpCallTool("create_finding", map[string]any{"title": "Token endpoint", "host": "app.acme.example", "matched_at": srv.URL,
		"evidence": map[string]any{"body": `"access_token":"came-back-0123456789"`}}))
	for role, reads := range map[string]bool{mcpRoleMember: false, mcpRoleAdmin: true} {
		got := mcpOK(t, mcpCallToolRole(role, "retest_finding", map[string]any{"id": float64(id), "max_attempts": float64(1)}))
		if strings.Contains(got, "came-back-0123456789") != reads || !strings.Contains(got, "still_reproducible") {
			t.Errorf("%s: %s", role, got)
		}
	}
}

// Whoever saves a report, and however: its tokens do not stand in what is stored, and it is
// looked at.
func TestSavedReportsKeepNoTokensAndAreChecked(t *testing.T) {
	huntTestDB(t)
	newFakeEngine(t) // it sets the key that seals them
	const token = "sk-only-for-admins-0123456789"
	text := "# T\n\nAuthorization: Bearer " + token
	bulk := func(title string) map[string]any {
		return map[string]any{"findings": []any{map[string]any{"title": title, "host": "q.acme.example", "report_md": text}}}
	}
	byTitle := func(title string) int64 {
		list, _, err := db.ListFindings(db.FindingFilter{Q: title})
		if err != nil || len(list) != 1 {
			t.Fatalf("%s: %d findings %v", title, len(list), err)
		}
		return list[0].ID
	}
	for name, save := range map[string]func() int64{
		"create_finding": func() int64 {
			return createdID(t, mcpCallTool("create_finding", map[string]any{"title": "one", "host": "app.acme.example", "report_md": text}))
		},
		"bulk_add_findings": func() int64 {
			mcpOK(t, mcpCallTool("bulk_add_findings", bulk("Added by an agent")))
			return byTitle("Added by an agent")
		},
		"POST bulk-add": func() int64 {
			findingsAs(t, "user", http.MethodPost, "/findings/bulk-add", bulk("Pasted by a member"))
			return byTitle("Pasted by a member")
		},
		"PATCH by a member": func() int64 {
			f := &db.Finding{Title: "two", Host: "app.acme.example"}
			if err := db.CreateFinding(f); err != nil {
				t.Fatal(err)
			}
			findingsAs(t, "user", http.MethodPatch, fmt.Sprintf("/findings/%d", f.ID), map[string]any{"report_md": text})
			return f.ID
		},
	} {
		id := save()
		f, err := db.GetFinding(id)
		if err != nil || strings.Contains(f.ReportMD, token) || !strings.HasPrefix(f.ReportMD, "# T") {
			t.Errorf("%s stored %q %v", name, f.ReportMD, err)
		}
		w, err := db.GetFindingWriteup(id)
		if err != nil || w == nil || w.State != "queued" || w.Ask != db.WriteupCheck {
			t.Errorf("%s: no check is queued: %+v %v", name, w, err)
		}
		if got := findingsAs(t, "admin", http.MethodGet, fmt.Sprintf("/findings/%d", id), nil); !strings.Contains(got, token) {
			t.Errorf("%s: an admin lost the token: %s", name, got)
		}
	}
}

// A member, or their agent, saves back what they read: what was hidden from them stays.
func TestMemberSavesBackWhatWasHidden(t *testing.T) {
	huntTestDB(t)
	const cookie, bearer, pass = "session=stored-cookie", "Bearer stored-token-0123456789", "stored-pass"
	text := "Cookie: " + cookie + "\nTwo accounts, one order."
	raw := `{"exchanges":[{"kind":"exploit","request":"GET /x HTTP/1.1\r\nAuthorization: ` + bearer + `\r\nHost: a.example\r\n\r\n","shows":"<b>"}],"password":"` + pass + `"}`
	both := func(change func(notes, evidence string) (string, string)) func(*db.Finding) map[string]any {
		return func(f *db.Finding) map[string]any {
			n, e := change(f.Notes, f.Evidence)
			return map[string]any{"notes": n, "evidence": e}
		}
	}
	for name, c := range map[string]struct {
		evidence         string
		send             func(shown *db.Finding) map[string]any
		notes, evidence2 string // what is stored then; "" = refused, and as it was
	}{
		"the same":  {raw, both(func(n, e string) (string, string) { return n, e }), text, raw},
		"with more": {text, both(func(n, e string) (string, string) { return n + "\nmine", "mine\n" + e + "\n" }), text + "\nmine", "mine\n" + text},
		"JSON with more": {raw, both(func(n, e string) (string, string) {
			return n, strings.Replace(e, `"password"`, `"mine":"1 < 2","password"`, 1)
		}), text, strings.Replace(raw, `"password"`, `"mine":"1 < 2","password"`, 1)},
		"a new text":   {raw, both(func(string, string) (string, string) { return "all new", "all new" }), "all new", "all new"},
		"changed":      {raw, both(func(n, e string) (string, string) { return strings.Replace(n, "Two", "Three", 1), e }), "", ""},
		"JSON changed": {raw, both(func(n, e string) (string, string) { return "new", strings.Replace(e, "GET /x", "GET /y", 1) }), "", ""},
		"to read it":   {text, both(func(n, e string) (string, string) { return "see " + n, e }), "", ""},
		"to read a field": {raw, both(func(n, e string) (string, string) {
			return n, strings.Replace(e, `"password":"(hidden)"`, `"password":{"a":"(hidden)"}`, 1)
		}), "", ""},
		"cut in the token": {text, both(func(n, e string) (string, string) { return n, strings.Repeat("y", db.MaxFindingEvidence-20) + "\n" + e }), "", ""},
	} {
		for _, way := range []string{"PATCH", "update_finding"} {
			f := &db.Finding{Title: "Orders of others", Host: "app.acme.example", Notes: text, Evidence: c.evidence}
			if err := db.CreateFinding(f); err != nil {
				t.Fatal(err)
			}
			path := fmt.Sprintf("/findings/%d", f.ID)
			var got struct {
				Finding *db.Finding `json:"finding"`
			}
			if err := json.Unmarshal([]byte(findingsAs(t, "user", http.MethodGet, path, nil)), &got); err != nil {
				t.Fatal(err)
			}
			args, refused, answer := c.send(got.Finding), false, ""
			if way == "PATCH" {
				r := gin.New()
				r.PATCH("/findings/:id", apiUpdateFinding) // no role: not an admin
				body, _ := json.Marshal(args)
				rec := httptest.NewRecorder()
				r.ServeHTTP(rec, httptest.NewRequest(http.MethodPatch, path, bytes.NewReader(body)))
				refused, answer = rec.Code == http.StatusBadRequest, rec.Body.String()
			} else {
				args["id"] = float64(f.ID)
				res := mcpCallToolRole(mcpRoleMember, "update_finding", args)
				refused, answer = res["isError"] == true, fmt.Sprint(res["content"])
			}
			notes, evidence := c.notes, c.evidence2
			if notes == "" {
				notes, evidence = text, c.evidence
			}
			now, err := db.GetFinding(f.ID)
			if err != nil || refused != (c.notes == "") || now.Notes != notes || !sameEvidence(now.Evidence, evidence) {
				t.Errorf("%s, %s: refused %v %v\nnotes %q\nevidence %.300q", name, way, refused, err, now.Notes, now.Evidence)
			}
			for _, s := range []string{"stored-cookie", "stored-token", pass} {
				if strings.Contains(answer, s) {
					t.Errorf("%s, %s: the member reads %q: %.400s", name, way, s, answer)
				}
			}
		}
	}
	// An admin saw everything, and saves what they like.
	f := &db.Finding{Title: "Orders of others", Notes: text}
	if err := db.CreateFinding(f); err != nil {
		t.Fatal(err)
	}
	mcpOK(t, mcpCallTool("update_finding", map[string]any{"id": float64(f.ID), "notes": "Cookie: (hidden)"}))
	if now, _ := db.GetFinding(f.ID); now.Notes != "Cookie: (hidden)" {
		t.Errorf("an admin's notes: %q", now.Notes)
	}
}

func sameEvidence(a, b string) bool {
	x, isJSON := evidenceJSON(a)
	y, _ := evidenceJSON(b)
	return a == b || isJSON && evidenceText(x) == evidenceText(y)
}
