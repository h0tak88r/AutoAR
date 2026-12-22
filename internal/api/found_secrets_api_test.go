package api

import (
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"

	"github.com/h0tak88r/AutoAR/internal/db"
)

// The routes behind the page "Leaked keys", on the real auth chain wired as
// api.go does (see huntAccountsRouter for why not SetupAPI). That they are
// admin-only on the real table is asserted by TestAdminOnlyRoutesRejectViewer.
func foundSecretsRouter() *gin.Engine {
	gin.SetMode(gin.TestMode)
	r := gin.New()
	g := r.Group("/api", supabaseJWTAuth())
	g.GET("/found-secrets", requireAdmin(), apiListFoundSecrets)
	g.GET("/found-secrets/:id/reveal", requireAdmin(), apiRevealFoundSecret)
	g.PATCH("/found-secrets/:id", requireAdmin(), apiUpdateFoundSecret)
	g.DELETE("/found-secrets/:id", requireAdmin(), apiDeleteFoundSecret)
	return r
}

type foundSecretsPage struct {
	Rows     []leakedKeyRow `json:"rows"`
	Total    int            `json:"total"`
	Statuses map[string]int `json:"statuses"`
	Programs []string       `json:"programs"`
}

func TestFoundSecretsAPI(t *testing.T) {
	env := newMemberPagesEnv(t)
	r := foundSecretsRouter()
	key, login := "sk_fixture_"+strings.Repeat("q", 12), "deploy-bot-7" // built at runtime: not a real key
	add := func(in db.FoundSecret) int64 {
		t.Helper()
		id, _, err := db.AddFoundSecret(in)
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	refused := add(db.FoundSecret{Kind: "token", Name: "Old token", Host: "old.example.com", Program: "beta", Secret: "refused-value-1", Status: db.SecretInvalid,
		Access: huntReachRefused, Source: huntCoverageSource, Agent: "AutoAR Hunt", Session: "hunt 7"})
	untried := add(db.FoundSecret{Kind: "password", Name: "Mail password", Host: "mail.example.com", Program: "acme", Secret: "untried-value-1",
		Access: huntReachUnknown, Source: huntCoverageSource, Agent: "AutoAR Hunt", Session: "hunt 7"})
	opens := add(db.FoundSecret{Kind: "api_key", Name: "Payment key " + key, Host: "shop.example.com", Program: "acme", Login: login, Secret: key,
		Location: "https://shop.example.com/pay?key=" + url.QueryEscape(key), Status: db.SecretValid, Access: "Reads all orders", FindingID: 42, Source: "mcp", Agent: "recon-agent"})
	all := []struct{ method, path string }{
		{http.MethodGet, "/api/found-secrets"}, {http.MethodGet, "/api/found-secrets/" + jsonID(opens) + "/reveal"},
		{http.MethodPatch, "/api/found-secrets/" + jsonID(opens)}, {http.MethodDelete, "/api/found-secrets/" + jsonID(opens)},
	}
	for _, rt := range all {
		if w := req(t, r, rt.method, rt.path, env.member, map[string]string{"status": "revoked"}); w.Code != http.StatusForbidden || strings.Contains(w.Body.String(), key) {
			t.Errorf("member %s %s = %d %s", rt.method, rt.path, w.Code, w.Body.String())
		}
		if w := req(t, r, rt.method, rt.path, "", nil); w.Code != http.StatusUnauthorized {
			t.Errorf("nobody %s %s = %d", rt.method, rt.path, w.Code)
		}
	}

	list := func(query string) foundSecretsPage {
		t.Helper()
		w := req(t, r, http.MethodGet, "/api/found-secrets"+query, env.admin, nil)
		if w.Code != http.StatusOK {
			t.Fatalf("list%s = %d %s", query, w.Code, w.Body.String())
		}
		for _, leak := range []string{key, login, "refused-value-1", "untried-value-1"} {
			if strings.Contains(w.Body.String(), leak) {
				t.Errorf("list%s shows %q: %s", query, leak, w.Body.String())
			}
		}
		var page foundSecretsPage
		decodeJSON(t, w.Body.Bytes(), &page)
		return page
	}
	p := list("")
	if len(p.Rows) != 3 || p.Rows[0].ID != opens || p.Rows[1].ID != untried || p.Rows[2].ID != refused {
		t.Fatalf("order = %+v", p.Rows)
	}
	if got := p.Rows[0]; got.Name != "Payment key <the value>" || got.Location != "https://shop.example.com/pay?key=<the value>" || !got.HasLogin ||
		got.Access != "Reads all orders" || got.FindingID != 42 || got.Source != "mcp" || got.Agent != "recon-agent" {
		t.Errorf("row = %+v", got)
	}
	if p.Rows[1].Access != "" || p.Rows[1].Session != "hunt 7" || p.Rows[2].Access != huntReachRefused {
		t.Errorf("what they open = %q, %q", p.Rows[1].Access, p.Rows[2].Access)
	}
	if p.Total != 3 || p.Statuses["valid"] != 1 || p.Statuses["unverified"] != 1 || strings.Join(p.Programs, " ") != "acme beta" {
		t.Errorf("total %d, statuses %v, programs %q", p.Total, p.Statuses, p.Programs)
	}
	for query, want := range map[string][]int64{
		"?status=invalid": {refused}, "?program=acme": {opens, untried}, "?q=ORDERS+shop": {opens}, "?limit=1&offset=1": {untried},
		"?id=" + jsonID(untried): {untried}, "?q=" + url.QueryEscape(key+" nothing"): {}, "?q=untried-value-1": {}, "?program=acme&status=invalid": {},
	} {
		var got []int64
		for _, row := range list(query).Rows {
			got = append(got, row.ID)
		}
		if len(got) != len(want) || (len(want) > 0 && (got[0] != want[0] || got[len(got)-1] != want[len(want)-1])) {
			t.Errorf("list%s = %v, want %v", query, got, want)
		}
	}
	if w := req(t, r, http.MethodGet, "/api/found-secrets?status=owned", env.admin, nil); w.Code != http.StatusBadRequest {
		t.Errorf("unknown status = %d", w.Code)
	}

	one := "/api/found-secrets/" + jsonID(opens)
	w := req(t, r, http.MethodGet, one+"/reveal", env.admin, nil)
	var full struct{ Login, Secret string }
	decodeJSON(t, w.Body.Bytes(), &full)
	if w.Code != http.StatusOK || full.Secret != key || full.Login != login || w.Header().Get("Cache-Control") != "no-store" {
		t.Errorf("reveal = %d %s %q", w.Code, w.Body.String(), w.Header().Get("Cache-Control"))
	}

	// Status and note. What the hunt could not know is not shown against a person's status.
	w = req(t, r, http.MethodPatch, one, env.admin, map[string]string{"status": "reported", "note": "Sent, the header was X-Key: " + key})
	if w.Code != http.StatusOK || strings.Contains(w.Body.String(), key) || !strings.Contains(w.Body.String(), `"status":"reported"`) {
		t.Errorf("update = %d %s", w.Code, w.Body.String())
	}
	if s, err := db.GetFoundSecret(opens); err != nil || s.Status != db.SecretReported || !strings.HasPrefix(s.Note, "Sent, ") || s.Access != "Reads all orders" {
		t.Errorf("stored = %+v %v", s, err)
	}
	req(t, r, http.MethodPatch, "/api/found-secrets/"+jsonID(refused), env.admin, map[string]string{"status": "valid"})
	if row := list("?id=" + jsonID(refused)).Rows[0]; row.Status != "valid" || row.Access != "" {
		t.Errorf("a refused key that a person got in with = %+v", row)
	}
	for _, bad := range []struct {
		method, path string
		body         any
		want         int
	}{
		{http.MethodPatch, one, map[string]string{"status": "owned"}, 400}, {http.MethodPatch, one, map[string]string{}, 400}, {http.MethodPatch, one, "text", 400},
		{http.MethodPatch, "/api/found-secrets/999", map[string]string{"note": "x"}, 404}, {http.MethodGet, "/api/found-secrets/999/reveal", nil, 404},
		{http.MethodGet, "/api/found-secrets/abc/reveal", nil, 400}, {http.MethodDelete, "/api/found-secrets/999", nil, 404},
	} {
		if w := req(t, r, bad.method, bad.path, env.admin, bad.body); w.Code != bad.want || strings.Contains(w.Body.String(), key) {
			t.Errorf("%s %s %v = %d %s, want %d", bad.method, bad.path, bad.body, w.Code, w.Body.String(), bad.want)
		}
	}
	if w := req(t, r, http.MethodDelete, one, env.admin, nil); w.Code != http.StatusOK {
		t.Errorf("delete = %d %s", w.Code, w.Body.String())
	}
	if _, err := db.GetFoundSecret(opens); err != db.ErrFoundSecretNotFound {
		t.Errorf("the row survived: %v", err)
	}

	events, err := db.ListAuditEvents(50, "adm", "")
	if err != nil {
		t.Fatal(err)
	}
	var log []string
	for _, e := range events {
		if strings.Contains(e.Target+e.Detail, key) || strings.Contains(e.Target+e.Detail, login) {
			t.Errorf("the audit entry %s holds the value: %s %s", e.Action, e.Target, e.Detail)
		}
		log = append(log, e.Action+" "+e.Detail)
	}
	if got := strings.Join(log, " | "); got != "found_secret.delete via UI | found_secret.update status: invalid to valid | "+
		"found_secret.update status: valid to reported, note | found_secret.reveal fields: login,secret" {
		t.Errorf("audit log = %s", got)
	}
}
