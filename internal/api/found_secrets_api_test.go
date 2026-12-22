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

// A list shows no value and no usable piece of one, however the text beside it
// writes the value and wherever that text was cut.
func TestFoundSecretsListHidesEveryForm(t *testing.T) {
	env := newMemberPagesEnv(t)
	r := foundSecretsRouter()
	odd := "Zm9v/YmFy+cX V4!" + strings.Repeat("q=", 8)
	long := "eyJ" + strings.Repeat("Qx/9", 1100)
	upper := url.QueryEscape(odd)
	lower := strings.NewReplacer("%2F", "%2f", "%2B", "%2b", "%3D", "%3d").Replace(upper)
	for name, in := range map[string]db.FoundSecret{
		"upper case":    {Secret: odd, Location: "https://a.example/f?sig=" + upper},
		"lower case":    {Secret: odd, Location: "https://b.example/f?sig=" + lower},
		"browser":       {Secret: odd, Location: "https://c.example/f?sig=" + strings.NewReplacer("+", "%20", "%21", "!").Replace(upper)},
		"cut location":  {Secret: long, Location: "https://d.example/cb#id_token=" + long},
		"cut, encoded":  {Secret: long, Location: "https://e.example/cb?t=" + strings.ToLower(url.QueryEscape("/")) + strings.ReplaceAll(url.QueryEscape(long), "%2F", "%2f")},
		"cut elsewhere": {Secret: long, Access: strings.Repeat("a", 1500) + long, Note: strings.Repeat("n", 3000) + " " + long, Location: "x"},
		"cut name":      {Secret: long, Name: "Token " + long, Location: "y"},
	} {
		if in.Name == "" {
			in.Name = name
		}
		in.Host = strings.ReplaceAll(strings.ReplaceAll(name, ",", ""), " ", "-") + ".example"
		id, _, err := db.AddFoundSecret(in)
		if err != nil {
			t.Fatal(name, err)
		}
		body := req(t, r, http.MethodGet, "/api/found-secrets?id="+jsonID(id), env.admin, nil).Body.String()
		target, err := db.GetFoundSecret(id)
		if err != nil {
			t.Fatal(err)
		}
		for _, piece := range []string{"YmFy", "qq", "q%3", "Qx/9Qx", "Qx%2f9Qx", "Qx%2F9Qx"} {
			if strings.Contains(body+foundSecretTarget(target), piece) {
				t.Errorf("%s: the list shows %q: %.400s", name, piece, body)
			}
		}
		if !strings.Contains(body, `\u003cthe value\u003e`) {
			t.Errorf("%s: nothing is hidden: %.400s", name, body)
		}
	}
	// A whole text that ends like the value begins is not cut.
	id, _, err := db.AddFoundSecret(db.FoundSecret{Name: "Stripe key", Host: "f.example", Secret: "sk_test_" + strings.Repeat("q", 12), Note: "It begins with sk_test_"})
	if err != nil {
		t.Fatal(err)
	}
	if s, _ := db.GetFoundSecret(id); redactFoundSecret(s).Note != "It begins with sk_test_" {
		t.Errorf("note = %q", redactFoundSecret(s).Note)
	}
}

// Who edits a text starts from the masked one. What the mask stands for is kept.
func TestFoundSecretEditKeepsWhatWasHidden(t *testing.T) {
	env := newMemberPagesEnv(t)
	r := foundSecretsRouter()
	const mask = "<the value>"
	words := "Sign in at /admin/ as admin, the admin panel is open"
	odd := "Zm9v/YmFy+cXV4cXV4"
	long := "eyJ" + strings.Repeat("Qx/9", 900)
	for _, c := range []struct {
		name, secret, note string
		edit               func(shown string) string
		want               string
	}{
		{"a sentence more", "admin", words, func(s string) string { return s + " Tried 22 Dec." }, words + " Tried 22 Dec."},
		{"a word less", "admin", words, func(s string) string { return strings.Replace(s, "Sign in", "Log in", 1) }, strings.Replace(words, "Sign in", "Log in", 1)},
		{"encoded", odd, "GET /f?sig=" + url.QueryEscape(odd), func(s string) string { return "Works: " + s }, "Works: GET /f?sig=" + url.QueryEscape(odd)},
		{"nothing", odd, "X-Key: " + odd, func(s string) string { return s }, "X-Key: " + odd},
		{"written by hand", odd, "Send it as a header", func(string) string { return "Send " + mask + " as a header" }, "Send " + mask + " as a header"},
		{"emptied", "admin", words, func(string) string { return "" }, ""},
		{"no room for the value", long, "X-Key: " + long + strings.Repeat("n", 300), func(s string) string { return s + strings.Repeat("m", 200) },
			"X-Key: " + mask + strings.Repeat("n", 300) + strings.Repeat("m", 200)},
	} {
		for _, over := range []string{"web", "mcp"} {
			id, _, err := db.AddFoundSecret(db.FoundSecret{Kind: "password", Name: "Login of " + over, Host: strings.ReplaceAll(c.name, " ", "-") + "." + over + ".example", Secret: c.secret, Note: c.note})
			if err != nil {
				t.Fatal(err)
			}
			s, err := db.GetFoundSecret(id)
			if err != nil {
				t.Fatal(err)
			}
			note := c.edit(redactFoundSecret(s).Note)
			if over == "web" {
				if w := req(t, r, http.MethodPatch, "/api/found-secrets/"+jsonID(id), env.admin, map[string]string{"note": note}); w.Code != http.StatusOK {
					t.Errorf("%s: %d %s", c.name, w.Code, w.Body)
				}
			} else if res := mcpUpdateFoundSecret(map[string]any{"id": float64(id), "note": note, "name": redactFoundSecret(s).Name}); res["isError"] == true {
				t.Errorf("%s: %v", c.name, res)
			}
			if s, _ = db.GetFoundSecret(id); s.Note != c.want || s.Name != "Login of "+over {
				t.Errorf("%s over %s: %q is now %.200q, want %.200q", c.name, over, s.Name, s.Note, c.want)
			}
		}
	}
}
