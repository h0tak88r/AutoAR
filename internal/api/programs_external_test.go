package api

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"

	"github.com/h0tak88r/AutoAR/internal/bbcatalog"
	"github.com/h0tak88r/AutoAR/internal/db"
)

func externalFrom(t *testing.T, answers map[string]string) {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if a, ok := answers[r.URL.Path]; ok {
			fmt.Fprint(w, a)
			return
		}
		http.NotFound(w, r)
	}))
	old := bbcatalog.As93API
	bbcatalog.As93API = srv.URL
	bbcatalog.ForgetAs93()
	t.Cleanup(func() { srv.Close(); bbcatalog.As93API = old; bbcatalog.ForgetAs93() })
}

const externalList = `{"programs":[
	{"company":"Acme","url":"https://www.acme.com/security/","slug":"acme","rewards":["*bounty"],"safe_harbor":"full","domains":["*.acme.com","Web application APIs"],"min_payout":100,"max_payout":5000,"currency":"EUR"},
	{"company":"Beta Pay","url":"https://immunefi.com/bug-bounty/betapay/","slug":"beta-pay","rewards":["*bounty"]},
	{"company":"Gamma, Inc.","url":"https://gamma.example","slug":"gamma","rewards":["*bounty"]},
	{"company":"Delta","url":"https://hackerone.com/delta","slug":"delta","rewards":["*bounty"]},
	{"company":"Epsilon","url":"https://epsilon.example","slug":"epsilon","rewards":["*bounty"],"managed":true},
	{"company":"Zeta","url":"https://zeta.example","slug":"zeta","rewards":["*bounty"]},
	{"company":"Script","url":"javascript:alert(1)","slug":"script","rewards":["*bounty"]},
	{"company":"Path","url":"https://path.example","slug":"../path","rewards":["*bounty"]},
	{"company":"Acme","url":"https://acme.com/security","slug":"acme","rewards":["*bounty"]}]}`

const externalAcme = `{"program":{"slug":"acme","description":"Be kind.","contact":"mailto:security@acme.com","domains":["www.acme.com (Main website)","All subdomains (*.acme.com)","Web application APIs"],
	"out_of_scope":["blog.acme.com","Third-party services"],"excluded_methods":["dos","automated_scanning"],"payout_table":{"critical":5000,"low":100},"min_payout":100,"max_payout":5000,"currency":"EUR"}}`

func handlesOf(list []ProgramSummary) string {
	var out []string
	for _, p := range list {
		out = append(out, p.Platform+" "+p.Handle)
	}
	slices.Sort(out)
	return strings.Join(out, ", ")
}

func TestExternalScope(t *testing.T) {
	got := externalScope([]string{"www.acme.net (Main website)", "All subdomains (*.acme.com)", "*.acme.com", "Everything except *.old.acme.com", "a.acme.com, b.acme.com", "Payment APIs"})
	if want := []string{"www.acme.net", "*.acme.com", "Everything except *.old.acme.com", "a.acme.com", "b.acme.com", "Payment APIs"}; !slices.Equal(got, want) {
		t.Errorf("got %q, want %q", got, want)
	}
	for in, want := range map[string]string{"Acme Bug Bounty Program": "acme", "ACME, Inc.": "acme", "WEB.DE": "webde", "برنامج": "برنامج", "Bug Bounty": ""} {
		if got := plainProgramName(in); got != want {
			t.Errorf("%q is %q, want %q", in, got, want)
		}
	}
}

// The list has only what no platform here has, and nothing follows its hosts until the
// program was added.
func TestExternalPrograms(t *testing.T) {
	withTestDB(t)
	externalFrom(t, map[string]string{"/programs.json": externalList, "/programs/acme.json": externalAcme})
	if _, err := db.UpsertCatalogProgram(db.CatalogProgram{Source: "bc", Handle: "zeta-og", Company: "Zeta Bug Bounty", URL: "https://bugcrowd.com/engagements/zeta-og", OffersBounty: true}); err != nil {
		t.Fatal(err)
	}
	list, err := fetchExternalPrograms([]ProgramSummary{{Platform: "h1", Handle: "gamma_bbp", Name: "Gamma"}})
	if err != nil || handlesOf(list) != "ext acme, ext beta-pay" {
		t.Fatalf("list = %s, %v", handlesOf(list), err)
	}
	acme, beta := list[0], list[1]
	if acme.ExternalPlatform != "Self-hosted" || !acme.SafeHarbor || acme.ScopeTargets != 2 || acme.Metrics == nil || acme.Metrics.BountyMax != 5000 || acme.Metrics.Currency != "EUR" || acme.LatestTargetUpdatedAt != "" {
		t.Errorf("acme = %+v", acme)
	}
	if beta.ExternalPlatform != "Immunefi" || beta.Metrics != nil {
		t.Errorf("beta = %+v", beta)
	}
	saveProgramsCache(programsCachePayload{Programs: list, GeneratedAt: time.Now()})

	r := gin.New()
	r.Use(func(c *gin.Context) { c.Set("auth_role", roleMember); c.Next() })
	r.GET("/list", apiListPrograms)
	r.GET("/detail", apiProgramDetail)
	r.GET("/policy", apiProgramPolicy)
	registerOwnProgramRoutes(r.Group("/api"))
	listed := func(platform string) string {
		w, _ := doJSON(r, http.MethodGet, "/list?platform="+platform, "")
		var out struct{ Programs []ProgramSummary }
		if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
			t.Fatal(err)
		}
		return handlesOf(out.Programs)
	}
	if all, ext, ha := listed("all"), listed("ext"), listed("ha"); all != "ext acme, ext beta-pay" || ext != all || ha != "" {
		t.Errorf("all %q, ext %q, ha %q", all, ext, ha)
	}

	_, d := doJSON(r, http.MethodGet, "/detail?platform=ext&handle=acme&name=Acme", "")
	if got := fmt.Sprint(d["assets"], d["out_of_scope"]); got != "[www.acme.com *.acme.com Web application APIs] [blog.acme.com Third-party services]" {
		t.Errorf("scope = %s", got)
	}
	if m, _ := d["metrics"].(map[string]any); m["bounty_max"] != 5000.0 || m["bounty_table"] == nil {
		t.Errorf("metrics = %v", d["metrics"])
	}
	_, pol := doJSON(r, http.MethodGet, "/policy?platform=ext&handle=acme", "")
	text, _ := pol["text"].(string)
	if text != "Be kind.\n\nNot allowed: dos, automated scanning\nReport to: security@acme.com" || pol["url"] != "https://www.acme.com/security/" {
		t.Errorf("policy = %v", pol)
	}
	// One that the site has no details of still opens, and one that is not listed is not asked for.
	if _, pol = doJSON(r, http.MethodGet, "/policy?platform=ext&handle=beta-pay", ""); pol["text"] != nil || !strings.Contains(fmt.Sprint(pol["note"]), "only its link") || pol["url"] == "" {
		t.Errorf("policy without details = %v", pol)
	}
	if _, pol = doJSON(r, http.MethodGet, "/policy?platform=ext&handle=nobody", ""); !strings.Contains(fmt.Sprint(pol["note"]), "no longer in the list") {
		t.Errorf("policy of a stranger = %v", pol)
	}

	// Shown, and nothing more.
	if all, web := programScopeAssets("ext", "acme"); len(all)+len(web) != 0 {
		t.Errorf("scans read %v %v", all, web)
	}
	if s := triageScopeFor("shop.acme.com"); s.Status != "unknown" {
		t.Errorf("scope_check = %+v", s)
	}
	if hits := searchHuntPrograms("acme", 5); len(hits) != 0 {
		t.Errorf("New hunt lists %v", hits)
	}
	if n, _, _ := db.GetProgramPolicy("ext", "acme"); n.Policy != "" {
		t.Errorf("stored policy = %q", n.Policy)
	}

	// Added, it is a program of our own and no external one any more.
	own := ownProgram{Name: "Acme Security", URL: "https://acme.com/security", Platform: "Self-hosted", InScope: "*.acme.com", OutOfScope: "blog.acme.com", Rules: text}
	if w, _ := doJSON(r, http.MethodPost, "/api/programs/own", ownProgramBody(t, own)); w.Code != http.StatusCreated {
		t.Fatalf("add: %d %s", w.Code, w.Body)
	}
	if all, ext := listed("all"), listed("ext"); all != "ext beta-pay, manual acme_security" || ext != "ext beta-pay" {
		t.Errorf("after the add: all %q, ext %q", all, ext)
	}
	if s := triageScopeFor("shop.acme.com"); s.Status != "in" {
		t.Errorf("scope_check after the add = %+v", s)
	}
}

func TestExternalProgramsMCP(t *testing.T) {
	r, admin := mcpTestSetup(t)
	_, member := mcpMemberIssue(t, "external-member")
	externalFrom(t, map[string]string{"/programs.json": externalList, "/programs/acme.json": externalAcme})
	list, err := fetchExternalPrograms(nil)
	if err != nil {
		t.Fatal(err)
	}
	saveProgramsCache(programsCachePayload{Programs: list, GeneratedAt: time.Now()})
	for _, tok := range []string{admin, member} {
		ask := func(args map[string]any) string {
			_, out := mcpCall(t, r, tok, "tools/call", map[string]any{"name": "programs", "arguments": args}, 1)
			text, isErr := mcpRPCText(t, out)
			if isErr {
				t.Errorf("%v: %s", args, text)
			}
			return text
		}
		if got := ask(map[string]any{"action": "list", "platform": "ext", "q": "acme"}); !strings.Contains(got, `"handle": "acme"`) || strings.Contains(got, "beta-pay") {
			t.Errorf("list = %s", got)
		}
		info := ask(map[string]any{"action": "info", "platform": "ext", "handle": "acme"})
		for _, want := range []string{"*.acme.com", "blog.acme.com", "Not allowed: dos, automated scanning", "program_import", "https://www.acme.com/security/"} {
			if !strings.Contains(info, want) {
				t.Errorf("info misses %q: %s", want, info)
			}
		}
	}
}

// The site's own link of a program, and what two writers make of it.
func TestPlainProgramLink(t *testing.T) {
	for in, want := range map[string]string{"https://www.Acme.com/Security/?a=1#top": "acme.com/Security", "acme.com": "", "": ""} {
		if got := plainProgramLink(in); got != want {
			t.Errorf("%q is %q, want %q", in, got, want)
		}
	}
}
