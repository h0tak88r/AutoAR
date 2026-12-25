package api

import (
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/h0tak88r/AutoAR/internal/accounts"
	"github.com/h0tak88r/AutoAR/internal/bugcrowd"
	"github.com/h0tak88r/AutoAR/internal/db"
	"github.com/tidwall/gjson"
)

func savePolicy(t *testing.T, platform, handle, text string) {
	t.Helper()
	if _, err := db.SaveProgramPolicies([]db.ProgramPolicy{{Platform: platform, Handle: handle, Policy: text}}); err != nil {
		t.Fatal(err)
	}
}

func programsTool(t *testing.T, args map[string]any) map[string]any {
	t.Helper()
	text, isErr := mcpToolText(t, mcpCallTool("programs", args))
	if isErr {
		t.Fatalf("programs %v: %s", args, text)
	}
	out := map[string]any{}
	if err := json.Unmarshal([]byte(text), &out); err != nil {
		t.Fatalf("%v: %s", err, text)
	}
	return out
}

// An agent gets the stored policy text with action=info, without any login at the platform.
func TestMCPProgramInfoHasThePolicyText(t *testing.T) {
	withTestDB(t)
	for _, platform := range []string{"h1", "bc", "it", "ywh"} {
		savePolicy(t, platform, "acme", "Rules of acme on "+platform)
		out := programsTool(t, map[string]any{"action": "info", "platform": platform, "handle": "acme"})
		if out["policy"] != "Rules of acme on "+platform || out["policy_updated_at"] == nil || out["policy_note"] != nil {
			t.Errorf("%s: policy %v, updated %v, note %v", platform, out["policy"], out["policy_updated_at"], out["policy_note"])
		}
	}
	// Without a text the agent reads why, and where the policy is.
	out := programsTool(t, map[string]any{"action": "info", "platform": "h1", "handle": "nothing-stored"})
	if out["policy"] != nil || !strings.Contains(out["policy_note"].(string), "HackerOne gave no policy text") ||
		out["policy_url"] != "https://hackerone.com/nothing-stored/policy" {
		t.Errorf("no policy: %v", out)
	}
}

func TestMCPLongPolicyComesInParts(t *testing.T) {
	withTestDB(t)
	long := strings.Repeat("é", mcpPolicyPart) + "the end"
	savePolicy(t, "h1", "acme", long)
	first := programsTool(t, map[string]any{"action": "info", "platform": "h1", "handle": "acme"})
	next, _ := first["policy_next_offset"].(float64)
	if first["policy"] != strings.Repeat("é", mcpPolicyPart) || int(next) != mcpPolicyPart || !strings.Contains(first["policy_note"].(string), "offset=40000") {
		t.Fatalf("first part: next %v, note %v", next, first["policy_note"])
	}
	rest := programsTool(t, map[string]any{"action": "policy", "program": "h1 acme", "offset": next})
	if rest["policy"] != "the end" || rest["policy_next_offset"] != nil || rest["scope_assets"] != nil {
		t.Fatalf("rest: %v", rest)
	}
}

// A Bugcrowd brief that is not stored is read with the API token, and kept.
func TestBugcrowdPolicyIsReadAndKept(t *testing.T) {
	withTestDB(t)
	tok := "Token " + strings.Repeat("r", 12) + ":" + strings.Repeat("s", 24)
	if _, err := db.UpsertBBPAccount(db.BBPAccount{Platform: "bc", Label: "main", Token: tok, Enabled: true}); err != nil {
		t.Fatal(err)
	}
	oL, oB, oT := bcListEngagements, bcEngagementBrief, bcAccountToken
	t.Cleanup(func() { bcListEngagements, bcEngagementBrief, bcAccountToken = oL, oB, oT; bcPoliciesAt.Store(0) })
	bcAccountToken = func(a accounts.Account) string { return a.Token }
	bcListEngagements = func(string) ([]bugcrowd.Engagement, error) {
		return []bugcrowd.Engagement{{ID: "e1", Code: "acme"}, {ID: "e2", Code: "globex"}}, nil
	}
	asked := []string{}
	bcEngagementBrief = func(_, id string) (string, error) {
		asked = append(asked, id)
		return "brief " + id, nil
	}
	if pol := programPolicyOf("bc", "acme"); pol.Text != "brief e1" || pol.Source != "live" {
		t.Fatalf("first read: %+v", pol)
	}
	if pol := programPolicyOf("bc", "acme"); pol.Text != "brief e1" || pol.Source != "stored" || len(asked) != 1 {
		t.Fatalf("second read: %+v after %v", pol, asked)
	}
	// The daily round reads all of them, once a day.
	bcPoliciesAt.Store(0)
	list := []ProgramSummary{{Platform: "bc", Handle: "acme"}, {Platform: "bc", Handle: "globex"}, {Platform: "bc", Handle: "gone"}, {Platform: "h1", Handle: "acme"}}
	refreshBCPolicies(list)
	refreshBCPolicies(list)
	if strings.Join(asked, " ") != "e1 e1 e2" {
		t.Errorf("asked %v", asked)
	}
	if p, ok, _ := db.GetProgramPolicy("bc", "globex"); !ok || p.Policy != "brief e2" {
		t.Errorf("globex: %+v", p)
	}
}

func TestIntigritiRules(t *testing.T) {
	for in, want := range map[string]string{
		`{"description":" Be kind. ","testingRequirements":{"intigritiMe":true,"automatedTooling":5,"userAgent":"acme-test","requestHeader":"X-Bounty: {Username}"}}`: "Be kind.\n\nUser-Agent: acme-test\n\nRequest header: X-Bounty: {Username}\n\nAutomated tooling: max. 5 requests per second\n\nTest accounts: register with your @intigriti.me address",
		`{"description":"Be kind.","testingRequirements":{"intigritiMe":false,"automatedTooling":0,"userAgent":null,"requestHeader":null}}`:                           "Be kind.\n\nAutomated tooling: not allowed",
		`{"description":"Be kind.","testingRequirements":{"intigritiMe":false,"automatedTooling":null}}`:                                                              "Be kind.",
		`{}`: "",
	} {
		if got := intigritiRules(gjson.Parse(in)); got != want {
			t.Errorf("%s:\n got %q\nwant %q", in, got, want)
		}
	}
}

func TestValidProgramRef(t *testing.T) {
	for _, ok := range [][2]string{{"h1", "acme_bbp"}, {"it", "acme"}, {"it", "a&b"}, {"it", "café"}} {
		if !validProgramRef(ok[0], ok[1]) {
			t.Errorf("%v should be valid", ok)
		}
	}
	for _, bad := range [][2]string{{"", "acme"}, {"h1", "a&b"}, {"h1", "a/b"}, {"it", ""}, {"it", ".."}, {"it", "a/b"}, {"it", `a\b`}, {"it", "a%2fb"},
		{"it", "a?b"}, {"it", "a#b"}, {"it", "a\nb"}, {"it", "<b>"}, {"it", strings.Repeat("a", 129)}} {
		if validProgramRef(bad[0], bad[1]) {
			t.Errorf("%v should be rejected", bad)
		}
	}
}

// The panel of a program opens although its handle has an "&", and says why it has no policy.
func TestProgramPanelOfAnIntigritiNameWithAnd(t *testing.T) {
	withTestDB(t)
	r := gin.New()
	r.GET("/d", func(c *gin.Context) { c.Set("auth_role", roleAdmin); apiProgramDetail(c) })
	r.GET("/p", apiProgramPolicy)
	q := "?platform=it&handle=" + url.QueryEscape("a&b")
	if code, out := coverageDo(t, r, http.MethodGet, "/d"+q, nil); code != http.StatusOK || out["handle"] != "a&b" {
		t.Errorf("detail: %d %v", code, out)
	}
	if code, out := coverageDo(t, r, http.MethodGet, "/p"+q, nil); code != http.StatusOK || out["text"] != nil || !strings.Contains(out["note"].(string), "Intigriti") {
		t.Errorf("policy: %d %v", code, out)
	}
	savePolicy(t, "it", "a&b", "Be kind.")
	if code, out := coverageDo(t, r, http.MethodGet, "/p"+q, nil); code != http.StatusOK || out["text"] != "Be kind." || out["source"] != "stored" {
		t.Errorf("stored policy: %d %v", code, out)
	}
}

// A HackerOne that does not answer must not keep the panel on "Loading".
func TestProgramDetailDoesNotWaitForHackerOne(t *testing.T) {
	withTestDB(t)
	prevAnon, prevSess, prevWait := h1MetricsAnonPost, h1MetricsSessionPost, h1MetricsWait
	release, done := make(chan struct{}), make(chan struct{})
	h1MetricsAnonPost = func(string) (string, int, error) { <-release; return "", http.StatusBadGateway, nil }
	h1MetricsSessionPost = func(string) (string, int, error) { defer close(done); return "", http.StatusBadGateway, nil }
	h1MetricsWait = 50 * time.Millisecond
	t.Cleanup(func() { h1MetricsAnonPost, h1MetricsSessionPost, h1MetricsWait = prevAnon, prevSess, prevWait })
	r := gin.New()
	r.GET("/d", func(c *gin.Context) { c.Set("auth_role", roleAdmin); apiProgramDetail(c) })
	begin := time.Now()
	code, out := coverageDo(t, r, http.MethodGet, "/d?platform=h1&handle=slowpoke", nil)
	if code != http.StatusOK || out["metrics"] != nil || time.Since(begin) > 5*time.Second {
		t.Errorf("%d after %s: %v", code, time.Since(begin), out)
	}
	close(release)
	<-done
}
