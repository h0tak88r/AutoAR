package api

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/h0tak88r/AutoAR/internal/db"
)

// The bundled catalog is the whole point: if it does not parse, the table stays
// empty and the feature is exactly as broken as it was before.
func TestKeyhackCatalogParses(t *testing.T) {
	cat, err := keyhackCatalog()
	if err != nil {
		t.Fatalf("keyhackCatalog: %v", err)
	}
	if len(cat) < 20 {
		t.Errorf("catalog has only %d templates", len(cat))
	}
	seen := map[string]bool{}
	for _, tpl := range cat {
		if seen[tpl.Keyname] {
			// keyname is the upsert key, so a duplicate silently overwrites.
			t.Errorf("duplicate keyname %q", tpl.Keyname)
		}
		seen[tpl.Keyname] = true
		if tpl.Notes == "" || tpl.Description == "" {
			t.Errorf("%s: missing description/notes — the notes are what stop an over-claim", tpl.Keyname)
		}
	}
	// The providers the dashboard's key patterns detect must be covered, or a
	// detected key still has no validation step.
	for _, want := range []string{"GitHub", "Slack", "Stripe", "SendGrid", "Twilio", "OpenAI", "Discord", "Telegram", "Google", "AWS", "MongoDB", "PostgreSQL", "Redis"} {
		found := false
		for name := range seen {
			if strings.Contains(name, want) {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("no template covers %q", want)
		}
	}
}

// Every HTTP template must carry the {{KEY}} placeholder, or rendering silently
// produces a command that does not use the key being validated.
func TestKeyhackTemplatesCarryThePlaceholder(t *testing.T) {
	cat, err := keyhackCatalog()
	if err != nil {
		t.Fatalf("keyhackCatalog: %v", err)
	}
	for _, tpl := range cat {
		if !strings.Contains(tpl.CommandTemplate, "{{KEY}}") {
			// A few (AWS, GCP, MySQL) legitimately need more than one value and
			// document placeholders of their own; they must still say so.
			if !strings.Contains(tpl.CommandTemplate, "<") {
				t.Errorf("%s: command has no {{KEY}} and no <placeholder>: %q", tpl.Keyname, tpl.CommandTemplate)
			}
		}
	}
}

func TestSeedKeyhackTemplatesPopulatesTheTable(t *testing.T) {
	setupCredsTestDB(t)

	before, err := db.ListKeyhackTemplates()
	if err != nil {
		t.Fatalf("ListKeyhackTemplates: %v", err)
	}
	if len(before) != 0 {
		t.Fatalf("fresh database already has %d templates", len(before))
	}

	SeedKeyhackTemplates()

	after, err := db.ListKeyhackTemplates()
	if err != nil {
		t.Fatalf("ListKeyhackTemplates: %v", err)
	}
	cat, _ := keyhackCatalog()
	if len(after) != len(cat) {
		t.Errorf("seeded %d templates, catalog has %d", len(after), len(cat))
	}

	// Upsert, not insert: seeding twice must not duplicate.
	SeedKeyhackTemplates()
	again, _ := db.ListKeyhackTemplates()
	if len(again) != len(after) {
		t.Errorf("re-seeding changed the row count: %d -> %d", len(after), len(again))
	}

	// Search is what the UI and the MCP tool both use.
	hits, err := db.SearchKeyhackTemplates("slack")
	if err != nil {
		t.Fatalf("SearchKeyhackTemplates: %v", err)
	}
	if len(hits) == 0 {
		t.Error("searching for slack found nothing after seeding")
	}
}

// The MCP tool reported an empty catalog before; after seeding it must return
// real templates.
func TestKeyhackSearchToolAfterSeeding(t *testing.T) {
	setupCredsTestDB(t)
	SeedKeyhackTemplates()

	got := slCall(t, "keyhack_search", map[string]any{"q": "github"})
	if strings.Contains(got, "No keyhack templates are stored") {
		t.Fatalf("tool still reports an empty catalog: %q", got)
	}
	if !strings.Contains(got, "api.github.com") {
		t.Errorf("result does not carry the validation URL: %q", got)
	}

	all := slCall(t, "keyhack_search", map[string]any{})
	if strings.Contains(all, "No keyhack templates are stored") {
		t.Errorf("listing everything still reports empty: %q", all)
	}
}

func keyhackRouter() *gin.Engine {
	r := gin.New()
	r.POST("/keyhack/search", keyhackSearch)
	r.POST("/keyhack/validate", keyhackValidate)
	r.GET("/api/keyhacks", apiListKeyhacks)
	return r
}

func postJSON(t *testing.T, r *gin.Engine, path string, payload map[string]any) (int, map[string]any) {
	t.Helper()
	b, _ := json.Marshal(payload)
	req := httptest.NewRequest(http.MethodPost, path, bytes.NewReader(b))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	var out map[string]any
	_ = json.Unmarshal(w.Body.Bytes(), &out)
	return w.Code, out
}

// Both endpoints used to spawn `autoar keyhack`, a command that does not exist,
// so they always produced a failed scan instead of an answer.
func TestKeyhackEndpointsAnswerDirectly(t *testing.T) {
	setupCredsTestDB(t)
	SeedKeyhackTemplates()
	r := keyhackRouter()

	code, body := postJSON(t, r, "/keyhack/search", map[string]any{"query": "stripe"})
	if code != http.StatusOK {
		t.Fatalf("search: status %d (%v)", code, body)
	}
	if _, isScan := body["scan_id"]; isScan {
		t.Error("search still starts a scan instead of answering")
	}
	if n, _ := body["count"].(float64); n == 0 {
		t.Errorf("search returned no templates: %v", body)
	}

	code, body = postJSON(t, r, "/keyhack/validate", map[string]any{
		"provider": "github", "api_key": "ghp_EXAMPLEKEY",
	})
	if code != http.StatusOK {
		t.Fatalf("validate: status %d (%v)", code, body)
	}
	cmd, _ := body["command"].(string)
	if !strings.Contains(cmd, "ghp_EXAMPLEKEY") {
		t.Errorf("rendered command does not carry the key: %q", cmd)
	}
	if strings.Contains(cmd, "{{KEY}}") {
		t.Errorf("placeholder left unsubstituted: %q", cmd)
	}
	// The key belongs to someone else — rendering must not imply it was sent.
	if executed, ok := body["executed"].(bool); !ok || executed {
		t.Error("validate must report executed=false; it renders a command, it does not send the request")
	}

	// An unknown provider is a 404 with a hint, not a started scan.
	code, body = postJSON(t, r, "/keyhack/validate", map[string]any{
		"provider": "no-such-provider-xyz", "api_key": "k",
	})
	if code != http.StatusNotFound {
		t.Errorf("unknown provider: status %d, want 404 (%v)", code, body)
	}

	// Missing fields are still rejected.
	if code, _ := postJSON(t, r, "/keyhack/validate", map[string]any{"provider": "github"}); code == http.StatusOK {
		t.Error("validate accepted a request with no api_key")
	}
}

func TestRenderKeyhackCommand(t *testing.T) {
	withKey := db.KeyhackTemplate{CommandTemplate: "curl -H 'Authorization: token {{KEY}}' https://x"}
	got := renderKeyhackCommand(withKey, "SECRET")
	if got != "curl -H 'Authorization: token SECRET' https://x" {
		t.Errorf("got %q", got)
	}
	// Two occurrences must both be substituted.
	twice := db.KeyhackTemplate{CommandTemplate: "{{KEY}} and {{KEY}}"}
	if got := renderKeyhackCommand(twice, "K"); got != "K and K" {
		t.Errorf("got %q, want both placeholders replaced", got)
	}
	// A template with no placeholder must still surface the key rather than
	// returning a command that quietly ignores it.
	without := db.KeyhackTemplate{CommandTemplate: "aws sts get-caller-identity"}
	if got := renderKeyhackCommand(without, "AKIAEXAMPLE"); !strings.Contains(got, "AKIAEXAMPLE") {
		t.Errorf("got %q, want the key surfaced", got)
	}
}
