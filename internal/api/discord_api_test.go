package api

import (
	"encoding/json"
	"net/http"
	"os"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/h0tak88r/AutoAR/internal/db"
	"github.com/h0tak88r/AutoAR/internal/utils"
)

// What is saved is kept over a restart, and neither the token nor the address of
// a webhook is ever in an answer.
func TestDiscordSettings(t *testing.T) {
	setupUsersTestDB(t)
	t.Chdir(t.TempDir())
	for _, k := range utils.DiscordEnvKeys() {
		t.Setenv(k, "")
		if !persistedEnvSet[k] {
			t.Errorf("%s would be gone after a restart", k)
		}
	}
	if revealableEnvKey(utils.DiscordBotEnv) {
		t.Error("the bot's token can be read back")
	}
	gin.SetMode(gin.TestMode)
	r := gin.New()
	r.GET("/api/settings/discord", apiDiscordSettings)
	r.POST("/api/settings/discord", apiSaveDiscordSettings)
	r.GET("/api/settings/discord/channels", apiDiscordChannels)
	r.POST("/api/settings/discord/test", apiTestDiscord)
	save := func(status int, body map[string]any) string {
		t.Helper()
		w := req(t, r, http.MethodPost, "/api/settings/discord", "", body)
		if w.Code != status {
			t.Fatalf("%v = %d %s, want %d", body, w.Code, w.Body.String(), status)
		}
		return w.Body.String()
	}
	for _, bad := range []map[string]any{
		{}, {"category": "nothing", "muted": true}, {"category": "cves", "channel": "general"}, {"category": "cves", "channel": "../../x"},
		{"category": "cves", "webhook": "http://127.0.0.1/x"}, {"bot_token": "not a token"}, {"category": "all", "channel": "300000000000000001"},
	} {
		save(http.StatusBadRequest, bad)
	}
	const hook = "https://example.com/hook/verysecret"
	save(http.StatusOK, map[string]any{"category": "cves", "webhook": hook})
	save(http.StatusOK, map[string]any{"category": "monitoring", "muted": true})
	save(http.StatusOK, map[string]any{"category": "default", "channel": "https://discord.com/channels/200000000000000001/300000000000000009"})
	answer := save(http.StatusOK, map[string]any{"category": "cves", "muted": false})
	if strings.Contains(answer, "verysecret") {
		t.Fatal("the answer has the address of the webhook")
	}
	var got struct {
		BotSet     bool `json:"bot_set"`
		Categories []struct {
			ID, Name, Parent, Channel, Via, Of string
			WebhookSet                         bool `json:"webhook_set"`
			Sub, Muted                         bool
		}
		Default struct {
			Channel    string
			WebhookSet bool `json:"webhook_set"`
		}
	}
	if err := json.Unmarshal([]byte(answer), &got); err != nil {
		t.Fatal(err)
	}
	if got.BotSet || len(got.Categories) != len(utils.DiscordCategories) || got.Default.Channel != "300000000000000009" {
		t.Fatalf("got %+v", got)
	}
	for _, c := range got.Categories {
		switch c.ID {
		case "cves":
			if !c.WebhookSet || c.Muted || c.Via != "webhook" || c.Of != "cves" || c.Sub {
				t.Errorf("cves = %+v", c)
			}
		case "cves_poc":
			if c.WebhookSet || c.Muted || c.Via != "webhook" || c.Of != "cves" || !c.Sub || c.Parent != "cves" {
				t.Errorf("a kind of the CVEs = %+v", c)
			}
		case "money":
			if !c.Muted || c.Via != "" { // it follows the monitors; without a bot the default channel is no place
				t.Errorf("money = %+v", c)
			}
		case "findings":
			if c.Muted {
				t.Errorf("findings = %+v", c)
			}
		}
	}
	if v, _ := db.GetSetting("WEBHOOK_CVES"); v != hook || os.Getenv("WEBHOOK_CVES") != hook {
		t.Errorf("not saved: %q", v)
	}
	if w := req(t, r, http.MethodGet, "/api/settings/discord/channels", "", nil); w.Code != http.StatusConflict {
		t.Errorf("channels without a bot = %d", w.Code)
	}
	save(http.StatusOK, map[string]any{"category": "cves", "webhook": ""})
	if v, _ := db.GetSetting("WEBHOOK_CVES"); v != "" {
		t.Errorf("not cleared: %q", v)
	}
	if w := req(t, r, http.MethodPost, "/api/settings/discord/test", "", map[string]any{"category": "cves"}); w.Code != http.StatusBadGateway || !strings.Contains(w.Body.String(), "no channel or webhook") {
		t.Errorf("test without a place = %d %s", w.Code, w.Body.String())
	}
}

// A kind that is switched to what its category has follows it again. One that differs
// keeps its own.
func TestDiscordKindFollowsItsCategoryAgain(t *testing.T) {
	setupUsersTestDB(t)
	t.Chdir(t.TempDir())
	for _, k := range utils.DiscordEnvKeys() {
		t.Setenv(k, "")
	}
	gin.SetMode(gin.TestMode)
	r := gin.New()
	r.POST("/api/settings/discord", apiSaveDiscordSettings)
	mute := func(id string, on bool, stored string, kindMuted bool) {
		t.Helper()
		if w := req(t, r, http.MethodPost, "/api/settings/discord", "", map[string]any{"category": id, "muted": on}); w.Code != http.StatusOK {
			t.Fatalf("%d %s", w.Code, w.Body.String())
		}
		if v, _ := db.GetSetting("WEBHOOK_SCOPE_NEW_MUTED"); v != stored || utils.DiscordMuted("scope_new") != kindMuted {
			t.Errorf("%s = %v: stored %q, muted %v", id, on, v, utils.DiscordMuted("scope_new"))
		}
	}
	mute("scope_new", true, "1", true)
	mute("new_scopes", true, "1", true)
	mute("scope_new", false, "0", false)
	mute("scope_new", true, "", true)
	mute("new_scopes", false, "", false)
	if v, _ := db.GetSetting("WEBHOOK_NEW_SCOPES_MUTED"); v != "0" {
		t.Errorf("a category is stored as %q", v)
	}
}

// Which Discord channel gets what, for an agent of the admin; the bot's token and the
// addresses of webhooks neither in nor out.
func TestSettingsToolChangesDiscordChannels(t *testing.T) {
	r, admin := mcpTestSetup(t)
	_, member := mcpMemberIssue(t, "team")
	t.Chdir(t.TempDir())
	for _, k := range utils.DiscordEnvKeys() {
		t.Setenv(k, "")
	}
	t.Setenv("WEBHOOK_FINDINGS_URL", "")
	call := huntMCPCaller(t, r)
	saveEnvSetting(utils.DiscordDefaultWebhookEnv, "https://example.com/hook/1")
	saveEnvSetting(utils.DiscordBotEnv, "bot-token-value")
	text, isErr := call(admin, "settings", map[string]any{"action": "set_discord", "category": "hunts", "channel": "300000000000000009", "muted": "true"})
	if isErr {
		t.Fatal(text)
	}
	if text, isErr = call(admin, "settings", map[string]any{"action": "discord"}); isErr || !strings.Contains(text, "300000000000000009") || !strings.Contains(text, `"bot_set": true`) ||
		strings.Contains(text, "hook/1") || strings.Contains(text, "bot-token-value") {
		t.Errorf("discord: %s", text)
	}
	if !utils.DiscordMuted("hunts") {
		t.Error("hunts are not muted")
	}
	// A kind and its parent, and only what the change was about.
	if text, isErr = call(admin, "settings", map[string]any{"action": "set_discord", "category": "scope_new", "channel": "300000000000000007"}); isErr ||
		!strings.Contains(text, "300000000000000007") || !strings.Contains(text, `"parent": "new_scopes"`) || strings.Contains(text, `"scope_updated"`) {
		t.Errorf("a kind: %s", text)
	}
	if text, isErr = call(admin, "settings", map[string]any{"action": "set_discord", "category": "new_scopes", "channel": ""}); isErr ||
		!strings.Contains(text, `"scope_updated"`) || strings.Contains(text, `"hunts"`) {
		t.Errorf("a category: %s", text)
	}
	if text, isErr = call(admin, "settings", map[string]any{"action": "discord"}); isErr || !strings.Contains(text, `"parent": "new_scopes"`) || !strings.Contains(text, `"scope_updated"`) {
		t.Errorf("all of them: %s", text)
	}
	if events, _ := db.ListAuditEvents(5, "mcp-admin", "settings.discord"); len(events) != 3 || events[2].Target != "hunts" {
		t.Errorf("activity log: %+v", events)
	}
	for want, args := range map[string]map[string]any{
		"needs a category":   {"muted": true},
		"unknown category":   {"category": "nothing", "muted": true},
		"long number":        {"category": "hunts", "channel": "#general"},
		"never set over":     {"category": "hunts", "webhook": "https://example.com/hook/2"},
		"never set over MCP": {"bot_token": "x"},
	} {
		args["action"] = "set_discord"
		if text, isErr := call(admin, "settings", args); !isErr || !strings.Contains(text, want) {
			t.Errorf("%v: %s", args, text)
		}
	}
	if text, isErr := call(member, "settings", map[string]any{"action": "discord"}); isErr || !strings.Contains(text, "hunts") || strings.Contains(text, "example.com/hook") {
		t.Errorf("a member reads %s", text)
	}
}
