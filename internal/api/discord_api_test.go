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
			ID, Name, Channel, Via, Of string
			WebhookSet                 bool `json:"webhook_set"`
			Muted                      bool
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
			if !c.WebhookSet || c.Muted || c.Via != "webhook" || c.Of != "cves" {
				t.Errorf("cves = %+v", c)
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
