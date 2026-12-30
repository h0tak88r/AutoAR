package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/h0tak88r/AutoAR/internal/utils"
)

// Settings ▸ Notifications: the Discord bot, and which channel gets what. The
// token and the addresses of webhooks go in and never come out again.

func init() { utils.DiscordBase = publicOrigin }

type discordCategoryView struct {
	utils.DiscordCategory
	Channel    string `json:"channel"`     // ID of its own channel
	WebhookSet bool   `json:"webhook_set"` // has a webhook of its own
	Muted      bool   `json:"muted"`
	Via        string `json:"via"` // channel, webhook or "" (nowhere)
	Of         string `json:"of"`  // whose that is: a category or "default"
}

func discordSettingsView() gin.H {
	list := make([]discordCategoryView, 0, len(utils.DiscordCategories))
	for _, c := range utils.DiscordCategories {
		v := discordCategoryView{DiscordCategory: c, Channel: envTrim(c.ChannelEnv()), WebhookSet: envTrim(c.WebhookEnv()) != "", Muted: utils.DiscordMuted(c.ID)}
		v.Via, v.Of = utils.DiscordRoute(c.ID)
		list = append(list, v)
	}
	return gin.H{
		"bot_set": utils.DiscordBotSet(), "mute_all": utils.DiscordAllMuted(), "categories": list,
		"default": gin.H{"channel": envTrim(utils.DiscordDefaultChannelEnv), "webhook_set": envTrim(utils.DiscordDefaultWebhookEnv) != ""},
	}
}

// GET /api/settings/discord
func apiDiscordSettings(c *gin.Context) { c.JSON(http.StatusOK, discordSettingsView()) }

// GET /api/settings/discord/channels: who the bot is and the channels it sees.
func apiDiscordChannels(c *gin.Context) {
	if !utils.DiscordBotSet() {
		c.JSON(http.StatusConflict, gin.H{"error": "no bot is connected"})
		return
	}
	ctx, cancel := context.WithTimeout(c.Request.Context(), 25*time.Second)
	defer cancel()
	bot, err := utils.ReadDiscordBot(ctx, "")
	if err != nil {
		c.JSON(http.StatusBadGateway, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, bot)
}

var (
	discordBotTokenRE    = regexp.MustCompile(`^[A-Za-z0-9_-]{18,40}\.[A-Za-z0-9_-]{4,12}\.[A-Za-z0-9_-]{20,80}$`)
	discordChannelLinkRE = regexp.MustCompile(`^https://(?:\w+\.)?discord\.com/channels/[0-9]+/([0-9]+)/?$`)
)

// POST /api/settings/discord: what is in the request is changed, "" clears it.
//
//	{"bot_token": "…"} connects a bot once Discord has accepted the token
//	{"category": "cves", "channel": "<id>", "webhook": "https://…", "muted": true}
//
// The category "default" is where everything without a place of its own goes;
// "all" has only the switch. A kind within a category (sub) that is switched to
// what its category has follows it again, also when that is switched later.
func apiSaveDiscordSettings(c *gin.Context) {
	var b struct {
		BotToken *string `json:"bot_token"`
		Category string  `json:"category"`
		Channel  *string `json:"channel"`
		Webhook  *string `json:"webhook"`
		Muted    *bool   `json:"muted"`
	}
	if err := c.ShouldBindJSON(&b); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid body"})
		return
	}
	fail := func(err error) { c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()}) }
	save := map[string]string{}
	var changed []string

	if b.BotToken != nil {
		token := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(*b.BotToken), "Bot "))
		if token != "" {
			if !discordBotTokenRE.MatchString(token) {
				fail(errors.New("this is not a bot token: copy it from the Bot page of your application in the Discord developer portal"))
				return
			}
			ctx, cancel := context.WithTimeout(c.Request.Context(), 25*time.Second)
			defer cancel()
			if _, err := utils.ReadDiscordBot(ctx, token); err != nil {
				fail(err)
				return
			}
		}
		save[utils.DiscordBotEnv] = token
		changed = append(changed, "bot")
	}

	if b.Category != "" {
		channelEnv, webhookEnv, muteEnv := utils.DiscordDefaultChannelEnv, utils.DiscordDefaultWebhookEnv, ""
		mute := map[bool]string{true: "1", false: "0"}
		switch b.Category {
		case "default":
		case "all":
			channelEnv, webhookEnv, muteEnv = "", "", utils.DiscordMuteAllEnv
		default:
			cat, ok := utils.DiscordCategoryByID(b.Category)
			if !ok {
				fail(errors.New("unknown category"))
				return
			}
			channelEnv, webhookEnv, muteEnv = cat.ChannelEnv(), cat.WebhookEnv(), cat.MuteEnv()
			if cat.Sub {
				mute[utils.DiscordMuted(cat.Parent)] = ""
			}
		}
		if b.Channel != nil && channelEnv != "" {
			id := strings.TrimSpace(*b.Channel)
			if m := discordChannelLinkRE.FindStringSubmatch(id); m != nil {
				id = m[1]
			}
			if id != "" && !utils.ValidDiscordChannel(id) {
				fail(errors.New("a channel ID is a long number: right-click the channel in Discord and choose Copy Channel ID"))
				return
			}
			save[channelEnv] = id
			changed = append(changed, "channel")
		}
		if b.Webhook != nil && webhookEnv != "" {
			u := strings.TrimSpace(*b.Webhook)
			// The server posts there, so an internal address would let a
			// settings write reach into the deployment's private network.
			if u != "" {
				if err := validateWebhookURL(u); err != nil {
					fail(err)
					return
				}
			}
			save[webhookEnv] = u
			changed = append(changed, "webhook")
		}
		if b.Muted != nil && muteEnv != "" {
			save[muteEnv] = mute[*b.Muted]
			changed = append(changed, map[bool]string{true: "muted", false: "unmuted"}[*b.Muted])
		}
	}
	if len(save) == 0 {
		fail(errors.New("nothing to change"))
		return
	}
	for key, value := range save {
		saveEnvSetting(key, value)
	}
	audit(c, "settings.discord", firstNonEmptyStr(b.Category, "bot"), strings.Join(changed, ", "))
	c.JSON(http.StatusOK, discordSettingsView())
}

// POST /api/settings/discord/test {category}: a card to that place, also when it
// is muted. The answer says whose place it was.
func apiTestDiscord(c *gin.Context) {
	var b struct {
		Category string `json:"category"`
	}
	if err := c.ShouldBindJSON(&b); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid body"})
		return
	}
	name, about := "Default", "Everything without a channel of its own comes here."
	if b.Category != "default" {
		cat, ok := utils.DiscordCategoryByID(b.Category)
		if !ok {
			c.JSON(http.StatusBadRequest, gin.H{"error": "unknown category"})
			return
		}
		name, about = cat.Name, cat.About
	}
	ctx, cancel := context.WithTimeout(c.Request.Context(), 40*time.Second)
	defer cancel()
	of, err := utils.TestDiscord(ctx, b.Category, utils.DiscordCard{Title: "Test: " + name, Text: "This channel works. " + about, URL: "/settings", Level: "ok"})
	if err != nil {
		c.JSON(http.StatusBadGateway, gin.H{"error": err.Error()})
		return
	}
	audit(c, "notifications.test", b.Category, of)
	c.JSON(http.StatusOK, gin.H{"ok": true, "of": of, "muted": utils.DiscordAllMuted() || (b.Category != "default" && utils.DiscordMuted(b.Category))})
}

// mcpSetDiscord is apiSaveDiscordSettings for an agent of the admin: a channel and the
// switch, never the bot's token or the address of a webhook.
func mcpSetDiscord(args map[string]any) map[string]any {
	body := map[string]any{}
	for _, k := range []string{"category", "channel", "muted"} {
		if v, ok := args[k]; ok {
			body[k] = v
		}
	}
	if args["webhook"] != nil || args["bot_token"] != nil {
		return mcpErr(errors.New("the bot's token and the addresses of webhooks are never set over MCP: a person types them in Settings, Notifications"))
	}
	if argStr(args, "category") == "" {
		return mcpErr(errors.New("set_discord needs a category; action=discord lists them"))
	}
	raw, err := json.Marshal(body)
	if err != nil {
		return mcpErr(err)
	}
	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Request = httptest.NewRequest(http.MethodPost, "/api/settings/discord", bytes.NewReader(raw))
	c.Set("auth_sub", "mcp-admin")
	apiSaveDiscordSettings(c)
	if w.Code != http.StatusOK {
		var out struct {
			Error string `json:"error"`
		}
		_ = json.Unmarshal(w.Body.Bytes(), &out)
		return mcpErr(errors.New(firstNonEmptyStr(out.Error, http.StatusText(w.Code))))
	}
	view := discordSettingsView()
	cat, _ := utils.DiscordCategoryByID(argStr(args, "category"))
	view["categories"] = slices.DeleteFunc(view["categories"].([]discordCategoryView), func(v discordCategoryView) bool {
		return v.ID != cat.ID && v.Parent != cat.ID // what was changed, and what follows it
	})
	return mcpText("done\n" + mcpJSON(view))
}

func envTrim(key string) string { return strings.TrimSpace(utils.GetEnv(key, "")) }
