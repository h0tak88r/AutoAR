package utils

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/h0tak88r/AutoAR/internal/version"
)

// DiscordCategory is one kind of notification. Each can have a channel of its
// own (written to by the bot) or a webhook of its own; one without either uses
// its parent's, then that one's parent's, and in the end the default ones.
type DiscordCategory struct {
	ID     string `json:"id"`
	Name   string `json:"name"`
	About  string `json:"about"`
	Parent string `json:"parent,omitempty"` // the category it was part of: its channel and its mute hold until this one has its own
	Sub    bool   `json:"sub,omitempty"`    // one of the kinds of its parent (discord_kinds.go), not a row of its own in Settings

	env   string // DISCORD_CHANNEL_<env>, WEBHOOK_<env>, WEBHOOK_<env>_MUTED
	area  string // the name on its cards, when it is not its own
	color int
	page  string // the page of AutoAR a card leads to when it names no better one
}

// DiscordCategories are all of them, in the order Settings shows them.
var DiscordCategories = withKinds([]DiscordCategory{
	{ID: "findings", Name: "Findings", About: "New findings from medium up, once per scan; reminders and what you send yourself.", env: "FINDINGS", color: 0xEF4444, page: "/findings"},
	{ID: "scans", Name: "Scans and hits", About: "Start and end of scans, nuclei hits, Blind XSS and API audits.", env: "SCANS", color: 0x06B6D4, page: "/scans"},
	{ID: "cves", Name: "CVE Radar", About: "CVEs with a PoC, new nuclei templates, and templates that wait for your approval.", env: "CVES", Parent: "monitoring", color: 0xA855F7, page: "/cve-radar"},
	{ID: "monitoring", Name: "Monitors", About: "Changes of subdomains, URLs, JavaScript, ports and watched hunters.", env: "MONITORING", color: 0x3B82F6, page: "/monitor"},
	{ID: "new_scopes", Name: "Programs and scope", About: "New programs, changes of their scope, announcements.", env: "NEW_SCOPES", color: 0x22C55E, page: "/assets?tab=programs"},
	{ID: "reports", Name: "Reports", About: "News of your reports on the platforms, and the digests.", env: "REPORTS", Parent: "monitoring", color: 0x6366F1, page: "/findings?view=submissions"},
	{ID: "hunts", Name: "AutoAi and AutoAR Agent", About: "AutoAi runs that start, end or pause themselves, what waits for your approval or answer, their findings and leaked secrets; callbacks that were hit, and what the AutoAR Agent posts.", env: "HUNTS", Parent: "monitoring", color: 0xEC4899, page: "/hunts"},
	{ID: "credentials", Name: "Test credentials", About: "Program credentials claimed or revoked, HackerOne sessions that ended.", env: "CREDENTIALS", color: 0xEAB308, page: "/credentials"},
	{ID: "money", Name: "Money", About: "Budget, statements that are due, and an exchange that stopped syncing.", env: "MONEY", Parent: "monitoring", color: 0x10B981, page: "/money"},
	{ID: "system", Name: "System", About: "Health of the server, dead proxies, scans that go on after a restart.", env: "SYSTEM", Parent: "monitoring", color: 0x64748B, page: "/settings"},
})

// Settings of the bot and of the default destination.
const (
	DiscordDefaultChannelEnv = "DISCORD_CHANNEL_DEFAULT"
	DiscordDefaultWebhookEnv = "MONITOR_WEBHOOK_URL"
	DiscordMuteAllEnv        = "WEBHOOK_MUTE_ALL"
	DiscordBotEnv            = "DISCORD_BOT_TOKEN"
)

// DiscordEnvKeys are the names of all settings of this file, for the list of
// settings that are kept in the database.
func DiscordEnvKeys() []string {
	keys := []string{DiscordBotEnv, DiscordDefaultChannelEnv, DiscordDefaultWebhookEnv, DiscordMuteAllEnv}
	for _, c := range DiscordCategories {
		keys = append(keys, c.ChannelEnv(), c.WebhookEnv(), c.MuteEnv())
	}
	return keys
}

func (c DiscordCategory) ChannelEnv() string { return "DISCORD_CHANNEL_" + c.env }
func (c DiscordCategory) WebhookEnv() string { return "WEBHOOK_" + c.env }
func (c DiscordCategory) MuteEnv() string    { return "WEBHOOK_" + c.env + "_MUTED" }

// DiscordCategoryByID finds a category; "scope" is an old name of new_scopes.
func DiscordCategoryByID(id string) (DiscordCategory, bool) {
	id = strings.ToLower(strings.TrimSpace(id))
	if id == "scope" {
		id = "new_scopes"
	}
	for _, c := range DiscordCategories {
		if c.ID == id {
			return c, true
		}
	}
	return DiscordCategory{}, false
}

// discordCategoryOf never fails: what nobody knows goes where changes go.
func discordCategoryOf(id string) DiscordCategory {
	if c, ok := DiscordCategoryByID(id); ok {
		return c
	}
	c, _ := DiscordCategoryByID("monitoring")
	return c
}

// discordChain is a category and those it goes by as long as it has nothing of its
// own, the nearest first.
func discordChain(id string) []DiscordCategory {
	var chain []DiscordCategory
	for c := discordCategoryOf(id); ; c = discordCategoryOf(c.Parent) {
		if slices.ContainsFunc(chain, func(had DiscordCategory) bool { return had.ID == c.ID }) {
			return chain
		}
		if chain = append(chain, c); c.Parent == "" {
			return chain
		}
	}
}

func envText(key string) string { return strings.TrimSpace(os.Getenv(key)) }

func envOn(key string) bool {
	v := envText(key)
	return v == "1" || strings.EqualFold(v, "true")
}

// DiscordMuted reports whether a category is silent: it sends nothing at all,
// to no other channel either. One that was split off follows its parent until
// it has been switched itself.
func DiscordMuted(id string) bool {
	for _, c := range discordChain(id) {
		if envText(c.MuteEnv()) != "" {
			return envOn(c.MuteEnv())
		}
	}
	return false
}

// DiscordAllMuted reports whether the switch for all of them is off. Their own
// switches stay as they are.
func DiscordAllMuted() bool { return envOn(DiscordMuteAllEnv) }

var discordChannelRE = regexp.MustCompile(`^[0-9]{15,22}$`)

// ValidDiscordChannel tells whether s can be the ID of a channel.
func ValidDiscordChannel(s string) bool { return discordChannelRE.MatchString(s) }

// DiscordBotSet reports whether a bot is connected.
func DiscordBotSet() bool { return envText(DiscordBotEnv) != "" }

// discordTarget is one place a message can go: a channel, through the bot, or a webhook.
type discordTarget struct {
	channel, webhook string
	of               string // whose it is: the id of a category, or "default"
	own              bool   // the webhook of one scan (discord_own.go)
}

// discordTargets lists where the messages of a category go, the first choice
// first. The others are for when Discord refuses that one for good (a channel
// that was deleted, a bot that may not write there): the message still arrives.
func discordTargets(id string) []discordTarget {
	var out []discordTarget
	add := func(of, channelEnv, webhookEnv string) {
		if ch := envText(channelEnv); ValidDiscordChannel(ch) && DiscordBotSet() {
			out = append(out, discordTarget{channel: ch, of: of})
		}
		if u := envText(webhookEnv); u != "" {
			out = append(out, discordTarget{webhook: u, of: of})
		}
	}
	for _, c := range discordChain(id) {
		add(c.ID, c.ChannelEnv(), c.WebhookEnv())
	}
	add("default", DiscordDefaultChannelEnv, DiscordDefaultWebhookEnv)
	return out
}

// DiscordRoute says where a category's messages go now: through "channel" or
// "webhook", and whose it is (its own id, another category's or "default").
// Both are empty when there is nowhere to send to.
func DiscordRoute(id string) (kind, of string) {
	targets := discordTargets(id)
	if len(targets) == 0 {
		return "", ""
	}
	if targets[0].channel != "" {
		return "channel", targets[0].of
	}
	return "webhook", targets[0].of
}

// DiscordConfigured reports whether a message of this category would be sent.
func DiscordConfigured(id string) bool {
	if relay.Load() != nil {
		return true // the AutoAR that sent the scan knows
	}
	return !DiscordAllMuted() && !DiscordMuted(id) && len(discordTargets(id)) > 0
}

// DiscordAnyConfigured is DiscordConfigured for what sends several kinds: it has
// something to do as long as one of them would arrive.
func DiscordAnyConfigured(ids ...string) bool { return slices.ContainsFunc(ids, DiscordConfigured) }

// SendDiscord sends a card to the channel of a category and answers why it did
// not arrive. A card that is too long for one message goes as several.
func SendDiscord(ctx context.Context, category string, card DiscordCard) error {
	if r := relay.Load(); r != nil {
		return r.Discord(false, category, card)
	}
	if !DiscordConfigured(category) {
		return fmt.Errorf("no Discord channel or webhook for %q (Settings ▸ Notifications), or it is muted", discordCategoryOf(category).Name)
	}
	_, err := sendDiscordTo(ctx, discordTargets(category), category, card)
	return err
}

// TestDiscord sends a card to the first choice of a category and to nothing
// else, muted or not, and says whose channel or webhook that is.
func TestDiscord(ctx context.Context, category string, card DiscordCard) (of string, err error) {
	targets := discordTargets(category)
	if category == "default" {
		targets = nil
		for _, t := range discordTargets("monitoring") {
			if t.of == "default" {
				targets = append(targets, t)
			}
		}
	}
	if len(targets) == 0 {
		return "", errors.New("no channel or webhook is set, and there is no default one either")
	}
	return sendDiscordTo(ctx, targets[:1], category, card)
}

func sendDiscordTo(ctx context.Context, targets []discordTarget, category string, card DiscordCard) (string, error) {
	at := 0
	for i, msg := range card.messages(discordCategoryOf(category), discordBase()) {
		var file *DiscordFile
		if i == 0 {
			file = card.File
		}
		for {
			err := postDiscord(ctx, targets[at], msg, file)
			var no discordRefusal
			if errors.As(err, &no) && no.gone() && at+1 < len(targets) {
				GetLogger().Errorf("[DISCORD] %s: %v; using the next channel", category, err)
				at++
				continue
			}
			if errors.As(err, &no) && no.status == http.StatusBadRequest {
				// Something in the card is not to Discord's taste, such as an odd
				// address. The news matters more than its looks.
				GetLogger().Errorf("[DISCORD] %s: %v; sending it as plain text", category, err)
				for _, plain := range plainDiscord(msg) {
					if err = postDiscord(ctx, targets[at], plain, file); err != nil {
						break
					}
					file = nil
				}
			}
			if err != nil {
				return targets[at].of, err
			}
			break
		}
	}
	return targets[at].of, nil
}

// DiscordText sends a plain message as a card (see DiscordCardFrom).
func DiscordText(category, msg string) error {
	return SendDiscord(context.Background(), category, DiscordCardFrom(msg))
}

// SendDiscordText is DiscordText for those who can do nothing about an error:
// it is logged. Without a channel nothing is sent and nothing is said.
func SendDiscordText(category, msg string) { TellDiscord(category, DiscordCardFrom(msg)) }

// TellDiscord is SendDiscordText for a card.
func TellDiscord(category string, card DiscordCard) {
	if !DiscordConfigured(category) {
		return
	}
	if err := SendDiscord(context.Background(), category, card); err != nil {
		GetLogger().Errorf("[DISCORD] %s: %v", category, err)
	}
}

// discordQueueSize bounds the backlog. A mass-hit scan has messages faster than
// Discord takes them (about 5 in 2 seconds per channel); beyond this depth they
// are dropped with a log line instead of piling up goroutines.
const discordQueueSize = 500

type discordQueued struct {
	category string
	card     DiscordCard
}

var (
	discordQueueOnce sync.Once
	discordQueue     = make(chan discordQueued, discordQueueSize)
)

// QueueDiscord sends a card behind the back of the caller, one after the other.
func QueueDiscord(category string, card DiscordCard) {
	if !DiscordConfigured(category) || card.empty() {
		return
	}
	if r := relay.Load(); r != nil {
		_ = r.Discord(false, category, card)
		return
	}
	discordQueueOnce.Do(func() {
		go func() {
			for m := range discordQueue {
				GuardedRun("discord:sender", func() {
					if err := SendDiscord(context.Background(), m.category, m.card); err != nil {
						GetLogger().Errorf("[DISCORD] %s: %v", m.category, err)
					}
				})
			}
		}()
	})
	select {
	case discordQueue <- discordQueued{category, card}:
	default:
		GetLogger().Errorf("[DISCORD] queue full (%d pending), a message was dropped", discordQueueSize)
	}
}

// QueueDiscordText is QueueDiscord for a plain message.
func QueueDiscordText(category, msg string) { QueueDiscord(category, DiscordCardFrom(msg)) }

// ── Discord's API ────────────────────────────────────────────────────────────

// discordAPI is where the bot talks to; tests put their own server here.
var discordAPI = "https://discord.com/api/v10"

var discordClient = &http.Client{Timeout: 30 * time.Second}

// discordRefusal is an answer that says no.
type discordRefusal struct {
	status int
	bot    bool
	detail string
}

func (e discordRefusal) Error() string {
	why := map[int]string{}
	if e.bot {
		why = map[int]string{
			http.StatusUnauthorized: "Discord does not accept the bot token",
			http.StatusForbidden:    "the bot may not write in this channel: give it View Channel, Send Messages, Embed Links and Attach Files",
			http.StatusNotFound:     "there is no such channel, or the bot is not on that server",
		}
	} else {
		why[http.StatusUnauthorized], why[http.StatusNotFound] = "the webhook is not valid", "the webhook was deleted"
	}
	if text := why[e.status]; text != "" {
		return text + fmt.Sprintf(" (HTTP %d)", e.status)
	}
	return strings.TrimSuffix(fmt.Sprintf("Discord answered HTTP %d: %s", e.status, e.detail), ": ")
}

// gone: asking again is no use, and another channel may take the message.
func (e discordRefusal) gone() bool {
	return e.status == http.StatusUnauthorized || e.status == http.StatusForbidden || e.status == http.StatusNotFound
}

// webhookTokenRE matches the secret part of the address of a webhook.
var webhookTokenRE = regexp.MustCompile(`(/api/(?:v[0-9]+/)?webhooks/[0-9]+/)[A-Za-z0-9._~-]+`)

// RedactWebhookURL masks webhook tokens inside s (a URL or an error string
// that embeds one, e.g. a *url.Error) so logs never carry a usable webhook.
func RedactWebhookURL(s string) string {
	return webhookTokenRE.ReplaceAllString(s, "${1}[redacted]")
}

// redactedErr wraps a transport error whose text embeds the webhook URL:
// Error() is redacted, Unwrap keeps errors.Is/As working.
type redactedErr struct{ err error }

func (e redactedErr) Error() string {
	var u *url.Error
	if errors.As(e.err, &u) && !isDiscordWebhook(u.URL) { // another service's address says nothing of what is secret in it
		return fmt.Sprintf("%s %s: %v", u.Op, MaskWebhook(u.URL), u.Err)
	}
	return RedactWebhookURL(e.err.Error())
}
func (e redactedErr) Unwrap() error { return e.err }

// DiscordFile goes along with a card.
type DiscordFile struct {
	Name string
	Body []byte
}

func postDiscord(ctx context.Context, to discordTarget, msg any, file *DiscordFile) error {
	payload, err := json.Marshal(msg)
	if err != nil {
		return err
	}
	body, kind := payload, "application/json"
	if file != nil && len(file.Body) > 0 {
		var b bytes.Buffer
		mw := multipart.NewWriter(&b)
		_ = mw.WriteField("payload_json", string(payload))
		part, err := mw.CreateFormFile("files[0]", file.Name)
		if err != nil {
			return err
		}
		_, _ = part.Write(file.Body)
		_ = mw.Close()
		body, kind = b.Bytes(), mw.FormDataContentType()
	}
	if to.own {
		_, err = discordCallBy(ctx, ownWebhookClient, http.MethodPost, to.webhook, "", body, kind)
	} else if to.channel != "" {
		_, err = discordCall(ctx, http.MethodPost, discordAPI+"/channels/"+to.channel+"/messages", envText(DiscordBotEnv), body, kind)
	} else {
		_, err = discordCall(ctx, http.MethodPost, to.webhook, "", body, kind)
	}
	return err
}

// discordCall asks Discord, up to four times: it waits as long as Discord says
// when there were too many messages, and a little after errors of the line or of
// Discord itself. Nothing of an alert in several parts gets lost that way.
// Without botToken the address speaks for itself: it is a webhook's.
func discordCall(ctx context.Context, method, url, botToken string, body []byte, kind string) ([]byte, error) {
	return discordCallBy(ctx, discordClient, method, url, botToken, body, kind)
}

func discordCallBy(ctx context.Context, client *http.Client, method, url, botToken string, body []byte, kind string) ([]byte, error) {
	var last error
	for try := 1; try <= 4; try++ {
		req, err := http.NewRequestWithContext(ctx, method, url, bytes.NewReader(body))
		if err != nil {
			return nil, fmt.Errorf("the address is not valid: %w", redactedErr{err})
		}
		req.Header.Set("User-Agent", "DiscordBot (AutoAR, "+version.Version+")")
		if body != nil {
			req.Header.Set("Content-Type", kind)
		}
		if botToken != "" {
			req.Header.Set("Authorization", "Bot "+botToken)
		}
		wait := time.Duration(try) * time.Second
		resp, err := client.Do(req)
		if err != nil {
			last = fmt.Errorf("Discord could not be reached: %w", redactedErr{err}) //nolint:staticcheck // a name
		} else {
			raw, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
			resp.Body.Close()
			if resp.StatusCode < 300 {
				return raw, nil
			}
			if len(raw) > 300 {
				raw = raw[:300]
			}
			last = discordRefusal{status: resp.StatusCode, bot: botToken != "", detail: RedactWebhookURL(strings.TrimSpace(string(raw)))}
			if resp.StatusCode == http.StatusTooManyRequests {
				wait = parseRetryAfter(resp.Header.Get("Retry-After"))
			} else if resp.StatusCode < 500 {
				return nil, last
			}
		}
		if try == 4 {
			break
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(wait):
		}
	}
	return nil, last
}

// parseRetryAfter reads Discord's Retry-After header (seconds, may be fractional),
// clamped to a sane range so a bad value can't stall or busy-loop the sender.
func parseRetryAfter(h string) time.Duration {
	secs, err := strconv.ParseFloat(strings.TrimSpace(h), 64)
	if err != nil || secs <= 0 {
		secs = 1
	}
	if secs > 10 {
		secs = 10
	}
	return time.Duration(secs*1000) * time.Millisecond
}

// DiscordChannel is a channel the bot can see.
type DiscordChannel struct {
	ID     string `json:"id"`
	Name   string `json:"name"`
	Group  string `json:"group,omitempty"` // the heading it stands under
	Server string `json:"server"`
}

// DiscordBot is the connected bot and what it can see.
type DiscordBot struct {
	Name     string           `json:"name"`
	Invite   string           `json:"invite"` // puts it on a server with the permissions it needs
	Servers  int              `json:"servers"`
	Channels []DiscordChannel `json:"channels"`
}

// discordBotPermissions: View Channel, Send Messages, Embed Links, Attach Files.
const discordBotPermissions = 1<<10 | 1<<11 | 1<<14 | 1<<15

const discordMaxServers = 20

// ReadDiscordBot asks Discord who the bot of a token is and which text channels
// it sees. "" is the token that is saved.
func ReadDiscordBot(ctx context.Context, token string) (DiscordBot, error) {
	if token == "" {
		token = envText(DiscordBotEnv)
	}
	bot := DiscordBot{Channels: []DiscordChannel{}}
	get := func(path string, out any) error {
		raw, err := discordCall(ctx, http.MethodGet, discordAPI+path, token, nil, "")
		if err != nil {
			return err
		}
		return json.Unmarshal(raw, out)
	}
	var app struct{ ID, Name string }
	if err := get("/applications/@me", &app); err != nil {
		return bot, err
	}
	bot.Name = app.Name
	if ValidDiscordChannel(app.ID) {
		bot.Invite = fmt.Sprintf("https://discord.com/oauth2/authorize?client_id=%s&scope=bot&permissions=%d", app.ID, discordBotPermissions)
	}
	var servers []struct{ ID, Name string }
	if err := get("/users/@me/guilds", &servers); err != nil {
		return bot, err
	}
	bot.Servers = len(servers)
	if len(servers) > discordMaxServers {
		servers = servers[:discordMaxServers]
	}
	for _, s := range servers {
		if !ValidDiscordChannel(s.ID) {
			continue
		}
		var list []struct {
			ID       string
			Name     string
			Type     int
			Position int
			Parent   string `json:"parent_id"`
		}
		if err := get("/guilds/"+s.ID+"/channels", &list); err != nil {
			return bot, err
		}
		sort.SliceStable(list, func(i, j int) bool { return list[i].Position < list[j].Position })
		groups := map[string]string{}
		order := map[string]int{}
		for i, c := range list {
			if c.Type == 4 { // a heading
				groups[c.ID], order[c.ID] = c.Name, i+1
			}
		}
		sort.SliceStable(list, func(i, j int) bool { return order[list[i].Parent] < order[list[j].Parent] })
		for _, c := range list {
			if c.Type == 0 || c.Type == 5 { // text, announcements
				bot.Channels = append(bot.Channels, DiscordChannel{ID: c.ID, Name: c.Name, Group: groups[c.Parent], Server: s.Name})
			}
		}
	}
	return bot, nil
}
