package utils

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"mime"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"unicode/utf8"
)

// fakeDiscord takes messages of the bot (channel IDs) and of webhooks (/hook/<name>).
type fakeDiscord struct {
	mu     sync.Mutex
	url    string
	got    []discordGot
	answer map[string][]int // status codes for a place, one after the other; then 200
	tokens []string
}

type discordGot struct {
	to    string // channel ID or name of the webhook
	embed map[string]any
	body  map[string]any
	file  string
}

func newFakeDiscord(t *testing.T) *fakeDiscord {
	t.Helper()
	f := &fakeDiscord{answer: map[string][]int{}}
	srv := httptest.NewServer(http.HandlerFunc(f.serve))
	t.Cleanup(srv.Close)
	f.url = srv.URL
	old := discordAPI
	discordAPI = srv.URL
	t.Cleanup(func() { discordAPI = old })
	for _, k := range DiscordEnvKeys() {
		t.Setenv(k, "")
	}
	return f
}

func (f *fakeDiscord) serve(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.tokens = append(f.tokens, r.Header.Get("Authorization"))
	parts := strings.Split(strings.Trim(r.URL.Path, "/"), "/")
	switch {
	case r.URL.Path == "/applications/@me":
		if r.Header.Get("Authorization") != "Bot good" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		fmt.Fprint(w, `{"id":"111111111111111111","name":"Scout"}`)
		return
	case r.URL.Path == "/users/@me/guilds":
		fmt.Fprint(w, `[{"id":"222222222222222222","name":"Hunting"}]`)
		return
	case r.URL.Path == "/guilds/222222222222222222/channels":
		fmt.Fprint(w, `[{"id":"5","name":"voice","type":2,"position":0},{"id":"4","name":"low","type":0,"position":3,"parent_id":"9"},
			{"id":"9","name":"Alerts","type":4,"position":1},{"id":"3","name":"news","type":5,"position":2,"parent_id":"9"},{"id":"2","name":"general","type":0,"position":5}]`)
		return
	}
	to := parts[1]
	if list := f.answer[to]; len(list) > 0 {
		f.answer[to] = list[1:]
		if list[0] != http.StatusOK {
			w.Header().Set("Retry-After", "0.01")
			w.WriteHeader(list[0])
			return
		}
	}
	got := discordGot{to: to}
	raw := []byte{}
	if kind, params, _ := mime.ParseMediaType(r.Header.Get("Content-Type")); kind == "multipart/form-data" {
		mr := multipart.NewReader(r.Body, params["boundary"])
		for {
			p, err := mr.NextPart()
			if err != nil {
				break
			}
			b, _ := io.ReadAll(p)
			if p.FormName() == "payload_json" {
				raw = b
			} else {
				got.file = p.FileName() + ":" + string(b)
			}
		}
	} else {
		raw, _ = io.ReadAll(r.Body)
	}
	_ = json.Unmarshal(raw, &got.body)
	if list, ok := got.body["embeds"].([]any); ok {
		got.embed = list[0].(map[string]any)
	}
	f.got = append(f.got, got)
}

func (f *fakeDiscord) where() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []string
	for _, g := range f.got {
		out = append(out, g.to)
	}
	f.got = nil
	return strings.Join(out, " ")
}

const (
	chCVEs, chMonitoring, chDefault = "300000000000000001", "300000000000000002", "300000000000000003"
)

// Its own channel, its own webhook, those of the category it was part of, then
// the default ones. Without a bot a channel is no place to send to.
func TestDiscordWhereAMessageGoes(t *testing.T) {
	f := newFakeDiscord(t)
	send := func(want string) {
		t.Helper()
		if err := DiscordText("cves", "**News**"); (err == nil) != (want != "") {
			t.Fatalf("err = %v, want it at %q", err, want)
		}
		if got := f.where(); got != want {
			t.Fatalf("sent to %q, want %q", got, want)
		}
	}
	send("")
	t.Setenv("DISCORD_CHANNEL_CVES", chCVEs)
	send("") // no bot
	t.Setenv("MONITOR_WEBHOOK_URL", f.url+"/hook/default")
	send("default")
	t.Setenv("WEBHOOK_MONITORING", f.url+"/hook/monitoring")
	send("monitoring")
	t.Setenv("WEBHOOK_CVES", f.url+"/hook/cves")
	send("cves")
	t.Setenv("DISCORD_BOT_TOKEN", "good")
	send(chCVEs)
	if f.tokens[len(f.tokens)-1] != "Bot good" {
		t.Fatalf("token = %q", f.tokens)
	}
	if kind, of := DiscordRoute("cves"); kind != "channel" || of != "cves" {
		t.Fatalf("route = %s of %s", kind, of)
	}
	if kind, of := DiscordRoute("money"); kind != "webhook" || of != "monitoring" {
		t.Fatalf("route = %s of %s", kind, of)
	}
	if kind, of := DiscordRoute("findings"); kind != "webhook" || of != "default" {
		t.Fatalf("route = %s of %s", kind, of)
	}
}

// A channel that is gone must not swallow messages; the test button says so instead.
func TestDiscordRefusedForGood(t *testing.T) {
	f := newFakeDiscord(t)
	t.Setenv("DISCORD_BOT_TOKEN", "good")
	t.Setenv("DISCORD_CHANNEL_CVES", chCVEs)
	t.Setenv("DISCORD_CHANNEL_DEFAULT", chDefault)
	t.Setenv("MONITOR_WEBHOOK_URL", f.url+"/hook/default")
	f.answer[chCVEs], f.answer[chDefault] = []int{404, 403}, []int{403}
	if err := DiscordText("cves", "**News**"); err != nil {
		t.Fatal(err)
	}
	if got := f.where(); got != "default" {
		t.Fatalf("sent to %q", got)
	}
	of, err := TestDiscord(context.Background(), "cves", DiscordCard{Title: "Test"})
	if err == nil || of != "cves" || !strings.Contains(err.Error(), "may not write in this channel") || f.where() != "" {
		t.Fatalf("of=%q err=%v", of, err)
	}
	if _, err = TestDiscord(context.Background(), "default", DiscordCard{Title: "Test"}); err != nil || f.where() != chDefault {
		t.Fatalf("the default one: %v", err)
	}
}

// Too many messages, and errors of Discord itself: it is asked again.
func TestDiscordTriesAgain(t *testing.T) {
	f := newFakeDiscord(t)
	t.Setenv("WEBHOOK_FINDINGS", f.url+"/hook/findings")
	f.answer["findings"] = []int{429, 429}
	if err := DiscordText("findings", "**One**"); err != nil || f.where() != "findings" {
		t.Fatalf("err = %v", err)
	}
	f.answer["findings"] = []int{429, 429, 429, 429}
	if err := DiscordText("findings", "**One**"); err == nil || !strings.Contains(err.Error(), "429") {
		t.Fatalf("err = %v", err)
	}
	t.Setenv("WEBHOOK_FINDINGS", "http://127.0.0.1:1/api/webhooks/1/verysecret")
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := SendDiscord(ctx, "findings", DiscordCard{Title: "x"}); err == nil || strings.Contains(err.Error(), "verysecret") {
		t.Fatalf("err = %v", err)
	}
}

// A card that Discord does not take still arrives, as text.
func TestDiscordTurnsDownACard(t *testing.T) {
	f := newFakeDiscord(t)
	t.Setenv("WEBHOOK_FINDINGS", f.url+"/hook/findings")
	f.answer["findings"] = []int{400}
	if err := SendDiscord(context.Background(), "findings", DiscordCard{Title: "Open bucket", URL: "https://x", Text: strings.Repeat("line\n", 600),
		Fields: []DiscordField{{"Host", "cdn.example.com"}}, File: &DiscordFile{Name: "r.md", Body: []byte("x")}}); err != nil {
		t.Fatal(err)
	}
	all := ""
	for _, g := range f.got {
		text, _ := g.body["content"].(string)
		if text == "" || len(text) > 2000 || g.body["allowed_mentions"] == nil {
			t.Errorf("message = %v", g.body)
		}
		all += text + "\n"
	}
	if !strings.HasPrefix(all, "**Open bucket**\nline") || strings.Count(all, "line") != 600 || !strings.Contains(all, "Host: cdn.example.com\n<https://x>") ||
		f.got[0].file != "r.md:x" || f.got[1].file != "" {
		t.Errorf("%d messages: %.80q … %.80q", len(f.got), all, all[len(all)-80:])
	}
	f.answer["findings"] = []int{400, 400}
	if err := DiscordText("findings", "**One**"); err == nil || !strings.Contains(err.Error(), "400") {
		t.Fatalf("err = %v", err)
	}
}

func TestDiscordMutes(t *testing.T) {
	f := newFakeDiscord(t)
	t.Setenv("MONITOR_WEBHOOK_URL", f.url+"/hook/default")
	t.Setenv("WEBHOOK_MONITORING_MUTED", "1")
	if DiscordConfigured("cves") || DiscordConfigured("monitoring") || !DiscordConfigured("findings") {
		t.Fatal("one that was part of a muted category is muted until it is switched itself")
	}
	t.Setenv("WEBHOOK_CVES_MUTED", "0")
	if !DiscordConfigured("cves") {
		t.Fatal("switched on, still silent")
	}
	t.Setenv("WEBHOOK_MUTE_ALL", "true")
	SendDiscordText("cves", "x")
	if DiscordConfigured("cves") || f.where() != "" {
		t.Fatal("all are muted")
	}
	if of, err := TestDiscord(context.Background(), "cves", DiscordCard{Title: "Test"}); err != nil || of != "default" || f.where() != "default" {
		t.Fatalf("a test goes out all the same: %q %v", of, err)
	}
}

func TestDiscordCardAsAMessage(t *testing.T) {
	f := newFakeDiscord(t)
	t.Setenv("WEBHOOK_FINDINGS", f.url+"/hook/findings")
	old := DiscordBase
	DiscordBase = func() string { return "https://autoar.example.com/" }
	t.Cleanup(func() { DiscordBase = old })
	card := DiscordCard{Title: "Open bucket", URL: "/findings?id=4", Text: "@everyone", Level: "High", Fields: []DiscordField{
		{"Host", "cdn.example.com"}, {"Empty", " "}, {"Address", "https://cdn.example.com/" + strings.Repeat("a", 60)}},
		File: &DiscordFile{Name: "report-4.md", Body: []byte("# Report")}}
	if err := SendDiscord(context.Background(), "findings", card); err != nil {
		t.Fatal(err)
	}
	g := f.got[0]
	fields, _ := json.Marshal(g.embed["fields"])
	want := `[{"inline":true,"name":"Host","value":"cdn.example.com"},{"inline":false,"name":"Address","value":"https://cdn.example.com/` + strings.Repeat("a", 60) + `"}]`
	if string(fields) != want {
		t.Errorf("fields = %s", fields)
	}
	if g.embed["title"] != "Open bucket" || g.embed["url"] != "https://autoar.example.com/findings?id=4" || g.embed["color"] != float64(discordLevels["high"]) ||
		g.embed["author"].(map[string]any)["name"] != "Findings" || g.file != "report-4.md:# Report" {
		t.Errorf("message = %+v", g)
	}
	if m, _ := json.Marshal(g.body["allowed_mentions"]); string(m) != `{"parse":[]}` {
		t.Errorf("mentions = %s", m)
	}
	f.where()

	// Without a page of its own the card leads to its category's; without AutoAR's address nowhere.
	_ = SendDiscord(context.Background(), "findings", DiscordCard{Title: "x"})
	DiscordBase = func() string { return "" }
	_ = SendDiscord(context.Background(), "findings", DiscordCard{Title: "x"})
	if f.got[0].embed["url"] != "https://autoar.example.com/findings" || f.got[1].embed["url"] != nil {
		t.Errorf("links = %v, %v", f.got[0].embed["url"], f.got[1].embed["url"])
	}
}

// Nothing of a long message is lost, and no part is over Discord's limits.
func TestDiscordLongCards(t *testing.T) {
	cat, _ := DiscordCategoryByID("scans")
	var lines []string
	for i := range 400 {
		lines = append(lines, fmt.Sprintf("• host%d.example.com é", i))
	}
	card := DiscordCard{Title: strings.Repeat("é", 300), Text: strings.Join(lines, "\n")}
	for i := range 30 {
		card.Fields = append(card.Fields, DiscordField{fmt.Sprint("F", i), strings.Repeat("v", 90)})
	}
	card.Fields = append(card.Fields, DiscordField{"Curl", strings.Repeat("c", 1500)})
	msgs := card.messages(cat, "")
	if len(msgs) < 3 {
		t.Fatalf("%d messages", len(msgs))
	}
	all := ""
	for i, m := range msgs {
		raw, _ := json.Marshal(m)
		e := m["embeds"].([]any)[0].(map[string]any)
		title, _ := e["title"].(string)
		text, _ := e["description"].(string)
		fields, _ := e["fields"].([]map[string]any)
		if utf8.RuneCountInString(title) > 256 || utf8.RuneCountInString(text) > 4096 || len(fields) > 25 || len(raw) > 7000 || !utf8.ValidString(title+text) {
			t.Errorf("part %d: title %d, text %d, %d fields, %d bytes", i, len(title), len(text), len(fields), len(raw))
		}
		if (i == 0) != (title != "") {
			t.Errorf("part %d has the title %q", i, title)
		}
		all += text + "\n"
		for _, f := range fields {
			all += f["name"].(string) + "\n"
		}
	}
	for _, want := range []string{"host0.", "host399.", "F0\n", "**F29:** ", strings.Repeat("c", 1500)} {
		if !strings.Contains(all, want) {
			t.Errorf("%.20q is missing", want)
		}
	}
}

func TestDiscordCardFrom(t *testing.T) {
	show := func(c DiscordCard) string {
		out := c.Level + "|" + c.Title + "|" + c.Text + "|" + c.URL
		for _, f := range c.Fields {
			out += "|" + f.Name + "=" + f.Value
		}
		return out
	}
	for msg, want := range map[string]string{
		"Proxy pool exhausted: all 3 enabled proxies are dead":                                                                           "||Proxy pool exhausted: all 3 enabled proxies are dead|",
		" **Global Nuclei Scan Started**\nTemplate: `x`\nTargets: 12\nScan ID: `nuclei-20261225`":                                        "|Global Nuclei Scan Started||/scans/nuclei-20261225|Template=`x`|Targets=12|Scan ID=`nuclei-20261225`",
		"[WARNING] **Credentials revoked** — H1 · **Acme** (account **a**)":                                                              "warn|Credentials revoked|H1 · **Acme** (account **a**)|",
		"[HEALTH] **AutoAR DEGRADED**\n**Issues:** disk low\n**DB:** connected · **Disk free:** 2.00 GB · **Memory:** 91%":               "warn|AutoAR DEGRADED|||Issues=disk low|DB=connected|Disk free=2.00 GB|Memory=91%",
		"[NEW] **Scope updated** — Acme (`acme` · H1)\n• Latest asset: `api.example.com`\n• Updated: 2h ago\nhttps://hackerone.com/acme": "|Scope updated|Acme (`acme` · H1)|https://hackerone.com/acme|Latest asset=`api.example.com`|Updated=2h ago",
		// a list after the facts: the lines stay where they were
		"**JS Monitor — file changed**\n**Domain:** example.com\n**New endpoints (2):**\n- /a\n- /b": "|JS Monitor — file changed|**Domain:** example.com\n**New endpoints (2):**\n- /a\n- /b|",
		// so does a list whose lines all begin with a name
		"**Programs that changed**\nIntigriti: Acme is gone\nIntigriti: Umbrella is paused\nand 2 more": "|Programs that changed|Intigriti: Acme is gone\nIntigriti: Umbrella is paused\nand 2 more|",
		"**Hit!**\n**Severity:** `critical`\n**Matched-At:** `https://x.example.com/`":                  "critical|Hit!|||Severity=`critical`|Matched-At=`https://x.example.com/`",
		"**Firebase exposure** [high]\n**db.example.com**\nopen rules":                                  "high|Firebase exposure|**db.example.com**\nopen rules|",
		"**Blind XSS Fire!**\n**IP:** `10.0.0.1`\n**Cookies:** ```a=1\nb=2```":                          "|Blind XSS Fire!|||IP=`10.0.0.1`|Cookies=```a=1\nb=2```",
		"**AutoAR Agent** — see https://example.com":                                                    "|AutoAR Agent|see https://example.com|",
		"one line\nhttps://example.com/x":                                                               "||one line\nhttps://example.com/x|",
		"":                                                                                              "|||",
	} {
		if got := show(DiscordCardFrom(msg)); got != want {
			t.Errorf("%q\n got %q\nwant %q", msg, got, want)
		}
	}
}

func TestReadDiscordBot(t *testing.T) {
	newFakeDiscord(t)
	bot, err := ReadDiscordBot(context.Background(), "good")
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, c := range bot.Channels {
		names = append(names, c.Server+"/"+c.Group+"/"+c.Name)
	}
	if got := strings.Join(names, " "); bot.Name != "Scout" || bot.Servers != 1 || got != "Hunting//general Hunting/Alerts/news Hunting/Alerts/low" {
		t.Errorf("bot = %+v, channels %q", bot, got)
	}
	if bot.Invite != "https://discord.com/oauth2/authorize?client_id=111111111111111111&scope=bot&permissions=52224" {
		t.Errorf("invite = %s", bot.Invite)
	}
	if _, err = ReadDiscordBot(context.Background(), "bad"); err == nil || !strings.Contains(err.Error(), "does not accept the bot token") {
		t.Errorf("err = %v", err)
	}
}
