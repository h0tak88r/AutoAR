package utils

import (
	"context"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// Two kinds with the same setting would change together, and one without a parent that
// exists would go to the monitors.
func TestDiscordKindsAreApart(t *testing.T) {
	seen := map[string]string{DiscordBotEnv: "the bot", DiscordDefaultChannelEnv: "default", DiscordDefaultWebhookEnv: "default", DiscordMuteAllEnv: "all"}
	stored := DiscordEnvKeys()
	ids, rows, kinds := map[string]bool{}, 0, 0
	for _, c := range DiscordCategories {
		if ids[c.ID] || c.ID == "" || c.ID == "default" || c.ID == "all" || c.ID == "scope" {
			t.Errorf("the id %q is taken", c.ID)
		}
		ids[c.ID] = true
		for _, k := range []string{c.ChannelEnv(), c.WebhookEnv(), c.MuteEnv()} {
			if seen[k] != "" {
				t.Errorf("%s is a setting of %s and of %s", k, seen[k], c.ID)
			}
			seen[k] = c.ID
			if !slices.Contains(stored, k) {
				t.Errorf("%s would be gone after a restart", k)
			}
		}
		parent, ok := DiscordCategoryByID(c.Parent)
		if c.Parent != "" && !ok {
			t.Errorf("%s has the parent %q, which does not exist", c.ID, c.Parent)
		}
		if c.Name == "" || c.About == "" || c.page == "" {
			t.Errorf("%s has no name, no text or no page: %+v", c.ID, c)
		}
		if c.Sub {
			kinds++
			if c.Parent == "" || parent.Sub || c.area != parent.Name || c.color != parent.color {
				t.Errorf("%s is no kind of a row: %+v", c.ID, c)
			}
		} else {
			rows++
		}
		if chain := discordChain(c.ID); chain[0].ID != c.ID || chain[len(chain)-1].Parent != "" {
			t.Errorf("%s does not end at a category without a parent: %v", c.ID, chain)
		}
	}
	for row, list := range discordKinds {
		if c, ok := DiscordCategoryByID(row); !ok || c.Sub {
			t.Errorf("%d kinds belong to %q, which is no row", len(list), row)
		}
		kinds -= len(list)
	}
	if rows != 10 || kinds != 0 {
		t.Errorf("%d rows, %d kinds are not shown", rows, -kinds)
	}
	if c, ok := DiscordCategoryByID("scope"); !ok || c.ID != "new_scopes" {
		t.Errorf("the old name of the programs is %q", c.ID)
	}
}

// Each kind has somebody who sends it, and nobody sends one that does not exist: that
// would go to the monitors without a word.
func TestDiscordKindsAreSent(t *testing.T) {
	call := regexp.MustCompile(`(?:Discord\w*|huntTell\w*|huntNotifyChannel|pocdayNotify|programWatchTell)\((?:[\w.]+(?:\(\))?, )?"(\w+)"`)
	source := ""
	err := filepath.WalkDir("..", func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return err
		}
		raw, err := os.ReadFile(path)
		for _, m := range call.FindAllStringSubmatch(string(raw), -1) {
			if _, ok := DiscordCategoryByID(m[1]); !ok && m[1] != "default" {
				t.Errorf("%s sends %q, which does not exist", path, m[1])
			}
		}
		source += string(raw)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range DiscordCategories {
		if c.Sub && strings.Count(source, `"`+c.ID+`"`) < 2 { // the first is its own line in the list
			t.Errorf("nothing sends %s", c.ID)
		}
	}
}

// Its own channel, that of its category, that of the category this one was part of, then
// the default one. Each message goes to one of them only.
func TestDiscordKindGoesUpTheChain(t *testing.T) {
	f := newFakeDiscord(t)
	send := func(id, want string) {
		t.Helper()
		if err := DiscordText(id, "**News**"); (err == nil) != (want != "") {
			t.Fatalf("err = %v, want it at %q", err, want)
		}
		if got := f.where(); got != want {
			t.Fatalf("%s went to %q, want %q", id, got, want)
		}
	}
	send("hunts_runs", "")
	t.Setenv("MONITOR_WEBHOOK_URL", f.url+"/hook/default")
	send("hunts_runs", "default")
	t.Setenv("WEBHOOK_MONITORING", f.url+"/hook/grandparent")
	send("hunts_runs", "grandparent")
	t.Setenv("WEBHOOK_HUNTS", f.url+"/hook/parent")
	send("hunts_runs", "parent")
	t.Setenv("WEBHOOK_HUNTS_RUNS", f.url+"/hook/own")
	send("hunts_runs", "own")
	send("hunts_waiting", "parent")
	send("hunts", "parent")
	send("money_budget", "grandparent")
	send("findings_new", "default")
	if kind, of := DiscordRoute("hunts_waiting"); kind != "webhook" || of != "hunts" {
		t.Fatalf("route = %s of %s", kind, of)
	}
	// A channel of the bot is the same, and one that is gone falls back to the next.
	t.Setenv("DISCORD_BOT_TOKEN", "good")
	t.Setenv("DISCORD_CHANNEL_HUNTS_RUNS", chCVEs)
	send("hunts_runs", chCVEs)
	f.answer[chCVEs], f.answer["own"] = []int{404}, []int{404}
	send("hunts_runs", "parent")
	// Only the kind has a place: it is configured, and its category is not.
	for _, k := range DiscordEnvKeys() {
		t.Setenv(k, "")
	}
	t.Setenv("WEBHOOK_SCOPE_NEW", f.url+"/hook/new")
	if !DiscordConfigured("scope_new") || DiscordConfigured("new_scopes") || DiscordConfigured("scope_updated") {
		t.Fatal("a place of one kind counts for that kind only")
	}
	if !DiscordAnyConfigured("new_scopes", "scope_updated", "scope_new") || DiscordAnyConfigured("new_scopes", "scope_updated") || DiscordAnyConfigured() {
		t.Fatal("any of them")
	}
	send("scope_new", "new")
	send("scope_updated", "")
}

// The nearest switch that was ever set decides.
func TestDiscordMuteGoesUpTheChain(t *testing.T) {
	f := newFakeDiscord(t)
	t.Setenv("MONITOR_WEBHOOK_URL", f.url+"/hook/default")
	muted := func(want bool, ids ...string) {
		t.Helper()
		for _, id := range ids {
			if DiscordMuted(id) != want || DiscordConfigured(id) == want {
				t.Errorf("%s: muted = %v, want %v", id, !want, want)
			}
		}
	}
	muted(false, "hunts_runs", "hunts", "monitoring")
	t.Setenv("WEBHOOK_MONITORING_MUTED", "1")
	muted(true, "monitoring", "monitor_ports", "hunts", "hunts_runs", "hunts_waiting")
	muted(false, "findings_new", "scope_new")
	t.Setenv("WEBHOOK_HUNTS_MUTED", "0")
	muted(false, "hunts", "hunts_runs", "hunts_waiting")
	muted(true, "monitoring", "money", "money_budget")
	t.Setenv("WEBHOOK_HUNTS_RUNS_MUTED", "1")
	muted(true, "hunts_runs")
	muted(false, "hunts", "hunts_waiting")
	t.Setenv("WEBHOOK_HUNTS_MUTED", "1")
	t.Setenv("WEBHOOK_HUNTS_RUNS_MUTED", "0")
	muted(true, "hunts", "hunts_waiting")
	muted(false, "hunts_runs")
	if err := DiscordText("hunts_waiting", "x"); err == nil || !strings.Contains(err.Error(), "Waits for you") {
		t.Errorf("err = %v", err)
	}
	SendDiscordText("hunts_runs", "x")
	if got := f.where(); got != "default" {
		t.Errorf("sent to %q", got)
	}
}

// Categories that are each other's parent must not hang whoever sends.
func TestDiscordChainEndsInALoop(t *testing.T) {
	f := newFakeDiscord(t)
	old := DiscordCategories
	t.Cleanup(func() { DiscordCategories = old })
	DiscordCategories = []DiscordCategory{{ID: "monitoring", env: "MONITORING"}, {ID: "a", env: "A", Parent: "b"}, {ID: "b", env: "B", Parent: "a"}, {ID: "own", env: "OWN", Parent: "own"}}
	t.Setenv("MONITOR_WEBHOOK_URL", f.url+"/hook/default")
	for id, want := range map[string]int{"a": 2, "b": 2, "own": 1} {
		if n := len(discordChain(id)); n != want || DiscordMuted(id) {
			t.Errorf("%s has a chain of %d, want %d", id, n, want)
		}
		if err := DiscordText(id, "x"); err != nil || f.where() != "default" {
			t.Errorf("%s: %v", id, err)
		}
	}
}

// Until a kind has a channel of its own nothing is new: its cards look as those of its
// category always did.
func TestDiscordKindLooksLikeItsCategory(t *testing.T) {
	f := newFakeDiscord(t)
	t.Setenv("WEBHOOK_NEW_SCOPES", f.url+"/hook/programs")
	old := DiscordBase
	DiscordBase = func() string { return "https://autoar.example.com" }
	t.Cleanup(func() { DiscordBase = old })
	for _, id := range []string{"new_scopes", "scope_new"} {
		if err := SendDiscord(context.Background(), id, DiscordCard{Title: "x"}); err != nil {
			t.Fatal(err)
		}
	}
	a, b := f.got[0].embed, f.got[1].embed
	if a["author"].(map[string]any)["name"] != "Programs and scope" || b["author"].(map[string]any)["name"] != "Programs and scope" || a["color"] != b["color"] || a["url"] != b["url"] {
		t.Errorf("%v\n%v", a, b)
	}
	for severity, want := range map[string]string{"critical": "scan_hits_high", "High": "scan_hits_high", "medium": "scan_hits", "": "scan_hits"} {
		if got := DiscordHitKind(severity); got != want {
			t.Errorf("a %q hit goes to %s, want %s", severity, got, want)
		}
	}
}
