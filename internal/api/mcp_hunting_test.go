package api

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/h0tak88r/AutoAR/internal/db"
	"github.com/h0tak88r/AutoAR/internal/scanner/portmonitor"
)

func TestMCPCorrectFact(t *testing.T) {
	r, adminTok := mcpTestSetup(t)
	_, memberTok := mcpMemberIssue(t, "notes")
	admin, member := mcpCaller(t, r, adminTok), mcpCaller(t, r, memberTok)
	type answer struct {
		Observation, Fact db.EngagementFact
	}
	seen := mcpDecode[answer](t, member, "tasks", map[string]any{"action": "observe", "id": "h1|acme", "text": "Orders load by nuber"}).Observation
	got := mcpDecode[answer](t, member, "tasks", map[string]any{"action": "correct", "id": "h1|acme", "entry": seen.ID, "text": "Orders load by number"}).Fact
	if got.ID != seen.ID || got.Text != "Orders load by number" || got.Kind != db.EngagementObservation {
		t.Errorf("corrected = %+v", got)
	}
	if got = mcpDecode[answer](t, admin, "tasks", map[string]any{"action": "correct", "id": "h1|acme", "entry": seen.ID, "kind": "fact"}).Fact; got.Kind != db.EngagementFactProven || got.Text != "Orders load by number" {
		t.Errorf("turned into a fact = %+v", got)
	}
	if text, isErr := member("tasks", map[string]any{"action": "correct", "id": "h1|acme", "entry": seen.ID}); !isErr {
		t.Errorf("nothing to correct: %s", text)
	}
	// A member reads a password as "(hidden)". Sending the text back does not write that over it.
	seen = mcpDecode[answer](t, admin, "tasks", map[string]any{"action": "observe", "id": "h1|acme", "text": "POST /login with password=hunter2hunter2 gives a sesion"}).Observation
	stored := func() string {
		for _, f := range mcpDecode[struct{ Facts []db.EngagementFact }](t, admin, "tasks", map[string]any{"action": "facts", "id": "h1|acme"}).Facts {
			if f.ID == seen.ID {
				return f.Text
			}
		}
		return ""
	}
	text, isErr := member("tasks", map[string]any{"action": "correct", "id": "h1|acme", "entry": seen.ID, "text": "POST /login with password=(hidden) gives a session"})
	if got := stored(); !strings.Contains(got, "hunter2hunter2") || strings.Contains(text, "hunter2") {
		t.Errorf("a member's correction (refused: %v) left %q and answered %s", isErr, got, text)
	}
	if text, isErr := member("tasks", map[string]any{"action": "correct", "id": "h1|acme", "entry": 999, "text": "x"}); !isErr {
		t.Errorf("a missing entry: %s", text)
	}
}

func TestMCPRunPortTarget(t *testing.T) {
	r, _ := mcpTestSetup(t)
	_, memberTok := mcpMemberIssue(t, "ports")
	member := mcpCaller(t, r, memberTok)
	target, _, err := db.AddPortMonitorTarget(db.PortMonitorTarget{Target: "example.com", IntervalSeconds: 43200})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { portmonitor.Forget(target.ID) })
	if text, isErr := member("monitor_targets", map[string]any{"action": "run", "kind": "port", "id": target.ID}); isErr || !strings.Contains(text, "Scan of example.com") {
		t.Errorf("run: %s", text)
	}
	for _, id := range []int64{0, target.ID + 100} {
		if text, isErr := member("monitor_targets", map[string]any{"action": "run", "kind": "port", "id": id}); !isErr {
			t.Errorf("run %d: %s", id, text)
		}
	}
}

func TestMCPHuntCallbacks(t *testing.T) {
	r, adminTok := mcpTestSetup(t)
	_, memberTok := mcpMemberIssue(t, "callbacks")
	admin, member := mcpCaller(t, r, adminTok), mcpCaller(t, r, memberTok)
	now := time.Now()
	cb, err := db.CreateHuntCallback("task:1@5", "url of POST /import", nil, now)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.CreateHuntCallback("task:1@5", "nobody called it", nil, now); err != nil {
		t.Fatal(err)
	}
	if err := db.AddHuntCallbackHit(cb, db.HuntCallbackHit{At: now.Unix(), Kind: db.HuntHitScript, Source: "198.51.100.7", Method: "GET", Headers: []string{"Cookie: session=s3cr3tvalue42"}}); err != nil {
		t.Fatal(err)
	}
	type answer struct {
		Waiting   int
		Callbacks []struct {
			ID, Note string
			Hits     []db.HuntCallbackHit
		}
	}
	for name, call := range map[string]func(string, map[string]any) (string, bool){"admin": admin, "member": member} {
		got := mcpDecode[answer](t, call, "blind_xss", map[string]any{"action": "list_callbacks"})
		if got.Waiting != 1 || len(got.Callbacks) != 1 || got.Callbacks[0].ID != cb.ID || got.Callbacks[0].Note != cb.Note || len(got.Callbacks[0].Hits) != 1 {
			t.Fatalf("%s: %+v", name, got)
		}
		if shown := strings.Contains(fmt.Sprint(got), "s3cr3tvalue42"); shown != (name == "admin") {
			t.Errorf("%s sees the cookie: %v", name, shown)
		}
	}
}

func TestMCPJWTCheck(t *testing.T) {
	r, _ := mcpTestSetup(t)
	_, memberTok := mcpMemberIssue(t, "lab")
	member := mcpCaller(t, r, memberTok)
	type answer struct {
		Alg, Secret string
		Found       bool
	}
	if got := mcpDecode[answer](t, member, "security_lab", map[string]any{"action": "jwt", "token": makeHS256Token("secret")}); !got.Found || got.Secret != "secret" || got.Alg != "HS256" {
		t.Errorf("a common one = %+v", got)
	}
	odd := makeHS256Token("odd-one-of-acme")
	if got := mcpDecode[answer](t, member, "security_lab", map[string]any{"action": "jwt", "token": odd}); got.Found {
		t.Errorf("not in the list = %+v", got)
	}
	if got := mcpDecode[answer](t, member, "security_lab", map[string]any{"action": "jwt", "token": odd, "secrets": "other\nodd-one-of-acme"}); !got.Found {
		t.Errorf("an own one = %+v", got)
	}
	if text, isErr := member("security_lab", map[string]any{"action": "jwt", "token": "no token"}); !isErr {
		t.Errorf("no JWT: %s", text)
	}
}

func TestMCPAutopilotSettings(t *testing.T) {
	r, _ := mcpTestSetup(t)
	_, memberTok := mcpMemberIssue(t, "scope")
	member := mcpCaller(t, r, memberTok)
	type answer struct{ Config autopilotConfig }
	was := mcpDecode[answer](t, member, "scope_autopilot_status", nil).Config
	got := mcpDecode[answer](t, member, "scope_autopilot_status", map[string]any{"enabled": false, "daily_max": 5, "platforms": []any{"ywh"}}).Config
	if got.Enabled || got.DailyMax != 5 || len(got.Platforms) != 1 || got.Platforms[0] != "ywh" || got.MaxAssetsPerUpdate != was.MaxAssetsPerUpdate || got.BountyOnly != was.BountyOnly {
		t.Errorf("after the change: %+v, before: %+v", got, was)
	}
	if got = loadAutopilotConfig(); got.Enabled || got.DailyMax != 5 {
		t.Errorf("saved: %+v", got)
	}
	for k, v := range map[string]any{"daily_max": 0, "max_assets_per_update": 21, "platforms": []any{}} {
		if text, isErr := member("scope_autopilot_status", map[string]any{"enabled": true, k: v}); !isErr || !strings.Contains(text, "enabled=false") {
			t.Errorf("%s = %v: %s", k, v, text)
		}
	}
	if now := loadAutopilotConfig(); now.Enabled || now.DailyMax != 5 {
		t.Errorf("a refused call changed %+v to %+v", got, now)
	}
}
