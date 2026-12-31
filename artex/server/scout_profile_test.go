package server

import (
	"context"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

const scoutSummary = "Enumerate the routes of http://example.test/"

// newScoutLab is a stall lab whose second model is the scout profile.
func newScoutLab(t *testing.T, setting func(l *stallLab) string) *stallLab {
	t.Helper()
	l := newStallLab(t, func(_ *stallLab, opts *db.TaskCreateOptions) { opts.Launch.EscalationLLMProfileID = nil })
	t.Setenv(EscalationLLMProfileEnv, "")
	t.Setenv(EscalationAfterStallsEnv, "")
	t.Setenv(ScoutLLMProfileEnv, setting(l))
	return l
}

func (l *stallLab) wantOn(t *testing.T, step string, intent *db.Node, wantNormal, wantSecond int) {
	t.Helper()
	l.runIntent(t, intent.ID)
	if normal, second := len(l.normal.take()), len(l.esc.take()); normal != wantNormal || second != wantSecond {
		t.Fatalf("%s: normal model called %d times, second model %d; want %d and %d", step, normal, second, wantNormal, wantSecond)
	}
}

// modes returns the modes of the profile changes of the task.
func (l *stallLab) modes(t *testing.T) (modes, summaries []string) {
	t.Helper()
	acts, _, err := l.task.Store.ActivityList(nil, 0, 1000)
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range acts {
		var meta llmActivityMetadata
		_ = json.Unmarshal(a.Metadata, &meta)
		if a.Kind == "llm_switch" {
			modes, summaries = append(modes, meta.LLMTransition.Mode), append(summaries, a.Summary)
		}
	}
	return modes, summaries
}

func TestScoutProfileOff(t *testing.T) {
	for _, setting := range []string{"", " ", "0"} {
		t.Run(fmt.Sprintf("%q", setting), func(t *testing.T) {
			l := newScoutLab(t, func(*stallLab) string { return setting })
			l.wantOn(t, "reconnaissance", l.on(t, scoutSummary, ""), 1, 0)
			if modes, _ := l.modes(t); len(modes) != 0 {
				t.Fatalf("profile changes: %v", modes)
			}
		})
	}
}

func TestScoutProfileTakesReconnaissance(t *testing.T) {
	for _, tc := range []struct {
		name    string
		setting func(l *stallLab) string
	}{
		{"id", func(l *stallLab) string { return strconv.FormatInt(l.esc.id, 10) }},
		{"name", func(l *stallLab) string { return l.esc.name }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			l := newScoutLab(t, tc.setting)
			l.wantOn(t, "reconnaissance", l.on(t, scoutSummary, ""), 0, 1)
			var profile string
			var in, out int
			if err := l.s.m.pg.QueryRow(`SELECT profile_name, input_tokens, output_tokens FROM llm_usage WHERE task_id=$1`, l.task.ID).Scan(&profile, &in, &out); err != nil {
				t.Fatal(err)
			}
			if profile != l.esc.name || in != 11 || out != 3 {
				t.Fatalf("usage = %s %d/%d, want %s 11/3", profile, in, out, l.esc.name)
			}
			if modes, summaries := l.modes(t); len(modes) != 1 || modes[0] != "scout_routing" || !strings.HasPrefix(summaries[0], "scout routing: intent #") {
				t.Fatalf("profile changes: %v %v", modes, summaries)
			}
			l.wantOn(t, "exploitation", l.on(t, "Exploit the SQL injection of http://example.test/search", ""), 1, 0)
		})
	}
}

func TestScoutProfileLeavesOtherWork(t *testing.T) {
	l := newScoutLab(t, func(l *stallLab) string { return l.esc.name })
	add := func(origin string, payload map[string]any) *db.Node {
		id, err := l.task.Store.AddIntent(payload, 1, nil, origin)
		if err != nil {
			t.Fatal(err)
		}
		n, err := l.task.Store.GetNode(id)
		if err != nil {
			t.Fatal(err)
		}
		return n
	}
	ctx := context.Background()
	for name, intent := range map[string]*db.Node{
		"verification": add("planner", map[string]any{"summary": "Verify the finding on http://example.test/"}),
		"chain":        add("planner", map[string]any{"summary": scoutSummary, "consumes": []string{"c1"}}),
		"operator":     add("human", map[string]any{"summary": scoutSummary}),
		"seed":         add("seed", map[string]any{"summary": scoutSummary}),
		"tournament":   add(db.OriginTournament, map[string]any{"summary": scoutSummary}),
	} {
		if got := l.s.withScoutProfile(ctx, l.task, intent); got != ctx {
			t.Errorf("%s runs on the scout profile", name)
		}
	}
	// A message of the operator, on an intent that is reconnaissance.
	intent := l.on(t, scoutSummary, "")
	token, err := l.task.Store.ClaimIntentToken(intent.ID, "work#1")
	if err != nil || token == "" {
		t.Fatalf("claim: %q, %v", token, err)
	}
	if intent, err = l.task.Store.GetNode(intent.ID); err != nil {
		t.Fatal(err)
	}
	l.s.engine.runIntent(ctx, l.task, "work#1", l.s.agentsForTask(l.task).wk, intent, token, time.Now(), "r1", "look at the cart first")
	if normal, second := len(l.normal.take()), len(l.esc.take()); normal == 0 || second != 0 {
		t.Fatalf("operator message: normal model called %d times, scout model %d", normal, second)
	}
}

// Dead ends keep a run off the scout profile, with or without an escalation profile.
func TestScoutProfileAfterDeadEnds(t *testing.T) {
	l := newScoutLab(t, func(l *stallLab) string { return l.esc.name })
	l.on(t, scoutSummary, "exhausted")
	l.on(t, scoutSummary, "exhausted")
	l.wantOn(t, "two dead ends", l.on(t, scoutSummary, ""), 1, 0)

	t.Setenv(EscalationLLMProfileEnv, l.esc.name)
	t.Setenv(ScoutLLMProfileEnv, l.normal.name)
	l.wantOn(t, "two dead ends with escalation", l.on(t, scoutSummary, ""), 0, 1)
	if modes, _ := l.modes(t); len(modes) != 1 || modes[0] != "stall_escalation" {
		t.Fatalf("profile changes: %v", modes)
	}
}

func TestScoutProfileFallsBack(t *testing.T) {
	for _, tc := range []struct {
		name       string
		setup      func(t *testing.T, l *stallLab)
		wantSecond int
	}{
		{"names no profile", func(t *testing.T, _ *stallLab) { t.Setenv(ScoutLLMProfileEnv, "no such profile") }, 0},
		{"deleted profile", func(t *testing.T, l *stallLab) {
			if err := l.s.m.pg.DeleteProfile(l.esc.id); err != nil {
				t.Fatal(err)
			}
		}, 0},
		{"open breaker", func(_ *testing.T, l *stallLab) { l.s.llmHealth.Trip(l.esc.id, "down", true) }, 0},
		{"failing calls", func(_ *testing.T, l *stallLab) { l.esc.failWith(stallQuotaError) }, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			l := newScoutLab(t, func(l *stallLab) string { return strconv.FormatInt(l.esc.id, 10) })
			tc.setup(t, l)
			intent := l.on(t, scoutSummary, "")
			l.wantOn(t, tc.name, intent, 1, tc.wantSecond)
			// The model of the lab writes nothing down, so that a complete run ends like this.
			if n, err := l.task.Store.GetNode(intent.ID); err != nil || n.State != "exhausted" {
				t.Fatalf("intent = %+v, %v", n, err)
			}
			modes, summaries := l.modes(t)
			if last := len(modes) - 1; last < 0 || modes[last] != "scout_routing" || !strings.Contains(summaries[last], "uses its normal profile") {
				t.Fatalf("profile changes: %v %v", modes, summaries)
			}
		})
	}
}
