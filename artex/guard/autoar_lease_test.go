package guard

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/norma/hook"
)

// The hooks stand around a tool call, so that a change keeps its host while it runs.
func TestHooksKeepTheHostOfARunningChange(t *testing.T) {
	const host = "app.example.com"
	now := time.Date(2026, 12, 27, 9, 0, 0, 0, time.UTC)
	sg := intercept.NewStatefulTargetGuard()
	sg.SetClock(func() time.Time { return now })
	sg.RecordBaseline("7", host)
	ctx := func(id int64) context.Context {
		return intercept.WithStatefulActor(intercept.WithStatefulGuard(context.Background(), sg), "7", id)
	}
	call := func(command string) hook.Event {
		in, _ := json.Marshal(map[string]string{"command": command})
		return hook.Event{ToolName: "Bash", Input: in}
	}
	g, change, read := New(), call("curl -X POST https://"+host+"/items -d a"), call("curl -s https://"+host+"/items")
	refused := func(id int64, ev hook.Event) string {
		if res := g.preToolUse(ctx(id), ev); res.Decision == "block" {
			return res.Message
		}
		return ""
	}
	if why := refused(1, change); why != "" {
		t.Fatal(why)
	}
	for range 5 {
		if why := refused(2, change); !strings.Contains(why, "intent #1") {
			t.Fatalf("two changes at once: %q", why)
		}
		now = now.Add(time.Minute)
	}
	g.postToolUse(ctx(1), change)
	now = now.Add(intercept.LeaseHandOver)
	if why := refused(2, change); why != "" {
		t.Fatalf("the host does not pass on: %q", why)
	}
	g.postToolUse(ctx(2), change)

	// A call that is refused does not run, so it keeps nothing.
	if why := refused(1, change); !strings.Contains(why, "passed to intent #2") {
		t.Fatalf("the former holder is told %q", why)
	}
	now = now.Add(intercept.LeaseHandOver)
	if why := refused(1, change); !strings.Contains(why, "fresh read-only request") {
		t.Fatalf("the former holder is told %q", why)
	}
	if why := refused(1, read); why != "" {
		t.Fatal(why)
	}
	g.postToolUse(ctx(1), read)
	if why := refused(1, change); why != "" {
		t.Fatal(why)
	}
	g.postToolUse(ctx(1), change)
	// So does what does not say that it changes something.
	click := hook.Event{ToolName: "ExecuteExtraTool", Input: json.RawMessage(`{"tool_name":"mcp__browser__browser_click","params":{"ref":"e3"}}`)}
	for _, hidden := range []hook.Event{call("python3 race.py"), click} {
		if why := refused(1, hidden); why != "" {
			t.Fatal(why)
		}
		for range 5 {
			if why := refused(3, change); !strings.Contains(why, "intent #1") {
				t.Fatalf("two changes at once: %q", why)
			}
			now = now.Add(time.Minute)
		}
		g.postToolUse(ctx(1), hidden)
	}
	if why := refused(3, change); !strings.Contains(why, "intent #1") {
		t.Fatalf("#3 is told %q", why)
	}
	now = now.Add(intercept.LeaseHandOver)
	if why := refused(3, change); why != "" {
		t.Fatalf("a refused call keeps the host: %q", why)
	}
}
