package aiagent

import (
	"context"
	"strings"
	"testing"

	"github.com/h0tak88r/AutoAR/internal/brain"
)

// A member's turn has no shell or workspace files: the tools are not offered,
// a call to one is refused, and platform calls carry the member caller.
func TestMemberCallerHasNoShell(t *testing.T) {
	t.Setenv("DB_TYPE", "sqlite")
	t.Setenv("DB_HOST", t.TempDir()+"/agent.db")
	t.Setenv("AUTOAR_SILENT", "true")
	orig, origFn := chatReply, toolFn
	t.Cleanup(func() { chatReply, toolFn = orig, origFn })

	var gotCaller Caller
	WireCaller(func(c Caller, name string, args map[string]any) string {
		gotCaller = c
		return "ok from " + name
	})
	turn := 0
	chatReply = func(_ context.Context, system string, m []brain.Message, opt brain.Options) (brain.Reply, error) {
		turn++
		for _, td := range opt.Tools {
			if memberBlockedTools[td.Name] {
				t.Fatalf("member turn offered %s", td.Name)
			}
		}
		if strings.Contains(system, "bash {") {
			t.Fatal("member prompt lists the shell")
		}
		switch turn {
		case 1:
			return brain.Reply{Text: `{"tool":"bash","args":{"command":"id"}}`}, nil
		case 2:
			if !strings.Contains(m[len(m)-1].Content, "not available in a member's chat") {
				t.Fatalf("bash must be refused, got %q", m[len(m)-1].Content)
			}
			return brain.Reply{Text: `{"tool":"platform","args":{"tool":"list_findings","args":{}}}`}, nil
		default:
			return brain.Reply{Text: `{"final":"done"}`}, nil
		}
	}
	reply, _, err := ChatAs(context.Background(), "member-caller-test", "hi", Caller{Role: "member", User: "mbr"})
	if err != nil || reply != "done" {
		t.Fatalf("reply=%q err=%v", reply, err)
	}
	if gotCaller.Role != "member" || gotCaller.User != "mbr" {
		t.Fatalf("platform tool saw caller %+v", gotCaller)
	}
	if len(toolsFor(Admin)) != len(agentTools) || len(toolsFor(Caller{Role: "member"})) != len(agentTools)-len(memberBlockedTools) {
		t.Fatal("tool menus")
	}
}
