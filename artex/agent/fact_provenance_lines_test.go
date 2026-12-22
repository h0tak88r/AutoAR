package agent

import (
	"strconv"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

// Every evidence line must be in the one tool result the fact is tied to:
// free text next to one real output line, or a line found only in another
// result, leaves the fact unverified. Blank lines and surrounding whitespace
// do not count, and a short line must be a whole output line.
func TestFactProvenanceRequiresEveryEvidenceLine(t *testing.T) {
	const uname = "Linux kali 6.12.0-kali1-amd64 #1 SMP x86_64 GNU/Linux"
	refused := []struct {
		name     string
		evidence string
	}{
		{"free text next to a real line", "HTTP caching headers let clients reuse a response safely.\n" + uname},
		{"short free text", uname + "\npwned"},
		{"short line inside a longer word", "redis_version:7.2.4\nyes"},
		{"lines spread over two results", uname + "\nredis_version:7.2.4"},
	}
	for _, tc := range refused {
		t.Run(tc.name, func(t *testing.T) {
			e := newEchoTestIntent(t)
			e.call("Bash", map[string]string{"command": "uname -a"}, uname+"\n")
			e.call("Bash", map[string]string{"command": "redis-cli INFO server | head -4"}, "# Server\nredis_version:7.2.4\nyesterday_restart:0\nok\n")
			p, proved, refusal := e.fact(tc.evidence)
			note, _ := p["provenance_note"].(string)
			if p["provenance"] != factProvenanceUnverified || !strings.Contains(note, "every evidence line") {
				t.Errorf("provenance=%v note=%q, want unverified with the every-line note", p["provenance"], note)
			}
			if proved {
				t.Errorf("fact with an unquoted line proved a goal: %q", refusal)
			}
		})
	}

	e := newEchoTestIntent(t)
	info := e.call("Bash", map[string]string{"command": "redis-cli INFO server | head -4"}, "# Server\nredis_version:7.2.4\n  redis_mode:standalone\nok\n")
	p, proved, refusal := e.fact("  redis_version:7.2.4  \n\nredis_mode:standalone\nok")
	if got, _ := p["provenance_activity_id"].(float64); p["provenance"] != factProvenanceRecorded || int64(got) != info || !proved {
		t.Fatalf("whole output lines with blank lines and indentation: provenance=%v activity=%v proved=%v (%s), want recorded on %d and proved", p["provenance"], p["provenance_activity_id"], proved, refusal, info)
	}

	// A fact stored before this rule, tied to a result that lacks one of its
	// lines, is refused by prove_goal.
	stored, err := e.s.AddNode(db.KindFact, map[string]any{"summary": "redis explained", "evidence": "redis_version:7.2.4\nRedis is the cache the goal asks about.", "confidence": "observed", "source": "tool_output", "provenance": factProvenanceRecorded, "provenance_activity_id": info}, 0, "confirmed", "worker-5", nil)
	if err != nil {
		t.Fatal(err)
	}
	goal := addGuardNode(t, e.s, db.KindGoal, map[string]any{"text": "explain redis"}, "open")
	res := callGuardTool(t, e.tsx.proveGoal(), `{"goal_id":`+strconv.FormatInt(goal, 10)+`,"evidence_id":`+strconv.FormatInt(stored, 10)+`,"reason":"x"}`)
	if !res.IsError || nodeState(t, e.s, goal) != "open" || !strings.Contains(res.Flatten(), "is not in the tool result it is tied to") {
		t.Fatalf("stored fact with free text: want a refusal, got IsError=%v %q", res.IsError, res.Flatten())
	}
}
