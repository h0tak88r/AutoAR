package agent

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

const (
	refusedLine = `HTTP/1.1 403 Forbidden {"error": "not your profile"}`
	signInLine  = `HTTP/1.1 401 Unauthorized {"error": "sign in first"}`
)

// Models quote two output lines on one line. The quotes count when the output has
// each of them, and a fact stored this way proves a goal.
func TestJoinedQuotes(t *testing.T) {
	for _, join := range []string{" | ", "  ...  ", " … ", " / ", "; "} {
		e := newEchoTestIntent(t)
		e.call("Bash", map[string]string{"command": "sh check.sh"}, "1\n"+refusedLine+"\n2\n"+signInLine+"\n")
		p, proved, refusal := e.fact(refusedLine + join + signInLine)
		if p["provenance"] != factProvenanceRecorded || p["evidence"] != refusedLine+"\n"+signInLine || !proved {
			t.Errorf("joined with %q: provenance=%v evidence=%q proved=%v (%s)", join, p["provenance"], p["evidence"], proved, refusal)
		}
		if p, proved, _ := e.fact(refusedLine + join + "HTTP/1.1 200 OK {}"); p["provenance"] != factProvenanceUnverified || proved {
			t.Errorf("joined with %q to a line no output has: provenance=%v proved=%v", join, p["provenance"], proved)
		}
	}
}

// What an agent recorded about one answer does not spoil the next check that gets
// the same answer. Reading the records back is still no observation.
func TestRecordedQuoteIsNoEcho(t *testing.T) {
	record := func(e *echoTestIntent) {
		e.call("Bash", map[string]string{"command": "curl -s http://shop.test/api/users/1"}, refusedLine+"\n")
		e.call("record_fact", map[string]string{"evidence": refusedLine}, `{"ids":[1]}`)
		e.call("add_intent", map[string]string{"text": "Repeat it; the answer was " + refusedLine}, `{"ids":[2]}`)
	}
	e := newEchoTestIntent(t)
	record(e)
	again := e.call("Bash", map[string]string{"command": "curl -s http://shop.test/api/users/2"}, refusedLine+"\n")
	p, proved, refusal := e.fact(refusedLine)
	if got, _ := p["provenance_activity_id"].(float64); p["provenance"] != factProvenanceRecorded || int64(got) != again || !proved {
		t.Errorf("the same answer again: provenance=%v activity=%v proved=%v (%s)", p["provenance"], got, proved, refusal)
	}

	for name, read := range map[string]func(*echoTestIntent){
		"from the graph": func(e *echoTestIntent) {
			e.call("node_detail", map[string]string{"id": "1"}, refusedLine+"\n")
		},
		"from a saved output": func(e *echoTestIntent) {
			e.call("Bash", map[string]string{"command": "cat /app/data/spill/tasks/1/7.txt"}, refusedLine+"\n")
		},
	} {
		e := newEchoTestIntent(t)
		e.call("record_fact", map[string]string{"evidence": refusedLine}, `{"ids":[1]}`)
		read(e)
		if p, proved, _ := e.fact(refusedLine); p["provenance"] != factProvenanceUnverified || proved {
			t.Errorf("read back %s: provenance=%v proved=%v", name, p["provenance"], proved)
		}
	}
}

// A worker hears at once that its evidence does not hold, and the same fact sent
// again replaces the first one.
func TestUnprovenFactIsReplaced(t *testing.T) {
	e := newEchoTestIntent(t)
	e.call("Bash", map[string]string{"command": "sh check.sh"}, refusedLine+"\n")
	send := func(evidence, detail string) (out struct {
		IDs         []int64           `json:"ids"`
		Unproven    map[string]string `json:"unproven"`
		Instruction string            `json:"unproven_instruction"`
	}) {
		t.Helper()
		in, _ := json.Marshal(map[string]any{"facts": []map[string]string{{"summary": "alice cannot change bob", "evidence": evidence, "detail": detail, "confidence": "observed", "source": "tool_output"}}})
		text := callGuardTool(t, e.tsx.recordFact(), string(in)).Flatten()
		if err := json.Unmarshal([]byte(text), &out); err != nil || len(out.IDs) != 1 {
			t.Fatalf("record_fact: %v %q", err, text)
		}
		return out
	}
	first := send("403 for bob's profile (alice)", "PATCH /api/users/2 as alice")
	if !strings.Contains(first.Unproven["0"], "does not quote") || first.Instruction == "" {
		t.Fatalf("the worker was not told: %+v", first)
	}
	second := send(refusedLine, "")
	if second.IDs[0] != first.IDs[0] || second.Unproven != nil {
		t.Errorf("sent again: %+v, want fact %d without a remark", second, first.IDs[0])
	}
	facts, err := e.s.ListByKind(db.KindFact, 10)
	if err != nil {
		t.Fatal(err)
	}
	var p map[string]any
	same := 0
	for _, n := range facts {
		if strings.Contains(string(n.Payload), "alice cannot change bob") {
			same++
			_ = json.Unmarshal(n.Payload, &p)
		}
	}
	if same != 1 || p["provenance"] != factProvenanceRecorded || p["confidence"] != "observed" || p["detail"] != "PATCH /api/users/2 as alice" || p["provenance_note"] != nil {
		t.Errorf("%d facts, the last is %v", same, p)
	}
	// Still not right the second time: saved, and not asked for again.
	send("something else", "")
	if again := send("something else again", ""); again.Unproven != nil {
		t.Errorf("asked a second time: %+v", again)
	}
	// The agent's own reasoning claims no observation.
	in := `{"facts":[{"summary":"the profile check looks complete","evidence":"three identities refused"}]}`
	if text := callGuardTool(t, e.tsx.recordFact(), in).Flatten(); strings.Contains(text, "unproven") {
		t.Errorf("inference: %s", text)
	}
}
