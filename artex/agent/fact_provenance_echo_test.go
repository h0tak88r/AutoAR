package agent

import (
	"encoding/json"
	"strconv"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

// echoTestIntent is an intent with a goal, a ToolSet that runs it, and helpers
// to record tool calls and facts on it.
type echoTestIntent struct {
	t      *testing.T
	s      *db.ExplorationStore
	tsx    *ToolSet
	intent int64
	n      int
}

func newEchoTestIntent(t *testing.T) *echoTestIntent {
	s := guardTaskStore(t)
	intent := addGuardNode(t, s, db.KindIntent, map[string]any{"text": "explain HTTP caching headers"}, "running")
	tsx := NewToolSet(s, "worker-5")
	tsx.SetOwnerNode(intent)
	return &echoTestIntent{t: t, s: s, tsx: tsx, intent: intent}
}

// call records a tool_use with input and its tool_result with output, and
// returns the tool_result activity id.
func (e *echoTestIntent) call(tool string, input map[string]string, output string) int64 {
	e.t.Helper()
	e.n++
	useID := "toolu_echo_" + strconv.Itoa(e.n)
	in, _ := json.Marshal(input)
	if _, err := e.s.AppendActivity(db.Activity{NodeID: &e.intent, Worker: "worker-5", Kind: "tool_use", Tool: tool, ToolUseID: useID, Summary: tool, Detail: string(in)}); err != nil {
		e.t.Fatal(err)
	}
	id, err := e.s.AppendActivity(db.Activity{NodeID: &e.intent, Worker: "worker-5", Kind: "tool_result", Tool: tool, ToolUseID: useID, Detail: output})
	if err != nil {
		e.t.Fatal(err)
	}
	return id
}

// fact records an observed tool_output fact quoting evidence and returns its
// payload, then tries to prove a fresh goal with it.
func (e *echoTestIntent) fact(evidence string) (payload map[string]any, proved bool, refusal string) {
	e.t.Helper()
	in, _ := json.Marshal(map[string]string{"summary": "caching headers explained", "evidence": evidence, "confidence": "observed", "source": "tool_output"})
	out := callGuardTool(e.t, e.tsx.recordFact(), string(in)).Flatten()
	if !strings.HasPrefix(out, "fact recorded: ") {
		e.t.Fatalf("record_fact: %q", out)
	}
	id, err := strconv.ParseInt(strings.TrimPrefix(out, "fact recorded: "), 10, 64)
	if err != nil {
		e.t.Fatal(err)
	}
	n, err := e.s.GetNode(id)
	if err != nil || n == nil {
		e.t.Fatalf("node %d: %v", id, err)
	}
	_ = json.Unmarshal(n.Payload, &payload)
	goal := addGuardNode(e.t, e.s, db.KindGoal, map[string]any{"text": "explain caching"}, "open")
	res := callGuardTool(e.t, e.tsx.proveGoal(), `{"goal_id":`+strconv.FormatInt(goal, 10)+`,"evidence_id":`+strconv.FormatInt(id, 10)+`,"reason":"x"}`)
	return payload, !res.IsError && nodeState(e.t, e.s, goal) == "met", res.Flatten()
}

// A tool result that only repeats what the agent wrote into a tool's input,
// in the same call or in an earlier one, is not an observation: the fact is
// stored unverified and cannot prove a goal.
func TestFactProvenanceRefusesEchoedToolInput(t *testing.T) {
	const heredoc = "Cache-Control tells clients how long they may reuse a response."
	const printf = `The "Vary" header <names> the request headers a cache must match.`
	const written = "ETag lets a client revalidate a cached copy cheaply."
	const mixed = "Expires is the older, absolute form of a freshness lifetime."
	cases := []struct {
		name     string
		calls    func(e *echoTestIntent)
		evidence string
	}{
		{"heredoc then cat in one call", func(e *echoTestIntent) {
			e.call("Bash", map[string]string{"command": "cat > notes.txt <<'EOF'\n" + heredoc + "\nEOF\ncat notes.txt"}, heredoc+"\n")
		}, heredoc},
		{"printf with JSON-escaped characters", func(e *echoTestIntent) {
			e.call("Bash", map[string]string{"command": `printf '%s\n' '` + printf + `'`}, printf+"\n")
		}, printf},
		{"file written by one call and read by another", func(e *echoTestIntent) {
			e.call("Write", map[string]string{"file_path": "/work/s.txt", "content": written + "\n"}, "File created successfully at: /work/s.txt")
			e.call("Bash", map[string]string{"command": "ls -la /work"}, "total 4\n-rw-r--r-- 1 kali kali 52 Dec  3 12:00 s.txt")
			e.call("Bash", map[string]string{"command": "cat /work/s.txt"}, written+"\n")
		}, written},
		{"echo next to a real output line", func(e *echoTestIntent) {
			e.call("Bash", map[string]string{"command": "echo '" + mixed + "'; uname -a"}, mixed+"\nLinux kali 6.12.0-kali1-amd64 #1 SMP x86_64 GNU/Linux\n")
		}, mixed + "\nLinux kali 6.12.0-kali1-amd64 #1 SMP x86_64 GNU/Linux"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e := newEchoTestIntent(t)
			tc.calls(e)
			p, proved, refusal := e.fact(tc.evidence)
			note, _ := p["provenance_note"].(string)
			if p["provenance"] != factProvenanceUnverified || !strings.Contains(note, "input of an earlier tool call") {
				t.Errorf("provenance=%v note=%q, want unverified with the input-echo note", p["provenance"], note)
			}
			if proved {
				t.Errorf("echoed fact proved a goal: %q", refusal)
			}
		})
	}
}

// Output the agent did not write is still an observation: a grep result whose
// quoted line is not in the command, and an older real result whose line a
// later command repeats.
func TestFactProvenanceAcceptsToolOutputNotInInput(t *testing.T) {
	e := newEchoTestIntent(t)
	grep := e.call("Bash", map[string]string{"command": "grep -i 'server:' /work/headers.txt"}, "Server: nginx/1.25.3 (Ubuntu)\n")
	p, proved, refusal := e.fact("Server: nginx/1.25.3 (Ubuntu)")
	if got, _ := p["provenance_activity_id"].(float64); p["provenance"] != factProvenanceRecorded || int64(got) != grep || !proved {
		t.Fatalf("grep output: provenance=%v activity=%v proved=%v (%s), want recorded on %d and proved", p["provenance"], p["provenance_activity_id"], proved, refusal, grep)
	}

	scan := e.call("Bash", map[string]string{"command": "redis-cli -h 10.0.0.5 INFO server | head -3"}, "# Server\nredis_version:7.2.4\nredis_mode:standalone_cluster_off")
	e.call("Bash", map[string]string{"command": "echo 'redis_mode:standalone_cluster_off' >> notes.txt"}, "")
	e.call("Bash", map[string]string{"command": "cat notes.txt"}, "redis_mode:standalone_cluster_off\n")
	p, proved, refusal = e.fact("redis_mode:standalone_cluster_off")
	if got, _ := p["provenance_activity_id"].(float64); p["provenance"] != factProvenanceRecorded || int64(got) != scan || !proved {
		t.Fatalf("older real output: provenance=%v activity=%v proved=%v (%s), want recorded on %d and proved", p["provenance"], p["provenance_activity_id"], proved, refusal, scan)
	}
}
