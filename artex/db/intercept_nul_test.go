package db

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"
)

// nulPayload is a request an exploit really sends: a NUL that cuts a file
// extension, a literal backslash-u-0000 the server is meant to decode itself,
// and a Windows path whose backslashes must survive.
const nulPayload = "curl 'http://app.example.com/get?file=../../etc/passwd\x00.png&raw=\\u0000&url=/x/..\\backups'"

// nulPayloadStored is nulPayload as the approval row shows it.
const nulPayloadStored = "curl 'http://app.example.com/get?file=../../etc/passwd.png&raw=\\u0000&url=/x/..\\backups'"

func nulInput(t *testing.T) []byte {
	t.Helper()
	raw, err := json.Marshal(map[string]any{"command": nulPayload, "n": json.Number("12345678901234567890")})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), `passwd\u0000.png`) {
		t.Fatalf("precondition: the input must carry the NUL escape, got %s", raw)
	}
	return raw
}

func nulAudit(host string) *InterceptAudit {
	return &InterceptAudit{
		RunID: "run", ToolUseID: "call", Correlation: "exact", InitialAction: "ask", ExecutionStatus: "not_started",
		UserMessage: nulPayload,
		Targets: []InterceptTarget{{Host: host, Port: 80, Kind: "domain", ResolvedIPs: []string{"203.0.113.7"},
			Resolver: "system", ResolvedAt: time.Now().UTC(), Reason: "no_pin", Outcome: "requested"}},
	}
}

// checkNULRow reads the row back and compares what an approver sees.
func checkNULRow(t *testing.T, d *DB, id int64, host string) *InterceptDetail {
	t.Helper()
	got, err := d.GetInterceptDetail(id)
	if err != nil || got == nil || got.Audit == nil {
		t.Fatalf("row %d: %+v, %v", id, got, err)
	}
	var in struct {
		Command string      `json:"command"`
		N       json.Number `json:"n"`
	}
	if err := json.Unmarshal(got.ToolInput, &in); err != nil {
		t.Fatal(err)
	}
	if in.Command != nulPayloadStored || in.N != "12345678901234567890" {
		t.Fatalf("stored input = %q, %s", in.Command, in.N)
	}
	if got.Audit.UserMessage != nulPayloadStored {
		t.Fatalf("stored audit message = %q", got.Audit.UserMessage)
	}
	if got.AgentName != "wor\ufffdker" || got.ToolName != "Ba\ufffdsh" || got.Reason != "why\ufffd /x/..\\backups" {
		t.Fatalf("stored text = %q, %q, %q", got.AgentName, got.ToolName, got.Reason)
	}
	if len(got.Audit.Targets) != 1 || got.Audit.Targets[0].Host != host {
		t.Fatalf("stored targets = %+v, want host %q", got.Audit.Targets, host)
	}
	return got
}

// PostgreSQL refuses a NUL in jsonb (22P05) and in text (22021). Every write of
// an approval row must take a payload that carries one: when the write fails,
// the target gate blocks the call.
func TestInterceptRowsTakeNULBytes(t *testing.T) {
	const agent, tool, reason = "wor\x00ker", "Ba\x00sh", "why\x00 /x/..\\backups"
	d := openTargetDB(t)
	task := targetTask(t, d, TaskCreateOptions{})
	taskID := fmt.Sprint(task.ID)
	scope := TargetScopeRef{TaskID: task.ID}
	input := nulInput(t)

	t.Run("pending, decided and completed", func(t *testing.T) {
		id, err := d.CreateInterceptPending(0, 0, taskID, agent, tool, input, reason, nulAudit("app.example.com"))
		if err != nil {
			t.Fatal(err)
		}
		checkNULRow(t, d, id, "app.example.com")
		if ok, err := d.ResolveInterceptBy(id, "allowed", "allow", "ok\x00 ..\\backups", "human", "al\x00ice", "192.0.2.1"); err != nil || !ok {
			t.Fatalf("resolve: %v, %v", ok, err)
		}
		if err := d.CompleteIntercept(id, "run", "call", "success", "\x7fELF\x00\x01 C:\\backups \\u0000", false); err != nil {
			t.Fatal(err)
		}
		got := checkNULRow(t, d, id, "app.example.com")
		if got.Audit.ExecutionStatus != "success" || got.Audit.Output != "\x7fELF\x01 C:\\backups \\u0000" {
			t.Fatalf("completed audit = %q, %q", got.Audit.ExecutionStatus, got.Audit.Output)
		}
		if got.Audit.DecisionReason != "ok ..\\backups" || got.Audit.Approver != "alice" {
			t.Fatalf("decision = %q by %q", got.Audit.DecisionReason, got.Audit.Approver)
		}
	})

	t.Run("already decided", func(t *testing.T) {
		id, err := d.CreateDecidedIntercept(0, 0, taskID, agent, tool, input, "denied", reason, nulAudit("app.example.com"))
		if err != nil {
			t.Fatal(err)
		}
		checkNULRow(t, d, id, "app.example.com")
	})

	t.Run("gate decision", func(t *testing.T) {
		id, err := d.LogTargetDecision(TargetDecision{Scope: scope, AgentName: agent, ToolName: tool, ToolInput: input,
			Status: "denied", Reason: reason, Audit: nulAudit("app.example.com")})
		if err != nil {
			t.Fatal(err)
		}
		checkNULRow(t, d, id, "app.example.com")
	})

	t.Run("target request", func(t *testing.T) {
		open := func(host string) (int64, bool) {
			t.Helper()
			audit := nulAudit(host)
			id, created, err := d.FindOrCreateTargetRequest(TargetRequest{Scope: scope, Host: host, Port: 80,
				AgentName: agent, ToolName: tool, ToolInput: input, Reason: reason, Audit: audit})
			if err != nil {
				t.Fatal(err)
			}
			if audit.Targets[0].Host != host {
				t.Fatalf("the audit of the caller was changed: %q", audit.Targets[0].Host)
			}
			return id, created
		}
		plain, created := open("app.example.com")
		if !created {
			t.Fatal("no request was written")
		}
		checkNULRow(t, d, plain, "app.example.com")

		// A host with a NUL is another host: it gets its own request, which
		// the next call shares, and its approval never covers the real name.
		nul, created := open("app\x00.example.com")
		if !created || nul == plain {
			t.Fatalf("a host with a NUL shares request %d of the real host", plain)
		}
		checkNULRow(t, d, nul, "app\ufffd.example.com")
		if again, created := open("app\x00.example.com"); created || again != nul {
			t.Fatalf("second call: request %d created=%v, want %d shared", again, created, nul)
		}
		pin, ok, err := d.ResolveTargetRequest(nul, true, "ARTEX", "192.0.2.1")
		if err != nil || !ok || pin == nil || pin.Host != "app\ufffd.example.com" {
			t.Fatalf("approve: pin=%+v ok=%v err=%v", pin, ok, err)
		}
		if pins, err := d.ActiveTargetPins(scope, "app.example.com", 80); err != nil || len(pins) != 0 {
			t.Fatalf("the real host is pinned by the approval of the other one: %+v, %v", pins, err)
		}
		if _, ok, err := d.ResolveTargetRequest(plain, false, "al\x00ice", "192.0.2.1"); err != nil || !ok {
			t.Fatalf("deny: ok=%v err=%v", ok, err)
		}
		if got := checkNULRow(t, d, plain, "app.example.com"); got.Status != "denied" || got.Audit.Approver != "alice" {
			t.Fatalf("denied row: %q by %q", got.Status, got.Audit.Approver)
		}
	})
}

// jsonb refuses more than a NUL. A tool input is stored as the model wrote it,
// so a lone surrogate and broken UTF-8 have to pass as well; a surrogate pair
// is a character and stays one.
func TestInterceptInputTakesWhatJSONBRefuses(t *testing.T) {
	d := openTargetDB(t)
	taskID := fmt.Sprint(targetTask(t, d, TaskCreateOptions{}).ID)
	for name, c := range map[string]struct{ input, want string }{
		"lone surrogate": {`{"command":"a\ud800b \\ud800"}`, "a\ufffdb \\ud800"},
		"invalid UTF-8":  {"{\"command\":\"a\xffb\"}", "a\ufffdb"},
		"surrogate pair": {`{"command":"a\ud83d\ude00b"}`, "a\U0001F600b"},
		"empty":          {"", ""},
	} {
		t.Run(name, func(t *testing.T) {
			id, err := d.CreateInterceptPending(0, 0, taskID, "worker", "Bash", []byte(c.input), "why")
			if err != nil {
				t.Fatal(err)
			}
			got, err := d.GetInterceptDetail(id)
			if err != nil || got == nil {
				t.Fatalf("read back: %+v, %v", got, err)
			}
			var in struct {
				Command string `json:"command"`
			}
			if err := json.Unmarshal(got.ToolInput, &in); err != nil || in.Command != c.want {
				t.Fatalf("stored input = %q, %v; want %q", in.Command, err, c.want)
			}
		})
	}
}

func TestExemptionLogTakesNULBytes(t *testing.T) {
	d := openTargetDB(t)
	original, _, err := d.TargetExemptions()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.ReplaceTargetExemptions(original, "test", "restore") })
	list := []TargetExemption{{Host: "mirror.example.org", Port: 443, Note: "a\x00b C:\\backups"}}
	// Twice: the second change logs the first list as its "before".
	for n := range 2 {
		if err := d.ReplaceTargetExemptions(list, "alice", "digest"); err != nil {
			t.Fatalf("change %d: %v", n+1, err)
		}
	}
	changes, err := d.ListTargetExemptionLog(1)
	if err != nil || len(changes) != 1 {
		t.Fatalf("log = %+v, %v", changes, err)
	}
	for name, raw := range map[string]json.RawMessage{"before": changes[0].Before, "after": changes[0].After} {
		var got []TargetExemption
		if err := json.Unmarshal(raw, &got); err != nil || len(got) != 1 || got[0].Note != "ab C:\\backups" {
			t.Fatalf("%s = %s, %v", name, raw, err)
		}
	}
}
