package agent

import (
	"encoding/json"
	"strconv"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

func TestIsCapabilityGoal(t *testing.T) {
	t.Parallel()
	for _, text := range []string{
		"Achieve RCE on the host", "Get remote code execution", "Execute arbitrary OS commands on the server",
		"getshell", "Get a shell on 10.0.0.5", "Obtain a reverse shell", "gain root", "Get root access",
		"privilege-escalation to admin", "Escalate user privileges", "Obtain admin access", "Exfiltrate customer records",
		"dump the users", "Extract the customer database", "Retrieve flag", "Read the contents of /flag.txt",
		"Capture the flag at https://ctf.test/", "Recover the API key", "Account takeover of another user",
		"Take over the victim's account", "Steal the  session\ntoken",
		"Get a shell on audit.example.com", "Get a shell on https://app.example.com/audit/login",
	} {
		if !isCapabilityGoal(text) {
			t.Errorf("%q: want a capability goal", text)
		}
	}
	for _, text := range []string{
		"", "Audit API endpoints", "read the admin panel", "identify the web server", "Prove auth bypass on the target",
		"Verify IDOR on /api/users", "List the exposed services", "explain redis",
		// They ask a question, to which "no" is an answer.
		"Determine whether RCE is possible", "Check if an attacker can get a shell", "Assess account takeover risk",
		"Audit the login for privilege escalation", "Test if the flag can be read", "Test for command execution",
		"Confirm that there is no privilege escalation", "Show that account takeover is not possible",
		"Check/assess RCE on the host",
	} {
		if isCapabilityGoal(text) {
			t.Errorf("%q: want no capability goal", text)
		}
	}
}

func TestIsNegativeStatement(t *testing.T) {
	t.Parallel()
	for _, text := range []string{
		"No vulnerability found", "no exploitable vulnerabilities on the target", "Target is not vulnerable",
		"The upload isn" + string(rune(0x2019)) + "t exploitable", "No entry point", "No entrypoints identified", "Unable to exploit the upload",
		"The service cannot be exploited", "could not escalate from www-data", "Could not obtain a shell", "didn't find any vulnerabilities",
		"No shell obtained", "RCE was not achieved", "no evidence of code execution",
		"All payloads executed, no vulnerability found", "Homepage retrieved; not vulnerable",
		"Unable to exploit the upload and no shell obtained", "Not vulnerable: could not get root", "Not vulnerable, never got a shell",
		"No vulnerability found; admin access was not granted",
	} {
		if !isNegativeStatement(text) {
			t.Errorf("%q: want a negative statement", text)
		}
	}
	for _, text := range []string{
		"", "logged in as admin", "admin access granted", "RCE confirmed as www-data", "Flag captured: flag{x}",
		"No authentication on /admin", "No rate limit on login, admin password recovered",
		"/login is not vulnerable, but RCE was obtained through the upload",
		"Unable to exploit the upload; then dumped the users table",
		"Not vulnerable to SQL injection. Shell obtained through the template",
		"Could not get root and the output was uid=33(www-data)",
		"Not vulnerable to SQL injection, RCE confirmed",
		"No vulnerability in the parser, commands ran as root",
		"No vulnerability found in upload; admin access granted via default credentials",
		"No vulnerability found in upload; logged in as admin with no password",
	} {
		if isNegativeStatement(text) {
			t.Errorf("%q: want no negative statement", text)
		}
	}
}

func TestCapabilityGoalRefusal(t *testing.T) {
	t.Parallel()
	goal := func(text string) *db.Node {
		return makeTestNode(t, 7, db.KindGoal, "open", map[string]any{"text": text})
	}
	fact := func(p map[string]any) *db.Node { return makeTestNode(t, 8, db.KindFact, "confirmed", p) }
	finding := func(severity string) *db.Node {
		return makeTestNode(t, 9, db.KindFinding, "confirmed", map[string]any{
			"severity": severity, "summary": "Version banner", "evidence": map[string]any{"poc": "curl"}})
	}
	const shell = "Get a shell on the host"
	for _, tc := range []struct {
		name     string
		goal     string
		evidence *db.Node
		want     string // "" = accepted
	}{
		{"negative fact", shell, fact(map[string]any{"summary": "No vulnerability found"}), "fact 8 says that nothing was obtained"},
		{"negative outcome", shell, fact(map[string]any{"summary": "upload returns 403", "outcome": " Negative "}), "fact 8 says that nothing was obtained"},
		{"negative fact with output", shell, fact(map[string]any{"summary": "not vulnerable to the first payload", "evidence": "uid=33(www-data) gid=33"}), ""},
		{"root goal refuses non-root uid", "Get root access", fact(map[string]any{"summary": "Could not get root", "evidence": "uid=33(www-data) gid=33"}), "nothing was obtained"},
		{"root goal refuses non-root uid in summary too", "Get root access", fact(map[string]any{"summary": "Could not get root and the output was uid=33(www-data)", "evidence": "uid=33(www-data) gid=33"}), "nothing was obtained"},
		{"root goal accepts uid 0", "Get root access", fact(map[string]any{"summary": "Could not get root initially", "evidence": "uid=0(root) gid=0(root)"}), ""},
		{"root flag goal accepts flag output", "Get root flag", fact(map[string]any{"summary": "No vulnerability found in upload", "evidence": "flag{root_capture_123}"}), ""},
		{"shell goal on root hostname accepts www-data", "Get a shell on root.example.com", fact(map[string]any{"summary": "not vulnerable to the first payload", "evidence": "uid=33(www-data) gid=33"}), ""},
		{"audit hostname is still capability goal", "Get a shell on audit.example.com", fact(map[string]any{"summary": "No vulnerability found"}), "nothing was obtained"},
		{"negative fact with other output", shell, fact(map[string]any{"summary": "not vulnerable", "evidence": "HTTP/1.1 403"}), "nothing was obtained"},
		{"positive fact", shell, fact(map[string]any{"summary": "shell obtained as www-data"}), ""},
		{"low finding", shell, finding("Low"), `finding 9 has severity "low"`},
		{"info finding", shell, finding("info"), `severity "info"`},
		{"informational finding", shell, finding("informational"), `severity "informational"`},
		{"medium finding", shell, finding("medium"), ""},
		{"finding without severity", shell, finding(""), ""},
		{"question, negative fact", "Determine whether RCE is possible", fact(map[string]any{"summary": "No vulnerability found"}), ""},
		{"question, low finding", "Assess the login for account takeover", finding("low"), ""},
		{"other goal", "Audit the API", fact(map[string]any{"summary": "No vulnerability found", "outcome": "negative"}), ""},
	} {
		got := capabilityGoalRefusal(goal(tc.goal), tc.evidence)
		if tc.want == "" && got != "" || tc.want != "" && (!strings.Contains(got, tc.want) || !strings.Contains(got, "Goal 7 stays open")) {
			t.Errorf("%s: got %q, want %q", tc.name, got, tc.want)
		}
	}
}

// prove_goal applies the check to a direct fact and to the facts behind a
// capability; the same evidence still answers a goal that asks a question.
func TestProveGoalRefusesNegativeEvidenceForCapability(t *testing.T) {
	s := guardTaskStore(t)
	intent := addGuardNode(t, s, db.KindIntent, map[string]any{"text": "try the upload"}, "running")
	add := func(summary, output string) int64 {
		step, err := s.AppendActivity(db.Activity{NodeID: &intent, Worker: "worker-1", Kind: "tool_result", Tool: "Bash", Detail: output})
		if err != nil {
			t.Fatal(err)
		}
		return addGuardNode(t, s, db.KindFact, map[string]any{"summary": summary, "evidence": output, "confidence": "observed",
			"source": factSourceToolOutput, "provenance": factProvenanceRecorded, "provenance_activity_id": step}, "confirmed")
	}
	negative := add("No vulnerability found on the upload", "HTTP/1.1 403 Forbidden")
	positive := add("shell obtained through the upload", "uid=33(www-data) gid=33(www-data)")
	capability := addGuardNode(t, s, db.KindFact, map[string]any{"subtype": db.FactSubtypeCapability, "status": "held", "verified": true,
		"holder": "worker-1", "verb": "execute_command", "object": "upload", "proving_ids": []int64{negative}}, "confirmed")

	shell := addGuardNode(t, s, db.KindGoal, map[string]any{"text": "Get a shell on the host"}, "open")
	question := addGuardNode(t, s, db.KindGoal, map[string]any{"text": "Determine whether RCE is possible"}, "open")
	planner := NewToolSet(s, "planner")
	prove := func(goal, evidence int64) (string, bool) {
		in, _ := json.Marshal(map[string]any{"goal_id": strconv.FormatInt(goal, 10), "evidence_id": strconv.FormatInt(evidence, 10), "reason": "x"})
		res := callGuardTool(t, planner.proveGoal(), string(in))
		return res.Flatten(), res.IsError
	}
	for name, evidence := range map[string]int64{"fact": negative, "capability": capability} {
		if out, isErr := prove(shell, evidence); !isErr || !strings.Contains(out, "nothing was obtained") || nodeState(t, s, shell) != "open" {
			t.Fatalf("%s: want a refusal, got IsError=%v state=%q %q", name, isErr, nodeState(t, s, shell), out)
		}
	}
	if out, isErr := prove(question, negative); isErr || nodeState(t, s, question) != "met" {
		t.Fatalf("question goal: IsError=%v %q", isErr, out)
	}
	if out, isErr := prove(shell, positive); isErr || nodeState(t, s, shell) != "met" || !planner.GoalMet {
		t.Fatalf("positive fact: IsError=%v %q", isErr, out)
	}
}
