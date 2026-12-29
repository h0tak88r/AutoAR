package agent

import (
	"encoding/json"
	"strings"
	"testing"
)

const checkpointSecretFixture = `Progress: downloaded target.html
Command: curl -H 'Authorization: Bearer SECRETBEARER123456' http://target/api
Command: curl -H 'Cookie: session=SECRETCOOKIE1' http://target/api
Command: curl -b 'session=SECRETCOOKIE2' http://target/api
Command: curl -u admin:SECRETUSERPASS http://target/api
Command: curl --password SECRETCLIPASS http://target/api
Command: curl --cookie 'session=SECRETCOOKIE3' http://target/api
Command: curl 'http://target/api?token=SECRETTOKEN&password=SECRETQUERYPASS'
Next step: inspect response`

var checkpointSecrets = []string{
	"SECRETBEARER123456", "SECRETCOOKIE1", "SECRETCOOKIE2", "SECRETUSERPASS",
	"SECRETCLIPASS", "SECRETCOOKIE3", "SECRETTOKEN", "SECRETQUERYPASS",
}

// A worker whose budget ran out is asked to leave a checkpoint for the work it
// did not finish, in the words of the record_fact schema: a fact with a
// checkpoint and no verified or negative outcome is what the planner's
// continuation search returns.
func TestWorkerBudgetPromptsAskForACheckpoint(t *testing.T) {
	t.Parallel()
	props, _ := factItemSchema()["properties"].(map[string]any)
	for _, field := range []string{"outcome", "checkpoint"} {
		if _, ok := props[field]; !ok {
			t.Fatalf("record_fact has no %q field", field)
		}
	}
	if validFactOutcome("incomplete") != "incomplete" {
		t.Fatal("incomplete is not a record_fact outcome")
	}
	for name, prompt := range map[string]string{
		"refused tool call":  WorkerBudgetWrapup,
		"settlement":         settleWrapUpPrompt,
		"default of workers": WrapupDefault("worker"),
	} {
		for _, want := range []string{"unfinished", "record_fact, outcome incomplete", "checkpoint", "work directory", "next step", "never copy literal secrets"} {
			if !strings.Contains(prompt, want) {
				t.Errorf("%s prompt does not say %q:\n%s", name, want, prompt)
			}
		}
	}
	// The refusal keeps the head that tells an intent's budget from a task's.
	if head := budgetReachedBanner + " This intent's token/turn budget is used up; the tool call was not executed."; !strings.HasPrefix(WorkerBudgetWrapup, head) {
		t.Errorf("refusal no longer starts with %q:\n%s", head, WorkerBudgetWrapup)
	}
}

func TestCheckpointSecretRedaction(t *testing.T) {
	t.Parallel()
	got := redactCheckpointText(checkpointSecretFixture)
	for _, secret := range checkpointSecrets {
		if strings.Contains(got, secret) {
			t.Errorf("secret %q survived checkpoint redaction:\n%s", secret, got)
		}
	}
	if !strings.Contains(got, "[redacted]") || !strings.Contains(got, "Next step: inspect response") {
		t.Fatalf("redaction lost its marker or the non-secret progress:\n%s", got)
	}
	if strings.Count(got, "http://target/api") != strings.Count(checkpointSecretFixture, "http://target/api") {
		t.Fatalf("redaction dropped one or more command tails:\n%s", got)
	}
}

func TestCheckpointRedactionPreservesOrdinaryCommandsAndAttachedCredentials(t *testing.T) {
	t.Parallel()
	for _, keep := range []string{
		"session: initialization failed",
		"sort -u urls.txt > unique.txt",
		"ls -a /work/tasks/1/i1",
		"ps -ax",
		"curl --cookie-jar /work/cookies.txt https://target/api",
		"timeout 30 sort -u urls.txt > unique.txt",
		"Note: avoid --http-password flags in logs",
		"Note: avoid --proxy-password flags in logs",
		"Note: use --proxy-user user:pass only when needed",
		"curl --proxy-user proxyonly https://target/api",
		"timeout reached while checking sort -u urls.txt",
	} {
		if got := redactCheckpointText(keep); got != keep {
			t.Errorf("ordinary text changed: %q -> %q", keep, got)
		}
	}
	for _, tc := range []struct {
		in     string
		secret string
		want   string
	}{
		{"curl -uadmin:SECRETATTACHED https://target/api", "SECRETATTACHED", ""},
		{"curl -u admin:'two words' https://target/api", "two words", "curl -u [redacted] https://target/api"},
		{"curl -u admin:two\\ words https://target/api", "words", "curl -u [redacted] https://target/api"},
		{"curl --user=admin:two\\ words https://target/api", "words", "curl --user=[redacted] https://target/api"},
		{"LANG='en US' curl -u admin:SECRETENV https://target/api", "SECRETENV", ""},
		{"curl 'https://target/api?a=1&b=2' -u admin:SECRETAMP", "SECRETAMP", ""},
		{"curl --user=admin:SECRETLONG https://target/api", "SECRETLONG", ""},
		{"http -a admin:SECRETAUTH https://target/api", "SECRETAUTH", ""},
		{"Command: curl -H 'Authorization: Bearer SECRETHEAD' https://target/api -o target.html; Next step: inspect target.html", "SECRETHEAD", ""},
		{"Command: curl -H \"Authorization: Bearer \"'abc'def https://target/api -o target.html; Next step: inspect target.html", "abc", ""},
		{"Progress: couldn't finish\nCommand: curl -u admin:SECRETPROSE https://target/api", "SECRETPROSE", ""},
		{"Command: `curl -u admin:SECRETBACKTICK https://target/api`", "SECRETBACKTICK", ""},
		{"sudo -n curl -u admin:SECRETSUDO https://target/api", "SECRETSUDO", ""},
		{"sudo -u root curl -u admin:SECRETSUDOU https://target/api", "SECRETSUDOU", ""},
		{"Authorization: CustomScheme SECRETCUSTOM", "SECRETCUSTOM", ""},
		{"curl -H 'Authorization: Bearer examplevalue'|jq .", "examplevalue", ""},
		{"curl -H \"Authorization: Bearer \"abc\\ SECRETTAIL https://target/api", "SECRETTAIL", ""},
		{"Authorization: Digest username=\"admin\", nonce=\"n0nc3val\", response=\"SECRETRESP\"", "SECRETRESP", ""},
		{"Command: curl \\\n  -u admin:SECRETCONT https://target/api", "SECRETCONT", ""},
		{"Command: curl -H 'X-Note: a\nb' -u admin:SECRETQN https://target/api", "SECRETQN", ""},
		{`Cookie: theme=light; sid="CookieSecret" | next step: reuse session`, "CookieSecret", ""},
		{`Authorization: CustomScheme key="AuthSecret" | next step: continue`, "AuthSecret", ""},
		{"curl -u 'admin:secret\\' https://target/api", "secret", ""},
		{"curl --password 'hunter2\\' https://target/api", "hunter2", ""},
		{"curl -b session='abc\\' https://target/api", "abc", ""},
		{"curl -u admin:'secret\\' https://target/api", "secret", ""},
		{"Progress: moved \\\nCommand: curl -u admin:SECRETPROSE2 https://target/api", "SECRETPROSE2", ""},
		{"sudo --user root curl -u user:SECRETLONGSUDO https://target/api", "SECRETLONGSUDO", ""},
		{"env --chdir /tmp curl -u a:SECRETENVCH https://target/api", "SECRETENVCH", ""},
		{"curl\\\n -u admin:SECRETBUF https://target/api", "SECRETBUF", ""},
		{`curl -H Authorization:"SECRETASSIGN"SECRETTAIL https://target/api`, "SECRETTAIL", "curl -H [redacted] https://target/api"},
		{`curl -H Cookie:"SECRETASSIGN"SECRETTAIL https://target/api`, "SECRETTAIL", "curl -H [redacted] https://target/api"},
		{`X-Api-Key: Bearer abc%2FSECRETTAIL`, "SECRETTAIL", "[redacted]"},
		{`X-Api-Key: Bearer abc&SECRETTAIL`, "SECRETTAIL", "[redacted]"},
		{`Cookie: sid=abc'SECRETTAIL`, "SECRETTAIL", "[redacted]"},
		{`Cookie: sid="abc|SECRETTAIL" | next step: continue`, "SECRETTAIL", "[redacted]| next step: continue"},
		{`curl -H X-Api-Key:"SECRETASSIGN",SECRETTAIL https://target/api`, "SECRETTAIL", "curl -H [redacted] https://target/api"},
		{`Authorization:"SECRETASSIGN"}SECRETTAIL`, "SECRETTAIL", "[redacted]"},
		{`Cookie:"SECRETASSIGN"}SECRETTAIL`, "SECRETTAIL", "[redacted]"},
		{`curl -H X-Api-Key:"SECRETASSIGN",'SECRETTAIL' https://target/api`, "SECRETTAIL", "curl -H [redacted] https://target/api"},
		{`Authorization:"SECRETASSIGN"}'SECRETTAIL'`, "SECRETTAIL", "[redacted]"},
		{`Cookie:"SECRETASSIGN"},'SECRETTAIL'`, "SECRETTAIL", "[redacted]"},
		{`curl -H 'Authorization':"SECRETASSIGN"'SECRETTAIL' https://target/api`, "SECRETTAIL", "curl -H [redacted] https://target/api"},
		{`{"Authorization":["first","SECRETTAIL"],"next":"keep me"}`, "SECRETTAIL", `{[redacted],"next":"keep me"}`},
		{`{"Authorization": Digest username="admin", nonce="n0nc3val", response="SECRETTAIL"}`, "SECRETTAIL", `{[redacted]}`},
		{"curl --password 'first\nSECRETTAIL' https://target/api", "SECRETTAIL", "curl --password [redacted] https://target/api"},
		{"curl --password \"first\nSECRETTAIL\" https://target/api", "SECRETTAIL", "curl --password [redacted] https://target/api"},
		{"session='first\nSECRETTAIL' https://target/api", "SECRETTAIL", "[redacted] https://target/api"},
		{"curl -u admin:'first\nSECRETTAIL' https://target/api", "SECRETTAIL", "curl -u [redacted] https://target/api"},
		{"curl \\\n  https://target/api -u admin:SECRETTAIL", "SECRETTAIL", ""},
		{"curl --password 'first\nNext: SECRETTAIL' https://target/api", "SECRETTAIL", "curl --password [redacted] https://target/api"},
		{"{\"Cookie\": sid=\"abc\nSECRETTAIL\"}", "SECRETTAIL", `{[redacted]}`},
		{"cd /work && curl \\\n  -u admin:SECRETCHAIN https://target/api", "SECRETCHAIN", "cd /work && curl \\\n  -u [redacted] https://target/api"},
		{"echo payload | curl \\\n  -u admin:SECRETPIPE https://target/api", "SECRETPIPE", "echo payload | curl \\\n  -u [redacted] https://target/api"},
		{"cd /work; curl \\\n  -u admin:SECRETSEMI https://target/api", "SECRETSEMI", "cd /work; curl \\\n  -u [redacted] https://target/api"},
		{"cd /work && curl \\\n  https://target/api -u admin:SECRETCHAINURL", "SECRETCHAINURL", "cd /work && curl \\\n  https://target/api -u [redacted]"},
		{"cd /work && curl \\\n  -u admin:'first\nNext: SECRETCHAINML' https://target/api", "SECRETCHAINML", "cd /work && curl \\\n  -u [redacted] https://target/api"},
		{"curl -u 'admin:first\\' -b ' SECRETCOOKIE' https://target/api", "SECRETCOOKIE", "curl -u [redacted] -b [redacted] https://target/api"},
		{"curl -u 'admin:first\\' https://target/api\nNext step: verify response", "first", "curl -u [redacted] https://target/api\nNext step: verify response"},
		{"curl --proxy-user proxy:SECRETPROXY https://target/api", "SECRETPROXY", "curl --proxy-user [redacted] https://target/api"},
		{"curl --proxy-user=proxy:SECRETPROXYEQ https://target/api", "SECRETPROXYEQ", "curl --proxy-user=[redacted] https://target/api"},
		{"wget --http-password SECRETHTTP https://target/api", "SECRETHTTP", "wget --http-password [redacted] https://target/api"},
		{"wget --http-password 'two words' https://target/api", "two words", "wget --http-password [redacted] https://target/api"},
		{"wget --http-password=SECRETHTTPEQ https://target/api", "SECRETHTTPEQ", "wget [redacted] https://target/api"},
		{"wget --proxy-password SECRETWPROXY https://target/api", "SECRETWPROXY", "wget --proxy-password [redacted] https://target/api"},
		{"wget --proxy-password=SECRETWPROXYEQ https://target/api", "SECRETWPROXYEQ", "wget [redacted] https://target/api"},
		{"timeout 30 curl -u admin:SECRETTIMEOUT https://target/api", "SECRETTIMEOUT", "timeout 30 curl -u [redacted] https://target/api"},
		{"timeout -k 5s --signal=KILL 30s curl -u admin:SECRETTIMEOUTOPT https://target/api", "SECRETTIMEOUTOPT", "timeout -k 5s --signal=KILL 30s curl -u [redacted] https://target/api"},
		{"timeout --foreground -- 1.5m wget --http-password SECRETTIMEOUTWGET https://target/api", "SECRETTIMEOUTWGET", "timeout --foreground -- 1.5m wget --http-password [redacted] https://target/api"},
		{"timeout 30 curl \\\n  --proxy-user proxy:SECRETTIMEOUTCONT https://target/api", "SECRETTIMEOUTCONT", "timeout 30 curl \\\n  --proxy-user [redacted] https://target/api"},
		{"timeout waiting for 'host\nCommand: curl -u admin:SECRETTIMEOUTPROSE https://target/api", "SECRETTIMEOUTPROSE", "timeout waiting for 'host\nCommand: curl -u [redacted] https://target/api"},
	} {
		got := redactCheckpointText(tc.in)
		if strings.Contains(got, tc.secret) {
			t.Errorf("secret %q survived in %q: %q", tc.secret, tc.in, got)
		}
		if !strings.Contains(got, "[redacted]") {
			t.Errorf("no redaction marker in %q", got)
		}
		if tc.want != "" && got != tc.want {
			t.Errorf("redaction of %q = %q, want %q", tc.in, got, tc.want)
		}
		if strings.HasPrefix(tc.in, "Command:") && (!strings.Contains(got, "https://target/api") || (strings.Contains(tc.in, "Next step:") && !strings.Contains(got, "Next step: inspect target.html"))) {
			t.Errorf("quoted header redaction dropped the command tail: %q", got)
		}
		if strings.Contains(tc.in, "https://target/api") && !strings.Contains(got, "https://target/api") {
			t.Errorf("redaction dropped the command tail: %q", got)
		}
	}
	if got := redactCheckpointText("Authorization: Bearer abc123xyz; next step: run tests"); !strings.Contains(got, "; next step: run tests") || strings.Contains(got, "abc123xyz") {
		t.Errorf("scheme-specific bearer redaction lost the tail: %q", got)
	}
	if got := redactCheckpointText("Authorization: Digest username=\"admin\", nonce=\"n0nc3val\", response=\"SECRETDIGEST\"; next step: run tests"); strings.Contains(got, "SECRETDIGEST") || !strings.Contains(got, "; next step: run tests") {
		t.Errorf("digest redaction lost secret or tail: %q", got)
	}
	if got := redactCheckpointText("curl -H 'Authorization: Bearer examplevalue'|jq ."); !strings.Contains(got, "|jq .") {
		t.Errorf("quoted header redaction dropped the pipeline: %q", got)
	}
	if got := redactCheckpointText(`Cookie: theme=light; sid="CookieSecret" | next step: reuse session`); !strings.Contains(got, "| next step: reuse session") {
		t.Errorf("cookie parameter redaction lost the tail: %q", got)
	}
	for _, header := range []string{"Authorization", "Cookie"} {
		in := header + `: "SECRETQUOTEDHEADER"; next step: run tests`
		got := redactCheckpointText(in)
		if strings.Contains(got, "SECRETQUOTEDHEADER") || !strings.Contains(got, "; next step: run tests") {
			t.Errorf("%s quoted header redaction lost secret or tail: %q", header, got)
		}
	}
	if got := redactCheckpointText(`{"Authorization":"SECRETJSON","next":"keep me"}`); strings.Contains(got, "SECRETJSON") || got != `{[redacted],"next":"keep me"}` {
		t.Errorf("JSON header redaction = %q", got)
	}
	if got := redactCheckpointText("Authorization: Bearer abc&>out.log"); got != "[redacted]&>out.log" {
		t.Errorf("scheme redaction = %q, want [redacted]&>out.log", got)
	}
	if got := redactCheckpointText(`"Authorization": Bearer abc; next step: run tests`); got != "[redacted]; next step: run tests" {
		t.Errorf("quoted-name scheme redaction = %q", got)
	}
	if got := redactCheckpointText("{\"Authorization\": Digest username=\"admin\nNext step: inspect response"); !strings.Contains(got, "Next step: inspect response") || strings.Contains(got, "\"admin") {
		t.Errorf("unterminated digest quote lost continuation: %q", got)
	}
	if got := redactCheckpointText("Cookie: a=1; b=CookieSecret"); strings.Contains(got, "CookieSecret") {
		t.Errorf("cookie pair survived: %q", got)
	}
	// Session credential assignments stay masked while descriptive session
	// prose and path segments stay distinct.
	if got := redactCheckpointText("curl -b 'session=SECRETSESSION' https://target/api"); strings.Contains(got, "SECRETSESSION") || !strings.Contains(got, "https://target/api") {
		t.Fatalf("session cookie redaction = %q", got)
	}
	if one, two := normalizeRoutePath("/api/session:one"), normalizeRoutePath("/api/session:two"); one == two {
		t.Fatalf("route normalization collapsed distinct session segments: %q", one)
	}
	for _, tc := range []struct {
		line string
		want bool
	}{
		{"cd /work && curl \\\n", true},
		{"echo payload | curl \\\n", true},
		{"cd /work; timeout 30 curl \\\n", true},
		{"echo 'a\\' | curl \\\n", true},
		{"echo \"a | curl\" \\\n", false},
		{"echo 'a; curl' \\\n", false},
		{"timeout waiting for 'host\n", false},
		{"Progress: moved; curl \\\n", false},
	} {
		if got := checkpointLineIsCommand(tc.line); got != tc.want {
			t.Errorf("checkpointLineIsCommand(%q) = %v, want %v", tc.line, got, tc.want)
		}
	}
	if parts := splitCheckpointSegments("curl -u 'admin:first\\' https://target/api\nNext step: verify response"); len(parts) != 2 {
		t.Errorf("splitCheckpointSegments with POSIX single-quoted trailing backslash = %d parts (%q), want 2", len(parts), parts)
	}
}

func TestRecordFactCheckpointRedactsSecrets(t *testing.T) {
	store := guardTaskStore(t)
	tools := NewToolSet(store, "worker")
	id, err := tools.recordOneFact(factItem{
		Summary:    "build interrupted by the budget",
		Outcome:    "incomplete",
		Checkpoint: checkpointSecretFixture,
	}, 0)
	if err != nil {
		t.Fatal(err)
	}
	node, err := store.GetNode(id)
	if err != nil || node == nil {
		t.Fatalf("stored checkpoint fact %d: %v", id, err)
	}
	var payload map[string]any
	if err := json.Unmarshal(node.Payload, &payload); err != nil {
		t.Fatal(err)
	}
	checkpoint, _ := payload["checkpoint"].(string)
	for _, secret := range checkpointSecrets {
		if strings.Contains(checkpoint, secret) {
			t.Errorf("secret %q was persisted in clear in the checkpoint fact: %s", secret, checkpoint)
		}
	}
	if !strings.Contains(checkpoint, "[redacted]") || !strings.Contains(checkpoint, "Next step: inspect response") {
		t.Fatalf("persisted checkpoint lost redaction or progress: %q", checkpoint)
	}
}
