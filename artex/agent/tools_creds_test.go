package agent

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

func TestCredDomainMatches(t *testing.T) {
	t.Parallel()
	cases := []struct {
		entry  string
		filter string
		want   bool
	}{
		{"target.example.com", "target.example.com", true},
		{"TARGET.EXAMPLE.COM", "https://target.example.com:443/login", true},
		{"target.example.com", "app.target.example.com", true},
		{"app.target.example.com", "target.example.com", false},
		{"app.target.example.com", "evil.target.example.com", false},
		{"staging.corp.example", "attacker.example", false},
		{"10.0.0.5:8080", "10.0.0.5:8080", true},
		{"10.0.0.5:8080", "10.0.0.5:9999", false},
		{"10.0.0.5", "10.0.0.5:8080", true},
		{"10.0.0.5:8080", "10.0.0.5", true},
		{"[2001:db8::1]:8443", "https://[2001:db8::1]:8443/api", true},
		{"[2001:db8::1]:8443", "https://[2001:0db8:0:0:0:0:0:1]:8443/login", true},
		{"2001:0db8:0:0:0:0:0:1", "https://[2001:db8::1]:8443/login", true},
		{"[2001:db8::1]:8443", "[2001:0db8:0:0:0:0:0:1]:9443", false},
		{"[::ffff:10.0.0.5]:8080", "http://10.0.0.5:8080/api", true},
		{"[2001:db8::1]:8443", "[2001:db8::1]:9443", false},
		{"https://target.example.com:8443", "https://target.example.com/login", false},
		{"https://target.example.com:8443", "https://target.example.com:443/login", false},
		{"https://target.example.com", "https://target.example.com:443/login", true},
		{"http://target.example.com", "http://target.example.com:80/login", true},
		{"http://target.example.com", "https://target.example.com/login", false},
		{"https://target.example.com:8443", "target.example.com", true},
		{"target.example.com", "https://target.example.com/login", true},
		{"com", "evil.com", false},
		{"", "target.example.com", false},
		{"target.example.com", "", false},
	}
	for _, tc := range cases {
		if got := credDomainMatches(tc.entry, tc.filter); got != tc.want {
			t.Errorf("credDomainMatches(%q, %q) = %v, want %v", tc.entry, tc.filter, got, tc.want)
		}
	}
}

func TestListTaskCredentialsSchemaAndDomainBindingGuidance(t *testing.T) {
	t.Parallel()
	ts := NewToolSet(nil, "worker")
	listTool := ts.listTaskCredentials()
	if !strings.Contains(listTool.Description(), "NEVER send") {
		t.Fatalf("list_task_credentials description missing domain-binding guidance: %q", listTool.Description())
	}
	props, _ := listTool.InputSchema()["properties"].(map[string]any)
	if _, ok := props["domain"]; !ok {
		t.Fatalf("list_task_credentials schema missing optional domain property: %#v", listTool.InputSchema())
	}
	if _, hasReq := listTool.InputSchema()["required"]; hasReq {
		t.Fatalf("list_task_credentials schema should have no required fields: %#v", listTool.InputSchema())
	}
}

func TestTaskCredentialOverviewAndDomainFilterPG(t *testing.T) {
	d := testDB(t)
	t.Cleanup(func() { _ = d.Close() })
	task, err := d.CreateTask("cred overview scoping", "test credential overview and filtering", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })

	if _, err := d.UpsertTaskCredential(task.ID, db.TaskCredentialInput{
		Domain:   "target.example.com",
		Username: "op-alice",
		Password: "OpSecretPassword" + "-1!",
		Source:   "user",
		Note:     "primary target account",
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := d.UpsertTaskCredential(task.ID, db.TaskCredentialInput{
		Domain:   "staging.other.example",
		Username: "op-staging",
		Password: "CrossDomainSecret" + "-2!",
		Source:   "user",
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := d.UpsertTaskCredential(task.ID, db.TaskCredentialInput{
		Domain:   "target.example.com",
		Username: "placeholder-user",
		Password: "",
		Source:   "user",
	}); err != nil {
		t.Fatal(err)
	}

	ts := NewToolSet(d.Exploration(task.ExplorationID), "worker")
	ts.SetTaskID(task.ID)

	// Overview must never contain plaintext passwords.
	ov := ts.taskCredentialOverview()
	rawOv, err := json.Marshal(ov)
	if err != nil {
		t.Fatal(err)
	}
	ovText := string(rawOv)
	for _, secret := range []string{"OpSecretPassword" + "-1!", "CrossDomainSecret" + "-2!"} {
		if strings.Contains(ovText, secret) {
			t.Fatalf("taskCredentialOverview leaked plaintext password %q: %s", secret, ovText)
		}
	}
	if len(ov) != 3 || ov[0]["has_password"] != true || ov[2]["has_password"] != false {
		t.Fatalf("unexpected overview metadata: %#v", ov)
	}
	if _, hasInst := ov[2]["instruction"].(string); !hasInst {
		t.Fatalf("empty-password entry missing registration instruction: %#v", ov[2])
	}

	// Domain-filtered list_task_credentials returns only matching domain credentials.
	res, err := ts.listTaskCredentials().Call(context.Background(), json.RawMessage(`{"domain":"app.target.example.com"}`), nil)
	if err != nil || res.IsError {
		t.Fatalf("list_task_credentials(domain) failed: err=%v out=%s", err, res.Flatten())
	}
	out := res.Flatten()
	if !strings.Contains(out, "OpSecretPassword"+"-1!") {
		t.Fatalf("expected matching domain credential, got: %s", out)
	}
	if strings.Contains(out, "CrossDomainSecret"+"-2!") || strings.Contains(out, "staging.other.example") {
		t.Fatalf("domain filter leaked unrelated domain credential: %s", out)
	}

	// save_task_credential refuses overwriting an operator-provided password.
	overwriteRes, err := ts.saveTaskCredential().Call(context.Background(), json.RawMessage(`{"domain":"target.example.com","username":"op-alice","password":"hijacked-password"}`), nil)
	if err != nil {
		t.Fatal(err)
	}
	if !overwriteRes.IsError || !strings.Contains(overwriteRes.Flatten(), db.ErrTaskCredentialProtected.Error()) {
		t.Fatalf("expected protected credential refusal, got isErr=%v out=%s", overwriteRes.IsError, overwriteRes.Flatten())
	}

	// save_task_credential still allows filling an empty-password placeholder.
	fillRes, err := ts.saveTaskCredential().Call(context.Background(), json.RawMessage(`{"domain":"target.example.com","username":"placeholder-user","password":"generated-password"}`), nil)
	if err != nil || fillRes.IsError {
		t.Fatalf("expected empty-password placeholder fill to succeed, got err=%v out=%s", err, fillRes.Flatten())
	}
}
