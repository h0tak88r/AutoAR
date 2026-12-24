package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

func TestCancelledCredentialCreation(t *testing.T) {
	s, _, _ := trafficEvidenceServer(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := s.m.createTaskWithContext(ctx, "cancelled creation", "test cancellation", db.TaskCreateOptions{
		Credentials: []db.TaskCredentialInput{{Domain: "example.test", Username: "user"}},
	}, nil)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("create task: got %v, want context cancellation", err)
	}
}

// Task credentials (#3): declared at creation, listed/upserted/deleted via the
// API, and recorded by the agent path (ExplorationStore upsert, source=agent).
func TestTaskCredentialsFlow(t *testing.T) {
	s, _, request := trafficEvidenceServer(t)

	// Create a task carrying two credentials: one complete, one "agent generates".
	var created struct {
		ID string `json:"id"`
	}
	description := fmt.Sprintf("rejected credential task %d", time.Now().UnixNano())
	resp := request("POST", "/api/tasks", fmt.Sprintf(`{
		"description": %q,
		"goal": "Verify credential handling against the lab target at http://127.0.0.1:9/v1 and record the outcome.",
		"credentials": [
			{"domain": "target.example.com", "username": "alias@test", "password": "s3cret!", "note": "program alias account"},
			{"domain": "target.example.com", "username": "", "password": ""}
		]
	}`, description))
	if resp.Code != http.StatusBadRequest {
		t.Fatalf("an entry without a username must be rejected, got HTTP %d: %s", resp.Code, resp.Body.String())
	}

	var persisted bool
	if err := s.m.PG().QueryRow(`SELECT EXISTS (SELECT 1 FROM tasks WHERE description = $1)
		OR EXISTS (SELECT 1 FROM explorations WHERE description = $1)`, description).Scan(&persisted); err != nil {
		t.Fatal(err)
	}
	if persisted {
		t.Fatal("rejected credentials left a task or exploration behind")
	}

	resp = request("POST", "/api/tasks", `{
		"description": "credential flow test",
		"goal": "Verify credential handling against the lab target at http://127.0.0.1:9/v1 and record the outcome.",
		"credentials": [
			{"domain": "target.example.com", "username": "alias@test", "password": "s3cret!", "note": "program alias account"},
			{"domain": "app.target.example.com", "username": "agent-account", "password": ""}
		]
	}`)
	if resp.Code != http.StatusCreated {
		t.Fatalf("create with credentials failed, HTTP %d: %s", resp.Code, resp.Body.String())
	}
	if err := json.Unmarshal(resp.Body.Bytes(), &created); err != nil || created.ID == "" {
		t.Fatalf("bad create response: %s", resp.Body.String())
	}
	taskNum := json.Number(created.ID)
	id, err := taskNum.Int64()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = s.m.pg.DeleteTask(id)
		_, _ = s.m.PG().Exec(`DELETE FROM assets WHERE type = 'ip' AND ip = '127.0.0.1'`)
	})

	// List: both rows, user source, order stable.
	resp = request("GET", fmt.Sprintf("/api/tasks/%s/credentials", created.ID), "")
	if resp.Code != http.StatusOK {
		t.Fatalf("list failed, HTTP %d: %s", resp.Code, resp.Body.String())
	}
	var list []db.TaskCredential
	if err := json.Unmarshal(resp.Body.Bytes(), &list); err != nil {
		t.Fatal(err)
	}
	if len(list) != 2 {
		t.Fatalf("want 2 credentials, got %d: %s", len(list), resp.Body.String())
	}
	if list[0].Domain != "target.example.com" || list[0].Username != "alias@test" || list[0].Password != "__masked__" || list[0].Note != "program alias account" {
		t.Fatalf("declared credential mismatch: %+v", list[0])
	}
	if list[1].Password != "" {
		t.Fatalf("agent-generates entry must keep an empty password until recorded, got %q", list[1].Password)
	}

	// The agent path records the generated password onto the empty entry.
	if _, err := s.m.PG().UpsertTaskCredential(id, db.TaskCredentialInput{
		Domain: "app.target.example.com", Username: "agent-account", Password: "generated-strong-pass",
		Source: "agent",
	}); err != nil {
		t.Fatal(err)
	}
	list, err = s.m.PG().TaskCredentials(id)
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 2 || list[1].Password != "generated-strong-pass" {
		t.Fatalf("agent record must update in place, got %+v", list[1])
	}
	// The operator named that account, so it stays a declared one: only those count
	// as the hunt's own when it deletes something (delete_guard.go).
	if list[1].Source != "user" {
		t.Fatalf("an account the operator declared became %q when an agent saved its password", list[1].Source)
	}

	// Manual add + delete through the API.
	resp = request("POST", fmt.Sprintf("/api/tasks/%s/credentials", created.ID),
		`{"domain":"other.example.com","username":"relay","password":"otp-verified"}`)
	if resp.Code != http.StatusCreated {
		t.Fatalf("manual add failed, HTTP %d: %s", resp.Code, resp.Body.String())
	}
	var added db.TaskCredential
	if err := json.Unmarshal(resp.Body.Bytes(), &added); err != nil {
		t.Fatal(err)
	}
	resp = request("DELETE", fmt.Sprintf("/api/tasks/%s/credentials/%d", created.ID, added.ID), "")
	if resp.Code != http.StatusOK {
		t.Fatalf("delete failed, HTTP %d: %s", resp.Code, resp.Body.String())
	}
	list, _ = s.m.PG().TaskCredentials(id)
	if len(list) != 2 {
		t.Fatalf("after delete want 2 credentials, got %d", len(list))
	}

	// A delete from another task must not cross tasks.
	resp = request("DELETE", fmt.Sprintf("/api/tasks/%s/credentials/999999", created.ID), "")
	if resp.Code != http.StatusNotFound {
		t.Fatalf("foreign credential delete must 404, got HTTP %d", resp.Code)
	}
}

// The deletion guard lets an agent work on declared accounts only: one stays declared
// after the agent saved its new password, and one the agent found does not become it.
func TestDeclaredAccountStaysDeclared(t *testing.T) {
	g := newGateServer(t)
	n := taskRef(t, g.newTask(t, db.TaskCreateOptions{})).TaskID
	for _, c := range []struct{ user, source, want string }{
		{"maya", "user", "user"}, {"maya", "agent", "user"},
		{"found", "agent", "agent"}, {"found", "agent", "agent"}, {"found", "user", "user"},
	} {
		got, err := g.m.pg.UpsertTaskCredential(n, db.TaskCredentialInput{Domain: "shop.acme.test", Username: c.user, Password: "x", Source: c.source})
		if err != nil || got.Source != c.want {
			t.Errorf("%s saved by %s: source %q %v, want %q", c.user, c.source, got.Source, err, c.want)
		}
	}
}

// The guard takes an id in the note of an account for a workspace of the hunt, but only when
// a person wrote it. An agent does not replace that note, and what it writes is still known as
// an agent's when AutoAR hands the account to the next hunt.
func TestNotesOfAPersonStayApart(t *testing.T) {
	g := newGateServer(t)
	first, next := taskRef(t, g.newTask(t, db.TaskCreateOptions{})).TaskID, taskRef(t, g.newTask(t, db.TaskCreateOptions{})).TaskID
	t.Cleanup(func() {
		_, _ = g.m.pg.Exec(`DELETE FROM task_credential_history WHERE task_id IN ($1,$2)`, first, next)
	})
	save := func(task int64, user, source, note, want string) {
		t.Helper()
		got, err := g.m.pg.UpsertTaskCredential(task, db.TaskCredentialInput{Domain: "shop.acme.test", Username: user, Password: "x", Source: source, Note: note})
		if err != nil || got.Note != want {
			t.Errorf("%s saved by %s: note %q %v, want %q", user, source, got.Note, err, want)
		}
	}
	trusted := func(task int64, want ...string) {
		t.Helper()
		got, err := g.m.pg.OperatorNotes(task)
		slices.Sort(got)
		if err != nil || !slices.Equal(got, want) {
			t.Errorf("trusted %q %v, want %q", got, err, want)
		}
	}
	person := "Test account, role attacker. works in tenantA1\nsigned up by hand"
	save(first, "maya", "user", person, person)
	save(first, "maya", "agent", "works in tenantC1", person)
	agents := "Saved by a hunt: made at /signup, works in tenantC2"
	save(first, "found", "agent", "made at /signup,\nworks in tenantC2", agents)
	save(first, "found", "user", "", agents)
	trusted(first, "signed up by hand", "works in tenantA1")

	// AutoAR puts what an agent wrote below the person's words, and an address it saved in front.
	for user, note := range map[string]string{
		"maya":  person + "\nSaved by a hunt: works in tenantC1",
		"found": "Test account, role user, sign in at https://shop.acme.test/tenantC3/login. " + agents,
		"other": "Test account, role user, sign in at https://shop.acme.test/tenantC3/login",
	} {
		save(next, user, "user", note, note)
	}
	trusted(next, "", "signed up by hand", "works in tenantA1")
	// A hunt saved this one when its words had no mark yet.
	if _, err := g.m.pg.Exec(`INSERT INTO task_credential_history (task_id, username, password, note) VALUES ($1, 'Old', '', $2)`, first, "made at /signup\nworks in tenantC4"); err != nil {
		t.Fatal(err)
	}
	old := "Test account, role victim. made at /signup\nworks in tenantC4\nits account is tenantB1"
	save(next, "old", "user", old, old)
	trusted(next, "", "its account is tenantB1", "signed up by hand", "works in tenantA1")
}
