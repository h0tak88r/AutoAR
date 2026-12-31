package db

import (
	"errors"
	"testing"
)

func TestAgentCannotOverwriteOperatorCredential(t *testing.T) {
	d, _, _ := testSetup(t)
	t.Cleanup(func() { d.Close() })
	task, err := d.CreateTask("credential source guard", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cleanupErr(t, "task", d.DeleteTask(task.ID)) })

	// 1. Operator inserts a credential with a populated password.
	op, err := d.UpsertTaskCredential(task.ID, TaskCredentialInput{
		Domain:   "app.example.test",
		Username: "admin",
		Password: "OperatorPassword" + "!123",
		Source:   "user",
		Note:     "operator note",
	})
	if err != nil {
		t.Fatalf("insert operator credential: %v", err)
	}

	// 2. Agent attempting to overwrite the same (domain, username) must fail closed.
	_, err = d.UpsertTaskCredential(task.ID, TaskCredentialInput{
		Domain:   "app.example.test",
		Username: "admin",
		Password: "AttackerPassword" + "!456",
		Source:   "agent",
		Note:     "forged note",
	})
	if !errors.Is(err, ErrTaskCredentialProtected) {
		t.Fatalf("agent overwrite err = %v, want ErrTaskCredentialProtected", err)
	}

	// 3. Stored operator password, source, and note remain completely unchanged.
	creds, err := d.TaskCredentials(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(creds) != 1 || creds[0].ID != op.ID || creds[0].Password != "OperatorPassword"+"!123" || creds[0].Source != "user" || creds[0].Note != "operator note" {
		t.Fatalf("operator credential modified after refused agent upsert: %+v", creds)
	}

	// 4. Operator inserts an empty-password placeholder: agent may fill it once.
	placeholder, err := d.UpsertTaskCredential(task.ID, TaskCredentialInput{
		Domain:   "app.example.test",
		Username: "alias-user",
		Password: "",
		Source:   "user",
		Note:     "register on target",
	})
	if err != nil {
		t.Fatalf("insert placeholder credential: %v", err)
	}
	filled, err := d.UpsertTaskCredential(task.ID, TaskCredentialInput{
		Domain:   "app.example.test",
		Username: "alias-user",
		Password: "AgentGenerated" + "!789",
		Source:   "agent",
	})
	if err != nil {
		t.Fatalf("agent fill empty-password placeholder: %v", err)
	}
	// AutoAR: it stays the operator's, whose accounts the delete guard knows.
	if filled.ID != placeholder.ID || filled.Password != "AgentGenerated"+"!789" || filled.Source != "user" || filled.Note != "register on target" {
		t.Fatalf("unexpected filled placeholder: %+v", filled)
	}

	// 5. Agent can still update an agent-owned credential, and operator can update any credential.
	updated, err := d.UpsertTaskCredential(task.ID, TaskCredentialInput{
		Domain:   "app.example.test",
		Username: "alias-user",
		Password: "AgentRotated" + "!999",
		Source:   "agent",
	})
	if err != nil || updated.Password != "AgentRotated"+"!999" {
		t.Fatalf("agent update of own credential failed: %+v err=%v", updated, err)
	}
	opUpdated, err := d.UpsertTaskCredential(task.ID, TaskCredentialInput{
		Domain:   "app.example.test",
		Username: "admin",
		Password: "OperatorRotated" + "!321",
		Source:   "user",
	})
	if err != nil || opUpdated.Password != "OperatorRotated"+"!321" || opUpdated.Source != "user" {
		t.Fatalf("operator update failed: %+v err=%v", opUpdated, err)
	}
}
