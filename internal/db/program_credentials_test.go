package db

import "testing"

func TestProgramCredentialsRoundTrip(t *testing.T) {
	findingsTestDB(t)

	// Insert needs platform + slug.
	if _, err := UpsertProgramCredential(ProgramCredential{Platform: "", ProgramSlug: "x"}); err == nil {
		t.Fatal("empty platform should be rejected")
	}

	id, err := UpsertProgramCredential(ProgramCredential{
		Platform: "ywh", ProgramSlug: "acme", ProgramTitle: "Acme Corp",
		AccountID: 7, AccountLabel: "0x88", PoolID: "p1", PoolName: "QA",
		Status: CredStatusClaimed, Login: "tester", Secret: "s3cr3t", ClaimedAt: 100,
	})
	if err != nil {
		t.Fatalf("UpsertProgramCredential: %v", err)
	}
	if id == 0 {
		t.Fatal("id not populated")
	}

	// Same (platform, slug, account, pool) → UPDATE, same id. Empty title must
	// NOT wipe the stored "Acme Corp".
	id2, err := UpsertProgramCredential(ProgramCredential{
		Platform: "ywh", ProgramSlug: "acme", ProgramTitle: "",
		AccountID: 7, AccountLabel: "0x88", PoolID: "p1",
		Status: CredStatusClaimed, Login: "tester", Secret: "rotated",
	})
	if err != nil {
		t.Fatalf("Upsert (update): %v", err)
	}
	if id2 != id {
		t.Fatalf("upsert created a new row: id=%d id2=%d", id, id2)
	}

	got, err := GetProgramCredential(id)
	if err != nil {
		t.Fatalf("GetProgramCredential: %v", err)
	}
	if got.ProgramTitle != "Acme Corp" {
		t.Fatalf("title wiped by title-less refresh: %q", got.ProgramTitle)
	}
	if got.Secret != "rotated" {
		t.Fatalf("secret not updated: %q", got.Secret)
	}

	// A different account on the same program/pool is a distinct row.
	id3, err := UpsertProgramCredential(ProgramCredential{
		Platform: "ywh", ProgramSlug: "acme", AccountID: 9, AccountLabel: "samii",
		PoolID: "p1", Status: CredStatusPoolEmpty,
	})
	if err != nil {
		t.Fatalf("Upsert (second account): %v", err)
	}
	if id3 == id {
		t.Fatal("second account collapsed into the first account's row")
	}

	rows, err := ListProgramCredentials("ywh")
	if err != nil {
		t.Fatalf("ListProgramCredentials: %v", err)
	}
	if len(rows) != 2 {
		t.Fatalf("expected 2 rows, got %d", len(rows))
	}

	if err := DeleteProgramCredential(id3); err != nil {
		t.Fatalf("DeleteProgramCredential: %v", err)
	}
	if rows, _ := ListProgramCredentials(""); len(rows) != 1 {
		t.Fatalf("expected 1 row after delete, got %d", len(rows))
	}
}

func TestCredentialWatch(t *testing.T) {
	findingsTestDB(t)

	if err := SetCredentialWatch("ywh", "acme", true); err != nil {
		t.Fatalf("SetCredentialWatch on: %v", err)
	}
	// Idempotent upsert — flip to true again, then a second program off.
	if err := SetCredentialWatch("ywh", "acme", true); err != nil {
		t.Fatalf("SetCredentialWatch re-on: %v", err)
	}
	if err := SetCredentialWatch("ywh", "beta", false); err != nil {
		t.Fatalf("SetCredentialWatch off: %v", err)
	}

	auto, err := ListAutoClaimPrograms()
	if err != nil {
		t.Fatalf("ListAutoClaimPrograms: %v", err)
	}
	if len(auto) != 1 || auto[0].ProgramSlug != "acme" {
		t.Fatalf("expected only acme opted in, got %+v", auto)
	}

	// Turning acme off empties the auto-claim set.
	if err := SetCredentialWatch("ywh", "acme", false); err != nil {
		t.Fatalf("SetCredentialWatch acme off: %v", err)
	}
	if auto, _ := ListAutoClaimPrograms(); len(auto) != 0 {
		t.Fatalf("expected no opted-in programs, got %d", len(auto))
	}

	all, err := ListCredentialWatches()
	if err != nil {
		t.Fatalf("ListCredentialWatches: %v", err)
	}
	if len(all) != 2 {
		t.Fatalf("expected 2 watch rows, got %d", len(all))
	}
}
