package db

import (
	"fmt"
	"testing"
	"time"
)

func TestProfileExtraBodyRoundTrip(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { d.Close() })

	const blue = `{"access_programs":{"cyber":"daybreak_blue"}}`
	p := &LLMProfile{
		Name:   fmt.Sprintf("t-extra-body-%d", time.Now().UnixNano()),
		Format: "openai-responses", Model: "gpt-5.6-sol", APIKey: "synthetic-key", ExtraBody: blue,
	}
	id, err := d.SaveProfile(p)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { deleteTestProfile(t, d, id) })

	loaded, err := d.ProfileByID(id)
	if err != nil || loaded == nil || loaded.ExtraBody != blue {
		t.Fatalf("ProfileByID extra body = %v, %v", loaded, err)
	}
	profiles, err := d.ListProfiles()
	if err != nil {
		t.Fatal(err)
	}
	var listed *LLMProfile
	for _, candidate := range profiles {
		if candidate.ID == id {
			listed = candidate
			break
		}
	}
	if listed == nil || listed.ExtraBody != blue {
		t.Fatalf("ListProfiles extra body = %v", listed)
	}

	// Both update branches must retain the extra body and the appropriate key.
	loaded.APIKey = ""
	loaded.ExtraBody = `{}`
	if _, err := d.SaveProfile(loaded); err != nil {
		t.Fatal(err)
	}
	loaded, err = d.ProfileByID(id)
	if err != nil || loaded.ExtraBody != `{}` || loaded.APIKey != "synthetic-key" {
		t.Fatalf("blank-key update = %v, %v", loaded, err)
	}
	loaded.APIKey = "replacement-key"
	loaded.ExtraBody = blue
	if _, err := d.SaveProfile(loaded); err != nil {
		t.Fatal(err)
	}
	loaded, err = d.ProfileByID(id)
	if err != nil || loaded.ExtraBody != blue || loaded.APIKey != "replacement-key" {
		t.Fatalf("key replacement update = %v, %v", loaded, err)
	}
}
