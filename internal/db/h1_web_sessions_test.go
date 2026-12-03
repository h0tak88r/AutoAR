package db

import "testing"

func TestH1WebSessionRoundTrip(t *testing.T) {
	findingsTestDB(t)

	if err := SetH1WebSession(0, "c", "x", ""); err == nil {
		t.Fatal("account_id 0 should be rejected")
	}

	if err := SetH1WebSession(7, "cookieval", "csrfval", "0x88@wearehackerone.com"); err != nil {
		t.Fatalf("SetH1WebSession: %v", err)
	}
	got, err := GetH1WebSession(7)
	if err != nil {
		t.Fatalf("GetH1WebSession: %v", err)
	}
	if got.SessionCookie != "cookieval" || got.CSRFToken != "csrfval" || got.CredEmail != "0x88@wearehackerone.com" {
		t.Fatalf("round-trip mismatch: %+v", got)
	}
	if got.Status != "ok" {
		t.Fatalf("new session should be status ok, got %q", got.Status)
	}

	// Status update preserves secrets; sets username.
	if err := SetH1WebSessionStatus(7, "expired", "h0tak88r"); err != nil {
		t.Fatalf("SetH1WebSessionStatus: %v", err)
	}
	got, _ = GetH1WebSession(7)
	if got.Status != "expired" || got.Username != "h0tak88r" {
		t.Fatalf("status/username not updated: %+v", got)
	}
	if got.SessionCookie != "cookieval" {
		t.Fatalf("status update wiped the cookie: %+v", got)
	}

	// Re-set flips status back to ok.
	if err := SetH1WebSession(7, "newcookie", "newcsrf", "0x88@wearehackerone.com"); err != nil {
		t.Fatalf("re-set: %v", err)
	}
	got, _ = GetH1WebSession(7)
	if got.Status != "ok" || got.SessionCookie != "newcookie" {
		t.Fatalf("re-set did not refresh: %+v", got)
	}

	all, err := ListH1WebSessions()
	if err != nil || len(all) != 1 {
		t.Fatalf("ListH1WebSessions: n=%d err=%v", len(all), err)
	}

	if err := DeleteH1WebSession(7); err != nil {
		t.Fatalf("DeleteH1WebSession: %v", err)
	}
	if _, err := GetH1WebSession(7); err == nil {
		t.Fatal("expected not-found after delete")
	}
}
