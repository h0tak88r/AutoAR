package db

import (
	"strings"
	"testing"
)

func capturedTrafficSetup(t *testing.T) {
	t.Helper()
	capturedTrafficReadyOn = nil
	huntStoreSQLite(t)
}

func TestCapturedTrafficRoundTrip(t *testing.T) {
	capturedTrafficSetup(t)

	in := CapturedExchange{
		Source: "proxy", Method: "post", URL: "https://app.target.test/api/login", Host: "",
		ReqHeaders:  map[string][]string{"Authorization": {"Bearer round-trip-secret"}, "Content-Type": {"application/json"}},
		ReqBody:     `{"user":"a"}`,
		Status:      200,
		RespHeaders: map[string][]string{"Set-Cookie": {"sid=abc"}},
		RespBody:    `{"ok":true}`,
		DurationMS:  12, Program: "demo", Platform: "h1",
	}
	id, err := AddCapturedExchange(in)
	if err != nil {
		t.Fatal(err)
	}
	if id == 0 {
		t.Fatal("no id returned")
	}
	got, err := GetCapturedExchange(id)
	if err != nil {
		t.Fatal(err)
	}
	if got.Method != "POST" {
		t.Errorf("method not upper-cased: %q", got.Method)
	}
	if got.Host != "app.target.test" {
		t.Errorf("host not derived from url: %q", got.Host)
	}
	if got.ReqHeaders["Authorization"][0] != "Bearer round-trip-secret" {
		t.Errorf("req headers not stored: %v", got.ReqHeaders)
	}
	if got.RespBody != `{"ok":true}` {
		t.Errorf("resp body not stored: %q", got.RespBody)
	}
	if got.Program != "demo" || got.Platform != "h1" {
		t.Errorf("program/platform not stored: %q/%q", got.Program, got.Platform)
	}
}

func TestCapturedTrafficListFilterAndLink(t *testing.T) {
	capturedTrafficSetup(t)

	for _, u := range []string{
		"https://a.target.test/1", "https://b.target.test/2", "https://other.example/3",
	} {
		if _, err := AddCapturedExchange(CapturedExchange{Method: "GET", URL: u, Status: 200}); err != nil {
			t.Fatal(err)
		}
	}
	rows, total, err := ListCapturedTraffic(CapturedTrafficFilter{Target: "target.test"})
	if err != nil {
		t.Fatal(err)
	}
	if total != 2 || len(rows) != 2 {
		t.Fatalf("target filter returned %d (total %d), want 2", len(rows), total)
	}

	// Link one to a finding, then filter by it.
	if err := SetCapturedExchangeFinding(rows[0].ID, 77); err != nil {
		t.Fatal(err)
	}
	linked, _, err := ListCapturedTraffic(CapturedTrafficFilter{FindingID: 77})
	if err != nil {
		t.Fatal(err)
	}
	if len(linked) != 1 || linked[0].FindingID != 77 {
		t.Fatalf("finding filter wrong: %+v", linked)
	}

	// Delete removes the row.
	if err := DeleteCapturedExchange(rows[0].ID); err != nil {
		t.Fatal(err)
	}
	if _, err := GetCapturedExchange(rows[0].ID); err == nil {
		t.Fatal("deleted exchange still retrievable")
	}
}

func TestCapturedTrafficClampsBody(t *testing.T) {
	capturedTrafficSetup(t)

	big := strings.Repeat("x", capturedBodyMax+500)
	id, err := AddCapturedExchange(CapturedExchange{Method: "GET", URL: "https://c.target.test/", RespBody: big})
	if err != nil {
		t.Fatal(err)
	}
	got, err := GetCapturedExchange(id)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(got.RespBody, "truncated") {
		t.Errorf("oversized body not marked truncated")
	}
	if len(got.RespBody) > capturedBodyMax+64 {
		t.Errorf("clamped body too long: %d", len(got.RespBody))
	}
}
