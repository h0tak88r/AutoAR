package api

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/h0tak88r/AutoAR/internal/db"
)

func TestFindingReminderFlow(t *testing.T) {
	withTestDB(t)
	f := &db.Finding{Title: "nginx CVE", CVE: "CVE-2017-7529", Host: "h.example.com", Platform: "h1", Program: "acme",
		Status: "drafted", FKey: "fk-rem"}
	if err := db.CreateFinding(f); err != nil {
		t.Fatal(err)
	}
	r := findingsRouter() // already has GET /api/findings
	r.POST("/api/findings/:id/remind", apiFindingRemind)

	// Set a 30-day reminder.
	w, out := doJSON(r, http.MethodPost, "/api/findings/"+idStr(f.ID)+"/remind", `{"days":30}`)
	at := int64(out["remind_at"].(float64))
	if w.Code != 200 || at <= time.Now().Unix() {
		t.Fatalf("remind: %d %v", w.Code, out)
	}
	if g, _ := db.GetFinding(f.ID); g.RemindAt != at {
		t.Fatalf("stored remind_at %d != %d", g.RemindAt, at)
	}
	// Not due yet → the due filter excludes it.
	_, out = doJSON(r, http.MethodGet, "/api/findings?remind=due", "")
	if int(out["total"].(float64)) != 0 {
		t.Fatalf("a 30-day reminder is not due: %v", out["total"])
	}
	// Force it due; fireDueReminders surfaces and clears it (fires once).
	if err := db.SetFindingReminder(f.ID, db.FindingReminder{At: time.Now().Add(-time.Hour).Unix()}); err != nil {
		t.Fatal(err)
	}
	if due, _ := db.DueFindingReminders(time.Now().Unix(), 10); len(due) != 1 || due[0].ID != f.ID {
		t.Fatalf("due list: %v", due)
	}
	_, out = doJSON(r, http.MethodGet, "/api/findings?remind=due", "")
	if int(out["total"].(float64)) != 1 {
		t.Fatalf("due filter should show it: %v", out["total"])
	}
	fireDueReminders(time.Now())
	if g, _ := db.GetFinding(f.ID); g.RemindAt != 0 {
		t.Fatalf("reminder should be cleared after firing, got %d", g.RemindAt)
	}
	// Clearing (days<=0) zeroes it.
	_, _ = doJSON(r, http.MethodPost, "/api/findings/"+idStr(f.ID)+"/remind", `{"days":30}`)
	w, out = doJSON(r, http.MethodPost, "/api/findings/"+idStr(f.ID)+"/remind", `{"days":0}`)
	if w.Code != 200 || out["remind_at"].(float64) != 0 {
		t.Fatalf("clear: %v", out)
	}
	// Over the cap is clamped to a year, not rejected.
	_, out = doJSON(r, http.MethodPost, "/api/findings/"+idStr(f.ID)+"/remind", `{"days":9999}`)
	if got := int64(out["remind_at"].(float64)); got > time.Now().Add(366*24*time.Hour).Unix() {
		t.Fatalf("not clamped: %d", got)
	}
	// A day and time that repeats: the answer and the finding hold all of it.
	w, out = doJSON(r, http.MethodPost, "/api/findings/"+idStr(f.ID)+"/remind", `{"at":"2099-01-31 18:30","timezone":"Africa/Cairo","repeat":"monthly"}`)
	_, list := doJSON(r, http.MethodGet, "/api/findings?limit=1", "")
	row := list["findings"].([]any)[0].(map[string]any)
	for k, want := range map[string]any{"remind_at": float64(mustTime(t, "2099-01-31T16:30:00Z").Unix()), "remind_repeat": "monthly", "remind_start": "2099-01-31T18:30", "remind_zone": "Africa/Cairo"} {
		if w.Code != 200 || out[k] != want || row[k] != want {
			t.Errorf("%s: %d %v, the finding has %v, want %v", k, w.Code, out[k], row[k], want)
		}
	}
	for _, bad := range []string{`{"at":"2020-01-01 09:00"}`, `{"at":"2099-01-01","repeat":"hourly"}`, `{"at":`} {
		if w, out := doJSON(r, http.MethodPost, "/api/findings/"+idStr(f.ID)+"/remind", bad); w.Code != 400 || out["error"] == nil {
			t.Errorf("%s: %d %v", bad, w.Code, out)
		}
	}
}

func TestReminderTimes(t *testing.T) {
	now := mustTime(t, "2026-12-28T10:30:00Z") // 12:30 in Cairo
	for _, c := range []struct {
		when findingRemind
		want string
	}{
		{findingRemind{}, ""},
		{findingRemind{Days: 3}, "31 Dec 2026 10:30 (UTC)"},
		{findingRemind{Days: 3, Timezone: "Africa/Cairo", Repeat: "Weekly"}, "31 Dec 2026 12:30 (Africa/Cairo), every week"},
		{findingRemind{At: "2027-01-10", Timezone: "Africa/Cairo"}, "10 Jan 2027 09:00 (Africa/Cairo)"},
		{findingRemind{At: " 2027-01-10 18:15 ", Repeat: "once"}, "10 Jan 2027 18:15 (UTC)"},
		{findingRemind{At: "09:00", Timezone: "Africa/Cairo", Repeat: "daily"}, "29 Dec 2026 09:00 (Africa/Cairo), every day"},
		{findingRemind{At: "2026-11-30 09:00", Repeat: "monthly"}, "30 Dec 2026 09:00 (UTC), every month"}, // began before
	} {
		r, err := c.when.reminder(now)
		got := ""
		if r.At > 0 {
			got = remindWhen(r)
		}
		if err != nil || got != c.want {
			t.Errorf("%+v = %q %v, want %q", c.when, got, err, c.want)
		}
	}
	for _, bad := range []findingRemind{{At: "2026-12-28 10:30"}, {At: "2020-01-01"}, {At: "soon"}, {At: "09:00", Days: 2}, {Repeat: "daily"},
		{Days: 1, Repeat: "hourly"}, {Days: 1, Timezone: "Mars/Base"}, {At: "09:00", Timezone: "Local"}} {
		if r, err := bad.reminder(now); err == nil {
			t.Errorf("%+v was accepted: %+v", bad, r)
		}
	}
}

// A reminder that repeats goes to Discord and the bell at each of its times, once when
// several have passed, until it is taken away. What Discord refuses is sent again.
func TestRepeatingReminder(t *testing.T) {
	withTestDB(t)
	f := &db.Finding{Title: "SSRF", Host: "app.acme.example", Platform: "h1", Program: "acme", FKey: "fk-again"}
	if err := db.CreateFinding(f); err != nil {
		t.Fatal(err)
	}
	refuse := false
	var cards []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if refuse {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		b, _ := io.ReadAll(r.Body)
		cards = append(cards, string(b))
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()
	t.Setenv("WEBHOOK_FINDINGS", srv.URL)
	bell := func() int {
		n, _, err := db.ListNotifications(100)
		if err != nil {
			t.Fatal(err)
		}
		return len(n)
	}
	text := mcpOK(t, mcpCallToolRole(mcpRoleMember, "set_finding_reminder", map[string]any{"id": float64(f.ID), "at": "2099-01-31 09:00", "timezone": "Africa/Cairo", "repeat": "monthly"}))
	if !strings.Contains(text, "31 Jan 2099 09:00 (Africa/Cairo), every month") {
		t.Fatal(text)
	}
	at := func(want string) {
		t.Helper()
		g, err := db.GetFinding(f.ID)
		if err != nil {
			t.Fatal(err)
		}
		if got := time.Unix(g.RemindAt, 0).UTC().Format(time.RFC3339); got != want {
			t.Fatalf("next %s, want %s", got, want)
		}
	}
	if fireDueReminders(mustTime(t, "2099-01-31T06:59:00Z")); len(cards) != 0 {
		t.Fatalf("too early: %q", cards)
	}
	refuse = true
	if fireDueReminders(mustTime(t, "2099-01-31T07:00:30Z")) || bell() != 0 {
		t.Fatal("refused, but taken as sent")
	}
	at("2099-01-31T07:00:00Z")
	refuse = false
	if !fireDueReminders(mustTime(t, "2099-01-31T07:10:00Z")) || len(cards) != 1 || bell() != 1 {
		t.Fatalf("sent %q", cards)
	}
	for _, want := range []string{"Reminder: SSRF", "app.acme.example", "28 Feb 2099 09:00 (Africa/Cairo), every month"} {
		if !strings.Contains(cards[0], want) {
			t.Errorf("no %q in %s", want, cards[0])
		}
	}
	at("2099-02-28T07:00:00Z")
	if fireDueReminders(mustTime(t, "2099-01-31T07:11:00Z")); len(cards) != 1 {
		t.Fatal("sent twice")
	}
	if fireDueReminders(mustTime(t, "2099-04-15T00:00:00Z")); len(cards) != 2 { // AutoAR was off for two of them
		t.Fatalf("%d cards", len(cards))
	}
	g, _ := db.GetFinding(f.ID)
	if next := time.Unix(g.RemindAt, 0).UTC(); next.Format("2006-01-02") != "2099-04-30" {
		t.Fatalf("next %s", next)
	}
	list := mcpOK(t, mcpCallToolRole(mcpRoleMember, "list_findings", map[string]any{"reminder": true}))
	if !strings.Contains(list, "(total 1)") {
		t.Errorf("not listed: %s", list)
	}
	if text := mcpOK(t, mcpCallToolRole(mcpRoleMember, "set_finding_reminder", map[string]any{"id": float64(f.ID), "days": float64(0)})); !strings.Contains(text, "cleared") {
		t.Fatal(text)
	}
	if fireDueReminders(mustTime(t, "2100-01-01T00:00:00Z")); len(cards) != 2 {
		t.Fatal("sent after it was taken away")
	}
	for _, bad := range []map[string]any{{"id": float64(f.ID)}, {"id": float64(f.ID + 100), "days": float64(1)}, {"id": float64(f.ID), "at": "2020-01-01"}} {
		if res := mcpCallToolRole(mcpRoleMember, "set_finding_reminder", bad); res["isError"] != true {
			t.Errorf("%v was accepted: %v", bad, res)
		}
	}
}
