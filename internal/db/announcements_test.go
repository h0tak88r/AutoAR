package db

import (
	"os"
	"strings"
	"testing"
)

func announcementsOnBoth(t *testing.T, f func(t *testing.T)) {
	t.Run("sqlite", func(t *testing.T) { huntStoreSQLite(t); f(t) })
	t.Run("postgres", func(t *testing.T) {
		url := os.Getenv("AUTOAR_TEST_PG_URL")
		if url == "" {
			t.Skip("AUTOAR_TEST_PG_URL not set")
		}
		t.Setenv("DB_TYPE", "postgresql")
		t.Setenv("DB_HOST", url)
		huntStoreInit(t)
		drop := func() {
			if c, err := announcementsDB(); err == nil {
				for _, n := range []string{"program_announcements", "program_announcement_reads", "program_announcement_checks", "program_announcement_state"} {
					_ = c.exec(`DROP TABLE IF EXISTS ` + n)
				}
			}
			announcementsReadyOn = nil
		}
		drop()
		t.Cleanup(drop)
		f(t)
	})
}

func mustSave(t *testing.T, want int, rows ...Announcement) {
	t.Helper()
	if n, err := SaveAnnouncements(rows); err != nil || n != want {
		t.Fatalf("SaveAnnouncements added %d, %v; want %d", n, err, want)
	}
}

func TestAnnouncementsOneRowPerAnnouncement(t *testing.T) {
	announcementsOnBoth(t, func(t *testing.T) {
		const at = 1764581400 // 09:30 UTC
		api := Announcement{Platform: "bc", ExternalID: "uuid-1", ProgramHandle: "acme", ProgramName: "Acme", Title: "New  scope", Body: "b", PublishedAt: at}
		mustSave(t, 1, api)
		mustSave(t, 0, api)
		// The dashboard feed's copy has another id.
		feed := Announcement{Platform: "bc", ExternalID: "77", ProgramHandle: "ACME", ProgramName: "Acme", Title: "New scope", Body: "feed text", PublishedAt: at + 20}
		mustSave(t, 0, feed)
		// The title changes on the platform: both ids still name the one row.
		api.Title, api.Body = "New scope (edited)", "b2"
		feed.Title = api.Title + "!"
		mustSave(t, 0, feed, api)
		rows, total, err := ListAnnouncements(AnnouncementFilter{})
		if err != nil || total != 1 || rows[0].Title != "New scope (edited)" || rows[0].Body != "b2" {
			t.Fatalf("rows = %+v (%d), %v", rows, total, err)
		}
		// A date without a time matches the same day.
		mustSave(t, 0, Announcement{Platform: "bc", ExternalID: "78", ProgramHandle: "acme", Title: api.Title, PublishedAt: at - at%86400})
		mustSave(t, 4,
			Announcement{Platform: "bc", ExternalID: "2", ProgramHandle: "acme", Title: api.Title, PublishedAt: at + 7200},                 // another time
			Announcement{Platform: "bc", ExternalID: "3", ProgramHandle: "other", ProgramName: "Other", Title: api.Title, PublishedAt: at}, // another program
			Announcement{Platform: "h1", ExternalID: "uuid-1", ProgramHandle: "acme", Title: api.Title, PublishedAt: at},                   // another platform
			Announcement{Platform: "bc", ProgramHandle: "acme", Title: "No id", PublishedAt: at},
			Announcement{Platform: "bc", ProgramHandle: "acme", Title: "No id", PublishedAt: at},
			Announcement{Platform: "bc", ExternalID: "empty"})
	})
}

func TestAnnouncementsListReadAndPending(t *testing.T) {
	announcementsOnBoth(t, func(t *testing.T) {
		mustSave(t, 3,
			Announcement{Platform: "bc", ExternalID: "1", ProgramHandle: "acme", ProgramName: "Acme", Title: "Bonus 100% week", Body: "double\x00 pay \xff", PublishedAt: 100, Quiet: true},
			Announcement{Platform: "bc", ExternalID: "2", ProgramHandle: "beta", ProgramName: "Beta", Title: "Paused", Body: "back soon", PublishedAt: 300},
			Announcement{Platform: "bc", ExternalID: "3", ProgramHandle: "acme", ProgramName: "Acme", Title: "New host", Body: strings.Repeat("é", 30000), PublishedAt: 200})
		titles := func(f AnnouncementFilter) string {
			t.Helper()
			rows, _, err := ListAnnouncements(f)
			if err != nil {
				t.Fatal(err)
			}
			var s []string
			for _, r := range rows {
				s = append(s, r.Title)
			}
			return strings.Join(s, "|")
		}
		for want, f := range map[string]AnnouncementFilter{
			"Paused|New host|Bonus 100% week": {},
			"New host|Bonus 100% week":        {Program: "acme"},
			"Bonus 100% week":                 {Query: "ACME 100%"},
			"New host":                        {Limit: 1, Offset: 1},
			"":                                {Query: "100_"},
		} {
			if got := titles(f); got != want {
				t.Errorf("%+v = %q, want %q", f, got, want)
			}
		}
		if got := titles(AnnouncementFilter{Platform: "h1"}); got != "" {
			t.Errorf("another platform's filter = %q", got)
		}
		rows, _, _ := ListAnnouncements(AnnouncementFilter{User: "alice"})
		if rows[2].Body != "double pay" || len([]rune(rows[1].Body)) != 20000 {
			t.Errorf("bodies are not cleaned: %q, %d runes", rows[2].Body, len([]rune(rows[1].Body)))
		}
		// Read marks are each user's own; an unknown id is ignored.
		if err := MarkAnnouncementsRead("alice", []int64{rows[0].ID, rows[0].ID, 999999}, false, 0); err != nil {
			t.Fatal(err)
		}
		if got := titles(AnnouncementFilter{User: "alice", Unread: true}); got != "New host" {
			t.Errorf("alice's unread = %q", got)
		}
		unread := func(u string, want int) {
			t.Helper()
			if n, err := CountUnreadAnnouncements(u); err != nil || n != want {
				t.Errorf("%s has %d unread, %v; want %d", u, n, err, want)
			}
		}
		unread("alice", 1) // history counts as read for everyone
		unread("bob", 2)
		if err := MarkAnnouncementsRead("alice", nil, true, 0); err != nil {
			t.Fatal(err)
		}
		unread("alice", 0)
		unread("bob", 2)
		if rows, _, _ := ListAnnouncements(AnnouncementFilter{User: "alice"}); !rows[0].Read {
			t.Error("a read row is not marked read")
		}

		p, err := ListAnnouncementPrograms()
		if err != nil || len(p) != 2 || p[0].Program != "acme" || p[0].Count != 2 || p[1].Name != "Beta" {
			t.Errorf("programs = %+v, %v", p, err)
		}

		pend, err := PendingAnnouncements()
		if err != nil || len(pend) != 2 || pend[0].Title != "New host" {
			t.Fatalf("pending = %+v, %v; want the two that are not quiet", pend, err)
		}
		if err := MarkAnnouncementsAnnounced([]int64{pend[0].ID, pend[1].ID}); err != nil {
			t.Fatal(err)
		}
		if pend, _ := PendingAnnouncements(); len(pend) != 0 {
			t.Errorf("still pending: %+v", pend)
		}
	})
}

func TestAnnouncementChecksAndState(t *testing.T) {
	announcementsOnBoth(t, func(t *testing.T) {
		for _, k := range []AnnouncementCheck{{"u1", 5}, {"u2", 9}} {
			if err := SetAnnouncementCheck("bc", "acme", k); err != nil {
				t.Fatal(err)
			}
		}
		if m, err := AnnouncementChecks("bc"); err != nil || len(m) != 1 || m["acme"] != (AnnouncementCheck{"u2", 9}) {
			t.Errorf("checks = %+v, %v", m, err)
		}
		if v, err := AnnouncementState("x"); err != nil || v != 0 {
			t.Errorf("unset state = %d, %v", v, err)
		}
		_ = SetAnnouncementState("x", 1)
		if err := SetAnnouncementState("x", 2); err != nil {
			t.Fatal(err)
		}
		if v, _ := AnnouncementState("x"); v != 2 {
			t.Errorf("state = %d", v)
		}
	})
}
