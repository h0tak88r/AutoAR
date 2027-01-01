package db

import (
	"slices"
	"testing"
)

func TestNotificationsCRUD(t *testing.T) {
	testDB(t)
	for i := 0; i < 3; i++ {
		if err := CreateNotification(Notification{Kind: "reminder", Title: "r", Body: "b", Link: "/findings?id=1"}); err != nil {
			t.Fatalf("create: %v", err)
		}
	}
	list, unread, err := ListNotifications(10)
	if err != nil || len(list) != 3 || unread != 3 {
		t.Fatalf("list=%d unread=%d err=%v", len(list), unread, err)
	}
	// Mark one read → unread drops to 2.
	if found, err := (NotificationView{}).MarkRead(list[0].ID); err != nil || !found {
		t.Fatalf("mark read: %v %v", found, err)
	}
	if _, unread, _ = ListNotifications(10); unread != 2 {
		t.Fatalf("unread after one read = %d, want 2", unread)
	}
	// Mark all → unread 0.
	if err := (NotificationView{}).MarkAllRead(); err != nil {
		t.Fatalf("mark all: %v", err)
	}
	if _, unread, _ = ListNotifications(10); unread != 0 {
		t.Fatalf("unread after all = %d, want 0", unread)
	}
	// Prune to 1 → only the newest remains.
	if err := PruneNotifications(1); err != nil {
		t.Fatalf("prune: %v", err)
	}
	if list, _, _ = ListNotifications(10); len(list) != 1 {
		t.Fatalf("after prune len = %d, want 1", len(list))
	}
}

// A view neither lists, counts nor marks what it hides.
func TestNotificationView(t *testing.T) {
	testDB(t)
	for _, n := range []Notification{{Kind: "health", Title: "mine"}, {Kind: "money", Title: "kind"}, {Kind: "reminder", Title: "link", Link: "/findings?id=1"}} {
		if err := CreateNotification(n); err != nil {
			t.Fatal(err)
		}
	}
	all, _, err := ListNotifications(10)
	if err != nil || len(all) != 3 {
		t.Fatalf("%v %v", all, err)
	}
	if links, err := NotificationLinks(); err != nil || len(links) != 1 || links[0] != "/findings?id=1" {
		t.Errorf("links %q %v", links, err)
	}
	v := NotificationView{HideKinds: []string{"money", "other"}, HideLinks: []string{"/findings?id=1"}}
	if list, unread, err := v.List(1); err != nil || len(list) != 1 || list[0].Title != "mine" || unread != 1 {
		t.Errorf("%v, %d unread, %v", list, unread, err)
	}
	for _, n := range all {
		if found, err := v.MarkRead(n.ID); err != nil || found != (n.Title == "mine") {
			t.Errorf("%s: found %v, %v", n.Title, found, err)
		}
	}
	if err := v.MarkAllRead(); err != nil {
		t.Fatal(err)
	}
	if _, unread, _ := ListNotifications(10); unread != 2 {
		t.Errorf("%d unread, want 2", unread)
	}
}

// Everybody reads for themselves; a mark without a reader counts for all.
func TestNotificationReaders(t *testing.T) {
	testDB(t)
	for _, title := range []string{"one", "two", "three"} {
		if err := CreateNotification(Notification{Kind: "health", Title: title}); err != nil {
			t.Fatal(err)
		}
	}
	mia, noor := NotificationView{Reader: "mia"}, NotificationView{Reader: "noor"}
	unread := func(v NotificationView, want int) []Notification {
		t.Helper()
		list, n, err := v.List(10)
		if err != nil || n != want {
			t.Fatalf("%q has %d unread, want %d (%v)", v.Reader, n, want, err)
		}
		open := 0
		for _, x := range list {
			if x.ReadAt == 0 {
				open++
			}
		}
		if open != want {
			t.Errorf("%q has %d unread in the list, want %d", v.Reader, open, want)
		}
		return list
	}
	list := unread(mia, 3)
	for range 2 {
		if found, err := mia.MarkRead(list[0].ID); err != nil || !found {
			t.Fatal(found, err)
		}
	}
	unread(mia, 2)
	unread(noor, 3)
	if _, err := (NotificationView{}).MarkRead(list[1].ID); err != nil {
		t.Fatal(err)
	}
	unread(mia, 1)
	unread(noor, 2)
	if err := noor.MarkAllRead(); err != nil {
		t.Fatal(err)
	}
	unread(noor, 0)
	unread(mia, 1)
	if err := PruneNotifications(0); err != nil {
		t.Fatalf("read marks keep a notice: %v", err)
	}
}

// The news of a report knows its people as they are now, also after the report got a new id.
func TestNotificationReports(t *testing.T) {
	testDB(t)
	if _, err := UpsertPlatformSubmissions([]PlatformSubmission{{Platform: "h1", ReportID: "1", Reporter: "mia", Me: "noor"}, {Platform: "jb", ReportID: "A-1", Reporter: "mia", Me: "mia"}}); err != nil {
		t.Fatal(err)
	}
	for _, n := range []Notification{{Kind: SubmissionNotifKind, Title: "a", Report: SubmissionKey("h1", "1")}, {Kind: SubmissionNotifKind, Title: "b", Report: SubmissionKey("jb", "A-1")}, {Kind: SubmissionNotifKind, Title: "old"}, {Kind: "health", Title: "other"}} {
		if err := CreateNotification(n); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := SetSubmissionPeople("h1", "1", []string{"mia", "zoe"}); err != nil {
		t.Fatal(err)
	}
	if err := MoveReport("jb", "A-1", "B-7", "https://reports.example.com/B-7"); err != nil {
		t.Fatal(err)
	}
	got, err := NotificationReports()
	if err != nil || len(got) != 3 {
		t.Fatalf("%v %v", got, err)
	}
	if p := got["h1:1"]; p.Reporter != "mia" || p.Me != "noor" || !slices.Equal(p.People, []string{"mia", "zoe"}) {
		t.Errorf("%+v", p)
	}
	if got["jb:B-7"].Reporter != "mia" || got[""].Me != "" {
		t.Errorf("%+v", got)
	}
	// Hiding reports hides nothing but their news.
	list, unread, err := NotificationView{HideReports: []string{"", "h1:1"}}.List(10)
	if err != nil || len(list) != 2 || unread != 2 {
		t.Fatalf("%+v, %d unread, %v", list, unread, err)
	}
}
