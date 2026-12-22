package db

import "testing"

func TestNotificationsCRUD(t *testing.T) {
	findingsTestDB(t)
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
