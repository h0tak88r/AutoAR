package db

import "testing"

func TestDeleteAllAgentSessions(t *testing.T) {
	findingsTestDB(t)

	// Two separate conversations, each with a couple of turns.
	for _, sid := range []string{"sA", "sB"} {
		if err := SaveAgentMessage(sid, "user", "hello from "+sid); err != nil {
			t.Fatalf("SaveAgentMessage(%s): %v", sid, err)
		}
		if err := SaveAgentMessage(sid, "assistant", "hi"); err != nil {
			t.Fatalf("SaveAgentMessage(%s): %v", sid, err)
		}
	}

	list, err := ListAgentSessions()
	if err != nil || len(list) != 2 {
		t.Fatalf("expected 2 sessions before wipe, got n=%d err=%v", len(list), err)
	}

	if err := DeleteAllAgentSessions(); err != nil {
		t.Fatalf("DeleteAllAgentSessions: %v", err)
	}

	list, err = ListAgentSessions()
	if err != nil {
		t.Fatalf("ListAgentSessions after wipe: %v", err)
	}
	if len(list) != 0 {
		t.Fatalf("expected 0 sessions after wipe, got %d", len(list))
	}
	if msgs, _ := ListAgentMessages("sA"); len(msgs) != 0 {
		t.Fatalf("expected sA history gone, got %d messages", len(msgs))
	}
}
