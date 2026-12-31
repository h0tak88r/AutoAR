package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
)

func TestConversationListRunningState(t *testing.T) {
	s, _ := newRetestServer(t)
	var ids []int64
	for _, key := range []string{"auto", "reporter", "retester"} {
		c, err := s.m.pg.CreateConversation(key, "runtime status test", nil)
		if err != nil {
			t.Fatal(err)
		}
		ids = append(ids, c.ID)
	}
	t.Cleanup(func() {
		s.chatMu.Lock()
		clear(s.chatBusy)
		s.chatMu.Unlock()
		for _, id := range ids {
			_, _ = s.m.pg.Exec(`DELETE FROM conversations WHERE id=$1`, id)
		}
	})
	check := func(want map[int64]bool) {
		t.Helper()
		w := retestRequest(s.pgListConversations, http.MethodGet, 0, "")
		if w.Code != http.StatusOK {
			t.Fatalf("status=%d body=%s", w.Code, w.Body)
		}
		var body struct {
			Conversations []conversationListItem `json:"conversations"`
		}
		if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
			t.Fatal(err)
		}
		found := 0
		for _, item := range body.Conversations {
			if expected, ok := want[item.ID]; ok {
				found++
				if item.Running != expected || item.Title != "runtime status test" {
					t.Fatalf("conversation %d: running=%v want=%v title=%q", item.ID, item.Running, expected, item.Title)
				}
			}
		}
		if found != len(want) {
			t.Fatalf("found %d of %d conversations", found, len(want))
		}
	}
	check(map[int64]bool{ids[0]: false, ids[1]: false, ids[2]: false})
	s.chatMu.Lock()
	s.chatBusy[s.convBusyKey(ids[1])] = true
	s.chatBusy[s.convBusyKey(ids[2])] = true
	s.chatBusy["unrelated-task"] = true
	s.chatMu.Unlock()
	check(map[int64]bool{ids[0]: false, ids[1]: true, ids[2]: true})
	s.chatMu.Lock()
	clear(s.chatBusy)
	s.chatMu.Unlock()
	check(map[int64]bool{ids[0]: false, ids[1]: false, ids[2]: false})
}

func TestConversationTailAfterTurnEnds(t *testing.T) {
	s, _ := newRetestServer(t)
	c, err := s.m.pg.CreateConversation("auto", "tail pagination", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer s.m.pg.DeleteConversation(c.ID)
	_, err = s.m.pg.Exec(`INSERT INTO conversation_activities(conversation_id,kind,summary)
		SELECT $1,'text',g.i::text FROM generate_series(1,1001) AS g(i) ORDER BY g.i`, c.ID)
	if err != nil {
		t.Fatal(err)
	}

	page := func(since int64, count int, more bool) []ActivityDTO {
		t.Helper()
		r := httptest.NewRequest(http.MethodGet, "/messages?since="+strconv.FormatInt(since, 10), nil)
		r.SetPathValue("id", strconv.FormatInt(c.ID, 10))
		w := httptest.NewRecorder()
		s.pgConversationMessages(w, r)
		if w.Code != http.StatusOK {
			t.Fatalf("status=%d body=%s", w.Code, w.Body)
		}
		var body struct {
			Items            []ActivityDTO
			Cursor           int64
			Running, HasMore bool
		}
		if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
			t.Fatal(err)
		}
		if len(body.Items) != count || body.Running || body.HasMore != more {
			t.Fatalf("since=%d items=%d running=%v hasMore=%v", since, len(body.Items), body.Running, body.HasMore)
		}
		if body.Cursor != body.Items[count-1].Seq {
			t.Fatalf("cursor %d skipped past the page", body.Cursor)
		}
		return body.Items
	}
	first := page(0, 1000, true)
	page(first[0].Seq, 1000, false) // exactly one full page left
	last := page(first[999].Seq, 1, false)
	if last[0].Summary != "1001" {
		t.Fatalf("unexpected final activity %q", last[0].Summary)
	}
}
