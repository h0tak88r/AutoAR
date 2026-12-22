package db

import (
	"context"
	"io/fs"
	"strconv"
	"testing"
)

// Migration 0020 backfills chat_type for Telegram chats saved before 0019, so
// a private chat that selected its task earlier receives approval pushes
// without running /task again. Needs PostgreSQL (ARTEX_PG_DSN); skipped
// without it.
func TestChatBridgeChatTypeBackfill(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { _ = d.Close() })
	ctx := context.Background()
	const other = "t-backfill-other"
	var hadTelegram bool
	if err := d.QueryRow(`SELECT EXISTS(SELECT 1 FROM chat_bridges WHERE kind='telegram')`).Scan(&hadTelegram); err != nil {
		t.Fatal(err)
	}
	if !hadTelegram {
		if _, err := d.Exec(`INSERT INTO chat_bridges(kind) VALUES('telegram')`); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := d.Exec(`INSERT INTO chat_bridges(kind) VALUES($1) ON CONFLICT DO NOTHING`, other); err != nil {
		t.Fatal(err)
	}
	task, err := d.CreateTask("chat type backfill", "", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = d.Exec(`DELETE FROM chat_bridge_chats WHERE task_id=$1`, task.ID)
		_, _ = d.Exec(`DELETE FROM chat_bridges WHERE kind=$1`, other)
		if !hadTelegram {
			_, _ = d.Exec(`DELETE FROM chat_bridges WHERE kind='telegram'`)
		}
		_ = d.DeleteTask(task.ID)
	})
	// chat ids unlikely to collide with rows other tests leave behind.
	rows := []struct{ kind, chat, before, want string }{
		{"telegram", "7340012001", "", "private"},              // private chat: the user's id
		{"telegram", "-1007340012002", "", "group"},            // supergroup / channel
		{"telegram", "-7340012003", "", "group"},               // basic group
		{"telegram", "7340012004", "supergroup", "supergroup"}, // already typed: untouched
		{"telegram", "x7340012005", "", ""},                    // not a Telegram id: untouched
		{"telegram", "-07340012006", "", ""},                   // not canonical: untouched
		{other, "7340012007", "", ""},                          // other transport: untouched
	}
	for _, r := range rows {
		if _, err := d.Exec(`INSERT INTO chat_bridge_chats(kind, chat_id, task_id, chat_type) VALUES($1,$2,$3,$4)`, r.kind, r.chat, task.ID, r.before); err != nil {
			t.Fatal(err)
		}
	}
	pending, err := d.CreateInterceptPending(0, 0, strconv.FormatInt(task.ID, 10), "worker-1", "bash", []byte(`{"command":"id"}`), "rule says ask")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM intercept_pending WHERE id=$1`, pending) })
	// Before the backfill the private chat counts as shared and gets no push
	// while groups cannot act.
	if got, err := d.ChatBridgeApprovalsToPush(ctx, "telegram", []string{"7340012001"}, false, 10); err != nil || len(got) != 0 {
		t.Fatalf("before backfill: %+v %v", got, err)
	}

	sql, err := fs.ReadFile(migrationsFS(), "0020_chat_bridge_chat_type_backfill.sql")
	if err != nil {
		t.Fatal(err)
	}
	// Open already applied it to the rows that existed then; running it again
	// is what a database with pre-0019 rows sees, and it is idempotent.
	for range 2 {
		if _, err := d.Exec(string(sql)); err != nil {
			t.Fatal(err)
		}
	}
	for _, r := range rows {
		var got string
		if err := d.QueryRow(`SELECT chat_type FROM chat_bridge_chats WHERE kind=$1 AND chat_id=$2`, r.kind, r.chat).Scan(&got); err != nil {
			t.Fatal(err)
		}
		if got != r.want {
			t.Errorf("%s chat %s: chat_type=%q, want %q", r.kind, r.chat, got, r.want)
		}
	}
	got, err := d.ChatBridgeApprovalsToPush(ctx, "telegram", []string{"7340012001", "-1007340012002"}, false, 10)
	if err != nil || len(got) != 1 || got[0].ChatID != "7340012001" || got[0].ChatType != "private" {
		t.Fatalf("after backfill, push to the private chat only: %+v %v", got, err)
	}
}
