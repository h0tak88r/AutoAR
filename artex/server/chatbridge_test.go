package server

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Autumn-27/artex/chatbridge"
	"github.com/Autumn-27/artex/db"
)

// fakeBridgeTransport is an in-memory chat app. The runner tests use their
// own kind so they never read or write the real "telegram" row.
type fakeBridgeTransport struct {
	mu       sync.Mutex
	updates  []chatbridge.Update
	offsets  []int64
	sent     map[string][]string
	onSend   func(chatID, text string)
	pollErr  error
	identity int
	// buttons are the messages sent with buttons, edits the edited texts by
	// message id, toasts the answers to button presses.
	buttons []fakeButtonMessage
	edits   map[string]string
	toasts  []string
}

type fakeButtonMessage struct {
	chatID, messageID, text string
	rows                    [][]chatbridge.Button
}

const fakeBridgeKind = "t-fake-bridge"

func (f *fakeBridgeTransport) Kind() string                  { return fakeBridgeKind }
func (f *fakeBridgeTransport) Validate(map[string]any) error { return nil }
func (f *fakeBridgeTransport) SecretKeys() []string          { return []string{"bot_token"} }
func (f *fakeBridgeTransport) DestinationKeys() []string     { return nil }
func (f *fakeBridgeTransport) ValidateChatID(string) error   { return nil }
func (f *fakeBridgeTransport) ValidateUserID(string) error   { return nil }
func (f *fakeBridgeTransport) Identity(context.Context, map[string]any) (chatbridge.Identity, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.identity++
	return chatbridge.Identity{ID: "1", UserName: "fake_bot"}, nil
}
func (f *fakeBridgeTransport) Poll(_ context.Context, _ map[string]any, offset int64) ([]chatbridge.Update, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.offsets = append(f.offsets, offset)
	if f.pollErr != nil {
		return nil, f.pollErr
	}
	out := f.updates
	f.updates = nil
	return out, nil
}
func (f *fakeBridgeTransport) Send(_ context.Context, _ map[string]any, chatID, text string) error {
	f.mu.Lock()
	if f.sent == nil {
		f.sent = map[string][]string{}
	}
	f.sent[chatID] = append(f.sent[chatID], text)
	hook := f.onSend
	f.mu.Unlock()
	if hook != nil {
		hook(chatID, text)
	}
	return nil
}

func (f *fakeBridgeTransport) SendButtons(_ context.Context, _ map[string]any, chatID, text string, rows [][]chatbridge.Button) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	id := strconv.Itoa(1000 + len(f.buttons))
	f.buttons = append(f.buttons, fakeButtonMessage{chatID: chatID, messageID: id, text: text, rows: rows})
	return id, nil
}
func (f *fakeBridgeTransport) EditText(_ context.Context, _ map[string]any, _, messageID, text string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.edits == nil {
		f.edits = map[string]string{}
	}
	f.edits[messageID] = text
	return nil
}
func (f *fakeBridgeTransport) AnswerCallback(_ context.Context, _ map[string]any, _, text string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.toasts = append(f.toasts, text)
	return nil
}

func bridgeTestDB(t *testing.T) *db.DB {
	t.Helper()
	skipWithoutDSN(t)
	// NewManager opens the database and loads the secrets key, as at startup.
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = m.pg.Exec(`DELETE FROM chat_bridges WHERE kind=$1`, fakeBridgeKind)
		m.Close()
	})
	return m.pg
}

func TestChatBridgeRunnerStep(t *testing.T) {
	pg := bridgeTestDB(t)
	ctx := context.Background()
	fake := &fakeBridgeTransport{}
	r := newChatBridgeRunner(pg)
	r.transport = func(kind string) (chatbridge.Transport, bool) { return fake, kind == fakeBridgeKind }

	// Not configured: the bridge is off and sleeps.
	if wait := r.step(ctx, fakeBridgeKind); wait != chatBridgeIdleWait || r.Status(fakeBridgeKind).State != "off" {
		t.Fatalf("unconfigured: wait %v status %+v", wait, r.Status(fakeBridgeKind))
	}

	saved, err := pg.SaveChatBridge(ctx, &db.ChatBridge{
		Kind: fakeBridgeKind, Enabled: true,
		Config:       json.RawMessage(`{"bot_token":"x"}`),
		AllowedChats: []string{"100"},
	}, false)
	if err != nil {
		t.Fatal(err)
	}

	now := time.Now()
	fake.updates = []chatbridge.Update{
		{ID: 10, ChatType: chatbridge.ChatTypePrivate, ChatID: "100", UserID: "7", Text: "/whoami", Date: now},
		{ID: 11, ChatType: chatbridge.ChatTypePrivate, ChatID: "666", UserID: "9", Text: "/whoami", Date: now},
		{ID: 12, ChatType: chatbridge.ChatTypePrivate, ChatID: "666", UserID: "9", Text: "again", Date: now},
		{ID: 13, ChatType: chatbridge.ChatTypePrivate, ChatID: "100", UserID: "7", Text: "/whoami", Date: now.Add(-time.Hour)},
	}
	if wait := r.step(ctx, fakeBridgeKind); wait != 0 {
		t.Fatalf("online step: wait %v, status %+v", wait, r.Status(fakeBridgeKind))
	}
	st := r.Status(fakeBridgeKind)
	if st.State != "online" || st.Bot == nil || st.Bot.UserName != "fake_bot" {
		t.Fatalf("status = %+v", st)
	}
	if got := fake.sent["100"]; len(got) != 1 || !strings.Contains(got[0], "Chat ID: 100") {
		t.Fatalf("allowed chat replies = %q (the stale /whoami must not be answered)", got)
	}
	if got := fake.sent["666"]; len(got) != 1 || !strings.Contains(got[0], "not allowed") || strings.Contains(got[0], "Your user ID") {
		t.Fatalf("unknown chat replies = %q, want one refusal", got)
	}
	b, _ := pg.ChatBridgeByKind(ctx, fakeBridgeKind)
	if b.PollOffset != 14 {
		t.Fatalf("cursor = %d, want 14", b.PollOffset)
	}

	// The next poll asks from the committed cursor, and the identity is reused.
	r.step(ctx, fakeBridgeKind)
	if last := fake.offsets[len(fake.offsets)-1]; last != 14 || fake.identity != 1 {
		t.Fatalf("second poll offset %d, identity calls %d", last, fake.identity)
	}

	// A save during a poll: the cursor write is refused for the old version
	// and the batch is dropped, not acted on.
	fake.updates = []chatbridge.Update{{ID: 20, ChatType: chatbridge.ChatTypePrivate, ChatID: "100", UserID: "7", Text: "/whoami", Date: time.Now()}}
	fake.pollErr = nil
	r.transport = func(kind string) (chatbridge.Transport, bool) {
		return &saveDuringPoll{fakeBridgeTransport: fake, pg: pg, saved: saved}, true
	}
	before := len(fake.sent["100"])
	r.step(ctx, fakeBridgeKind)
	if len(fake.sent["100"]) != before {
		t.Fatal("a batch polled under a replaced configuration was acted on")
	}

	// An empty allowlist: the bridge runs but serves no chat. Every chat,
	// including one that was allowed a moment ago, gets the refusal with its
	// chat ID and no command runs.
	r.transport = func(kind string) (chatbridge.Transport, bool) { return fake, true }
	if _, err := pg.SaveChatBridge(ctx, &db.ChatBridge{Kind: fakeBridgeKind, Enabled: true, Config: saved.Config}, false); err != nil {
		t.Fatal(err)
	}
	fake.sent = nil
	fake.updates = []chatbridge.Update{
		{ID: 30, ChatType: chatbridge.ChatTypePrivate, ChatID: "100", UserID: "7", Text: "/whoami", Date: time.Now()},
		{ID: 31, ChatType: chatbridge.ChatTypePrivate, ChatID: "777", UserID: "8", Text: "/whoami", Date: time.Now()},
	}
	if wait := r.step(ctx, fakeBridgeKind); wait != 0 || r.Status(fakeBridgeKind).State != "online" {
		t.Fatalf("empty allowlist: wait %v status %+v", wait, r.Status(fakeBridgeKind))
	}
	for _, chat := range []string{"100", "777"} {
		got := fake.sent[chat]
		if len(got) != 1 || !strings.Contains(got[0], "chat ID "+chat) || strings.Contains(got[0], "Your user ID") {
			t.Fatalf("empty allowlist, chat %s replies = %q, want one refusal naming the chat ID", chat, got)
		}
	}

	// Saving the same bot's configuration keeps the refusal memory: a chat
	// refused before the save is not refused a second time.
	r.Reload(fakeBridgeKind)
	fake.updates = []chatbridge.Update{{ID: 32, ChatType: chatbridge.ChatTypePrivate, ChatID: "777", UserID: "8", Text: "hello?", Date: time.Now()}}
	r.step(ctx, fakeBridgeKind)
	if got := fake.sent["777"]; len(got) != 1 {
		t.Fatalf("after a save, refused chat replies = %q, want no second refusal", got)
	}

	// An allowed group serves only allowed users; another member is refused
	// by user ID.
	if _, err := pg.SaveChatBridge(ctx, &db.ChatBridge{Kind: fakeBridgeKind, Enabled: true, Config: saved.Config, AllowedChats: []string{"-100"}, AllowedUsers: []string{"7"}}, false); err != nil {
		t.Fatal(err)
	}
	fake.sent = nil
	fake.updates = []chatbridge.Update{
		{ID: 40, ChatType: "supergroup", ChatID: "-100", UserID: "7", Text: "/whoami", Date: time.Now()},
		{ID: 41, ChatType: "supergroup", ChatID: "-100", UserID: "9", Text: "/whoami", Date: time.Now()},
	}
	r.step(ctx, fakeBridgeKind)
	if got := fake.sent["-100"]; len(got) != 2 || !strings.Contains(got[0], "Your user ID: 7") || !strings.Contains(got[1], "user ID 9") || strings.Contains(got[1], "Your user ID") {
		t.Fatalf("group replies = %q, want the answer for user 7 and a refusal naming user 9", got)
	}

	// Disabling turns the bridge off.
	if _, err := pg.SaveChatBridge(ctx, &db.ChatBridge{Kind: fakeBridgeKind, Enabled: false, Config: json.RawMessage(`{}`)}, false); err != nil {
		t.Fatal(err)
	}
	if wait := r.step(ctx, fakeBridgeKind); wait != chatBridgeIdleWait || r.Status(fakeBridgeKind).State != "off" {
		t.Fatalf("disabled: wait %v status %+v", wait, r.Status(fakeBridgeKind))
	}
}

// saveDuringPoll saves the row while the poll is "in flight".
type saveDuringPoll struct {
	*fakeBridgeTransport
	pg    *db.DB
	saved *db.ChatBridge
}

func (s *saveDuringPoll) Poll(ctx context.Context, cfg map[string]any, offset int64) ([]chatbridge.Update, error) {
	out, err := s.fakeBridgeTransport.Poll(ctx, cfg, offset)
	if _, serr := s.pg.SaveChatBridge(ctx, &db.ChatBridge{Kind: fakeBridgeKind, Enabled: true, Config: s.saved.Config, AllowedChats: s.saved.AllowedChats}, false); serr != nil {
		return nil, serr
	}
	return out, err
}

func TestChatBridgeRunnerBackoff(t *testing.T) {
	pg := bridgeTestDB(t)
	ctx := context.Background()
	fake := &fakeBridgeTransport{pollErr: &chatbridge.RetryAfterError{After: 9 * time.Second, Msg: "rate limited"}}
	r := newChatBridgeRunner(pg)
	r.transport = func(string) (chatbridge.Transport, bool) { return fake, true }
	if _, err := pg.SaveChatBridge(ctx, &db.ChatBridge{Kind: fakeBridgeKind, Enabled: true, Config: json.RawMessage(`{}`), AllowedChats: []string{"1"}}, false); err != nil {
		t.Fatal(err)
	}
	if wait := r.step(ctx, fakeBridgeKind); wait != 9*time.Second {
		t.Fatalf("retry-after wait = %v", wait)
	}
	fake.pollErr = context.DeadlineExceeded
	w1 := r.step(ctx, fakeBridgeKind)
	w2 := r.step(ctx, fakeBridgeKind)
	if !(w2 > w1) || w2 > chatBridgeMaxRetry {
		t.Fatalf("backoff did not grow: %v then %v", w1, w2)
	}
	if st := r.Status(fakeBridgeKind); st.State != "error" || st.LastError == "" {
		t.Fatalf("status = %+v", st)
	}
	// A retry_after from the server is capped.
	fake.pollErr = &chatbridge.RetryAfterError{After: 3 * time.Hour, Msg: "rate limited"}
	if wait := r.step(ctx, fakeBridgeKind); wait != chatBridgeMaxRetry {
		t.Fatalf("huge retry-after wait = %v, want the cap %v", wait, chatBridgeMaxRetry)
	}
	r.Reload(fakeBridgeKind)
	fake.pollErr = nil
	// An empty poll pauses briefly, so an API that ignores the long-poll
	// timeout cannot spin the loop.
	if wait := r.step(ctx, fakeBridgeKind); wait != chatBridgeEmptyPollWait || r.Status(fakeBridgeKind).State != "online" {
		t.Fatalf("after reload: wait %v status %+v", wait, r.Status(fakeBridgeKind))
	}
}

func TestChatBridgeAPI(t *testing.T) {
	s, _, request := trafficEvidenceServer(t)
	pg := s.m.pg
	ctx := context.Background()
	if _, err := pg.ChatBridgeByKind(ctx, chatbridge.KindTelegram); err == nil {
		t.Skip("a telegram bridge is already configured in this test database; not touching it")
	}
	t.Cleanup(func() { _, _ = pg.Exec(`DELETE FROM chat_bridges WHERE kind=$1`, chatbridge.KindTelegram) })

	const token = "123456789:AAapi-test-token-abcdefghij"

	w := request(http.MethodGet, "/api/chat-bridges", "")
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"kind":"telegram"`) || !strings.Contains(w.Body.String(), `"configured":false`) {
		t.Fatalf("list = %d %s", w.Code, w.Body)
	}

	// Enabling with an empty allowlist is allowed: the bridge serves no chat
	// and only answers with the refusal that names the chat ID, which is how
	// the operator finds the ID to add.
	w = request(http.MethodPut, "/api/chat-bridges/telegram", `{"enabled":true,"config":{"bot_token":"`+token+`"}}`)
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"allowed_chats":[]`) {
		t.Fatalf("enable with an empty allowlist = %d %s", w.Code, w.Body)
	}
	// A malformed chat id is refused.
	w = request(http.MethodPut, "/api/chat-bridges/telegram", `{"allowed_chats":["@me"]}`)
	if w.Code != 400 {
		t.Fatalf("bad chat id = %d %s", w.Code, w.Body)
	}
	// Allowed users: normalized like chats, a malformed id is refused, and
	// saving other fields keeps the list.
	w = request(http.MethodPut, "/api/chat-bridges/telegram", `{"allowed_users":["7"," 7 ","8"]}`)
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"allowed_users":["7","8"]`) {
		t.Fatalf("allowed users = %d %s", w.Code, w.Body)
	}
	if w = request(http.MethodPut, "/api/chat-bridges/telegram", `{"allowed_users":["-100"]}`); w.Code != 400 {
		t.Fatalf("a chat id as a user id = %d %s", w.Code, w.Body)
	}
	if w = request(http.MethodPut, "/api/chat-bridges/telegram", `{"enabled":true}`); w.Code != 200 || !strings.Contains(w.Body.String(), `"allowed_users":["7","8"]`) {
		t.Fatalf("allowed users kept = %d %s", w.Code, w.Body)
	}
	// Excerpts are off until turned on, and other saves keep the choice.
	if !strings.Contains(w.Body.String(), `"share_text":false`) {
		t.Fatalf("share_text default = %s", w.Body)
	}
	if w = request(http.MethodPut, "/api/chat-bridges/telegram", `{"share_text":true}`); w.Code != 200 || !strings.Contains(w.Body.String(), `"share_text":true`) {
		t.Fatalf("share_text on = %d %s", w.Code, w.Body)
	}
	if w = request(http.MethodPut, "/api/chat-bridges/telegram", `{"enabled":true}`); w.Code != 200 || !strings.Contains(w.Body.String(), `"share_text":true`) {
		t.Fatalf("share_text kept = %d %s", w.Code, w.Body)
	}
	// Unknown kind.
	if w = request(http.MethodPut, "/api/chat-bridges/carrier-pigeon", `{}`); w.Code != 404 {
		t.Fatalf("unknown kind = %d", w.Code)
	}

	w = request(http.MethodPut, "/api/chat-bridges/telegram", `{"enabled":false,"config":{"bot_token":"`+token+`"},"allowed_chats":["100"," 100 ","-1001"]}`)
	if w.Code != 200 {
		t.Fatalf("save = %d %s", w.Code, w.Body)
	}
	if strings.Contains(w.Body.String(), "AAapi-test") {
		t.Fatalf("the token leaked into the response: %s", w.Body)
	}
	var dto chatBridgeDTO
	if err := json.Unmarshal(w.Body.Bytes(), &dto); err != nil {
		t.Fatal(err)
	}
	masked, _ := dto.Config["bot_token"].(string)
	if !dto.Configured || strings.Join(dto.AllowedChats, ",") != "100,-1001" || !strings.HasPrefix(masked, "__masked__") {
		t.Fatalf("dto = %+v", dto)
	}

	// Sending the masked token back keeps the stored one and enables the bridge.
	w = request(http.MethodPut, "/api/chat-bridges/telegram", `{"enabled":true,"config":{"bot_token":"`+masked+`"}}`)
	if w.Code != 200 {
		t.Fatalf("enable = %d %s", w.Code, w.Body)
	}
	b, err := pg.ChatBridgeByKind(ctx, chatbridge.KindTelegram)
	if err != nil || !b.Enabled || !strings.Contains(string(b.Config), token) {
		t.Fatalf("stored = %+v %v", b, err)
	}

	// Changing the API address with the masked token is refused.
	w = request(http.MethodPut, "/api/chat-bridges/telegram", `{"config":{"bot_token":"`+masked+`","base_url":"https://tg.example.com"}}`)
	if w.Code != 400 || !strings.Contains(w.Body.String(), "bot token again") {
		t.Fatalf("destination change = %d %s", w.Code, w.Body)
	}

	// A new token clears the update cursor.
	if _, err := pg.SetChatBridgeOffset(ctx, chatbridge.KindTelegram, b.ConfigVersion, 500); err != nil {
		t.Fatal(err)
	}
	w = request(http.MethodPut, "/api/chat-bridges/telegram", `{"config":{"bot_token":"987654321:AAanother-token-abcdefghij"}}`)
	if w.Code != 200 {
		t.Fatalf("token change = %d %s", w.Code, w.Body)
	}
	if b, _ = pg.ChatBridgeByKind(ctx, chatbridge.KindTelegram); b.PollOffset != 0 {
		t.Fatalf("cursor after token change = %d", b.PollOffset)
	}
}

func TestChatBridgeStepRechecksAccessMidBatch(t *testing.T) {
	pg := bridgeTestDB(t)
	ctx := context.Background()

	t.Run("member removed mid-batch gets no queued commands or free text run", func(t *testing.T) {
		fake := &fakeBridgeTransport{}
		r := newChatBridgeRunner(pg)
		r.transport = func(kind string) (chatbridge.Transport, bool) { return fake, kind == fakeBridgeKind }
		var ran []string
		r.handlers = func(kind string) chatBridgeHandlerSet {
			cmds := append(defaultChatBridgeCommands(kind), chatbridge.Command{
				Name:    "pause",
				Summary: "pause task",
				Run: func(_ context.Context, req chatbridge.Request) string {
					ran = append(ran, "pause:"+req.UserID)
					return "paused"
				},
			})
			return chatBridgeHandlerSet{
				Commands: cmds,
				Text: func(_ context.Context, req chatbridge.Request) string {
					ran = append(ran, "text:"+req.UserID+":"+req.Args)
					return "hint accepted"
				},
			}
		}
		cfg := json.RawMessage(`{"bot_token":"x"}`)
		if _, err := pg.SaveChatBridge(ctx, &db.ChatBridge{
			Kind: fakeBridgeKind, Enabled: true, Config: cfg,
			AllowedChats: []string{"-100"}, AllowedUsers: []string{"7", "9"},
		}, false); err != nil {
			t.Fatal(err)
		}
		removed := false
		fake.onSend = func(_, _ string) {
			if removed {
				return
			}
			removed = true
			if _, err := pg.SaveChatBridge(ctx, &db.ChatBridge{
				Kind: fakeBridgeKind, Enabled: true, Config: cfg,
				AllowedChats: []string{"-100"}, AllowedUsers: []string{"7"},
			}, false); err != nil {
				t.Errorf("remove user 9 mid-batch: %v", err)
			}
		}
		now := time.Now()
		fake.updates = []chatbridge.Update{
			{ID: 100, ChatType: "supergroup", ChatID: "-100", UserID: "9", Text: "/whoami", Date: now},
			{ID: 101, ChatType: "supergroup", ChatID: "-100", UserID: "9", Text: "/pause", Date: now},
			{ID: 102, ChatType: "supergroup", ChatID: "-100", UserID: "9", Text: "secret hint", Date: now},
			{ID: 103, ChatType: "supergroup", ChatID: "-100", UserID: "7", Text: "/pause", Date: now},
		}
		if wait := r.step(ctx, fakeBridgeKind); wait != 0 {
			t.Fatalf("step wait = %v, want 0", wait)
		}
		for _, call := range ran {
			if strings.Contains(call, ":9") {
				t.Fatalf("removed member 9 executed queued handler: %v", ran)
			}
		}
		if len(ran) != 1 || ran[0] != "pause:7" {
			t.Fatalf("still-allowed member 7 handlers = %v, want [pause:7]", ran)
		}
	})

	t.Run("bridge disabled mid-batch stops remaining updates", func(t *testing.T) {
		fake := &fakeBridgeTransport{}
		r := newChatBridgeRunner(pg)
		r.transport = func(kind string) (chatbridge.Transport, bool) { return fake, kind == fakeBridgeKind }
		var ran []string
		r.handlers = func(kind string) chatBridgeHandlerSet {
			cmds := append(defaultChatBridgeCommands(kind), chatbridge.Command{
				Name:    "pause",
				Summary: "pause task",
				Run: func(_ context.Context, req chatbridge.Request) string {
					ran = append(ran, "pause:"+req.UserID)
					return "paused"
				},
			})
			return chatBridgeHandlerSet{Commands: cmds}
		}
		cfg := json.RawMessage(`{"bot_token":"x"}`)
		if _, err := pg.SaveChatBridge(ctx, &db.ChatBridge{
			Kind: fakeBridgeKind, Enabled: true, Config: cfg,
			AllowedChats: []string{"-100"}, AllowedUsers: []string{"7", "9"},
		}, false); err != nil {
			t.Fatal(err)
		}
		disabled := false
		fake.onSend = func(_, _ string) {
			if disabled {
				return
			}
			disabled = true
			if _, err := pg.SaveChatBridge(ctx, &db.ChatBridge{
				Kind: fakeBridgeKind, Enabled: false, Config: cfg,
				AllowedChats: []string{"-100"}, AllowedUsers: []string{"7", "9"},
			}, false); err != nil {
				t.Errorf("disable bridge mid-batch: %v", err)
			}
		}
		now := time.Now()
		fake.updates = []chatbridge.Update{
			{ID: 200, ChatType: "supergroup", ChatID: "-100", UserID: "9", Text: "/whoami", Date: now},
			{ID: 201, ChatType: "supergroup", ChatID: "-100", UserID: "9", Text: "/pause", Date: now},
		}
		if wait := r.step(ctx, fakeBridgeKind); wait != chatBridgeIdleWait {
			t.Fatalf("step wait after disable = %v, want %v", wait, chatBridgeIdleWait)
		}
		if len(ran) != 0 {
			t.Fatalf("queued handler ran after bridge was disabled: %v", ran)
		}
		if len(fake.sent["-100"]) != 1 {
			t.Fatalf("sent %d replies after disable, want 1: %q", len(fake.sent["-100"]), fake.sent["-100"])
		}
		if st := r.Status(fakeBridgeKind).State; st != "off" {
			t.Fatalf("status after disable = %q, want off", st)
		}
	})

	t.Run("member removed during command execution suppresses reply", func(t *testing.T) {
		fake := &fakeBridgeTransport{}
		r := newChatBridgeRunner(pg)
		r.transport = func(kind string) (chatbridge.Transport, bool) { return fake, kind == fakeBridgeKind }
		cfg := json.RawMessage(`{"bot_token":"x"}`)
		if _, err := pg.SaveChatBridge(ctx, &db.ChatBridge{
			Kind: fakeBridgeKind, Enabled: true, Config: cfg,
			AllowedChats: []string{"-100"}, AllowedUsers: []string{"7", "9"},
		}, false); err != nil {
			t.Fatal(err)
		}
		r.handlers = func(kind string) chatBridgeHandlerSet {
			return chatBridgeHandlerSet{Commands: []chatbridge.Command{{
				Name:    "findings",
				Summary: "show findings",
				Run: func(ctx context.Context, _ chatbridge.Request) string {
					_, _ = pg.SaveChatBridge(ctx, &db.ChatBridge{
						Kind: fakeBridgeKind, Enabled: true, Config: cfg,
						AllowedChats: []string{"-100"}, AllowedUsers: []string{"7"},
					}, false)
					return "SENSITIVE-FINDING-DATA"
				},
			}}}
		}
		fake.updates = []chatbridge.Update{
			{ID: 300, ChatType: "supergroup", ChatID: "-100", UserID: "9", Text: "/findings", Date: time.Now()},
		}
		r.step(ctx, fakeBridgeKind)
		if len(fake.sent["-100"]) != 0 {
			t.Fatalf("reply sent after sender lost access during command execution: %q", fake.sent["-100"])
		}
	})
}

type fakeChatBridgeStore struct {
	mu          sync.Mutex
	bridge      *db.ChatBridge
	loadCalls   int
	failLoads   map[int]error
	offsetCalls int
	failOffsets map[int]error
}

func (s *fakeChatBridgeStore) ChatBridgeByKind(_ context.Context, kind string) (*db.ChatBridge, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.loadCalls++
	if err := s.failLoads[s.loadCalls]; err != nil {
		return nil, err
	}
	if s.bridge == nil || s.bridge.Kind != kind {
		return nil, db.ErrChatBridgeNotFound
	}
	cp := *s.bridge
	cp.Config = append(json.RawMessage(nil), s.bridge.Config...)
	cp.AllowedChats = append([]string(nil), s.bridge.AllowedChats...)
	cp.AllowedUsers = append([]string(nil), s.bridge.AllowedUsers...)
	return &cp, nil
}

func (s *fakeChatBridgeStore) SetChatBridgeOffset(_ context.Context, kind string, version, offset int64) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.offsetCalls++
	if err := s.failOffsets[s.offsetCalls]; err != nil {
		return false, err
	}
	if s.bridge == nil || s.bridge.Kind != kind || s.bridge.ConfigVersion != version || s.bridge.PollOffset >= offset {
		return false, nil
	}
	s.bridge.PollOffset = offset
	return true, nil
}

// offsetBridgeTransport mimics Telegram's getUpdates(offset) queue: updates
// with ID >= offset stay queued until a later Poll advances offset past them.
type offsetBridgeTransport struct {
	fakeBridgeTransport
	queue  []chatbridge.Update
	onPoll func()
}

func (t *offsetBridgeTransport) Poll(_ context.Context, _ map[string]any, offset int64) ([]chatbridge.Update, error) {
	t.mu.Lock()
	t.offsets = append(t.offsets, offset)
	var out []chatbridge.Update
	for _, u := range t.queue {
		if u.ID >= offset {
			out = append(out, u)
		}
	}
	hook := t.onPoll
	t.mu.Unlock()
	if hook != nil {
		hook()
	}
	return out, nil
}

func TestChatBridgeStepTransientReloadRetainsUnprocessedUpdates(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	errTransient := errors.New("temporary database error")
	cfg := json.RawMessage(`{"bot_token":"x"}`)

	newRunner := func(store *fakeChatBridgeStore, tr chatbridge.Transport) (*chatBridgeRunner, *[]string) {
		var ran []string
		r := &chatBridgeRunner{
			store:     store,
			transport: func(kind string) (chatbridge.Transport, bool) { return tr, kind == fakeBridgeKind },
			handlers: func(string) chatBridgeHandlerSet {
				return chatBridgeHandlerSet{
					Commands: []chatbridge.Command{{
						Name:    "act",
						Summary: "record action",
						Run: func(_ context.Context, req chatbridge.Request) string {
							ran = append(ran, req.Args)
							return "ok:" + req.Args
						},
					}},
				}
			},
			state: map[string]*chatBridgeState{},
		}
		return r, &ran
	}

	t.Run("transient reload error before first update retries entire batch", func(t *testing.T) {
		now := time.Now()
		store := &fakeChatBridgeStore{
			bridge: &db.ChatBridge{
				Kind: fakeBridgeKind, Enabled: true, Config: cfg,
				AllowedChats: []string{"100"}, ConfigVersion: 1,
			},
			// Call 1 is initial step load; call 2 is pre-dispatch reload of update 10.
			failLoads: map[int]error{2: errTransient},
		}
		tr := &offsetBridgeTransport{
			queue: []chatbridge.Update{
				{ID: 10, ChatType: chatbridge.ChatTypePrivate, ChatID: "100", UserID: "7", Text: "/act first", Date: now},
				{ID: 11, ChatType: chatbridge.ChatTypePrivate, ChatID: "100", UserID: "7", Text: "/act second", Date: now},
			},
		}
		r, ran := newRunner(store, tr)
		if wait := r.step(ctx, fakeBridgeKind); wait <= 0 {
			t.Fatalf("expected backoff wait on reload failure, got %v", wait)
		}
		if len(*ran) != 0 {
			t.Fatalf("handlers ran despite reload error: %v", *ran)
		}
		if store.bridge.PollOffset != 0 {
			t.Fatalf("cursor advanced despite failed reload: got %d, want 0", store.bridge.PollOffset)
		}
		// After recovery, the next step polls from offset 0 and runs both updates.
		if wait := r.step(ctx, fakeBridgeKind); wait != 0 {
			t.Fatalf("recovery step wait = %v, want 0", wait)
		}
		if strings.Join(*ran, ",") != "first,second" {
			t.Fatalf("recovered handlers = %v, want [first second]", *ran)
		}
		if store.bridge.PollOffset != 12 {
			t.Fatalf("final cursor = %d, want 12", store.bridge.PollOffset)
		}
	})

	t.Run("transient reload error mid-batch preserves at-most-once and retries suffix", func(t *testing.T) {
		now := time.Now()
		store := &fakeChatBridgeStore{
			bridge: &db.ChatBridge{
				Kind: fakeBridgeKind, Enabled: true, Config: cfg,
				AllowedChats: []string{"100"}, ConfigVersion: 1,
			},
			// Call 1: initial load. Call 2: u10 pre-dispatch. Call 3: u10 post-dispatch reply check.
			// Call 4: u11 pre-dispatch -> fails transiently.
			failLoads: map[int]error{4: errTransient},
		}
		tr := &offsetBridgeTransport{
			queue: []chatbridge.Update{
				{ID: 10, ChatType: chatbridge.ChatTypePrivate, ChatID: "100", UserID: "7", Text: "/act first", Date: now},
				{ID: 11, ChatType: chatbridge.ChatTypePrivate, ChatID: "100", UserID: "7", Text: "/act second", Date: now},
				{ID: 12, ChatType: chatbridge.ChatTypePrivate, ChatID: "100", UserID: "7", Text: "/act third", Date: now},
			},
		}
		r, ran := newRunner(store, tr)
		if wait := r.step(ctx, fakeBridgeKind); wait <= 0 {
			t.Fatalf("expected backoff wait on mid-batch reload error, got %v", wait)
		}
		if strings.Join(*ran, ",") != "first" {
			t.Fatalf("handlers before recovery = %v, want [first]", *ran)
		}
		if store.bridge.PollOffset != 11 {
			t.Fatalf("cursor after u10 = %d, want 11", store.bridge.PollOffset)
		}
		// After recovery, u10 must NOT re-run; u11 and u12 must run.
		if wait := r.step(ctx, fakeBridgeKind); wait != 0 {
			t.Fatalf("recovery step wait = %v, want 0", wait)
		}
		if strings.Join(*ran, ",") != "first,second,third" {
			t.Fatalf("handlers after recovery = %v, want [first second third]", *ran)
		}
		if store.bridge.PollOffset != 13 {
			t.Fatalf("final cursor = %d, want 13", store.bridge.PollOffset)
		}
		if got := strings.Join(tr.sent["100"], ","); got != "ok:first,ok:second,ok:third" {
			t.Fatalf("sent replies = %q, want ok:first,ok:second,ok:third", got)
		}
	})

	t.Run("transient reply-reload error suppresses reply without replaying handler or losing suffix", func(t *testing.T) {
		now := time.Now()
		store := &fakeChatBridgeStore{
			bridge: &db.ChatBridge{
				Kind: fakeBridgeKind, Enabled: true, Config: cfg,
				AllowedChats: []string{"100"}, ConfigVersion: 1,
			},
			// Call 1: initial load. Call 2: u10 pre-dispatch. Call 3: u10 reply reload -> fails transiently.
			failLoads: map[int]error{3: errTransient},
		}
		tr := &offsetBridgeTransport{
			queue: []chatbridge.Update{
				{ID: 10, ChatType: chatbridge.ChatTypePrivate, ChatID: "100", UserID: "7", Text: "/act first", Date: now},
				{ID: 11, ChatType: chatbridge.ChatTypePrivate, ChatID: "100", UserID: "7", Text: "/act second", Date: now},
				{ID: 12, ChatType: chatbridge.ChatTypePrivate, ChatID: "100", UserID: "7", Text: "/act third", Date: now},
			},
		}
		r, ran := newRunner(store, tr)
		if wait := r.step(ctx, fakeBridgeKind); wait <= 0 {
			t.Fatalf("expected backoff wait on reply-reload error, got %v", wait)
		}
		if strings.Join(*ran, ",") != "first" {
			t.Fatalf("handlers before recovery = %v, want [first]", *ran)
		}
		if len(tr.sent["100"]) != 0 {
			t.Fatalf("reply sent despite failed reply-reload: %q", tr.sent["100"])
		}
		if store.bridge.PollOffset != 11 {
			t.Fatalf("cursor after u10 reply-reload failure = %d, want 11", store.bridge.PollOffset)
		}
		// Recovery must NOT re-execute u10, and MUST execute u11 and u12.
		if wait := r.step(ctx, fakeBridgeKind); wait != 0 {
			t.Fatalf("recovery step wait = %v, want 0", wait)
		}
		if strings.Join(*ran, ",") != "first,second,third" {
			t.Fatalf("handlers after recovery = %v, want [first second third]", *ran)
		}
		if got := strings.Join(tr.sent["100"], ","); got != "ok:second,ok:third" {
			t.Fatalf("sent replies = %q, want ok:second,ok:third", got)
		}
		if store.bridge.PollOffset != 13 {
			t.Fatalf("final cursor = %d, want 13", store.bridge.PollOffset)
		}
	})

	t.Run("bridge disabled or reconfigured mid-batch still stops remaining updates", func(t *testing.T) {
		now := time.Now()
		store := &fakeChatBridgeStore{
			bridge: &db.ChatBridge{
				Kind: fakeBridgeKind, Enabled: true, Config: cfg,
				AllowedChats: []string{"100"}, ConfigVersion: 1,
			},
		}
		tr := &offsetBridgeTransport{
			queue: []chatbridge.Update{
				{ID: 20, ChatType: chatbridge.ChatTypePrivate, ChatID: "100", UserID: "7", Text: "/act first", Date: now},
				{ID: 21, ChatType: chatbridge.ChatTypePrivate, ChatID: "100", UserID: "7", Text: "/act second", Date: now},
			},
		}
		tr.onSend = func(_, _ string) {
			store.mu.Lock()
			store.bridge.Enabled = false
			store.bridge.ConfigVersion++
			store.mu.Unlock()
		}
		r, ran := newRunner(store, tr)
		if wait := r.step(ctx, fakeBridgeKind); wait != chatBridgeIdleWait {
			t.Fatalf("wait after disable = %v, want %v", wait, chatBridgeIdleWait)
		}
		if strings.Join(*ran, ",") != "first" {
			t.Fatalf("handlers after disable = %v, want [first]", *ran)
		}
		if st := r.Status(fakeBridgeKind).State; st != "off" {
			t.Fatalf("status after disable = %q, want off", st)
		}
	})

	t.Run("config saved during poll drops batch without acting", func(t *testing.T) {
		now := time.Now()
		store := &fakeChatBridgeStore{
			bridge: &db.ChatBridge{
				Kind: fakeBridgeKind, Enabled: true, Config: cfg,
				AllowedChats: []string{"100"}, ConfigVersion: 1,
			},
		}
		tr := &offsetBridgeTransport{
			queue: []chatbridge.Update{
				{ID: 30, ChatType: chatbridge.ChatTypePrivate, ChatID: "100", UserID: "7", Text: "/act first", Date: now},
			},
			onPoll: func() {
				store.mu.Lock()
				store.bridge.ConfigVersion++
				store.mu.Unlock()
			},
		}
		r, ran := newRunner(store, tr)
		if wait := r.step(ctx, fakeBridgeKind); wait != 0 {
			t.Fatalf("wait after config change during poll = %v, want 0", wait)
		}
		if len(*ran) != 0 {
			t.Fatalf("handlers ran for batch polled under replaced config: %v", *ran)
		}
		if store.bridge.PollOffset != 0 {
			t.Fatalf("cursor moved for dropped batch: %d", store.bridge.PollOffset)
		}
	})
}
