package chatbridge

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Autumn-27/artex/notify"
)

const testToken = "123456789:AAtest_token-abcdefghijklmnop"

// fakeTelegram records calls and answers from a per-method table.
type fakeTelegram struct {
	mu      sync.Mutex
	calls   []string
	bodies  map[string]map[string]any
	answers map[string]func(w http.ResponseWriter)
}

func newFakeTelegram(t *testing.T) (*fakeTelegram, map[string]any) {
	t.Helper()
	t.Setenv(notify.AllowLocalTargetsEnv, "1") // httptest listens on 127.0.0.1
	f := &fakeTelegram{bodies: map[string]map[string]any{}, answers: map[string]func(http.ResponseWriter){}}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		prefix := "/bot" + testToken + "/"
		if !strings.HasPrefix(r.URL.Path, prefix) {
			w.WriteHeader(http.StatusNotFound)
			_, _ = io.WriteString(w, `{"ok":false,"error_code":404,"description":"Not Found"}`)
			return
		}
		method := strings.TrimPrefix(r.URL.Path, prefix)
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		f.mu.Lock()
		f.calls = append(f.calls, method)
		f.bodies[method] = body
		answer := f.answers[method]
		f.mu.Unlock()
		if answer == nil {
			_, _ = io.WriteString(w, `{"ok":true,"result":true}`)
			return
		}
		answer(w)
	}))
	t.Cleanup(srv.Close)
	return f, map[string]any{"bot_token": testToken, "base_url": srv.URL}
}

func (f *fakeTelegram) handle(method string, answer func(http.ResponseWriter)) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.answers[method] = answer
}

func (f *fakeTelegram) on(method, body string, status int) {
	f.handle(method, func(w http.ResponseWriter) {
		w.WriteHeader(status)
		_, _ = io.WriteString(w, body)
	})
}

// Each request publishes a fresh decoded map that is never modified.
func (f *fakeTelegram) body(t *testing.T, method string) map[string]any {
	t.Helper()
	f.mu.Lock()
	defer f.mu.Unlock()
	body, ok := f.bodies[method]
	if !ok {
		t.Fatalf("no %s request recorded, saw %v", method, f.calls)
	}
	return body
}

func TestTelegramValidate(t *testing.T) {
	tr := telegramTransport{}
	cases := map[string]map[string]any{
		"missing token":   {},
		"malformed token": {"bot_token": "not-a-token"},
		"path injection":  {"bot_token": "123:abcdefghijklmnopqrstuvwxyz/../x"},
		"bad base url":    {"bot_token": testToken, "base_url": "ftp://example.com"},
	}
	for name, cfg := range cases {
		if err := tr.Validate(cfg); err == nil {
			t.Errorf("%s: want error", name)
		}
	}
	if err := tr.Validate(map[string]any{"bot_token": testToken}); err != nil {
		t.Fatalf("valid config refused: %v", err)
	}
	if err := tr.Validate(map[string]any{"bot_token": testToken, "base_url": "https://bot-api.example.com"}); err != nil {
		t.Fatalf("https base_url refused: %v", err)
	}
}

func TestTelegramValidateRequiresHTTPS(t *testing.T) {
	tr := telegramTransport{}
	cfg := map[string]any{"bot_token": testToken, "base_url": "http://bot-api.example.com"}
	t.Setenv(notify.AllowLocalTargetsEnv, "")
	if err := tr.Validate(cfg); err == nil || !strings.Contains(err.Error(), "https") {
		t.Fatalf("plain http base_url: err = %v, want an https error", err)
	}
	t.Setenv(notify.AllowLocalTargetsEnv, "1")
	if err := tr.Validate(cfg); err != nil {
		t.Fatalf("plain http with the local opt-in: %v", err)
	}
}

func TestTruncateUTF16(t *testing.T) {
	cases := []struct {
		in   string
		n    int
		want string
	}{
		{"hello", 5, "hello"},
		{"hello!", 5, "hell…"},
		{"éééééé", 5, "éééé…"},
		// An emoji is two UTF-16 units and is never split.
		{"ab😀cd", 5, "ab😀…"},
		{"ab😀cd", 4, "ab…"},
		{"hello", 0, ""},
		{"hello", 1, "…"},
		{"😀", 1, "…"},
	}
	for _, c := range cases {
		if got := truncateUTF16(c.in, c.n); got != c.want {
			t.Errorf("truncateUTF16(%q, %d) = %q, want %q", c.in, c.n, got, c.want)
		}
		if got := truncateUTF16(c.in, c.n); utf16Len(got) > c.n {
			t.Errorf("truncateUTF16(%q, %d) is %d units", c.in, c.n, utf16Len(got))
		}
	}
}

func TestTelegramPollParsesAndSendsOffset(t *testing.T) {
	f, cfg := newFakeTelegram(t)
	f.on("getUpdates", `{"ok":true,"result":[
		{"update_id":41,"message":{"date":1763726400,"chat":{"id":-100123,"type":"group"},"from":{"id":7,"is_bot":false,"username":"op"},"text":"/help"}},
		{"update_id":42,"my_chat_member":{}}
	]}`, 200)
	got, err := telegramTransport{}.Poll(context.Background(), cfg, 41)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 {
		t.Fatalf("want 2 updates (the second only advances the cursor), got %d", len(got))
	}
	u := got[0]
	if u.ID != 41 || u.ChatID != "-100123" || u.ChatType != "group" || u.UserID != "7" || u.UserName != "op" || u.Text != "/help" || u.FromBot {
		t.Fatalf("update = %+v", u)
	}
	if !u.Date.Equal(time.Unix(1763726400, 0)) {
		t.Fatalf("date = %v", u.Date)
	}
	if got[1].ID != 42 || got[1].Text != "" {
		t.Fatalf("non-message update = %+v", got[1])
	}
	body := f.body(t, "getUpdates")
	if body["offset"] != float64(41) || body["timeout"] != float64(25) {
		t.Fatalf("getUpdates body = %v", body)
	}
	if au, _ := body["allowed_updates"].([]any); len(au) != 2 || au[0] != "message" {
		t.Fatalf("allowed_updates = %v", body["allowed_updates"])
	}
}

func TestTelegramSendIsPlainTextAndTruncated(t *testing.T) {
	f, cfg := newFakeTelegram(t)
	long := strings.Repeat("é", telegramTextLimit+50)
	if err := (telegramTransport{}).Send(context.Background(), cfg, "100", long); err != nil {
		t.Fatal(err)
	}
	body := f.body(t, "sendMessage")
	if _, ok := body["parse_mode"]; ok {
		t.Fatal("replies must be sent as plain text")
	}
	text, _ := body["text"].(string)
	if n := utf16Len(text); n != telegramTextLimit || !strings.HasSuffix(text, "…") {
		t.Fatalf("text has %d UTF-16 units, suffix %q", n, text[max(0, len(text)-3):])
	}

	// Emoji count twice toward Telegram's limit.
	if err := (telegramTransport{}).Send(context.Background(), cfg, "100", strings.Repeat("😀", telegramTextLimit)); err != nil {
		t.Fatal(err)
	}
	text, _ = f.body(t, "sendMessage")["text"].(string)
	if n := utf16Len(text); n > telegramTextLimit || !strings.HasSuffix(text, "…") {
		t.Fatalf("emoji text has %d UTF-16 units, over the limit %d", n, telegramTextLimit)
	}
	if body["chat_id"] != "100" {
		t.Fatalf("chat_id = %v", body["chat_id"])
	}
	if err := (telegramTransport{}).Send(context.Background(), cfg, "@someone", "x"); err == nil {
		t.Fatal("a non-numeric chat id must be refused")
	}
}

func TestTelegramIdentity(t *testing.T) {
	f, cfg := newFakeTelegram(t)
	f.on("getMe", `{"ok":true,"result":{"id":123456789,"is_bot":true,"username":"artex_bot","first_name":"ARTEX"}}`, 200)
	id, err := telegramTransport{}.Identity(context.Background(), cfg)
	if err != nil || id.UserName != "artex_bot" || id.ID != "123456789" || id.Name != "ARTEX" {
		t.Fatalf("identity = %+v, %v", id, err)
	}
}

func TestTelegramErrorsNeverCarryTheToken(t *testing.T) {
	f, cfg := newFakeTelegram(t)
	f.on("getMe", `{"ok":false,"error_code":401,"description":"Unauthorized"}`, 401)
	_, err := telegramTransport{}.Identity(context.Background(), cfg)
	if err == nil || !strings.Contains(err.Error(), "token was rejected") {
		t.Fatalf("401: %v", err)
	}
	f.on("getUpdates", `{"ok":false,"error_code":409,"description":"Conflict: terminated by other getUpdates request"}`, 409)
	_, err = telegramTransport{}.Poll(context.Background(), cfg, 0)
	if err == nil || !strings.Contains(err.Error(), "another poller") {
		t.Fatalf("409: %v", err)
	}
	f.on("sendMessage", `{"ok":false,"error_code":429,"description":"Too Many Requests","parameters":{"retry_after":7}}`, 429)
	err = telegramTransport{}.Send(context.Background(), cfg, "1", "x")
	var ra *RetryAfterError
	if !errors.As(err, &ra) || ra.After != 7*time.Second {
		t.Fatalf("429: %v", err)
	}

	// Abort the response on our own listener. No assumption about a
	// particular local port being unused, and no request to another service.
	f.handle("getMe", func(http.ResponseWriter) { panic(http.ErrAbortHandler) })
	_, err = telegramTransport{}.Identity(t.Context(), cfg)
	if err == nil {
		t.Fatal("want a transport error")
	}
	if strings.Contains(err.Error(), "AAtest_token") || strings.Contains(err.Error(), "/bot") {
		t.Fatal("transport error includes the token or request path")
	}
	if host := strings.TrimPrefix(cfg["base_url"].(string), "http://"); !strings.Contains(err.Error(), host) {
		t.Fatalf("transport error omits host %q: %v", host, err)
	}
}

func TestTelegramPollHonoursCancel(t *testing.T) {
	f, cfg := newFakeTelegram(t)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	release := make(chan struct{})
	defer close(release)
	f.handle("getUpdates", func(http.ResponseWriter) {
		cancel() // The request is in flight and has reached the server.
		<-release
	})
	done := make(chan error, 1)
	go func() {
		_, err := telegramTransport{}.Poll(ctx, cfg, 0)
		done <- err
	}()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("Poll error = %v, want context.Canceled", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatalf("Poll did not return within 5s (request context error = %v)", ctx.Err())
	}
}

func TestConfigMaskAndPrepare(t *testing.T) {
	stored := map[string]any{"bot_token": testToken}
	masked := MaskConfig(KindTelegram, stored)
	if s, _ := masked["bot_token"].(string); !notify.IsMasked(s) || strings.Contains(s, "AAtest") {
		t.Fatalf("masked = %v", masked)
	}
	// Masked value sent back keeps the stored token.
	got, err := PrepareConfigUpdate(KindTelegram, stored, map[string]any{"bot_token": masked["bot_token"]})
	if err != nil || got["bot_token"] != testToken {
		t.Fatalf("keep: %v %v", got, err)
	}
	// Changing base_url with a masked token is refused.
	if _, err := PrepareConfigUpdate(KindTelegram, stored, map[string]any{"bot_token": masked["bot_token"], "base_url": "https://tg.example.com"}); err == nil {
		t.Fatal("destination change with a masked token must be refused")
	}
	// ...and accepted with the token in clear.
	got, err = PrepareConfigUpdate(KindTelegram, stored, map[string]any{"bot_token": testToken, "base_url": "https://tg.example.com"})
	if err != nil || got["base_url"] != "https://tg.example.com" {
		t.Fatalf("destination change: %v %v", got, err)
	}
	if m := MaskConfig("nope", stored); len(m) != 0 {
		t.Fatalf("unknown kind must mask to empty, got %v", m)
	}
}

func TestTelegramValidateUserID(t *testing.T) {
	tr := telegramTransport{}
	for _, ok := range []string{"7", "123456789"} {
		if err := tr.ValidateUserID(ok); err != nil {
			t.Errorf("%q: %v", ok, err)
		}
	}
	for _, bad := range []string{"", "0", "-100", "@op", "12a"} {
		if err := tr.ValidateUserID(bad); err == nil {
			t.Errorf("%q: want error", bad)
		}
	}
}

func TestTelegramButtonsEditAndCallbacks(t *testing.T) {
	f, cfg := newFakeTelegram(t)
	tr := telegramTransport{}
	ctx := context.Background()

	f.on("sendMessage", `{"ok":true,"result":{"message_id":321}}`, 200)
	id, err := tr.SendButtons(ctx, cfg, "100", "Approve?", [][]Button{{{Text: "Allow", Data: "ap:n:a"}, {Text: "Block", Data: "ap:n:d"}}})
	if err != nil || id != "321" {
		t.Fatalf("SendButtons = %q %v", id, err)
	}
	markup, _ := f.body(t, "sendMessage")["reply_markup"].(map[string]any)
	kb, _ := markup["inline_keyboard"].([]any)
	if len(kb) != 1 {
		t.Fatalf("want one button row, got %v", markup)
	}
	row, _ := kb[0].([]any)
	if len(row) != 2 {
		t.Fatalf("want two buttons, got %v", row)
	}
	first, _ := row[0].(map[string]any)
	second, _ := row[1].(map[string]any)
	if first["callback_data"] != "ap:n:a" || second["text"] != "Block" {
		t.Fatalf("keyboard = %v", markup)
	}
	if _, err := tr.SendButtons(ctx, cfg, "100", "x", [][]Button{{{Text: "big", Data: strings.Repeat("d", 65)}}}); err == nil {
		t.Fatal("oversized callback data must be refused")
	}

	if err := tr.EditText(ctx, cfg, "100", "321", "Decided"); err != nil {
		t.Fatal(err)
	}
	if b := f.body(t, "editMessageText"); b["message_id"] != float64(321) || b["text"] != "Decided" || b["reply_markup"] != nil {
		t.Fatalf("editMessageText body = %v", b)
	}
	f.on("editMessageText", `{"ok":false,"error_code":400,"description":"Bad Request: message is not modified"}`, 400)
	if err := tr.EditText(ctx, cfg, "100", "321", "Decided"); err != nil {
		t.Fatalf("an unchanged message is not an error: %v", err)
	}

	if err := tr.AnswerCallback(ctx, cfg, "cb-9", strings.Repeat("x", 300)); err != nil {
		t.Fatal(err)
	}
	b := f.body(t, "answerCallbackQuery")
	toast, ok := b["text"].(string)
	if b["callback_query_id"] != "cb-9" || !ok || utf16Len(toast) > telegramToastLimit {
		t.Fatalf("answerCallbackQuery body = %v", b)
	}

	// A press arrives as a callback_query update.
	f.on("getUpdates", `{"ok":true,"result":[{"update_id":7,"callback_query":{"id":"cb-1","from":{"id":42,"username":"op"},"data":"ap:n:d","message":{"message_id":321,"chat":{"id":-100,"type":"supergroup"}}}}]}`, 200)
	ups, err := tr.Poll(ctx, cfg, 0)
	if err != nil || len(ups) != 1 {
		t.Fatalf("poll = %+v %v", ups, err)
	}
	u := ups[0]
	if u.CallbackID != "cb-1" || u.CallbackData != "ap:n:d" || u.MessageID != "321" || u.ChatID != "-100" || u.ChatType != "supergroup" || u.UserID != "42" || u.Text != "" {
		t.Fatalf("callback update = %+v", u)
	}
	if au, _ := f.body(t, "getUpdates")["allowed_updates"].([]any); len(au) != 2 || au[1] != "callback_query" {
		t.Fatalf("allowed_updates = %v", f.body(t, "getUpdates")["allowed_updates"])
	}
}

func TestPrepareConfigUpdateBlankDestinationUnchanged(t *testing.T) {
	masked := MaskConfig(KindTelegram, map[string]any{"bot_token": testToken})["bot_token"]
	cases := []struct {
		name     string
		stored   map[string]any
		incoming map[string]any
	}{
		{
			name:     "empty stored vs nil incoming",
			stored:   map[string]any{"bot_token": testToken, "base_url": ""},
			incoming: map[string]any{"bot_token": masked, "base_url": nil},
		},
		{
			name:     "absent stored vs whitespace incoming",
			stored:   map[string]any{"bot_token": testToken},
			incoming: map[string]any{"bot_token": masked, "base_url": "   "},
		},
		{
			name:     "whitespace stored vs empty incoming",
			stored:   map[string]any{"bot_token": testToken, "base_url": "   "},
			incoming: map[string]any{"bot_token": masked, "base_url": ""},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := PrepareConfigUpdate(KindTelegram, tc.stored, tc.incoming); err != nil {
				t.Fatalf("unexpected error for equivalent blank base_url: %v", err)
			}
		})
	}
}

// telegramBacklog answers getUpdates like the Bot API: it returns up to "limit"
// of the pending updates from "offset" on, with every non-ASCII character
// escaped as \uXXXX. It records the limits it was asked for.
func telegramBacklog(t *testing.T, f *fakeTelegram, pending int, text string) *[]int {
	t.Helper()
	escaped := strings.Trim(strconv.QuoteToASCII(text), `"`)
	limits := &[]int{}
	f.handle("getUpdates", func(w http.ResponseWriter) {
		body := f.body(t, "getUpdates")
		limit, _ := body["limit"].(float64)
		offset, _ := body["offset"].(float64)
		*limits = append(*limits, int(limit))
		var updates []string
		for id := max(int(offset), 1); id <= pending && len(updates) < int(limit); id++ {
			updates = append(updates, fmt.Sprintf(
				`{"update_id":%d,"message":{"date":1763726400,"chat":{"id":7,"type":"private"},"from":{"id":7},"text":"%s"}}`, id, escaped))
		}
		_, _ = io.WriteString(w, `{"ok":true,"result":[`+strings.Join(updates, ",")+`]}`)
	})
	return limits
}

// A backlog of long non-Latin messages does not fit the response cap. The poll
// must then ask for fewer updates: failing would leave the cursor where it is, and
// the next poll would get the same batch again.
func TestTelegramPollShrinksABatchOverTheBodyLimit(t *testing.T) {
	f, cfg := newFakeTelegram(t)
	text := strings.Repeat("ж", 4096) // the longest message, 6 bytes per character on the wire
	limits := telegramBacklog(t, f, telegramPollLimit, text)

	offset, seen := int64(0), 0
	for range telegramPollLimit {
		got, err := telegramTransport{}.Poll(context.Background(), cfg, offset)
		if err != nil {
			t.Fatalf("poll from offset %d: %v", offset, err)
		}
		if len(got) == 0 {
			break
		}
		for _, u := range got {
			seen++
			if u.ID != int64(seen) || u.Text != text {
				t.Fatalf("update %d has id %d and %d bytes of text, want the pending updates in order", seen, u.ID, len(u.Text))
			}
		}
		offset = got[len(got)-1].ID + 1
	}
	if seen != telegramPollLimit {
		t.Fatalf("received %d updates, want all %d", seen, telegramPollLimit)
	}
	if (*limits)[0] != telegramPollLimit || (*limits)[1] >= telegramPollLimit {
		t.Fatalf("limits = %v, want the full batch first and a smaller one after it", *limits)
	}
}

// A single update over the cap cannot be split further, so the poll reports it
// instead of asking forever.
func TestTelegramPollReportsAnUpdateOverTheBodyLimit(t *testing.T) {
	f, cfg := newFakeTelegram(t)
	limits := telegramBacklog(t, f, 1, strings.Repeat("a", telegramBodyLimit))
	_, err := telegramTransport{}.Poll(context.Background(), cfg, 0)
	if !errors.Is(err, errTelegramBodyTooLarge) {
		t.Fatalf("err = %v, want errTelegramBodyTooLarge", err)
	}
	if n := len(*limits); (*limits)[n-1] != 1 || n > 10 {
		t.Fatalf("limits = %v, want a short series that ends at 1", *limits)
	}
}
