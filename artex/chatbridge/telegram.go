package chatbridge

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf16"

	"github.com/Autumn-27/artex/notify"
)

// KindTelegram is the Telegram Bot API transport.
const KindTelegram = "telegram"

const (
	telegramDefaultBase = "https://api.telegram.org"
	// telegramPollWindow is the long-poll timeout sent to getUpdates. The
	// client timeout must stay above it, or every idle poll ends as an error.
	telegramPollWindow   = 25 * time.Second
	telegramClientWindow = telegramPollWindow + 15*time.Second
	// telegramPollLimit caps one getUpdates batch. Poll asks for fewer when the
	// batch does not fit in telegramBodyLimit.
	telegramPollLimit = 50
	// telegramTextLimit is where a reply is cut, in UTF-16 code units: the Bot
	// API limit is 4096 characters counted in UTF-16, and the cut is a little
	// earlier to leave a margin.
	telegramTextLimit = 4000
	// telegramBodyLimit caps a response body. A single update fits well inside, but a full
	// batch may not: the Bot API escapes every non-ASCII character as \uXXXX, so
	// a message of 4096 Cyrillic or Chinese characters takes 24 KiB.
	telegramBodyLimit = 1 << 20
	// telegramCallbackDataLimit is the Bot API limit of a button's data.
	telegramCallbackDataLimit = 64
	// telegramToastLimit is the Bot API limit of a callback notice.
	telegramToastLimit = 200
)

// errTelegramBodyTooLarge reports a response over telegramBodyLimit.
var errTelegramBodyTooLarge = fmt.Errorf("the response is larger than %d bytes", telegramBodyLimit)

// telegramClient is shared by every Telegram call of the bridge. It carries
// notify's dial guard and refuses cross-host redirects: the bot token is in
// the URL path, so following a redirect to another host would hand it over.
var telegramClient = notify.NewSameOriginGuardedClient(telegramClientWindow)

// A bot token is "<bot id>:<secret>". Rejecting anything else keeps a pasted
// value with a slash or whitespace from changing the request path.
var telegramTokenRe = regexp.MustCompile(`^[0-9]{1,20}:[A-Za-z0-9_-]{20,100}$`)

// Chat ids are signed integers; groups and channels are negative.
var telegramChatIDRe = regexp.MustCompile(`^-?[0-9]{1,20}$`)

type telegramTransport struct{}

func (telegramTransport) Kind() string { return KindTelegram }

// The bot token is the whole credential. base_url decides where it is sent, so
// changing base_url requires entering the token again.
func (telegramTransport) SecretKeys() []string      { return []string{"bot_token"} }
func (telegramTransport) DestinationKeys() []string { return []string{"base_url"} }
func (telegramTransport) TextLimitUTF16() int       { return telegramTextLimit }

func (telegramTransport) Validate(cfg map[string]any) error {
	token := cfgString(cfg, "bot_token")
	if token == "" {
		return errors.New("missing bot token")
	}
	if !telegramTokenRe.MatchString(token) {
		return errors.New(`the bot token should look like "123456789:AA…" as BotFather shows it`)
	}
	if base := cfgString(cfg, "base_url"); base != "" {
		if err := telegramCheckBaseURL(base); err != nil {
			return err
		}
		if err := notify.ValidateEndpointURL(base); err != nil {
			return fmt.Errorf("invalid API URL: %w", err)
		}
		// The token is in the URL path, and the responses are the updates the
		// bridge acts on: over plain http both could be read or forged on the
		// network path. http is only for a local test server, behind the same
		// opt-in as other local targets.
		if u, err := url.Parse(base); err == nil && strings.EqualFold(u.Scheme, "http") && !notify.AllowLocalTargets() {
			return fmt.Errorf("the API URL must use https (http is allowed only with %s=1, for a local test server)", notify.AllowLocalTargetsEnv)
		}
	}
	return nil
}

// User ids are positive integers.
var telegramUserIDRe = regexp.MustCompile(`^[1-9][0-9]{0,19}$`)

// telegramCheckBaseURL checks base_url hygiene before dialing or persisting it:
// base_url is a non-secret DestinationKeys field, so embedded credentials would
// be exposed verbatim, and empty hosts, out-of-range ports, queries or fragments
// corrupt or redirect the token path segment. Errors never echo base.
func telegramCheckBaseURL(base string) error {
	u, err := url.Parse(base)
	if err != nil {
		return errors.New("invalid API URL")
	}
	if u.User != nil {
		return errors.New("invalid API URL: it must not contain a user name or password")
	}
	if u.Hostname() == "" {
		return errors.New("invalid API URL: missing host name")
	}
	if strings.HasSuffix(u.Host, ":") {
		return errors.New("invalid API URL: the port must be between 1 and 65535")
	}
	if p := u.Port(); p != "" {
		if n, err := strconv.Atoi(p); err != nil || n < 1 || n > 65535 {
			return errors.New("invalid API URL: the port must be between 1 and 65535")
		}
	}
	if u.RawQuery != "" || u.ForceQuery || strings.Contains(base, "#") {
		return errors.New("invalid API URL: it must not contain a query or fragment")
	}
	return nil
}

// telegramEndpoint appends /bot<token>/<method> to the parsed base URL with
// query and fragment cleared so delimiters cannot swallow the token segment,
// while preserving interior slashes and escaping in configured proxy prefixes.
func telegramEndpoint(base, token, method string) (string, error) {
	u, err := url.Parse(base)
	if err != nil {
		return "", err
	}
	u.RawQuery = ""
	u.ForceQuery = false
	u.Fragment = ""
	u.RawFragment = ""
	escaped := strings.TrimRight(u.EscapedPath(), "/") + "/bot" + token + "/" + method
	decoded, err := url.PathUnescape(escaped)
	if err != nil {
		return "", err
	}
	u.Path = decoded
	u.RawPath = escaped
	return u.String(), nil
}

func (telegramTransport) ValidateUserID(id string) error {
	if !telegramUserIDRe.MatchString(id) {
		return errors.New("a Telegram user id is a positive number, for example 123456789 (send /whoami to the bot to see yours)")
	}
	return nil
}

func (telegramTransport) ValidateChatID(id string) error {
	if !telegramChatIDRe.MatchString(id) {
		return errors.New("a Telegram chat id is a number, for example 123456789 or -1001234567890")
	}
	return nil
}

type telegramUser struct {
	ID        int64  `json:"id"`
	IsBot     bool   `json:"is_bot"`
	UserName  string `json:"username"`
	FirstName string `json:"first_name"`
}

type telegramUpdate struct {
	UpdateID int64 `json:"update_id"`
	Message  *struct {
		Date int64 `json:"date"`
		Chat struct {
			ID   int64  `json:"id"`
			Type string `json:"type"`
		} `json:"chat"`
		From *telegramUser `json:"from"`
		Text string        `json:"text"`
	} `json:"message"`
	CallbackQuery *struct {
		ID      string       `json:"id"`
		From    telegramUser `json:"from"`
		Data    string       `json:"data"`
		Message *struct {
			MessageID int64 `json:"message_id"`
			Chat      struct {
				ID   int64  `json:"id"`
				Type string `json:"type"`
			} `json:"chat"`
		} `json:"message"`
	} `json:"callback_query"`
}

// telegramMessage is the part of a sent message the bridge reads back.
type telegramMessage struct {
	MessageID int64 `json:"message_id"`
}

type telegramResponse[T any] struct {
	OK          bool   `json:"ok"`
	Result      T      `json:"result"`
	ErrorCode   int    `json:"error_code"`
	Description string `json:"description"`
	Parameters  *struct {
		RetryAfter int `json:"retry_after"`
	} `json:"parameters"`
}

func (t telegramTransport) Identity(ctx context.Context, cfg map[string]any) (Identity, error) {
	var me telegramUser
	if err := t.call(ctx, cfg, "getMe", nil, &me); err != nil {
		return Identity{}, err
	}
	return Identity{ID: strconv.FormatInt(me.ID, 10), UserName: me.UserName, Name: me.FirstName}, nil
}

func (t telegramTransport) Poll(ctx context.Context, cfg map[string]any, offset int64) ([]Update, error) {
	req := map[string]any{
		"timeout":         int(telegramPollWindow / time.Second),
		"allowed_updates": []string{"message", "callback_query"},
	}
	if offset > 0 {
		req["offset"] = offset
	}
	var raw []telegramUpdate
	for limit := telegramPollLimit; ; limit /= 2 {
		req["limit"] = limit
		err := t.call(ctx, cfg, "getUpdates", req, &raw)
		if err == nil {
			break
		}
		// The cursor only advances past updates that were read, so giving up here
		// would get the same oversized batch again on every poll. Messages from
		// chats that are not allowed are in it too.
		if !errors.Is(err, errTelegramBodyTooLarge) || limit == 1 {
			return nil, err
		}
	}
	out := make([]Update, 0, len(raw))
	for _, r := range raw {
		u := Update{ID: r.UpdateID}
		if m := r.Message; m != nil {
			u.ChatID = strconv.FormatInt(m.Chat.ID, 10)
			u.ChatType = m.Chat.Type
			u.Text = m.Text
			u.Date = time.Unix(m.Date, 0)
			if m.From != nil {
				u.UserID = strconv.FormatInt(m.From.ID, 10)
				u.UserName = m.From.UserName
				u.FromBot = m.From.IsBot
			}
		}
		if cq := r.CallbackQuery; cq != nil {
			u.CallbackID, u.CallbackData = cq.ID, cq.Data
			u.UserID, u.UserName, u.FromBot = strconv.FormatInt(cq.From.ID, 10), cq.From.UserName, cq.From.IsBot
			// A press on a message too old for Telegram to return has no
			// message; the press then carries no chat and is refused.
			if m := cq.Message; m != nil {
				u.ChatID = strconv.FormatInt(m.Chat.ID, 10)
				u.ChatType = m.Chat.Type
				u.MessageID = strconv.FormatInt(m.MessageID, 10)
			}
		}
		// Updates without a message or a press still advance the cursor; the
		// Router ignores them because they carry no text.
		out = append(out, u)
	}
	return out, nil
}

func (t telegramTransport) Send(ctx context.Context, cfg map[string]any, chatID, text string) error {
	_, err := t.sendMessage(ctx, cfg, chatID, text, nil)
	return err
}

func (t telegramTransport) SendButtons(ctx context.Context, cfg map[string]any, chatID, text string, rows [][]Button) (string, error) {
	keyboard := make([][]map[string]string, 0, len(rows))
	for _, row := range rows {
		line := make([]map[string]string, 0, len(row))
		for _, b := range row {
			if b.Data == "" || len(b.Data) > telegramCallbackDataLimit {
				return "", fmt.Errorf("button %q: data must be 1 to %d bytes", b.Text, telegramCallbackDataLimit)
			}
			line = append(line, map[string]string{"text": b.Text, "callback_data": b.Data})
		}
		keyboard = append(keyboard, line)
	}
	return t.sendMessage(ctx, cfg, chatID, text, map[string]any{"inline_keyboard": keyboard})
}

func (t telegramTransport) sendMessage(ctx context.Context, cfg map[string]any, chatID, text string, markup map[string]any) (string, error) {
	if err := t.ValidateChatID(chatID); err != nil {
		return "", err
	}
	body := map[string]any{
		"chat_id": chatID,
		"text":    truncateUTF16(text, telegramTextLimit),
		// Plain text on purpose: no parse_mode, so agent output can never be
		// rejected for a stray markup character or render as a link.
		"link_preview_options": map[string]any{"is_disabled": true},
	}
	if markup == nil {
		// A plain reply is never edited later: its id is not needed.
		return "", t.call(ctx, cfg, "sendMessage", body, nil)
	}
	body["reply_markup"] = markup
	var msg telegramMessage
	if err := t.call(ctx, cfg, "sendMessage", body, &msg); err != nil {
		return "", err
	}
	if msg.MessageID == 0 {
		return "", fmt.Errorf("telegram sendMessage: no message id in the result")
	}
	return strconv.FormatInt(msg.MessageID, 10), nil
}

// EditText sends no reply_markup, which removes the buttons.
func (t telegramTransport) EditText(ctx context.Context, cfg map[string]any, chatID, messageID, text string) error {
	if err := t.ValidateChatID(chatID); err != nil {
		return err
	}
	id, err := strconv.ParseInt(messageID, 10, 64)
	if err != nil {
		return fmt.Errorf("invalid message id %q", messageID)
	}
	body := map[string]any{
		"chat_id":              chatID,
		"message_id":           id,
		"text":                 truncateUTF16(text, telegramTextLimit),
		"link_preview_options": map[string]any{"is_disabled": true},
	}
	err = t.call(ctx, cfg, "editMessageText", body, nil)
	if err != nil && strings.Contains(err.Error(), "message is not modified") {
		return nil // the message already reads like this
	}
	return err
}

func (t telegramTransport) AnswerCallback(ctx context.Context, cfg map[string]any, callbackID, text string) error {
	body := map[string]any{"callback_query_id": callbackID}
	if text != "" {
		body["text"] = truncateUTF16(text, telegramToastLimit)
	}
	return t.call(ctx, cfg, "answerCallbackQuery", body, nil)
}

// call performs one Bot API method. Every error it returns is safe to log and
// to show in the UI: it never contains the request URL, and so never the token.
func (t telegramTransport) call(ctx context.Context, cfg map[string]any, method string, payload, result any) error {
	if err := t.Validate(cfg); err != nil {
		return err
	}
	base := cfgString(cfg, "base_url")
	if base == "" {
		base = telegramDefaultBase
	}
	endpoint, err := telegramEndpoint(base, cfgString(cfg, "bot_token"), method)
	if err != nil {
		return fmt.Errorf("telegram %s: invalid API address", method)
	}

	var body io.Reader
	if payload != nil {
		raw, err := json.Marshal(payload)
		if err != nil {
			return fmt.Errorf("telegram %s: build request: %w", method, err)
		}
		body = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, body)
	if err != nil {
		return fmt.Errorf("telegram %s: invalid API address", method)
	}
	if payload != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := telegramClient.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return fmt.Errorf("telegram %s: %s", method, notify.RedactTransportError(err))
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, telegramBodyLimit+1))
	if err != nil {
		return fmt.Errorf("telegram %s: read response: %w", method, err)
	}
	if len(raw) > telegramBodyLimit {
		return fmt.Errorf("telegram %s: %w", method, errTelegramBodyTooLarge)
	}

	var env telegramResponse[json.RawMessage]
	if err := json.Unmarshal(raw, &env); err != nil {
		return fmt.Errorf("telegram %s: HTTP %d, response is not Bot API JSON: %s", method, resp.StatusCode, notify.OneLine(string(raw), 120))
	}
	if !env.OK {
		return telegramError(method, resp.StatusCode, env)
	}
	if result == nil {
		return nil
	}
	if err := json.Unmarshal(env.Result, result); err != nil {
		return fmt.Errorf("telegram %s: unexpected result: %w", method, err)
	}
	return nil
}

// RetryAfterError asks the caller to wait before the next call.
type RetryAfterError struct {
	After time.Duration
	Msg   string
}

func (e *RetryAfterError) Error() string { return e.Msg }

func telegramError(method string, status int, env telegramResponse[json.RawMessage]) error {
	code := env.ErrorCode
	if code == 0 {
		code = status
	}
	desc := notify.OneLine(env.Description, 200)
	switch code {
	case http.StatusUnauthorized, http.StatusNotFound:
		return fmt.Errorf("telegram %s: the bot token was rejected (%d %s)", method, code, desc)
	case http.StatusConflict:
		return fmt.Errorf("telegram %s: another poller or a webhook is using this bot token (%s); give ARTEX its own bot or remove the webhook", method, desc)
	case http.StatusTooManyRequests:
		after := 5 * time.Second
		if env.Parameters != nil && env.Parameters.RetryAfter > 0 {
			after = time.Duration(env.Parameters.RetryAfter) * time.Second
		}
		return &RetryAfterError{After: after, Msg: fmt.Sprintf("telegram %s: rate limited, retry after %s", method, after)}
	}
	return fmt.Errorf("telegram %s: %d %s", method, code, desc)
}

func cfgString(cfg map[string]any, key string) string {
	s, _ := cfg[key].(string)
	return strings.TrimSpace(s)
}

// TruncateUTF16 cuts s to at most n UTF-16 code units, marking the cut with an
// ellipsis. The cut never splits a rune.
func TruncateUTF16(s string, n int) string {
	return truncateUTF16(s, n)
}

// UTF16Len returns the length of s in UTF-16 code units.
func UTF16Len(s string) int {
	return utf16Len(s)
}

// truncateUTF16 cuts s to at most n UTF-16 code units, marking the cut.
// Telegram counts the message limit in UTF-16 units, so a character outside
// the Basic Multilingual Plane (most emoji) counts twice. The cut never
// splits a character.
func truncateUTF16(s string, n int) string {
	if n <= 0 {
		return ""
	}
	if utf16Len(s) <= n {
		return s
	}
	used := 0
	for i, r := range s {
		// range yields U+FFFD for invalid UTF-8, so RuneLen is 1 or 2 here.
		w := utf16.RuneLen(r)
		if used+w > n-1 { // n-1: one unit is kept for the ellipsis
			return s[:i] + "…"
		}
		used += w
	}
	return s
}

func utf16Len(s string) int {
	n := 0
	for _, r := range s {
		n += utf16.RuneLen(r)
	}
	return n
}
