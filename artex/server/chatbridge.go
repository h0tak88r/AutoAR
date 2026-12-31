package server

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"slices"
	"sync"
	"time"

	"github.com/Autumn-27/artex/chatbridge"
	"github.com/Autumn-27/artex/db"
)

// The inbound chat bridge (issue #5): one long-poll loop per registered
// transport kind, started by server.New. The loop re-reads its row on every
// round, so saving the configuration (a new token, a new allowlist, enabling
// or disabling) takes effect without a restart; Reload interrupts a poll that
// is waiting so the change applies at once instead of after the poll window.
//
// Order of work for a batch: for each update, reload the current bridge row,
// commit the cursor for that update, then act. Committing right before acting
// preserves at-most-once execution for updates whose handler already ran (a
// lost "/pause" is retyped, a replayed one acts on a task the operator may
// have resumed since), while leaving later updates uncommitted so a transient
// reload failure retries them instead of dropping the rest of the batch.

const (
	// chatBridgeIdleWait is how long a disabled or unconfigured bridge sleeps
	// before it looks at its row again. Saving the row wakes it earlier.
	chatBridgeIdleWait = 30 * time.Second
	chatBridgeMinRetry = 2 * time.Second
	chatBridgeMaxRetry = time.Minute
	chatBridgeSendWait = 15 * time.Second
	// chatBridgeEmptyPollWait is the pause after a poll that returned nothing.
	chatBridgeEmptyPollWait = time.Second
)

// chatBridgeStatus is the live state shown in the UI ("bot online").
type chatBridgeStatus struct {
	// State is off (disabled or not configured), connecting, online or error.
	State        string               `json:"state"`
	Bot          *chatbridge.Identity `json:"bot,omitempty"`
	LastError    string               `json:"last_error,omitempty"`
	LastErrorAt  *time.Time           `json:"last_error_at,omitempty"`
	LastPollAt   *time.Time           `json:"last_poll_at,omitempty"`
	LastUpdateAt *time.Time           `json:"last_update_at,omitempty"`
}

type chatBridgeState struct {
	wake   chan struct{}
	cancel context.CancelFunc // cancels the poll in flight; nil when none
	status chatBridgeStatus
	router *chatbridge.Router
	sig    string // hash of the config the router and identity were built for
	retry  time.Duration
}

type chatBridgeStore interface {
	ChatBridgeByKind(ctx context.Context, kind string) (*db.ChatBridge, error)
	SetChatBridgeOffset(ctx context.Context, kind string, version, offset int64) (bool, error)
}

type chatBridgeRunner struct {
	pg    *db.DB
	store chatBridgeStore
	// transport resolves a kind; tests substitute a fake.
	transport func(kind string) (chatbridge.Transport, bool)
	// handlers builds the command table of a bridge and the handlers of plain
	// text and button presses. server.New installs the task commands and
	// approvals; without them the bridge knows only /help and /whoami.
	handlers func(kind string) chatBridgeHandlerSet

	mu    sync.Mutex
	state map[string]*chatBridgeState
}

func newChatBridgeRunner(pg *db.DB) *chatBridgeRunner {
	var store chatBridgeStore
	if pg != nil {
		store = pg
	}
	return &chatBridgeRunner{
		pg:        pg,
		store:     store,
		transport: chatbridge.Get,
		handlers:  defaultChatBridgeHandlers,
		state:     map[string]*chatBridgeState{},
	}
}

func (r *chatBridgeRunner) bridgeStore() chatBridgeStore {
	if r == nil {
		return nil
	}
	if r.store != nil {
		return r.store
	}
	if r.pg != nil {
		return r.pg
	}
	return nil
}

// chatBridgeHandlerSet is what a bridge's Router dispatches to.
type chatBridgeHandlerSet struct {
	Commands []chatbridge.Command
	Text     chatbridge.CommandFunc
	Callback chatbridge.CallbackFunc
}

// defaultChatBridgeHandlers is the handler table of a runner without a
// server: the commands that need no task, no text or button handler.
func defaultChatBridgeHandlers(kind string) chatBridgeHandlerSet {
	return chatBridgeHandlerSet{Commands: defaultChatBridgeCommands(kind)}
}

// defaultChatBridgeCommands are the commands that need no task. /help is
// built into the router.
func defaultChatBridgeCommands(string) []chatbridge.Command {
	return []chatbridge.Command{{
		Name:    "whoami",
		Summary: "show this chat's ID and your user ID",
		Run: func(_ context.Context, req chatbridge.Request) string {
			return fmt.Sprintf("Chat ID: %s\nYour user ID: %s", req.ChatID, req.UserID)
		},
	}}
}

func (r *chatBridgeRunner) get(kind string) *chatBridgeState {
	r.mu.Lock()
	defer r.mu.Unlock()
	st := r.state[kind]
	if st == nil {
		st = &chatBridgeState{wake: make(chan struct{}, 1), status: chatBridgeStatus{State: "off"}}
		r.state[kind] = st
	}
	return st
}

// Status returns a copy of a bridge's live state.
func (r *chatBridgeRunner) Status(kind string) chatBridgeStatus {
	if r == nil {
		return chatBridgeStatus{State: "off"}
	}
	st := r.get(kind)
	r.mu.Lock()
	defer r.mu.Unlock()
	out := st.status
	if out.Bot != nil {
		b := *out.Bot
		out.Bot = &b
	}
	return out
}

// Reload makes the loop of kind re-read its configuration now, interrupting
// a poll in flight.
func (r *chatBridgeRunner) Reload(kind string) {
	if r == nil {
		return
	}
	st := r.get(kind)
	r.mu.Lock()
	if st.cancel != nil {
		st.cancel()
	}
	st.sig = "" // rebuild identity and router from the saved row
	st.retry = 0
	r.mu.Unlock()
	select {
	case st.wake <- struct{}{}:
	default:
	}
}

// Run starts one loop per registered transport and returns when ctx ends.
func (r *chatBridgeRunner) Run(ctx context.Context) {
	if r == nil || r.bridgeStore() == nil {
		return
	}
	var wg sync.WaitGroup
	for _, kind := range chatbridge.Kinds() {
		wg.Add(1)
		go func(kind string) {
			defer wg.Done()
			r.loop(ctx, kind)
		}(kind)
	}
	wg.Wait()
}

func (r *chatBridgeRunner) loop(ctx context.Context, kind string) {
	st := r.get(kind)
	for ctx.Err() == nil {
		wait := r.step(ctx, kind)
		if wait <= 0 {
			continue
		}
		t := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			t.Stop()
			return
		case <-st.wake:
			t.Stop()
		case <-t.C:
		}
	}
}

// step runs one round for kind: load the row, make sure the bot identity is
// known, poll once and act on the batch. It returns how long to wait before
// the next round (0 = poll again at once).
func (r *chatBridgeRunner) step(ctx context.Context, kind string) time.Duration {
	tag := chatBridgeLogTag(kind)
	tr, ok := r.transport(kind)
	if !ok {
		return chatBridgeIdleWait
	}
	store := r.bridgeStore()
	if store == nil {
		return chatBridgeIdleWait
	}
	b, err := store.ChatBridgeByKind(ctx, kind)
	if errors.Is(err, db.ErrChatBridgeNotFound) || (err == nil && !b.Enabled) {
		r.setOff(kind)
		return chatBridgeIdleWait
	}
	if err != nil {
		return r.fail(kind, fmt.Errorf("load configuration: %w", err))
	}
	var cfg map[string]any
	if err := json.Unmarshal(b.Config, &cfg); err != nil {
		return r.fail(kind, fmt.Errorf("configuration is not valid JSON: %w", err))
	}
	if err := tr.Validate(cfg); err != nil {
		return r.fail(kind, err)
	}

	st := r.get(kind)
	sig := configSig(b.Config)
	r.mu.Lock()
	known := st.sig == sig && st.router != nil
	router := st.router
	prevBot := st.status.Bot
	r.mu.Unlock()
	if !known {
		r.setState(kind, "connecting")
		me, err := tr.Identity(ctx, cfg)
		if err != nil {
			return r.fail(kind, err)
		}
		prev := router
		h := r.handlers(kind)
		router = &chatbridge.Router{BotUserName: me.UserName, Commands: h.Commands, Text: h.Text, Callback: h.Callback}
		if prevBot != nil && prevBot.ID == me.ID {
			// Same bot, new settings: chats it already refused stay refused.
			router.KeepRefusals(prev)
		}
		r.mu.Lock()
		st.sig, st.router = sig, router
		st.status.Bot = &me
		r.mu.Unlock()
		log.Printf("%s online as @%s, %d allowed chat(s), %d allowed group user(s)", tag, me.UserName, len(b.AllowedChats), len(b.AllowedUsers))
	}

	pollCtx, cancel := context.WithCancel(ctx)
	r.mu.Lock()
	st.cancel = cancel
	r.mu.Unlock()
	updates, err := tr.Poll(pollCtx, cfg, b.PollOffset)
	r.mu.Lock()
	st.cancel = nil
	r.mu.Unlock()
	cancel()
	if err != nil {
		if ctx.Err() != nil {
			return 0
		}
		if errors.Is(err, context.Canceled) {
			return 0 // Reload interrupted the poll: re-read the row at once
		}
		var ra *chatbridge.RetryAfterError
		if errors.As(err, &ra) {
			r.fail(kind, err)
			// The wait comes from the server. Cap it so a broken or hostile
			// API address cannot park the bridge for hours; polling early
			// only earns another 429 with a fresh retry_after.
			return min(max(ra.After, chatBridgeMinRetry), chatBridgeMaxRetry)
		}
		return r.fail(kind, err)
	}
	now := time.Now()
	r.mu.Lock()
	st.status.State, st.status.LastPollAt, st.retry = "online", &now, 0
	r.mu.Unlock()
	if len(updates) == 0 {
		// A real long poll returns empty only after its window, so this
		// pause costs nothing there; it keeps a self-hosted Bot API that
		// ignores the timeout from spinning the loop.
		return chatBridgeEmptyPollWait
	}

	committedAny := false
	for _, u := range updates {
		// Re-read the bridge before committing and dispatching each update: a
		// member removed, a chat unlisted, a config rotation, or disabling the
		// bridge must stop queued messages in the same batch from running with
		// stale access. Committing per update after reload keeps unprocessed
		// updates uncommitted if a transient reload error occurs.
		fresh, err := store.ChatBridgeByKind(ctx, kind)
		if errors.Is(err, db.ErrChatBridgeNotFound) || (err == nil && !fresh.Enabled) {
			r.setOff(kind)
			log.Printf("%s bridge disabled during batch dispatch, stopping", tag)
			return chatBridgeIdleWait
		}
		if err != nil {
			return r.fail(kind, fmt.Errorf("reload configuration: %w", err))
		}
		if !committedAny && fresh.ConfigVersion != b.ConfigVersion {
			// The configuration was saved while this poll ran (a new token, a
			// new allowlist, or the bridge was disabled). The batch belongs to
			// the old configuration: drop it and start over from the saved row.
			log.Printf("%s configuration changed during a poll, %d update(s) dropped", tag, len(updates))
			return 0
		}
		if configSig(fresh.Config) != sig {
			log.Printf("%s configuration changed during batch dispatch, stopping", tag)
			return 0
		}
		if u.ID < fresh.PollOffset {
			continue
		}
		version := fresh.ConfigVersion
		if !committedAny {
			version = b.ConfigVersion
		}
		wrote, err := store.SetChatBridgeOffset(ctx, kind, version, u.ID+1)
		if err != nil {
			// Acting without a committed cursor would repeat this update on
			// the next poll. Leave it uncommitted and retry after backoff.
			return r.fail(kind, fmt.Errorf("save update cursor: %w", err))
		}
		if !wrote {
			if !committedAny {
				log.Printf("%s configuration changed during a poll, %d update(s) dropped", tag, len(updates))
			} else {
				log.Printf("%s configuration changed during batch dispatch, stopping", tag)
			}
			return 0
		}
		committedAny = true
		r.mu.Lock()
		st.status.LastUpdateAt = &now
		r.mu.Unlock()

		acc := chatbridge.Access{Chats: fresh.AllowedChats, Users: fresh.AllowedUsers}
		if u.CallbackID != "" {
			r.handleCallback(ctx, tr, cfg, router, acc, kind, u)
			continue
		}
		decision, reply := router.Route(ctx, kind, acc, u)
		switch decision {
		case chatbridge.DecisionRefused:
			log.Printf("%s refused chat %s (%q, user %s @%q): not allowed", tag, u.ChatID, u.ChatType, u.UserID, u.UserName)
		case chatbridge.DecisionStale:
			log.Printf("%s dropped a message from chat %s sent %s ago (older than %s)", tag, u.ChatID, now.Sub(u.Date).Round(time.Second), chatbridge.MaxUpdateAge)
		case chatbridge.DecisionHandled:
			// The message text is not logged: it can carry anything the
			// operator typed, including target details.
			log.Printf("%s handled a message in chat %s from user %s", tag, u.ChatID, u.UserID)
		}
		if reply == "" {
			continue
		}
		// Re-check before sending the reply in case the bridge was disabled,
		// reconfigured, or the sender lost access while the command ran.
		freshAfter, err := store.ChatBridgeByKind(ctx, kind)
		if errors.Is(err, db.ErrChatBridgeNotFound) || (err == nil && !freshAfter.Enabled) {
			r.setOff(kind)
			log.Printf("%s bridge disabled before sending reply, stopping", tag)
			return chatBridgeIdleWait
		}
		if err != nil {
			return r.fail(kind, fmt.Errorf("reload configuration: %w", err))
		}
		if configSig(freshAfter.Config) != sig {
			log.Printf("%s configuration changed before sending reply, stopping", tag)
			return 0
		}
		if decision == chatbridge.DecisionHandled {
			reqCheck := chatbridge.Request{ChatID: u.ChatID, ChatType: u.ChatType, UserID: u.UserID}
			if !stillAllowed(freshAfter, reqCheck) {
				log.Printf("%s suppressed reply to chat %s (user %s): access revoked during dispatch", tag, u.ChatID, u.UserID)
				continue
			}
		}
		sendCtx, cancelSend := context.WithTimeout(ctx, chatBridgeSendWait)
		if err := tr.Send(sendCtx, cfg, u.ChatID, reply); err != nil {
			log.Printf("%s reply to chat %s failed: %v", tag, u.ChatID, err)
		}
		cancelSend()
	}
	if !committedAny {
		return chatBridgeEmptyPollWait
	}
	return 0
}

// errChatBridgeGone reports that a message has nowhere to go any more.
var errChatBridgeGone = errors.New("the bridge is off or the chat is no longer allowed")

// openBridge loads an enabled bridge with its transport and configuration,
// for work outside the poll loop. It fails with errChatBridgeGone when the
// bridge is missing or disabled.
func (r *chatBridgeRunner) openBridge(ctx context.Context, kind string) (chatbridge.Transport, map[string]any, *db.ChatBridge, error) {
	store := r.bridgeStore()
	if store == nil {
		return nil, nil, nil, errChatBridgeGone
	}
	tr, ok := r.transport(kind)
	if !ok {
		return nil, nil, nil, errChatBridgeGone
	}
	b, err := store.ChatBridgeByKind(ctx, kind)
	if errors.Is(err, db.ErrChatBridgeNotFound) {
		return nil, nil, nil, errChatBridgeGone
	}
	if err != nil {
		return nil, nil, nil, err
	}
	if !b.Enabled {
		return nil, nil, nil, errChatBridgeGone
	}
	var cfg map[string]any
	if err := json.Unmarshal(b.Config, &cfg); err != nil {
		return nil, nil, nil, fmt.Errorf("configuration is not valid JSON: %w", err)
	}
	if err := tr.Validate(cfg); err != nil {
		return nil, nil, nil, err
	}
	return tr, cfg, b, nil
}

// stillAllowed re-applies the access rule of the Router to a request that
// was authorized earlier: the chat must still be allowed, and in a shared
// chat so must the user.
func stillAllowed(b *db.ChatBridge, req chatbridge.Request) bool {
	if !slices.Contains(b.AllowedChats, req.ChatID) {
		return false
	}
	return req.ChatType == chatbridge.ChatTypePrivate || slices.Contains(b.AllowedUsers, req.UserID)
}

// Deliver sends text to the chat of req outside the poll loop, for an answer
// that arrives after its command returned (a main-agent turn). It re-reads
// the bridge first: if the bridge was disabled, or the chat or the user who
// asked lost access in the meantime, the answer is dropped with
// errChatBridgeGone.
func (r *chatBridgeRunner) Deliver(ctx context.Context, req chatbridge.Request, text string) error {
	tr, cfg, b, err := r.openBridge(ctx, req.Kind)
	if err != nil {
		return err
	}
	if !stillAllowed(b, req) {
		return errChatBridgeGone
	}
	sendCtx, cancel := context.WithTimeout(ctx, chatBridgeSendWait)
	defer cancel()
	return tr.Send(sendCtx, cfg, req.ChatID, text)
}

// handleCallback routes a button press, answers it (which also stops the
// spinner on the button) and applies the edit the handler asked for.
func (r *chatBridgeRunner) handleCallback(ctx context.Context, tr chatbridge.Transport, cfg map[string]any, router *chatbridge.Router, acc chatbridge.Access, kind string, u chatbridge.Update) {
	tag := chatBridgeLogTag(kind)
	decision, reply := router.RouteCallback(ctx, kind, acc, u)
	if decision == chatbridge.DecisionRefused {
		log.Printf("%s refused a button press in chat %s (%q, user %s @%q): not allowed", tag, u.ChatID, u.ChatType, u.UserID, u.UserName)
	}
	sendCtx, cancel := context.WithTimeout(ctx, chatBridgeSendWait)
	defer cancel()
	if err := tr.AnswerCallback(sendCtx, cfg, u.CallbackID, reply.Toast); err != nil {
		log.Printf("%s answer to a button press in chat %s failed: %v", tag, u.ChatID, err)
	}
	if reply.Edit != "" && u.MessageID != "" {
		if err := tr.EditText(sendCtx, cfg, u.ChatID, u.MessageID, reply.Edit); err != nil {
			log.Printf("%s edit of message %s in chat %s failed: %v", tag, u.MessageID, u.ChatID, err)
		}
	}
}

func (r *chatBridgeRunner) setOff(kind string) {
	st := r.get(kind)
	r.mu.Lock()
	defer r.mu.Unlock()
	st.status = chatBridgeStatus{State: "off"}
	st.sig, st.router, st.retry = "", nil, 0
}

func (r *chatBridgeRunner) setState(kind, state string) {
	st := r.get(kind)
	r.mu.Lock()
	st.status.State = state
	r.mu.Unlock()
}

// fail records an error and returns the backoff before the next round:
// doubling from chatBridgeMinRetry up to chatBridgeMaxRetry, reset by the
// next successful poll or a Reload.
func (r *chatBridgeRunner) fail(kind string, err error) time.Duration {
	st := r.get(kind)
	now := time.Now()
	r.mu.Lock()
	first := st.status.LastError != err.Error()
	st.status.State = "error"
	st.status.LastError = err.Error()
	st.status.LastErrorAt = &now
	if st.retry == 0 {
		st.retry = chatBridgeMinRetry
	} else if st.retry < chatBridgeMaxRetry {
		st.retry *= 2
		if st.retry > chatBridgeMaxRetry {
			st.retry = chatBridgeMaxRetry
		}
	}
	wait := st.retry
	r.mu.Unlock()
	if first {
		// Log a changed error once rather than on every retry.
		log.Printf("%s %v (retrying in %s)", chatBridgeLogTag(kind), err, wait)
	}
	return wait
}

func configSig(cfg []byte) string {
	sum := sha256.Sum256(cfg)
	return hex.EncodeToString(sum[:8])
}

// chatBridgeLogTag is the log prefix of a bridge: [tgbot] for Telegram as
// issue #5 proposes, [chatbridge:<kind>] for later transports.
func chatBridgeLogTag(kind string) string {
	if kind == chatbridge.KindTelegram {
		return "[tgbot]"
	}
	return "[chatbridge:" + kind + "]"
}
