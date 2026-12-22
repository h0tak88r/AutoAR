package intercept

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"strings"
	"sync/atomic"
)

// Identity is what every request of a hunt carries because its program demands
// it, and how many requests a second the program allows for the whole hunt.
type Identity struct {
	Headers   []IdentityHeader `json:"headers,omitempty"`
	UserAgent string           `json:"user_agent,omitempty"` // added to the one the client sends
	PerSecond float64          `json:"per_second,omitempty"` // 0 = the program names no rate
}

type IdentityHeader struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

const identityHeadersMax = 8

var (
	identityName  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$`)
	identityValue = regexp.MustCompile(`^[\x21-\x7e](?:[\x20-\x7e]{0,198}[\x21-\x7e])?$`)
	// identityNever are headers that change what a request is or who sends it.
	identityNever = regexp.MustCompile(`(?i)^(?:host|content-.*|transfer-encoding|connection|upgrade|te|trailer|expect|proxy-.*|authorization|cookie|user-agent)$`)
)

// Check refuses what cannot stand on a request.
func (id Identity) Check() error {
	if len(id.Headers) > identityHeadersMax {
		return fmt.Errorf("at most %d headers", identityHeadersMax)
	}
	for _, h := range id.Headers {
		if !identityName.MatchString(h.Name) || identityNever.MatchString(h.Name) {
			return fmt.Errorf("%q cannot be a header every request carries", h.Name)
		}
		if !identityValue.MatchString(h.Value) {
			return fmt.Errorf("the value of %s is not valid", h.Name)
		}
	}
	if id.UserAgent != "" && !identityValue.MatchString(id.UserAgent) {
		return errors.New("the User-Agent is not valid")
	}
	if id.PerSecond < 0 || id.PerSecond > 1000 {
		return errors.New("per_second must be between 0 and 1000")
	}
	return nil
}

// Apply writes the identity on a request's headers. A value the client sent for one
// of them is replaced: agents invent such values.
func (id Identity) Apply(h http.Header) {
	for _, e := range id.Headers {
		h.Set(e.Name, e.Value)
	}
	if ua := h.Get("User-Agent"); id.UserAgent != "" && !strings.Contains(ua, id.UserAgent) {
		h.Set("User-Agent", strings.TrimSpace(ua+" "+id.UserAgent))
	}
}

// identify is the hook that knows the identities, see SetIdentify.
var identify atomic.Pointer[func(ctx context.Context, taskID string, conversationID int64, h http.Header) error]

// SetIdentify installs the function that puts a hunt's identity on the headers of
// one request and waits for the hunt's turn. nil removes it.
func SetIdentify(f func(ctx context.Context, taskID string, conversationID int64, h http.Header) error) {
	if f == nil {
		identify.Store(nil)
		return
	}
	identify.Store(&f)
}

// requestCheck is the hook that knows what a hunt may not send, see SetRequestCheck.
var requestCheck atomic.Pointer[func(taskID string, conversationID int64, r *http.Request) error]

// SetRequestCheck installs the function that holds the engine's own requests to what the
// scope guard asks of a command's. nil removes it.
func SetRequestCheck(f func(taskID string, conversationID int64, r *http.Request) error) {
	if f == nil {
		requestCheck.Store(nil)
		return
	}
	requestCheck.Store(&f)
}

// Identify is called once for every request that is sent to a target for a hunt or
// chat, before it goes out. An error means: do not send it.
func Identify(ctx context.Context, taskID string, conversationID int64, h http.Header) error {
	f := identify.Load()
	if f == nil || taskID == "" && conversationID <= 0 {
		return nil
	}
	return (*f)(ctx, taskID, conversationID, h)
}

// checkRequest asks the function of SetRequestCheck about a request the engine itself
// sends. Its context names the hunt or chat.
func checkRequest(req *http.Request) error {
	scope, _ := TargetScopeFromContext(req.Context())
	f := requestCheck.Load()
	if f == nil || scope.TaskID == "" && scope.ConversationID <= 0 {
		return nil
	}
	return (*f)(scope.TaskID, scope.ConversationID, req)
}

// IdentifyRequest is Identify for a request the engine itself sends to a target, after
// checkRequest. RedirectCheck asks for the addresses a target sends it on to.
func IdentifyRequest(req *http.Request) error {
	if err := checkRequest(req); err != nil {
		return err
	}
	scope, _ := TargetScopeFromContext(req.Context())
	return Identify(req.Context(), scope.TaskID, scope.ConversationID, req.Header)
}
