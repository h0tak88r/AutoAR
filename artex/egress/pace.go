package egress

import (
	"context"
	"encoding/base64"
	"fmt"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// Bash commands reach targets through the recording proxy, outside the clients
// this package governs. With traffic capture on, the proxy URL in their
// environment carries a marker userinfo (MarkProxyURL). The proxy paces each
// request of a marked client connection with Wait, and leaves unmarked
// connections alone: WebFetch, the http custom tools and the enrich probe use
// the plain proxy URL and are already paced by their governor, so no request
// is paced twice. Best effort, not a security boundary: a command that ignores
// the proxy, or drops the marker, is not paced.

// PaceUser is the user and password of the marker userinfo.
const PaceUser = "artex-pace"

// MarkProxyURL returns raw with the marker userinfo. raw is returned unchanged
// when it does not parse or already carries a userinfo.
func MarkProxyURL(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.User != nil {
		return raw
	}
	u.User = url.UserPassword(PaceUser, PaceUser)
	return u.String()
}

// OwnerUser marks the proxy URL of a WebFetch with the hunt or chat it runs for: the
// recording proxy then puts on its requests what the program demands (OwnerProxyURL).
const OwnerUser = "artex-owner"

// taskUser is traffic.TaskMarkerUser. Its password is "<task id>.<signature>".
const taskUser = "artex-task"

// panelUser is traffic.PanelMarkerUser. Its password is a signature.
const panelUser = "artex-panel"

// OwnerProxyURL returns the recording proxy's URL raw with the hunt or chat that uses
// it. A URL that carries the signed mark of a task keeps it, so that the exchange is
// recorded for the task too. The signature of a panel URL stays behind the owner: the
// recording proxy lets nobody in without one. raw is returned unchanged when neither is known.
func OwnerProxyURL(raw, taskID string, conversationID int64) string {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return raw
	}
	var owner, panel string
	switch signed, _ := u.User.Password(); {
	case u.User.Username() == taskUser:
		owner = signed
	case u.User.Username() == panelUser:
		panel = "." + signed
	case u.User != nil:
		return raw
	}
	switch {
	case owner != "":
	case taskID != "":
		owner = "task-" + taskID
	case conversationID > 0:
		owner = "chat-" + strconv.FormatInt(conversationID, 10)
	}
	if owner == "" {
		return raw
	}
	u.User = url.UserPassword(OwnerUser, owner+panel)
	return u.String()
}

// OwnerOf is the owner in the credentials of an OwnerProxyURL, or "".
func OwnerOf(proxyAuthorization string) string {
	if user, owner := markerOf(proxyAuthorization); user == OwnerUser {
		return owner
	}
	return ""
}

// ParseOwner splits what OwnerOf returned.
func ParseOwner(owner string) (taskID string, conversationID int64) {
	if raw, ok := strings.CutPrefix(owner, "chat-"); ok {
		raw, _, _ = strings.Cut(raw, ".") // the signature
		conversationID, _ = strconv.ParseInt(raw, 10, 64)
		return "", conversationID
	}
	taskID, _, _ = strings.Cut(strings.TrimPrefix(owner, "task-"), ".")
	// The signed mark of a retest names its chat, which leads to the hunt of the finding.
	if raw, ok := strings.CutPrefix(taskID, "retest-"); ok {
		conversationID, _ = strconv.ParseInt(raw, 10, 64)
		return "", conversationID
	}
	return taskID, 0
}

// IsPaceMarker reports whether a Proxy-Authorization value is Basic
// credentials for PaceUser.
func IsPaceMarker(proxyAuthorization string) bool {
	user, _ := markerOf(proxyAuthorization)
	return user == PaceUser
}

func markerOf(proxyAuthorization string) (user, pass string) {
	scheme, enc, ok := strings.Cut(strings.TrimSpace(proxyAuthorization), " ")
	if !ok || !strings.EqualFold(scheme, "Basic") {
		return "", ""
	}
	dec, err := base64.StdEncoding.DecodeString(strings.TrimSpace(enc))
	if err != nil {
		return "", ""
	}
	user, pass, _ = strings.Cut(string(dec), ":")
	return user, pass
}

// Wait paces one request to hostKey under the current profile. See
// Governor.Wait.
func Wait(ctx context.Context, hostKey string) error { return Current().Wait(ctx, hostKey) }

// Wait takes a token of the host's bucket plus the jitter, as a governed request
// does, and counts the request in the host's noise counter. It takes no
// in-flight slot, and nothing is cached, coalesced or retried. Off, it returns
// at once and counts nothing. An error means ctx ended first; the request is
// counted either way, since the caller sends it regardless.
func (g *Governor) Wait(ctx context.Context, hostKey string) error {
	if g.off() {
		return nil
	}
	h := g.host(hostKey)
	wait, _, _ := g.reserve(h)
	err := sleep(ctx, wait+g.jitter())
	g.mu.Lock()
	h.sent++
	g.mu.Unlock()
	g.put(h)
	return err
}

// WaitWithin is Wait on the current governor for a sender that must keep the
// rate. See Governor.WaitWithin.
func WaitWithin(ctx context.Context, hostKey string, limit time.Duration) error {
	return Current().WaitWithin(ctx, hostKey, limit)
}

// WaitWithin is Wait for a sender that sends nothing when it returns an error.
// It fails at once when the turn is further away than limit, and hands its turn on
// when ctx ends first: requests that are never sent use up no rate.
func (g *Governor) WaitWithin(ctx context.Context, hostKey string, limit time.Duration) error {
	if g.off() {
		return nil
	}
	h := g.host(hostKey)
	end := time.Now().Add(limit)
	wait, turn, n := g.reserveFreed(h)
	for {
		if wait > 0 {
			if wait > time.Until(end) {
				g.giveUp(h, turn, n)
				return fmt.Errorf("rate limit: too many requests to %s are waiting already. This hunt sends at most %g per second to one host; use fewer threads and a lower rate", hostKey, g.p.RPS)
			}
			wait += g.jitter() // not in a burst: the requests of a race test arrive together
		}
		if err := sleep(ctx, wait); err != nil {
			g.giveUp(h, turn, n)
			return err
		}
		// Another response may have paused the host during the wait.
		g.mu.Lock()
		if wait = h.untilTurn(turn); wait <= 0 {
			h.sent++
			g.mu.Unlock()
			return nil
		}
		g.mu.Unlock()
	}
}

// reserveFreed is reserve, but takes the first turn to come that was given up, if any.
func (g *Governor) reserveFreed(h *hostState) (wait time.Duration, turn time.Time, n int) {
	g.mu.Lock()
	for k, t := range h.freed {
		if time.Until(t.Add(h.paused)) <= 0 {
			delete(h.freed, k)
		} else if n == 0 || k < n {
			n = k
		}
	}
	if n == 0 {
		g.mu.Unlock()
		return g.reserve(h)
	}
	defer g.mu.Unlock()
	turn = h.freed[n]
	delete(h.freed, n)
	return h.untilTurn(turn), turn, n
}

// giveUp frees the turn of a request that is not sent. The token goes back when no
// later request has its turn after this one, which would then share it with a new one.
func (g *Governor) giveUp(h *hostState, turn time.Time, n int) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if h.freed == nil {
		h.freed = map[int]time.Time{}
	}
	h.freed[n] = turn
	for {
		if _, last := h.freed[h.reserved]; !last {
			return
		}
		delete(h.freed, h.reserved)
		h.reserved--
		h.tokens++
	}
}
