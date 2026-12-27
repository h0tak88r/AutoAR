package server

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net/http"
	"strconv"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/intercept"
)

// A hunt whose person lets new hosts open by themselves asks for them as any other, and the
// request is allowed at once (intercept.OpenAutomatically). What no click opens stays closed,
// and a host that a person closed again waits for a click.

// openedAlone is what the agents read about a host that nobody has looked at.
const openedAlone = "It was opened automatically, as the operator chose for this hunt, and nobody has looked at it. Test it only when it belongs to the program's own application. Leave the services of other companies untouched."

var errNothingClosed = errors.New("the scope guard is off, so a hunt asks for no hosts and none can open by itself")

// mayOpenHosts reports whether the caller may let the new hosts of a hunt open by themselves:
// whoever may open one with a click.
func (s *Server) mayOpenHosts(r *http.Request) error {
	if !s.m.interceptor.ScopeGuarded() {
		return errNothingClosed
	}
	return s.mayApproveTool(r, intercept.HostAskTool)
}

func openHostsStatus(err error) int {
	if errors.Is(err, errNothingClosed) {
		return http.StatusConflict
	}
	return approveStatus(err)
}

// switchOpensHosts is the switch on the page of a hunt. The hosts that wait for a click open
// with it.
func (s *Server) switchOpensHosts(w http.ResponseWriter, r *http.Request, t *Task, on bool) bool {
	if on {
		if err := s.mayOpenHosts(r); err != nil {
			writeErr(w, openHostsStatus(err), err.Error())
			return false
		}
	}
	id, err := strconv.ParseInt(t.ID, 10, 64)
	if err == nil {
		err = s.m.PG().SetOpensHosts(r.Context(), id, on, s.approver(r), clientIP(r, s.trustedProxies))
	}
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return false
	}
	if !on {
		return true
	}
	ctx := context.WithoutCancel(r.Context())
	asks, err := s.m.PG().HostAsks(ctx, id)
	if err != nil {
		log.Printf("[task] #%s the hosts it waits for: %v", t.ID, err)
	}
	for _, a := range asks {
		if !a.Open {
			continue
		}
		switch opened, err := s.openAlone(ctx, t, a.Host); {
		case opened:
			t.NotifyApproval(fmt.Sprintf("target request #%d for %s was allowed: %s", a.ID, a.Host, openedAlone))
		case err != nil: // the hunt waits for a word about it
			t.NotifyApproval(fmt.Sprintf("target request #%d for %s was closed and the host did not open: %s", a.ID, a.Host, whyNotOpened(err)))
		}
	}
	return true
}

// opensHosts are the hunts whose new hosts open by themselves, for the answers of the API.
func (s *Server) opensHosts(ctx context.Context) map[string]bool {
	on, err := s.m.PG().OpensHosts(ctx)
	if err != nil {
		log.Printf("[tasks] which hunts open new hosts by themselves: %v", err)
	}
	return on
}

// openAlone opens host for the hunt when it lets new hosts do that and its request waits. Any
// other request stays with the person, and so does one that failed for now. err is why the
// host does not open at all.
func (s *Server) openAlone(ctx context.Context, t *Task, host string) (opened bool, err error) {
	if !s.opensHosts(ctx)[t.ID] {
		return false, nil
	}
	h, err := s.hostsNow(ctx, t)
	if err != nil {
		log.Printf("[task] #%s: %s was not opened by itself: %v", t.ID, host, err)
		return false, nil
	}
	ask := h.asks[host]
	if !ask.Open || ask.Tool != intercept.HostAskTool || ask.Closed || h.shut(host) != "" {
		return false, nil
	}
	err = s.m.interceptor.OpenAutomatically(ask.ID)
	switch {
	case err == nil:
		log.Printf("[task] #%s: %s opened by itself", t.ID, host)
		return true, nil
	case errors.Is(err, intercept.ErrTargetAddressBlocked), errors.Is(err, db.ErrTargetPinEmpty) && errors.Is(err, intercept.ErrAlreadyDecided):
		return false, err // the request is closed with it
	case !errors.Is(err, db.ErrNotAutomatic) && !errors.Is(err, intercept.ErrAlreadyDecided):
		log.Printf("[task] #%s: %s was not opened by itself: %v", t.ID, host, err)
	}
	return false, nil
}

// waitsForNobody reports whether a request for host opens at once in the hunt, so that it does
// not count among those that fill a person's page.
func (h huntHosts) waitsForNobody(host string) bool { return h.alone && !h.asks[host].Closed }
