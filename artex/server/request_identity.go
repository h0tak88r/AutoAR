package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"strconv"
	"sync"

	"github.com/Autumn-27/artex/egress"
	"github.com/Autumn-27/artex/intercept"
)

// A bounty program can demand that every request carries a header or a User-Agent
// of its own, and name a rate for all of them together. AutoAR reads that from the
// policy and sends it with the hunt; here it is put on each request, so no agent has
// to remember it for each command, browser page and tool.

type requestIdentity struct {
	intercept.Identity
	window *egress.Window // nil: the program names no rate
}

// requestIdentities are the identities of the hunts that sent a request. One never
// changes after its hunt is created.
type requestIdentities struct {
	mu sync.Mutex
	of map[int64]*requestIdentity
}

func (s *Server) requestIdentity(taskID int64) (*requestIdentity, error) {
	c := &s.identities
	c.mu.Lock()
	defer c.mu.Unlock()
	if id := c.of[taskID]; id != nil {
		return id, nil
	}
	raw, err := s.m.PG().TaskIdentity(taskID)
	if err != nil {
		return nil, err
	}
	id := &requestIdentity{}
	if err := json.Unmarshal(raw, &id.Identity); err != nil {
		return nil, err
	}
	if id.PerSecond > 0 {
		id.window = egress.NewWindow(id.PerSecond)
	}
	if c.of == nil {
		c.of = map[int64]*requestIdentity{}
	}
	c.of[taskID] = id
	return id, nil
}

// identify is the hook of intercept.Identify. A chat that retests a finding sends for
// the hunt that found it; any other chat has no program.
func (s *Server) identify(ctx context.Context, task string, conversationID int64, h http.Header) error {
	id, err := strconv.ParseInt(task, 10, 64)
	if err != nil || id <= 0 {
		if conversationID <= 0 {
			return nil
		}
		if id, err = s.m.PG().RetestSourceTask(conversationID); err == nil && id <= 0 {
			return nil
		}
	}
	var is *requestIdentity
	if err == nil {
		is, err = s.requestIdentity(id)
	}
	if err != nil {
		log.Printf("[identity] hunt %s, chat %d: %v", task, conversationID, err)
		return errors.New("not sent: what the program demands of every request could not be read. Try again")
	}
	is.Apply(h)
	if is.window == nil {
		return nil
	}
	return is.window.Wait(ctx, guardPaceLimit)
}

// identityForStore checks the identity of a create request and encodes it.
func identityForStore(id *intercept.Identity) ([]byte, error) {
	if id == nil {
		return nil, nil
	}
	if err := id.Check(); err != nil {
		return nil, fmt.Errorf("invalid identity: %w", err)
	}
	return json.Marshal(id)
}
