package server

import (
	"context"
	"encoding/json"
	"log"
	"net/http"
	"strconv"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/artex/scopeguard"
	actool "github.com/Autumn-27/norma/tool"
)

// A retest is a chat. What it needs of the hunt that found the bug, it takes from
// that hunt: its test accounts and sign-ins and its turns with them here, its scope
// and records in scopeguard.go.

// retestedHunt is the tools on the hunt whose finding the chat of ctx tests again,
// nil for any other chat and when that hunt is gone.
func (s *Server) retestedHunt(ctx context.Context) (*agent.ToolSet, error) {
	id, err := s.m.pg.RetestSourceTask(intercept.ConvIDFromContext(ctx))
	if err != nil || id == 0 {
		return nil, err
	}
	t, ok := s.m.Task(strconv.FormatInt(id, 10))
	if !ok || t.Store == nil {
		return nil, nil
	}
	ts := agent.NewToolSet(t.Store, db.FindingRetestAgentKey)
	ts.SetTaskID(id)
	return ts, nil
}

// addRetestAccounts lets the account tools of a worker work in a retest too, on the
// accounts of its hunt.
func (s *Server) addRetestAccounts(reg map[string]actool.CoreTool) {
	for _, pick := range []func(*agent.ToolSet) actool.CoreTool{(*agent.ToolSet).SaveTaskCredentialTool, (*agent.ToolSet).ListTaskCredentialsTool} {
		t := pick(agent.NewToolSet(nil, ""))
		reg[t.Name()] = wrTool(t.Name(), t.Description(), t.InputSchema(), func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			hunt, err := s.retestedHunt(ctx)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if hunt == nil {
				return actool.Errorf(t.Name() + ": there is no hunt here. Only a retest has test accounts, those of the hunt that found the bug, as long as that hunt exists"), nil
			}
			return pick(hunt).Call(ctx, in, nil)
		})
	}
}

// retestAccounts is the test accounts for the first message of a retest. A worker
// reads them there too: the answer of a tool is kept in the activity, passwords and all.
func (s *Server) retestAccounts(ctx context.Context) string {
	hunt, err := s.retestedHunt(ctx)
	if err != nil {
		log.Printf("[autoar] the accounts for the retest of chat %d could not be read: %v", intercept.ConvIDFromContext(ctx), err)
	}
	if hunt == nil {
		return ""
	}
	return hunt.TaskCredentialsMessage()
}

// retestTurns lets a retest take turns with the workers of its hunt when it changes
// something with their test accounts: those that about, the finding, names, or else all.
// The function it returns ends its turns.
func (s *Server) retestTurns(ctx context.Context, conversationID int64, about string) (context.Context, func()) {
	sg := s.engine.statefulGuardForTask()
	if sg == nil || !intercept.HuntLeases() {
		return ctx, func() {}
	}
	hunt := s.huntOf(scopeguard.Owner{ConversationID: conversationID})
	if hunt == 0 {
		return ctx, func() {}
	}
	id := strconv.FormatInt(hunt, 10)
	ctx, stop := context.WithCancel(ctx)
	ctx = intercept.WithRetestActor(intercept.WithStatefulGuard(ctx, sg), id, conversationID)
	ctx = s.engine.withHuntAccounts(ctx, id, about)
	return ctx, func() {
		stop() // first, so that no call left behind takes a turn again
		intercept.ReleaseTurns(ctx)
	}
}

// chatMasker is secretMasker for the messages of a chat. A retest works with the
// accounts of its hunt, so they are hidden as in that hunt.
func (s *Server) chatMasker(r *http.Request, conversationID int64) *textMasker {
	if !isMember(r) {
		return nil
	}
	id, err := s.m.PG().RetestSourceTask(conversationID)
	if err != nil {
		log.Printf("[autoar] the hunt chat %d belongs to could not be read, hiding its texts from a member: %v", conversationID, err)
		return &textMasker{}
	}
	return s.secretMasker(r, strconv.FormatInt(id, 10))
}

// huntOfRequest is the hunt whose accounts an approval request can quote: its own, or
// for a retest the one that found the bug.
func (s *Server) huntOfRequest(taskID *string, conversationID *int64) string {
	if taskID == nil && conversationID != nil {
		if id, err := s.m.PG().RetestSourceTask(*conversationID); err == nil && id > 0 {
			return strconv.FormatInt(id, 10)
		}
	}
	return optionalTask(taskID)
}
