package server

import (
	"context"
	"encoding/json"
	"log"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/artex/scopeguard"
)

// scopeAsks are the refused hosts a person may still approve. An allow rule marks
// them: the program lists a pattern such as api-*.example.com, which no scope row
// can express. The refusal opens the request. The command of a hunt does not wait for
// it; a retest has nothing else to do and waits as it does for the target gate.
type scopeAsks struct{ open sync.Map } // owner and host: *scopeAsk

type scopeAsk struct {
	id     int64 // the request
	port   int
	waited atomic.Bool // once is enough
}

func askKey(o scopeguard.Owner, host string) string { return o.ID() + " " + strings.ToLower(host) }

// retestScope is what the requests of the retest o are bound to; false: no retest runs
// there, or its target gate is off.
func (s *Server) retestScope(o scopeguard.Owner) (intercept.TargetScope, bool) {
	r, err := s.m.PG().FindingRetestForConversation(context.Background(), o.ConversationID)
	if err != nil || r == nil || r.Status != "running" {
		return intercept.TargetScope{}, false
	}
	c, err := s.m.PG().GetConversation(o.ConversationID)
	if err != nil || c == nil || !c.TargetGate {
		return intercept.TargetScope{}, false
	}
	return intercept.TargetScope{ConversationID: c.ID, Enabled: func() bool { return true }}, true
}

// askForHost opens the approval request for a refused host that an allow rule
// covers and no block rule excludes.
func (s *Server) askForHost(a *scopeAsks, o scopeguard.Owner, r scopeguard.Refusal) {
	hunt := s.huntOf(o)
	if hunt <= 0 || r.Background || r.Port <= 0 {
		return
	}
	if _, err := netip.ParseAddr(r.Host); err == nil {
		return
	}
	id := strconv.FormatInt(hunt, 10)
	var scope intercept.TargetScope
	if o.ConversationID > 0 {
		var ok bool
		if scope, ok = s.retestScope(o); !ok {
			return
		}
	} else {
		t, ok := s.m.Task(id)
		if !ok || !t.targetGate.Load() {
			return
		}
		scope = t.targetScope(0)
		scope.Turbo = nil // the guard takes a person's approval only
	}
	_, rules, err := readTaskScope(s.m.PG(), s.m.dir, id, false)
	if err != nil {
		log.Printf("[scope] read the rules of task %s: %v", id, err)
		return
	}
	host := []string{strings.ToLower(strings.TrimSuffix(r.Host, "."))}
	urls := []string{"http://" + host[0] + "/", "https://" + host[0] + "/"}
	if _, _, allowed := db.MatchAssetInterceptRules(rules.allow, host, nil, nil); !allowed {
		return
	}
	if _, _, blocked := db.MatchAssetInterceptRules(rules.block, host, nil, urls); blocked {
		return
	}
	input, _ := json.Marshal(map[string]any{"host": host[0], "port": r.Port})
	res := s.m.interceptor.RequestTargets(context.Background(), scope, "scope_guard", input,
		[]intercept.TargetRequest{{Host: host[0], Port: r.Port, Kind: intercept.TargetDomain, Reason: "no_pin"}}, nil)
	if res.Code != intercept.TargetApprovalPending {
		return
	}
	a.open.Store(askKey(o, host[0]), &scopeAsk{id: res.PendingID, port: r.Port})
	if o.ConversationID > 0 {
		if _, ok := s.retestScope(o); !ok { // it ended meanwhile and has closed its requests
			if err := s.m.PG().CloseRetestRequests(o.ConversationID); err != nil {
				log.Printf("[scope] %s: close the request of an ended retest: %v", o.ID(), err)
			}
		}
	}
}

// await waits for the operator's decision on the hosts a retest asked for.
func (s *Server) await(ctx context.Context, a *scopeAsks, o scopeguard.Owner, rs []scopeguard.Refusal) (approved, open []string, final []scopeguard.Refusal) {
	end := time.Now().Add(intercept.DefaultTargetWaitBound)
	seen := map[*scopeAsk]bool{}
	for _, r := range rs {
		v, ok := a.open.Load(askKey(o, r.Host))
		if !ok {
			final = append(final, r)
			continue
		}
		ask := v.(*scopeAsk)
		if seen[ask] {
			continue
		}
		seen[ask] = true
		bound := time.Until(end)
		if ask.waited.Swap(true) {
			bound = 0
		}
		scope := intercept.TargetScope{ConversationID: o.ConversationID, WaitBound: bound}
		switch s.m.interceptor.AwaitTargetRequest(ctx, scope, ask.id) {
		case "allowed":
			approved = append(approved, net.JoinHostPort(r.Host, strconv.Itoa(ask.port)))
			a.open.Delete(askKey(o, r.Host)) // what is refused from now on was not asked for
		case "":
			open = append(open, r.Host)
		default:
			final = append(final, r)
		}
	}
	return approved, open, final
}

// refusals is what an agent reads about the hosts refused to its command.
func (s *Server) refusals(ctx context.Context, a *scopeAsks, o scopeguard.Owner, rs []scopeguard.Refusal) string {
	if o.ConversationID <= 0 {
		return a.note(o, rs)
	}
	approved, open, final := s.await(ctx, a, o, rs)
	out := refusalNote(final)
	if len(approved) > 0 {
		out += "\n[Scope guard] Nothing was sent to " + strings.Join(approved, ", ") + ", but the operator has approved it now. Run the command again."
	}
	if len(open) > 0 {
		out += "\n[Scope guard] Nothing was sent to " + strings.Join(open, ", ") + ". The operator was asked to approve it and has not decided. Go on without it."
	}
	return out
}

// note is refusalNote, with the hosts a person was asked about apart: those are
// not refused for good.
func (a *scopeAsks) note(o scopeguard.Owner, rs []scopeguard.Refusal) string {
	var final []scopeguard.Refusal
	var asked []string
	for _, r := range rs {
		if _, ok := a.open.Load(askKey(o, r.Host)); ok {
			asked = append(asked, r.Host)
		} else {
			final = append(final, r)
		}
	}
	out := refusalNote(final)
	if len(asked) > 0 {
		out += "\n[Scope guard] Nothing was sent to " + strings.Join(asked, ", ") +
			". The operator was asked to approve it. Go on with other work and try once more later; if it is still refused then, leave it."
	}
	return out
}
