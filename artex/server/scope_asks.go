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

	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/artex/scopeguard"
)

// scopeAsks are the refused hosts a person may still approve. An allow rule marks
// them: the program lists a pattern such as api-*.example.com, which no scope row
// can express. The refusal opens the request. The command of a hunt does not wait for
// it; a retest has nothing else to do and waits as it does for the target gate.
type scopeAsks struct {
	open sync.Map   // owner and host: *scopeAsk
	mu   sync.Mutex // one host is asked for at a time, so that maxHostAsks holds
}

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
	id, port := strconv.FormatInt(hunt, 10), r.Port
	var scope intercept.TargetScope
	var t *Task
	if o.ConversationID > 0 {
		var ok bool
		if scope, ok = s.retestScope(o); !ok {
			return
		}
	} else {
		var ok bool
		if t, ok = s.m.Task(id); !ok {
			return
		}
		scope, port = t.hostScope(), 0 // one click opens it as the program lists it: every port
	}
	host := strings.ToLower(strings.TrimSuffix(r.Host, "."))
	allowed, blocked, err := s.ruleCovers(id, host)
	if err != nil {
		log.Printf("[scope] read the rules of task %s: %v", id, err)
		return
	}
	if !allowed || blocked {
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if o.TaskID > 0 {
		asks, err := s.m.PG().HostAsks(context.Background(), hunt)
		if err != nil {
			log.Printf("[scope] read what %s asked for: %v", o.ID(), err)
			return
		}
		open := 0
		for _, ask := range asks {
			switch {
			case ask.Host == host && ask.Open:
				a.open.Store(askKey(o, host), &scopeAsk{id: ask.ID})
				return
			case ask.Host == host && ask.Denied:
				return // a person said no for this hunt
			case ask.Open:
				open++
			}
		}
		if open >= maxHostAsks && !s.opensHosts(context.Background())[id] {
			return
		}
	}
	if p, err := s.scopeOf(scopeguard.Owner{TaskID: hunt}, s.neverAddrs()); err == nil && s.deadHost(context.Background(), p, hunt, host) != "" {
		return // no click could open it
	}
	listed, _ := s.listsHost(id, host)
	input, _ := json.Marshal(intercept.HostAsk{Host: host, Reason: "The hunt tried to reach it.", Listed: listed})
	res := s.m.interceptor.RequestTargets(context.Background(), scope, intercept.HostAskTool, input,
		[]intercept.TargetRequest{{Host: host, Port: port, Kind: intercept.TargetDomain, Reason: "no_pin"}}, nil)
	if res.Code != intercept.TargetApprovalPending {
		return
	}
	a.open.Store(askKey(o, host), &scopeAsk{id: res.PendingID, port: port})
	if t != nil {
		_, _ = s.openAlone(context.Background(), t, host) // else it waits for a click
	}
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
func (s *Server) refusals(ctx context.Context, a *scopeAsks, never []netip.Prefix, o scopeguard.Owner, rs []scopeguard.Refusal) string {
	if o.ConversationID <= 0 {
		return s.huntRefusals(ctx, a, never, o, rs)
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
