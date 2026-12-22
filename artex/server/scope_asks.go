package server

import (
	"context"
	"encoding/json"
	"log"
	"net/netip"
	"strconv"
	"strings"
	"sync"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/artex/scopeguard"
)

// scopeAsks are the refused hosts a person may still approve. An allow rule marks
// them: the program lists a pattern such as api-*.example.com, which no scope row
// can express. The refusal opens the request and the command does not wait for it.
type scopeAsks struct{ open sync.Map } // owner and host

func askKey(o scopeguard.Owner, host string) string {
	return strconv.FormatInt(o.TaskID, 10) + " " + strings.ToLower(host)
}

// askForHost opens the approval request for a refused host that an allow rule
// covers and no block rule excludes.
func (s *Server) askForHost(a *scopeAsks, o scopeguard.Owner, r scopeguard.Refusal) {
	if o.TaskID <= 0 || r.Background || r.Port <= 0 {
		return
	}
	if _, err := netip.ParseAddr(r.Host); err == nil {
		return
	}
	id := strconv.FormatInt(o.TaskID, 10)
	t, ok := s.m.Task(id)
	if !ok || !t.targetGate.Load() {
		return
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
	scope := t.targetScope(0)
	scope.Turbo = nil // the guard takes a person's approval only
	res := s.m.interceptor.RequestTargets(context.Background(), scope, "scope_guard", input,
		[]intercept.TargetRequest{{Host: host[0], Port: r.Port, Kind: intercept.TargetDomain, Reason: "no_pin"}}, nil)
	if res.Code == intercept.TargetApprovalPending {
		a.open.Store(askKey(o, host[0]), true)
	}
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
