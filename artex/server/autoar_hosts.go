package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/artex/sandbox"
	"github.com/Autumn-27/artex/scopeguard"
)

// A host that the scope of a hunt does not list, and the one click that opens it. An agent
// asks with ARTEX's tool network_access. The request is the one of the target gate, for
// every port of the host and for this hunt only, and Turbo never approves it
// (intercept.RequestTargets). The hunt goes on meanwhile, and its planner hears what the
// person decided (wireTargetDecisions). No tool call waits for it, so the hunt asks in the
// same way when its target gate is off.

// maxHostAsks is how many hosts of one hunt may wait for a person at a time, so that a
// sweep does not fill the page.
const maxHostAsks = 5

// What network_access answers, in the words of its description, and one more.
const (
	hostInScope  = "in_scope"
	hostPending  = "approval_pending"
	hostDenied   = "denied"
	hostNotAsked = "not_requested"
)

// huntWords is huntRefusals for the browsers of the runs, once the guard is on.
var huntWords atomic.Pointer[func(scopeguard.Owner, []scopeguard.Refusal) string]

// huntHosts is what decides whether a hunt may ask for a host.
type huntHosts struct {
	policy *sandbox.EgressPolicy
	autoar string // AutoAR's own public name, whose /mcp starts and approves hunts
	asks   map[string]db.HostAsk
	open   int
	alone  bool // new hosts open by themselves
}

func (s *Server) hostsOf(ctx context.Context, hunt int64, never []netip.Prefix) (huntHosts, error) {
	p, err := s.scopePolicy(scopeguard.Owner{TaskID: hunt}, never)
	if err != nil {
		return huntHosts{}, err
	}
	return s.hostsBehind(ctx, hunt, p)
}

// hostsBehind is hostsOf with a policy that was read already.
func (s *Server) hostsBehind(ctx context.Context, hunt int64, p *sandbox.EgressPolicy) (huntHosts, error) {
	if _, ok := s.m.Task(strconv.FormatInt(hunt, 10)); !ok {
		return huntHosts{}, errors.New("this hunt no longer exists")
	}
	asks, err := s.m.PG().HostAsks(ctx, hunt)
	if err != nil {
		return huntHosts{}, errors.New("what the operator was asked cannot be read right now")
	}
	h := huntHosts{policy: p, asks: map[string]db.HostAsk{}, alone: s.opensHosts(ctx)[strconv.FormatInt(hunt, 10)]}
	if s.autoar != nil {
		if own := s.autoar.callbackHost.Load(); own != nil {
			h.autoar = *own
		}
	}
	for _, a := range asks {
		h.asks[a.Host] = a
		if a.Open {
			h.open++
		}
	}
	return h, nil
}

// shut is why no person opens host in this hunt, "" when one can.
func (h huntHosts) shut(host string) string {
	addr, err := netip.ParseAddr(host)
	if err == nil && !h.policy.PublicAddr(addr) || !publicName(host) {
		return "it is a private address or name, or one that is always closed"
	}
	if host == h.autoar {
		return "it is AutoAR itself, which runs this hunt"
	}
	if h.excluded(host) {
		return "the program or a rule of the operator excludes it"
	}
	if h.asks[host].Denied {
		return "the operator refused it for this hunt"
	}
	return ""
}

// excluded reports whether a block rule closes the web ports of host.
func (h huntHosts) excluded(host string) bool {
	return h.policy.Excluded(host, 443) != nil || h.policy.Excluded(host, 80) != nil
}

// reaches reports whether the hunt reaches the web ports of host already.
func (h huntHosts) reaches(ctx context.Context, host string) bool {
	return h.policy.CheckName(ctx, host, 443) == nil && h.policy.CheckName(ctx, host, 80) == nil
}

// askHost puts host before the operator, once, for network_access.
func (s *Server) askHost(ctx context.Context, a *scopeAsks, never []netip.Prefix, hunt int64, host, reason string) (status, next string, err error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	h, err := s.hostsOf(ctx, hunt, never)
	if err != nil {
		return "", "", err
	}
	const wait = "The operator was asked to open it for this hunt and decides with one click. Go on with other work and do not ask again: the planner hears the decision."
	why := h.shut(host)
	if why == "" && !h.asks[host].Open && !h.reaches(ctx, host) {
		why = s.deadHost(ctx, h.policy, hunt, host)
	}
	switch {
	case h.reaches(ctx, host):
		return hostInScope, "This hunt can reach it. Go on.", nil
	case why != "":
		return hostDenied, "It stays closed: " + why + ". Do not ask for it again and do not look for another way to it. Go on with what is in scope.", nil
	case !h.asks[host].Open && h.open >= maxHostAsks && !h.waitsForNobody(host):
		return hostNotAsked, fmt.Sprintf("%d hosts of this hunt wait for the operator already, so this one was not asked for. Go on with other work and ask for it when one of them is decided.", h.open), nil
	}
	id := strconv.FormatInt(hunt, 10)
	t, ok := s.m.Task(id)
	if !ok {
		return "", "", errors.New("this hunt no longer exists")
	}
	ask := h.asks[host].ID
	// A tool call that waits for the host is the person's to read, so it opens nothing by itself.
	if !h.asks[host].Open || h.waitsForNobody(host) && h.asks[host].Tool != intercept.HostAskTool {
		listed, err := s.listsHost(id, host)
		if err != nil {
			return "", "", errors.New("the scope cannot be read right now")
		}
		input, _ := json.Marshal(intercept.HostAsk{Host: host, Reason: reason, Listed: listed})
		req := intercept.TargetRequest{Host: host, Kind: intercept.TargetDomain, Reason: "no_pin"}
		if _, err := netip.ParseAddr(host); err == nil {
			req.Kind, req.ResolvedIPs, req.Resolver = intercept.TargetIP, []string{host}, "literal"
		}
		res := s.m.interceptor.RequestTargets(ctx, t.hostScope(), intercept.HostAskTool, input, []intercept.TargetRequest{req}, nil)
		if res.Code != intercept.TargetApprovalPending {
			return "", "", errors.New("the request could not be recorded: " + res.Reason)
		}
		ask = res.PendingID
	}
	switch opened, err := s.openAlone(ctx, t, host); {
	case opened:
		return hostInScope, openedAlone, nil
	case err != nil:
		return hostDenied, "It did not open: " + whyNotOpened(err) + ". Go on with what is in scope.", nil
	}
	a.open.Store(askKey(scopeguard.Owner{TaskID: hunt}, host), &scopeAsk{id: ask})
	return hostPending, wait, nil
}

// hostScope is what a request for a host is bound to: the hunt, whatever its target gate says.
func (t *Task) hostScope() intercept.TargetScope {
	scope := t.targetScope(0)
	scope.Enabled = nil
	return scope
}

// ruleCovers reports whether an allow rule of the hunt covers host, and whether a block rule
// excludes it. The rule for a pattern such as api-*.example.com covers all of example.com.
func (s *Server) ruleCovers(hunt, host string) (allowed, blocked bool, err error) {
	_, rules, err := readTaskScope(context.Background(), s.m.PG(), s.m.dir, hunt, false)
	if err != nil {
		return false, false, err
	}
	_, _, allowed = db.MatchAssetInterceptRules(rules.allow, []string{host}, nil, nil)
	_, _, blocked = db.MatchAssetInterceptRules(rules.block, []string{host}, nil, []string{"http://" + host + "/", "https://" + host + "/"})
	return allowed, blocked, nil
}

// listsHost reports whether the scope of the hunt lists host, for a text to a person. AutoAR
// notes the patterns that stand behind a wider rule in it: "covers api-*.example.com (AutoAR)".
func (s *Server) listsHost(hunt, host string) (bool, error) {
	_, rules, err := readTaskScope(context.Background(), s.m.PG(), s.m.dir, hunt, false)
	if err != nil {
		return false, err
	}
	return slices.ContainsFunc(rules.allow, func(r db.AssetInterceptRule) bool {
		if _, _, hit := db.MatchAssetInterceptRules([]db.AssetInterceptRule{r}, []string{host}, nil, nil); !hit {
			return false
		}
		names, wider := strings.CutPrefix(r.Note, "covers ")
		names, ours := strings.CutSuffix(names, " (AutoAR)")
		return !wider || !ours || slices.ContainsFunc(strings.Split(names, ", "), func(p string) bool { return hostPattern(p, host) })
	}), nil
}

// hostPattern matches host as AutoAR does (midLabelPatternRE in internal/db): a "*" is part
// of one name, and "*." in front is one name or more.
func hostPattern(pattern, host string) bool {
	rest, below := strings.CutPrefix(strings.ToLower(pattern), "*.")
	expr := strings.ReplaceAll(regexp.QuoteMeta(rest), `\*`, `[a-z0-9_-]+`)
	if below {
		expr = `(?:[a-z0-9_-]+\.)+` + expr
	}
	ok, err := regexp.MatchString("^"+expr+"$", strings.ToLower(strings.TrimSuffix(host, ".")))
	return err == nil && ok
}

// huntRefusals is what an agent of a hunt reads about the hosts refused to its command:
// those it may ask for are not refused for good.
func (s *Server) huntRefusals(ctx context.Context, a *scopeAsks, never []netip.Prefix, o scopeguard.Owner, rs []scopeguard.Refusal) string {
	if len(rs) == 0 {
		return ""
	}
	h, err := s.hostsOf(ctx, o.TaskID, never)
	if err != nil {
		return a.note(o, rs)
	}
	var may, now []string
	rest := rs[:0:0]
	for _, r := range rs {
		host := strings.ToLower(strings.TrimSuffix(r.Host, "."))
		if slices.Contains(now, host) {
			continue
		}
		switch _, asked := a.open.Load(askKey(o, host)); {
		case asked && !h.asks[host].Open:
			a.open.Delete(askKey(o, host)) // decided meanwhile
			if !r.Unchecked && !r.Unreached && h.reaches(ctx, host) {
				now = append(now, host)
				continue
			}
		case asked:
			rest = append(rest, r)
			continue
		}
		if r.Unchecked || r.Unreached || h.shut(host) != "" {
			rest = append(rest, r)
		} else if line := "- " + r.Host + ": " + r.Reason + "\n"; len(may) < 20 && !containsHost(may, r.Host) {
			may = append(may, line)
		}
	}
	note := a.note(o, rest) + askNote(may)
	if len(now) > 0 {
		note += "\n[Scope guard] Nothing was sent to " + strings.Join(now, ", ") + ", but this hunt can reach it now. Run the command again when it belongs to the program's own application."
	}
	return note
}

func containsHost(lines []string, host string) bool {
	for _, l := range lines {
		if strings.HasPrefix(l, "- "+host+": ") {
			return true
		}
	}
	return false
}

func askNote(lines []string) string {
	if len(lines) == 0 {
		return ""
	}
	return "\n[Scope guard] Refused while this ran, nothing was sent. The scope of this hunt does not list:\n" + strings.Join(lines, "") +
		"When one of them belongs to the target, or your check cannot go on without it, ask for it once with network_access and say why: the operator can open it with one click. Leave the others, and go on with other work."
}
