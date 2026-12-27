package intercept

import (
	"context"
	"encoding/json"
	"errors"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/db"
)

// HostAskTool is the tool a request to open one host for a hunt names: ARTEX's
// network_access, also when the scope guard asks because the program lists a pattern.
const HostAskTool = db.HostAskTool

// HostAsk is its input.
type HostAsk struct {
	Host   string `json:"host"`
	Reason string `json:"reason"` // in the agent's words
	Listed bool   `json:"listed"` // a pattern of the program's scope covers the host
}

// hostAskText is the card of such a request: one host, one click, no call to look into.
func hostAskText(scope TargetScope, toolName string, input []byte, t TargetRequest) (string, bool) {
	var ask HostAsk
	if toolName != HostAskTool || json.Unmarshal(input, &ask) != nil || ask.Reason == "" {
		return "", false
	}
	name := scope.readName()
	who := strings.ToUpper(name[:1]) + name[1:]
	listed := "The program does not list this host. Allow it only when it belongs to the target or the check needs it."
	if ask.Listed {
		listed = "A pattern of the program's scope covers this host."
	}
	ports := "every port"
	if t.Port != 0 {
		ports = "port " + strconv.Itoa(t.Port)
	}
	return "Title: Open " + t.Host + " for " + name + "\n" +
		"Reason: " + strings.Join(strings.Fields(ask.Reason), " ") + "\n" +
		"Scope: " + listed + "\n" +
		"If you allow it: " + who + " alone can connect to " + t.Host + ", on " + ports + ". No other hunt gets it, and a private address stays closed.\n" +
		"If you refuse it: The host stays closed, and " + name + " does not ask for it again.", true
}

// ErrHostAsked: the hunt itself asks for that host right now, maybe for a call that would run
// with the same click.
var ErrHostAsked = errors.New("the hunt asks for this host itself: decide on that request")

// ScopeGuarded reports whether the scope guard is on, so that an approved host opens for
// everything a hunt runs.
func (i *Interceptor) ScopeGuarded() bool { return i.scopeGuarded() }

// OpenRequest writes the request for a host that a person opens without having been asked for
// it, also in a hunt that asks for none. The caller decides it at once, as any other
// (DecideBeforeRelease), so it has the same checks and the same history.
func (i *Interceptor) OpenRequest(ctx context.Context, scope TargetScope, ask HostAsk) (int64, error) {
	ref, err := scope.ref()
	if err != nil {
		return 0, err
	}
	input, err := json.Marshal(ask)
	if err != nil {
		return 0, err
	}
	w, err := i.openTargetRequest(ctx, ref, scope, HostAskTool, input, TargetRequest{Host: ask.Host, Kind: TargetDomain, Reason: "no_pin", ByPerson: true}, nil)
	if err != nil {
		return 0, err
	}
	if !w.created {
		return 0, ErrHostAsked
	}
	return w.id, nil
}

// OpenAutomatically decides the request id for a host without a person, in a hunt whose person
// lets new hosts open by themselves: with the checks, the pin and the history of a click. Where
// that is not so, the request stays open.
func (i *Interceptor) OpenAutomatically(id int64) error {
	if !i.asksForHost(id) {
		return errors.New("only a request for a host opens by itself")
	}
	addrs, err := i.resolveApprovedName(id)
	if err != nil {
		return err
	}
	ok, err := i.db.OpenAutomatically(id, addrs)
	if err != nil {
		return err
	}
	if !ok {
		return ErrAlreadyDecided
	}
	i.pending.resolve(id, true)
	return nil
}

// asksForHost reports whether the request id asks for a host with HostAskTool. A call that
// waited for the same host does not close it when the target gate goes off.
func (i *Interceptor) asksForHost(id int64) bool {
	row, err := i.db.GetInterceptPending(id)
	return err == nil && row != nil && row.ToolName == HostAskTool
}

// fetches reports a WebFetch of a hunt, also one inside ExecuteExtraTool.
func (s TargetScope) fetches(toolName string, input []byte) bool {
	toolName, _, _ = UnwrapExtraTool(toolName, input)
	return toolName == "WebFetch" && s.TaskID != ""
}

// fetchAsksNobody names the first host that a WebFetch of a hunt behind the scope guard
// may not open. Reading a page is not worth a person's click, nor the minutes the call
// would wait for it: the host stays closed, and an agent that cannot do without it asks
// once with HostAskTool. Only a pin that does not count for the guard is still requested.
func (i *Interceptor) fetchAsksNobody(scope TargetScope, toolName string, input []byte, targets []TargetRequest) (TargetRequest, bool) {
	if !scope.fetches(toolName, input) || !i.scopeGuarded() {
		return TargetRequest{}, false
	}
	for _, t := range targets {
		if t.Pin == nil {
			return t, true
		}
	}
	return TargetRequest{}, false
}

// closeTarget is the answer to such a call. The first one for a host is kept with the other
// decisions of the gate.
func (i *Interceptor) closeTarget(ctx context.Context, ref db.TargetScopeRef, scope TargetScope, toolName string, input []byte, t TargetRequest) TargetResult {
	at := &checkedTarget{Target: Target{Kind: t.Kind, Host: t.Host, Port: t.Port}, ips: t.ResolvedIPs, resolver: t.Resolver, resolvedAt: t.ResolvedAt}
	res := TargetResult{Code: TargetClosed, Host: t.Host, Port: t.Port, Reason: targetName(t) + " is not open to this hunt, and WebFetch asks nobody for a host"}
	if _, seen := i.firstUse.LoadOrStore("closed|"+scope.scopeName()+"|"+db.TargetKey(t.Host, t.Port), true); !seen {
		c := &targetCheck{i: i, ctx: ctx, scope: scope, ref: ref, tool: toolName, input: input, redirectFrom: t.RedirectFrom}
		c.block(TargetClosed, "closed", at, res.Reason)
	}
	return res
}
