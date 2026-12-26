package intercept

import (
	"context"
	"encoding/json"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/db"
)

// HostAskTool is the tool a request to open one host for a hunt names: ARTEX's
// network_access, also when the scope guard asks because the program lists a pattern.
const HostAskTool = "network_access"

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
