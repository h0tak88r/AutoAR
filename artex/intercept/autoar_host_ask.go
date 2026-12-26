package intercept

import (
	"encoding/json"
	"strconv"
	"strings"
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
