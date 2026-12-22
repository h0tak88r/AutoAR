package intercept

import (
	"context"
	"encoding/json"
	"regexp"
	"slices"
	"strings"

	"github.com/Autumn-27/artex/db"
)

// networkTools start processes whose every connection the scope guard decides on.
var networkTools = []string{"Bash", "Monitor", "shell_open", "shell_send"}

// commandTools start processes of an agent, or write the scripts those run.
var commandTools = []string{"Bash", "Monitor", "shell_open", "shell_send", "Write", "Edit", "MultiEdit"}

// SetRequestsWatched installs the function that reports whether the recording
// proxy checks each deleting request of the agents' processes (traffic/deletes.go).
// While it does, the built-in rules that look for such requests in the text of a
// command are left out for the tools in commandTools: they stop a hunt from
// deleting what it made itself, and miss a method in a variable. They stay for
// every other tool, and for all of them while recording is off. nil means no.
func (i *Interceptor) SetRequestsWatched(f func() bool) {
	i.mu.Lock()
	i.requestsWatched = f
	i.mu.Unlock()
}

// SetNetworkGuarded installs the function that reports whether the scope guard
// (package scopeguard) is on. It then decides where a command may connect, and
// CheckTargets no longer reads that out of its text: a host in an Origin header or
// a parameter is not a destination, and a name in a variable was never seen. Every
// other tool, and every tool without the guard, is still checked by its text.
func (i *Interceptor) SetNetworkGuarded(f func() bool) {
	i.mu.Lock()
	i.networkGuarded = f
	i.mu.Unlock()
}

// callbackRe is a callback address of AutoAR (server/autoar_callbacks.go).
var callbackRe = regexp.MustCompile(`(?i)\bhttps?://([^/\s"'<>\\]+)/c/[a-z2-7]{24}\b`)

// SetCallbackHost installs the function that names the host of the callback
// addresses, "" while it is not known. Such an address is a value a call sends, for
// example a script tag typed into a form, so CheckTargets does not take it for a
// host the call talks to.
func (i *Interceptor) SetCallbackHost(f func() string) {
	i.mu.Lock()
	i.callbackHost = f
	i.mu.Unlock()
}

// withoutCallbacks is input without callback addresses. WebFetch names the host it
// talks to and keeps them.
func (i *Interceptor) withoutCallbacks(toolName string, input []byte) []byte {
	i.mu.RLock()
	f := i.callbackHost
	i.mu.RUnlock()
	if inner, _, _ := UnwrapExtraTool(toolName, input); f == nil || inner == "WebFetch" || !callbackRe.Match(input) {
		return input
	}
	host := f()
	return callbackRe.ReplaceAllFunc(input, func(m []byte) []byte {
		if t, ok := NormalizeTarget(string(m)); !ok || host == "" || !strings.EqualFold(t.Host, host) {
			return m
		}
		return []byte("callback")
	})
}

// guardDecides reports whether the scope guard decides on the targets of a call.
// urls tells whether it sees the addresses inside TLS as well, for the block rules
// about a path.
func (i *Interceptor) guardDecides(toolName string) (hosts, urls bool) {
	i.mu.RLock()
	guarded, watched := i.networkGuarded, i.requestsWatched
	i.mu.RUnlock()
	hosts = guarded != nil && slices.Contains(networkTools, toolName) && guarded()
	return hosts, hosts && watched != nil && watched()
}

// releaseForWait gives back the write leases of the call's intent before the call
// waits for a person: others need them, and the call takes them again when it runs.
func releaseForWait(ctx context.Context) {
	if a, ok := StatefulActorFromContext(ctx); ok {
		StatefulGuardFromContext(ctx).ReleaseIntent(a.TaskID, a.IntentID)
	}
}

var (
	// Values that are sent to a host and name others: headers, bodies and URLs in
	// a parameter, on a command line or in a script.
	sentValueRe = regexp.MustCompile(`(?:^|\s)(?:-H|--header|--referer|-d|--data[\w-]*|--json|-F|--form[\w-]*)[\s=]*(?:\$?'[^']*'|"(?:[^"\\]|\\.)*"|\S+)` +
		`|(?:^|\s)-e[\s=]*["']?https?://[^\s"']+["']?` +
		`|(?i)["'](?:origin|referer|x-forwarded-host|x-forwarded-for|x-original-url|x-host|forwarded)["']\s*[:,=]\s*["'][^"'\n]*["']`)
	sentURLRe = regexp.MustCompile(`([?&][\w.\[\]-]+=)(?i:https?:)?//[^\s"'&]*`)
)

// addressed is a Bash call without the values it only sends, so that the hosts read
// from it are the ones it talks to.
func addressed(toolName string, input []byte) []byte {
	if toolName != "Bash" {
		return input
	}
	var in struct {
		Command string `json:"command"`
	}
	if json.Unmarshal(input, &in) != nil {
		return input
	}
	in.Command = sentURLRe.ReplaceAllString(sentValueRe.ReplaceAllString(in.Command, " "), "$1")
	if out, err := json.Marshal(in); err == nil && len(ExtractTargets(toolName, out)) > 0 {
		return out
	}
	return input
}

// rulesFor is rules without those the proxy makes unnecessary for toolName. A rule
// the operator edited is the operator's and stays.
func (i *Interceptor) rulesFor(toolName string) ([]compiledRule, error) {
	rules, err := i.rules()
	i.mu.RLock()
	watched := i.requestsWatched
	i.mu.RUnlock()
	if err != nil || watched == nil || !slices.Contains(commandTools, toolName) || !watched() {
		return rules, err
	}
	out := make([]compiledRule, 0, len(rules))
	for _, r := range rules {
		if p, ok := db.BuiltinDeleteRules[r.Name]; !ok || r.Pattern != p {
			out = append(out, r)
		}
	}
	return out, nil
}
