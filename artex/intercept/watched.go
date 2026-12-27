package intercept

import (
	"encoding/json"
	"regexp"
	"slices"
	"strings"
	"sync/atomic"

	"github.com/Autumn-27/artex/db"
)

// networkTools start processes whose every connection the scope guard decides on.
var networkTools = []string{"Bash", "py_exec", "Monitor", "shell_open", "shell_send"}

// browserTools drive the browser of a run, whose connections the guard decides on too.
const browserTools = "mcp__browser__browser_"

// inOpenPage reports whether a call works in the page the browser shows. What it types
// or runs there names hosts as Bash does, often as mere data. A call that opens an
// address has that in the parameter url, and asks for it like WebFetch.
func inOpenPage(toolName string, input []byte) bool {
	inner, params, _ := UnwrapExtraTool(toolName, input)
	var p struct {
		URL any `json:"url"`
	}
	return strings.HasPrefix(inner, browserTools) && json.Unmarshal(params, &p) == nil && p.URL == nil
}

// commandTools start processes of an agent, or write the scripts those run.
var commandTools = []string{"Bash", "py_exec", "Monitor", "shell_open", "shell_send", "Write", "Edit", "MultiEdit"}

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

// SetBrowserGuarded installs the function that reports whether browserTools drive a
// browser behind the scope guard. nil means no.
func (i *Interceptor) SetBrowserGuarded(f func() bool) {
	i.mu.Lock()
	i.browserGuarded = f
	i.mu.Unlock()
}

func (i *Interceptor) scopeGuarded() bool {
	i.mu.RLock()
	f := i.networkGuarded
	i.mu.RUnlock()
	return f != nil && f()
}

// SetGuardLets installs the function that tells what the scope guard lets the commands
// of a chat or a hunt reach now.
func (i *Interceptor) SetGuardLets(f func(ref db.TargetScopeRef) func(host string, port int) bool) {
	i.mu.Lock()
	i.guardPolicy = f
	i.mu.Unlock()
}

func (i *Interceptor) guardLets(ref db.TargetScopeRef) func(host string, port int) bool {
	i.mu.RLock()
	f := i.guardPolicy
	i.mu.RUnlock()
	if f == nil {
		return func(string, int) bool { return false }
	}
	return f(ref)
}

// guardedChat reports whether ref is a chat behind the scope guard that belongs to no
// hunt. It asks for what the guard would refuse, and for nothing else.
func (i *Interceptor) guardedChat(ref db.TargetScopeRef) (bool, error) {
	if ref.ConversationID <= 0 || !i.scopeGuarded() {
		return false, nil
	}
	hunt, err := i.targets.Hunt(ref)
	return hunt == 0, err
}

// callbackRe is a callback address of AutoAR (server/autoar_callbacks.go).
var callbackRe = regexp.MustCompile(`(?i)\bhttps?://([^/\s"'<>\\]+)/c/[a-z2-7]{24}\b`)

var callbackHost atomic.Pointer[func() string]

// SetCallbackHost installs the function that names the host of the callback
// addresses, "" while it is not known; nil means there are none. Such an address is
// a value a call sends, for example a script tag typed into a form or a URL in a
// body: neither CheckTargets nor the check for writes (CheckStatefulTool) takes it
// for a host the call talks to.
func SetCallbackHost(f func() string) {
	if f == nil {
		callbackHost.Store(nil)
		return
	}
	callbackHost.Store(&f)
}

// withoutCallbacks is a call's input, or a text rendered for it, without callback
// addresses. WebFetch names the host it talks to and keeps them.
func withoutCallbacks(toolName string, input []byte) []byte {
	f := callbackHost.Load()
	if f == nil || !callbackRe.Match(input) {
		return input
	}
	if inner, _, _ := UnwrapExtraTool(toolName, input); inner == "WebFetch" {
		return input
	}
	host := (*f)()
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
func (i *Interceptor) guardDecides(toolName string, input []byte) (hosts, urls bool) {
	i.mu.RLock()
	guarded, watched := i.networkGuarded, i.requestsWatched
	if inOpenPage(toolName, input) {
		guarded = i.browserGuarded
	} else if !slices.Contains(networkTools, toolName) {
		guarded = nil
	}
	i.mu.RUnlock()
	hosts = guarded != nil && guarded()
	return hosts, hosts && watched != nil && watched()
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
