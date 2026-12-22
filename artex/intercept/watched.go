package intercept

import (
	"slices"

	"github.com/Autumn-27/artex/db"
)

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
